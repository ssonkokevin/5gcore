"""Batch provisioning: IP-assignment resolution, importer script, 5G root key.

    python -m unittest tests.test_udm_batch

Covers:
  * UDM ``resolve_batch_apn`` precedence (explicit static_ipv4 >
    sequential ``assign_static_from`` > ipv4_addr_alloc > dynamic) —
    used by the static-IP upload;
  * the stdlib importer in scripts/import_subscribers.py (CSV
    load/validate, dry-run resolution for both modes, multipart shape);
  * ``_five_g_root_key`` K->Ki fallback: AuC CSVs carrying only Ki must
    still authenticate over 5G-AKA (regression: AUSF HTTP 400 from
    "5G credentials not provisioned" after a ki-only batch import
    nullified tbl_subscriber.k);
  * ``_resync_vector_sqn``: AUTS resync must advance SQN by one SEQ
    step (+32), or UERANSIM rejects every resynchronised vector
    (cause 21 synch-failure loop against a fresh UE).
"""

import importlib.util
import ipaddress
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from fastapi import HTTPException  # noqa: E402

from udm.src.udm_server import (  # noqa: E402
    _five_g_root_key,
    _ipv4_to_int,
    _int_to_ipv4,
    _resync_vector_sqn,
    _static_ip_assignments,
    resolve_batch_apn,
)

_spec = importlib.util.spec_from_file_location(
    "import_subscribers", ROOT / "scripts" / "import_subscribers.py")
importer = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(importer)


class FiveGRootKeyTests(unittest.TestCase):
    def test_k_wins_when_present(self):
        self.assertEqual(
            _five_g_root_key({"k": "AA" * 16, "ki": "BB" * 16}), "AA" * 16)

    def test_ki_fallback_when_k_missing(self):
        # Regression: ki-only AuC provisioning (no k column) must still
        # pass 5G-AKA instead of HTTP 400 "5G credentials not provisioned".
        self.assertEqual(
            _five_g_root_key({"k": None, "ki": "465B5CE8B199B49FAA5F7A28DA232EF5"}),
            "465B5CE8B199B49FAA5F7A28DA232EF5")
        self.assertEqual(_five_g_root_key({"ki": "BB" * 16}), "BB" * 16)

    def test_neither_key_raises_400(self):
        with self.assertRaises(HTTPException) as ctx:
            _five_g_root_key({"k": None, "ki": None})
        self.assertEqual(ctx.exception.status_code, 400)


def _ueransim_check_sqn(sqn_arr, sqn):
    """Mirror UERANSIM SqnManager::checkSqn (indBitLen=5)."""
    seq, ind = sqn >> 5, sqn & 31
    if seq <= sqn_arr[ind] >> 5:
        return False
    sqn_arr[ind] = sqn
    return True


class ResyncVectorSqnTests(unittest.TestCase):
    def test_advances_seq_by_one_preserving_ind(self):
        for sqn_ms in (0, 1, 31, 32, 37, 1057):
            vector_sqn = _resync_vector_sqn(sqn_ms)
            self.assertEqual(vector_sqn >> 5, (sqn_ms >> 5) + 1)
            self.assertEqual(vector_sqn & 31, sqn_ms & 31)
            self.assertGreater(vector_sqn, sqn_ms)

    def test_fresh_ueransim_accepts_resync_vector(self):
        # Regression (VM 2026-12-13): fresh UE, SQN-MS=0. Vectors at
        # SQN_MS and SQN_MS+1 sit in SEQ 0 and are rejected per-IND;
        # the resync vector at 32 (SEQ 1) must be accepted.
        arr = [0] * 32
        self.assertFalse(_ueransim_check_sqn(list(arr), 0))
        self.assertFalse(_ueransim_check_sqn(list(arr), 1))
        self.assertTrue(_ueransim_check_sqn(arr, _resync_vector_sqn(0)))
        # and the following normal vectors (stored+1, +2, ...) keep passing
        self.assertTrue(_ueransim_check_sqn(arr, _resync_vector_sqn(0) + 1))


class ResolveBatchApnTests(unittest.TestCase):
    def test_dynamic_by_default(self):
        dnn, mode, static, seq = resolve_batch_apn({}, "internet", None, set())
        self.assertEqual((dnn, mode, static, seq), ("internet", "dynamic", None, None))

    def test_explicit_static_wins_and_keeps_sequential_counter(self):
        seq0 = _ipv4_to_int("10.60.0.10")
        dnn, mode, static, seq = resolve_batch_apn(
            {"static_ipv4": "10.60.0.99", "dnn": "internet"}, "ims", seq0, set())
        self.assertEqual((dnn, mode, static), ("internet", "static", "10.60.0.99"))
        self.assertEqual(seq, seq0)

    def test_apn_column_alias(self):
        dnn, _mode, _static, _seq = resolve_batch_apn(
            {"apn": "enterprise"}, "internet", None, set())
        self.assertEqual(dnn, "enterprise")

    def test_sequential_skips_explicitly_taken(self):
        taken = {"10.60.0.10", "10.60.0.11"}
        seq = _ipv4_to_int("10.60.0.10")
        _dnn, mode, static, seq = resolve_batch_apn({}, "internet", seq, taken)
        self.assertEqual((mode, static), ("static", "10.60.0.12"))
        self.assertEqual(_int_to_ipv4(seq), "10.60.0.13")
        _dnn, mode, static, seq = resolve_batch_apn({}, "internet", seq, taken)
        self.assertEqual(static, "10.60.0.13")
        self.assertEqual(_int_to_ipv4(seq), "10.60.0.14")

    def test_static_mode_without_ip_is_an_error(self):
        with self.assertRaises(ValueError):
            resolve_batch_apn(
                {"ipv4_addr_alloc": "static"}, "internet", None, set())

    def test_invalid_explicit_ip_is_an_error(self):
        with self.assertRaises(ValueError):
            resolve_batch_apn(
                {"static_ipv4": "999.1.1.1"}, "internet", None, set())

    def test_dhcp_mode_passes_through(self):
        _dnn, mode, static, _seq = resolve_batch_apn(
            {"ipv4_addr_alloc": "dhcp"}, "internet", None, set())
        self.assertEqual((mode, static), ("dhcp", None))


CSV_TEXT = (
    "imsi,msisdn,ki,opc,dnn,static_ipv4\n"
    "001010000000191,,465B5CE8B199B49FAA5F7A28DA232EF5,E8ED289DEBA952E4283B54E88E6183CA,internet,\n"
    "001010000000192,,465B5CE8B199B49FAA5F7A28DA232EF5,E8ED289DEBA952E4283B54E88E6183CA,internet,10.60.0.99\n"
)


class ImporterScriptTests(unittest.TestCase):
    def _csv_path(self, text):
        tmp = tempfile.NamedTemporaryFile(
            "w", suffix=".csv", delete=False, encoding="utf-8")
        tmp.write(text)
        tmp.close()
        self.addCleanup(Path(tmp.name).unlink)
        return tmp.name

    def test_load_and_validate_template_shape(self):
        rows = importer.load_rows(self._csv_path(CSV_TEXT))
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["imsi"], "001010000000191")
        self.assertIsNone(rows[0]["static_ipv4"])
        self.assertEqual(importer.validate_rows(rows), [])

    def test_validate_flags_bad_imsi_bad_ip_and_duplicates(self):
        rows = importer.load_rows(self._csv_path(
            "imsi,static_ipv4\n"
            "123,999.1.1.1\n"
            "001010000000191,10.60.0.9\n"
            "001010000000191,10.60.0.9\n"
        ))
        problems = importer.validate_rows(rows)
        self.assertTrue(any("not 15 digits" in p for p in problems))
        self.assertTrue(any("not an IPv4" in p for p in problems))
        self.assertTrue(any("duplicate imsi" in p for p in problems))
        self.assertTrue(any("already used" in p for p in problems))

    def test_resolve_preview_sequential_skips_explicit(self):
        rows = importer.load_rows(self._csv_path(CSV_TEXT))
        plan = importer.resolve_preview(rows, "internet", "10.60.0.98")
        self.assertEqual(plan[0]["ipv4_addr_alloc"], "static")
        self.assertEqual(plan[0]["static_ipv4"], "10.60.0.98")
        self.assertEqual(plan[1]["static_ipv4"], "10.60.0.99")

        plan = importer.resolve_preview(rows, "internet", "10.60.0.99")
        self.assertEqual(plan[0]["static_ipv4"], "10.60.0.100")

    def test_template_file_is_valid(self):
        rows = importer.load_rows(str(ROOT / "scripts" / "subscribers_template.csv"))
        self.assertEqual(importer.validate_rows(rows), [])
        self.assertEqual(len(rows), 2)
        # AuC template carries both K and Ki (5G root key must be present).
        self.assertEqual(rows[0]["k"], "465B5CE8B199B49FAA5F7A28DA232EF5")
        self.assertEqual(rows[0]["ki"], rows[0]["k"])

    def test_static_ips_template_is_valid(self):
        rows = importer.load_rows(str(ROOT / "scripts" / "static_ips_template.csv"))
        self.assertEqual(importer.validate_rows(rows), [])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["imsi"], "001010000000192")
        self.assertEqual(rows[0]["static_ipv4"], "10.60.0.99")
        plan = importer.resolve_preview(rows, "internet", None)
        self.assertEqual(plan[0]["ipv4_addr_alloc"], "static")

    def test_multipart_body_shape(self):
        body, content_type = importer.build_multipart(
            b"imsi\n1\n", "subs.csv",
            {"default_dnn": "internet", "assign_static_from": None})
        text = body.decode("utf-8")
        self.assertTrue(content_type.startswith("multipart/form-data; boundary="))
        self.assertIn('name="file"; filename="subs.csv"', text)
        self.assertIn('name="default_dnn"', text)
        self.assertNotIn("assign_static_from", text)
        self.assertIn("imsi\n1\n", text)

    def test_dry_run_main_succeeds(self):
        path = self._csv_path(CSV_TEXT)
        self.assertEqual(importer.main(["--csv", path, "--dry-run"]), 0)

    def test_static_ips_mode_dry_run_succeeds(self):
        path = self._csv_path(CSV_TEXT)
        self.assertEqual(
            importer.main(["--mode", "static-ips", "--csv", path, "--dry-run"]), 0)

    def test_main_rejects_invalid_csv(self):
        path = self._csv_path("imsi\n123\n")
        self.assertEqual(importer.main(["--csv", path, "--dry-run"]), 2)


class StaticIpAssignmentListTests(unittest.TestCase):
    """_static_ip_assignments: the rows behind GET /subscribers/static-ips
    (SMF reservation seed source)."""

    def test_filters_empty_and_normalizes_apn_to_dnn(self):
        rows = [
            {"imsi": "001010000000192", "apn": "internet",
             "static_ipv4": "10.60.0.99", "ipv4_addr_alloc": "static"},
            {"imsi": "001010000000191", "apn": "internet",
             "static_ipv4": "", "ipv4_addr_alloc": "dynamic"},
            {"imsi": "001010000000193", "dnn": "ims",
             "static_ipv4": " 10.60.0.50 ", "ipv4_addr_alloc": "static"},
            {"imsi": "001010000000194", "apn": "internet",
             "static_ipv4": None, "ipv4_addr_alloc": "dynamic"},
        ]
        assignments = _static_ip_assignments(rows)
        self.assertEqual(assignments, [
            {"imsi": "001010000000192", "dnn": "internet",
             "static_ipv4": "10.60.0.99", "ipv4_addr_alloc": "static"},
            {"imsi": "001010000000193", "dnn": "ims",
             "static_ipv4": "10.60.0.50", "ipv4_addr_alloc": "static"},
        ])

    def test_empty_input(self):
        self.assertEqual(_static_ip_assignments([]), [])
        self.assertEqual(_static_ip_assignments(None), [])


class PushReservationsTests(unittest.TestCase):
    """Importer --smf-url push: static rows are POSTed to the SMF
    reservation endpoint; dynamic rows are skipped; failures surface."""

    PLAN = [
        {"imsi": "001010000000191", "dnn": "internet",
         "ipv4_addr_alloc": "dynamic", "static_ipv4": None},
        {"imsi": "001010000000192", "dnn": "internet",
         "ipv4_addr_alloc": "static", "static_ipv4": "10.60.0.99"},
    ]

    def test_pushes_only_static_rows(self):
        calls = []

        def fake_post(url, payload):
            calls.append((url, payload))
            return {"reserved": True, **payload}

        failures = importer.push_reservations(
            self.PLAN, "http://smf:7777/", post_json_fn=fake_post)
        self.assertEqual(failures, [])
        self.assertEqual(calls, [(
            "http://smf:7777/admin/ip-reservations",
            {"imsi": "001010000000192", "dnn": "internet",
             "static_ipv4": "10.60.0.99"})])

    def test_push_failure_is_reported_not_swallowed(self):
        def failing_post(url, payload):
            raise OSError("connection refused")

        failures = importer.push_reservations(
            self.PLAN, "http://smf:7777", post_json_fn=failing_post)
        self.assertEqual(len(failures), 1)
        self.assertIn("10.60.0.99", failures[0])
        self.assertIn("connection refused", failures[0])


if __name__ == "__main__":
    unittest.main()
