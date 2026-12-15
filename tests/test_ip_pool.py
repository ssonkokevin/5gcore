"""SMF UE IP pool tests: lowest-free dynamic allocation, static-IP claims,
release blackout, static reservations vs dynamic allocation, SMF admin
reservation endpoints, and static-IP session rejection in
create_sm_context.

    python -m unittest tests.test_ip_pool
"""

import json
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from http.server import HTTPServer
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from smf.src import smf_server  # noqa: E402
from smf.src.smf_server import (  # noqa: E402
    IPPoolManager,
    SMFEngine,
    SMFHandler,
    _normalize_sm_data,
)

POOL = "default-ipv4"


def make_manager(blackout_seconds=0):
    return IPPoolManager([{
        "name": POOL,
        "cidr": "10.60.0.0/16",
        "gateway": "10.60.0.1",
        "blackout_seconds": blackout_seconds,
    }])


class DynamicAllocationTests(unittest.TestCase):
    def test_lowest_free_skips_gateway(self):
        manager = make_manager()
        self.assertEqual(manager.allocate(POOL), "10.60.0.2")
        self.assertEqual(manager.allocate(POOL), "10.60.0.3")

    def test_released_address_is_reused_lowest_first(self):
        manager = make_manager()
        first = manager.allocate(POOL)
        second = manager.allocate(POOL)
        manager.release(POOL, first)
        self.assertEqual(manager.allocate(POOL), first)
        self.assertEqual(manager.allocate(POOL), "10.60.0.4")
        self.assertNotEqual(second, "10.60.0.4")

    def test_unknown_pool_returns_none(self):
        self.assertIsNone(make_manager().allocate("nope"))


class StaticAllocationTests(unittest.TestCase):
    def test_requested_ip_is_honoured_once(self):
        manager = make_manager()
        self.assertEqual(
            manager.allocate(POOL, requested_ip="10.60.0.99"), "10.60.0.99")
        # Second claim of the same static IP must fail, not double-allocate.
        self.assertIsNone(manager.allocate(POOL, requested_ip="10.60.0.99"))

    def test_requested_ip_conflicts_with_dynamic_allocation(self):
        # Regression: requested IPs used to be stored as str in the int
        # allocated set, so this returned the address a second time.
        manager = make_manager()
        self.assertEqual(manager.allocate(POOL), "10.60.0.2")
        self.assertIsNone(manager.allocate(POOL, requested_ip="10.60.0.2"))

    def test_requested_ip_must_be_in_pool_and_not_gateway(self):
        manager = make_manager()
        self.assertIsNone(manager.allocate(POOL, requested_ip="10.61.0.9"))
        self.assertIsNone(manager.allocate(POOL, requested_ip="10.60.0.1"))
        self.assertIsNone(manager.allocate(POOL, requested_ip="not-an-ip"))
        self.assertIsNone(manager.allocate(POOL, requested_ip="999.1.1.1"))

    def test_static_claim_is_skipped_by_dynamic_scan(self):
        manager = make_manager()
        manager.allocate(POOL, requested_ip="10.60.0.5")
        handed_out = {manager.allocate(POOL) for _ in range(6)}
        self.assertNotIn("10.60.0.5", handed_out)
        self.assertEqual(len(handed_out), 6)


class BlackoutTests(unittest.TestCase):
    def test_released_ip_is_quarantined_for_dynamic_until_expiry(self):
        manager = make_manager(blackout_seconds=60)
        self.assertEqual(manager.allocate(POOL), "10.60.0.2")
        manager.release(POOL, "10.60.0.2")
        self.assertEqual(manager.allocate(POOL), "10.60.0.3")

        # Expire the quarantine deterministically and it is reusable again.
        pool = manager.pools[POOL]
        ip_int = IPPoolManager._ip_to_int("10.60.0.2")
        pool["blackout_until"][ip_int] = time.time() - 1
        self.assertEqual(manager.allocate(POOL), "10.60.0.2")

    def test_static_owner_reclaim_bypasses_blackout(self):
        manager = make_manager(blackout_seconds=60)
        manager.allocate(POOL, requested_ip="10.60.0.99")
        manager.release(POOL, "10.60.0.99")
        self.assertEqual(
            manager.allocate(POOL, requested_ip="10.60.0.99"), "10.60.0.99")

    def test_zero_blackout_reuses_immediately(self):
        manager = make_manager(blackout_seconds=0)
        manager.allocate(POOL)
        manager.release(POOL, "10.60.0.2")
        self.assertEqual(manager.allocate(POOL), "10.60.0.2")


class ReservationTests(unittest.TestCase):
    """Static reservations: dynamic allocation must never take an IP
    promised to a subscriber, even before its first attach."""

    def test_dynamic_scan_skips_reserved_ip(self):
        manager = make_manager()
        self.assertTrue(manager.reserve(POOL, "10.60.0.2"))
        self.assertEqual(manager.allocate(POOL), "10.60.0.3")

    def test_owner_claims_reserved_ip(self):
        manager = make_manager()
        manager.reserve(POOL, "10.60.0.99")
        self.assertEqual(
            manager.allocate(POOL, requested_ip="10.60.0.99"), "10.60.0.99")

    def test_reservation_survives_owner_session_release(self):
        manager = make_manager()
        manager.reserve(POOL, "10.60.0.2")
        manager.allocate(POOL, requested_ip="10.60.0.2")
        manager.release(POOL, "10.60.0.2")
        # Still reserved for the owner: dynamic must skip it again.
        self.assertEqual(manager.allocate(POOL), "10.60.0.3")
        self.assertTrue(manager.release_reservation(POOL, "10.60.0.2"))
        self.assertEqual(manager.allocate(POOL), "10.60.0.2")

    def test_reserve_validation(self):
        manager = make_manager()
        manager.allocate(POOL)  # holds 10.60.0.2
        self.assertFalse(manager.reserve(POOL, "10.60.0.1"))    # gateway
        self.assertFalse(manager.reserve(POOL, "10.61.0.9"))    # outside pool
        self.assertFalse(manager.reserve(POOL, "not-an-ip"))
        self.assertFalse(manager.reserve("nope", "10.60.0.9"))
        self.assertTrue(manager.reserve(POOL, "10.60.0.9"))
        self.assertTrue(manager.reserve(POOL, "10.60.0.9"))     # idempotent
        # Already-allocated can still be reserved (protection applies
        # after the current session ends; seed-while-attached case).
        self.assertTrue(manager.reserve(POOL, "10.60.0.2"))
        self.assertTrue(manager.is_reserved(POOL, "10.60.0.2"))

    def test_validate_static_ip_reasons(self):
        manager = make_manager()
        self.assertEqual(manager.validate_static_ip(POOL, "10.60.0.1"),
                         (False, "gateway_address"))
        self.assertEqual(manager.validate_static_ip(POOL, "10.61.0.1"),
                         (False, "outside_pool"))
        self.assertEqual(manager.validate_static_ip(POOL, "bogus"),
                         (False, "invalid_ipv4"))
        self.assertEqual(manager.validate_static_ip(POOL, "10.60.0.9"),
                         (True, "ok"))

    def test_snapshot_reports_reserved_and_free(self):
        manager = make_manager()
        manager.reserve(POOL, "10.60.0.99")
        manager.allocate(POOL)
        info = manager.get_pool_info(POOL)
        self.assertEqual(info["reserved_count"], 1)
        self.assertEqual(info["reserved_ips"], ["10.60.0.99"])
        self.assertEqual(info["allocated_count"], 1)
        self.assertEqual(info["usable_addresses"], (1 << 16) - 3)
        self.assertEqual(info["free_addresses"], (1 << 16) - 3 - 2)


def _bare_engine(manager):
    engine = object.__new__(SMFEngine)
    engine.config = {"dnn_configs": {"internet": {"ip_pools": [POOL]}}}
    engine.ip_pools = manager
    return engine


class EngineReservationAdminTests(unittest.TestCase):
    def test_reserve_release_by_dnn(self):
        engine = _bare_engine(make_manager())
        body, code = engine.reserve_static_ip(
            {"imsi": "001010000000192", "dnn": "internet",
             "static_ipv4": "10.60.0.99"})
        self.assertEqual(code, 201)
        self.assertTrue(body["reserved"])
        self.assertEqual(engine.ip_pools.allocate(POOL), "10.60.0.2")

        body, code = engine.release_static_reservation(
            {"dnn": "internet", "static_ipv4": "10.60.0.99"})
        self.assertEqual(code, 200)
        self.assertTrue(body["released"])

    def test_reserve_conflicts_and_bad_input(self):
        manager = make_manager()
        manager.allocate(POOL, requested_ip="10.60.0.99")
        engine = _bare_engine(manager)
        # Reserving an allocated address succeeds (sticky protection
        # after the current session); pre-flight check still flags it.
        body, code = engine.reserve_static_ip(
            {"dnn": "internet", "static_ipv4": "10.60.0.99"})
        self.assertEqual(code, 201)
        self.assertTrue(body["reserved"])
        check = engine.check_static_ip("internet", None, "10.60.0.99")
        self.assertFalse(check["valid"])
        self.assertEqual(check["reason"], "already_allocated")

        body, code = engine.reserve_static_ip({"dnn": "internet"})
        self.assertEqual(code, 400)
        body, code = engine.reserve_static_ip(
            {"dnn": "no-such-dnn", "static_ipv4": "10.60.0.9"})
        self.assertEqual(code, 400)

    def test_check_static_ip_preflight(self):
        engine = _bare_engine(make_manager())
        result = engine.check_static_ip("internet", None, "10.60.0.99")
        self.assertTrue(result["valid"])
        self.assertEqual(result["pool"], POOL)
        result = engine.check_static_ip("internet", None, "10.60.0.1")
        self.assertFalse(result["valid"])
        self.assertEqual(result["reason"], "gateway_address")

    def test_seed_from_udm_assignments(self):
        engine = _bare_engine(make_manager())
        payload = {"assignments": [
            {"imsi": "001010000000192", "dnn": "internet",
             "static_ipv4": "10.60.0.99"},
            {"imsi": "001010000000193", "dnn": "internet",
             "static_ipv4": "10.60.0.2"},
            {"imsi": "001010000000194", "dnn": "unknown-dnn",
             "static_ipv4": "10.60.0.50"},
        ]}
        fake_response = SimpleNamespace(
            status_code=200, json=lambda: payload)
        with mock.patch.object(smf_server.requests, "get",
                               return_value=fake_response):
            seeded = engine.seed_ip_reservations()
        self.assertEqual(seeded, 2)
        self.assertEqual(engine.ip_pools.allocate(POOL), "10.60.0.3")


class AdminHttpEndpointTests(unittest.TestCase):
    """POST/GET /admin/ip-* over real HTTP on an ephemeral port."""

    @classmethod
    def setUpClass(cls):
        cls.manager = make_manager()
        SMFHandler.engine = _bare_engine(cls.manager)
        cls.server = HTTPServer(("127.0.0.1", 0), SMFHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _request(self, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=data, method=method,
            headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                return response.status, json.loads(response.read().decode())
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode())

    def test_reserve_check_snapshot_release_flow(self):
        code, body = self._request("POST", "/admin/ip-reservations", {
            "imsi": "001010000000192", "dnn": "internet",
            "static_ipv4": "10.60.0.99"})
        self.assertEqual(code, 201)
        self.assertTrue(body["reserved"])

        code, body = self._request(
            "GET", "/admin/ip-reservations/check?dnn=internet&static_ipv4=10.60.0.99")
        self.assertEqual(code, 200)
        self.assertTrue(body["valid"])
        self.assertTrue(body["reserved"])

        code, body = self._request("GET", "/admin/ip-pools")
        self.assertEqual(code, 200)
        self.assertEqual(body["pools"][POOL]["reserved_ips"], ["10.60.0.99"])

        code, body = self._request("POST", "/admin/ip-reservations/release", {
            "dnn": "internet", "static_ipv4": "10.60.0.99"})
        self.assertEqual(code, 200)
        self.assertTrue(body["released"])


class NormalizeStaticIpTests(unittest.TestCase):
    def test_snake_case_static_ip_address(self):
        payload = {"dnn_configurations": {"internet": {
            "static_ip_address": [{"ipv4_addr": "10.60.0.99"}],
        }}}
        result = _normalize_sm_data(payload, "internet")
        self.assertEqual(result["staticIpv4"], "10.60.0.99")

    def test_camel_case_static_ip_address(self):
        payload = {"dnnConfigurations": {"internet": {
            "staticIpAddress": [{"ipv4Addr": "10.60.0.50"}],
        }}}
        result = _normalize_sm_data(payload, "internet")
        self.assertEqual(result["staticIpv4"], "10.60.0.50")

    def test_no_static_ip_leaves_key_absent(self):
        payload = {"dnn_configurations": {"internet": {"static_ip_address": []}}}
        result = _normalize_sm_data(payload, "internet")
        self.assertNotIn("staticIpv4", result)


class CreateSmContextStaticTests(unittest.TestCase):
    """Static-IP allocation inside create_sm_context (reject on conflict)."""

    def _engine(self, manager, static_ip):
        engine = object.__new__(SMFEngine)
        engine.config = {"dnn_configs": {"internet": {"ip_pools": [POOL]}}}
        engine.context_lock = threading.Lock()
        engine.sm_contexts = {}
        engine.ip_pools = manager
        engine.upf_selector = SimpleNamespace(
            select_upf=lambda dnn, s_nssai, loc=None: {
                "node_id": "upf-1", "ipv4": "172.30.0.30", "n4_port": 8805,
                "n3_ipv4": "172.30.0.1", "n3_port": 2152,
            },
            release_upf=lambda node_id: None,
        )
        pfcp_calls = []
        engine.pfcp_client = SimpleNamespace(
            associations={"172.30.0.30": object()},
            association_setup=lambda *a: pfcp_calls.append("assoc") or True,
            session_establishment=lambda *a: pfcp_calls.append("estab") or (False, {}),
            session_deletion=lambda *a: pfcp_calls.append("del"),
        )
        engine._get_subscription_data = lambda supi, dnn, s_nssai: {
            "staticIpv4": static_ip,
            "allowedPduSessionTypes": ["IPv4"],
            "allowedSscModes": [1],
            "subsDefQos": {"5qi": 9},
        }
        return engine, pfcp_calls

    def _create(self, engine):
        return engine.create_sm_context({
            "supi": "imsi-001010000000191",
            "pduSessionId": 1,
            "dnn": "internet",
            "sNssai": {"sst": 1, "sd": "010203"},
        })

    def test_taken_static_ip_rejects_session_before_pfcp(self):
        manager = make_manager()
        manager.allocate(POOL, requested_ip="10.60.0.99")
        engine, pfcp_calls = self._engine(manager, "10.60.0.99")

        body, code, _headers = self._create(engine)

        self.assertEqual(code, 500)
        self.assertEqual(body["cause"], "IP_ADDRESS_UNAVAILABLE")
        self.assertEqual(pfcp_calls, [])
        self.assertEqual(engine.sm_contexts, {})

    def test_free_static_ip_is_allocated_then_released_on_pfcp_failure(self):
        manager = make_manager()
        engine, pfcp_calls = self._engine(manager, "10.60.0.99")

        body, code, _headers = self._create(engine)

        # PFCP establishment is stubbed to fail; the static IP must have
        # been claimed (handler reached PFCP) and released again.
        self.assertEqual(pfcp_calls, ["estab"])
        self.assertEqual(code, 500)
        self.assertEqual(
            manager.allocate(POOL, requested_ip="10.60.0.99"), "10.60.0.99")

    def test_stale_same_supi_context_released_before_static_claim(self):
        # Restart race (VM 2026-12-13): UE re-registers before the AMF
        # releases its previous context, which still holds the static
        # IP. The stale context must be released first, not rejected.
        manager = make_manager()
        manager.allocate(POOL, requested_ip="10.60.0.99")
        engine, pfcp_calls = self._engine(manager, "10.60.0.99")
        stale = SimpleNamespace(
            supi="imsi-001010000000191", pdu_session_id=1, dnn="internet",
            ue_ipv4="10.60.0.99", upf_ipv4="172.30.0.30", upf_n4_port=8805,
            upf_node_id="upf-1", pcf_smpolicy_id=None, sm_context_status_uri="",
        )
        other_psi = SimpleNamespace(
            supi="imsi-001010000000191", pdu_session_id=2, dnn="internet",
            ue_ipv4=None, upf_ipv4="172.30.0.30", upf_n4_port=8805,
            upf_node_id="upf-1", pcf_smpolicy_id=None, sm_context_status_uri="",
        )
        engine.sm_contexts = {"stale-ref": stale, "other-ref": other_psi}

        body, code, _headers = self._create(engine)

        # Stale context deleted via PFCP before the new claim is attempted
        # (PFCP establishment stub then fails the create as designed).
        self.assertEqual(pfcp_calls, ["del", "estab"])
        self.assertNotIn("stale-ref", engine.sm_contexts)
        self.assertIn("other-ref", engine.sm_contexts)


if __name__ == "__main__":
    unittest.main()
