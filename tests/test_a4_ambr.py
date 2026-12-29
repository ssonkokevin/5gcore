"""A4 step 1: session-AMBR UL/DL propagation (PCF -> SMF -> AMF/NAS/NGAP -> UPF QER).

Covers each step with distinct UL/DL values, and the PFCP QER MBR.
5QI/ARP/extra QoS flows are out of scope for this step.
"""

import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from lib.codecs import nas5g, ngap  # noqa: E402
from smf.src.smf_server import PFCPClient, SMFEngine  # noqa: E402


def _bare_engine():
    return object.__new__(SMFEngine)


def _bare_pfcp_client():
    return object.__new__(PFCPClient)


class NasAmbrTest(unittest.TestCase):
    def test_establishment_accept_separates_ul_dl(self):
        # UL 5 Mbps (unit 8, value 5), DL 20 Mbps (unit 9, value 2);
        # UL pair must precede DL pair (TS 24.501 Session-AMBR order).
        accept = nas5g.pdu_session_establishment_accept(
            5, 1, "10.60.0.7",
            ambr_ul_unit=8, ambr_ul_value=5,
            ambr_dl_unit=9, ambr_dl_value=2,
        )
        self.assertIn("080005090002", accept.hex())
        swapped = nas5g.pdu_session_establishment_accept(
            5, 1, "10.60.0.7",
            ambr_ul_unit=9, ambr_ul_value=2,
            ambr_dl_unit=8, ambr_dl_value=5,
        )
        self.assertIn("090002080005", swapped.hex())
        self.assertNotEqual(accept, swapped)

    def test_ambr_from_bps(self):
        self.assertEqual(nas5g.ambr_from_bps(1_000_000_000), (11, 1))
        self.assertEqual(nas5g.ambr_from_bps(5_000_000), (8, 5))
        self.assertEqual(nas5g.ambr_from_bps(20_000_000), (9, 2))


class NgapAmbrTest(unittest.TestCase):
    def _captured_ambr(self, ul_bps, dl_bps):
        captured = {}
        orig = ngap._ie

        def spy(ie_id, criticality, name, value, *args, **kwargs):
            if name == "PDUSessionAggregateMaximumBitRate":
                captured["ambr"] = value
            return orig(ie_id, criticality, name, value, *args, **kwargs)

        with mock.patch.object(ngap, "_ie", side_effect=spy):
            ngap.pdu_session_resource_setup_request(
                1, 2, 1, b"\x00", "10.0.0.1", 0x11223344,
                ambr_ul_bps=ul_bps, ambr_dl_bps=dl_bps,
            )
        return captured["ambr"]

    def test_setup_request_ul_dl_distinct(self):
        ambr = self._captured_ambr(5_000_000, 20_000_000)
        self.assertEqual(ambr["pDUSessionAggregateMaximumBitRateUL"], 5_000_000)
        self.assertEqual(ambr["pDUSessionAggregateMaximumBitRateDL"], 20_000_000)
        swapped = self._captured_ambr(20_000_000, 5_000_000)
        self.assertEqual(swapped["pDUSessionAggregateMaximumBitRateUL"], 20_000_000)
        self.assertEqual(swapped["pDUSessionAggregateMaximumBitRateDL"], 5_000_000)
        self.assertNotEqual(ambr, swapped)

    def test_setup_request_defaults_are_1gps_both_ways(self):
        ambr = self._captured_ambr(1_000_000_000, 1_000_000_000)
        self.assertEqual(ambr["pDUSessionAggregateMaximumBitRateUL"], 1_000_000_000)
        self.assertEqual(ambr["pDUSessionAggregateMaximumBitRateDL"], 1_000_000_000)


class SmfAmbrTest(unittest.TestCase):
    def test_apply_policy_session_ambr_from_pcf(self):
        engine = _bare_engine()
        ctx = SimpleNamespace(
            supi="imsi-001010000000191", pdu_session_id=1,
            session_ambr={"uplink": "1000000000", "downlink": "1000000000"},
        )
        policy = {"sessRules": {"r1": {"authSessAmbr": {
            "uplink": "5000000", "downlink": "20000000"}}}}
        engine._apply_policy_session_ambr(ctx, policy, "UDM")
        self.assertEqual(ctx.session_ambr, {"uplink": "5000000", "downlink": "20000000"})

    def test_apply_policy_session_ambr_keeps_current_when_no_rule(self):
        engine = _bare_engine()
        ctx = SimpleNamespace(
            supi="imsi-001010000000191", pdu_session_id=1,
            session_ambr={"uplink": "1000000000", "downlink": "1000000000"},
        )
        policy = {"sessRules": {"r1": {}}}
        engine._apply_policy_session_ambr(ctx, policy, "UDM")
        self.assertEqual(ctx.session_ambr, {"uplink": "1000000000", "downlink": "1000000000"})

    def test_session_ambr_qers_ul_dl_mbr(self):
        engine = _bare_pfcp_client()
        ctx = SimpleNamespace(
            session_ambr={"uplink": "5000000", "downlink": "20000000"},
            qos_flows=[],
        )
        qer = engine._session_ambr_qers(ctx)
        self.assertEqual(qer["mbr"], {"ul": 5_000_000, "dl": 20_000_000})
        self.assertEqual(qer["qfi"], 9)
        # PFCP MBR IE 26 carries UL then DL in kbps (ceil /1000), 5 octets each.
        ul_kbps = (5_000_000 + 999) // 1000
        dl_kbps = (20_000_000 + 999) // 1000
        expected_mbr = ul_kbps.to_bytes(5, "big") + dl_kbps.to_bytes(5, "big")
        self.assertIn(expected_mbr, engine._encode_qer(qer, 1))


if __name__ == "__main__":
    unittest.main(verbosity=2)