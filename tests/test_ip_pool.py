"""SMF UE IP pool tests: lowest-free dynamic allocation, static-IP claims,
release blackout, and static-IP session rejection in create_sm_context.

    python -m unittest tests.test_ip_pool
"""

import sys
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from smf.src.smf_server import (  # noqa: E402
    IPPoolManager,
    SMFEngine,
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
