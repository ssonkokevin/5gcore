"""SMF N11 (Nsmf_PDUSession) routing tests.

    python -m unittest tests.test_smf_routing

Exercises SMFHandler over a real HTTP socket with a fake engine, covering
the segment-based sm-contexts routing (create / modify / update / release /
retrieve / status-notify / send-mo-data), unknown-ref 404s, and the
UDM/PCF endpoint resolution used for discovery.
"""

import http.client
import json
import os
import sys
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from http.server import HTTPServer  # noqa: E402

from smf.src import smf_server as smf_module  # noqa: E402
from smf.src.smf_server import (  # noqa: E402
    SMFEngine,
    SMFHandler,
    _endpoint_url,
    _normalize_sm_data,
    _segment_route,
)


REF = "5ea4d868-d3e4-47fb-84f2-f99d36cca067"


def make_context(ref=REF):
    return SimpleNamespace(
        sm_context_ref=ref,
        supi="imsi-001010000000191",
        pdu_session_id=1,
        dnn="internet",
        ue_ipv4="10.60.0.2",
        up_cnx_state=SimpleNamespace(value="ACTIVATED"),
    )


class FakeEngine:
    def __init__(self):
        self.sm_contexts = {REF: make_context()}
        self.calls = []

    def get_sm_context(self, ref):
        self.calls.append(("get", ref))
        return self.sm_contexts.get(ref)

    def create_sm_context(self, body):
        self.calls.append(("create", body))
        return {"cause": "SUCCESS", "smContextRef": "new-ref"}, 201, {}

    def update_sm_context(self, ref, body):
        self.calls.append(("update", ref, body))
        if ref not in self.sm_contexts:
            return {"cause": "CONTEXT_NOT_FOUND"}, 404
        return {"cause": "SUCCESS"}, 200

    def release_sm_context(self, ref):
        self.calls.append(("release", ref))
        if ref not in self.sm_contexts:
            return {"cause": "CONTEXT_NOT_FOUND"}, 404
        return {"cause": "SUCCESS"}, 200

    def notify_status(self, ref, body):
        self.calls.append(("status-notify", ref, body))
        return {"cause": "SUCCESS"}, 200

    def send_mo_data(self, ref, body):
        self.calls.append(("send-mo-data", ref, body))
        return {"cause": "SUCCESS"}, 200


class SegmentRouteTests(unittest.TestCase):
    def test_collection(self):
        self.assertEqual(
            _segment_route("/nsmf-pdusession/v1/sm-contexts", "sm-contexts"),
            (None, None),
        )

    def test_ref_only(self):
        self.assertEqual(
            _segment_route(f"/nsmf-pdusession/v1/sm-contexts/{REF}", "sm-contexts"),
            (REF, None),
        )

    def test_ref_and_action_modify_regression(self):
        # The ref is the segment after "sm-contexts", not the action segment.
        self.assertEqual(
            _segment_route(f"/nsmf-pdusession/v1/sm-contexts/{REF}/modify", "sm-contexts"),
            (REF, "modify"),
        )

    def test_query_string_ignored(self):
        self.assertEqual(
            _segment_route(f"/nsmf-pdusession/v1/sm-contexts/{REF}/retrieve?x=1", "sm-contexts"),
            (REF, "retrieve"),
        )

    def test_unrelated_path(self):
        self.assertEqual(_segment_route("/health", "sm-contexts"), (None, None))


class EndpointUrlTests(unittest.TestCase):
    def test_env_wins_over_config(self):
        config = {"udm": {"endpoint": "http://udm:8080"}}
        with mock.patch.dict(os.environ, {"UDM_ADDR": "custom-udm", "UDM_PORT": "8080"}):
            self.assertEqual(
                _endpoint_url(config, "udm", "UDM_ADDR", "UDM_PORT", "custom-udm", 8080),
                "http://custom-udm:8080",
            )

    def test_config_used_without_env(self):
        config = {"pcf": {"endpoint": "http://pcf:7777/"}}
        env = {k: v for k, v in os.environ.items() if not k.startswith(("PCF_ADDR", "PCF_PORT"))}
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(
                _endpoint_url(config, "pcf", "PCF_ADDR", "PCF_PORT", "custom-pcf", 7777),
                "http://pcf:7777",
            )

    def test_lab_default_without_config_or_env(self):
        env = {k: v for k, v in os.environ.items() if not k.startswith(("UDM_ADDR", "UDM_PORT"))}
        with mock.patch.dict(os.environ, env, clear=True):
            self.assertEqual(
                _endpoint_url({}, "udm", "UDM_ADDR", "UDM_PORT", "custom-udm", 8080),
                "http://custom-udm:8080",
            )


class SMFRoutingHTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = FakeEngine()
        SMFHandler.engine = cls.engine
        cls.server = HTTPServer(("127.0.0.1", 0), SMFHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        self.engine.calls.clear()
        self.engine.sm_contexts = {REF: make_context()}

    def request(self, method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        payload = json.dumps(body) if body is not None else None
        headers = {"Content-Type": "application/json"} if payload else {}
        conn.request(method, path, body=payload, headers=headers)
        resp = conn.getresponse()
        raw = resp.read()
        conn.close()
        return resp.status, (json.loads(raw) if raw else {})

    def test_create_collection(self):
        status, body = self.request("POST", "/nsmf-pdusession/v1/sm-contexts", {"supi": "x"})
        self.assertEqual(status, 201)
        self.assertEqual(body["smContextRef"], "new-ref")
        self.assertEqual(self.engine.calls[0][0], "create")

    def test_modify_uses_uuid_ref_not_action(self):
        status, body = self.request(
            "POST", f"/nsmf-pdusession/v1/sm-contexts/{REF}/modify", {"n2SmInfo": {}}
        )
        self.assertEqual(status, 200)
        self.assertEqual(body, {"cause": "SUCCESS"})
        self.assertIn(("update", REF, {"n2SmInfo": {}}), self.engine.calls)

    def test_update_action(self):
        status, _ = self.request("POST", f"/nsmf-pdusession/v1/sm-contexts/{REF}/update", {})
        self.assertEqual(status, 200)
        self.assertEqual(self.engine.calls[0], ("update", REF, {}))

    def test_modify_unknown_ref_404(self):
        status, body = self.request(
            "POST", "/nsmf-pdusession/v1/sm-contexts/nope/modify", {}
        )
        self.assertEqual(status, 404)
        self.assertEqual(body["cause"], "CONTEXT_NOT_FOUND")

    def test_release(self):
        status, _ = self.request("POST", f"/nsmf-pdusession/v1/sm-contexts/{REF}/release", {})
        self.assertEqual(status, 200)
        self.assertIn(("release", REF), self.engine.calls)

    def test_release_unknown_ref_404(self):
        status, body = self.request("POST", "/nsmf-pdusession/v1/sm-contexts/nope/release", {})
        self.assertEqual(status, 404)
        self.assertEqual(body["cause"], "CONTEXT_NOT_FOUND")

    def test_retrieve_post_existing_returns_summary(self):
        status, body = self.request("POST", f"/nsmf-pdusession/v1/sm-contexts/{REF}/retrieve", {})
        self.assertEqual(status, 200)
        self.assertEqual(body["smContextRef"], REF)
        self.assertEqual(body["ipv4Address"], "10.60.0.2")

    def test_retrieve_post_unknown_ref_404_not_200(self):
        status, body = self.request("POST", "/nsmf-pdusession/v1/sm-contexts/nope/retrieve", {})
        self.assertEqual(status, 404)
        self.assertEqual(body["cause"], "CONTEXT_NOT_FOUND")

    def test_status_notify_existing_and_unknown(self):
        status, _ = self.request(
            "POST", f"/nsmf-pdusession/v1/sm-contexts/{REF}/status-notify", {}
        )
        self.assertEqual(status, 200)
        status, body = self.request(
            "POST", "/nsmf-pdusession/v1/sm-contexts/nope/status-notify", {}
        )
        self.assertEqual(status, 404)
        self.assertEqual(body["cause"], "CONTEXT_NOT_FOUND")

    def test_send_mo_data_existing_and_unknown(self):
        status, _ = self.request(
            "POST", f"/nsmf-pdusession/v1/sm-contexts/{REF}/send-mo-data", {}
        )
        self.assertEqual(status, 200)
        status, _ = self.request("POST", "/nsmf-pdusession/v1/sm-contexts/nope/send-mo-data", {})
        self.assertEqual(status, 404)

    def test_unknown_action_404(self):
        status, body = self.request(
            "POST", f"/nsmf-pdusession/v1/sm-contexts/{REF}/bogus-action", {}
        )
        self.assertEqual(status, 404)
        self.assertEqual(body["cause"], "NOT_FOUND")

    def test_get_existing_ref_returns_summary(self):
        status, body = self.request("GET", f"/nsmf-pdusession/v1/sm-contexts/{REF}")
        self.assertEqual(status, 200)
        self.assertEqual(body["supi"], "imsi-001010000000191")
        self.assertEqual(body["pduSessionId"], 1)

    def test_get_unknown_ref_404(self):
        status, body = self.request("GET", "/nsmf-pdusession/v1/sm-contexts/nope")
        self.assertEqual(status, 404)
        self.assertEqual(body["cause"], "CONTEXT_NOT_FOUND")

    def test_get_retrieve_action(self):
        status, body = self.request("GET", f"/nsmf-pdusession/v1/sm-contexts/{REF}/retrieve")
        self.assertEqual(status, 200)
        self.assertEqual(body["smContextRef"], REF)

    def test_get_collection_lists_refs(self):
        status, body = self.request("GET", "/nsmf-pdusession/v1/sm-contexts")
        self.assertEqual(status, 200)
        self.assertEqual(body["contexts"], [REF])


class SMFEngineReferenceTests(unittest.TestCase):
    """The real engine must 404 on unknown refs for modify/release."""

    def test_update_unknown_ref(self):
        engine = object.__new__(SMFEngine)
        engine.context_lock = threading.Lock()
        engine.sm_contexts = {}
        response, code = engine.update_sm_context("missing", {})
        self.assertEqual(code, 404)
        self.assertEqual(response["cause"], "CONTEXT_NOT_FOUND")

    def test_release_unknown_ref(self):
        engine = object.__new__(SMFEngine)
        engine.context_lock = threading.Lock()
        engine.sm_contexts = {}
        response, code = engine.release_sm_context("missing")
        self.assertEqual(code, 404)
        self.assertEqual(response["cause"], "CONTEXT_NOT_FOUND")


class SMFSubscriptionDataTests(unittest.TestCase):
    """UDM sm-data lookup: bare-IMSI path segment + response normalization."""

    UDM_PAYLOAD = {
        "dnn_configurations": {
            "internet": {
                "dnn": "internet",
                "pdu_session_types": {
                    "default_session_type": "ipv4",
                    "allowed_session_types": ["ipv4"],
                },
                "ssc_modes": {"default_ssc_mode": 1, "allowed_ssc_modes": [1, 2, 3]},
                "5g_qos_profile": {
                    "5qi": 9,
                    "arp": {
                        "priority_level": 8,
                        "preempt_cap": "NOT_PREEMPT",
                        "preempt_vuln": "NOT_PREEMPTABLE",
                    },
                },
                "session_ambr": {"uplink": "100000000", "downlink": "100000000"},
                "3gpp_charging_characteristics": "0000",
            }
        }
    }

    def _engine(self):
        engine = object.__new__(SMFEngine)
        engine.config = {}
        return engine

    def test_normalize_udm_dnn_configurations(self):
        result = _normalize_sm_data(self.UDM_PAYLOAD, "internet")
        self.assertEqual(
            result["subsSessAmbr"],
            {"uplink": "100000000", "downlink": "100000000"},
        )
        self.assertEqual(result["subsDefQos"]["5qi"], 9)
        self.assertEqual(result["subsDefQos"]["arp"]["priorityLevel"], 8)
        self.assertEqual(result["subsDefQos"]["arp"]["preemptCap"], "NOT_PREEMPT")
        self.assertEqual(result["subsDefQos"]["arp"]["preemptVuln"], "NOT_PREEMPTABLE")
        self.assertEqual(result["allowedPduSessionTypes"], ["IPv4"])
        self.assertEqual(result["allowedSscModes"], [1, 2, 3])
        self.assertEqual(result["chargingCharacteristics"], "0000")

    def test_normalize_flat_payload_passes_through(self):
        flat = {
            "subsSessAmbr": {"uplink": "1", "downlink": "2"},
            "subsDefQos": {"5qi": 8},
            "allowedPduSessionTypes": ["IPv4"],
        }
        self.assertEqual(_normalize_sm_data(flat, "internet"), flat)

    def test_lookup_strips_imsi_prefix_and_normalizes(self):
        captured = {}

        def fake_get(url, params=None, timeout=None):
            captured["url"] = url
            captured["params"] = params
            return SimpleNamespace(status_code=200, json=lambda: self.UDM_PAYLOAD)

        fake_requests = SimpleNamespace(get=fake_get)
        env = {"UDM_ADDR": "custom-udm", "UDM_PORT": "8080"}
        with mock.patch.dict(os.environ, env), \
                mock.patch.object(smf_module, "requests", fake_requests):
            data = self._engine()._get_subscription_data(
                "imsi-001010000000191", "internet", {"sst": 1, "sd": "010203"}
            )
        self.assertIn("/nudm-sdm/v2/001010000000191/sm-data", captured["url"])
        self.assertNotIn("/v2/imsi-", captured["url"])
        self.assertEqual(captured["params"], {"dnn": "internet"})
        self.assertEqual(data["allowedPduSessionTypes"], ["IPv4"])
        self.assertEqual(data["subsDefQos"]["5qi"], 9)


class SMFNRFRegistrationTests(unittest.TestCase):
    """NRF registration endpoint: NRF_ADDR/NRF_PORT env wins (custom-nrf)."""

    def _engine(self, config):
        engine = object.__new__(SMFEngine)
        engine.config = config
        return engine

    def _register_url(self, engine, env):
        captured = {}

        def fake_put(url, json=None, timeout=None):
            captured["url"] = url
            return SimpleNamespace(status_code=201)

        fake_requests = SimpleNamespace(put=fake_put)
        with mock.patch.dict(os.environ, env, clear=True), \
                mock.patch.object(smf_module, "requests", fake_requests):
            engine._register_with_nrf()
        return captured["url"]

    def test_env_endpoint_wins_over_stale_config_endpoint(self):
        engine = self._engine({"nrf": {"endpoint": "http://nrf:8080"}})
        url = self._register_url(engine, {"NRF_ADDR": "custom-nrf", "NRF_PORT": "8000"})
        self.assertEqual(
            url, "http://custom-nrf:8000/nnrf-nfm/v1/nf-instances/smf-instance"
        )

    def test_default_endpoint_is_custom_nrf(self):
        url = self._register_url(self._engine({}), {})
        self.assertEqual(
            url, "http://custom-nrf:8000/nnrf-nfm/v1/nf-instances/smf-instance"
        )

    def test_smf_yaml_points_at_custom_nrf(self):
        text = (ROOT / "smf" / "config" / "smf.yaml").read_text(encoding="utf-8")
        self.assertIn('endpoint: "http://custom-nrf:8000"', text)
        self.assertNotIn("http://nrf:8080", text)


class SMFReleaseTests(unittest.TestCase):
    """Release path: PFCP session deletion at the UPF + UE IP back to the pool."""

    def _engine(self):
        engine = object.__new__(SMFEngine)
        engine.config = {"dnn_configs": {"internet": {"ip_pools": ["default-ipv4"]}}}
        engine.context_lock = threading.Lock()
        ctx = SimpleNamespace(
            upf_ipv4="172.30.0.30",
            upf_n4_port=8805,
            pcf_smpolicy_id=None,
            dnn="internet",
            ue_ipv4="10.60.0.7",
            upf_node_id="upf-1",
            sm_context_status_uri="",
        )
        engine.sm_contexts = {"ref-1": ctx}
        deletions = []
        released_ips = []
        released_upfs = []
        engine.pfcp_client = SimpleNamespace(
            session_deletion=lambda ip, port, c: deletions.append((ip, port, c)) or True
        )
        engine.ip_pools = SimpleNamespace(
            release=lambda pool, ip: released_ips.append((pool, ip))
        )
        engine.upf_selector = SimpleNamespace(
            release_upf=lambda node_id: released_upfs.append(node_id)
        )
        return engine, ctx, deletions, released_ips, released_upfs

    def test_release_deletes_pfcp_session_and_frees_ip(self):
        engine, ctx, deletions, released_ips, released_upfs = self._engine()

        body, code = engine.release_sm_context("ref-1")

        self.assertEqual(code, 200)
        self.assertEqual(body["cause"], "SUCCESS")
        self.assertEqual(deletions, [("172.30.0.30", 8805, ctx)])
        self.assertEqual(released_ips, [("default-ipv4", "10.60.0.7")])
        self.assertEqual(released_upfs, ["upf-1"])
        self.assertNotIn("ref-1", engine.sm_contexts)

        # Releasing again reports the unknown context.
        _body, code = engine.release_sm_context("ref-1")
        self.assertEqual(code, 404)
        self.assertEqual(len(deletions), 1)


if __name__ == "__main__":
    unittest.main()
