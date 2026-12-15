"""5G SCP proxy tests (scp5g/src/scp5g_server.py).

    python -m unittest tests.test_scp5g

Loopback only: a stub upstream NF records what it receives; the SCP
must forward method/path/query/headers/body faithfully, route by SBI
prefix and by 3gpp-Sbi-Target-Nf-Id, and report 404/502 locally.
"""

import base64
import hashlib
import hmac
import http.client
import importlib.util
import ipaddress
import json
import ssl
import sys
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

_spec = importlib.util.spec_from_file_location(
    "scp5g_server", ROOT / "scp5g" / "src" / "scp5g_server.py"
)
scp5g = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(scp5g)


class StubUpstream:
    def __init__(self, name):
        self.name = name
        self.requests = []

        outer = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):
                pass

            def _handle(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                outer.requests.append({
                    "method": self.command,
                    "path": self.path,
                    "headers": dict(self.headers),
                    "body": body,
                })
                payload = json.dumps({
                    "upstream": outer.name,
                    "path": self.path,
                }).encode()
                status = 201 if self.command == "POST" else 200
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("X-Upstream", outer.name)
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if self.command != "HEAD":
                    self.wfile.write(payload)

            do_GET = _handle
            do_POST = _handle
            do_PUT = _handle
            do_DELETE = _handle

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


class SCP5GProxyTests(unittest.TestCase):
    def setUp(self):
        self.amf = StubUpstream("amf").__enter__()
        self.addCleanup(self.amf.server.shutdown)
        self.smf = StubUpstream("smf").__enter__()
        self.addCleanup(self.smf.server.shutdown)
        routes = {
            "namf-comm": self.amf.base,
            "nsmf-pdusession": self.smf.base,
            "nnrf-nfm": "http://127.0.0.1:1",
        }
        self.server = scp5g.make_server(
            "127.0.0.1", 0, routes=routes,
            nf_targets={"smf-instance": self.smf.base},
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()
        self.addCleanup(self.server.shutdown)

    def _call(self, method, path, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, body=body, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp, data

    def test_health_is_local(self):
        resp, data = self._call("GET", "/health")
        self.assertEqual(resp.status, 200)
        self.assertEqual(json.loads(data)["service"], "scp5g")

    def test_prefix_routing_forwards_path_query_and_headers(self):
        resp, data = self._call(
            "GET", "/namf-comm/v1/n2-info?foo=bar",
            headers={"3gpp-Sbi-Target-Nf-Service-Name": "COMMUNICATION"},
        )
        self.assertEqual(resp.status, 200)
        self.assertEqual(json.loads(data)["upstream"], "amf")
        self.assertEqual(resp.getheader("X-SCP5G-Route"), "namf-comm")
        seen = self.amf.requests[-1]
        self.assertEqual(seen["path"], "/namf-comm/v1/n2-info?foo=bar")
        self.assertEqual(
            seen["headers"].get("3gpp-Sbi-Target-Nf-Service-Name"), "COMMUNICATION"
        )
        self.assertEqual(self.smf.requests, [])

    def test_post_body_and_status_fidelity(self):
        payload = json.dumps({"supi": "imsi-001010000000191"}).encode()
        resp, data = self._call(
            "POST", "/nsmf-pdusession/v1/sm-contexts",
            body=payload, headers={"Content-Type": "application/json"},
        )
        self.assertEqual(resp.status, 201)
        self.assertEqual(json.loads(data)["upstream"], "smf")
        self.assertEqual(self.smf.requests[-1]["body"], payload)

    def test_target_nf_id_header_overrides_prefix(self):
        resp, _data = self._call(
            "GET", "/namf-comm/v1/anything",
            headers={"3gpp-Sbi-Target-Nf-Id": "smf-instance"},
        )
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.getheader("X-SCP5G-Route"), "nf:smf-instance")
        self.assertEqual(len(self.smf.requests), 1)
        self.assertEqual(self.amf.requests, [])

    def test_unknown_prefix_is_404_problem_json(self):
        resp, data = self._call("GET", "/nunknown/v1/x")
        self.assertEqual(resp.status, 404)
        self.assertEqual(json.loads(data)["status"], 404)

    def test_unreachable_upstream_is_502(self):
        resp, data = self._call("GET", "/nnrf-nfm/v1/nf-instances")
        self.assertEqual(resp.status, 502)
        self.assertEqual(json.loads(data)["status"], 502)


class ResolveTargetTests(unittest.TestCase):
    def test_prefix_and_header_resolution(self):
        routes = {"namf-comm": "http://amf:8001/"}
        targets = {"smf-instance": "http://smf:7777"}
        nrf = None
        base_urls = {}
        prefix_map = {}
        self.assertEqual(
            scp5g.resolve_target("/namf-comm/v1/x?y=1", None, routes, targets, nrf, base_urls, prefix_map),
            ("http://amf:8001", "namf-comm"),
        )
        self.assertEqual(
            scp5g.resolve_target("/namf-comm/v1/x", "smf-instance", routes, targets, nrf, base_urls, prefix_map),
            ("http://smf:7777", "nf:smf-instance"),
        )
        self.assertIsNone(
            scp5g.resolve_target("/nope/v1", "unknown-id", routes, targets, nrf, base_urls, prefix_map)
        )

    def test_target_nf_id_resolves_via_nrf_nf_type_base_url(self):
        routes = {}
        targets = {}
        nrf = scp5g.NRFClient("http://127.0.0.1:1")
        nrf._get = lambda path: {"nfInstanceId": "smf-2", "nfType": "SMF", "nfStatus": "REGISTERED"}
        base_urls = {"SMF": "http://custom-smf:7777"}
        prefix_map = {}
        base, label = scp5g.resolve_target(
            "/anything/v1/x", "smf-2", routes, targets, nrf, base_urls, prefix_map
        )
        self.assertEqual(base, "http://custom-smf:7777")
        self.assertEqual(label, "nf:smf-2(SMF)")

    def test_prefix_routing_via_nrf_discovery(self):
        routes = {}
        targets = {}
        nrf = scp5g.NRFClient("http://127.0.0.1:1")
        nrf.discover = lambda nf_type, service_names=None: ["smf-a", "smf-b"]
        nrf.next_instance = lambda nf_type, service_names=None: "smf-a"
        base_urls = {"SMF": "http://custom-smf:7777"}
        prefix_map = {"nsmf-pdusession": "SMF"}
        base, label = scp5g.resolve_target(
            "/nsmf-pdusession/v1/sm-contexts", None, routes, targets, nrf, base_urls, prefix_map
        )
        self.assertEqual(base, "http://custom-smf:7777")
        self.assertEqual(label, "nrf:SMF:smf-a")

    def test_unroutable_without_nrf(self):
        routes = {}
        targets = {}
        self.assertIsNone(
            scp5g.resolve_target("/nsmf-pdusession/v1/x", None, routes, targets, None, {}, {})
        )


class StubNRF:
    def __init__(self, discovery_map=None, profile_map=None):
        self.discovery_map = discovery_map or {}
        self.profile_map = profile_map or {}

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            outer = None

            def log_message(self, *args):
                pass

            def _do(self):
                if self.path.startswith("/nnrf-disc/v1/nf-instances"):
                    import re
                    m = re.search(r"target-nf-type=([^&]+)", self.path)
                    nf_type = m.group(1) if m else None
                    instances = self.outer.discovery_map.get(nf_type, [])
                    body = json.dumps({
                        "nfInstances": [
                            {"nfInstanceId": i, "nfType": nf_type} for i in instances
                        ],
                        "validityPeriod": 30,
                    }).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path.startswith("/nnrf-nfm/v1/nf-instances/"):
                    nid = self.path.rsplit("/", 1)[-1]
                    if nid in self.outer.profile_map:
                        body = json.dumps(self.outer.profile_map[nid]).encode()
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                    else:
                        self.send_response(404)
                        self.end_headers()
                else:
                    self.send_response(404)
                    self.end_headers()

            do_GET = _do

        Handler.outer = self
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.server.shutdown()
        self.server.server_close()


class NRFDiscoveryProxyTests(unittest.TestCase):
    def setUp(self):
        self.nrf = StubNRF(
            discovery_map={"SMF": ["smf-1", "smf-2"], "AMF": ["amf-1"]},
            profile_map={"smf-2": {"nfInstanceId": "smf-2", "nfType": "SMF"}},
        ).__enter__()
        self.static_amf = StubUpstream("static-amf").__enter__()
        self.upstream = StubUpstream("discovered-smf").__enter__()
        routes = {"namf-comm": self.static_amf.base}
        targets = {}
        base_urls = {"SMF": self.upstream.base}
        prefix_map = dict(scp5g.DEFAULT_PREFIX_TO_NF_TYPE)
        nrf_client = scp5g.NRFClient(self.nrf.base)
        self.server = scp5g.make_server(
            "127.0.0.1", 0,
            routes=routes,
            nf_targets=targets,
            nrf_client=nrf_client,
            nf_base_urls=base_urls,
            prefix_to_nf_type=prefix_map,
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.server.shutdown)

    def _call(self, method, path, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp, data

    def test_unknown_prefix_uses_nrf_discovery(self):
        resp, data = self._call("GET", "/nsmf-pdusession/v1/sm-contexts")
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.getheader("X-SCP5G-Route"), "nrf:SMF:smf-1")
        self.assertEqual(json.loads(data)["upstream"], "discovered-smf")

    def test_target_nf_id_uses_nrf_profile(self):
        resp, data = self._call(
            "GET", "/any/v1/x",
            headers={"3gpp-Sbi-Target-Nf-Id": "smf-2"},
        )
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.getheader("X-SCP5G-Route"), "nf:smf-2(SMF)")
        self.assertEqual(json.loads(data)["upstream"], "discovered-smf")

    def test_static_prefix_still_wins_over_nrf(self):
        resp, data = self._call("GET", "/namf-comm/v1/x")
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.getheader("X-SCP5G-Route"), "namf-comm")
        self.assertEqual(json.loads(data)["upstream"], "static-amf")


class WeightedSelectionTests(unittest.TestCase):
    def _client(self, profiles):
        client = scp5g.NRFClient("http://127.0.0.1:1")
        client._discover_profiles = (
            lambda nf_type, service_names=None: list(profiles)
        )
        return client

    def test_lower_priority_value_always_wins(self):
        client = self._client([
            {"nfInstanceId": "a", "nfPriority": 10, "nfCapacity": 1},
            {"nfInstanceId": "b", "nfPriority": 20, "nfCapacity": 1000},
        ])
        picks = {client.next_instance("SMF") for _ in range(10)}
        self.assertEqual(picks, {"a"})

    def test_weighted_by_capacity_within_tier(self):
        client = self._client([
            {"nfInstanceId": "a", "nfPriority": 10, "nfCapacity": 100},
            {"nfInstanceId": "b", "nfPriority": 10, "nfCapacity": 50},
        ])
        picks = [client.next_instance("SMF") for _ in range(30)]
        self.assertEqual(picks.count("a"), 20)
        self.assertEqual(picks.count("b"), 10)

    def test_missing_capacity_priority_defaults_to_equal_share(self):
        client = self._client([
            {"nfInstanceId": "a"},
            {"nfInstanceId": "b"},
        ])
        picks = [client.next_instance("SMF") for _ in range(20)]
        self.assertEqual(picks.count("a"), 10)
        self.assertEqual(picks.count("b"), 10)

    def test_outlier_ejection_and_recovery(self):
        client = self._client([
            {"nfInstanceId": "a", "nfPriority": 10, "nfCapacity": 100},
            {"nfInstanceId": "b", "nfPriority": 10, "nfCapacity": 100},
        ])
        for _ in range(3):
            client.record_outcome("a", False)
        self.assertEqual(client.ejected_instances(), ["a"])
        self.assertEqual(
            {client.next_instance("SMF") for _ in range(4)}, {"b"}
        )
        client._ejected_until["a"] = time.time() - 1
        self.assertEqual(client.ejected_instances(), [])
        client.record_outcome("a", True)
        self.assertIn(client.next_instance("SMF"), {"a", "b"})

    def test_success_resets_consecutive_failures(self):
        client = self._client([{"nfInstanceId": "a"}])
        client.record_outcome("a", False)
        client.record_outcome("a", False)
        client.record_outcome("a", True)
        client.record_outcome("a", False)
        client.record_outcome("a", False)
        self.assertEqual(client.ejected_instances(), [])


class ObservabilityTests(unittest.TestCase):
    def setUp(self):
        self.upstream = StubUpstream("amf").__enter__()
        self.addCleanup(self.upstream.server.shutdown)
        self.server = scp5g.make_server(
            "127.0.0.1", 0,
            routes={"namf-comm": self.upstream.base},
            nf_targets={},
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()
        self.addCleanup(self.server.shutdown)

    def _call(self, method, path, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp, data

    def test_trace_id_propagated_and_echoed(self):
        resp, _data = self._call(
            "GET", "/namf-comm/v1/x", headers={"X-Trace-Id": "trace-123"}
        )
        self.assertEqual(resp.status, 200)
        self.assertEqual(resp.getheader("X-Trace-Id"), "trace-123")
        seen = {k.lower(): v for k, v in self.upstream.requests[-1]["headers"].items()}
        self.assertEqual(seen.get("x-trace-id"), "trace-123")

    def test_trace_id_generated_when_absent(self):
        resp, _data = self._call("GET", "/namf-comm/v1/x")
        self.assertEqual(resp.status, 200)
        trace = resp.getheader("X-Trace-Id")
        self.assertTrue(trace)
        self.assertEqual(len(trace), 32)

    def test_metrics_and_status_endpoints(self):
        self._call("GET", "/namf-comm/v1/x")
        self._call("GET", "/namf-comm/v1/y")
        resp, data = self._call("GET", "/metrics")
        self.assertEqual(resp.status, 200)
        text = data.decode()
        self.assertIn(
            'scp5g_requests_total{route="namf-comm",status="200"} 2', text
        )
        self.assertIn("scp5g_nrf_discovery_requests_total", text)
        resp, data = self._call("GET", "/status")
        self.assertEqual(resp.status, 200)
        payload = json.loads(data)
        self.assertEqual(payload["service"], "scp5g")
        self.assertIn("namf-comm", payload["routes"])
        self.assertIsNone(payload["nrf"])
        self.assertEqual(payload["oauth2"], {"enabled": False})


def _mint_jwt(claims, secret="test-secret", alg="HS256"):
    def enc(obj):
        raw = json.dumps(obj, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    header = {"alg": alg, "typ": "JWT"}
    signing_input = f"{enc(header)}.{enc(claims)}"
    if alg == "HS256":
        sig = hmac.new(
            secret.encode(), signing_input.encode(), hashlib.sha256
        ).digest()
    else:
        sig = b""
    return signing_input + "." + base64.urlsafe_b64encode(sig).rstrip(b"=").decode()


def _valid_claims(**overrides):
    claims = {
        "sub": "smf-instance-1",
        "iss": "custom-nrf",
        "aud": "AMF",
        "exp": int(time.time()) + 300,
    }
    claims.update(overrides)
    return claims


class OAuth2ValidatorTests(unittest.TestCase):
    def setUp(self):
        self.validator = scp5g.OAuth2Validator(
            "test-secret", audience="AMF", issuer="custom-nrf"
        )

    def test_valid_token_returns_claims(self):
        token = _mint_jwt(_valid_claims())
        claims = self.validator.validate(f"Bearer {token}")
        self.assertEqual(claims["sub"], "smf-instance-1")

    def test_missing_and_malformed_rejected(self):
        for header in (None, "", "Basic abc", "Bearer only.two"):
            with self.assertRaises(scp5g.AuthError):
                self.validator.validate(header)

    def test_expired_and_bad_signature_rejected(self):
        expired = _mint_jwt(_valid_claims(exp=int(time.time()) - 10))
        with self.assertRaises(scp5g.AuthError):
            self.validator.validate(f"Bearer {expired}")
        forged = _mint_jwt(_valid_claims(), secret="wrong-secret")
        with self.assertRaises(scp5g.AuthError):
            self.validator.validate(f"Bearer {forged}")

    def test_alg_none_rejected(self):
        token = _mint_jwt(_valid_claims(), alg="none")
        with self.assertRaises(scp5g.AuthError):
            self.validator.validate(f"Bearer {token}")

    def test_audience_and_issuer_mismatch_rejected(self):
        wrong_aud = _mint_jwt(_valid_claims(aud="SMF"))
        with self.assertRaises(scp5g.AuthError):
            self.validator.validate(f"Bearer {wrong_aud}")
        wrong_iss = _mint_jwt(_valid_claims(iss="evil-nrf"))
        with self.assertRaises(scp5g.AuthError):
            self.validator.validate(f"Bearer {wrong_iss}")

    def test_unconfigured_validator_fails_closed(self):
        validator = scp5g.OAuth2Validator(None)
        self.assertFalse(validator.configured)
        with self.assertRaises(scp5g.AuthError):
            validator.validate(f"Bearer {_mint_jwt(_valid_claims())}")

    def test_loader_disabled_by_default_and_fail_closed_when_enabled(self):
        self.assertIsNone(scp5g.load_oauth2_validator({}))
        validator = scp5g.load_oauth2_validator(
            {"SCP5G_OAUTH2_ENABLED": "true"}
        )
        self.assertIsNotNone(validator)
        self.assertFalse(validator.configured)
        validator = scp5g.load_oauth2_validator({
            "SCP5G_OAUTH2_ENABLED": "true",
            "SCP5G_OAUTH2_HMAC_SECRET": "test-secret",
            "SCP5G_OAUTH2_AUDIENCE": "AMF",
        })
        self.assertTrue(validator.configured)
        self.assertEqual(validator.audience, "AMF")


class OAuth2ProxyTests(unittest.TestCase):
    def setUp(self):
        self.upstream = StubUpstream("amf").__enter__()
        self.addCleanup(self.upstream.server.shutdown)
        self.validator = scp5g.OAuth2Validator(
            "test-secret", audience="AMF", issuer="custom-nrf"
        )
        self.server = scp5g.make_server(
            "127.0.0.1", 0,
            routes={"namf-comm": self.upstream.base},
            nf_targets={},
            oauth2_validator=self.validator,
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()
        self.addCleanup(self.server.shutdown)

    def _call(self, method, path, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp, data

    def test_no_token_401_and_upstream_not_called(self):
        resp, data = self._call("GET", "/namf-comm/v1/x")
        self.assertEqual(resp.status, 401)
        self.assertIn("Bearer", resp.getheader("WWW-Authenticate") or "")
        self.assertEqual(json.loads(data)["status"], 401)
        self.assertEqual(self.upstream.requests, [])

    def test_valid_token_proxied_and_consumer_forwarded(self):
        token = _mint_jwt(_valid_claims())
        resp, _data = self._call(
            "GET", "/namf-comm/v1/x",
            headers={"Authorization": f"Bearer {token}"},
        )
        self.assertEqual(resp.status, 200)
        seen = {
            k.lower(): v
            for k, v in self.upstream.requests[-1]["headers"].items()
        }
        self.assertEqual(seen.get("x-consumer-nf-id"), "smf-instance-1")
        self.assertEqual(seen.get("authorization"), f"Bearer {token}")

    def test_health_and_status_stay_open_when_auth_enabled(self):
        resp, _data = self._call("GET", "/health")
        self.assertEqual(resp.status, 200)
        resp, data = self._call("GET", "/status")
        self.assertEqual(resp.status, 200)
        payload = json.loads(data)
        self.assertTrue(payload["oauth2"]["enabled"])
        self.assertTrue(payload["oauth2"]["configured"])


class StickySelectionTests(unittest.TestCase):
    def _client(self, profiles):
        client = scp5g.NRFClient("http://127.0.0.1:1")
        client._discover_profiles = (
            lambda nf_type, service_names=None: list(profiles)
        )
        return client

    def _profiles(self):
        return [
            {"nfInstanceId": "a", "nfPriority": 10, "nfCapacity": 100},
            {"nfInstanceId": "b", "nfPriority": 10, "nfCapacity": 100},
            {"nfInstanceId": "c", "nfPriority": 10, "nfCapacity": 100},
        ]

    def test_same_sticky_key_always_same_instance(self):
        client = self._client(self._profiles())
        picks = {
            client.next_instance("SMF", sticky_key="001010000000191")
            for _ in range(20)
        }
        self.assertEqual(len(picks), 1)

    def test_sticky_keys_distribute_across_instances(self):
        client = self._client(self._profiles())
        picks = {
            client.next_instance("SMF", sticky_key=f"0010100000002{i:02d}")
            for i in range(20)
        }
        self.assertGreaterEqual(len(picks), 2)

    def test_sticky_skips_ejected_instance(self):
        client = self._client(self._profiles()[:2])
        for _ in range(3):
            client.record_outcome("a", False)
        picks = {
            client.next_instance("SMF", sticky_key=f"key-{i}")
            for i in range(10)
        }
        self.assertEqual(picks, {"b"})


class _FakeNRF:
    def __init__(self):
        self.seen_sticky_key = None
        self.ejected = []

    def next_instance(self, nf_type, service_names=None, sticky_key=None):
        self.seen_sticky_key = sticky_key
        return "smf-1"

    def read_profile(self, nf_instance_id):
        return {"nfInstanceId": nf_instance_id, "nfType": "SMF"}

    def ejected_instances(self):
        return list(self.ejected)


class TenantStickyResolveTests(unittest.TestCase):
    def test_binding_pin_wins_over_static_route(self):
        resolved = scp5g.resolve_target_full(
            "/namf-comm/v1/x", None,
            {"namf-comm": "http://static-amf"},
            {"amf-9": "http://amf9"},
            None, {}, {"namf-comm": "AMF"},
            binding_id="amf-9",
        )
        self.assertEqual(resolved, ("http://amf9", "binding:amf-9", "amf-9"))

    def test_unknown_binding_falls_back_to_static(self):
        resolved = scp5g.resolve_target_full(
            "/namf-comm/v1/x", None,
            {"namf-comm": "http://static-amf"},
            {},
            None, {}, {"namf-comm": "AMF"},
            binding_id="nope",
        )
        self.assertEqual(
            resolved, ("http://static-amf", "namf-comm", None)
        )

    def test_tenant_base_wins_over_static_without_nrf(self):
        resolved = scp5g.resolve_target_full(
            "/namf-comm/v1/x", None,
            {"namf-comm": "http://static-amf"},
            {},
            None, {"AMF": "http://global-amf"}, {"namf-comm": "AMF"},
            tenant_id="t1",
            tenant_base_urls={"t1": {"AMF": "http://tenant-amf"}},
        )
        self.assertEqual(
            resolved,
            ("http://tenant-amf", "tenant:t1:AMF", None),
        )

    def test_tenant_base_wins_with_discovered_instance(self):
        resolved = scp5g.resolve_target_full(
            "/nsmf-pdusession/v1/x", None,
            {},
            {},
            _FakeNRF(), {"SMF": "http://global-smf"},
            {"nsmf-pdusession": "SMF"},
            tenant_id="t1",
            tenant_base_urls={"t1": {"SMF": "http://tenant-smf"}},
        )
        self.assertEqual(
            resolved,
            ("http://tenant-smf", "tenant:t1:SMF:smf-1", "smf-1"),
        )

    def test_discovery_first_beats_static_and_passes_sticky_key(self):
        nrf = _FakeNRF()
        resolved = scp5g.resolve_target_full(
            "/nsmf-pdusession/v1/sm-contexts/imsi-001010000000191/x", None,
            {"nsmf-pdusession": "http://static-smf"},
            {},
            nrf, {"SMF": "http://global-smf"},
            {"nsmf-pdusession": "SMF"},
            sticky_key="001010000000191",
            discovery_first={"nsmf-pdusession"},
        )
        self.assertEqual(nrf.seen_sticky_key, "001010000000191")
        self.assertEqual(
            resolved,
            ("http://global-smf", "nrf:SMF:smf-1", "smf-1"),
        )

    def test_handler_tenant_and_sticky_key_derivation(self):
        handler = scp5g.SCP5GHandler.__new__(scp5g.SCP5GHandler)
        handler.headers = {
            "X-Plmn": "00101",
            "X-S-Nssai": "1-010203",
        }
        handler.path = "/nudm-sdm/v1/imsi-001010000000191/subscription-data"
        self.assertEqual(handler._tenant_id(), "00101:1-010203")
        self.assertEqual(handler._sticky_key(), "001010000000191")
        handler.headers = {"X-Tenant-Id": "t9", "X-Sticky-Key": "explicit"}
        self.assertEqual(handler._tenant_id(), "t9")
        self.assertEqual(handler._sticky_key(), "explicit")


class BindingProxyTests(unittest.TestCase):
    def setUp(self):
        self.nrf = StubNRF(
            discovery_map={"SMF": ["smf-1", "smf-2"]},
        ).__enter__()
        self.static_amf = StubUpstream("static-amf").__enter__()
        self.upstream = StubUpstream("discovered-smf").__enter__()
        self.server = scp5g.make_server(
            "127.0.0.1", 0,
            routes={"namf-comm": self.static_amf.base},
            nf_targets={"smf-2": self.upstream.base},
            nrf_client=scp5g.NRFClient(self.nrf.base),
            nf_base_urls={"SMF": self.upstream.base},
            prefix_to_nf_type=dict(scp5g.DEFAULT_PREFIX_TO_NF_TYPE),
            discovery_first={"nsmf-pdusession"},
            tenant_base_urls={"t1": {"SMF": self.upstream.base}},
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()
        self.addCleanup(self.server.shutdown)

    def _call(self, method, path, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, headers=headers or {})
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp, data

    def test_discovery_first_returns_binding_and_pin_reuses_it(self):
        path = "/nsmf-pdusession/v1/sm-contexts/imsi-001010000000191/x"
        resp, data = self._call("GET", path)
        self.assertEqual(resp.status, 200)
        route = resp.getheader("X-SCP5G-Route") or ""
        self.assertTrue(route.startswith("nrf:SMF:"), route)
        binding = resp.getheader("3gpp-Sbi-Binding")
        self.assertIn(binding, {"smf-1", "smf-2"})
        self.assertEqual(json.loads(data)["upstream"], "discovered-smf")
        resp, data = self._call(
            "GET", path, headers={"3gpp-Sbi-Binding": binding}
        )
        self.assertEqual(resp.status, 200)
        label = resp.getheader("X-SCP5G-Route") or ""
        self.assertTrue(label.startswith(f"binding:{binding}"), label)
        self.assertEqual(
            resp.getheader("3gpp-Sbi-Binding"), binding
        )


try:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    _TLS_CRYPTO = True
except ImportError:  # pragma: no cover - slim test envs without cryptography
    _TLS_CRYPTO = False


def _make_tls_material(directory):
    """Throwaway CA + server + client certs for TLS listener tests."""
    directory = Path(directory)
    now = datetime.now(timezone.utc)

    def _name(cn):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])

    def _key():
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def _write_pair(stem, key, cert):
        (directory / f"{stem}-key.pem").write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        (directory / f"{stem}-cert.pem").write_bytes(
            cert.public_bytes(serialization.Encoding.PEM)
        )

    def _key_usage(key_cert_sign=False, crl_sign=False):
        return x509.KeyUsage(
            digital_signature=True,
            content_commitment=False,
            key_encipherment=True,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=key_cert_sign,
            crl_sign=crl_sign,
            encipher_only=False,
            decipher_only=False,
        )

    ca_name = _name("scp5g-test-ca")
    ca_key = _key()
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
        .add_extension(_key_usage(key_cert_sign=True, crl_sign=True), True)
        .sign(ca_key, hashes.SHA256())
    )
    (directory / "ca-cert.pem").write_bytes(
        ca_cert.public_bytes(serialization.Encoding.PEM)
    )

    def _leaf(cn, eku_oid, san=False):
        key = _key()
        builder = (
            x509.CertificateBuilder()
            .subject_name(_name(cn))
            .issuer_name(ca_name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
            .add_extension(_key_usage(), True)
            .add_extension(x509.ExtendedKeyUsage([eku_oid]), False)
        )
        if san:
            builder = builder.add_extension(
                x509.SubjectAlternativeName([
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.IPv4Address("127.0.0.1")),
                ]),
                False,
            )
        return key, builder.sign(ca_key, hashes.SHA256())

    server_key, server_cert = _leaf(
        "scp5g-test-server", ExtendedKeyUsageOID.SERVER_AUTH, san=True
    )
    _write_pair("server", server_key, server_cert)
    client_key, client_cert = _leaf(
        "scp5g-test-client", ExtendedKeyUsageOID.CLIENT_AUTH
    )
    _write_pair("client", client_key, client_cert)
    return {
        "ca": str(directory / "ca-cert.pem"),
        "server_cert": str(directory / "server-cert.pem"),
        "server_key": str(directory / "server-key.pem"),
        "client_cert": str(directory / "client-cert.pem"),
        "client_key": str(directory / "client-key.pem"),
    }


def _tls_env(material, with_ca=False):
    env = {
        "SCP5G_TLS_ENABLED": "true",
        "SCP5G_TLS_CERT": material["server_cert"],
        "SCP5G_TLS_KEY": material["server_key"],
    }
    if with_ca:
        env["SCP5G_TLS_CA"] = material["ca"]
    return env


def _client_tls_ctx(cert=None, key=None):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    if cert:
        ctx.load_cert_chain(certfile=cert, keyfile=key)
    return ctx


@unittest.skipUnless(_TLS_CRYPTO, "cryptography not available")
class TlsContextLoaderTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.material = _make_tls_material(cls._tmp.name)

    def test_disabled_by_default(self):
        self.assertIsNone(scp5g.load_tls_context({}))
        self.assertIsNone(
            scp5g.load_tls_context({"SCP5G_TLS_ENABLED": "false"})
        )

    def test_enabled_without_cert_key_fails_fast(self):
        with self.assertRaises(ValueError):
            scp5g.load_tls_context({"SCP5G_TLS_ENABLED": "true"})

    def test_plain_tls_without_ca(self):
        ctx = scp5g.load_tls_context(_tls_env(self.material))
        self.assertIsNotNone(ctx)
        self.assertEqual(ctx.verify_mode, ssl.CERT_NONE)

    def test_mtls_with_ca_requires_client_certs(self):
        ctx = scp5g.load_tls_context(_tls_env(self.material, with_ca=True))
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)

    def test_upstream_context_unset_by_default(self):
        self.assertIsNone(scp5g.load_upstream_tls_context({}))


@unittest.skipUnless(_TLS_CRYPTO, "cryptography not available")
class TlsProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls._tmp.cleanup)
        cls.material = _make_tls_material(cls._tmp.name)

    def _start(self, with_ca=False):
        upstream = StubUpstream("tls-upstream").__enter__()
        self.addCleanup(upstream.server.shutdown)
        ctx = scp5g.load_tls_context(
            _tls_env(self.material, with_ca=with_ca)
        )
        server = scp5g.make_server(
            "127.0.0.1", 0,
            routes={"namf-comm": upstream.base},
            nf_targets={},
            tls_context=ctx,
        )
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.shutdown)
        return upstream, server.server_address[1]

    def _https_get(self, port, path, ctx):
        conn = http.client.HTTPSConnection(
            "127.0.0.1", port, timeout=5, context=ctx
        )
        conn.request("GET", path)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp, data

    def test_plain_tls_health_and_proxy(self):
        _upstream, port = self._start(with_ca=False)
        resp, _data = self._https_get(port, "/health", _client_tls_ctx())
        self.assertEqual(resp.status, 200)
        resp, data = self._https_get(
            port, "/namf-comm/v1/x", _client_tls_ctx()
        )
        self.assertEqual(resp.status, 200)
        self.assertEqual(json.loads(data)["upstream"], "tls-upstream")

    def test_mtls_rejects_no_client_cert_and_accepts_client_cert(self):
        _upstream, port = self._start(with_ca=True)
        with self.assertRaises((ssl.SSLError, OSError)):
            self._https_get(port, "/health", _client_tls_ctx())
        ctx = _client_tls_ctx(
            self.material["client_cert"], self.material["client_key"]
        )
        resp, _data = self._https_get(port, "/health", ctx)
        self.assertEqual(resp.status, 200)


class AusfViaScpTests(unittest.TestCase):
    """Slice 6: AUSF->UDM calls routed via SCP (AUSF_UDM_ADDR=scp5g)."""

    def setUp(self):
        self.udm = StubUpstream("udm").__enter__()
        self.addCleanup(self.udm.server.shutdown)
        self.server = scp5g.make_server(
            "127.0.0.1", 0,
            routes={
                "nudm-ueau": self.udm.base,
                "nudm-ueid": self.udm.base,
            },
            nf_targets={},
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()
        self.addCleanup(self.server.shutdown)

    def _call(self, method, path, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(method, path, body=body)
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        return resp, data

    def test_generate_auth_data_shape_routes_to_udm(self):
        payload = json.dumps(
            {"supportedFeatures": "aabbcc", "servingNetworkName": "nw"}
        )
        path = (
            "/nudm-ueau/v1/imsi-001010000000191"
            "/security-information/generate-auth-data"
        )
        resp, data = self._call("POST", path, body=payload)
        self.assertEqual(resp.status, 201)
        self.assertEqual(resp.getheader("X-SCP5G-Route"), "nudm-ueau")
        self.assertEqual(json.loads(data)["upstream"], "udm")
        seen = self.udm.requests[-1]
        self.assertEqual(seen["method"], "POST")
        self.assertEqual(seen["path"], path)
        self.assertEqual(
            json.loads(seen["body"].decode()), json.loads(payload)
        )

    def test_suci_deconceal_shape_routes_to_udm(self):
        payload = json.dumps({"suci": "suci-0-001-01-0000-0-0-abc"})
        resp, data = self._call(
            "POST", "/nudm-ueid/v1/deconceal", body=payload
        )
        self.assertEqual(resp.status, 201)
        self.assertEqual(resp.getheader("X-SCP5G-Route"), "nudm-ueid")
        self.assertEqual(json.loads(data)["upstream"], "udm")

    def test_default_routes_cover_all_in_tree_prefixes(self):
        self.assertEqual(
            scp5g.DEFAULT_ROUTES["nudm-ueid"], "http://custom-udm:8080"
        )
        self.assertEqual(
            scp5g.DEFAULT_ROUTES["namf-loc"], "http://custom-amf:8001"
        )
        self.assertEqual(
            scp5g.DEFAULT_PREFIX_TO_NF_TYPE["nudm-ueid"], "UDM"
        )
        self.assertEqual(
            scp5g.DEFAULT_PREFIX_TO_NF_TYPE["namf-loc"], "AMF"
        )
        self.assertEqual(
            scp5g.DEFAULT_ROUTES["npcf-smpolicycontrol"],
            "http://custom-pcf:7777",
        )
        self.assertEqual(
            scp5g.DEFAULT_PREFIX_TO_NF_TYPE["npcf-smpolicycontrol"], "PCF"
        )
        # SMF startup seed of static-IP reservations (Problem 39):
        # GET /subscribers/static-ips via an SCP-addressed SMF.
        self.assertEqual(
            scp5g.DEFAULT_ROUTES["subscribers"], "http://custom-udm:8080"
        )
        self.assertEqual(
            scp5g.DEFAULT_PREFIX_TO_NF_TYPE["subscribers"], "UDM"
        )


class KeepAliveDesyncTests(unittest.TestCase):
    """Problem 34: early responses must drain the request body.

    Regression: an unrouted POST (404) answered without reading
    its body left the JSON body to be parsed as the next request
    line on the keep-alive connection ('Bad request version').
    """

    def setUp(self):
        self.upstream = StubUpstream("amf").__enter__()
        self.addCleanup(self.upstream.server.shutdown)
        self.server = scp5g.make_server(
            "127.0.0.1", 0,
            routes={"namf-comm": self.upstream.base},
            nf_targets={},
        )
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(
            target=self.server.serve_forever, daemon=True
        )
        self.thread.start()
        self.addCleanup(self.server.shutdown)

    def test_unrouted_post_body_does_not_desync_next_request(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        conn.request(
            "POST", "/unknown-sbi/v1/x",
            body=json.dumps({"supi": "imsi-001010000000191"}),
            headers={"Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        resp.read()
        self.assertEqual(resp.status, 404)
        conn.request("GET", "/namf-comm/v1/x")
        resp = conn.getresponse()
        data = resp.read()
        conn.close()
        self.assertEqual(resp.status, 200)
        self.assertEqual(json.loads(data)["upstream"], "amf")

    def test_auth_rejection_body_does_not_desync_next_request(self):
        validator = scp5g.OAuth2Validator("test-secret")
        server = scp5g.make_server(
            "127.0.0.1", 0,
            routes={"namf-comm": self.upstream.base},
            nf_targets={},
            oauth2_validator=validator,
        )
        port = server.server_address[1]
        thread = threading.Thread(
            target=server.serve_forever, daemon=True
        )
        thread.start()
        self.addCleanup(server.shutdown)
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        conn.request(
            "POST", "/namf-comm/v1/x",
            body=json.dumps({"secret": "do-not-leak-into-next-parse"}),
            headers={"Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        resp.read()
        self.assertEqual(resp.status, 401)
        conn.request("GET", "/health")
        resp = conn.getresponse()
        resp.read()
        conn.close()
        self.assertEqual(resp.status, 200)


if __name__ == "__main__":
    unittest.main()
