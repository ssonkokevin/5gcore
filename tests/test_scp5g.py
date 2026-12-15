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
import json
import sys
import threading
import time
import unittest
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


if __name__ == "__main__":
    unittest.main()
