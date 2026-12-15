"""s3c-CHF tests: Nchf Create/Update/Release, grant, bypass, observability.

    python -m unittest tests.test_chf
"""

import json
import sys
import threading
import unittest
from http.server import HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from chf.src.chf_server import (  # noqa: E402
    CHFHandler,
    ChargingSession,
    CGRateSClient,
    CONFIG,
    SESSIONS,
    SESSIONS_LOCK,
    next_charging_id,
)


def make_manager():
    from chf.src.chf_server import CONFIG as cfg
    return cfg


class SessionModelTests(unittest.TestCase):
    def test_charging_id_unique_per_node(self):
        ids = {next_charging_id() for _ in range(100)}
        self.assertEqual(len(ids), 100)
        self.assertTrue(all((i >> 24) == CONFIG["node_id"] & 0xFF for i in ids))

    def test_session_rating_group_resolution(self):
        session = ChargingSession("ref-1", {
            "subscriberIdentifier": "imsi-001010000000191",
            "pDUSessionChargingInformation": {
                "pduSessionInformation": {"dnnId": "internet", "pduSessionID": 1}
            },
        })
        self.assertEqual(session.rating_group, CONFIG["rating_groups"]["internet"])
        self.assertEqual(session.supi, "imsi-001010000000191")

    def test_session_unknown_dnn_uses_default_rating_group(self):
        session = ChargingSession("ref-2", {
            "subscriberIdentifier": "imsi-001010000000192",
            "pDUSessionChargingInformation": {
                "pduSessionInformation": {"dnnId": "unknown-apn", "pduSessionID": 1}
            },
        })
        self.assertEqual(session.rating_group, CONFIG["default_rating_group"])


class CGRateSBypassTests(unittest.TestCase):
    def test_bypass_returns_fixed_grant(self):
        cg = CGRateSClient({"cgrates_enabled": False, "bypass_grant": 86400,
                            "cgrates_url": "x", "cgrates_timeout": 1000,
                            "cgrates_tenant": "t"})
        self.assertEqual(cg.initiate("r", "s", "d", 1), 86400)
        self.assertEqual(cg.update("r", 100), 86400)
        self.assertTrue(cg.terminate("r"))
        self.assertFalse(cg.health()["reachable"])


class AdminHandlerTests(unittest.TestCase):
    """Real HTTP on an ephemeral port."""

    @classmethod
    def setUpClass(cls):
        SESSIONS.clear()
        cls.server = HTTPServer(("127.0.0.1", 0), CHFHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        SESSIONS.clear()

    def _post(self, path, body):
        import urllib.request, urllib.error
        data = json.dumps(body).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}",
                                     data=data, method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                raw = r.read().decode()
                return r.status, (json.loads(raw) if raw.strip() else {})
        except urllib.error.HTTPError as e:
            raw = e.read().decode()
            return e.code, (json.loads(raw) if raw.strip() else {})

    def _create(self):
        code, body = self._post("/nchf-convergedcharging/v3/chargingdata", {
            "nfConsumerIdentification": {"supi": "imsi-001010000000191"},
            "invocationTimeStamp": "2026-01-01T00:00:00Z",
            "invocationSequenceNumber": 1,
            "notifyUri": "http://smf:7777/notify",
            "pDUSessionChargingInformation": {
                "pduSessionInformation": {
                    "dnnId": "internet", "pduSessionID": 1,
                    "sNSSAI": {"sst": 1, "sd": "010203"},
                }
            },
        })
        self.assertEqual(code, 201)
        self.assertIn("chargingDataRef", body)
        return body["chargingDataRef"]

    def test_create_initial_returns_201_and_grant(self):
        ref = self._create()
        self.assertEqual(len(SESSIONS), 1)
        session = SESSIONS[ref]
        self.assertEqual(session.granted_volume_bytes, CONFIG["bypass_grant"])
        self.assertEqual(session.rating_group, CONFIG["rating_groups"]["internet"])

    def test_update_increments_sequence(self):
        ref = self._create()
        code, body = self._post(f"/nchf-convergedcharging/v3/chargingdata/{ref}/update", {
            "nfConsumerIdentification": {"supi": "imsi-001010000000191"},
            "invocationTimeStamp": "2026-01-01T00:00:01Z",
            "invocationSequenceNumber": 2,
            "multipleUnitUsage": [{
                "usedUnitContainer": [{"totalVolume": {"totalVolume": 500}}],
            }],
        })
        self.assertEqual(code, 200)
        self.assertEqual(body["invocationSequenceNumber"], 2)
        self.assertEqual(len(SESSIONS), 1)

    def test_release_returns_204_and_clears_session(self):
        ref = self._create()
        code, body = self._post(f"/nchf-convergedcharging/v3/chargingdata/{ref}/release", {
            "nfConsumerIdentification": {"supi": "imsi-001010000000191"},
            "invocationTimeStamp": "2026-01-01T00:00:02Z",
            "invocationSequenceNumber": 3,
            "multipleUnitUsage": [],
        })
        self.assertEqual(code, 204)
        self.assertEqual(len(SESSIONS), 0)

    def test_release_unknown_session_returns_404(self):
        code, body = self._post("/nchf-convergedcharging/v3/chargingdata/nope/release", {
            "nfConsumerIdentification": {"supi": "imsi-001010000000191"},
            "invocationTimeStamp": "2026-01-01T00:00:00Z",
            "invocationSequenceNumber": 1,
        })
        self.assertEqual(code, 404)
        self.assertEqual(body["cause"], "SESSION_NOT_FOUND")

    def test_missing_mandatory_ie_returns_400(self):
        code, body = self._post("/nchf-convergedcharging/v3/chargingdata", {
            "invocationTimeStamp": "2026-01-01T00:00:00Z",
        })
        self.assertEqual(code, 400)
        self.assertEqual(body["cause"], "MANDATORY_IE_MISSING")

    def test_health_endpoint(self):
        import urllib.request
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/health", timeout=5) as r:
            body = json.loads(r.read().decode())
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["service"], "s3c-chf")
        self.assertIn("cgrates", body)

    def test_status_and_metrics_endpoints(self):
        import urllib.request
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/status", timeout=5) as r:
            body = json.loads(r.read().decode())
        self.assertEqual(body["service"], "s3c-chf")
        self.assertIn("sessionCount", body)
        self.assertIn("config", body)

        req = urllib.request.Request(f"http://127.0.0.1:{self.port}/metrics")
        with urllib.request.urlopen(req, timeout=5) as r:
            text = r.read().decode()
        self.assertIn("s3c_chf_sessions_active", text)


class NchfClientTests(unittest.TestCase):
    """NchfClient: create/update/release against a fake HTTP server."""

    class FakeCHF:
        def __init__(self):
            self.sessions = {}

        def __call__(self, environ, start_response):
            import json as _json
            path = environ["PATH_INFO"]
            method = environ["REQUEST_METHOD"]
            length = int(environ.get("CONTENT_LENGTH", 0) or 0)
            raw = environ["wsgi.input"].read(length) if length else b""
            body = _json.loads(raw.decode()) if raw.strip() else {}
            if path.endswith("/chargingdata") and method == "POST":
                ref = f"ch-{_json.dumps(body).encode().hex()[:8]}"
                self.sessions[ref] = {
                    "supi": body.get("subscriberIdentifier"),
                    "dnn": body.get("pDUSessionChargingInformation", {}).get(
                        "pduSessionInformation", {}
                    ).get("dnnId"),
                    "vol": 0,
                }
                start_response("201 Created", [("Content-Type", "application/json")])
                return [_json.dumps({
                    "chargingDataRef": ref,
                    "invocationSequenceNumber": 1,
                    "multipleUnitInformation": [{
                        "resultCode": "SUCCESS",
                        "grantedUnit": {
                            "totalVolume": 86400,
                            "time": 3600,
                        },
                        "ratingGroup": 10,
                    }],
                    "triggers": [
                        {"triggerType": "QUOTA_THRESHOLD", "triggerValue": 43200,
                         "reportMode": "IMMEDIATE_REPORT"},
                        {"triggerType": "TIME_LIMIT", "triggerValue": 3600,
                         "reportMode": "DEFERRED_REPORT"},
                    ],
                }).encode()]
            if path.endswith("/update") and method == "POST":
                ref = path.split("/")[-2]
                start_response("200 OK", [("Content-Type", "application/json")])
                return [_json.dumps({
                    "invocationSequenceNumber": 2,
                    "multipleUnitInformation": [{
                        "resultCode": "SUCCESS",
                        "grantedUnit": {
                            "totalVolume": 86400,
                            "time": 3600,
                        },
                        "ratingGroup": 10,
                    }],
                }).encode()]
            if path.endswith("/release") and method == "POST":
                start_response("204 No Content", [])
                return [b""]
            start_response("404 Not Found", [])
            return [b""]

    @classmethod
    def setUpClass(cls):
        from wsgiref.simple_server import make_server
        cls.app = cls.FakeCHF()
        cls.server = make_server("127.0.0.1", 0, cls.app)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_create_returns_ref_and_grant(self):
        from smf.src.smf_server import NchfClient
        client = NchfClient("127.0.0.1", self.port)
        result = client.create(
            supi="imsi-001010000000191",
            dnn="internet",
            pdu_session_id=1,
            s_nssai={"sst": 1, "sd": "010203"},
            notify_uri="http://smf:7777/notify",
            charging_characteristics="1",
        )
        self.assertIsNotNone(result)
        self.assertTrue(result["charging_data_ref"].startswith("ch-"))
        self.assertEqual(result["granted_volume_bytes"], 86400)
        self.assertEqual(result["granted_time_sec"], 3600)
        self.assertEqual(result["rating_group"], 10)

    def test_update_returns_new_grant(self):
        from smf.src.smf_server import NchfClient
        client = NchfClient("127.0.0.1", self.port)
        result = client.create(
            supi="imsi-001010000000191", dnn="internet", pdu_session_id=1,
            s_nssai={"sst": 1}, notify_uri="http://smf:7777/notify",
            charging_characteristics="1",
        )
        ref = result["charging_data_ref"]
        grant = client.update(ref, 500, 300)
        self.assertIsNotNone(grant)
        self.assertEqual(grant["granted_volume_bytes"], 86400)

    def test_release_returns_204(self):
        from smf.src.smf_server import NchfClient
        client = NchfClient("127.0.0.1", self.port)
        result = client.create(
            supi="imsi-001010000000191", dnn="internet", pdu_session_id=1,
            s_nssai={"sst": 1}, notify_uri="http://smf:7777/notify",
            charging_characteristics="1",
        )
        ref = result["charging_data_ref"]
        self.assertTrue(client.release(ref, 500, 300))


class CdrSearchTests(unittest.TestCase):
    """CDR search API for GUI console billing monitoring."""

    @classmethod
    def setUpClass(cls):
        from chf.src.chf_server import SESSIONS, CDRS, CHFHandler
        SESSIONS.clear()
        CDRS.clear()
        cls.server = HTTPServer(("127.0.0.1", 0), CHFHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _post(self, path, body):
        import urllib.request, urllib.error
        data = json.dumps(body).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}",
                                     data=data, method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                raw = r.read().decode()
                return r.status, (json.loads(raw) if raw.strip() else {})
        except urllib.error.HTTPError as e:
            raw = e.read().decode()
            return e.code, (json.loads(raw) if raw.strip() else {})

    def _get(self, path):
        import urllib.request
        with urllib.request.urlopen(f"http://127.0.0.1:{self.port}{path}", timeout=5) as r:
            return json.loads(r.read().decode())

    def test_cdr_search_by_ref(self):
        ref = self._post("/nchf-convergedcharging/v3/chargingdata", {
            "nfConsumerIdentification": {"supi": "imsi-001010000000191"},
            "invocationTimeStamp": "2026-01-01T00:00:00Z",
            "invocationSequenceNumber": 1,
            "notifyUri": "http://smf:7777/notify",
            "pDUSessionChargingInformation": {
                "pduSessionInformation": {
                    "dnnId": "internet", "pduSessionID": 1,
                    "sNSSAI": {"sst": 1, "sd": "010203"},
                }
            },
        })[1]["chargingDataRef"]

        self._post(f"/nchf-convergedcharging/v3/chargingdata/{ref}/release", {
            "nfConsumerIdentification": {"supi": "imsi-001010000000191"},
            "invocationTimeStamp": "2026-01-01T00:00:02Z",
            "invocationSequenceNumber": 2,
            "multipleUnitUsage": [],
        })[1]

        result = self._get(f"/cdr?ref={ref}")
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["returned"], 1)
        self.assertEqual(result["cdrs"][0]["chargingDataRef"], ref)
        self.assertEqual(result["cdrs"][0]["supi"], "imsi-001010000000191")
        self.assertEqual(result["cdrs"][0]["dnn"], "internet")

    def test_cdr_search_by_supi(self):
        for dnn in ("internet", "ims"):
            ref = self._post("/nchf-convergedcharging/v3/chargingdata", {
                "nfConsumerIdentification": {"supi": "imsi-001010000000192"},
                "invocationTimeStamp": "2026-01-01T00:00:00Z",
                "invocationSequenceNumber": 1,
                "notifyUri": "http://smf:7777/notify",
                "pDUSessionChargingInformation": {
                    "pduSessionInformation": {
                        "dnnId": dnn, "pduSessionID": 1,
                        "sNSSAI": {"sst": 1},
                    }
                },
            })[1]["chargingDataRef"]
            self._post(f"/nchf-convergedcharging/v3/chargingdata/{ref}/release", {
                "nfConsumerIdentification": {"supi": "imsi-001010000000192"},
                "invocationTimeStamp": "2026-01-01T00:00:02Z",
                "invocationSequenceNumber": 2,
                "multipleUnitUsage": [],
            })[1]

        result = self._get("/cdr?supi=imsi-001010000000192")
        self.assertEqual(result["count"], 2)
        self.assertEqual(result["returned"], 2)

    def test_cdr_search_by_dnn(self):
        refs = []
        for dnn in ("internet", "iot"):
            ref = self._post("/nchf-convergedcharging/v3/chargingdata", {
                "nfConsumerIdentification": {"supi": "imsi-001010000000193"},
                "invocationTimeStamp": "2026-01-01T00:00:00Z",
                "invocationSequenceNumber": 1,
                "notifyUri": "http://smf:7777/notify",
                "pDUSessionChargingInformation": {
                    "pduSessionInformation": {
                        "dnnId": dnn, "pduSessionID": 1,
                        "sNSSAI": {"sst": 1},
                    }
                },
            })[1]["chargingDataRef"]
            refs.append((dnn, ref))

        for dnn, ref in refs:
            self._post(f"/nchf-convergedcharging/v3/chargingdata/{ref}/release", {
                "nfConsumerIdentification": {"supi": "imsi-001010000000193"},
                "invocationTimeStamp": "2026-01-01T00:00:02Z",
                "invocationSequenceNumber": 2,
                "multipleUnitUsage": [],
            })[1]

        result = self._get("/cdr?dnn=iot")
        self.assertEqual(result["count"], 1)
        self.assertEqual(result["cdrs"][0]["dnn"], "iot")

    def test_cdr_session_count(self):
        result = self._get("/cdr/session-count")
        self.assertIn("totalCdrCount", result)
        self.assertIsInstance(result["totalCdrCount"], int)


class OCSCreditControlTests(unittest.TestCase):
    """OCS / Gy credit control integration: CCR-I/U/T to OCS via Diameter."""

    def setUp(self):
        # Reset OCS client globals so each test gets a fresh connection
        from chf.src import chf_server
        chf_server._ocs_client = None
        chf_server._ocs_loop = None

    class FakeOCSServer:
        """Minimal Diameter server that responds to CCR with CCA."""

        def __init__(self, credit_limit_reached=False):
            self.credit_limit_reached = credit_limit_reached
            self.ccr_received = []
            self.server = None
            self.thread = None
            self.port = None

        def start(self):
            import socket, threading as _threading
            self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server.bind(("127.0.0.1", 0))
            self.server.listen(1)
            self.port = self.server.getsockname()[1]
            self.thread = _threading.Thread(target=self._run, daemon=True)
            self.thread.start()

        def _run(self):
            import socket, struct
            while True:
                try:
                    conn, _ = self.server.accept()
                    conn.settimeout(5)
                    # Read Diameter header (20 bytes)
                    header = conn.recv(20)
                    if len(header) < 20:
                        conn.close()
                        continue
                    cmd_flags_len = struct.unpack("!I", header[0:4])[0]
                    msg_len = cmd_flags_len & 0xFFFFFF
                    word2 = struct.unpack("!I", header[4:8])[0]
                    command_code = word2 & 0xFFFFFF
                    app_id = struct.unpack("!I", header[8:12])[0]
                    body_len = msg_len - 20
                    body = b""
                    if body_len > 0:
                        body = conn.recv(body_len)
                    self.ccr_received.append({
                        "command_code": command_code,
                        "app_id": app_id,
                        "body": body,
                    })
                    # Build CCA response
                    result_code = 4012 if self.credit_limit_reached else 2001
                    cca_avps = [
                        self._encode_uint32_avp(268, result_code),  # Result-Code
                        self._encode_uint32_avp(258, 16777238),  # Auth-Application-Id
                        self._encode_utf8_avp(264, "ocs.core.local"),  # Origin-Host
                        self._encode_utf8_avp(296, "core.local"),  # Origin-Realm
                    ]
                    cca_body = b"".join(cca_avps)
                    cca_header = (
                        struct.pack("!I", (0x01 << 24) | (20 + len(cca_body)))
                        + struct.pack("!I", (0x80 << 24) | 272)
                        + struct.pack("!I", 16777238)
                        + struct.pack("!I", 0)  # Hop-by-Hop
                        + struct.pack("!I", 0)  # End-to-End
                    )
                    conn.sendall(cca_header + cca_body)
                    try:
                        conn.shutdown(socket.SHUT_WR)
                    except Exception:
                        pass
                    conn.close()
                except Exception:
                    break

        def _encode_uint32_avp(self, code, value):
            import struct
            flags = 0x40  # mandatory
            data = struct.pack("!I", value)
            avp_len = 8 + len(data)
            header = struct.pack("!I", code) + struct.pack("!B", flags) + avp_len.to_bytes(3, "big")
            return header + data + b"\x00" * (-len(data) % 4)

        def _encode_utf8_avp(self, code, value):
            import struct
            flags = 0x40  # mandatory
            data = value.encode("utf-8")
            avp_len = 8 + len(data)
            header = struct.pack("!I", code) + struct.pack("!B", flags) + avp_len.to_bytes(3, "big")
            return header + data + b"\x00" * (-len(data) % 4)

        def stop(self):
            if self.server:
                self.server.close()

    @classmethod
    def setUpClass(cls):
        cls.ocs_server = cls.FakeOCSServer(credit_limit_reached=False)
        cls.ocs_server.start()
        import time
        time.sleep(0.2)

    @classmethod
    def tearDownClass(cls):
        cls.ocs_server.stop()

    def test_ocs_credit_control_initial_grants_quota(self):
        """CCR-I to OCS returns granted units; CHF uses them."""
        from chf.src.chf_server import _ocs_credit_control, CONFIG
        # Temporarily enable OCS
        orig_enabled = CONFIG["ocs_enabled"]
        orig_host = CONFIG["ocs_host"]
        orig_port = CONFIG["ocs_port"]
        CONFIG["ocs_enabled"] = True
        CONFIG["ocs_host"] = "127.0.0.1"
        CONFIG["ocs_port"] = self.ocs_server.port
        try:
            result = _ocs_credit_control("test-session-1", 1)  # CCR_TYPE_INITIAL
        finally:
            CONFIG["ocs_enabled"] = orig_enabled
            CONFIG["ocs_host"] = orig_host
            CONFIG["ocs_port"] = orig_port
        self.assertIsNotNone(result)
        self.assertEqual(result.get("result_code"), 2001)
        self.assertEqual(len(self.ocs_server.ccr_received), 1)
        self.assertEqual(self.ocs_server.ccr_received[0]["command_code"], 272)
        self.assertEqual(self.ocs_server.ccr_received[0]["app_id"], 16777238)

    def test_ocs_credit_limit_reached(self):
        """OCS returns 4012 credit limit reached; CHF should reject."""
        from chf.src.chf_server import _ocs_credit_control, CONFIG
        # Use a separate server that returns credit limit reached
        limit_server = self.FakeOCSServer(credit_limit_reached=True)
        limit_server.start()
        import time
        time.sleep(0.2)
        try:
            orig_enabled = CONFIG["ocs_enabled"]
            orig_host = CONFIG["ocs_host"]
            orig_port = CONFIG["ocs_port"]
            CONFIG["ocs_enabled"] = True
            CONFIG["ocs_host"] = "127.0.0.1"
            CONFIG["ocs_port"] = limit_server.port
            try:
                result = _ocs_credit_control("test-session-2", 1)  # CCR_TYPE_INITIAL
            finally:
                CONFIG["ocs_enabled"] = orig_enabled
                CONFIG["ocs_host"] = orig_host
                CONFIG["ocs_port"] = orig_port
        finally:
            limit_server.stop()
        self.assertIsNotNone(result)
        self.assertEqual(result.get("result_code"), 4012)


class CGRateSBalanceTests(unittest.TestCase):
    """CGRateS balance query and per-subscriber balance enforcement."""

    def test_balance_query_returns_remaining(self):
        from chf.src.chf_server import CGRateSClient, CONFIG
        cg = CGRateSClient({
            "cgrates_enabled": True,
            "cgrates_url": "http://fake:2080/jsonrpc",
            "cgrates_tenant": "cgrates.org",
            "cgrates_timeout": 1000,
        })
        # Mock requests.post to return a balance
        import json as _json
        original_post = __import__("requests").post

        def fake_post(url, json=None, timeout=None):
            class FakeResp:
                def raise_for_status(self):
                    pass
                def json(self):
                    return {"result": {"Sessions": [
                        {"Account": "imsi-001010000000191", "MaxUsage": 5000},
                    ]}}
            return FakeResp()

        import requests as _requests
        _requests.post = fake_post
        try:
            bal = cg.balance("imsi-001010000000191")
        finally:
            _requests.post = original_post
        self.assertEqual(bal, 5000)

    def test_balance_query_returns_none_when_not_found(self):
        from chf.src.chf_server import CGRateSClient
        cg = CGRateSClient({
            "cgrates_enabled": True,
            "cgrates_url": "http://fake:2080/jsonrpc",
            "cgrates_tenant": "cgrates.org",
            "cgrates_timeout": 1000,
        })
        import requests as _requests
        original_post = _requests.post

        def fake_post(url, json=None, timeout=None):
            class FakeResp:
                def raise_for_status(self):
                    pass
                def json(self):
                    return {"result": {"Sessions": []}}
            return FakeResp()

        _requests.post = fake_post
        try:
            bal = cg.balance("imsi-001010000000999")
        finally:
            _requests.post = original_post
        self.assertIsNone(bal)


class AbortEndpointTests(unittest.TestCase):
    """POST /abort OAM endpoint: manual session termination."""

    @classmethod
    def setUpClass(cls):
        from chf.src.chf_server import SESSIONS, CDRS, CHFHandler
        SESSIONS.clear()
        CDRS.clear()
        cls.server = HTTPServer(("127.0.0.1", 0), CHFHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _post(self, path, body):
        import urllib.request, urllib.error
        data = json.dumps(body).encode()
        req = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}",
                                     data=data, method="POST",
                                     headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                raw = r.read().decode()
                return r.status, (json.loads(raw) if raw.strip() else {})
        except urllib.error.HTTPError as e:
            raw = e.read().decode()
            return e.code, (json.loads(raw) if raw.strip() else {})

    def _create_session(self):
        code, body = self._post("/nchf-convergedcharging/v3/chargingdata", {
            "nfConsumerIdentification": {"supi": "imsi-001010000000191"},
            "invocationTimeStamp": "2026-01-01T00:00:00Z",
            "invocationSequenceNumber": 1,
            "notifyUri": "http://smf:7777/notify",
            "pDUSessionChargingInformation": {
                "pduSessionInformation": {
                    "dnnId": "internet", "pduSessionID": 1,
                    "sNSSAI": {"sst": 1, "sd": "010203"},
                }
            },
        })
        self.assertEqual(code, 201)
        return body["chargingDataRef"]

    def test_abort_terminates_session(self):
        ref = self._create_session()
        code, body = self._post("/abort", {"chargingDataRef": ref})
        self.assertEqual(code, 204)

        # Session should be gone
        code, body = self._post("/abort", {"chargingDataRef": ref})
        self.assertEqual(code, 404)
        self.assertEqual(body["cause"], "SESSION_NOT_FOUND")

    def test_abort_missing_ref(self):
        code, body = self._post("/abort", {})
        self.assertEqual(code, 400)
        self.assertEqual(body["cause"], "MISSING_CHARGING_DATA_REF")


if __name__ == "__main__":
    unittest.main()
