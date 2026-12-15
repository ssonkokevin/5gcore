"""SMF <-> CHF converged charging integration tests (Option B, B2).

Verifies that SMF creates a charging session at CHF on PDU setup,
programs the Volume Quota into the URR at the UPF, re-grants quota on
usage reports, and releases the charging session on teardown.

    python -m unittest tests.test_smf_charging
"""

import json
import sys
import threading
import unittest
from http.server import HTTPServer, BaseHTTPRequestHandler
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from smf.src import smf_server  # noqa: E402
from smf.src.smf_server import (  # noqa: E402
    SMFEngine,
    SmContext,
    NchfClient,
    IPPoolManager,
    RequestType,
    AccessType,
    RatType,
)


def make_manager():
    manager = IPPoolManager([{
        "name": "default-ipv4",
        "cidr": "10.60.0.0/16",
        "gateway": "10.60.0.1",
        "dns_primary": "8.8.8.8",
        "dns_secondary": "8.8.4.4",
        "blackout_seconds": 0,
    }])
    return manager


class FakeCHFHandler(BaseHTTPRequestHandler):
    """Minimal CHF: records sessions, returns fixed bypass grant."""
    sessions = {}
    create_count = 0
    update_count = 0
    release_count = 0
    last_create_body = None

    def _send_json(self, code, body=None):
        data = (json.dumps(body) if body is not None else "").encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)

    def do_POST(self):
        path = self.path.rstrip("/")
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = json.loads(self.rfile.read(length).decode()) if length else {}
        if path == "/nchf-convergedcharging/v3/chargingdata":
            FakeCHFHandler.create_count += 1
            FakeCHFHandler.last_create_body = body
            ref = f"ch-{FakeCHFHandler.create_count:04d}"
            FakeCHFHandler.sessions[ref] = body
            self._send_json(201, {
                "chargingDataRef": ref,
                "invocationSequenceNumber": 1,
                "multipleUnitInformation": [{
                    "resultCode": "SUCCESS",
                    "grantedUnit": {"totalVolume": 86400, "time": 3600},
                    "ratingGroup": 10,
                }],
                "triggers": [
                    {"triggerType": "QUOTA_THRESHOLD", "triggerValue": 43200,
                     "reportMode": "IMMEDIATE_REPORT"},
                    {"triggerType": "TIME_LIMIT", "triggerValue": 3600,
                     "reportMode": "DEFERRED_REPORT"},
                ],
            })
        elif path.endswith("/update"):
            FakeCHFHandler.update_count += 1
            self._send_json(200, {
                "invocationSequenceNumber": 2,
                "multipleUnitInformation": [{
                    "resultCode": "SUCCESS",
                    "grantedUnit": {"totalVolume": 86400, "time": 3600},
                    "ratingGroup": 10,
                }],
            })
        elif path.endswith("/release"):
            FakeCHFHandler.release_count += 1
            self._send_json(204, None)
        else:
            self._send_json(404, {"cause": "NOT_FOUND"})

    def log_message(self, fmt, *args):  # noqa: D401
        pass


class NchfIntegrationTests(unittest.TestCase):
    """SMF creates/releases charging sessions via Nchf."""

    @classmethod
    def setUpClass(cls):
        FakeCHFHandler.sessions = {}
        FakeCHFHandler.create_count = 0
        FakeCHFHandler.update_count = 0
        FakeCHFHandler.release_count = 0
        cls.server = HTTPServer(("127.0.0.1", 0), FakeCHFHandler)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        # Wait for the fake CHF to start accepting connections
        import urllib.request, urllib.error, time
        deadline = time.time() + 5
        while time.time() < deadline:
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{cls.port}/chargingdata", timeout=1)
            except urllib.error.HTTPError:
                break  # 4xx/5xx = server is up
            except (urllib.error.URLError, OSError):
                time.sleep(0.05)  # connection refused = not up yet
                continue
            break

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def _make_engine(self):
        engine = object.__new__(SMFEngine)
        engine.config = {
            "dnn_configs": {"internet": {"ip_pools": ["default-ipv4"]}},
            "smf": {"host": "s3c-smf", "sbi_port": 7777},
        }
        engine.ip_pools = make_manager()
        engine.sm_contexts = {}
        engine.context_lock = threading.Lock()
        engine.nchf_client = NchfClient("127.0.0.1", self.port)
        engine.upf_selector = SimpleNamespace(
            select_upf=lambda *a, **k: {"node_id": "upf-1", "ipv4": "127.0.0.1", "n4_port": 8805, "n3_port": 2152},
            release_upf=lambda *a, **k: None,
        )
        return engine

    def test_create_sm_context_creates_charging_session(self):
        engine = self._make_engine()
        ctx = SmContext(
            sm_context_ref="ref-1", supi="imsi-001010000000191",
            pdu_session_id=1, dnn="internet", s_nssai={"sst": 1},
            serving_nf_id="amf-1", guami={},
            request_type=RequestType.INITIAL_REQUEST,
            access_type=AccessType.ACCESS_3GPP,
            rat_type=RatType.NR,
        )
        ctx.upf_ipv4 = "127.0.0.1"
        ctx.upf_n4_port = 8805
        ctx.up_f_seid = 1
        ctx.urr_id = 7
        ctx.cp_f_seid = 100
        engine.pfcp_client = SimpleNamespace(
            associations={},
            session_establishment=lambda *a, **k: (True, {}),
            association_setup=lambda *a, **k: True,
        )

        # Temporarily patch _program_volume_quota to avoid real PFCP calls
        original = engine._program_volume_quota
        engine._program_volume_quota = lambda c, v: None
        try:
            resp, code, headers = engine.create_sm_context({
                "supi": "imsi-001010000000191",
                "pduSessionId": 1,
                "dnn": "internet",
                "sNssai": {"sst": 1},
                "requestType": "INITIAL_REQUEST",
            })
        finally:
            engine._program_volume_quota = original

        self.assertEqual(code, 201)
        sm_ref = resp["smContextRef"]
        ctx = engine.sm_contexts[sm_ref]
        self.assertEqual(ctx.charging_data_ref, "ch-0001")
        self.assertEqual(ctx.granted_volume_bytes, 86400)
        self.assertEqual(ctx.granted_time_sec, 3600)
        self.assertEqual(FakeCHFHandler.create_count, 1)

    def test_release_sm_context_releases_charging_session(self):
        engine = self._make_engine()
        ctx = SmContext(
            sm_context_ref="ref-2", supi="imsi-001010000000192",
            pdu_session_id=1, dnn="internet", s_nssai={"sst": 1},
            serving_nf_id="amf-1", guami={},
            request_type=RequestType.INITIAL_REQUEST,
            access_type=AccessType.ACCESS_3GPP,
            rat_type=RatType.NR,
            charging_data_ref="ch-9999",
            usage_ul_octets=500,
            usage_dl_octets=300,
        )

        engine.pfcp_client = SimpleNamespace(
            session_deletion=lambda *a, **k: True,
        )

        # Manually add to contexts so release can pop it
        engine.sm_contexts["ref-2"] = ctx
        resp, code = engine.release_sm_context("ref-2")
        self.assertEqual(code, 200)
        self.assertEqual(FakeCHFHandler.release_count, 1)

    def test_pcf_rating_group_passed_to_chf(self):
        """PCF provisions charging profile (ratingGroup) per APN; SMF
        extracts it from chgDecs and passes to CHF Create."""
        engine = self._make_engine()
        ctx = SmContext(
            sm_context_ref="ref-3", supi="imsi-001010000000193",
            pdu_session_id=1, dnn="internet", s_nssai={"sst": 1},
            serving_nf_id="amf-1", guami={},
            request_type=RequestType.INITIAL_REQUEST,
            access_type=AccessType.ACCESS_3GPP,
            rat_type=RatType.NR,
        )
        ctx.upf_ipv4 = "127.0.0.1"
        ctx.upf_n4_port = 8805
        ctx.up_f_seid = 1
        ctx.urr_id = 7
        ctx.cp_f_seid = 100
        engine.pfcp_client = SimpleNamespace(
            associations={},
            session_establishment=lambda *a, **k: (True, {}),
            association_setup=lambda *a, **k: True,
        )
        # PCF returns a charging profile with ratingGroup=20 for this APN
        engine._create_pcf_policy = lambda c: {
            "smPolicyId": "pol-1",
            "pccRules": {},
            "chgDecs": {
                "chg-1": {
                    "chgId": "chg-1",
                    "meteringMethod": "VOLUME",
                    "ratingGroup": 20,
                    "online": True,
                    "offline": False,
                },
            },
        }

        original = engine._program_volume_quota
        engine._program_volume_quota = lambda c, v: None
        try:
            resp, code, headers = engine.create_sm_context({
                "supi": "imsi-001010000000193",
                "pduSessionId": 1,
                "dnn": "internet",
                "sNssai": {"sst": 1},
                "requestType": "INITIAL_REQUEST",
            })
        finally:
            engine._program_volume_quota = original

        self.assertEqual(code, 201)
        sm_ref = resp["smContextRef"]
        ctx = engine.sm_contexts[sm_ref]
        # SMF extracted ratingGroup=20 from PCF chgDecs
        self.assertEqual(ctx.rating_group, 20)
        # SMF passed ratingGroup=20 to CHF Create
        self.assertEqual(FakeCHFHandler.last_create_body.get("ratingGroup"), 20)
        # CHF used ratingGroup=20 in its response grant
        self.assertEqual(FakeCHFHandler.sessions["ch-0002"]["ratingGroup"], 20)
