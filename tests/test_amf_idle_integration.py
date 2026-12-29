"""AMF -> SMF -> UPF user-plane deactivation on AN release (CM-IDLE).

Drives the real AMF handler (handle_n2_pdu), the real SMF engine
(update_sm_context), and a real UPF PFCP server (PFCPServer/PFCPClient)
together over real HTTP (AMF->SMF) and real PFCP (SMF->UPF). No mocks of
the AMF->SMF or SMF->UPF links.

Covers TS 23.502 4.2.6 / 29.502: on a gNB-initiated UE context release the
AMF keeps the UE registered and its PDU sessions (CM-IDLE), tells the SMF
upCnxState=DEACTIVATED, and the SMF programs the UPF DL FAR to DROP while
keeping the UE IP allocated.
"""

import json
import os
import sys
import tempfile
import threading
import time
import unittest
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
for _src in ("amf", "smf", "upf"):
    _p = str(ROOT / _src / "src")
    if _p not in sys.path:
        sys.path.insert(0, _p)

import amf_server  # noqa: E402
from smf_server import PFCPClient, SMFEngine, SmContext, UpCnxState  # noqa: E402
from pfcp_server import PFCPServer  # noqa: E402
from lib.codecs import ngap as ngap_codec  # noqa: E402

UE_IP = "10.60.0.2"
UPF_N4 = ("192.0.2.20", 8805)
GNB_TEID = 12345
GNB_IP = "10.1.1.1"
REF = "sm-ref-it"
AMF_UE_ID = 41
RAN_UE_ID = 1
PEER = ("192.0.2.26", 38412)
GUTI = bytes(range(11))


class _LocalPFCPTransport:
    def __init__(self, server, peer):
        self.server = server
        self.peer = peer
        self.response = None

    def getsockname(self):
        return self.peer

    def send(self, packet):
        self.response = self.server.handle_packet(packet, self.peer)

    def recv(self, _size):
        if self.response is None:
            raise TimeoutError("UPF did not answer the PFCP request")
        return self.response


class _SmfHttpHandler(BaseHTTPRequestHandler):
    engine = None

    def do_PUT(self):
        from urllib.parse import unquote, urlparse

        path = urlparse(self.path).path
        parts = [unquote(s) for s in path.split("/") if s]
        ref = None
        if "sm-contexts" in parts:
            i = parts.index("sm-contexts")
            ref = parts[i + 1] if i + 1 < len(parts) else None
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = json.loads(self.rfile.read(length)) if length else {}
        if ref is None:
            self._send(404, {"cause": "NOT_FOUND"})
            return
        response, code = _SmfHttpHandler.engine.update_sm_context(ref, body)
        self._send(code, response)

    def _send(self, code, body):
        payload = json.dumps(body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, fmt, *args):
        pass


class AmfSmfUpfDeactivationTests(unittest.TestCase):
    def setUp(self):
        # Real UPF PFCP server + client over an in-process transport
        # (real PFCP encode/decode, no UDP sockets).
        self.server = PFCPServer(
            node_id="upf.test", n4_address="192.0.2.20", n3_address="192.0.2.21"
        )
        self.transport = _LocalPFCPTransport(self.server, ("192.0.2.10", 8805))
        self.client = PFCPClient({})
        self.client._get_socket = lambda _ip, _port: self.transport
        self.assertTrue(self.client.association_setup(*UPF_N4))

        # Real SMF engine. GTPv2-C binds port 0 and is not started; NRF
        # registration is best-effort and safely fails offline.
        self.topo = tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8"
        )
        json.dump(
            {
                "upfs": [
                    {
                        "id": "upf-1",
                        "ipv4": "192.0.2.20",
                        "n4_port": 8805,
                        "n3_ipv4": "192.0.2.21",
                        "dnn_list": ["internet"],
                        "snssai_list": [{"sst": 1, "sd": "010203"}],
                        "tai_list": [],
                        "current_load": 0,
                        "capacity": 1000,
                    }
                ]
            },
            self.topo,
        )
        self.topo.close()
        self.engine = SMFEngine(
            {
                "ip_pools": [],
                "upf": {"topology_file": self.topo.name},
                "n4": {},
                "gtpc": {"gtpc_port": 0},
            }
        )

        # Real SM context with an established UPF session (DL FAR FORWARD,
        # simulating a ready gNB tunnel).
        self.ctx = SmContext(
            sm_context_ref=REF,
            supi="imsi-001010000000191",
            pdu_session_id=1,
            dnn="internet",
            s_nssai={"sst": 1, "sd": "010203"},
            serving_nf_id="amf-1",
            guami={"plmnId": {"mcc": "001", "mnc": "01"}, "amfId": "1"},
            request_type=1,
            access_type=1,
            rat_type=1,
            upf_ipv4="192.0.2.20",
            upf_n4_port=8805,
            up_f_seid=0,
            dl_far_id=0,
            ue_ipv4=UE_IP,
            up_cnx_state=UpCnxState.ACTIVE,
        )
        ok, _resp = self.client.session_establishment(*UPF_N4, self.ctx)
        self.assertTrue(ok)
        self.up_f_seid = self.ctx.up_f_seid
        self.dl_far_id = self.ctx.dl_far_id
        self.assertTrue(
            self.client.session_modification(
                *UPF_N4, self.ctx, str(GNB_TEID), GNB_IP, apply_action=2
            )
        )
        session = self.server.sessions[self.ctx.up_f_seid]
        self.assertEqual(session.fars[self.ctx.dl_far_id]["apply_action"], 2)

        self.engine.sm_contexts[REF] = self.ctx
        self.engine.pfcp_client._get_socket = lambda _ip, _port: self.transport

        # Real AMF->SMF HTTP server (urllib talks to it over localhost).
        _SmfHttpHandler.engine = self.engine
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), _SmfHttpHandler)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.smf_url = "http://127.0.0.1:%d" % self.http.server_address[1]
        self.old_smf_url = amf_server.SMF_URL
        amf_server.SMF_URL = self.smf_url

    def tearDown(self):
        amf_server.SMF_URL = self.old_smf_url
        self.http.shutdown()
        self.engine.gtpc_server.stop()
        try:
            os.unlink(self.topo.name)
        except OSError:
            pass

    def test_an_release_deactivates_user_plane_and_keeps_ip_idle(self):
        context = amf_server.UeContext(
            ran_ue_ngap_id=RAN_UE_ID,
            amf_ue_ngap_id=AMF_UE_ID,
            peer=repr(PEER),
            state="registered",
            registration_type=1,
            nas_ksi=0,
            identity_type=0,
            mobile_identity={"supi": "imsi-001010000000191"},
            supi_or_suci="imsi-001010000000191",
            ausf_url=None,
            auth_context_id=None,
            rand=None,
            hxres_star=None,
            supi="imsi-001010000000191",
            kseaf=None,
            kamf=None,
            knas_enc=None,
            knas_int=None,
            dl_count=0,
            ul_count=0,
            security_active=True,
            resync_attempts=0,
            guti=GUTI,
            updated_at=time.time(),
            pdu_sessions={1: {"state": "active", "sm_context_ref": REF, "ue_ipv4": UE_IP}},
        )
        amf_server._ue_contexts[(repr(PEER), RAN_UE_ID)] = context
        release = ngap_codec.ue_context_release_request(
            AMF_UE_ID, RAN_UE_ID, cause=("radioNetwork", "user-inactivity")
        )
        reply = amf_server.handle_n2_pdu(release, type(
            "TestConnection", (), {"peer": PEER}
        )())

        # The AMF still answers UEContextReleaseCommand while retaining the
        # context and its PDU sessions for CM-IDLE.
        self.assertIsNotNone(reply)
        self.assertIn(GUTI.hex(), amf_server._idle_contexts)
        idle = amf_server._idle_contexts[GUTI.hex()]
        self.assertTrue(idle.cm_idle)
        self.assertEqual(idle.pdu_sessions[1]["ue_ipv4"], UE_IP)

        # The SMF received upCnxState=DEACTIVATED over real HTTP and the UPF
        # DL FAR is now DROP (downlink packets dropped) while the UE IP stays
        # allocated.
        ctx = self.engine.sm_contexts[REF]
        self.assertEqual(ctx.up_cnx_state, UpCnxState.DEACTIVATED)
        self.assertEqual(ctx.ue_ipv4, UE_IP)
        session = self.server.sessions[self.ctx.up_f_seid]
        self.assertEqual(session.fars[self.ctx.dl_far_id]["apply_action"], 1)

        # The retained CM-IDLE context survives well past the 300 s registered
        # context TTL (idle TTL is 3600 s) on a fake clock.
        expired = replace(idle, updated_at=time.time() - 400)
        amf_server._idle_contexts[GUTI.hex()] = expired
        with amf_server._ue_context_lock:
            refs = amf_server._prune_ue_contexts(time.time())
        self.assertEqual(refs, [])
        self.assertIn(GUTI.hex(), amf_server._idle_contexts)
        self.assertEqual(
            amf_server._idle_contexts[GUTI.hex()].pdu_sessions[1]["ue_ipv4"], UE_IP
        )
        amf_server._idle_contexts.pop(GUTI.hex(), None)
