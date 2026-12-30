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
from corelib.milenage import nea2_encrypt  # noqa: E402
from smf_server import PFCPClient, SMFEngine, SMFHandler, SmContext, UpCnxState  # noqa: E402
from pfcp_server import PFCPServer  # noqa: E402
from lib.codecs import ngap as ngap_codec  # noqa: E402
from lib.codecs import nas5g as nas5g_codec  # noqa: E402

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
        self.old_smf_handler_engine = SMFHandler.engine
        SMFHandler.engine = self.engine
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), SMFHandler)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.smf_url = "http://127.0.0.1:%d" % self.http.server_address[1]
        self.old_smf_url = amf_server.SMF_URL
        amf_server.SMF_URL = self.smf_url

    def tearDown(self):
        amf_server.SMF_URL = self.old_smf_url
        self.http.shutdown()
        self.engine.gtpc_server.stop()
        SMFHandler.engine = self.old_smf_handler_engine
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


# Service Request test keys (match tests/test_nas5g.py NasSecurityProtection).
SR_K_INT = bytes.fromhex("00" * 15 + "01")
SR_K_ENC = bytes.fromhex("00" * 15 + "02")

SR_UE_IP = "10.60.0.2"
SR_UPF_N4 = ("192.0.2.20", 8806)
SR_GNB_TEID_NEW = 0x3039
SR_GNB_IP_NEW = "10.1.1.1"
SR_STALE_TEID = 0x1111
SR_STALE_IP = "10.99.0.1"
SR_REF = "sm-ref-sr"
SR_GUTI = bytes.fromhex("f200011001000001020304")
SR_PEER = ("192.0.2.26", 38412)
SR_RAN_ID = 1
SR_AMF_ID = 41


class _SrLocalPFCPTransport:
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


class _SrSmfHttpHandler(BaseHTTPRequestHandler):
    engine = None
    calls = None

    def do_PUT(self):
        self._handle_modify()

    def do_POST(self):
        self._handle_modify()

    def _handle_modify(self):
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
        if _SrSmfHttpHandler.calls is not None:
            _SrSmfHttpHandler.calls.append((self.command, self.path, body))
        response, code = _SrSmfHttpHandler.engine.update_sm_context(ref, body)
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


class AmfSmfUpfServiceRequestTests(unittest.TestCase):
    """UE-triggered Service Request resume for a retained CM-IDLE UE.

    Real AMF handler + production SMF HTTP endpoint + real UPF PFCP server.
    """

    def setUp(self):
        self.calls = []
        _SrSmfHttpHandler.calls = self.calls
        self.calls.clear()

        # Real UPF PFCP server + client over an in-process transport.
        self.server = PFCPServer(
            node_id="upf.test", n4_address="192.0.2.20", n3_address="192.0.2.21"
        )
        self.transport = _SrLocalPFCPTransport(self.server, ("192.0.2.10", 8806))
        self.client = PFCPClient({})
        self.client._get_socket = lambda _ip, _port: self.transport
        self.assertTrue(self.client.association_setup(*SR_UPF_N4))

        # Real SMF engine (GTPv2-C port 0, not started; NRF best-effort offline).
        self.topo = tempfile.NamedTemporaryFile(
            "w", suffix=".json", delete=False, encoding="utf-8"
        )
        json.dump(
            {
                "upfs": [
                    {
                        "id": "upf-1",
                        "ipv4": "192.0.2.20",
                        "n4_port": 8806,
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

        # SM context in the post-release state: DEACTIVATED, DL FAR = DROP,
        # UE IP retained, stale N3 tunnel from before release.
        self.ctx = SmContext(
            sm_context_ref=SR_REF,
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
            upf_n4_port=8806,
            up_f_seid=0,
            dl_far_id=0,
            ue_ipv4=SR_UE_IP,
            up_cnx_state=UpCnxState.DEACTIVATED,
        )
        ok, _resp = self.client.session_establishment(*SR_UPF_N4, self.ctx)
        self.assertTrue(ok)
        self.up_f_seid = self.ctx.up_f_seid
        self.dl_far_id = self.ctx.dl_far_id
        self.assertTrue(
            self.client.session_modification(
                *SR_UPF_N4, self.ctx, apply_action=1
            )
        )
        session = self.server.sessions[self.ctx.up_f_seid]
        self.assertEqual(session.fars[self.ctx.dl_far_id]["apply_action"], 1)

        self.engine.sm_contexts[SR_REF] = self.ctx
        self.engine.pfcp_client._get_socket = lambda _ip, _port: self.transport

        # Real AMF->SMF HTTP server.
        _SrSmfHttpHandler.engine = self.engine
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), _SrSmfHttpHandler)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.smf_url = "http://127.0.0.1:%d" % self.http.server_address[1]
        self.old_smf_url = amf_server.SMF_URL
        amf_server.SMF_URL = self.smf_url

        # Retained CM-IDLE idle context with an established security context.
        self.idle_context = amf_server.UeContext(
            ran_ue_ngap_id=SR_RAN_ID,
            amf_ue_ngap_id=SR_AMF_ID,
            peer=repr(SR_PEER),
            state="registered",
            registration_type=1,
            nas_ksi=7,
            identity_type=1,
            mobile_identity={"supi": "imsi-001010000000191"},
            supi_or_suci="imsi-001010000000191",
            ausf_url=None,
            auth_context_id=None,
            rand=None,
            hxres_star=None,
            supi="imsi-001010000000191",
            kseaf=None,
            kamf=None,
            knas_enc=SR_K_ENC,
            knas_int=SR_K_INT,
            dl_count=0,
            ul_count=0,
            security_active=True,
            resync_attempts=0,
            guti=SR_GUTI,
            updated_at=time.time(),
            pdu_sessions={
                1: {
                    "state": "active",
                    "sm_context_ref": SR_REF,
                    "ue_ipv4": SR_UE_IP,
                    "cn_ipv4": self.ctx.upf_n3_ipv4,
                    "cn_teid": int(self.ctx.upf_n3_teid),
                    "n3_teid": SR_STALE_TEID,
                    "n3_ipv4": SR_STALE_IP,
                }
            },
        )
        amf_server._idle_contexts[SR_GUTI.hex()] = self.idle_context

    def tearDown(self):
        amf_server.SMF_URL = self.old_smf_url
        _SrSmfHttpHandler.engine = None
        _SrSmfHttpHandler.calls = None
        self.http.shutdown()
        self.engine.gtpc_server.stop()
        try:
            os.unlink(self.topo.name)
        except OSError:
            pass
        amf_server._idle_contexts.pop(SR_GUTI.hex(), None)
        amf_server._ue_contexts.pop((repr(SR_PEER), SR_RAN_ID), None)

    def _build_protected_service_request(self, ul_count: int) -> bytes:
        inner = bytes(
            (nas5g_codec.FIVE_GMM_EPD, 0, nas5g_codec.SERVICE_REQUEST, (7 << 4) | 2)
        )
        protected = nas5g_codec.protect_uplink(
            inner,
            knas_int=SR_K_INT,
            knas_enc=SR_K_ENC,
            count=ul_count,
            ciphered=True,
        )
        container = protected[2:]  # MAC || sequence || ciphered initial NAS message
        identity = b"\xf4" + SR_GUTI[-6:]
        return (
            bytes((nas5g_codec.FIVE_GMM_EPD, nas5g_codec.SECURITY_HEADER_PLAIN,
                   nas5g_codec.SERVICE_REQUEST, inner[3]))
            + len(identity).to_bytes(2, "big") + identity
            + b"\x71" + len(container).to_bytes(2, "big") + container
        )

    def _initial_ue_message(self, nas_pdu: bytes) -> bytes:
        uli = (
            "userLocationInformationNR",
            {
                "nR-CGI": {
                    "pLMNIdentity": b"\x00\xf1\x10",
                    "nRCellIdentity": (1, 36),
                },
                "tAI": {
                    "pLMNIdentity": b"\x00\xf1\x10",
                    "tAC": b"\x00\x00\x01",
                },
            },
        )
        return ngap_codec.initial_ue_message(SR_RAN_ID, nas_pdu, uli)

    def test_valid_service_request_restores_context_and_reactivates_user_plane(self):
        protected = self._build_protected_service_request(0)
        ium = self._initial_ue_message(protected)
        connection = type(
            "TestConnection", (), {"peer": SR_PEER}
        )()
        reply = amf_server.handle_n2_pdu(ium, connection)

        # AMF sends a protected Service Accept then asks the gNB to rebuild
        # the retained PDU session's N3 tunnel.
        self.assertIsNotNone(reply)
        self.assertIsInstance(reply, list)
        message = ngap_codec.parse(reply[0])
        self.assertEqual(message.name, "DownlinkNASTransport")
        self.assertEqual(message.procedure, ngap_codec.PROC_DOWNLINK_NAS_TRANSPORT)
        nas_pdu = message.ie("NAS-PDU")
        self.assertIsNotNone(nas_pdu)
        # Inner NAS is a protected (SHT=2) downlink 5GMM PDU; the message
        # type is inside the ciphered payload.
        self.assertEqual(nas_pdu[0], nas5g_codec.FIVE_GMM_EPD)
        self.assertEqual(nas_pdu[1] & 0x0F, nas5g_codec.SECURITY_HEADER_INTEGRITY_CIPHERED)
        setup = ngap_codec.parse(reply[1])
        self.assertEqual(setup.name, "InitialContextSetupRequest")
        ics_response = ngap_codec.initial_context_setup_response(SR_AMF_ID, SR_RAN_ID)
        session_setup = amf_server.handle_n2_pdu(ics_response, connection)
        self.assertEqual(len(session_setup), 1)
        self.assertEqual(ngap_codec.parse(session_setup[0]).name,
                         "PDUSessionResourceSetupRequest")

        # Context restored to active, keyed by the (new) RAN/AMF UE NGAP IDs.
        self.assertNotIn(SR_GUTI.hex(), amf_server._idle_contexts)
        restored = amf_server._ue_contexts.get((repr(SR_PEER), SR_RAN_ID))
        self.assertIsNotNone(restored)
        self.assertEqual(restored.state, "registered")
        self.assertFalse(restored.cm_idle)
        self.assertEqual(restored.supi, "imsi-001010000000191")
        self.assertEqual(restored.guti, SR_GUTI)
        self.assertTrue(restored.security_active)
        # Stale N3 tunnel cleared; PDU session and UE IP retained.
        session = restored.pdu_sessions[1]
        self.assertEqual(session["sm_context_ref"], SR_REF)
        self.assertEqual(session["ue_ipv4"], SR_UE_IP)
        self.assertIsNone(session.get("n3_teid"))
        self.assertIsNone(session.get("n3_ipv4"))

        # Call 2: the gNB supplies the fresh DL N3 tunnel via the setup
        # response; the AMF activates user plane at the SMF (upCnxState=ACTIVE
        # + new gNB F-TEID) and the UPF FAR flips DROP -> FORWARD.
        setup_rsp = ngap_codec.pdu_session_resource_setup_response(
            SR_AMF_ID, SR_RAN_ID, 1, SR_GNB_IP_NEW, SR_GNB_TEID_NEW
        )
        amf_server.handle_n2_pdu(setup_rsp, connection)

        ctx = self.engine.sm_contexts[SR_REF]
        self.assertEqual(ctx.up_cnx_state, UpCnxState.ACTIVE)
        self.assertEqual(ctx.n3_teid, str(SR_GNB_TEID_NEW))
        self.assertEqual(ctx.n3_ipv4, SR_GNB_IP_NEW)
        # UE IP retained, no second SM context created.
        self.assertEqual(ctx.ue_ipv4, SR_UE_IP)
        self.assertEqual(len(self.engine.sm_contexts), 1)
        # Real PFCP: DL FAR is now FORWARD with the current N3 tunnel.
        upf_session = self.server.sessions[self.ctx.up_f_seid]
        far = upf_session.fars[self.ctx.dl_far_id]
        self.assertEqual(far["apply_action"], 2)
        dest, teid, ipv4 = PFCPServer.far_destination(far)
        self.assertEqual(dest, 0)  # INTERFACE_ACCESS (toward the gNB/UE)
        self.assertEqual(teid, SR_GNB_TEID_NEW)
        self.assertEqual(ipv4, SR_GNB_IP_NEW)

    def test_integrity_protected_initial_service_request_unwraps_outer_layer(self):
        # The entire initial NAS Service Request is ciphered in the container;
        # the enclosing cleartext request is integrity-protected as a whole.
        identity = b"\xf4" + SR_GUTI[-6:]
        complete_request = (
            bytes((nas5g_codec.FIVE_GMM_EPD, nas5g_codec.SECURITY_HEADER_PLAIN,
                   nas5g_codec.SERVICE_REQUEST, (1 << 4) | 2))
            + len(identity).to_bytes(2, "big") + identity
        )
        ciphered_container = nea2_encrypt(
            SR_K_ENC, 3, 1, 0, complete_request
        )
        initial = (
            bytes((nas5g_codec.FIVE_GMM_EPD, nas5g_codec.SECURITY_HEADER_PLAIN,
                   nas5g_codec.SERVICE_REQUEST, (1 << 4) | 2))
            + len(identity).to_bytes(2, "big") + identity
            + b"\x71" + len(ciphered_container).to_bytes(2, "big")
            + ciphered_container
        )
        wrapped = nas5g_codec.protect_uplink(
            initial,
            knas_int=SR_K_INT,
            knas_enc=SR_K_ENC,
            count=3,
            ciphered=False,
        )
        ium = self._initial_ue_message(wrapped)
        connection = type("TestConnection", (), {"peer": SR_PEER})()

        reply = amf_server.handle_n2_pdu(ium, connection)

        self.assertIsInstance(reply, list)
        self.assertEqual(ngap_codec.parse(reply[0]).name, "DownlinkNASTransport")
        self.assertEqual(ngap_codec.parse(reply[1]).name, "InitialContextSetupRequest")
        self.assertNotIn(SR_GUTI.hex(), amf_server._idle_contexts)
        restored = amf_server._ue_contexts.get((repr(SR_PEER), SR_RAN_ID))
        self.assertIsNotNone(restored)
        self.assertEqual(restored.ul_count, 4)

    def test_service_request_without_retained_context_is_dropped(self):
        # Garbage NAS-PDU: not a Registration Request, and no retained
        # context can validate it. Nothing restored, no SMF call, PFCP stays DROP.
        ium = self._initial_ue_message(b"\x01\x02\x03\x04\x05")
        connection = type("TestConnection", (), {"peer": ("192.0.2.99", 1)})()
        reply = amf_server.handle_n2_pdu(ium, connection)
        self.assertIsNone(reply)
        self.assertEqual(len(self.calls), 0)
        self.assertIn(SR_GUTI.hex(), amf_server._idle_contexts)
        far = self.server.sessions[self.ctx.up_f_seid].fars[self.ctx.dl_far_id]
        self.assertEqual(far["apply_action"], 1)  # still DROP


    def test_service_request_failed_security_does_not_resurrect_ue(self):
        # Tamper with the MAC: no context validates, nothing changes.
        protected = bytearray(self._build_protected_service_request(0))
        protected[2] ^= 0xFF  # corrupt the MAC
        ium = self._initial_ue_message(bytes(protected))
        connection = type("TestConnection", (), {"peer": SR_PEER})()
        reply = amf_server.handle_n2_pdu(ium, connection)
        self.assertIsNone(reply)
        self.assertEqual(len(self.calls), 0)
        self.assertIn(SR_GUTI.hex(), amf_server._idle_contexts)
        far = self.server.sessions[self.ctx.up_f_seid].fars[self.ctx.dl_far_id]
        self.assertEqual(far["apply_action"], 1)  # still DROP

class AmfPagingTests(unittest.TestCase):
    def test_downlink_report_page_sends_ngap_paging_on_retained_peer(self):
        from types import SimpleNamespace

        sent = []

        class FakeN2:
            def send_to(self, peer, pdu):
                sent.append((peer, pdu))
                return True

        peer = "('192.0.2.26', 38412)"
        context = SimpleNamespace(
            supi="imsi-001010000000191",
            guti=SR_GUTI,
            peer=peer,
        )
        old_server = amf_server._n2_server
        old_idle = dict(amf_server._idle_contexts)
        amf_server._n2_server = FakeN2()
        amf_server._idle_contexts[SR_GUTI.hex()] = context
        amf_server._paging_last_at.pop(context.supi, None)
        try:
            result = amf_server.page_idle_ue(context.supi, {"source": "test"})
            self.assertEqual(result["status"], "paging-sent")
            self.assertEqual(sent[0][0], peer)
            message = ngap_codec.parse(sent[0][1])
            self.assertEqual(message.name, "Paging")
            self.assertEqual(message.ie("UEPagingIdentity")[1]["fiveG-TMSI"],
                             SR_GUTI[-4:])
        finally:
            amf_server._n2_server = old_server
            amf_server._idle_contexts.clear()
            amf_server._idle_contexts.update(old_idle)
            amf_server._paging_last_at.pop(context.supi, None)


