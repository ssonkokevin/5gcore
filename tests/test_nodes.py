"""AMF, LMF and MME behaviour.

    python tests/test_nodes.py

The MME test opens a real TCP connection to the SLg listener and exchanges
encoded Diameter messages, so the codec and the server are exercised together.
"""

import socket
import sys
import time
from dataclasses import replace
import unittest
from pathlib import Path
from unittest import mock

from pycrate_asn1dir.NGAP import NGAP_IEs, NGAP_PDU_Descriptions
from pycrate_mobile.TS24501_FGMM import (
    FGMMAuthenticationRequest,
    FGMMAuthenticationResponse,
)

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from corelib import diameter as d, wire  # noqa: E402
from corelib.milenage import hxres_star, nea2_decrypt, nea2_encrypt, nia2_mac  # noqa: E402
from lib.codecs import nas5g as nas5g_codec  # noqa: E402
from lib.codecs import ngap as ngap_codec  # noqa: E402

try:
    from fastapi.testclient import TestClient
except ImportError:  # pragma: no cover
    TestClient = None


for _src in ("amf", "lmf", "mme"):
    sys.path.insert(0, str(ROOT / _src / "src"))

import amf_server  # noqa: E402
import lmf_server  # noqa: E402
import mme_server  # noqa: E402


INITIAL_UE_MESSAGE = bytes.fromhex(
    "000f403900000400550002000100260014137e004171000d0100f110f0ff00001032547698"
    "0079000f4000f110000000001000f110000001005a400118"
)


def read_pdu(sock):
    header = b""
    while len(header) < 20:
        chunk = sock.recv(20 - len(header))
        if not chunk:
            raise AssertionError("peer closed before a full header")
        header += chunk
    length = int.from_bytes(header[1:4], "big")
    body = b""
    while len(body) < length - 20:
        chunk = sock.recv(length - 20 - len(body))
        if not chunk:
            raise AssertionError("peer closed mid-message")
        body += chunk
    return d.decode_message(header + body)


def request(code, app_id, avps, flags=d.FLAG_REQUEST | d.FLAG_PROXYABLE):
    return d.Message(
        command_code=code, app_id=app_id, avps=avps, flags=flags,
        hop_by_hop=0x01020304, end_to_end=0x05060708,
    )


def uplink_nas_transport(amf_ue_ngap_id, ran_ue_ngap_id, nas_pdu):
    pdu = NGAP_PDU_Descriptions.NGAP_PDU
    pdu.set_val(("initiatingMessage", {
        "procedureCode": ngap_codec.PROC_UPLINK_NAS_TRANSPORT,
        "criticality": "ignore",
        "value": ("UplinkNASTransport", {"protocolIEs": [
            {"id": 10, "criticality": "reject",
             "value": ("AMF-UE-NGAP-ID", amf_ue_ngap_id)},
            {"id": 85, "criticality": "reject",
             "value": ("RAN-UE-NGAP-ID", ran_ue_ngap_id)},
            {"id": 38, "criticality": "reject", "value": ("NAS-PDU", nas_pdu)},
            {"id": 121, "criticality": "ignore", "value": (
                "UserLocationInformation",
                ("userLocationInformationNR", {
                    "nR-CGI": {
                        "pLMNIdentity": b"\x00\xf1\x10",
                        "nRCellIdentity": (1, 36),
                    },
                    "tAI": {
                        "pLMNIdentity": b"\x00\xf1\x10",
                        "tAC": b"\x00\x00\x01",
                    },
                }),
            )},
        ]}),
    }))
    return pdu.to_aper()


@unittest.skipIf(TestClient is None, "FastAPI TestClient unavailable")
class MME(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = mme_server
        cls.client = TestClient(cls.mod.app)
        cls.client.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def test_health_states_what_is_missing(self):
        body = self.client.get("/health").json()
        self.assertEqual(body["scope"], "LCS function (SLg + SLs + S1 LPPa relay)")
        self.assertEqual(body["s1ap"]["association"],
                         "S1 setup, InitialUEMessage, paging, release")
        self.assertIn("handover", body["s1ap"]["not_implemented"])
        self.assertIn("NAS stack", body["s1ap"]["not_implemented"])
        self.assertEqual(body["lpp"][:8], "relayed ")
        self.assertIn("esmlc", body["sls"])
        self.assertFalse(body["ue_attach"] if "ue_attach" in body else False)

    def test_plr_for_an_unknown_subscriber_is_5001(self):
        response = self.client.post(
            "/slg/plr",
            json={"session_id": "gmlc;abc;1", "subscriber": "641020123456789"},
        )
        self.assertEqual(response.status_code, 200)
        body = response.json()
        self.assertEqual(body["result_code"], d.RESULT_USER_UNKNOWN)
        self.assertEqual(body["command_code"], d.CMD_PLR)
        self.assertFalse(body["positioned"])
        self.assertIn("no context", body["error_message"])

    def test_plr_without_an_identity_is_5005(self):
        body = self.client.post(
            "/slg/plr", json={"session_id": "gmlc;abc;2"}).json()
        self.assertEqual(body["result_code"], d.RESULT_MISSING_AVP)

    def test_location_reporting_is_refused_not_dropped(self):
        body = self.client.post(
            "/slg/plr",
            json={"session_id": "gmlc;abc;3", "subscriber": "001010000000001",
                  "location_type": 3},
        ).json()
        self.assertEqual(body["result_code"], d.RESULT_UNABLE_TO_COMPLY)
        self.assertIn("Phase 4", body["error_message"])

    def test_lab_registry_round_trip(self):
        seeded = self.client.get("/lab/ue").json()
        self.assertGreaterEqual(seeded["count"], 3)
        created = self.client.post("/lab/ue", json={
            "imsi": "001010000000099", "mcc": "001", "mnc": "01",
            "cell": "0x00A1B2C", "rrc_state": "idle",
        })
        self.assertEqual(created.status_code, 201)
        self.assertEqual(created.json()["rrc_state"], "idle")
        removed = self.client.delete("/lab/ue/001010000000099")
        self.assertEqual(removed.status_code, 200)
        self.assertEqual(self.client.delete("/lab/ue/001010000000099").status_code, 404)

    def test_lab_rejects_a_bad_imsi(self):
        response = self.client.post("/lab/ue", json={
            "imsi": "12ab", "cell": "0x00A1B2C"})
        self.assertEqual(response.status_code, 400)

    def test_lab_cells_are_listed(self):
        body = self.client.get("/lab/cells").json()
        self.assertGreaterEqual(len(body["cells"]), 3)
        self.assertTrue(all(cell["radius_m"] > 0 for cell in body["cells"]))

    def test_plr_for_other_realm_is_rejected(self):
        body = self.client.post(
            "/slg/plr",
            json={"session_id": "s;1", "destination_realm": "other.example"},
        ).json()
        self.assertEqual(body["result_code"], d.RESULT_REALM_NOT_SERVED)

    def test_scope_lists_gaps(self):
        body = self.client.get("/scope").json()
        joined = " ".join(body["not_implemented"]).lower()
        self.assertIn("s1ap", joined)
        self.assertIn("handover", joined)
        self.assertIn("map lcs", joined)
        implemented = " ".join(body["implemented"]).lower()
        self.assertIn("lppa relay", implemented)

    def test_diameter_tcp_round_trip(self):
        try:
            sock = socket.create_connection(("127.0.0.1", self.mod.SLG_PORT), timeout=5)
        except OSError as exc:
            self.skipTest(f"SLg listener not reachable: {exc}")
        try:
            cer = request(d.CMD_CAPABILITIES_EXCHANGE, 0, [
                d.AVP_UTF8(d.AVP_ORIGIN_HOST, "peer.core.local"),
                d.AVP_UTF8(d.AVP_ORIGIN_REALM, "core.local"),
                d.AVP_U32(d.AVP_VENDOR_ID, 10415, mandatory=False),
            ])
            sock.sendall(cer.encode())
            cea = read_pdu(sock)
            self.assertEqual(cea.command_code, d.CMD_CAPABILITIES_EXCHANGE)
            self.assertFalse(cea.is_request)
            self.assertEqual(cea.avp(d.AVP_RESULT_CODE).as_uint32(), d.RESULT_SUCCESS)
            self.assertEqual(cea.avp(d.AVP_ORIGIN_HOST).as_string(), self.mod.ORIGIN_HOST)

            plr = request(d.CMD_PLR, d.APP_SLG, [
                d.AVP_UTF8(d.AVP_SESSION_ID, "gmlc;tcp;1"),
                d.AVP_UTF8(d.AVP_ORIGIN_HOST, "peer.core.local"),
                d.AVP_UTF8(d.AVP_ORIGIN_REALM, "core.local"),
                d.AVP_UTF8(d.AVP_DESTINATION_REALM, self.mod.ORIGIN_REALM),
                d.AVP_UTF8(d.AVP_USER_NAME, "641020123456789"),
            ])
            sock.sendall(plr.encode())
            pla = read_pdu(sock)
            self.assertEqual(pla.command_code, d.CMD_PLR)
            self.assertEqual(pla.app_id, d.APP_SLG)
            self.assertEqual(pla.avp(d.AVP_RESULT_CODE).as_uint32(), d.RESULT_USER_UNKNOWN)
            self.assertIsNone(pla.avp(d.AVP_ECGI))
            self.assertEqual(pla.avp(d.AVP_SESSION_ID).as_string(), "gmlc;tcp;1")
            self.assertEqual(pla.avp(d.AVP_DESTINATION_REALM).as_string(), "core.local")
        finally:
            sock.close()


@unittest.skipIf(TestClient is None, "FastAPI TestClient unavailable")
class LMF(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = lmf_server
        cls.client = TestClient(cls.mod.app)
        cls.client.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def test_health_reports_no_provider(self):
        body = self.client.get("/health").json()
        self.assertEqual(body["provider"], "none")

    def test_determine_location_fails_closed(self):
        response = self.client.post(
            "/nlmf-loc/v1/determine-location",
            json={"supi": "imsi-641020123456789", "locationQoS": {"horizontalAccuracy": 50}},
        )
        self.assertEqual(response.status_code, 501)
        self.assertEqual(response.json()["detail"]["cause"], "NO_POSITIONING_SOURCE")

    def test_context_transfer_is_not_pretended(self):
        response = self.client.post("/nlmf-loc/v1/location-context-transfer", json={})
        self.assertEqual(response.status_code, 501)


@unittest.skipIf(TestClient is None, "FastAPI TestClient unavailable")
class AMF(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = amf_server
        cls.client = TestClient(cls.mod.app)
        cls.client.__enter__()

    @classmethod
    def tearDownClass(cls):
        cls.client.__exit__(None, None, None)

    def test_health_is_honest_about_n2(self):
        body = self.client.get("/health").json()
        self.assertEqual(body["n2_sctp_listening"], self.mod._n2_server is not None)
        self.assertFalse(body["ue_attach"])

    def test_n2_status_reports_listener_state_and_ppid(self):
        body = self.client.get("/n2/status").json()
        self.assertEqual(body["enabled"], self.mod.N2_ENABLED)
        self.assertEqual(body["ngap_codec"], "APER")
        self.assertEqual(body["ppid"], 60)
        if body["listening"]:
            self.assertEqual(body["carrier"], wire.CARRIER_SCTP)
            self.assertEqual(body["sctp_ppid"], 60)
        else:
            self.assertTrue(body["reason"])

    def test_n2_listener_uses_sctp_and_ngap_ppid(self):
        with mock.patch.object(self.mod, "N2_ENABLED", True), \
                mock.patch.object(self.mod.wire, "sctp_available", return_value=True), \
                mock.patch.object(self.mod.wire, "Server") as server_factory:
            server, reason = self.mod._start_n2_server()

        self.assertIsNone(reason)
        self.assertIs(server, server_factory.return_value)
        server_factory.assert_called_once_with(
            self.mod.N2_HOST,
            self.mod.N2_PORT,
            self.mod.handle_n2_pdu,
            name="amf-n2",
            carrier=wire.CARRIER_SCTP,
            sctp_ppid=60,
        )
        server.start.assert_called_once_with()

    def test_ng_setup_request_is_dispatched_to_the_response_builder(self):
        request = bytes.fromhex(
            "00150025000003001b00080000f11000048d140066000d00000000010000f110"
            "000000080015400140"
        ).replace(b"\x00\xf1\x10", self.mod.AMF_NG_SETUP.plmn)
        response = self.mod.handle_n2_pdu(request, None)
        if response is None:
            self.fail("NG Setup request did not produce a response")
        message = ngap_codec.parse(response)
        self.assertEqual(message.kind, ngap_codec.SUCCESSFUL)
        self.assertEqual(message.name, "NGSetupResponse")

    def test_initial_ue_message_records_registration_without_ausf(self):
        connection = type("TestConnection", (), {"peer": ("192.0.2.10", 38412)})()
        before = self.client.get("/n2/status").json()

        with mock.patch.object(self.mod, "_discover_ausf_url", return_value=None):
            response = self.mod.handle_n2_pdu(INITIAL_UE_MESSAGE, connection)

        after = self.client.get("/n2/status").json()
        self.assertIsNone(response)
        self.assertEqual(
            after["registration_requests_received"],
            before["registration_requests_received"] + 1,
        )
        self.assertEqual(after["pending_ue_contexts"], before["pending_ue_contexts"] + 1)
        context = self.mod._ue_contexts[(repr(connection.peer), 1)]
        self.assertEqual(context.state, "authentication-failed")
        self.assertEqual(context.identity_type, 1)
        self.assertFalse(self.client.get("/health").json()["ue_attach"])

    def test_initial_ue_message_sends_ausf_authentication_challenge(self):
        peer = ("192.0.2.11", 38412)
        connection = type("TestConnection", (), {"peer": peer})()
        rand = bytes.fromhex("23553cbe9637a89d218ae64dae47bf35")
        autn = bytes.fromhex("ffeeddccbbaa99887766554433221100")
        res_star = bytes.fromhex("11" * 16)
        challenge = {
            "auth_context_id": "auth-123",
            "rand": rand.hex(),
            "autn": autn.hex(),
            "hxres_star": hxres_star(rand, res_star).hex(),
        }

        with mock.patch.object(self.mod, "_discover_ausf_url", return_value="http://ausf.test"), \
                mock.patch.object(
                    self.mod, "request_json", return_value=(200, challenge)
                ) as request_ausf:
            downlink = self.mod.handle_n2_pdu(INITIAL_UE_MESSAGE, connection)

        self.assertIsNotNone(downlink)
        ngap_message = ngap_codec.parse(downlink)
        self.assertEqual(ngap_message.name, "DownlinkNASTransport")
        self.assertEqual(ngap_message.ie("RAN-UE-NGAP-ID"), 1)
        nas = FGMMAuthenticationRequest()
        nas.from_bytes(ngap_message.ie("NAS-PDU"))
        nas_fields = nas.get_val_d()
        self.assertEqual(nas_fields["RAND"]["V"], rand)
        self.assertEqual(b"".join(nas["AUTN"].get_val()[2]), autn)
        request_ausf.assert_called_once()
        self.assertEqual(
            self.mod._ue_contexts[(repr(peer), 1)].state,
            "authentication-pending",
        )

    def test_uplink_authentication_response_confirms_res_star_with_ausf(self):
        peer = ("192.0.2.12", 38412)
        connection = type("TestConnection", (), {"peer": peer})()
        rand = bytes.fromhex("23553cbe9637a89d218ae64dae47bf35")
        autn = bytes.fromhex("ffeeddccbbaa99887766554433221100")
        res_star = bytes.fromhex("11" * 16)
        challenge = {
            "auth_context_id": "auth-456",
            "rand": rand.hex(),
            "autn": autn.hex(),
            "hxres_star": hxres_star(rand, res_star).hex(),
        }
        confirmation = {
            "supi": "imsi-001010000000001",
            "kseaf": "22" * 32,
        }
        auth_response = FGMMAuthenticationResponse()
        auth_response["RES"].set_val([0x2D, 16, res_star])
        auth_response["RES"].set_trans(False)

        with mock.patch.object(self.mod, "_discover_ausf_url", return_value="http://ausf.test"), \
                mock.patch.object(
                    self.mod,
                    "request_json",
                    side_effect=[(200, challenge), (200, confirmation)],
                ) as request_ausf:
            downlink = self.mod.handle_n2_pdu(INITIAL_UE_MESSAGE, connection)
            self.assertIsNotNone(downlink)
            context = self.mod._ue_contexts[(repr(peer), 1)]
            self.mod.handle_n2_pdu(
                uplink_nas_transport(
                    context.amf_ue_ngap_id,
                    context.ran_ue_ngap_id,
                    auth_response.to_bytes(),
                ),
                connection,
            )

        authenticated = self.mod._ue_contexts[(repr(peer), 1)]
        self.assertEqual(authenticated.state, "security-mode-pending")
        self.assertEqual(authenticated.supi, confirmation["supi"])
        self.assertEqual(authenticated.kseaf, bytes.fromhex(confirmation["kseaf"]))
        self.assertEqual(request_ausf.call_count, 2)
        self.assertIn("5g-aka-confirmation", request_ausf.call_args.args[1])

    def test_invalid_res_star_does_not_confirm_with_ausf(self):
        peer = ("192.0.2.13", 38412)
        connection = type("TestConnection", (), {"peer": peer})()
        rand = bytes.fromhex("23553cbe9637a89d218ae64dae47bf35")
        autn = bytes.fromhex("ffeeddccbbaa99887766554433221100")
        expected_res_star = bytes.fromhex("11" * 16)
        challenge = {
            "auth_context_id": "auth-789",
            "rand": rand.hex(),
            "autn": autn.hex(),
            "hxres_star": hxres_star(rand, expected_res_star).hex(),
        }
        auth_response = FGMMAuthenticationResponse()
        auth_response["RES"].set_val([0x2D, 16, bytes.fromhex("33" * 16)])
        auth_response["RES"].set_trans(False)

        with mock.patch.object(self.mod, "_discover_ausf_url", return_value="http://ausf.test"), \
                mock.patch.object(
                    self.mod, "request_json", return_value=(200, challenge)
                ) as request_ausf:
            self.mod.handle_n2_pdu(INITIAL_UE_MESSAGE, connection)
            context = self.mod._ue_contexts[(repr(peer), 1)]
            self.mod.handle_n2_pdu(
                uplink_nas_transport(
                    context.amf_ue_ngap_id,
                    context.ran_ue_ngap_id,
                    auth_response.to_bytes(),
                ),
                connection,
            )

        self.assertEqual(request_ausf.call_count, 1)
        self.assertEqual(
            self.mod._ue_contexts[(repr(peer), 1)].state,
            "authentication-failed",
        )

    @unittest.skipUnless(wire.sctp_available(), "AF_SCTP is not available on this host")
    def test_ng_setup_exchange_over_sctp(self):
        status = self.client.get("/n2/status").json()
        if not status["listening"]:
            self.skipTest(status["reason"])
        request = bytes.fromhex(
            "00150025000003001b00080000f11000048d140066000d00000000010000f110"
            "000000080015400140"
        ).replace(b"\x00\xf1\x10", self.mod.AMF_NG_SETUP.plmn)
        with wire.Connection.connect(
                "127.0.0.1", self.mod.N2_PORT, carrier=wire.CARRIER_SCTP,
                sctp_ppid=self.mod.NGAP_PPID) as connection:
            response = connection.exchange(request, timeout=3.0)
        message = ngap_codec.parse(response)
        self.assertEqual(message.kind, ngap_codec.SUCCESSFUL)
        self.assertEqual(message.name, "NGSetupResponse")

    def test_provide_loc_info_without_lmf(self):
        response = self.client.post(
            "/namf-loc/v1/imsi-641020123456789/provide-loc-info",
            json={"locationQoS": {"horizontalAccuracy": 50}},
        )
        self.assertIn(response.status_code, (503, 504))
        self.assertIn("LMF", str(response.json()))

    def test_event_notify_is_not_pretended(self):
        response = self.client.post(
            "/namf-loc/v1/imsi-641020123456789/event-notify", json={}
        )
        self.assertEqual(response.status_code, 501)

    def _registered_context(self, peer):
        return self.mod.UeContext(
            ran_ue_ngap_id=1,
            amf_ue_ngap_id=41,
            peer=repr(peer),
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
            knas_enc=bytes(range(16)),
            knas_int=bytes(range(16, 32)),
            dl_count=2,
            ul_count=1,
            security_active=True,
            resync_attempts=0,
            guti=None,
            updated_at=time.time(),
        )

    def _decrypt_downlink(self, context, protected, count):
        self.assertEqual(protected[0], 0x7E)
        self.assertEqual(protected[1] & 0x0F, 2)
        payload = protected[7:]
        expected_mac = nia2_mac(
            context.knas_int, count, 1, 1, bytes([protected[6]]) + payload
        )
        self.assertEqual(expected_mac, protected[2:6])
        return nea2_decrypt(context.knas_enc, count, 1, 1, payload)

    def test_pdu_session_establishment_creates_n11_and_relays_an_tunnel(self):
        peer = ("192.0.2.21", 38412)
        connection = type("TestConnection", (), {"peer": peer})()
        context = self._registered_context(peer)
        self.mod._ue_contexts[(repr(peer), 1)] = context
        calls = []

        def fake_request_json(method, url, body=None, timeout=None):
            calls.append((method, url, body))
            if url.endswith("/nsmf-pdusession/v1/sm-contexts"):
                return 201, {
                    "smContextRef": "ref-1",
                    "ipv4Address": "10.60.0.7",
                    "n2SmInfo": {
                        "cnTunnelInfo": {"ipv4Addr": "10.99.0.1", "teid": "4660"},
                        "qfiList": [9],
                        "qosProfiles": [{"5qi": 9}],
                    },
                }
            return 200, {}

        request = nas5g_codec.parse_pdu_session_establishment_request(
            bytes.fromhex("2e0501c1" "003f" "91" "21" "28020000")
        )
        try:
            with mock.patch.object(
                self.mod, "request_json", side_effect=fake_request_json
            ):
                setup = self.mod._handle_pdu_session_establishment(context, request)

            self.assertIsNotNone(setup)
            message = ngap_codec.parse(setup)
            self.assertEqual(message.name, "PDUSessionResourceSetupRequest")
            self.assertEqual(message.ie("AMF-UE-NGAP-ID"), 41)
            self.assertEqual(message.ie("RAN-UE-NGAP-ID"), 1)
            items = message.ie("PDUSessionResourceSetupListSUReq")
            self.assertEqual(items[0]["pDUSessionID"], 5)
            protected_accept = items[0]["pDUSessionNAS-PDU"]
            self.assertEqual(protected_accept[6], 2)
            plain_accept = self._decrypt_downlink(context, protected_accept, 2)
            self.assertEqual(
                plain_accept,
                nas5g_codec.dl_nas_transport(
                    5, nas5g_codec.pdu_session_establishment_accept(5, 1, "10.60.0.7")),
            )

            self.assertEqual(len(calls), 1)
            method, url, body = calls[0]
            self.assertEqual(method, "POST")
            self.assertTrue(url.endswith("/nsmf-pdusession/v1/sm-contexts"))
            self.assertEqual(body["supi"], "imsi-001010000000191")
            self.assertEqual(body["pduSessionId"], 5)
            self.assertEqual(body["dnn"], "internet")
            self.assertEqual(body["sNssai"], {"sst": 1, "sd": "010203"})

            stored = self.mod._ue_contexts[(repr(peer), 1)]
            self.assertEqual(stored.dl_count, 3)
            session = stored.pdu_sessions[5]
            self.assertEqual(session["state"], "pending-an")
            self.assertEqual(session["sm_context_ref"], "ref-1")
            self.assertEqual(session["cn_teid"], 0x1234)

            transfer = NGAP_IEs.PDUSessionResourceSetupResponseTransfer
            transfer.reset_val()
            transfer.set_val({"dLQosFlowPerTNLInformation": {
                "uPTransportLayerInformation": ("gTPTunnel", {
                    "transportLayerAddress": (0x0A010101, 32),
                    "gTP-TEID": b"\x00\x00\x30\x39",
                }),
                "associatedQosFlowList": [{"qosFlowIdentifier": 9}],
            }})
            pdu = NGAP_PDU_Descriptions.NGAP_PDU
            pdu.set_val(("successfulOutcome", {
                "procedureCode": ngap_codec.PROC_PDU_SESSION_RESOURCE_SETUP,
                "criticality": "reject",
                "value": ("PDUSessionResourceSetupResponse", {"protocolIEs": [
                    {"id": 10, "criticality": "reject",
                     "value": ("AMF-UE-NGAP-ID", 41)},
                    {"id": 85, "criticality": "reject",
                     "value": ("RAN-UE-NGAP-ID", 1)},
                    {"id": 75, "criticality": "ignore", "value": (
                        "PDUSessionResourceSetupListSURes",
                        [{
                            "pDUSessionID": 5,
                            "pDUSessionResourceSetupResponseTransfer":
                                transfer.to_aper(),
                        }],
                    )},
                ]}),
            }))
            with mock.patch.object(
                self.mod, "request_json", side_effect=fake_request_json
            ):
                self.mod._handle_pdu_session_resource_setup_response(
                    pdu.to_aper(), connection
                )

            self.assertEqual(len(calls), 2)
            method, url, body = calls[1]
            self.assertTrue(url.endswith("/sm-contexts/ref-1/modify"))
            tunnel = body["n2SmInfo"]["anTunnelInfo"]
            self.assertEqual(tunnel, {"ipv4Addr": "10.1.1.1", "teid": "12345"})
            self.assertEqual(body["n2SmInfo"]["acceptedQfiList"], [9])

            stored = self.mod._ue_contexts[(repr(peer), 1)]
            session = stored.pdu_sessions[5]
            self.assertEqual(session["state"], "active")
            self.assertEqual(session["an_ipv4"], "10.1.1.1")
            self.assertEqual(session["an_teid"], 0x3039)
        finally:
            self.mod._ue_contexts.pop((repr(peer), 1), None)

    def test_pdu_session_establishment_rejects_when_smf_fails(self):
        peer = ("192.0.2.22", 38412)
        context = self._registered_context(peer)
        self.mod._ue_contexts[(repr(peer), 1)] = context
        request = nas5g_codec.parse_pdu_session_establishment_request(
            bytes.fromhex("2e0501c1" "003f" "91" "21")
        )
        try:
            with mock.patch.object(
                self.mod, "request_json", return_value=(500, {"cause": "down"})
            ):
                downlink = self.mod._handle_pdu_session_establishment(
                    context, request
                )

            self.assertIsNotNone(downlink)
            message = ngap_codec.parse(downlink)
            self.assertEqual(message.name, "DownlinkNASTransport")
            protected_reject = message.ie("NAS-PDU")
            plain_reject = self._decrypt_downlink(context, protected_reject, 2)
            self.assertEqual(
                plain_reject,
                nas5g_codec.dl_nas_transport(5, bytes.fromhex("2e0501c36f")),
            )

            stored = self.mod._ue_contexts[(repr(peer), 1)]
            self.assertEqual(stored.pdu_sessions, {})
            self.assertEqual(stored.dl_count, 3)
        finally:
            self.mod._ue_contexts.pop((repr(peer), 1), None)

    def test_ue_context_release_retains_context_for_cm_idle(self):
        peer = ("192.0.2.26", 38412)
        connection = type("TestConnection", (), {"peer": peer})()
        guti = bytes(range(11))
        context = replace(
            self._registered_context(peer),
            guti=guti,
            pdu_sessions={
                5: {"state": "active", "sm_context_ref": "ref-1", "ue_ipv4": "10.60.0.7"}
            },
        )
        self.mod._ue_contexts[(repr(peer), 1)] = context
        calls = []

        def fake_request_json(method, url, body=None, timeout=None):
            calls.append((method, url, body))
            return 200, {"cause": "SUCCESS"}

        try:
            with mock.patch.object(
                self.mod, "request_json", side_effect=fake_request_json
            ):
                reply = self.mod.handle_n2_pdu(
                    ngap_codec.ue_context_release_request(41, 1), connection
                )
                message = ngap_codec.parse(reply)
                self.assertEqual(message.kind, ngap_codec.INITIATING)
                self.assertEqual(message.name, "UEContextReleaseCommand")
                self.assertEqual(message.procedure, ngap_codec.PROC_UE_CONTEXT_RELEASE)
                # CM-IDLE: SMF sessions kept, not released; user plane is
                # deactivated (upCnxState=DEACTIVATED) via N11.
                self.assertEqual(len(calls), 1)
                method, url, body = calls[0]
                self.assertEqual(method, "POST")
                self.assertIn("sm-contexts/ref-1/modify", url)
                self.assertEqual(body, {"upCnxState": "DEACTIVATED"})
                self.assertNotIn((repr(peer), 1), self.mod._ue_contexts)
                idle = self.mod._idle_contexts.get(guti.hex())
                self.assertIsNotNone(idle)
                self.assertTrue(idle.cm_idle)
                self.assertEqual(idle.pdu_sessions[5]["sm_context_ref"], "ref-1")
                # Repeat release is a no-op and keeps the idle context; no
                # additional SMF notification.
                self.mod.handle_n2_pdu(
                    ngap_codec.ue_context_release_request(41, 1), connection
                )
                self.assertEqual(len(calls), 1)
                self.assertIn(guti.hex(), self.mod._idle_contexts)
        finally:
            self.mod._idle_contexts.pop(guti.hex(), None)
            self.mod._ue_contexts.pop((repr(peer), 1), None)

    def test_ue_context_release_retains_by_guti_after_reassociation(self):
        # If the SCTP association was re-established between registration
        # and release, the peer port changes and the (peer, RAN ID) key
        # misses; the AMF ID (unique per context) must still match, and the
        # retained context is keyed by GUTI, not the gNB-reusable (peer, RAN ID).
        registered_peer = ("192.0.2.26", 50001)
        release_peer = ("192.0.2.26", 50002)
        release_connection = type("TestConnection", (), {"peer": release_peer})()
        guti = bytes(range(11, 22))
        context = replace(
            self._registered_context(registered_peer),
            guti=guti,
            pdu_sessions={
                1: {"state": "active", "sm_context_ref": "ref-2", "ue_ipv4": "10.60.0.2"}
            },
        )
        self.mod._ue_contexts[(repr(registered_peer), 1)] = context
        calls = []

        def fake_request_json(method, url, body=None, timeout=None):
            calls.append((method, url, body))
            return 200, {"cause": "SUCCESS"}

        try:
            with mock.patch.object(
                self.mod, "request_json", side_effect=fake_request_json
            ):
                reply = self.mod.handle_n2_pdu(
                    ngap_codec.ue_context_release_request(
                        41, 1,
                        cause=("radioNetwork", "radio-connection-with-ue-lost"),
                        pdu_session_ids=(1,),
                    ),
                    release_connection,
                )
                message = ngap_codec.parse(reply)
                self.assertEqual(message.kind, ngap_codec.INITIATING)
                self.assertEqual(message.name, "UEContextReleaseCommand")
                self.assertEqual(message.procedure, ngap_codec.PROC_UE_CONTEXT_RELEASE)
                # User plane deactivated at the SMF (upCnxState=DEACTIVATED)
                # while PDU sessions are retained for CM-IDLE.
                self.assertEqual(len(calls), 1)
                method, url, body = calls[0]
                self.assertEqual(method, "POST")
                self.assertIn("sm-contexts/ref-2/modify", url)
                self.assertEqual(body, {"upCnxState": "DEACTIVATED"})
                self.assertNotIn((repr(registered_peer), 1), self.mod._ue_contexts)
                self.assertIn(guti.hex(), self.mod._idle_contexts)
                self.assertNotIn((repr(release_peer), 1), self.mod._idle_contexts)
        finally:
            self.mod._idle_contexts.pop(guti.hex(), None)
            self.mod._ue_contexts.pop((repr(registered_peer), 1), None)

    def test_ue_context_release_retains_for_cm_idle(self):
        peer = ("192.0.2.28", 38412)
        connection = type("TestConnection", (), {"peer": peer})()
        guti = bytes(range(22, 33))
        context = replace(
            self._registered_context(peer),
            guti=guti,
            pdu_sessions={5: {"state": "active", "sm_context_ref": "ref-9",
                              "ue_ipv4": "10.60.0.9"}},
        )
        self.mod._ue_contexts[(repr(peer), 1)] = context
        calls = []

        def fake_request_json(method, url, body=None, timeout=None):
            calls.append((method, url, body))
            return 200, {"cause": "SUCCESS"}

        try:
            with mock.patch.object(
                self.mod, "request_json", side_effect=fake_request_json
            ):
                reply = self.mod.handle_n2_pdu(
                    ngap_codec.ue_context_release_request(
                        41, 1,
                        cause=("radioNetwork", "user-inactivity"),
                        pdu_session_ids=(5,),
                    ),
                    connection,
                )
            self.assertIsNotNone(reply)
            message = ngap_codec.parse(reply)
            self.assertEqual(message.kind, ngap_codec.INITIATING)
            self.assertEqual(message.name, "UEContextReleaseCommand")
            self.assertEqual(message.procedure, ngap_codec.PROC_UE_CONTEXT_RELEASE)
            # User plane deactivated at the SMF (upCnxState=DEACTIVATED)
            # while PDU sessions are retained for CM-IDLE.
            self.assertEqual(len(calls), 1)
            method, url, body = calls[0]
            self.assertEqual(method, "POST")
            self.assertIn("sm-contexts/ref-9/modify", url)
            self.assertEqual(body, {"upCnxState": "DEACTIVATED"})
            self.assertNotIn((repr(peer), 1), self.mod._ue_contexts)
            idle = self.mod._idle_contexts.get(guti.hex())
            self.assertIsNotNone(idle)
            self.assertTrue(idle.cm_idle)
            self.assertEqual(idle.pdu_sessions[5]["sm_context_ref"], "ref-9")
        finally:
            self.mod._idle_contexts.pop(guti.hex(), None)
            self.mod._ue_contexts.pop((repr(peer), 1), None)

    def test_reregistration_releases_idle_sessions_no_ip_leak(self):
        idle = replace(
            self._registered_context(("192.0.2.30", 38412)),
            guti=bytes(range(40, 51)),
            pdu_sessions={1: {"state": "active", "sm_context_ref": "idle-ref",
                             "ue_ipv4": "10.60.0.10"}},
        )
        self.mod._idle_contexts[idle.guti.hex()] = idle
        calls = []

        def fake_request_json(method, url, body=None, timeout=None):
            calls.append((method, url, body))
            return 200, {"cause": "SUCCESS"}

        try:
            with mock.patch.object(
                self.mod, "request_json", side_effect=fake_request_json
            ):
                released = self.mod._release_idle_for_identity(idle.supi)
            self.assertEqual(released, 1)
            self.assertEqual(len(calls), 1)
            self.assertTrue(calls[0][1].endswith(
                "/nsmf-pdusession/v1/sm-contexts/idle-ref/release"))
            self.assertNotIn(idle.guti.hex(), self.mod._idle_contexts)
        finally:
            self.mod._idle_contexts.pop(idle.guti.hex(), None)

    def test_deregistration_releases_idle_sessions_no_ip_leak(self):
        peer = ("192.0.2.31", 38412)
        connection = type("TestConnection", (), {
            "peer": peer, "send": lambda self, b: None})()
        registered = replace(
            self._registered_context(peer),
            pdu_sessions={1: {"state": "active", "sm_context_ref": "reg-ref",
                             "ue_ipv4": "10.60.0.11"}},
        )
        self.mod._ue_contexts[(repr(peer), 1)] = registered
        idle = replace(
            self._registered_context(("192.0.2.32", 38412)),
            guti=bytes(range(51, 62)),
            pdu_sessions={1: {"state": "active", "sm_context_ref": "idle-ref",
                             "ue_ipv4": "10.60.0.12"}},
        )
        self.mod._idle_contexts[idle.guti.hex()] = idle
        calls = []

        def fake_request_json(method, url, body=None, timeout=None):
            calls.append((method, url, body))
            return 200, {"cause": "SUCCESS"}

        try:
            with mock.patch.object(
                self.mod, "request_json", side_effect=fake_request_json
            ):
                self.mod._handle_deregistration_request(registered, b"\x00", connection)
            urls = [c[1] for c in calls]
            self.assertTrue(any(u.endswith("reg-ref/release") for u in urls))
            self.assertTrue(any(u.endswith("idle-ref/release") for u in urls))
            self.assertNotIn(idle.guti.hex(), self.mod._idle_contexts)
        finally:
            self.mod._idle_contexts.pop(idle.guti.hex(), None)
            self.mod._ue_contexts.pop((repr(peer), 1), None)

    def test_idle_context_survives_past_300s(self):
        guti = bytes(range(60, 71))
        idle = replace(
            self._registered_context(("192.0.2.33", 38412)),
            guti=guti,
            updated_at=time.time() - 400,
        )
        self.mod._idle_contexts[guti.hex()] = idle
        try:
            self.mod._prune_ue_contexts(time.time())
            self.assertIn(guti.hex(), self.mod._idle_contexts)
            stale = replace(idle, updated_at=time.time() - (self.mod.IDLE_TTL_SECONDS + 10))
            self.mod._idle_contexts[guti.hex()] = stale
            self.mod._prune_ue_contexts(time.time())
            self.assertNotIn(guti.hex(), self.mod._idle_contexts)
        finally:
            self.mod._idle_contexts.pop(guti.hex(), None)

    def test_idle_sessions_not_released_on_unauthenticated_registration(self):
        # Parse the fixed Registration Request only to confirm it routes to
        # authentication (identity_type == 1). The idle context is keyed by a
        # confirmed SUPI that the test chooses; the not-yet-authenticated
        # SUCI in the Initial UE Message must not match it.
        initial = ngap_codec.parse_initial_ue_message(INITIAL_UE_MESSAGE)
        registration = nas5g_codec.parse_registration_request(initial.nas_pdu)
        self.assertEqual(registration.identity_type, 1)
        supi = "imsi-001010000000999"
        guti = bytes(range(90, 101))
        idle = replace(
            self._registered_context(("192.0.2.50", 38412)),
            guti=guti,
            supi=supi,
            supi_or_suci=supi,
            pdu_sessions={1: {"state": "active", "sm_context_ref": "idle-ref",
                              "ue_ipv4": "10.60.0.50"}},
        )
        self.mod._idle_contexts[guti.hex()] = idle
        calls = []

        def fake_request_json(method, url, body=None, timeout=None):
            calls.append((method, url, body))
            return 200, {"auth_context_id": "auth-1", "rand": "11" * 16,
                         "autn": "22" * 16, "hxres_star": "33" * 16}

        peer = ("192.0.2.50", 38412)
        connection = type("TestConnection", (), {"peer": peer})()
        try:
            with mock.patch.object(self.mod, "_discover_ausf_url",
                                   return_value="http://ausf.test"), \
                    mock.patch.object(
                        self.mod, "request_json", side_effect=fake_request_json
                    ):
                # Authentication is only started (challenge), never completed.
                self.mod.handle_n2_pdu(INITIAL_UE_MESSAGE, connection)
            # Unauthenticated registration must not release retained sessions.
            self.assertIn(guti.hex(), self.mod._idle_contexts)
            self.assertFalse(
                any(c[1].endswith(
                    "/nsmf-pdusession/v1/sm-contexts/idle-ref/release") for c in calls)
            )
        finally:
            self.mod._idle_contexts.pop(guti.hex(), None)
            self.mod._ue_contexts.pop((repr(peer), 1), None)

    def test_idle_sessions_released_after_authentication_by_supi(self):
        supi = "imsi-001010000000999"
        guti = bytes(range(101, 112))
        idle = replace(
            self._registered_context(("192.0.2.52", 38412)),
            guti=guti,
            supi=supi,
            supi_or_suci=supi,
            pdu_sessions={1: {"state": "active", "sm_context_ref": "idle-ref",
                              "ue_ipv4": "10.60.0.52"}},
        )
        self.mod._idle_contexts[guti.hex()] = idle

        rand = bytes.fromhex("23553cbe9637a89d218ae64dae47bf35")
        autn = bytes.fromhex("ffeeddccbbaa99887766554433221100")
        res_star = bytes.fromhex("11" * 16)
        challenge = {
            "auth_context_id": "auth-9",
            "rand": rand.hex(),
            "autn": autn.hex(),
            "hxres_star": hxres_star(rand, res_star).hex(),
        }
        confirmation = {"supi": supi, "kseaf": "22" * 32}
        calls = []

        def fake_request_json(method, url, body=None, timeout=None):
            calls.append((method, url, body))
            if url.endswith("/5g-aka-confirmation"):
                return 200, confirmation
            if url.endswith("/ue-authentications"):
                return 200, challenge
            return 200, {"cause": "SUCCESS"}

        peer = ("192.0.2.52", 38412)
        connection = type("TestConnection", (), {"peer": peer})()
        auth_response = FGMMAuthenticationResponse()
        auth_response["RES"].set_val([0x2D, 16, res_star])
        auth_response["RES"].set_trans(False)

        try:
            with mock.patch.object(self.mod, "_discover_ausf_url",
                                   return_value="http://ausf.test"), \
                    mock.patch.object(
                        self.mod, "request_json", side_effect=fake_request_json
                    ):
                self.mod.handle_n2_pdu(INITIAL_UE_MESSAGE, connection)
                context = self.mod._ue_contexts[(repr(peer), 1)]
                self.mod.handle_n2_pdu(
                    uplink_nas_transport(
                        context.amf_ue_ngap_id, context.ran_ue_ngap_id,
                        auth_response.to_bytes(),
                    ),
                    connection,
                )
            # Authentication succeeded: retained sessions released by confirmed SUPI.
            self.assertNotIn(guti.hex(), self.mod._idle_contexts)
            self.assertTrue(
                any(c[1].endswith(
                    "/nsmf-pdusession/v1/sm-contexts/idle-ref/release") for c in calls)
            )
        finally:
            self.mod._idle_contexts.pop(guti.hex(), None)
            self.mod._ue_contexts.pop((repr(peer), 1), None)

    def test_idle_expiry_releases_smf_sessions_outside_lock(self):
        # Expire an idle context through the real prune path; its SMF sessions
        # must be released outside the context lock.
        supi = "imsi-001010000000998"
        guti = bytes(range(111, 122))
        idle = replace(
            self._registered_context(("192.0.2.54", 38412)),
            guti=guti, supi=supi, supi_or_suci=supi,
            pdu_sessions={1: {"state": "active", "sm_context_ref": "expire-ref",
                              "ue_ipv4": "10.60.0.54"}},
            updated_at=time.time() - (self.mod.IDLE_TTL_SECONDS + 10),
        )
        self.mod._idle_contexts[guti.hex()] = idle
        calls = []

        def fake_request_json(method, url, body=None, timeout=None):
            calls.append((method, url, body))
            return 200, {"cause": "SUCCESS"}

        try:
            with mock.patch.object(self.mod, "request_json", side_effect=fake_request_json):
                with self.mod._ue_context_lock:
                    refs = self.mod._prune_ue_contexts(time.time())
                # Real prune path removed the expired context and returned its
                # refs for release outside the lock (patch still active, lock
                # already released).
                self.assertNotIn(guti.hex(), self.mod._idle_contexts)
                self.assertEqual(refs, ["expire-ref"])
                for ref in refs:
                    self.mod._release_sm_context(ref)
                self.assertTrue(
                    any(c[1].endswith(
                        "/nsmf-pdusession/v1/sm-contexts/expire-ref/release") for c in calls)
                )
        finally:
            self.mod._idle_contexts.pop(guti.hex(), None)

    def test_registration_complete_sends_initial_context_setup(self):
        peer = ("192.0.2.24", 38412)
        connection = type("TestConnection", (), {"peer": peer})()
        context = replace(self._registered_context(peer), state="registration-pending")
        self.mod._ue_contexts[(repr(peer), 1)] = context
        plain = bytes.fromhex("7e0043")
        count = context.ul_count
        cipher = nea2_encrypt(context.knas_enc, count, 1, 0, plain)
        mac = nia2_mac(context.knas_int, count, 1, 0, bytes([count & 0xFF]) + cipher)
        protected = bytes([0x7E, 0x02]) + mac + bytes([count & 0xFF]) + cipher
        try:
            reply = self.mod.handle_n2_pdu(
                uplink_nas_transport(41, 1, protected), connection
            )
            self.assertIsNotNone(reply)
            message = ngap_codec.parse(reply)
            self.assertEqual(message.kind, ngap_codec.INITIATING)
            self.assertEqual(message.name, "InitialContextSetupRequest")
            self.assertEqual(message.procedure, ngap_codec.PROC_INITIAL_CONTEXT_SETUP)
            self.assertEqual(message.ie("AMF-UE-NGAP-ID"), 41)
            self.assertEqual(message.ie("RAN-UE-NGAP-ID"), 1)

            stored = self.mod._ue_contexts[(repr(peer), 1)]
            self.assertEqual(stored.state, "registered")
            self.assertTrue(stored.initial_context_setup_sent)
        finally:
            self.mod._ue_contexts.pop((repr(peer), 1), None)

    def test_setup_response_not_active_when_smf_modify_fails(self):
        peer = ("192.0.2.25", 38412)
        connection = type("TestConnection", (), {"peer": peer})()
        context = replace(
            self._registered_context(peer),
            pdu_sessions={5: {
                "state": "pending-an",
                "sm_context_ref": "ref-1",
                "ue_ipv4": "10.60.0.7",
                "cn_ipv4": "10.99.0.1",
                "cn_teid": 0x1234,
            }},
        )
        self.mod._ue_contexts[(repr(peer), 1)] = context
        transfer = NGAP_IEs.PDUSessionResourceSetupResponseTransfer
        transfer.reset_val()
        transfer.set_val({"dLQosFlowPerTNLInformation": {
            "uPTransportLayerInformation": ("gTPTunnel", {
                "transportLayerAddress": (0x0A010101, 32),
                "gTP-TEID": b"\x00\x00\x30\x39",
            }),
            "associatedQosFlowList": [{"qosFlowIdentifier": 9}],
        }})
        pdu = NGAP_PDU_Descriptions.NGAP_PDU
        pdu.set_val(("successfulOutcome", {
            "procedureCode": ngap_codec.PROC_PDU_SESSION_RESOURCE_SETUP,
            "criticality": "reject",
            "value": ("PDUSessionResourceSetupResponse", {"protocolIEs": [
                {"id": 10, "criticality": "reject", "value": ("AMF-UE-NGAP-ID", 41)},
                {"id": 85, "criticality": "reject", "value": ("RAN-UE-NGAP-ID", 1)},
                {"id": 75, "criticality": "ignore", "value": (
                    "PDUSessionResourceSetupListSURes",
                    [{
                        "pDUSessionID": 5,
                        "pDUSessionResourceSetupResponseTransfer": transfer.to_aper(),
                    }],
                )},
            ]}),
        }))
        try:
            with mock.patch.object(
                self.mod, "request_json", return_value=(500, {"cause": "down"})
            ):
                self.mod._handle_pdu_session_resource_setup_response(
                    pdu.to_aper(), connection
                )

            stored = self.mod._ue_contexts[(repr(peer), 1)]
            self.assertEqual(stored.pdu_sessions[5]["state"], "failed")
            self.assertEqual(stored.pdu_sessions[5]["an_teid"], 0x3039)
        finally:
            self.mod._ue_contexts.pop((repr(peer), 1), None)

    def test_uplink_nas_transport_establishment_reaches_smf(self):
        # Real UEs send 5GSM inside a security-protected UL NAS
        # TRANSPORT (0x67) payload container, not as a standalone
        # top-level 5GSM PDU. Build the UL message the way UERANSIM
        # does (NEA2/NIA2 uplink, bearer 1, direction 0) and drive it
        # through handle_n2_pdu.
        peer = ("192.0.2.23", 38412)
        connection = type("TestConnection", (), {"peer": peer})()
        context = self._registered_context(peer)
        self.mod._ue_contexts[(repr(peer), 1)] = context
        # Inner 5GSM EPD is 0x2E.
        sm = bytes.fromhex("2e0501c1" "003f" "91" "21" "28020000")
        plain_transport = (
            bytes([0x7E, 0x00, 0x67, 0x01])
            + len(sm).to_bytes(2, "big")
            + sm
            + bytes([0x12, 0x05, 0x81, 0x22, 0x04, 0x01, 0x01, 0x02, 0x03])
            + bytes([0x25, 0x08])
            + b"internet"
        )
        count = context.ul_count
        cipher = nea2_encrypt(context.knas_enc, count, 1, 0, plain_transport)
        mac = nia2_mac(
            context.knas_int, count, 1, 0, bytes([count & 0xFF]) + cipher
        )
        protected = bytes([0x7E, 0x02]) + mac + bytes([count & 0xFF]) + cipher
        calls = []

        def fake_request_json(method, url, body=None, timeout=None):
            calls.append((method, url, body))
            return 201, {
                "smContextRef": "ref-1",
                "ipv4Address": "10.60.0.7",
                "n2SmInfo": {
                    "cnTunnelInfo": {"ipv4Addr": "10.99.0.1", "teid": "4660"},
                    "qfiList": [9],
                    "qosProfiles": [{"5qi": 9}],
                },
            }

        try:
            with mock.patch.object(
                self.mod, "request_json", side_effect=fake_request_json
            ):
                setup = self.mod.handle_n2_pdu(
                    uplink_nas_transport(41, 1, protected), connection
                )

            self.assertIsNotNone(setup)
            message = ngap_codec.parse(setup)
            self.assertEqual(message.name, "PDUSessionResourceSetupRequest")
            self.assertEqual(len(calls), 1)
            self.assertTrue(
                calls[0][1].endswith("/nsmf-pdusession/v1/sm-contexts")
            )

            stored = self.mod._ue_contexts[(repr(peer), 1)]
            self.assertEqual(stored.ul_count, count + 1)
            self.assertEqual(stored.pdu_sessions[5]["state"], "pending-an")
            self.assertEqual(stored.pdu_sessions[5]["ue_ipv4"], "10.60.0.7")
        finally:
            self.mod._ue_contexts.pop((repr(peer), 1), None)


if __name__ == "__main__":
    unittest.main(verbosity=2)
