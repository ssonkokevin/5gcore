"""UE-requested PDU session release (TS 23.502 §4.3.4.2, TS 24.501 §6.4.3)."""
import sys
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_nodes as nodes  # noqa: E402  (sets up paths and AMF helpers)

from pycrate_mobile.TS24501_FGMM import FGMMDLNASTransport  # noqa: E402

PEER = ("192.0.2.31", 38412)


def ul_nas_transport(sm_type, psi=1, pti=5):
    sm = bytes([0x2E, psi, pti, sm_type])
    return bytes([0x7E, 0x00, 0x67, 0x01]) + len(sm).to_bytes(2, "big") + sm + bytes([0x12, psi])


class Connection:
    peer = PEER


class PduSessionRelease(unittest.TestCase):
    def setUp(self):
        self.mod = nodes.amf_server
        helper = nodes.AMF("test_health_is_honest_about_n2")
        helper.mod = self.mod
        self.context = replace(helper._registered_context(PEER), pdu_sessions={
            1: {"state": "active", "sm_context_ref": "ref-7", "ue_ipv4": "10.61.0.2"}})
        self.key = (repr(PEER), 1)
        self.mod._ue_contexts[self.key] = self.context
        self.addCleanup(self.mod._ue_contexts.pop, self.key, None)

    def deliver(self, plain, status=200):
        c = self.mod._ue_contexts[self.key]
        cipher = nodes.nea2_encrypt(c.knas_enc, c.ul_count, 1, 0, plain)
        sn = bytes([c.ul_count & 0xFF])
        nas = bytes([0x7E, 0x02]) + nodes.nia2_mac(c.knas_int, c.ul_count, 1, 0, sn + cipher) + sn + cipher
        calls = []

        def fake(method, url, body=None, timeout=None):
            calls.append(url)
            return status, {}

        with mock.patch.object(self.mod, "request_json", side_effect=fake):
            reply = self.mod.handle_n2_pdu(
                nodes.uplink_nas_transport(41, 1, nas), Connection())
        return reply, calls

    def sm_inside(self, nas_pdu):
        """Verify and decipher a downlink NAS PDU and return the 5GSM message."""
        c = self.context
        sn, payload = nas_pdu[6:7], nas_pdu[7:]
        self.assertEqual(nas_pdu[2:6], nodes.nia2_mac(c.knas_int, c.dl_count, 1, 1, sn + payload))
        plain = nodes.nea2_decrypt(c.knas_enc, c.dl_count, 1, 1, payload)
        message = FGMMDLNASTransport()
        message.from_bytes(plain)
        self.assertEqual(message["PDUSessID"]["PDUSessID"].get_val(), 1)
        return message["PayloadContainer"]["V"].to_bytes()

    def test_release_frees_the_session_and_commands_gnb_and_ue(self):
        reply, calls = self.deliver(ul_nas_transport(0xD1))
        self.assertTrue(calls[0].endswith("/sm-contexts/ref-7/release"))
        message = nodes.ngap_codec.parse(reply)
        self.assertEqual((message.name, message.procedure),
                         ("PDUSessionResourceReleaseCommand", 28))
        item = message.ie("PDUSessionResourceToReleaseListRelCmd")[0]
        self.assertEqual(item["pDUSessionID"], 1)
        # pycrate decodes the contained transfer while parsing the PDU.
        self.assertEqual(item["pDUSessionResourceReleaseCommandTransfer"],
                         ("PDUSessionResourceReleaseCommandTransfer",
                          {"cause": ("nas", "normal-release")}))
        self.assertEqual(self.sm_inside(message.ie("NAS-PDU")),
                         bytes([0x2E, 1, 5, 0xD3, 36]))
        stored = self.mod._ue_contexts[self.key]
        self.assertEqual((stored.state, stored.pdu_sessions, stored.dl_count),
                         ("registered", {}, 3))

        # The UE's Release Complete is accepted and changes nothing.
        reply, calls = self.deliver(ul_nas_transport(0xD4))
        self.assertEqual((reply, calls), (None, []))
        self.assertEqual(self.mod._ue_contexts[self.key].state, "registered")

    def test_smf_failure_keeps_the_session_and_rejects(self):
        reply, _ = self.deliver(ul_nas_transport(0xD1), status=500)
        message = nodes.ngap_codec.parse(reply)
        self.assertEqual(message.name, "DownlinkNASTransport")
        self.assertEqual(self.sm_inside(message.ie("NAS-PDU")),
                         bytes([0x2E, 1, 5, 0xD2, 31]))
        self.assertIn(1, self.mod._ue_contexts[self.key].pdu_sessions)

    def test_unknown_session_is_rejected_without_calling_the_smf(self):
        self.mod._ue_contexts[self.key] = self.context = replace(self.context, pdu_sessions={})
        reply, calls = self.deliver(ul_nas_transport(0xD1))
        self.assertEqual(calls, [])
        self.assertEqual(self.sm_inside(nodes.ngap_codec.parse(reply).ie("NAS-PDU")),
                         bytes([0x2E, 1, 5, 0xD2, 43]))


if __name__ == "__main__":
    unittest.main()
