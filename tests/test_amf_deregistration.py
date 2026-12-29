"""UE-initiated de-registration at the AMF (TS 24.501 §5.5.2.2)."""
import sys
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_nodes as nodes  # noqa: E402  (sets up paths and AMF helpers)

PEER = ("192.0.2.30", 38412)


class Connection:
    peer = PEER

    def __init__(self):
        self.sent = []

    def send(self, pdu):
        self.sent.append(pdu)


class Deregistration(unittest.TestCase):
    def setUp(self):
        self.mod = nodes.amf_server
        helper = nodes.AMF("test_health_is_honest_about_n2")
        helper.mod = self.mod
        base = helper._registered_context(PEER)
        self.context = replace(base, state="registered", pdu_sessions={
            1: {"state": "active", "sm_context_ref": "ref-9", "ue_ipv4": "10.61.0.2"}})
        self.key = (repr(PEER), 1)
        self.mod._ue_contexts[self.key] = self.context
        self.addCleanup(self.mod._ue_contexts.pop, self.key, None)

    def protected(self, plain):
        c, count = self.context, self.context.ul_count
        cipher = nodes.nea2_encrypt(c.knas_enc, count, 1, 0, plain)
        sn = bytes([count & 0xFF])
        mac = nodes.nia2_mac(c.knas_int, count, 1, 0, sn + cipher)
        return bytes([0x7E, 0x02]) + mac + sn + cipher

    def deliver(self, nas_pdu):
        connection, calls = Connection(), []

        def fake(method, url, body=None, timeout=None):
            calls.append(url)
            return 200, {}

        with mock.patch.object(self.mod, "request_json", side_effect=fake):
            reply = self.mod.handle_n2_pdu(
                nodes.uplink_nas_transport(41, 1, nas_pdu), connection)
        return reply, connection.sent, calls

    def assert_release_command(self, reply):
        message = nodes.ngap_codec.parse(reply)
        self.assertEqual(message.name, "UEContextReleaseCommand")
        self.assertEqual(message.procedure, 41)

    def test_normal_deregistration_releases_accepts_and_commands_release(self):
        # 0x71: ngKSI 7, normal de-registration, 3GPP access
        reply, sent, calls = self.deliver(self.protected(bytes.fromhex("7e004571")))
        self.assertEqual(len(calls), 1)
        self.assertTrue(calls[0].endswith("/sm-contexts/ref-9/release"))
        self.assertEqual(len(sent), 1)
        self.assertEqual(nodes.ngap_codec.parse(sent[0]).name, "DownlinkNASTransport")
        self.assert_release_command(reply)
        self.assertNotIn(self.key, self.mod._ue_contexts)

    def test_switch_off_sends_no_accept(self):
        # 0x09: switch off, 3GPP access
        reply, sent, calls = self.deliver(self.protected(bytes.fromhex("7e004509")))
        self.assertEqual(sent, [])
        self.assertEqual(len(calls), 1)
        self.assert_release_command(reply)

    def test_unprotected_request_is_ignored(self):
        reply, sent, calls = self.deliver(bytes.fromhex("7e004571"))
        self.assertIsNone(reply)
        self.assertEqual((sent, calls), ([], []))
        self.assertIn(self.key, self.mod._ue_contexts)


if __name__ == "__main__":
    unittest.main()
