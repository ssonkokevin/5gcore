import os
import socket
import sys
import threading
import time
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from corelib.pfcp import decode_header, decode_ies, encode_f_seid, encode_header, encode_ie  # noqa: E402
from smf.src.smf_server import PFCPClient, UPFSelector  # noqa: E402
from upf.src.pfcp_server import PFCPServer  # noqa: E402


class LocalPFCPTransport:
    def __init__(self, server, peer):
        self.server = server
        self.peer = peer
        self.sent = None
        self.response = None

    def getsockname(self):
        return self.peer

    def send(self, packet):
        self.sent = packet
        self.response = self.server.handle_packet(packet, self.peer)

    def recv(self, _size):
        if self.response is None:
            raise TimeoutError("UPF did not answer the PFCP request")
        return self.response


class UPFPFCPIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.server = PFCPServer(
            node_id="upf.test.local",
            n4_address="192.0.2.20",
            n3_address="192.0.2.21",
        )
        self.transport = LocalPFCPTransport(self.server, ("192.0.2.10", 8805))
        self.client = PFCPClient({})
        self.client._get_socket = lambda _ip, _port: self.transport
        self.assertTrue(self.client.association_setup("192.0.2.20", 8805))
        self.context = SimpleNamespace(
            cp_f_seid=0,
            up_f_seid=0,
            qos_flows=[],
            ue_ipv4="10.60.0.2",
            dnn="internet",
            pdr_counter=1,
            far_counter=1,
            qer_counter=1,
            urr_counter=1,
            session_ambr={"uplink": "1000000", "downlink": "2000000"},
            charging_id=None,
        )

    def test_compose_address_overrides_select_the_custom_upf(self):
        topology = ROOT / "smf" / "config" / "upf_topology.json"
        with patch.dict(
            os.environ,
            {
                "N4_SMF_UPF_ADDR": "custom-upf",
                "PFCP_PORT": "8805",
                "N3_UPF_ADDR": "192.0.2.21",
            },
        ):
            selector = UPFSelector(str(topology))

        selected = selector.select_upf("internet", {})
        self.assertEqual(selected["ipv4"], "custom-upf")
        self.assertEqual(selected["n3_ipv4"], "192.0.2.21")
        self.assertEqual(selected["n4_port"], 8805)
        self.assertEqual(len(selector.topology["upfs"]), 1)

    def test_create_modify_and_delete_pfcp_session(self):
        success, response = self.client.session_establishment(
            "192.0.2.20", 8805, self.context
        )

        self.assertTrue(success)
        self.assertIn("up_f_seid", response)
        self.assertEqual(self.context.upf_n3_ipv4, "192.0.2.21")
        self.assertEqual(self.context.upf_n3_teid, "1")
        session = self.server.sessions[self.context.up_f_seid]
        self.assertEqual(set(session.pdrs), {1, 2})
        self.assertEqual(set(session.fars), {1, 2})
        self.assertEqual(set(session.qers), {1, 2})
        self.assertEqual(session.pdrs[1]["local_fteid"]["teid"], 1)

        self.assertTrue(
            self.client.session_modification(
                "192.0.2.20", 8805, self.context, "0x01020304", "192.0.2.30"
            )
        )
        downlink_far = self.server.sessions[self.context.up_f_seid].fars[2]
        self.assertEqual(downlink_far["apply_action"], 2)
        forwarding = downlink_far["forwarding_parameters"]
        outer_header = next(ie for ie in forwarding if ie["type"] == 84)
        self.assertEqual(outer_header["data"], bytes.fromhex("010001020304c000021e"))

        self.assertTrue(
            self.client.session_deletion("192.0.2.20", 8805, self.context)
        )
        self.assertNotIn(self.context.up_f_seid, self.server.sessions)

    def test_retransmitted_establishment_reuses_cached_response(self):
        success, _ = self.client.session_establishment(
            "192.0.2.20", 8805, self.context
        )
        self.assertTrue(success)
        first_response = self.transport.response

        retry_response = self.server.handle_packet(
            self.transport.sent, self.transport.peer
        )

        self.assertEqual(retry_response, first_response)
        self.assertEqual(len(self.server.sessions), 1)

    def test_second_establishment_after_first_succeeds(self):
        # Regression: the first session's DL PDR has local_fteid=None; TEID
        # allocation for a second session must not trip over it.
        def fresh_context(cp_f_seid, ue_ipv4):
            return SimpleNamespace(
                cp_f_seid=cp_f_seid,
                up_f_seid=0,
                qos_flows=[],
                ue_ipv4=ue_ipv4,
                dnn="internet",
                pdr_counter=1,
                far_counter=1,
                qer_counter=1,
                urr_counter=1,
                session_ambr={"uplink": "1000000", "downlink": "2000000"},
                charging_id=None,
            )

        first, _ = self.client.session_establishment(
            "192.0.2.20", 8805, fresh_context(0x1111, "10.60.0.2")
        )
        self.assertTrue(first)

        second, _ = self.client.session_establishment(
            "192.0.2.20", 8805, fresh_context(0x2222, "10.60.0.3")
        )
        self.assertTrue(second)
        self.assertEqual(len(self.server.sessions), 2)

        teids = {
            pdr["local_fteid"]["teid"]
            for session in self.server.sessions.values()
            for pdr in session.pdrs.values()
            if pdr.get("local_fteid")
        }
        self.assertEqual(len(teids), 2)

    def test_new_establishment_prunes_orphan_session_for_same_ue_ip(self):
        # Problem 35: after an SMF restart its old PFCP sessions
        # are orphaned at the UPF (never deleted). A new session
        # for the same UE IPv4 must supersede the orphan, or
        # DL lookup-by-UE-IP returns the stale session's FAR.
        def fresh_context(cp_f_seid, ue_ipv4):
            return SimpleNamespace(
                cp_f_seid=cp_f_seid,
                up_f_seid=0,
                qos_flows=[],
                ue_ipv4=ue_ipv4,
                dnn="internet",
                pdr_counter=1,
                far_counter=1,
                qer_counter=1,
                urr_counter=1,
                session_ambr={"uplink": "1000000", "downlink": "2000000"},
                charging_id=None,
            )

        orphan = fresh_context(0x1111, "10.60.0.2")
        established, _ = self.client.session_establishment(
            "192.0.2.20", 8805, orphan
        )
        self.assertTrue(established)
        orphan_seid = orphan.up_f_seid

        replacement = fresh_context(0x2222, "10.60.0.2")
        established, _ = self.client.session_establishment(
            "192.0.2.20", 8805, replacement
        )
        self.assertTrue(established)
        self.assertNotEqual(orphan_seid, replacement.up_f_seid)
        self.assertNotIn(orphan_seid, self.server.sessions)
        self.assertEqual(len(self.server.sessions), 1)

        session, pdr = self.server.lookup_by_ue_ipv4("10.60.0.2")
        self.assertIsNotNone(pdr)
        self.assertEqual(session.up_seid, replacement.up_f_seid)

        other = fresh_context(0x3333, "10.60.0.3")
        established, _ = self.client.session_establishment(
            "192.0.2.20", 8805, other
        )
        self.assertTrue(established)
        self.assertEqual(len(self.server.sessions), 2)

    def test_malformed_rule_is_rejected_without_creating_session(self):
        cp_seid = 0x0102030405060708
        payload = (
            encode_ie(57, encode_f_seid(cp_seid, "192.0.2.10"))
            + encode_ie(1, encode_ie(56, b"\x00"))
            + encode_ie(
                3,
                encode_ie(108, (1).to_bytes(4, "big")) + encode_ie(44, b"\x01"),
            )
        )
        request = encode_header(50, 77, len(payload), seid=0) + payload

        response = self.server.handle_packet(request, self.transport.peer)

        self.assertIsNotNone(response)
        response_header = decode_header(response)
        response_ies = decode_ies(response[response_header["header_length"]:])
        self.assertEqual(response_header["seid"], cp_seid)
        self.assertEqual(next(ie["data"] for ie in response_ies if ie["type"] == 19), b"\x40")
        self.assertFalse(self.server.sessions)


class PFCPServeLoopResilienceTests(unittest.TestCase):
    def test_handler_exception_does_not_kill_listener(self):
        server = PFCPServer(
            node_id="upf.test.local",
            n4_address="127.0.0.1",
            n3_address="127.0.0.1",
        )
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()

        original_handle = server.handle_packet
        calls = []

        def flaky(packet, peer):
            calls.append(packet)
            if len(calls) == 1:
                raise RuntimeError("simulated handler failure")
            return original_handle(packet, peer)

        server.handle_packet = flaky
        stop = threading.Event()
        thread = threading.Thread(
            target=server.serve_forever,
            args=("127.0.0.1", port, stop),
            daemon=True,
        )
        thread.start()
        try:
            junk = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            junk.sendto(b"junk-packet", ("127.0.0.1", port))
            junk.close()

            deadline = time.time() + 5
            while not calls and time.time() < deadline:
                time.sleep(0.05)
            self.assertEqual(len(calls), 1)
            self.assertTrue(thread.is_alive())

            client = PFCPClient({})
            self.assertTrue(client.association_setup("127.0.0.1", port))
            for sock in client.sockets.values():
                sock.close()
        finally:
            stop.set()
            thread.join(timeout=5)
        self.assertFalse(thread.is_alive())


if __name__ == "__main__":
    unittest.main()
