"""Minimal GTP-U forwarding tests for the custom UPF.

    python -m unittest tests.test_upf_forwarding

Drives a real PFCP establishment/modification through the SMF
PFCPClient against PFCPServer, then exercises GTPUForwarder decisions:
UL decapsulation + UE-IP validation + N6 injection, DL lookup by UE IP
with FAR/outer-header handling, echo replies, drop cases, and cleanup
on PFCP session deletion.
"""

import ipaddress
import struct
import sys
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from smf.src.smf_server import PFCPClient  # noqa: E402
from upf.src import gtpu_forward  # noqa: E402
from upf.src.gtpu_forward import (  # noqa: E402
    GTPUForwarder,
    GtpuError,
    decode_gtpu,
    enable_ip_forward,
    encode_gtpu,
    forwarding_rules,
    iptables_best_effort,
    ipv4_addrs,
    run_best_effort,
)
from upf.src.pfcp_server import PFCPServer  # noqa: E402

UE_IP = "10.60.0.2"
GNB_IP = "10.1.1.1"
GNB_TEID = 12345


class LocalPFCPTransport:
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


def ipv4_packet(src, dst, payload=b"\x00" * 8):
    total = 20 + len(payload)
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, total, 1, 0, 64, 17, 0,
        ipaddress.IPv4Address(src).packed,
        ipaddress.IPv4Address(dst).packed,
    )
    return header + payload


class UPFForwardingTests(unittest.TestCase):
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
            ue_ipv4=UE_IP,
            dnn="internet",
            pdr_counter=1,
            far_counter=1,
            qer_counter=1,
            urr_counter=1,
            session_ambr={"uplink": "1000000", "downlink": "2000000"},
            charging_id=None,
        )
        success, _resp = self.client.session_establishment("192.0.2.20", 8805, self.context)
        self.assertTrue(success)
        session = self.server.sessions[self.context.up_f_seid]
        self.ul_teid = session.pdrs[1]["local_fteid"]["teid"]

        self.sent_n3 = []
        self.injected_n6 = []
        self.forwarder = GTPUForwarder(
            self.server,
            send_n3=lambda data, addr: self.sent_n3.append((data, addr)),
            inject_n6=self.injected_n6.append,
        )

    def test_ul_packet_decapsulated_and_injected(self):
        inner = ipv4_packet(UE_IP, "8.8.8.8")
        self.forwarder.handle_n3_packet(
            encode_gtpu(self.ul_teid, inner), ("10.1.1.1", 2152)
        )
        self.assertEqual(self.injected_n6, [inner])
        self.assertEqual(self.forwarder.ul_forwarded, 1)

    def test_ul_unknown_teid_dropped(self):
        inner = ipv4_packet(UE_IP, "8.8.8.8")
        self.forwarder.handle_n3_packet(encode_gtpu(9999, inner), ("10.1.1.1", 2152))
        self.assertEqual(self.injected_n6, [])

    def test_ul_spoofed_source_dropped(self):
        inner = ipv4_packet("10.60.9.9", "8.8.8.8")
        self.forwarder.handle_n3_packet(
            encode_gtpu(self.ul_teid, inner), ("10.1.1.1", 2152)
        )
        self.assertEqual(self.injected_n6, [])

    def test_dl_dropped_while_dl_far_is_drop(self):
        packet = ipv4_packet("8.8.8.8", UE_IP)
        self.forwarder.handle_n6_packet(packet)
        self.assertEqual(self.sent_n3, [])

    def test_dl_forwarded_after_far_modify(self):
        self.assertTrue(
            self.client.session_modification(
                "192.0.2.20", 8805, self.context, str(GNB_TEID), GNB_IP
            )
        )
        packet = ipv4_packet("8.8.8.8", UE_IP)
        self.forwarder.handle_n6_packet(packet)

        self.assertEqual(len(self.sent_n3), 1)
        data, addr = self.sent_n3[0]
        self.assertEqual(addr, (GNB_IP, 2152))
        msg = decode_gtpu(data)
        self.assertEqual(msg.msg_type, 0xFF)
        self.assertEqual(msg.teid, GNB_TEID)
        self.assertEqual(msg.payload, packet)

    def test_dl_unknown_ue_ip_dropped(self):
        self.assertTrue(
            self.client.session_modification(
                "192.0.2.20", 8805, self.context, str(GNB_TEID), GNB_IP
            )
        )
        self.forwarder.handle_n6_packet(ipv4_packet("8.8.8.8", "10.60.7.7"))
        self.assertEqual(self.sent_n3, [])

    def test_echo_request_answered(self):
        request = encode_gtpu(0, b"", msg_type=0x01, seq=7)
        # encode_gtpu only adds the optional field for echo responses;
        # build the request with S flag manually.
        request = struct.pack("!BBHIHBB", 0x32, 0x01, 0, 0, 7, 0, 0)
        self.forwarder.handle_n3_packet(request, ("10.1.1.1", 2152))
        self.assertEqual(len(self.sent_n3), 1)
        data, addr = self.sent_n3[0]
        self.assertEqual(addr, ("10.1.1.1", 2152))
        msg = decode_gtpu(data)
        self.assertEqual(msg.msg_type, 0x02)
        self.assertEqual(msg.seq, 7)

    def test_malformed_packets_dropped_without_raising(self):
        self.forwarder.handle_n3_packet(b"\x00\x01", ("10.1.1.1", 2152))
        self.forwarder.handle_n3_packet(b"", ("10.1.1.1", 2152))
        self.forwarder.handle_n6_packet(b"\x45\x00")
        self.assertEqual(self.injected_n6, [])
        self.assertEqual(self.sent_n3, [])
        self.assertGreater(self.forwarder.dropped, 0)

    def test_session_deletion_stops_forwarding(self):
        self.assertTrue(
            self.client.session_modification(
                "192.0.2.20", 8805, self.context, str(GNB_TEID), GNB_IP
            )
        )
        self.assertTrue(
            self.client.session_deletion("192.0.2.20", 8805, self.context)
        )
        self.assertEqual(self.server.lookup_by_teid(self.ul_teid), (None, None))

        inner = ipv4_packet(UE_IP, "8.8.8.8")
        self.forwarder.handle_n3_packet(
            encode_gtpu(self.ul_teid, inner), ("10.1.1.1", 2152)
        )
        self.forwarder.handle_n6_packet(ipv4_packet("8.8.8.8", UE_IP))
        self.assertEqual(self.injected_n6, [])
        self.assertEqual(self.sent_n3, [])

    def test_far_destination_extraction(self):
        self.assertEqual(PFCPServer.far_destination(None), (None, None, None))
        self.assertEqual(PFCPServer.far_destination({}), (None, None, None))


class PFCPReassociationTests(unittest.TestCase):
    def test_establishment_self_heals_after_upf_restart(self):
        # UPF restart alone: fresh server state (no associations, no
        # sessions) while the SMF client still caches its association.
        # First establishment attempt is REQUEST_REJECTED; the client
        # must re-associate and retry with a fresh sequence.
        server = PFCPServer(
            node_id="upf.test.local", n4_address="192.0.2.20", n3_address="192.0.2.21"
        )
        transport = LocalPFCPTransport(server, ("192.0.2.10", 8805))
        client = PFCPClient({})
        client._get_socket = lambda _ip, _port: transport
        self.assertTrue(client.association_setup("192.0.2.20", 8805))

        def fresh_context():
            return SimpleNamespace(
                cp_f_seid=0, up_f_seid=0, qos_flows=[], ue_ipv4=UE_IP,
                dnn="internet", pdr_counter=1, far_counter=1, qer_counter=1,
                urr_counter=1, session_ambr={"uplink": "1000000", "downlink": "2000000"},
                charging_id=None,
            )

        ok, _ = client.session_establishment("192.0.2.20", 8805, fresh_context())
        self.assertTrue(ok)

        # Simulate UPF process restart: brand-new control-plane state.
        server.sessions.clear()
        server.associations.clear()
        server._transactions.clear()
        self.assertTrue(client.associations.get("192.0.2.20"))  # stale SMF cache

        ok, _ = client.session_establishment("192.0.2.20", 8805, fresh_context())
        self.assertTrue(ok)


class GtpuListenerWiringTests(unittest.TestCase):
    def test_forwarder_published_to_holder_before_listener_serves(self):
        # Regression: gtpu_listener only returns at shutdown, so the
        # holder must be filled via the forwarder_ready callback at
        # creation time, or dl_reader discards every DL packet.
        sys.path.insert(0, str(ROOT / "upf" / "src"))
        import upf_server

        server = PFCPServer(
            node_id="upf.test.local", n4_address="192.0.2.20", n3_address="192.0.2.21"
        )
        holder = {"forwarder": None}
        stop = threading.Event()
        thread = threading.Thread(
            target=upf_server.gtpu_listener,
            args=(0, stop, server, None),
            kwargs={
                "forwarder_ready": lambda f: holder.__setitem__("forwarder", f),
            },
            daemon=True,
        )
        thread.start()
        try:
            for _ in range(100):
                if holder["forwarder"] is not None:
                    break
                threading.Event().wait(0.01)
            self.assertIsNotNone(holder["forwarder"])
            self.assertTrue(hasattr(holder["forwarder"], "handle_n6_packet"))
        finally:
            stop.set()
            thread.join(timeout=2)


class GtpuCodecTests(unittest.TestCase):
    def test_g_pdu_round_trip(self):
        payload = ipv4_packet(UE_IP, "8.8.8.8")
        msg = decode_gtpu(encode_gtpu(0x3039, payload))
        self.assertEqual(msg.msg_type, 0xFF)
        self.assertEqual(msg.teid, 0x3039)
        self.assertEqual(msg.payload, payload)
        self.assertEqual(ipv4_addrs(payload), (UE_IP, "8.8.8.8"))

    def test_decode_rejects_short_and_bad_version(self):
        with self.assertRaises(GtpuError):
            decode_gtpu(b"\x30\xff")
        with self.assertRaises(GtpuError):
            decode_gtpu(b"\xff\xff\x00\x00\x00\x00\x00\x00")

    def test_decode_skips_pdu_session_container_extension_header(self):
        # Mirror of the VM capture: flags 0x34 (E bit set), TEID 3,
        # optional field with Next Extension Header Type 0x85, one
        # 4-octet extension header (01 10 09 00), then the inner IP.
        payload = ipv4_packet(UE_IP, "8.8.8.8")
        header = struct.pack("!BBHIHBB", 0x34, 0xFF, len(payload) + 8, 3, 0, 0, 0x85)
        ext = bytes((0x01, 0x10, 0x09, 0x00))
        msg = decode_gtpu(header + ext + payload)
        self.assertEqual(msg.msg_type, 0xFF)
        self.assertEqual(msg.teid, 3)
        self.assertEqual(msg.payload, payload)
        self.assertEqual(ipv4_addrs(msg.payload), (UE_IP, "8.8.8.8"))

    def test_decode_rejects_truncated_extension_header(self):
        payload = ipv4_packet(UE_IP, "8.8.8.8")
        header = struct.pack("!BBHIHBB", 0x34, 0xFF, len(payload) + 8, 3, 0, 0, 0x85)
        with self.assertRaises(GtpuError):
            decode_gtpu(header + payload)


class NetworkSetupRobustnessTests(unittest.TestCase):
    def test_run_best_effort_missing_binary_does_not_raise(self):
        # Regression: the UPF image has no sysctl binary; a missing
        # helper must warn, never crash UPF startup.
        self.assertFalse(run_best_effort(["definitely-missing-binary-upf-test"]))

    def test_run_best_effort_success(self):
        self.assertTrue(run_best_effort([sys.executable, "-c", "pass"]))

    def test_enable_ip_forward_never_raises(self):
        self.assertIsInstance(enable_ip_forward(), bool)

    def test_iptables_falls_back_to_legacy(self):
        calls = []

        def fake_run(cmd):
            calls.append(cmd)
            return cmd[0] == "iptables-legacy"

        original = gtpu_forward.run_best_effort
        gtpu_forward.run_best_effort = fake_run
        try:
            self.assertTrue(iptables_best_effort(["-t", "nat", "-L"]))
        finally:
            gtpu_forward.run_best_effort = original
        self.assertEqual(calls[0][0], "iptables")
        self.assertEqual(calls[1][0], "iptables-legacy")
        self.assertEqual(calls[1][1:], ["-t", "nat", "-L"])

    def test_forwarding_rules_tokenisation(self):
        # Regression: "-POSTROUTING" as one token is parsed by iptables
        # as "-P OSTROUTING" and rejected; it must be "-A","POSTROUTING".
        rules = forwarding_rules("10.60.0.0/16", "gtpu0")
        self.assertEqual(
            rules[0],
            ["-t", "nat", "-A", "POSTROUTING", "-s", "10.60.0.0/16",
             "!", "-o", "gtpu0", "-j", "MASQUERADE"],
        )
        self.assertEqual(rules[1], ["-A", "FORWARD", "-i", "gtpu0", "-j", "ACCEPT"])
        self.assertEqual(rules[2], ["-A", "FORWARD", "-o", "gtpu0", "-j", "ACCEPT"])


if __name__ == "__main__":
    unittest.main()
