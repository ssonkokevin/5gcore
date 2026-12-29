"""Minimal GTP-U forwarding tests for the custom UPF.

    python -m unittest tests.test_upf_forwarding

Drives a real PFCP establishment/modification through the SMF
PFCPClient against PFCPServer, then exercises GTPUForwarder decisions:
UL decapsulation + UE-IP validation + N6 injection, DL lookup by UE IP
with FAR/outer-header handling, echo replies, drop cases, and cleanup
on PFCP session deletion.
"""

import ipaddress
import os
import socket
import struct
import sys
import threading
import time
import unittest
from unittest import mock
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


class QEREnforcementTests(unittest.TestCase):
    def setUp(self):
        self.server = PFCPServer(
            node_id="upf.test.local", n4_address="192.0.2.20", n3_address="192.0.2.21"
        )
        self.transport = LocalPFCPTransport(self.server, ("192.0.2.10", 8805))
        self.client = PFCPClient({})
        self.client._get_socket = lambda _ip, _port: self.transport
        self.assertTrue(self.client.association_setup("192.0.2.20", 8805))
        self.context = SimpleNamespace(
            cp_f_seid=0, up_f_seid=0, qos_flows=[], ue_ipv4=UE_IP, dnn="internet",
            pdr_counter=1, far_counter=1, qer_counter=1, urr_counter=1,
            session_ambr={"uplink": "8000", "downlink": "16000"},
            charging_id=None,
        )
        success, _resp = self.client.session_establishment("192.0.2.20", 8805, self.context)
        self.assertTrue(success)
        session = self.server.sessions[self.context.up_f_seid]
        self.session = session
        self.ul_teid = session.pdrs[1]["local_fteid"]["teid"]
        self.assertTrue(
            self.client.session_modification(
                "192.0.2.20", 8805, self.context, str(GNB_TEID), GNB_IP
            )
        )
        self.session = self.server.sessions[self.context.up_f_seid]
        self.clock = [1000.0]
        self.sent_n3 = []
        self.injected_n6 = []
        self.forwarder = GTPUForwarder(
            self.server,
            send_n3=lambda data, addr: self.sent_n3.append((data, addr)),
            inject_n6=self.injected_n6.append,
            time_fn=lambda: self.clock[0],
        )

    def test_qer_mbr_parsed_from_wire(self):
        qers = self.session.qers
        self.assertEqual(len(qers), 2)
        for qer in qers.values():
            self.assertEqual(qer["mbr_ul_bps"], 8000)
            self.assertEqual(qer["mbr_dl_bps"], 16000)
            self.assertTrue(qer["ul_open"])
            self.assertTrue(qer["dl_open"])

    def test_ul_token_bucket_limits_to_mbr_burst(self):
        # UL MBR 8000 bit/s, burst 1 s -> 1000-byte bucket; 28-byte
        # inner packets: 35 pass (980 B), the rest drop while frozen.
        inner = ipv4_packet(UE_IP, "8.8.8.8")
        for _ in range(50):
            self.forwarder.handle_n3_packet(
                encode_gtpu(self.ul_teid, inner), (GNB_IP, 2152)
            )
        self.assertEqual(self.forwarder.ul_forwarded, 35)
        self.assertEqual(self.forwarder.qer_rate_drops, 15)
        self.assertEqual(len(self.injected_n6), 35)
        # Refill after 1 s of clock time: bucket full again.
        self.clock[0] += 1.0
        self.forwarder.handle_n3_packet(
            encode_gtpu(self.ul_teid, inner), (GNB_IP, 2152)
        )
        self.assertEqual(self.forwarder.ul_forwarded, 36)

    def test_dl_token_bucket_uses_dl_mbr(self):
        inner = ipv4_packet("8.8.8.8", UE_IP)
        # DL MBR 16000 bit/s -> 2000-byte bucket; 28-byte packets.
        for _ in range(80):
            self.forwarder.handle_n6_packet(inner)
        self.assertEqual(self.forwarder.dl_forwarded, 71)
        self.assertEqual(self.forwarder.qer_rate_drops, 9)

    def test_closed_gates_drop_packets(self):
        for qer in self.session.qers.values():
            qer["ul_open"] = False
            qer["dl_open"] = False
        inner = ipv4_packet(UE_IP, "8.8.8.8")
        self.forwarder.handle_n3_packet(
            encode_gtpu(self.ul_teid, inner), (GNB_IP, 2152)
        )
        self.forwarder.handle_n6_packet(ipv4_packet("8.8.8.8", UE_IP))
        self.assertEqual(self.forwarder.ul_forwarded, 0)
        self.assertEqual(self.forwarder.dl_forwarded, 0)
        self.assertEqual(self.forwarder.qer_gate_drops, 2)


class URRReportingTests(unittest.TestCase):
    def _establish(self, env):
        self.server = PFCPServer(
            node_id="upf.test.local", n4_address="192.0.2.20", n3_address="192.0.2.21"
        )
        self.reports = []
        self.server._transport = lambda packet, peer: self.reports.append((packet, peer))
        transport = LocalPFCPTransport(self.server, ("192.0.2.10", 8805))
        client = PFCPClient({})
        client._get_socket = lambda _ip, _port: transport
        self.assertTrue(client.association_setup("192.0.2.20", 8805))
        self.context = SimpleNamespace(
            cp_f_seid=0, up_f_seid=0, qos_flows=[], ue_ipv4=UE_IP, dnn="internet",
            pdr_counter=1, far_counter=1, qer_counter=1, urr_counter=7,
            session_ambr={"uplink": "1000000", "downlink": "1000000"},
            charging_id=None,
        )
        with mock.patch.dict(os.environ, env):
            success, _resp = client.session_establishment(
                "192.0.2.20", 8805, self.context
            )
        self.assertTrue(success)
        session = self.server.sessions[self.context.up_f_seid]
        self.ul_teid = session.pdrs[1]["local_fteid"]["teid"]
        self.clock = [1000.0]
        self.forwarded_dl = []
        self.forwarder = GTPUForwarder(
            self.server,
            send_n3=lambda data, addr: self.forwarded_dl.append((data, addr)),
            inject_n6=lambda packet: None,
            time_fn=lambda: self.clock[0],
        )
        return session

    def test_dropped_far_buffers_packet_and_reports_downlink_data_once(self):
        from corelib.pfcp import decode_header, decode_ies

        session = self._establish({})
        _, pdr = self.server.lookup_by_ue_ipv4(UE_IP)
        pdr_id = pdr["pdr_id"]
        session.fars[pdr["far_id"]]["apply_action"] = 1
        packet = ipv4_packet("8.8.8.8", UE_IP)
        self.forwarder.handle_n6_packet(packet)
        self.forwarder.handle_n6_packet(packet)
        self.assertEqual(len(self.reports), 1)
        header = decode_header(self.reports[0][0])
        self.assertEqual(header["message_type"], 56)
        fields = decode_ies(self.reports[0][0][header["header_length"]:])
        self.assertEqual(next(ie["data"] for ie in fields if ie["type"] == 39), b"\x01")
        group = next(ie["data"] for ie in fields if ie["type"] == 83)
        pdr_ie = next(ie["data"] for ie in decode_ies(group) if ie["type"] == 56)
        self.assertEqual(int.from_bytes(pdr_ie, "big"), pdr_id)
        self.assertEqual(len(self.forwarder._pending_dl[(session.cp_seid, pdr_id)]), 2)

        session.fars[pdr["far_id"]]["apply_action"] = 2
        session.fars[pdr["far_id"]]["forwarding_parameters"] = [
            {"type": 42, "data": b"\x00"},
            {"type": 84, "data": b"\x01\x00" + (999).to_bytes(4, "big")
             + socket.inet_aton("203.0.113.1")},
        ]
        self.assertEqual(self.forwarder.flush_pending_downlink(session), 2)
        self.assertEqual(len(self.forwarded_dl), 2)
        self.assertEqual(decode_gtpu(self.forwarded_dl[0][0]).payload, packet)

    def _decoded_report(self, packet):
        from corelib.pfcp import decode_header, decode_ies

        header = decode_header(packet)
        self.assertEqual(header["message_type"], 56)
        self.assertEqual(header["seid"], self.context.cp_f_seid)
        payload = packet[header["header_length"]:]
        groups = [ie for ie in decode_ies(payload) if ie["type"] == 80]
        self.assertEqual(len(groups), 1)
        fields = {ie["type"]: ie["data"] for ie in decode_ies(groups[0]["data"])}
        self.assertEqual(int.from_bytes(fields[81][:4], "big"), self.context.urr_id)
        volume = fields[66]
        self.assertEqual(volume[0], 0x3F)
        values = [
            int.from_bytes(volume[1 + 8 * i:9 + 8 * i], "big") for i in range(6)
        ]
        return values

    def test_urr_provisioned_and_volume_threshold_reports(self):
        session = self._establish({"URR_VOLUME_THRESHOLD_BYTES": "100"})
        urr = session.urrs[self.context.urr_id]
        self.assertEqual(urr["volume_threshold"], 100)
        self.assertEqual(urr["time_threshold"], 60)
        self.assertEqual(urr["measurement_method"], 0x02)
        self.assertEqual(urr["reporting_triggers"], 0x06)

        inner = ipv4_packet(UE_IP, "8.8.8.8")
        for _ in range(3):
            self.forwarder.handle_n3_packet(
                encode_gtpu(self.ul_teid, inner), (GNB_IP, 2152)
            )
        self.assertEqual(self.reports, [])
        self.forwarder.handle_n3_packet(
            encode_gtpu(self.ul_teid, inner), (GNB_IP, 2152)
        )
        self.assertEqual(len(self.reports), 1)
        values = self._decoded_report(self.reports[0][0])
        self.assertEqual(values, [112, 112, 0, 4, 4, 0])

    def test_time_threshold_reports_on_next_packet(self):
        session = self._establish(
            {"URR_VOLUME_THRESHOLD_BYTES": "1000000", "URR_TIME_THRESHOLD_SEC": "10"}
        )
        inner = ipv4_packet(UE_IP, "8.8.8.8")
        self.forwarder.handle_n3_packet(
            encode_gtpu(self.ul_teid, inner), (GNB_IP, 2152)
        )
        self.assertEqual(self.reports, [])
        self.clock[0] += 11.0
        self.forwarder.handle_n3_packet(
            encode_gtpu(self.ul_teid, inner), (GNB_IP, 2152)
        )
        self.assertEqual(len(self.reports), 1)
        values = self._decoded_report(self.reports[0][0])
        self.assertEqual(values, [56, 56, 0, 2, 2, 0])

    def test_ul_volume_threshold_parsed_and_enforced(self):
        from corelib.pfcp import encode_ie

        inner = (
            encode_ie(81, (7).to_bytes(4, "big"))
            + encode_ie(31, b"\x02" + (56).to_bytes(8, "big"))
            + encode_ie(37, b"\x02\x00")
            + encode_ie(62, b"\x02")
        )
        _urr_id, parsed = PFCPServer._parse_urr({"data": inner})
        self.assertEqual(parsed["volume_threshold"], 0)
        self.assertEqual(parsed["volume_threshold_ul"], 56)
        self.assertEqual(parsed["volume_threshold_dl"], 0)

        session = self._establish({"URR_VOLUME_THRESHOLD_BYTES": "1000000"})
        session.urrs[self.context.urr_id]["volume_threshold"] = 0
        session.urrs[self.context.urr_id]["volume_threshold_ul"] = 56
        session.urr_counters.clear()
        inner_pkt = ipv4_packet(UE_IP, "8.8.8.8")
        self.forwarder.handle_n3_packet(
            encode_gtpu(self.ul_teid, inner_pkt), (GNB_IP, 2152)
        )
        self.assertEqual(self.reports, [])
        self.forwarder.handle_n3_packet(
            encode_gtpu(self.ul_teid, inner_pkt), (GNB_IP, 2152)
        )
        self.assertEqual(len(self.reports), 1)
        self.assertEqual(
            self._decoded_report(self.reports[0][0]), [56, 56, 0, 2, 2, 0]
        )


class PFCPUsageReportDemuxTests(unittest.TestCase):
    def test_session_report_demultiplexed_from_responses(self):
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()

        server = PFCPServer(
            node_id="upf.test.local", n4_address="127.0.0.1", n3_address="127.0.0.1"
        )
        stop = threading.Event()
        thread = threading.Thread(
            target=server.serve_forever, args=("127.0.0.1", port, stop), daemon=True
        )
        thread.start()
        collected = []
        client = PFCPClient({})
        client.on_usage_report = collected.append
        try:
            self.assertTrue(client.association_setup("127.0.0.1", port))
            target = client._get_socket("127.0.0.1", port).getsockname()
            session = SimpleNamespace(cp_seid=424242, peer=target)
            counters = {
                "ul_octets": 200, "dl_octets": 100,
                "ul_packets": 3, "dl_packets": 2,
            }
            self.assertTrue(server.send_usage_report(session, 7, counters))
            deadline = time.time() + 3
            while not collected and time.time() < deadline:
                time.sleep(0.02)
            self.assertEqual(len(collected), 1)
            entry = collected[0]
            self.assertEqual(entry["cp_seid"], 424242)
            self.assertEqual(entry["urr_id"], 7)
            self.assertEqual(entry["ul_octets"], 200)
            self.assertEqual(entry["dl_octets"], 100)
            self.assertEqual(entry["ul_packets"], 3)
            self.assertEqual(entry["dl_packets"], 2)
        finally:
            stop.set()
            thread.join(timeout=2)

    def test_downlink_report_is_delivered_once_per_idle_pdr(self):
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        server = PFCPServer(node_id="upf.test.local", n4_address="127.0.0.1",
                            n3_address="127.0.0.1")
        stop = threading.Event()
        thread = threading.Thread(target=server.serve_forever,
                                  args=("127.0.0.1", port, stop), daemon=True)
        thread.start()
        collected = []
        client = PFCPClient({})
        client.on_downlink_report = collected.append
        try:
            self.assertTrue(client.association_setup("127.0.0.1", port))
            target = client._get_socket("127.0.0.1", port).getsockname()
            session = SimpleNamespace(cp_seid=424242, peer=target,
                                      downlink_reported_pdrs=set())
            self.assertTrue(server.send_downlink_data_report(session, 17))
            self.assertFalse(server.send_downlink_data_report(session, 17))
            deadline = time.time() + 3
            while not collected and time.time() < deadline:
                time.sleep(0.02)
            self.assertEqual(collected, [{"upf_ip": "127.0.0.1",
                                         "cp_seid": 424242, "pdr_ids": [17]}])
        finally:
            stop.set()
            thread.join(timeout=2)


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
