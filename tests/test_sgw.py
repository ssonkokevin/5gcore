"""SGW unit tests: bearer context, TEID allocation, GTP-U forwarding."""

import sys
import time
import struct
import unittest
from pathlib import Path
from unittest.mock import MagicMock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "sgw" / "src"))
sys.path.insert(0, str(ROOT / "mme" / "src"))

from sgw_server import (  # noqa: E402
    BearerContext, allocate_teid,
    GtuForwarder, bearers, bearers_lock, S11Server, PGW_C_HOST, PGW_C_PORT,
    PendingCreateSession, pending_sessions, pending_lock,
)
from s11 import (  # noqa: E402
    Gtpv2cMessage, Gtpv2cHeader, MSG_DELETE_SESSION_REQUEST,
    MSG_MODIFY_BEARER_REQUEST, MSG_MODIFY_BEARER_RESPONSE,
    imsi_ie, bearer_context_ie, cause_ie, decode_imsi, decode_message,
    find_ie, IE_IMSI,
)


class TeidAllocator(unittest.TestCase):
    def test_allocate_teid_returns_unique_values(self):
        seen = set()
        for _ in range(100):
            teid = allocate_teid()
            self.assertNotIn(teid, seen)
            seen.add(teid)
            self.assertTrue(1 <= teid <= 0xFFFFFFFF)


class BearerContextTest(unittest.TestCase):
    def test_bearer_context_fields(self):
        b = BearerContext(
            imsi="001010000000191",
            eps_bearer_id=5,
            enb_teid=0x1000,
            enb_ip="172.30.0.1",
            enb_port=2152,
            enb_dl_teid=0,
            sgw_s1u_teid=0x2000,
            sgw_s1u_ip="172.30.0.2",
            pgw_s5s8_u_teid=0x3000,
            pgw_s5s8_u_ip="172.30.0.30",
            s11_teid=0x4000,
            s5s8_c_teid=0x5000,
            pdn_ipv4="10.60.0.2",
            apn="internet",
        )
        self.assertEqual(b.imsi, "001010000000191")
        self.assertEqual(b.pdn_ipv4, "10.60.0.2")
        self.assertEqual(b.qci, 9)


class GtuForwarderTest(unittest.TestCase):
    def test_register_and_lookup_by_enb_teid(self):
        fwd = GtuForwarder(s1u_port=2152, s5s8_u_port=2153,
                           sgw_s1u_ip="172.30.0.2",
                           sgw_s5s8_u_ip="172.30.0.3")
        b = BearerContext(
            imsi="001010000000191", eps_bearer_id=5,
            enb_teid=0x1000, enb_ip="172.30.0.1", enb_port=2152,
            enb_dl_teid=0,
            sgw_s1u_teid=0x2000, sgw_s1u_ip="172.30.0.2",
            pgw_s5s8_u_teid=0x3000, pgw_s5s8_u_ip="172.30.0.30",
            s11_teid=0x4000, s5s8_c_teid=0x5000,
            s5s8_u_teid=0x3000,
            pdn_ipv4="10.60.0.2", apn="internet",
        )
        fwd.register_bearer(b)
        self.assertIs(fwd._by_enb_teid[0x1000], b)
        self.assertIs(fwd._by_pgw_teid[0x3000], b)
        fwd.stop()

    def test_remove_bearer(self):
        fwd = GtuForwarder(s1u_port=2152, s5s8_u_port=2153,
                           sgw_s1u_ip="172.30.0.2",
                           sgw_s5s8_u_ip="172.30.0.3")
        b = BearerContext(
            imsi="001010000000191", eps_bearer_id=5,
            enb_teid=0x1000, enb_ip="172.30.0.1", enb_port=2152,
            enb_dl_teid=0,
            sgw_s1u_teid=0x2000, sgw_s1u_ip="172.30.0.2",
            pgw_s5s8_u_teid=0x3000, pgw_s5s8_u_ip="172.30.0.30",
            s11_teid=0x4000, s5s8_c_teid=0x5000,
            s5s8_u_teid=0x3000,
            pdn_ipv4="10.60.0.2", apn="internet",
        )
        fwd.register_bearer(b)
        with bearers_lock:
            bearers["001010000000191"] = b
        self.assertIn(0x1000, fwd._by_enb_teid)
        fwd.remove_bearer("001010000000191")
        self.assertNotIn(0x1000, fwd._by_enb_teid)
        self.assertNotIn(0x3000, fwd._by_pgw_teid)
        fwd.stop()


class DeleteSessionForwarding(unittest.TestCase):
    """Delete Session Request is forwarded to PGW-C on S5/S8 using
    bearer.s5s8_c_teid (not pgw_s5s8_c_teid) and self.forward_sock
    (not self.s5s8_c_sock which does not exist)."""

    def setUp(self):
        self.sent = []
        mock_sock = MagicMock()
        mock_sock.sendto.side_effect = lambda data, addr: self.sent.append(
            (data, addr))
        self.server = S11Server("127.0.0.1", 0, 0x2000,
                                forward_sock=mock_sock)
        self.addCleanup(self.server.sock.close)

    def _delete_session_request(self, imsi: str, seq: int,
                                 teid: int) -> Gtpv2cMessage:
        return Gtpv2cMessage(
            header=Gtpv2cHeader(
                version=2, msg_type=MSG_DELETE_SESSION_REQUEST,
                msg_len=0, teid=teid, sequence=seq,
                has_teid=True, has_sequence=True,
            ),
            ies=[imsi_ie(imsi)],
        )

    def test_forwards_delete_session_to_pgw_c_using_s5s8_c_teid(self):
        imsi = "001010000000191"
        bearer = BearerContext(
            imsi=imsi, eps_bearer_id=5,
            enb_teid=0x1000, enb_ip="172.30.0.1", enb_port=2152,
            enb_dl_teid=0,
            sgw_s1u_teid=0x2000, sgw_s1u_ip="172.30.0.2",
            pgw_s5s8_u_teid=0x3000, pgw_s5s8_u_ip="172.30.0.30",
            s11_teid=0x4000, s5s8_c_teid=0x5000,
            pdn_ipv4="10.60.0.2", apn="internet",
        )
        with bearers_lock:
            bearers[imsi] = bearer
        self.addCleanup(lambda: bearers.pop(imsi, None))

        msg = self._delete_session_request(imsi, seq=7, teid=0x4000)
        self.server._handle_delete_session(msg, ("127.0.0.1", 2123), 7)

        self.assertEqual(len(self.sent), 1,
                         "Delete Session should be forwarded exactly once")
        data, addr = self.sent[0]
        self.assertEqual(addr, (PGW_C_HOST, PGW_C_PORT))

        # Decode the forwarded message and verify it carries the bearer's
        # s5s8_c_teid (0x5000) in the GTP header TEID field, and that the
        # sequence is SGW-allocated (not the MME's seq).
        forwarded = decode_message(data)
        self.assertEqual(forwarded.header.msg_type,
                         MSG_DELETE_SESSION_REQUEST)
        self.assertEqual(forwarded.header.teid, 0x5000,
                         "Forwarded Delete Session must use the bearer's "
                         "s5s8_c_teid, not pgw_s5s8_c_teid")
        # SGW-allocated sequence must differ from the incoming MME seq
        self.assertNotEqual(forwarded.header.sequence, 7,
                            "Forwarded Delete Session must use SGW-allocated "
                            "sequence, not the MME's sequence")

    def test_no_forward_when_no_bearer(self):
        imsi = "001010000000192"
        # No bearer in the store for this IMSI.
        msg = self._delete_session_request(imsi, seq=8, teid=0x4000)
        self.server._handle_delete_session(msg, ("127.0.0.1", 2123), 8)

        self.assertEqual(len(self.sent), 0,
                         "No forward when no bearer exists for the IMSI")


class PendingCreateDeleteSessionTest(unittest.TestCase):
    """Fix 3: Delete Session for a pending Create Session (no bearer yet)
    must still reach the PGW to clean up the pending session."""

    def setUp(self):
        self.sent = []
        mock_sock = MagicMock()
        mock_sock.sendto.side_effect = lambda data, addr: self.sent.append(
            (data, addr))
        self.server = S11Server("127.0.0.1", 0, 0x2000,
                               forward_sock=mock_sock)
        self.addCleanup(self.server.sock.close)

    def test_delete_session_for_pending_create_reaches_pgw(self):
        from sgw_server import pending_sessions, PendingCreateSession, pending_lock
        imsi = "001010000000193"
        pgw_seq = 55
        pending = PendingCreateSession(
            mme_seq=1, pgw_seq=pgw_seq, imsi=imsi,
            mme_addr=("127.0.0.1", 2123), mme_teid=0x4000,
            s5s8_c_teid=0x5000,
        )
        with pending_lock:
            pending_sessions[pgw_seq] = pending
        self.addCleanup(lambda: pending_sessions.pop(pgw_seq, None))

        msg = Gtpv2cMessage(
            header=Gtpv2cHeader(
                version=2, msg_type=MSG_DELETE_SESSION_REQUEST,
                msg_len=0, teid=0x4000, sequence=9,
                has_teid=True, has_sequence=True,
            ),
            ies=[imsi_ie(imsi)],
        )
        self.server._handle_delete_session(msg, ("127.0.0.1", 2123), 9)

        # Should forward to PGW-C using the pending create's s5s8_c_teid
        self.assertEqual(len(self.sent), 1,
                         "Delete Session for pending create must reach PGW")
        data, addr = self.sent[0]
        self.assertEqual(addr, (PGW_C_HOST, PGW_C_PORT))
        forwarded = decode_message(data)
        self.assertEqual(forwarded.header.msg_type, MSG_DELETE_SESSION_REQUEST)
        self.assertEqual(forwarded.header.teid, 0x5000,
                         "Must use pending create's s5s8_c_teid")
        # Pending create must be removed
        with pending_lock:
            self.assertNotIn(pgw_seq, pending_sessions)


class ModifyBearerFlushTest(unittest.TestCase):
    """Fix 1: S11Server._handle_modify_bearer must flush buffered DL packets
    immediately (not on the next downlink), clear idle before flushing, and
    send a response. Uses GtuForwarder._flush_dl_buffer."""

    def setUp(self):
        self.sent = []  # S5/S8-C forwards to PGW (via forward_sock)
        self.responses = []  # S11 responses to MME (via self.sock)
        self.forwarded = []  # DL packets forwarded to eNB (via s1u_sock)
        mock_sock = MagicMock()
        mock_sock.sendto.side_effect = lambda data, addr: self.sent.append(
            (data, addr))
        self.s11_mock = MagicMock()
        self.s11_mock.sendto.side_effect = lambda data, addr: \
            self.responses.append((data, addr))
        # GtuForwarder with a mock S1-U socket for DL flush
        self.forwarder = GtuForwarder(s1u_port=2152, s5s8_u_port=2153,
                                      sgw_s1u_ip="172.30.0.2",
                                      sgw_s5s8_u_ip="172.30.0.3")
        self.forwarder.s1u_sock = MagicMock()
        self.forwarder.s1u_sock.sendto.side_effect = lambda data, addr: \
            self.forwarded.append((data, addr))
        self.addCleanup(self.forwarder.stop)
        self.server = S11Server("127.0.0.1", 0, 0x2000,
                               forward_sock=mock_sock,
                               gtu_forwarder=self.forwarder)
        self.addCleanup(self.server.sock.close)
        self.server.sock = self.s11_mock

    def _modify_bearer_request(self, imsi: str, seq: int, teid: int,
                              fteid: int, fteid_ip: str) -> Gtpv2cMessage:
        from s11 import fteid_ie
        return Gtpv2cMessage(
            header=Gtpv2cHeader(
                version=2, msg_type=MSG_MODIFY_BEARER_REQUEST,
                msg_len=0, teid=teid, sequence=seq,
                has_teid=True, has_sequence=True,
            ),
            ies=[imsi_ie(imsi),
                 bearer_context_ie([fteid_ie(fteid, fteid_ip)])],
        )

    def test_modify_bearer_flushes_buffer_and_clears_idle(self):
        from sgw_server import SGW_S1U_PORT
        imsi = "001010000000191"
        bearer = BearerContext(
            imsi=imsi, eps_bearer_id=5,
            enb_teid=0x1000, enb_ip="172.30.0.1", enb_port=2152,
            enb_dl_teid=0,
            sgw_s1u_teid=0x2000, sgw_s1u_ip="172.30.0.2",
            pgw_s5s8_u_teid=0x3000, pgw_s5s8_u_ip="172.30.0.30",
            s11_teid=0x4000, s5s8_c_teid=0x5000,
            pdn_ipv4="10.60.0.2", apn="internet",
            idle=True,
        )
        with bearers_lock:
            bearers[imsi] = bearer
        self.addCleanup(lambda: bearers.pop(imsi, None))

        # Buffer two DL packets before the Modify Bearer
        # Proper GTP-U header (8 bytes): flags=0x30, type=255, len=0x12, TEID=0x1000
        pkt1 = b"\x30\xff\x00\x12\x10\x00\x00\x00" + b"A" * 20
        pkt2 = b"\x30\xff\x00\x12\x10\x00\x00\x00" + b"B" * 20
        bearer.dl_buffer = [(pkt1, time.monotonic()),
                            (pkt2, time.monotonic())]

        # Send Modify Bearer with new eNB F-TEID
        msg = self._modify_bearer_request(imsi, seq=100, teid=0x4000,
                                          fteid=0xABCD, fteid_ip="172.30.0.1")
        self.server._handle_modify_bearer(msg, ("127.0.0.1", 2123), 100)

        # 1. Response sent to MME
        self.assertEqual(len(self.responses), 1,
                         "Modify Bearer response must be sent")
        resp = decode_message(self.responses[0][0])
        self.assertEqual(resp.header.msg_type, MSG_MODIFY_BEARER_RESPONSE)

        # 2. idle cleared
        self.assertFalse(bearer.idle,
                         "idle must be cleared before flushing")

        # 3. Buffered packets flushed in order with new TEID
        self.assertEqual(len(bearer.dl_buffer), 0,
                         "Buffered DL packets must be flushed on Modify Bearer")
        self.assertEqual(bearer.enb_dl_teid, 0xABCD,
                         "eNB DL TEID must be updated")
        self.assertEqual(bearer.enb_ip, "172.30.0.1",
                         "eNB IP must be updated")
        # Check the forwarded DL packets via the forwarder's S1-U socket
        self.assertEqual(len(self.forwarder.s1u_sock.sendto.call_args_list),
                         2, "Both buffered packets must be forwarded")
        # First forwarded packet must contain pkt1 (A) then pkt2 (B)
        calls = self.forwarder.s1u_sock.sendto.call_args_list
        self.assertIn(b"A" * 20, calls[0][0][0])
        self.assertIn(b"B" * 20, calls[1][0][0])
        # Both must carry the new eNB DL TEID (GTP-U TEID at offset 4:8)
        for call in calls:
            self.assertEqual(struct.unpack("!I", call[0][0][4:8])[0], 0xABCD,
                             "Forwarded packet must use new eNB DL TEID")


if __name__ == "__main__":
    unittest.main()
