"""SGW unit tests: bearer context, TEID allocation, GTP-U forwarding."""

import sys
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
)
from s11 import (  # noqa: E402
    Gtpv2cMessage, Gtpv2cHeader, MSG_DELETE_SESSION_REQUEST,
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
            pdn_ipv4="10.60.0.2", apn="internet",
        )
        fwd.register_bearer(b)
        self.assertIs(fwd._by_enb_teid[0x1000], b)
        self.assertIs(fwd._by_pgw_teid[0x3000], b)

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
            pdn_ipv4="10.60.0.2", apn="internet",
        )
        fwd.register_bearer(b)
        with bearers_lock:
            bearers["001010000000191"] = b
        self.assertIn(0x1000, fwd._by_enb_teid)
        fwd.remove_bearer("001010000000191")
        self.assertNotIn(0x1000, fwd._by_enb_teid)
        self.assertNotIn(0x3000, fwd._by_pgw_teid)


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


if __name__ == "__main__":
    unittest.main()
