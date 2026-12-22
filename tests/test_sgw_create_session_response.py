import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "mme", "src")))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "sgw", "src")))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import sgw_server as sgw  # noqa: E402
import s11  # noqa: E402


class _FakeS11:
    def __init__(self):
        self.sent = []

    def _send(self, message, addr):
        self.sent.append((message, addr))


class _FakeForwarder:
    def __init__(self):
        self.bearers = []

    def register_bearer(self, bearer):
        self.bearers.append(bearer)


class PgwCreateSessionResponseParsing(unittest.TestCase):
    def setUp(self):
        sgw.bearers.clear()
        sgw.pending_sessions.clear()
        self.s11 = _FakeS11()
        self.forwarder = _FakeForwarder()
        sgw.s11_server = self.s11
        sgw.gtpu_forwarder = self.forwarder

    def _pending(self, imsi, pgw_seq=1, mme_seq=100):
        sgw.pending_sessions[pgw_seq] = sgw.PendingCreateSession(
            mme_seq=mme_seq, pgw_seq=pgw_seq, imsi=imsi,
            mme_addr=("127.0.0.1", 2123), mme_teid=0x1111,
        )

    def test_parses_pgw_fteid_and_pdn_from_bearer_context(self):
        imsi = "001010000000192"
        self._pending(imsi)
        msg = s11.create_session_response(
            cause=16, seq=1, teid=0x2001,
            pgw_fteid_teid=0x3001, pgw_fteid_ip="127.0.0.1",
            sgw_fteid_teid=0x2001, sgw_fteid_ip="127.0.0.1",
            pdn_ipv4="10.60.0.108", apn_ambr_ul=10_000_000,
            apn_ambr_dl=10_000_000, bearer_id=5,
        )
        sgw._handle_pgw_create_session_response(msg, ("127.0.0.1", 2124))

        bearer = sgw.bearers[imsi]
        self.assertEqual(bearer.pgw_s5s8_u_teid, 0x3001)
        self.assertEqual(bearer.pgw_s5s8_u_ip, sgw.PGW_U_HOST)
        self.assertEqual(bearer.pdn_ipv4, "10.60.0.108")
        self.assertEqual(len(self.s11.sent), 1)
        response, addr = self.s11.sent[0]
        self.assertEqual(response.header.msg_type, s11.MSG_CREATE_SESSION_RESPONSE)
        self.assertEqual(response.header.sequence, 100)
        self.assertEqual(addr, ("127.0.0.1", 2123))

    def test_unknown_seq_is_ignored(self):
        imsi = "001010000000193"
        msg = s11.create_session_response(
            cause=16, seq=99, teid=0x2001,
            pgw_fteid_teid=0x3001, pgw_fteid_ip="127.0.0.1",
            sgw_fteid_teid=0x2001, sgw_fteid_ip="127.0.0.1",
            pdn_ipv4="10.60.0.109", apn_ambr_ul=10_000_000,
            apn_ambr_dl=10_000_000, bearer_id=5,
        )
        sgw._handle_pgw_create_session_response(msg, ("127.0.0.1", 2124))
        self.assertNotIn(imsi, sgw.bearers)
        self.assertEqual(self.s11.sent, [])


if __name__ == "__main__":
    unittest.main()