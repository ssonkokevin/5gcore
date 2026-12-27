"""Orphan session test: Create Session timeout must leave no orphan state.

Uses real SGW and real PGW handlers (not mocks). Delays PGW's Create Session
Response past the MME's 5 s S11 timeout, then simulates the MME's Delete
Session cleanup. Asserts no bearer/pending at SGW and no bearer/IP at PGW,
then verifies a new attach works.

TS 29.274 7.6: after the last retry the failure must be reported to the
upper layer; the MME sends Delete Session to clean up any session the PGW
may have created. A late accepted Create Session Response must not
resurrect the session (TS 29.274 7.6: duplicate responses create nothing
new).
"""

import os
import socket
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for sub in ("", "sgw/src", "mme/src", "pgw/src", "lib"):
    sys.path.insert(0, os.path.join(ROOT, sub))

import sgw_server as sgw  # noqa: E402
import pgw_server as pgw  # noqa: E402
from s11 import (  # noqa: E402
    create_session_request, decode_message,
    MSG_CREATE_SESSION_REQUEST, MSG_CREATE_SESSION_RESPONSE,
    MSG_DELETE_SESSION_REQUEST,
    imsi_ie, Gtpv2cMessage, Gtpv2cHeader,
)

PGW_C_PORT_TEST = 21251
SGW_S11_PORT_TEST = 21231
SGW_S5S8_C_PORT_TEST = 21241
SGW_S1U_PORT_TEST = 21521
SGW_S5S8_U_PORT_TEST = 21531

IMSI = "001010000000192"


def _configure_ports():
    """Set module-level globals (env vars are read at import time)."""
    sgw.HOST = "127.0.0.1"
    sgw.SGW_S11_PORT = SGW_S11_PORT_TEST
    sgw.SGW_S1U_PORT = SGW_S1U_PORT_TEST
    sgw.SGW_S5S8_C_PORT = SGW_S5S8_C_PORT_TEST
    sgw.SGW_S5S8_U_PORT = SGW_S5S8_U_PORT_TEST
    sgw.PGW_C_HOST = "127.0.0.1"
    sgw.PGW_C_PORT = PGW_C_PORT_TEST


class OrphanSessionTest(unittest.TestCase):
    """Create Session timeout: no orphan bearer/pending at SGW or PGW."""

    @classmethod
    def setUpClass(cls):
        _configure_ports()

    def setUp(self):
        # Start real PGW S5/S8-C server with responses queued (not sent),
        # so the Create Session Response never reaches the SGW (simulating a
        # delayed/lost response past the MME's 5 s S11 timeout).
        self.queued_pgw_responses = []
        self.pgw_server = pgw.S5S8CServer(
            host="127.0.0.1", port=PGW_C_PORT_TEST,
            tun_write=lambda pkt: None,
        )
        self.real_pgw_send = self.pgw_server._send
        self.pgw_server._send = lambda msg, addr: self.queued_pgw_responses.append(
            (msg, addr))
        self.pgw_server.start()

        # Start real SGW planes (S11 + S5/S8-C + GTP-U).
        sgw.start_planes()
        self.sgw_s11 = sgw.s11_server
        self.sgw_s5s8_c = sgw.s5s8_c_client

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(2.0)

        self.addCleanup(self.teardown_servers)

    def teardown_servers(self):
        try:
            self.sock.close()
        except OSError:
            pass
        try:
            sgw.s11_server.running = False
            sgw.gtpu_forwarder.running = False
            sgw.s5s8_c_client.running = False
        except Exception:
            pass
        try:
            self.pgw_server.running = False
        except Exception:
            pass
        sgw.bearers.clear()
        sgw.pending_sessions.clear()
        pgw.bearers.clear()
        pgw.bearers_by_ip.clear()
        pgw._ip_active.clear()

    def _send_mme(self, message: Gtpv2cMessage) -> None:
        self.sock.sendto(
            message.encode(), ("127.0.0.1", SGW_S11_PORT_TEST))

    def _wait_predicate(self, pred, timeout: float = 5.0, label: str = ""):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if pred():
                return True
            time.sleep(0.02)
        self.fail(f"timed out waiting for: {label}")

    def test_create_session_timeout_leaves_no_orphan(self):
        # 1. MME sends Create Session Request to SGW.
        req = create_session_request(
            imsi=IMSI, apn="internet", rat_type=6, sequence=1,
            pdn_ip="0.0.0.0")
        self._send_mme(req)

        # 2. PGW processes the request (allocates bearer + IP) but its
        #    response is queued, never reaching the SGW.
        self._wait_predicate(
            lambda: IMSI in pgw.bearers,
            label=f"PGW allocated bearer for {IMSI}")
        pgw_ip = pgw.bearers[IMSI].ip
        self.assertIsNotNone(pgw_ip)

        # SGW has a pending entry waiting for the PGW response.
        self._wait_predicate(
            lambda: any(p.imsi == IMSI for p in sgw.pending_sessions.values()),
            label=f"SGW pending entry for {IMSI}")

        # 3. Wait past the MME's 5 s S11 timeout so the MME would give up.
        time.sleep(5.2)

        # 4. MME sends Delete Session to SGW (cleanup after Create Session
        #    timeout). SGW forwards it to PGW; PGW removes its bearer/IP.
        del_msg = Gtpv2cMessage(
            header=Gtpv2cHeader(
                version=2, msg_type=MSG_DELETE_SESSION_REQUEST,
                msg_len=0, teid=0x1111, sequence=2,
                has_teid=True, has_sequence=True,
            ),
            ies=[imsi_ie(IMSI)],
        )
        self._send_mme(del_msg)

        # 5. Wait for SGW to process Delete Session (pending entry removed).
        self._wait_predicate(
            lambda: not any(p.imsi == IMSI for p in sgw.pending_sessions.values()),
            label=f"SGW pending cleared for {IMSI}")

        # 6. Assert: no orphan bearer or pending entry at SGW.
        self.assertNotIn(IMSI, sgw.bearers,
                         "SGW must not retain a bearer after timeout cleanup")
        self.assertFalse(
            any(p.imsi == IMSI for p in sgw.pending_sessions.values()),
            "SGW must not retain a pending entry after timeout cleanup")

        # 7. Assert: no orphan bearer or allocated IP at PGW.
        self.assertNotIn(IMSI, pgw.bearers,
                         "PGW must not retain a bearer after timeout cleanup")
        self.assertNotIn(pgw_ip, pgw.bearers_by_ip,
                         "PGW must have freed the IP after timeout cleanup")

        # 8. Deliver the queued (late) Create Session Response now that the
        #    session has been cleaned up. It must not resurrect any bearer
        #    or pending entry at either node.
        csr_responses = [
            (msg, addr) for (msg, addr) in self.queued_pgw_responses
            if msg.header.msg_type == MSG_CREATE_SESSION_RESPONSE]
        self.assertEqual(len(csr_responses), 1,
                         "exactly one queued Create Session Response expected")
        # Restore real PGW _send so the late response reaches the SGW.
        self.pgw_server._send = self.real_pgw_send
        late_msg, late_addr = csr_responses[0]
        self.pgw_server._send(late_msg, late_addr)
        time.sleep(0.5)

        # 9. Assert no bearer or pending entry reappears after the late
        #    response (SGW's pending was already removed by Delete Session;
        #  PGW's bearer was already removed by Delete Session).
        self.assertNotIn(IMSI, sgw.bearers,
                         "SGW must not recreate bearer on late Create Session "
                         "Response")
        self.assertFalse(
            any(p.imsi == IMSI for p in sgw.pending_sessions.values()),
            "SGW must not recreate pending entry on late Create Session "
            "Response")
        self.assertNotIn(IMSI, pgw.bearers,
                         "PGW must not recreate bearer on late Create Session "
                         "Response")

        # 10. A new attach for the same IMSI must work normally.
        req2 = create_session_request(
            imsi=IMSI, apn="internet", rat_type=6, sequence=3,
            pdn_ip="0.0.0.0")
        try:
            self._send_mme(req2)
            self._wait_predicate(
                lambda: IMSI in sgw.bearers and IMSI in pgw.bearers,
                label=f"new attach completed for {IMSI}")
        finally:
            self.pgw_server._send = lambda msg, addr: self.queued_pgw_responses.append(
                (msg, addr))

        self.assertIn(IMSI, sgw.bearers)
        self.assertIn(IMSI, pgw.bearers)
        self.assertIsNotNone(pgw.bearers[IMSI].ip)


if __name__ == "__main__":
    unittest.main()
