"""S5/S8-U GTP-U TEID handling in both directions (TS 29.281 5.1, TS 29.274 7.2.1).

DL: PGW -> SGW carries SGW's own S5/S8-U TEID (SGW allocated it as receiving
end; sent in Create Session Request bearer context instance 2). SGW looks up
bearer by this TEID.
UL: SGW -> PGW carries PGW's S5/S8-U TEID (PGW allocated it as receiving end;
sent in Create Session Response bearer context). PGW looks up bearer by this
TEID and drops unknown TEIDs.
"""

import os
import socket
import struct
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for sub in ("", "sgw/src", "mme/src", "lib"):
    sys.path.insert(0, os.path.join(ROOT, sub))

import sgw_server as sgw  # noqa: E402
from s11 import (  # noqa: E402
    create_session_request, create_session_response, decode_message,
)

IMSI = "001010000000192"


def _wait_predicate(pred, timeout: float = 5.0, label: str = ""):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if pred():
            return True
        time.sleep(0.02)
    raise AssertionError(f"timed out waiting for: {label}")


class S5S8UTeidTest(unittest.TestCase):
    """S5/S8-U GTP-U TEID handling in both directions."""

    def setUp(self):
        # Bind fake PGW sockets first so we know the ports before start_planes.
        self.pgw_c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.pgw_c.bind(("127.0.0.1", 0))
        self.pgw_c.settimeout(2.0)
        self.pgw_c_port = self.pgw_c.getsockname()[1]

        self.pgw_u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.pgw_u.bind(("127.0.0.1", 21540))
        self.pgw_u.settimeout(2.0)

        for name in ("SGW_S11_PORT", "SGW_S1U_PORT",
                     "SGW_S5S8_C_PORT", "SGW_S5S8_U_PORT"):
            setattr(sgw, name, 0)
        sgw.PGW_U_PORT = 21540
        sgw.HOST = "127.0.0.1"
        sgw.PGW_C_HOST = "127.0.0.1"
        sgw.PGW_C_PORT = self.pgw_c_port

        for name in ("s5s8_c_client", "s11_server", "gtpu_forwarder"):
            setattr(sgw, name, None)

        sgw.start_planes()
        self.server = sgw.s11_server
        self.forwarder = sgw.gtpu_forwarder

        self.s11_port = self.server.sock.getsockname()[1]
        self.s5s8_c_port = sgw.s5s8_c_client.sock.getsockname()[1]
        self.s5s8_u_port = self.forwarder.s5s8_u_sock.getsockname()[1]

        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(2.0)

        self.addCleanup(self.teardown)

    def teardown(self):
        try:
            self.sock.close()
        except OSError:
            pass
        try:
            self.pgw_c.close()
        except OSError:
            pass
        try:
            self.pgw_u.close()
        except OSError:
            pass
        try:
            sgw.s11_server.running = False
            sgw.gtpu_forwarder.running = False
            sgw.s5s8_c_client.running = False
        except Exception:
            pass
        sgw.bearers.clear()
        sgw.pending_sessions.clear()

    def _send_mme(self, message) -> None:
        self.sock.sendto(message.encode(), ("127.0.0.1", self.s11_port))

    def _setup_bearer(self, pgw_teid=0x4000):
        req = create_session_request(
            imsi=IMSI, apn="internet", rat_type=6, sequence=1,
            pdn_ip="0.0.0.0")
        self._send_mme(req)

        data, _ = self.pgw_c.recvfrom(4096)
        request = decode_message(data)

        self.pgw_c.sendto(create_session_response(
            cause=16, seq=request.header.sequence, teid=request.header.teid,
            pgw_fteid_teid=pgw_teid, pgw_fteid_ip="127.0.0.1",
            sgw_fteid_teid=request.header.teid, sgw_fteid_ip="127.0.0.1",
            pdn_ipv4="10.60.0.2", apn_ambr_ul=1, apn_ambr_dl=1).encode(),
            ("127.0.0.1", self.s5s8_c_port))

        _wait_predicate(lambda: IMSI in sgw.bearers,
                        label=f"SGW bearer for {IMSI}")
        bearer = sgw.bearers[IMSI]
        _wait_predicate(
            lambda: bearer.pgw_s5s8_u_teid == pgw_teid,
            label="PGW TEID stored in bearer")
        return bearer

    def test_bearer_has_sgw_own_s5s8_u_teid(self):
        """SGW allocates its own S5/S8-U TEID and sends it to PGW in CSR."""
        req = create_session_request(
            imsi=IMSI, apn="internet", rat_type=6, sequence=1,
            pdn_ip="0.0.0.0")
        self._send_mme(req)

        data, _ = self.pgw_c.recvfrom(4096)
        request = decode_message(data)

        from s11 import decode_ies as decode_gtpc_ies, IE_F_TEID
        bearer_ie = next(
            (ie for ie in request.ies if ie.type == 93), None)
        self.assertIsNotNone(bearer_ie, "CSR must have Bearer Context IE")
        inner = decode_gtpc_ies(bearer_ie.data)
        sgw_fteid = next(
            (ie for ie in inner if ie.type == IE_F_TEID and ie.instance == 2),
            None)
        self.assertIsNotNone(sgw_fteid,
                             "CSR bearer context must have S5/S8-U SGW F-TEID "
                             "(instance 2)")
        sgw_teid = struct.unpack("!I", sgw_fteid.data[1:5])[0]
        self.assertNotEqual(sgw_teid, 0, "SGW S5/U TEID must not be zero")

        pgw_teid = 0x4000
        self.pgw_c.sendto(create_session_response(
            cause=16, seq=request.header.sequence, teid=request.header.teid,
            pgw_fteid_teid=pgw_teid, pgw_fteid_ip="127.0.0.1",
            sgw_fteid_teid=request.header.teid, sgw_fteid_ip="127.0.0.1",
            pdn_ipv4="10.60.0.2", apn_ambr_ul=1, apn_ambr_dl=1).encode(),
            ("127.0.0.1", self.s5s8_c_port))

        _wait_predicate(lambda: IMSI in sgw.bearers,
                        label=f"SGW bearer for {IMSI}")
        bearer = sgw.bearers[IMSI]
        _wait_predicate(
            lambda: bearer.pgw_s5s8_u_teid == pgw_teid,
            label="PGW TEID stored in bearer")
        self.assertEqual(bearer.s5s8_u_teid, sgw_teid,
                         "Bearer s5s8_u_teid must match CSR F-TEID instance 2")

    def test_dl_gtpu_to_sgw_uses_sgw_own_teid(self):
        """DL GTP-U to SGW carries SGW's own S5/U TEID; lookup by that TEID."""
        bearer = self._setup_bearer()
        sgw_teid = bearer.s5s8_u_teid
        self.assertNotEqual(sgw_teid, 0)

        bearer.enb_dl_teid = 0x77
        bearer.enb_ip = "172.30.0.1"
        bearer.enb_port = 2152

        captured = []
        original_s1u = self.forwarder.s1u_sock

        class CaptureS1U:
            def __init__(self, real):
                self.real = real
            def sendto(self, data, addr):
                captured.append((data, addr))
            def __getattr__(self, name):
                return getattr(self.real, name)

        self.forwarder.s1u_sock = CaptureS1U(original_s1u)
        self.addCleanup(lambda: setattr(self.forwarder, 's1u_sock',
                                        original_s1u))

        dl_pdu = struct.pack("!BBHI", 0x30, 255, 4, sgw_teid) + b"ping"
        self.forwarder.s5s8_u_sock.sendto(
            dl_pdu, ("127.0.0.1", self.s5s8_u_port))

        _wait_predicate(lambda: len(captured) > 0,
                        label="SGW forwarded DL to eNB")
        self.assertEqual(len(captured), 1)
        self.assertEqual(captured[0][0][8:], b"ping")

    def test_dl_gtpu_unknown_teid_dropped(self):
        """DL GTP-U to SGW with unknown TEID is dropped (unknown_teid stat)."""
        dl_pdu = struct.pack("!BBHI", 0x30, 255, 4, 0xDEADBEEF) + b"ping"
        before = self.forwarder.stats["unknown_teid"]
        self.forwarder.s5s8_u_sock.sendto(
            dl_pdu, ("127.0.0.1", self.s5s8_u_port))
        time.sleep(0.2)
        after = self.forwarder.stats["unknown_teid"]
        self.assertEqual(after, before + 1,
                         "Unknown TEID DL packet should increment unknown_teid")

    def test_ul_gtpu_from_enb_wrapped_with_pgw_teid(self):
        """UL GTP-U from eNB is wrapped with PGW's S5/U TEID and sent to PGW."""
        bearer = self._setup_bearer(pgw_teid=0x4000)
        bearer.enb_teid = 0x1000
        bearer.enb_ip = "172.30.0.1"
        bearer.enb_port = 2152
        self.forwarder.register_bearer(bearer)

        ul_pdu = struct.pack("!BBHI", 0x30, 255, 4, 0x1000) + b"ulping"
        self.forwarder._forward_ul(ul_pdu, ("172.30.0.1", 2152))

        data, _addr = self.pgw_u.recvfrom(4096)
        outer_teid = struct.unpack("!I", data[4:8])[0]
        self.assertEqual(outer_teid, 0x4000,
                         "UL G-PDU to PGW must carry PGW's S5/U TEID")
        self.assertEqual(data[8:], b"ulping",
                         "Inner payload should be preserved")


if __name__ == "__main__":
    unittest.main()
