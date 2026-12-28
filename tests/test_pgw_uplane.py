"""Real SGW + real PGW user plane: uplink, downlink and unknown TEID.

TS 29.281 5.1: the receiving GTP-U end assigns the TEID the sender uses.
No TUN device needed: the PGW gets a fake one backed by an OS pipe.
"""

import os
import queue
import socket
import struct
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for sub in ("", "sgw/src", "mme/src", "pgw/src", "lib"):
    sys.path.insert(0, os.path.join(ROOT, sub))

import sgw_server as sgw  # noqa: E402
import pgw_server as pgw  # noqa: E402
from s11 import create_session_request, decode_message  # noqa: E402

IMSI = "001010000000193"
S11, S1U, SGW_C, SGW_U, PGW_C, PGW_U = 22231, 22521, 22241, 22531, 22251, 22253


class FakeTun:
    name = "faketun"

    def __init__(self):
        self.written = []
        self.pending = queue.Queue()
        self.fd, self._wfd = os.pipe()

    def write(self, packet):
        self.written.append(packet)

    def read(self, size=65535):
        os.read(self.fd, 1)
        return self.pending.get_nowait()

    def inject(self, packet):
        self.pending.put(packet)
        os.write(self._wfd, b"x")

    def close(self):
        for fd in (self.fd, self._wfd):
            try:
                os.close(fd)
            except OSError:
                pass


def _udp():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(3.0)
    return sock


def _wait(predicate, timeout=3.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return False


class RealUserPlaneTest(unittest.TestCase):

    def setUp(self):
        overrides = {
            "HOST": "127.0.0.1", "PGW_C_HOST": "127.0.0.1",
            "PGW_U_HOST": "127.0.0.1", "SGW_S11_PORT": S11,
            "SGW_S1U_PORT": S1U, "SGW_S5S8_C_PORT": SGW_C,
            "SGW_S5S8_U_PORT": SGW_U, "PGW_C_PORT": PGW_C,
            "PGW_U_PORT": PGW_U,
        }
        saved = {name: getattr(sgw, name) for name in overrides}
        for name, value in overrides.items():
            setattr(sgw, name, value)
        self.addCleanup(lambda: [setattr(sgw, n, v) for n, v in saved.items()])
        self.addCleanup(self._clear_state)

        self.tun = FakeTun()
        self.uplane = pgw.GtuPlane(self.tun, sgw_host="127.0.0.1",
                                   sgw_s5s8_u_port=SGW_U, pgw_u_port=PGW_U)
        self.uplane.start()
        self.addCleanup(self.uplane.stop)
        control = pgw.S5S8CServer(host="127.0.0.1", port=PGW_C,
                                  tun_write=self.tun.write)
        control.start()
        self.addCleanup(control.stop)
        sgw.start_planes()
        self.addCleanup(sgw.s11_server.stop)
        self.addCleanup(sgw.s5s8_c_client.stop)
        self.addCleanup(sgw.gtpu_forwarder.stop)

        self.enb, self.mme = _udp(), _udp()
        self.addCleanup(self.enb.close)
        self.addCleanup(self.mme.close)

        self.mme.sendto(create_session_request(
            imsi=IMSI, apn="internet", rat_type=6, sequence=1,
            pdn_ip="0.0.0.0").encode(), ("127.0.0.1", S11))
        decode_message(self.mme.recvfrom(4096)[0])

        self.sgw_bearer = sgw.bearers[IMSI]
        self.pgw_bearer = pgw.bearers[IMSI]
        self.sgw_bearer.enb_ip = "127.0.0.1"
        self.sgw_bearer.enb_port = self.enb.getsockname()[1]
        self.sgw_bearer.enb_dl_teid = 0x77

    def _clear_state(self):
        sgw.bearers.clear()
        sgw.pending_sessions.clear()
        pgw.bearers.clear()
        pgw.bearers_by_ip.clear()
        pgw._ip_active.clear()

    def _packet(self, src, dst):
        return (b"\x45" + b"\x00" * 11 + socket.inet_aton(src)
                + socket.inet_aton(dst))

    def _gpdu(self, teid, inner):
        return struct.pack("!BBHI", 0x30, 255, len(inner), teid) + inner

    def test_teids_are_allocated_by_the_receiver(self):
        self.assertEqual(self.sgw_bearer.pgw_s5s8_u_teid,
                         self.pgw_bearer.pgw_teid)
        self.assertEqual(self.pgw_bearer.sgw_s5s8_u_teid,
                         self.sgw_bearer.s5s8_u_teid)
        self.assertNotEqual(self.sgw_bearer.s5s8_u_teid, 0)

    def test_uplink_reaches_the_pgw_tun(self):
        inner = self._packet(self.pgw_bearer.ip, "8.8.8.8")
        self.enb.sendto(self._gpdu(self.sgw_bearer.enb_teid, inner),
                        ("127.0.0.1", S1U))
        self.assertTrue(_wait(lambda: self.tun.written))
        self.assertEqual(self.tun.written, [inner])

    def test_downlink_reaches_the_enb(self):
        inner = self._packet("8.8.8.8", self.pgw_bearer.ip)
        self.tun.inject(inner)
        data = self.enb.recvfrom(4096)[0]
        self.assertEqual(struct.unpack("!I", data[4:8])[0], 0x77)
        self.assertTrue(data.endswith(inner))

    def test_unknown_uplink_teid_is_dropped_and_counted(self):
        inner = self._packet(self.pgw_bearer.ip, "8.8.8.8")
        before = self.uplane.stats["unknown_teid"]
        self.enb.sendto(self._gpdu(0xDEADBEEF, inner), ("127.0.0.1", PGW_U))
        self.assertTrue(_wait(
            lambda: self.uplane.stats["unknown_teid"] == before + 1))
        self.assertEqual(self.tun.written, [])


if __name__ == "__main__":
    unittest.main()
