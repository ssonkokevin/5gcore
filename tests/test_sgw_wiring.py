"""SGW started the way the service starts it, driven over UDP."""
import os
import socket
import struct
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for sub in ("", "sgw/src", "mme/src", "lib"):
    sys.path.insert(0, os.path.join(ROOT, sub))

import sgw_server as sgw  # noqa: E402
from s11 import (  # noqa: E402
    create_session_request, create_session_response, decode_message,
)


def _udp():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(3)
    return sock


class _Capture:
    """Wraps the S1-U socket and records what is sent to the eNB."""

    def __init__(self, sock):
        self.sock, self.sent = sock, []

    def sendto(self, data, addr):
        self.sent.append(data)

    def __getattr__(self, name):
        return getattr(self.sock, name)


def _wait(condition):
    deadline = time.monotonic() + 3
    while not condition() and time.monotonic() < deadline:
        time.sleep(0.02)
    return condition()


def test_early_downlink_is_delivered_after_modify_bearer(monkeypatch):
    pgw, mme = _udp(), _udp()
    for name, value in {
            "HOST": "127.0.0.1", "SGW_S11_PORT": 0, "SGW_S1U_PORT": 0,
            "SGW_S5S8_C_PORT": 0, "SGW_S5S8_U_PORT": 0,
            "PGW_C_HOST": "127.0.0.1", "PGW_C_PORT": pgw.getsockname()[1],
            "s5s8_c_client": None, "s11_server": None,
            "gtpu_forwarder": None}.items():
        monkeypatch.setattr(sgw, name, value)
    sgw.start_planes()
    server, forwarder = sgw.s11_server, sgw.gtpu_forwarder
    imsi = "001010000000177"
    try:
        s11 = ("127.0.0.1", server.sock.getsockname()[1])
        mme.sendto(create_session_request(
            imsi=imsi, apn="internet", rat_type=6, sequence=1,
            pdn_ip="0.0.0.0").encode(), s11)
        data, sgw_c = pgw.recvfrom(4096)
        request = decode_message(data)
        pgw.sendto(create_session_response(
            cause=16, seq=request.header.sequence, teid=request.header.teid,
            pgw_fteid_teid=4242, pgw_fteid_ip="127.0.0.1",
            sgw_fteid_teid=request.header.teid, sgw_fteid_ip="127.0.0.1",
            pdn_ipv4="10.60.0.2", apn_ambr_ul=1, apn_ambr_dl=1).encode(),
            sgw_c)
        mme.recvfrom(4096)

        capture = _Capture(forwarder.s1u_sock)
        forwarder.s1u_sock = capture
        # Downlink G-PDU carries SGW's own S5/S8-U TEID (TS 29.281 5.1:
        # receiving end SGW allocated it; sent in CSR bearer context instance 2).
        sgw_teid = sgw.bearers[imsi].s5s8_u_teid
        downlink = struct.pack("!BBHI", 0x30, 255, 4, sgw_teid) + b"ping"
        pgw.sendto(downlink, ("127.0.0.1",
                              forwarder.s5s8_u_sock.getsockname()[1]))
        assert _wait(lambda: sgw.bearers[imsi].dl_buffer)
        assert capture.sent == []  # nothing goes out with TEID 0

        mme.sendto(sgw.Gtpv2cMessage(
            header=sgw.Gtpv2cHeader(
                version=2, msg_type=sgw.MSG_MODIFY_BEARER_REQUEST, msg_len=0,
                teid=1, sequence=2, has_teid=True, has_sequence=True),
            ies=[sgw.imsi_ie(imsi), sgw.bearer_context_ie(
                [sgw.fteid_ie(77, "127.0.0.1")])]).encode(), s11)
        response = decode_message(mme.recvfrom(4096)[0])
        assert response.header.msg_type == sgw.MSG_MODIFY_BEARER_RESPONSE
        assert [struct.unpack("!I", p[4:8])[0] for p in capture.sent] == [77]
        assert capture.sent[0][8:] == b"ping"
    finally:
        sgw.bearers.pop(imsi, None)
        server.running = forwarder.running = False
        pgw.close()
        mme.close()
