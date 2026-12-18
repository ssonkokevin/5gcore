"""Packet Data Network Gateway (PGW) - TS 23.401, TS 29.274, TS 29.281.

The PGW is the PDN anchor for the converged EPC:

    S5/S8-C   GTPv2-C from SGW-C (Create/Modify/Delete Session), port 2125
    S5/S8-U   GTP-U from/to SGW-U (DL data to SGW, UL data from SGW), port 2154

Data path:

    eNB <-> SGW (S1-U GTP-U) <-> PGW (S5/S8-U GTP-U) <-> PDN (TUN + NAT)

UL: the SGW strips the S1-U GTP-U header and forwards the inner IP packet to
the PGW on S5/S8-U (bare IP over UDP 2154). The PGW injects it into a TUN
interface (the PDN) and the kernel routes it outbound with MASQUERADE.

DL: packets from the PDN destined to a UE IP arrive on the TUN (after reverse
NAT). The PGW encapsulates them as GTP-U with the bearer's PGW TEID and sends
them to the SGW's S5/S8-U listener (UDP 2153), which re-encapsulates for the
eNB on S1-U.

The PDN address the UE uses is the one the PGW returns in the S5/S8-C Create
Session Response, so the SGW/MME and the PGW always agree on the UE IP.
"""

from __future__ import annotations

try:
    import fcntl  # Linux-only; the TUN data plane is unavailable without it
    _HAS_FCNTL = True
except ImportError:  # pragma: no cover - Windows dev host
    fcntl = None
    _HAS_FCNTL = False
import logging
import os
import secrets
import socket
import struct
import sys
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Optional, Tuple

for _p in (
    os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")),
    os.path.dirname(os.path.abspath(__file__)),
    "/app",
    "/app/src",
    "/app/src_mme",
    "/app/corelib",
    "/app/lib",
):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from s11 import (  # noqa: E402
    Gtpv2cMessage, Gtpv2cHeader,
    MSG_CREATE_SESSION_REQUEST, MSG_CREATE_SESSION_RESPONSE,
    MSG_MODIFY_BEARER_REQUEST, MSG_MODIFY_BEARER_RESPONSE,
    MSG_DELETE_SESSION_REQUEST, MSG_DELETE_SESSION_RESPONSE,
    MSG_ECHO_REQUEST, MSG_ECHO_RESPONSE,
    decode_message as decode_gtpc_message,
    cause_ie, fteid_ie, pdn_address_ie, bearer_context_ie,
    apn_ambr_ie, find_ie, decode_imsi, Gtpv2cError,
    IE_IMSI, IE_CAUSE, IE_F_TEID, IE_PDN_ADDRESS, IE_APN,
    IE_BEARER_CONTEXT, IE_APN_AMBR,
    create_session_response,
)
try:
    from corelib.logging_utils import apply_dual_time  # noqa: E402
    apply_dual_time()
except ImportError:
    pass

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(name)s %(levelname)s %(message)s",
)
logger = logging.getLogger("pgw")

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

HOST = os.getenv("PGW_HOST", "0.0.0.0")
PGW_C_PORT = int(os.getenv("PGW_C_PORT", "2125"))
PGW_U_PORT = int(os.getenv("PGW_U_PORT", "2154"))
SGW_S5S8_U_PORT = int(os.getenv("SGW_S5S8_U_PORT", "2153"))
SGW_HOST = os.getenv("SGW_HOST", "127.0.0.1")
PGW_S5S8_U_IP = os.getenv("PGW_S5S8_U_IP", "127.0.0.1")
PGW_TEID_BASE = int(os.getenv("PGW_TEID", "0x3000"), 0)
PGW_IP_POOL_START = os.getenv("PGW_IP_POOL_START", "10.60.0.2")
PGW_IP_POOL_SIZE = int(os.getenv("PGW_IP_POOL_SIZE", "254"))
PGW_TUN_NAME = os.getenv("PGW_TUN_NAME", "pgw-tun0")
PGW_GATEWAY = os.getenv("PGW_GATEWAY", "10.60.0.1")
HTTP_PORT = int(os.getenv("PGW_HTTP_PORT", "8077"))
LOG_LEVEL = os.getenv("LOG_LEVEL", "info")

# ---------------------------------------------------------------------------
# Bearer context and IP allocation
# ---------------------------------------------------------------------------

_TEID_COUNTER = PGW_TEID_BASE
_TEID_LOCK = threading.Lock()


def allocate_teid() -> int:
    global _TEID_COUNTER
    with _TEID_LOCK:
        _TEID_COUNTER = (_TEID_COUNTER + 1) & 0xFFFFFFFF
        if _TEID_COUNTER < PGW_TEID_BASE:
            _TEID_COUNTER = PGW_TEID_BASE
        return _TEID_COUNTER


def ip_to_int(ip: str) -> int:
    parts = ip.split(".")
    return (int(parts[0]) << 24) | (int(parts[1]) << 16) | (int(parts[2]) << 8) | int(parts[3])


def int_to_ip(addr: int) -> str:
    return f"{(addr >> 24) & 0xFF}.{(addr >> 16) & 0xFF}.{(addr >> 8) & 0xFF}.{addr & 0xFF}"


_ip_pool: List[str] = []
_ip_index = 0
_ip_lock = threading.Lock()


def _init_ip_pool() -> None:
    global _ip_pool
    base = ip_to_int(PGW_IP_POOL_START)
    _ip_pool = [int_to_ip(base + i) for i in range(PGW_IP_POOL_SIZE)]


_init_ip_pool()


def allocate_ip(preferred: Optional[str] = None) -> str:
    if preferred is not None:
        return preferred
    global _ip_index
    with _ip_lock:
        ip = _ip_pool[_ip_index % len(_ip_pool)]
        _ip_index += 1
    return ip


@dataclass
class BearerCtx:
    """One anchored PDN bearer for a UE."""
    imsi: str
    ip: str
    pgw_teid: int          # PGW S5/S8-U TEID carried in DL GTP-U header
    sgw_s5s8_c_teid: int   # SGW S5/S8-C TEID (echoed in Create Session Response)


bearers: Dict[str, BearerCtx] = {}
bearers_lock = threading.RLock()
bearers_by_ip: Dict[str, BearerCtx] = {}


def register_bearer(bearer: BearerCtx) -> None:
    with bearers_lock:
        bearers[bearer.imsi] = bearer
        bearers_by_ip[bearer.ip] = bearer


def remove_bearer(imsi: str) -> None:
    with bearers_lock:
        bearer = bearers.pop(imsi, None)
        if bearer is not None:
            bearers_by_ip.pop(bearer.ip, None)


def bearer_for_ip(ip: str) -> Optional[BearerCtx]:
    with bearers_lock:
        return bearers_by_ip.get(ip)


# ---------------------------------------------------------------------------
# GTPv2-C S5/S8-C server (SGW -> PGW-C)
# ---------------------------------------------------------------------------

class S5S8CServer:
    def __init__(self, host: str = HOST, port: int = PGW_C_PORT,
                 tun_write=None):
        self.host = host
        self.port = port
        self.tun_write = tun_write
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, port))
        self.sock.settimeout(0.5)
        self.running = False
        self._thread: Optional[threading.Thread] = None
        self.stats = {"sessions": 0, "echo": 0, "unknown": 0}

    def start(self) -> None:
        self.running = True
        self._thread = threading.Thread(target=self._listen, daemon=True)
        self._thread.start()
        logger.info("PGW S5/S8-C on %s:%d", self.host, self.port)

    def stop(self) -> None:
        self.running = False
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        self.sock.close()

    def _listen(self) -> None:
        while self.running:
            try:
                data, addr = self.sock.recvfrom(65535)
            except OSError:
                break
            try:
                message = decode_gtpc_message(data)
            except Gtpv2cError:
                continue
            self._handle(message, addr)

    def _send(self, message: Gtpv2cMessage, addr: Tuple[str, int]) -> None:
        try:
            self.sock.sendto(message.encode(), addr)
        except OSError:
            pass

    def _handle(self, message: Gtpv2cMessage, addr: Tuple[str, int]) -> None:
        msg_type = message.header.msg_type
        seq = message.header.sequence
        if msg_type == MSG_ECHO_REQUEST:
            self.stats["echo"] += 1
            self._send(Gtpv2cMessage(
                header=Gtpv2cHeader(
                    version=2, msg_type=MSG_ECHO_RESPONSE, msg_len=0,
                    teid=0, sequence=seq, has_teid=False, has_sequence=True,
                ),
                ies=[],
            ), addr)
            return
        if msg_type == MSG_CREATE_SESSION_REQUEST:
            self._handle_create_session(message, addr, seq)
            return
        if msg_type == MSG_MODIFY_BEARER_REQUEST:
            self.stats["sessions"] += 1
            self._send(Gtpv2cMessage(
                header=Gtpv2cHeader(
                    version=2, msg_type=MSG_MODIFY_BEARER_RESPONSE, msg_len=0,
                    teid=message.header.teid or 0, sequence=seq,
                    has_teid=True, has_sequence=True,
                ),
                ies=[cause_ie(16)],
            ), addr)
            return
        if msg_type == MSG_DELETE_SESSION_REQUEST:
            imsi_ie_val = find_ie(message, IE_IMSI)
            imsi = decode_imsi(imsi_ie_val.data) if imsi_ie_val else "unknown"
            remove_bearer(imsi)
            self._send(Gtpv2cMessage(
                header=Gtpv2cHeader(
                    version=2, msg_type=MSG_DELETE_SESSION_RESPONSE, msg_len=0,
                    teid=message.header.teid or 0, sequence=seq,
                    has_teid=True, has_sequence=True,
                ),
                ies=[cause_ie(16)],
            ), addr)
            logger.info("PGW: Delete Session Response for IMSI %s", imsi)
            return
        self.stats["unknown"] += 1
        logger.warning("PGW S5/S8-C: unknown message type %d from %s", msg_type, addr)

    def _handle_create_session(self, message: Gtpv2cMessage,
                               addr: Tuple[str, int], seq: int) -> None:
        imsi_ie_val = find_ie(message, IE_IMSI)
        if imsi_ie_val is None:
            logger.warning("PGW: Create Session Request without IMSI from %s", addr)
            return
        imsi = decode_imsi(imsi_ie_val.data)

        apn_ie_val = find_ie(message, IE_APN)
        apn = apn_ie_val.data.decode("ascii", "replace") if apn_ie_val else "internet"

        pdn_ie_val = find_ie(message, IE_PDN_ADDRESS)
        pdn_ipv4: Optional[str] = None
        if pdn_ie_val is not None and len(pdn_ie_val.data) >= 5:
            pdn_data = pdn_ie_val.data
            pdn_ipv4 = f"{pdn_data[1]}.{pdn_data[2]}.{pdn_data[3]}.{pdn_data[4]}"
        pdn_ipv4 = allocate_ip(pdn_ipv4)

        sgw_s5s8_c_teid = message.header.teid or 0
        pgw_teid = allocate_teid()

        bearer = BearerCtx(
            imsi=imsi,
            ip=pdn_ipv4,
            pgw_teid=pgw_teid,
            sgw_s5s8_c_teid=sgw_s5s8_c_teid,
        )
        register_bearer(bearer)

        # SGW F-TEID echoes the SGW's S5/S8-C endpoint; PGW F-TEID is our S5/S8-U.
        response = create_session_response(
            cause=16,
            seq=seq,
            teid=sgw_s5s8_c_teid,
            pgw_fteid_teid=pgw_teid,
            pgw_fteid_ip=PGW_S5S8_U_IP,
            sgw_fteid_teid=sgw_s5s8_c_teid,
            sgw_fteid_ip=addr[0],
            pdn_ipv4=pdn_ipv4,
            apn_ambr_ul=10_000_000,
            apn_ambr_dl=10_000_000,
            bearer_id=5,
        )
        self._send(response, addr)
        self.stats["sessions"] += 1
        logger.info(
            "PGW: Create Session Response for IMSI %s, IP=%s, PGW-TEID=%d",
            imsi, pdn_ipv4, pgw_teid,
        )


# ---------------------------------------------------------------------------
# GTP-U S5/S8-U and PDN (TUN) data plane
# ---------------------------------------------------------------------------

TUN_IFF_TUN = 0x0001
TUN_IFF_NO_PI = 0x1000
TUNSETIFF = 0x400454ca


def _tun_set_nonblocking(fd: int) -> None:
    fl = fcntl.fcntl(fd, fcntl.F_GETFL)
    fcntl.fcntl(fd, fcntl.F_SETFL, fl | os.O_NONBLOCK)


class TunDevice:
    """Linux TUN device carrying raw IPv4 packets (no packet info)."""

    def __init__(self, name: str = PGW_TUN_NAME):
        if fcntl is None:  # pragma: no cover - Windows dev host
            raise RuntimeError("TUN device requires fcntl (Linux)")
        self.name = name
        self.fd = os.open("/dev/net/tun", os.O_RDWR)
        ifr = struct.pack("16sH", name.encode("utf-8"), TUN_IFF_TUN | TUN_IFF_NO_PI)
        fcntl.ioctl(self.fd, TUNSETIFF, ifr)
        _tun_set_nonblocking(self.fd)
        logger.info("PGW TUN %s attached (fd=%d)", self.name, self.fd)

    def write(self, packet: bytes) -> None:
        os.write(self.fd, packet)

    def read(self, size: int = 65535) -> Optional[bytes]:
        try:
            return os.read(self.fd, size)
        except BlockingIOError:
            return None
        except OSError:
            return None

    def close(self) -> None:
        try:
            os.close(self.fd)
        except OSError:
            pass


class GtuPlane:
    """S5/S8-U user plane: UL bare-IP from SGW -> TUN; DL TUN -> GTP-U to SGW."""

    def __init__(self, tun: TunDevice,
                 sgw_host: str = SGW_HOST,
                 sgw_s5s8_u_port: int = SGW_S5S8_U_PORT,
                 pgw_u_port: int = PGW_U_PORT):
        self.tun = tun
        self.sgw_host = sgw_host
        self.sgw_s5s8_u_port = sgw_s5s8_u_port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("0.0.0.0", pgw_u_port))
        self.sock.settimeout(0.5)
        self.running = False
        self._thread_ul: Optional[threading.Thread] = None
        self._thread_dl: Optional[threading.Thread] = None
        self.stats = {"uplink_packets": 0, "downlink_packets": 0,
                      "unknown_teid": 0}

    def start(self) -> None:
        self.running = True
        self._thread_ul = threading.Thread(target=self._listen_ul, daemon=True)
        self._thread_dl = threading.Thread(target=self._read_dl, daemon=True)
        self._thread_ul.start()
        self._thread_dl.start()
        logger.info("PGW S5/S8-U: UL on %d, DL via TUN %s -> SGW %s:%d",
                    pgw_u_port, self.tun.name, self.sgw_host, self.sgw_s5s8_u_port)

    def stop(self) -> None:
        self.running = False
        for t in (self._thread_ul, self._thread_dl):
            if t is not None:
                t.join(timeout=2.0)
        self.sock.close()
        self.tun.close()

    def _listen_ul(self) -> None:
        while self.running:
            try:
                data, _addr = self.sock.recvfrom(65535)
            except OSError:
                break
            # data is the inner IP packet (SGW stripped the GTP-U header)
            if len(data) < 20:
                continue
            self.tun.write(data)
            self.stats["uplink_packets"] += 1

    def _read_dl(self) -> None:
        while self.running:
            packet = self.tun.read()
            if packet is None or len(packet) < 20:
                continue
            dst_ip = socket.inet_ntoa(packet[16:20])
            bearer = bearer_for_ip(dst_ip)
            if bearer is None:
                self.stats["unknown_teid"] += 1
                continue
            # Encapsulate as GTP-U T-PDU toward the SGW S5/S8-U listener.
            gtpu = struct.pack("!BBH", 0x30, 255, len(packet))
            gtpu += struct.pack("!I", bearer.pgw_teid)
            gtpu += b"\x00\x00\x00"
            try:
                self.sock.sendto(gtpu + packet, (self.sgw_host, self.sgw_s5s8_u_port))
            except OSError:
                continue
            self.stats["downlink_packets"] += 1


# ---------------------------------------------------------------------------
# HTTP health / bearer introspection (stdlib, no extra deps)
# ---------------------------------------------------------------------------

class _Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):  # silence default stderr logging
        return

    def do_GET(self) -> None:
        path = self.path.split("?", 1)[0]
        if path == "/health":
            body = b'{"service":"pgw","status":"healthy","version":"1.0.0"}'
            self._respond(200, "application/json", body)
        elif path == "/bearers":
            with bearers_lock:
                items = [
                    {"imsi": b.imsi, "ip": b.ip, "pgw_teid": b.pgw_teid,
                     "sgw_s5s8_c_teid": b.sgw_s5s8_c_teid}
                    for b in bearers.values()
                ]
            import json
            body = json.dumps({"bearers": items, "count": len(items)}).encode()
            self._respond(200, "application/json", body)
        else:
            self._respond(404, "text/plain", b"not found")

    def _respond(self, code: int, ctype: str, body: bytes) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


# ---------------------------------------------------------------------------
# Process bootstrap
# ---------------------------------------------------------------------------

s5s8_c_server: Optional[S5S8CServer] = None
gtu_plane: Optional[GtuPlane] = None


def main() -> None:
    global s5s8_c_server, gtu_plane

    tun = TunDevice(PGW_TUN_NAME)
    gtu_plane = GtuPlane(tun)
    s5s8_c_server = S5S8CServer(tun_write=gtu_plane.tun.write)

    s5s8_c_server.start()
    gtu_plane.start()

    server = ThreadingHTTPServer(("0.0.0.0", HTTP_PORT), _Handler)
    http_thread = threading.Thread(target=server.serve_forever, daemon=True)
    http_thread.start()
    logger.info("PGW HTTP on :%d", HTTP_PORT)

    try:
        while True:
            threading.Event().wait(3600)
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        if gtu_plane is not None:
            gtu_plane.stop()
        if s5s8_c_server is not None:
            s5s8_c_server.stop()


if __name__ == "__main__":
    main()
