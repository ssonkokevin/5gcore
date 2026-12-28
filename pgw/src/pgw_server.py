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
import select
import socket
import struct
import sys
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Optional, Tuple

import ipaddress

import asyncio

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

from corelib import diameter as d  # noqa: E402

from s11 import (  # noqa: E402
    Gtpv2cMessage, Gtpv2cHeader,
    MSG_CREATE_SESSION_REQUEST, MSG_CREATE_SESSION_RESPONSE,
    MSG_MODIFY_BEARER_REQUEST, MSG_MODIFY_BEARER_RESPONSE,
    MSG_DELETE_SESSION_REQUEST, MSG_DELETE_SESSION_RESPONSE,
    MSG_ECHO_REQUEST, MSG_ECHO_RESPONSE,
    decode_message as decode_gtpc_message,
    decode_ies as decode_gtpc_ies,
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

# Add ocs src path for Gy credit-control client
for _p in (
    os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "ocs", "src")),
    "/app/ocs_src",
):
    if _p not in sys.path:
        sys.path.insert(0, _p)
try:
    from ocs_client import OCSClient as _OCSClient  # noqa: E402
except ImportError:
    _OCSClient = None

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
PGW_STATIC_IP_RANGE = os.getenv("PGW_STATIC_IP_RANGE", "10.60.100.0/24")
IP_LEASE_TTL = int(os.getenv("IP_LEASE_TTL", "3600"))  # seconds; dynamic IPs reclaimable after TTL
PGW_TUN_NAME = os.getenv("PGW_TUN_NAME", "pgw-tun0")
PGW_GATEWAY = os.getenv("PGW_GATEWAY", "10.60.0.1")
HTTP_PORT = int(os.getenv("PGW_HTTP_PORT", "8077"))
LOG_LEVEL = os.getenv("LOG_LEVEL", "info")

# ---------------------------------------------------------------------------
# Gx client configuration (PCF/PCRF Diameter peer)
# ---------------------------------------------------------------------------
PCF_HOST = os.getenv("PCF_HOST", "s3c-pcf")
PCF_GX_PORT = int(os.getenv("PCF_GX_PORT", "3870"))
PGW_GX_ORIGIN_HOST = os.getenv("PGW_GX_ORIGIN_HOST", "pgw.core.local")
PGW_GX_ORIGIN_REALM = os.getenv("PGW_GX_ORIGIN_REALM", "core.local")
GX_REQUEST_TIMEOUT = float(os.getenv("GX_REQUEST_TIMEOUT", "2.0"))

# ---------------------------------------------------------------------------
# Gy client configuration (OCS online charging Diameter peer, TS 32.299)
# ---------------------------------------------------------------------------
OCS_HOST = os.getenv("OCS_HOST", "s3c-ocs")
OCS_PORT = int(os.getenv("OCS_PORT", "3869"))
PGW_GY_ORIGIN_HOST = os.getenv("PGW_GY_ORIGIN_HOST", "pgw.core.local")
PGW_GY_ORIGIN_REALM = os.getenv("PGW_GY_ORIGIN_REALM", "core.local")
GY_REQUEST_TIMEOUT = float(os.getenv("GY_REQUEST_TIMEOUT", "1.5"))

# ---------------------------------------------------------------------------
# Gx client Diameter encoding helpers (self-contained, RFC 6733)
# ---------------------------------------------------------------------------

def _gx_encode_avp(code: int, flags: int, vendor_id: int, data: bytes) -> bytes:
    has_vendor = bool(vendor_id)
    avp_len = (12 if has_vendor else 8) + len(data)
    header = (
        struct.pack("!I", code)
        + struct.pack("!B", flags)
        + avp_len.to_bytes(3, "big")
    )
    if has_vendor:
        header += struct.pack("!I", vendor_id)
    return header + data + b"\x00" * (-len(data) % 4)


def _gx_u32(code: int, value: int, vendor: bool = True) -> bytes:
    flags = (0x80 if vendor else 0x00) | 0x40
    return _gx_encode_avp(code, flags, d.VENDOR_3GPP if vendor else 0,
                          struct.pack("!I", value))


def _gx_utf8(code: int, value: str, vendor: bool = True) -> bytes:
    flags = (0x80 if vendor else 0x00) | 0x40
    return _gx_encode_avp(code, flags, d.VENDOR_3GPP if vendor else 0,
                          value.encode("utf-8"))


def _gx_grouped(code: int, sub_avps: bytes, vendor: bool = True) -> bytes:
    flags = (0x80 if vendor else 0x00) | 0x40
    return _gx_encode_avp(code, flags, d.VENDOR_3GPP if vendor else 0, sub_avps)


def _gx_plain(code: int, value: bytes, mandatory: bool = True) -> bytes:
    flags = 0x40 if mandatory else 0x00
    return _gx_encode_avp(code, flags, 0, value)


# ---------------------------------------------------------------------------
# Gx client (asyncio Diameter credit-control client, runs in its own thread)
# ---------------------------------------------------------------------------

class GxClient:
    """Diameter Gx client: sends CCR-I/U/T to the PCF and collects CCA."""

    def __init__(self, host: str, port: int,
                 origin_host: str, origin_realm: str,
                 timeout: float = 5.0):
        self.host = host
        self.port = port
        self.origin_host = origin_host
        self.origin_realm = origin_realm
        self.timeout = timeout
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None
        self._ready = asyncio.Event()
        self._reader: Optional[asyncio.StreamReader] = None
        self._writer: Optional[asyncio.StreamWriter] = None
        self._pending: Dict[int, asyncio.Future] = {}
        self._e2e_counter = 0
        self._cc_request_number: Dict[str, int] = {}
        self.connected = False
        self._stopping = False

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()

    async def _connect(self) -> None:
        self._reader, self._writer = await asyncio.open_connection(
            self.host, self.port)
        self.connected = True
        logger.info("Gx client connected to %s:%d", self.host, self.port)
        await self._send_cer()
        await self._read_loop()

    def _run_loop(self) -> None:
        self._loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self._loop)
        try:
            while not self._stopping:
                try:
                    self._loop.run_until_complete(self._connect())
                except Exception as exc:
                    logger.warning("Gx connection failed (%s), retrying in 2s", exc)
                self.connected = False
                self._reader = None
                self._writer = None
                if self._stopping:
                    break
                try:
                    self._loop.run_until_complete(asyncio.sleep(2))
                except Exception:
                    break
        finally:
            self._loop.close()

    async def _send_cer(self) -> None:
        avps: List[bytes] = [
            _gx_u32(d.AVP_RESULT_CODE, d.RESULT_SUCCESS, vendor=False),
            _gx_u32(d.AVP_AUTH_APPLICATION_ID, d.APP_GX, vendor=False),
            _gx_u32(d.AVP_VENDOR_ID, d.VENDOR_3GPP, vendor=False),
            _gx_utf8(d.AVP_ORIGIN_HOST, self.origin_host),
            _gx_utf8(d.AVP_ORIGIN_REALM, self.origin_realm),
        ]
        body = b"".join(avps)
        msg = self._build_message(d.CMD_CAPABILITIES_EXCHANGE, 0x80,
                                  d.APP_GX, body)
        self._writer.write(msg)
        await self._writer.drain()

    async def _read_loop(self) -> None:
        try:
            while self.connected:
                raw = await _read_diameter_message(self._reader)
                if raw is None:
                    break
                try:
                    msg = d.decode_message(raw)
                except Exception as exc:
                    logger.warning("Gx: malformed message: %s", exc)
                    break
                e2e = msg.end_to_end
                fut = self._pending.pop(e2e, None)
                if fut is not None and not fut.done():
                    fut.set_result(msg)
        finally:
            self.connected = False
            # Fail pending requests
            for e2e, fut in list(self._pending.items()):
                if not fut.done():
                    fut.set_exception(ConnectionError("Gx connection lost"))
            self._pending.clear()

    def _next_e2e(self) -> int:
        self._e2e_counter = (self._e2e_counter + 1) & 0xFFFFFFFF
        return self._e2e_counter

    def _build_message(self, command_code: int, flags: int, app_id: int,
                       body: bytes) -> bytes:
        length = d.HEADER_LEN + len(body)
        header = (
            struct.pack("!B", d.VERSION)
            + length.to_bytes(3, "big")
            + struct.pack("!B", flags)
            + (command_code & 0xFFFFFF).to_bytes(3, "big")
            + struct.pack("!III", app_id, 0, 0)
        )
        return header + body

    def send_ccr_initial(self, imsi: str, session_id: str,
                         rat_type: str = "LTE",
                         access_type: str = "3GPP_ACCESS") -> Optional[Dict]:
        """Send CCR-I and block until CCA arrives (or timeout)."""
        if self._loop is None:
            return None

        e2e = self._next_e2e()
        fut: asyncio.Future = self._loop.create_future()
        self._pending[e2e] = fut

        avps: List[bytes] = [
            _gx_utf8(d.AVP_SESSION_ID, session_id, vendor=False),
            _gx_utf8(d.AVP_ORIGIN_HOST, self.origin_host, vendor=False),
            _gx_utf8(d.AVP_ORIGIN_REALM, self.origin_realm, vendor=False),
            _gx_utf8(d.AVP_DESTINATION_HOST, "pcf.core.local", vendor=False),
            _gx_utf8(d.AVP_DESTINATION_REALM, self.origin_realm, vendor=False),
            _gx_u32(d.AVP_AUTH_APPLICATION_ID, d.APP_GX, vendor=False),
            _gx_u32(d.AVP_CC_REQUEST_TYPE, 1, vendor=False),  # INITIAL
            _gx_u32(d.AVP_CC_REQUEST_NUMBER, 0, vendor=False),
            _gx_utf8(d.AVP_USER_NAME, imsi, vendor=False),
            _gx_utf8(d.AVP_CC_SERVICE_CONTEXT_ID, "internet@3gpp.org", vendor=False),
            _gx_u32(d.AVP_RAT_TYPE, 1004 if rat_type == "LTE" else 6, vendor=True),
        ]

        # Track CC-Request-Number per session: CCR-I starts at 0.
        self._cc_request_number[session_id] = 0

        body = b"".join(avps)
        msg = self._build_message(d.CMD_CCR, 0x80, d.APP_GX, body)
        # Patch hop-by-hop and end-to-end into the header
        h2h = 0
        msg = msg[:12] + struct.pack("!II", h2h, e2e) + msg[20:]

        asyncio.run_coroutine_threadsafe(self._write(msg), self._loop)

        try:
            result = asyncio.run_coroutine_threadsafe(
                self._await_cca(fut), self._loop).result(timeout=self.timeout)
        except Exception as exc:
            logger.error("Gx CCR-I timed out or failed: %s", exc)
            self._pending.pop(e2e, None)
            return None

        return self._parse_cca(result)

    def send_ccr_terminate(self, session_id: str,
                           imsi: str = "") -> Optional[Dict]:
        """Send CCR-T and block until CCA arrives (or timeout)."""
        if self._loop is None:
            return None

        e2e = self._next_e2e()
        fut: asyncio.Future = self._loop.create_future()
        self._pending[e2e] = fut

        # CC-Request-Number increments per session: CCR-I=0, CCR-T=1+.
        ccrn = self._cc_request_number.get(session_id, 0) + 1
        self._cc_request_number[session_id] = ccrn

        avps: List[bytes] = [
            _gx_utf8(d.AVP_SESSION_ID, session_id, vendor=False),
            _gx_utf8(d.AVP_ORIGIN_HOST, self.origin_host, vendor=False),
            _gx_utf8(d.AVP_ORIGIN_REALM, self.origin_realm, vendor=False),
            _gx_utf8(d.AVP_DESTINATION_HOST, "pcf.core.local", vendor=False),
            _gx_utf8(d.AVP_DESTINATION_REALM, self.origin_realm, vendor=False),
            _gx_u32(d.AVP_AUTH_APPLICATION_ID, d.APP_GX, vendor=False),
            _gx_u32(d.AVP_CC_REQUEST_TYPE, 3, vendor=False),  # TERMINATION
            _gx_u32(d.AVP_CC_REQUEST_NUMBER, ccrn, vendor=False),
        ]
        if imsi:
            avps.append(_gx_utf8(d.AVP_USER_NAME, imsi, vendor=False))

        body = b"".join(avps)
        msg = self._build_message(d.CMD_CCR, 0x80, d.APP_GX, body)
        h2h = 0
        msg = msg[:12] + struct.pack("!II", h2h, e2e) + msg[20:]

        logger.info("Gx CCR-T sending session_id=%s imsi=%s",
                    session_id, imsi or "-")

        asyncio.run_coroutine_threadsafe(self._write(msg), self._loop)

        try:
            result = asyncio.run_coroutine_threadsafe(
                self._await_cca(fut), self._loop).result(timeout=self.timeout)
        except Exception as exc:
            logger.error("Gx CCR-T timed out or failed for session_id=%s: %s",
                         session_id, exc)
            self._pending.pop(e2e, None)
            return None

        parsed = self._parse_cca(result)
        if parsed is not None:
            logger.info("Gx CCR-T CCA session_id=%s result_code=%s",
                        session_id, parsed.get("result_code"))
        return parsed

    async def _write(self, data: bytes) -> None:
        if self._writer:
            self._writer.write(data)
            await self._writer.drain()

    async def _await_cca(self, fut: asyncio.Future) -> Optional[d.Message]:
        return await fut

    def _parse_cca(self, msg: Optional[d.Message]) -> Optional[Dict]:
        if msg is None:
            return None
        result_code = None
        pcc_rules: List[Dict] = []
        qos_rules: List[Dict] = []
        event_triggers: List[str] = []
        rating_groups: List[int] = []
        service_ids: List[int] = []

        for avp in msg.avps:
            if avp.code == d.AVP_RESULT_CODE:
                result_code = avp.as_uint32()
            elif avp.code == d.AVP_PCC_RULE_INSTALL or avp.code == 1221:
                for child in avp.as_grouped():
                    if child.code == d.AVP_PCC_RULE_NAME:
                        pcc_rules.append({"pcc_rule_name": child.as_string()})
            elif avp.code == d.AVP_QOS_RULE or avp.code == 1227:
                qos_inner: Dict[str, Any] = {}
                for child in avp.as_grouped():
                    if child.code == d.AVP_QOS_RULE_NAME:
                        qos_inner["qos_rule_name"] = child.as_string()
                    elif child.code == d.AVP_QOS_CLASS_IDENTIFIER:
                        qos_inner["qci"] = child.as_uint32()
                qos_rules.append(qos_inner)
            elif avp.code == d.AVP_EVENT_TRIGGER or avp.code == 1422:
                event_triggers.append(avp.as_string())
            elif avp.code == d.AVP_CC_RATING_GROUP or avp.code == 432:
                rating_groups.append(avp.as_uint32())
            elif avp.code == d.AVP_CC_SERVICE_IDENTIFIER or avp.code == 439:
                service_ids.append(avp.as_uint32())

        return {
            "result_code": result_code,
            "pcc_rules": pcc_rules,
            "qos_rules": qos_rules,
            "event_triggers": event_triggers,
            "rating_groups": rating_groups,
            "service_ids": service_ids,
        }

    def stop(self) -> None:
        self._stopping = True
        if self._loop and self._writer:
            self._writer.close()


async def _read_diameter_message(reader: asyncio.StreamReader) -> Optional[bytes]:
    try:
        header = await reader.readexactly(d.HEADER_LEN)
    except asyncio.IncompleteReadError:
        return None
    length = int.from_bytes(header[1:4], "big")
    if length < d.HEADER_LEN or length > 65535:
        raise ValueError(f"invalid message length {length}")
    body = b""
    remaining = length - d.HEADER_LEN
    while remaining:
        chunk = await reader.read(remaining)
        if not chunk:
            return None
        body += chunk
        remaining -= len(chunk)
    return header + body


# ---------------------------------------------------------------------------
# Bearer context and IP allocation
# ---------------------------------------------------------------------------

_TEID_COUNTER = PGW_TEID_BASE
_TEID_LOCK = threading.Lock()


# ---------------------------------------------------------------------------
# Gy client (OCS online charging, TS 32.299) — thin asyncio wrapper over
# ocs_client.OCSClient, same threading model as GxClient.
# ---------------------------------------------------------------------------

class GyClient:
    """Diameter Gy client: sends CCR-I/U/T to the OCS for online charging."""

    def __init__(self, host: str, port: int,
                 origin_host: str, origin_realm: str,
                 timeout: float = 5.0, retry_delay: float = 2.0):
        self.host = host
        self.port = port
        self.origin_host = origin_host
        self.origin_realm = origin_realm
        self.timeout = timeout
        self.retry_delay = retry_delay
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None
        self._ocs: Optional[_OCSClient] = None
        self.connected = False

    def start(self) -> None:
        if _OCSClient is None:
            logger.warning("Gy client: ocs_client module unavailable; online charging disabled")
            return
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()

    def _run_loop(self) -> None:
        self._loop = asyncio.new_event_loop()
        asyncio.set_event_loop(self._loop)
        try:
            while True:
                try:
                    async def _connect_once():
                        self._ocs = _OCSClient(self.host, self.port)
                        await self._ocs.connect()
                        if self._ocs.connected:
                            self.connected = True
                            logger.info("Gy client connected to %s:%d", self.host, self.port)
                            return True
                        return False

                    ok = self._loop.run_until_complete(_connect_once())
                    if ok:
                        # Stay alive; monitor connection health.
                        while self.connected and self._ocs is not None and self._ocs.connected:
                            self._loop.run_until_complete(asyncio.sleep(2))
                except Exception as exc:
                    logger.warning("Gy connect failed (%s), retrying in %ss", exc, self.retry_delay)
                self.connected = False
                self._ocs = None
                try:
                    self._loop.run_until_complete(asyncio.sleep(self.retry_delay))
                except Exception:
                    break
        finally:
            self._loop.close()

    def stop(self) -> None:
        if self._loop is not None:
            self._loop.call_soon_threadsafe(self._loop.stop)
        if self._thread is not None:
            self._thread.join(timeout=2.0)

    def credit_control_initial(self, imsi: str, session_id: str,
                               rating_group: Optional[int] = None,
                               service_identifier: Optional[str] = None) -> Optional[Dict]:
        """Send CCR-I (Initial) to OCS."""
        if self._ocs is None or not self.connected:
            return None
        try:
            # Use the per-bearer session_id (not a shared one) for OCS
            # session key and Diameter Session-Id AVP (item 4).
            self._ocs.create_session(imsi, "internet", session_id=session_id)
            fut = asyncio.run_coroutine_threadsafe(
                self._ocs.credit_control_initial(session_id, None, service_identifier, rating_group),
                self._loop)
            return fut.result(timeout=self.timeout)
        except Exception as exc:
            logger.warning("Gy CCR-I failed for IMSI %s: %s", imsi, exc)
            return None

    def credit_control_update(self, session_id: str,
                              rating_group: Optional[int] = None,
                              service_identifier: Optional[str] = None,
                              used_input_octets: Optional[int] = None,
                              used_output_octets: Optional[int] = None) -> Optional[Dict]:
        """Send CCR-U (Update) to OCS."""
        if self._ocs is None or not self.connected:
            return None
        units = {}
        if used_input_octets is not None:
            units["cc_input_octets"] = used_input_octets
        if used_output_octets is not None:
            units["cc_output_octets"] = used_output_octets
        sid = session_id
        fut = asyncio.run_coroutine_threadsafe(
            self._ocs.credit_control_update(sid, units if units else None,
                                            service_identifier, rating_group),
            self._loop)
        try:
            return fut.result(timeout=self.timeout)
        except Exception as exc:
            logger.warning("Gy CCR-U failed: %s", exc)
            return None

    def credit_control_terminate(self, session_id: str) -> Optional[Dict]:
        """Send CCR-T (Terminate) to OCS."""
        if self._ocs is None or not self.connected:
            return None
        sid = session_id
        fut = asyncio.run_coroutine_threadsafe(
            self._ocs.credit_control_terminate(sid), self._loop)
        try:
            return fut.result(timeout=self.timeout)
        except Exception as exc:
            logger.warning("Gy CCR-T failed: %s", exc)
            return None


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
_static_pool: List[str] = []
_ip_index = 0
_ip_active: Dict[str, float] = {}  # ip -> allocation timestamp (for lease TTL)
_ip_lock = threading.Lock()


def _init_ip_pool() -> None:
    global _ip_pool, _static_pool, _ip_active
    base = ip_to_int(PGW_IP_POOL_START)
    _ip_pool = [int_to_ip(base + i) for i in range(PGW_IP_POOL_SIZE)]
    _static_pool = [str(ip) for ip in ipaddress.ip_network(PGW_STATIC_IP_RANGE)]
    _ip_active = {}


_init_ip_pool()


def allocate_ip(preferred: Optional[str] = None,
                imsi: Optional[str] = None) -> Optional[str]:
    import time as _t
    now = _t.monotonic()
    with _ip_lock:
        # Reclaim IPs whose lease has expired, but never reclaim an IP
        # that still has a live bearer (step 1.3 item 3).
        expired = [ip for ip, ts in _ip_active.items()
                   if now - ts > IP_LEASE_TTL and ip not in bearers_by_ip]
        for ip in expired:
            del _ip_active[ip]
        # Static address: accept only inside the static range and only if free.
        if preferred is not None and preferred != "0.0.0.0":
            if preferred not in _static_pool:
                logger.warning("PGW: static IP %s outside static range %s; "
                               "rejecting", preferred, PGW_STATIC_IP_RANGE)
                return None
            if preferred in _ip_active:
                logger.warning("PGW: static IP %s already leased; rejecting",
                               preferred)
                return None
            _ip_active[preferred] = now
            return preferred
        # Dynamic address: 0.0.0.0 or None means PGW chooses from the pool.
        for ip in _ip_pool:
            if ip not in _ip_active:
                _ip_active[ip] = now
                return ip
        return None


@dataclass
class BearerCtx:
    """One anchored PDN bearer for a UE."""
    imsi: str
    ip: str
    pgw_teid: int          # PGW S5/S8-U TEID carried in DL GTP-U header
    sgw_s5s8_c_teid: int   # SGW S5/S8-C TEID (echoed in Create Session Response)
    sgw_s5s8_u_teid: int = 0  # SGW's S5/S8-U TEID from Create Session Request (instance 2)
    gx_session_id: str = ""       # Gx session ID from CCR-I
    pcc_rules: List[Dict] = field(default_factory=list)  # PCC rules from Gx CCA
    qos_rules: List[Dict] = field(default_factory=list)  # QoS rules from Gx CCA
    gx_result_code: Optional[int] = None  # Gx CCA result code
    gy_session_id: str = ""       # Gy session ID from CCR-I
    gy_result_code: Optional[int] = None  # Gy CCA result code
    gy_granted_units: Optional[int] = None  # Granted-Service-Unit from Gy CCA
    gy_validity_time: Optional[int] = None  # Validity-Time from Gy CCA


bearers: Dict[str, BearerCtx] = {}
bearers_lock = threading.RLock()
bearers_by_ip: Dict[str, BearerCtx] = {}


def register_bearer(bearer: BearerCtx) -> None:
    with bearers_lock:
        bearers[bearer.imsi] = bearer
        bearers_by_ip[bearer.ip] = bearer
    with _ip_lock:
        _ip_active[bearer.ip] = __import__("time").monotonic()


def remove_bearer(imsi: str) -> None:
    with bearers_lock:
        bearer = bearers.pop(imsi, None)
        if bearer is not None:
            bearers_by_ip.pop(bearer.ip, None)
    if bearer is not None:
        # Gx: terminate the credit-control session.
        if gx_client is not None and gx_client.connected:
            try:
                gx_client.send_ccr_terminate(bearer.gx_session_id, imsi=bearer.imsi)
            except Exception as exc:  # pragma: no cover - Gx is best-effort
                logger.warning("Gx CCR-T failed for IMSI %s: %s", imsi, exc)
        # Gy: terminate the credit-control session.
        if gy_client is not None and gy_client.connected:
            try:
                gy_client.credit_control_terminate(bearer.gy_session_id)
            except Exception as exc:  # pragma: no cover - Gy is best-effort
                logger.warning("Gy CCR-T failed for IMSI %s: %s", imsi, exc)
        with _ip_lock:
            _ip_active.pop(bearer.ip, None)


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
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                message = decode_gtpc_message(data)
            except Gtpv2cError:
                continue
            try:
                self._handle(message, addr)
            except Exception:
                logger.exception("PGW S5S8-C _handle failed from %s", addr)

    def _send(self, message: Gtpv2cMessage, addr: Tuple[str, int]) -> None:
        logger.info(
            "PGW S5S8-C sendto %s msg_type=%d seq=%d",
            addr, message.header.msg_type, message.header.sequence,
        )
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
        logger.info("PGW: received Create Session Request from %s IMSI=%s", addr, imsi)

        apn_ie_val = find_ie(message, IE_APN)
        apn = apn_ie_val.data.decode("ascii", "replace") if apn_ie_val else "internet"

        pdn_ie_val = find_ie(message, IE_PDN_ADDRESS)
        pdn_ipv4: Optional[str] = None
        if pdn_ie_val is not None and len(pdn_ie_val.data) >= 5:
            pdn_data = pdn_ie_val.data
            pdn_ipv4 = f"{pdn_data[1]}.{pdn_data[2]}.{pdn_data[3]}.{pdn_data[4]}"
        # Free any stale bearer for this IMSI before allocating a new one,
        # so the old IP and Gx/Gy sessions don't leak (step 1.3 item 1).
        with bearers_lock:
            if imsi in bearers:
                logger.warning("PGW: duplicate Create Session for IMSI %s; "
                               "removing stale bearer", imsi)
        remove_bearer(imsi)

        pdn_ipv4 = allocate_ip(pdn_ipv4, imsi=imsi)
        if pdn_ipv4 is None:
            logger.warning("PGW: no free IP in pool for IMSI %s; rejecting session "
                           "(cause 84)", imsi)
            # Send Create Session Response with cause 84 (all dynamic addresses
            # occupied) so the SGW/MME can reject the attach.
            response = Gtpv2cMessage(
                header=Gtpv2cHeader(
                    version=2, msg_type=MSG_CREATE_SESSION_RESPONSE,
                    msg_len=0, teid=message.header.teid or 0,
                    sequence=message.header.sequence, has_teid=True,
                    has_sequence=True,
                ),
                ies=[cause_ie(84)],
            )
            self._send(response, addr)
            return

        sgw_s5s8_c_teid = message.header.teid or 0
        # Extract SGW's S5/S8-U TEID from the bearer context (instance 2).
        # TS 29.274 7.2.1: S5/S8-U SGW F-TEID (instance 2) is sent by the SGW
        # in Create Session Request so the PGW knows which TEID to use in
        # downlink G-PDUs (TS 29.281 5.1: receiving end allocates the TEID).
        sgw_s5s8_u_teid = 0
        bearer_ie_val = find_ie(message, IE_BEARER_CONTEXT)
        if bearer_ie_val is not None and bearer_ie_val.data:
            inner_ies = decode_gtpc_ies(bearer_ie_val.data)
            sgw_fteid_ie = next(
                (ie for ie in inner_ies if ie.type == IE_F_TEID and ie.instance == 2),
                None)
            if sgw_fteid_ie is not None and len(sgw_fteid_ie.data) >= 5:
                sgw_s5s8_u_teid = struct.unpack("!I", sgw_fteid_ie.data[1:5])[0]
        pgw_teid = allocate_teid()

        # Gx: request policy from the PCF before anchoring the bearer.
        # Session-Id per RFC 6733 8.8: starts with Origin-Host (DiameterIdentity)
        # plus a random component so it is unique across PGW restarts.
        gx_session_id = f"{PGW_GX_ORIGIN_HOST};gx-{imsi}-{pgw_teid:x}-{secrets.token_hex(8)}"
        gx_decision: Optional[Dict] = None
        if gx_client is not None and gx_client.connected:
            try:
                gx_decision = gx_client.send_ccr_initial(
                    imsi=imsi, session_id=gx_session_id,
                    rat_type="LTE", access_type="3GPP_ACCESS",
                )
            except Exception as exc:  # pragma: no cover - Gx is best-effort
                logger.warning("Gx CCR-I failed for IMSI %s: %s", imsi, exc)
        else:
            logger.warning("PGW: session for IMSI %s set up without Gx policy "
                           "(PCF unreachable or Gx client not connected)", imsi)

        bearer = BearerCtx(
            imsi=imsi,
            ip=pdn_ipv4,
            pgw_teid=pgw_teid,
            sgw_s5s8_c_teid=sgw_s5s8_c_teid,
            sgw_s5s8_u_teid=sgw_s5s8_u_teid,
            gx_session_id=gx_session_id,
        )
        if gx_decision:
            bearer.gx_result_code = gx_decision.get("result_code")
            bearer.pcc_rules = gx_decision.get("pcc_rules", [])
            bearer.qos_rules = gx_decision.get("qos_rules", [])
            logger.info(
                "PGW: Gx CCA for IMSI %s result=%s pcc_rules=%d qos_rules=%d",
                imsi, bearer.gx_result_code, len(bearer.pcc_rules),
                len(bearer.qos_rules),
            )

        # Gy: request online charging from the OCS before anchoring the bearer.
        # Session-Id per RFC 6733 8.8: starts with Origin-Host (DiameterIdentity)
        # plus a random component so it is unique across PGW restarts.
        gy_session_id = f"{PGW_GY_ORIGIN_HOST};gy-{imsi}-{pgw_teid:x}-{secrets.token_hex(8)}"
        gy_decision: Optional[Dict] = None
        if gy_client is not None and gy_client.connected:
            try:
                gy_decision = gy_client.credit_control_initial(
                    imsi=imsi, session_id=gy_session_id,
                    rating_group=1, service_identifier="internet",
                )
            except Exception as exc:  # pragma: no cover - Gy is best-effort
                logger.warning("Gy CCR-I failed for IMSI %s: %s", imsi, exc)
        bearer.gy_session_id = gy_session_id
        if gy_decision:
            bearer.gy_result_code = gy_decision.get("result_code")
            bearer.gy_granted_units = gy_decision.get("granted_units")
            bearer.gy_validity_time = gy_decision.get("validity_time")
            logger.info(
                "PGW: Gy CCA for IMSI %s result=%s granted_units=%s validity_time=%s",
                imsi, bearer.gy_result_code, bearer.gy_granted_units,
                bearer.gy_validity_time,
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
        self.pgw_u_port = pgw_u_port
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
                    self.pgw_u_port, self.tun.name, self.sgw_host, self.sgw_s5s8_u_port)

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
            except socket.timeout:
                continue
            except OSError:
                break
            # data is a GTP-U G-PDU from the SGW with PGW's S5/S8-U TEID
            # (TS 29.281 5.1: PGW as receiving end allocated the TEID).
            if len(data) < 8:
                continue
            if data[1] != 255:                 # not a G-PDU
                continue
            teid = struct.unpack("!I", data[4:8])[0]
            # Look up bearer by PGW's own S5/S8-U TEID
            bearer = None
            with bearers_lock:
                for b in bearers.values():
                    if b.pgw_teid == teid:
                        bearer = b
                        break
            if bearer is None:
                self.stats["unknown_teid"] += 1
                continue
            # Strip GTP-U header (8 octets), handle optional extension headers
            offset = 8
            if data[0] & 0x07:                 # S, PN or E flag set
                offset = 12
                next_type = data[11] if data[0] & 0x04 else 0
                while next_type and offset < len(data) and data[offset]:
                    offset += data[offset] * 4
                    next_type = data[offset - 1]
            inner = data[offset:]
            if len(inner) < 20:
                continue
            self.tun.write(inner)
            self.stats["uplink_packets"] += 1

    def _read_dl(self) -> None:
        while self.running:
            if not select.select([self.tun.fd], [], [], 0.5)[0]:
                continue
            packet = self.tun.read()
            if packet is None or len(packet) < 20:
                continue
            dst_ip = socket.inet_ntoa(packet[16:20])
            bearer = bearer_for_ip(dst_ip)
            if bearer is None:
                self.stats["unknown_teid"] += 1
                continue
            if bearer.sgw_s5s8_u_teid == 0:
                logger.warning("PGW: no SGW S5/S8-U TEID for bearer %s, "
                              "dropping DL packet", bearer.imsi)
                continue
            # Encapsulate as GTP-U T-PDU toward the SGW S5/S8-U listener.
            # Use SGW's S5/S8-U TEID (TS 29.281 5.1: SGW as receiving end
            # allocated the TEID; TS 29.274 7.2.1: SGW sends it in CSR).
            gtpu = struct.pack("!BBH", 0x30, 255, len(packet))
            gtpu += struct.pack("!I", bearer.sgw_s5s8_u_teid)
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
            body = json.dumps({"bearers": items, "count": len(items),
                               "allocated": len(_ip_active)}).encode()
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
gx_client: Optional[GxClient] = None
gy_client: Optional[GyClient] = None


def main() -> None:
    global s5s8_c_server, gtu_plane, gx_client, gy_client

    tun = TunDevice(PGW_TUN_NAME)
    gtu_plane = GtuPlane(tun)
    s5s8_c_server = S5S8CServer(tun_write=gtu_plane.tun.write)

    # Start Gx client to the PCF (best-effort; sessions proceed without Gx).
    gx_client = GxClient(
        host=PCF_HOST,
        port=PCF_GX_PORT,
        origin_host=PGW_GX_ORIGIN_HOST,
        origin_realm=PGW_GX_ORIGIN_REALM,
        timeout=GX_REQUEST_TIMEOUT,
    )
    gx_client.start()
    logger.info("Gx client starting to %s:%d", PCF_HOST, PCF_GX_PORT)

    # Start Gy client to the OCS (best-effort; sessions proceed without Gy).
    gy_client = GyClient(
        host=OCS_HOST,
        port=OCS_PORT,
        origin_host=PGW_GY_ORIGIN_HOST,
        origin_realm=PGW_GY_ORIGIN_REALM,
        timeout=GY_REQUEST_TIMEOUT,
    )
    gy_client.start()
    logger.info("Gy client starting to %s:%d", OCS_HOST, OCS_PORT)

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
        if gx_client is not None:
            gx_client.stop()
        if gy_client is not None:
            gy_client.stop()


if __name__ == "__main__":
    main()
