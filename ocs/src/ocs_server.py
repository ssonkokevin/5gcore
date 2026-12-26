#!/usr/bin/env python3
"""
OCS - Online Charging System / Diameter Gy server (RFC 4006, TS 32.299).

Listens for Diameter Credit-Control Requests (CCR-I/U/T) from PCF/PCEF
clients over Gy and answers with CCA carrying granted service units,
validity time, and final-unit indication.

The OCS client (ocs_client.py) is the counterpart that sends CCR messages.
This server terminates them.
"""

from __future__ import annotations

import asyncio
import logging
import os
import signal
import struct
import sys
from typing import Any, Dict, List, Optional

# Make the repo root importable so `corelib` resolves in-container (/app/corelib)
# and on the host (<repo>/corelib), regardless of cwd or layout depth.
_here = os.path.dirname(os.path.abspath(__file__))
for _candidate in (_here, os.path.dirname(_here), os.path.dirname(os.path.dirname(_here))):
    if _candidate not in sys.path and os.path.isdir(os.path.join(_candidate, "corelib")):
        sys.path.insert(0, _candidate)

from corelib.diameter import (  # noqa: E402
    APP_GX, APP_CX,
    AVP_AUTH_SESSION_STATE, AVP_DESTINATION_HOST,
    AVP_DESTINATION_REALM, AVP_ERROR_MESSAGE, AVP_ORIGIN_HOST,
    AVP_ORIGIN_REALM, AVP_RESULT_CODE, AVP_SESSION_ID, AVP_USER_NAME,
    AVP_VENDOR_ID, AVP_VENDOR_SPECIFIC_APPLICATION_ID,
    CMD_CAPABILITIES_EXCHANGE, CMD_DEVICE_WATCHDOG,
    FLAG_PROXYABLE, FLAG_REQUEST,
    Message, decode_message, decode_avps,
    HEADER_LEN, VERSION,
    VENDOR_3GPP,
    RESULT_SUCCESS, RESULT_UNABLE_TO_COMPLY,
)

logger = logging.getLogger("ocs-gy-server")

# ---------------------------------------------------------------------------
# Diameter constants
# ---------------------------------------------------------------------------
CMD_CER = 257
CMD_CEA = 257
CMD_DWR = 280
CMD_DWA = 280
CMD_DPA = 282
CMD_CCR = 272   # Credit-Control Request/Answer

# 3GPP Gy uses the same application ID as Gx (16777238)
APP_GY_3GPP = APP_GX  # 16777238

# CC-Request-Type
CCR_TYPE_INITIAL = 1
CCR_TYPE_UPDATE = 2
CCR_TYPE_TERMINATE = 3
CCR_TYPE_EVENT = 4

# Credit-Control AVP codes (RFC 4006)
AVP_CC_REQUEST_TYPE = 416
AVP_CC_REQUEST_NUMBER = 415
AVP_CC_SESSION_FAILOVER = 417
AVP_CC_MULTIPLE_SERVICE_INDICATOR = 456
AVP_CC_SERVICE_CONTEXT_ID = 461
AVP_CC_REQUESTED_ACTION = 436
AVP_CC_REQUESTED_SERVICE_UNIT = 437
AVP_CC_USED_SERVICE_UNIT = 438
AVP_CC_GRANTED_SERVICE_UNIT = 430
AVP_CC_RATING_GROUP = 432
AVP_CC_SERVICE_IDENTIFIER = 439
AVP_CC_VALIDITY_TIME = 448
AVP_CC_RE_VALIDATION_TIME = 449
AVP_CC_FINAL_UNIT_INDICATION = 451
AVP_CC_COST_INFORMATION = 445

# Final-Unit-Indication bits
FINAL_UNIT_TERMINATE = 0x01
FINAL_UNIT_REDIRECT = 0x02
FINAL_UNIT_RESTRICT = 0x04

# Result codes
CCA_RESULT_SUCCESS = 2001
CCA_RESULT_LIMITED_SUCCESS = 2002
CCA_RESULT_CREDIT_LIMIT_REACHED = 4012
CCA_RESULT_CREDIT_CONTROL_NOT_APPLICABLE = 4011

# AVP_AUTH_APPLICATION_ID (258) is not in corelib.diameter
AVP_AUTH_APPLICATION_ID = 258


# ---------------------------------------------------------------------------
# AVP encoding helpers (self-contained, RFC 6733)
# ---------------------------------------------------------------------------

def _encode_avp(code: int, flags: int, vendor_id: int, data: bytes) -> bytes:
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


def _u32(code: int, value: int, vendor: bool = True) -> bytes:
    flags = (0x80 if vendor else 0x00) | 0x40
    return _encode_avp(code, flags, VENDOR_3GPP if vendor else 0,
                       struct.pack("!I", value))


def _utf8(code: int, value: str, vendor: bool = True) -> bytes:
    flags = (0x80 if vendor else 0x00) | 0x40
    return _encode_avp(code, flags, VENDOR_3GPP if vendor else 0,
                       value.encode("utf-8"))


def _grouped(code: int, sub_avps: bytes, vendor: bool = True) -> bytes:
    flags = (0x80 if vendor else 0x00) | 0x40
    return _encode_avp(code, flags, VENDOR_3GPP if vendor else 0, sub_avps)


def _plain(code: int, value: bytes, mandatory: bool = True) -> bytes:
    flags = 0x40 if mandatory else 0x00
    return _encode_avp(code, flags, 0, value)


def _build_diameter_message(command_code: int, flags: int, app_id: int,
                            hop_by_hop: int, end_to_end: int,
                            body: bytes) -> bytes:
    length = HEADER_LEN + len(body)
    header = (
        struct.pack("!B", VERSION)
        + length.to_bytes(3, "big")
        + struct.pack("!B", flags)
        + (command_code & 0xFFFFFF).to_bytes(3, "big")
        + struct.pack("!III", app_id, hop_by_hop, end_to_end)
    )
    return header + body


def _build_answer(request: Message,
                  command_code: int,
                  result_code: int,
                  origin_host: str,
                  origin_realm: str,
                  extra_avps: List[bytes] = None,
                  error_message: Optional[str] = None) -> bytes:
    """Build a Diameter answer echoing the request's hop-by-hop and
    end-to-end identifiers, with the given command code."""
    avps: List[bytes] = []

    sid = request.avp(AVP_SESSION_ID)
    if sid is not None:
        avps.append(_plain(AVP_SESSION_ID, sid.value))

    avps.append(_plain(AVP_ORIGIN_HOST, origin_host.encode("utf-8")))
    avps.append(_plain(AVP_ORIGIN_REALM, origin_realm.encode("utf-8")))

    dest_realm = request.avp(AVP_ORIGIN_REALM)
    if dest_realm:
        avps.append(_plain(AVP_DESTINATION_REALM, dest_realm.value))

    dest_host = request.avp(AVP_ORIGIN_HOST)
    if dest_host:
        avps.append(_plain(AVP_DESTINATION_HOST, dest_host.value))

    state = request.avp(AVP_AUTH_SESSION_STATE)
    if state is not None:
        avps.append(_plain(AVP_AUTH_SESSION_STATE, state.value))

    avps.append(_u32(AVP_RESULT_CODE, result_code, vendor=False))
    avps.append(_u32(AVP_AUTH_APPLICATION_ID, APP_GY_3GPP, vendor=False))

    if result_code >= 3000 and error_message:
        avps.append(_plain(AVP_ERROR_MESSAGE, error_message.encode("utf-8"), mandatory=False))

    if extra_avps:
        avps.extend(extra_avps)

    body = b"".join(avps)
    return _build_diameter_message(command_code, FLAG_PROXYABLE, APP_GY_3GPP,
                                   request.hop_by_hop, request.end_to_end, body)


def _build_cca(request: Message,
               result_code: int,
               origin_host: str,
               origin_realm: str,
               extra_avps: List[bytes] = None,
               error_message: Optional[str] = None) -> bytes:
    """Build a Credit-Control Answer (CCA)."""
    return _build_answer(request, CMD_CCR, result_code, origin_host,
                         origin_realm, extra_avps, error_message)


def _build_cea(request: Message,
               result_code: int,
               origin_host: str,
               origin_realm: str,
               extra_avps: List[bytes] = None) -> bytes:
    """Build a Capabilities-Exchange Answer (CEA)."""
    return _build_answer(request, CMD_CEA, result_code, origin_host,
                         origin_realm, extra_avps)


def _mscc_granted(rating_group: int,
                  service_identifier: Optional[int],
                  granted_units: int = 0,
                  validity_time: Optional[int] = None,
                  final_unit: bool = False) -> bytes:
    """Build a Multiple-Services-Credit-Control grouped AVP with granted units."""
    inner: List[bytes] = [
        _u32(AVP_CC_RATING_GROUP, rating_group),
    ]
    if service_identifier is not None:
        inner.append(_u32(AVP_CC_SERVICE_IDENTIFIER, service_identifier))

    gsu_inner: List[bytes] = [
        _u32(431, granted_units),  # CC-Total-Octets
    ]
    inner.append(_grouped(AVP_CC_GRANTED_SERVICE_UNIT, b"".join(gsu_inner)))

    if validity_time is not None:
        inner.append(_u32(AVP_CC_VALIDITY_TIME, validity_time))

    if final_unit:
        inner.append(_u32(AVP_CC_FINAL_UNIT_INDICATION, FINAL_UNIT_TERMINATE))

    return _grouped(AVP_CC_MULTIPLE_SERVICE_INDICATOR, b"".join(inner))


# ---------------------------------------------------------------------------
# OCS server
# ---------------------------------------------------------------------------

class OcsServer:
    """Diameter Gy server that answers CCR with CCA."""

    def __init__(self, host: str = "0.0.0.0", port: int = 3869,
                 origin_host: str = "ocs.core.local",
                 origin_realm: str = "core.local",
                 vendor_id: int = VENDOR_3GPP):
        self.host = host
        self.port = port
        self.origin_host = origin_host
        self.origin_realm = origin_realm
        self.vendor_id = vendor_id
        self._server: Optional[asyncio.AbstractServer] = None
        self.stats = {"cer": 0, "dwr": 0, "ccr_i": 0, "ccr_u": 0,
                      "ccr_t": 0, "cca": 0, "unknown": 0}
        self.sessions: Dict[str, Dict] = {}

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._serve, self.host, self.port)
        sockets = self._server.sockets or ()
        if sockets:
            self.port = sockets[0].getsockname()[1]
        logger.info("OCS Gy server listening on %s:%d (TCP)", self.host, self.port)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _serve(self, reader: asyncio.StreamReader,
                     writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        logger.info("OCS peer connected: %s", peer)
        try:
            while True:
                raw = await _read_message(reader)
                if raw is None:
                    break
                try:
                    request = decode_message(raw)
                except Exception as exc:
                    logger.warning("OCS: malformed message from %s: %s", peer, exc)
                    break

                response = self._handle(request)
                if response is None:
                    continue
                writer.write(response)
                await writer.drain()
        except (ConnectionResetError, BrokenPipeError):
            pass
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except (ConnectionResetError, BrokenPipeError):
                pass

    def _handle(self, request: Message) -> Optional[bytes]:
        cc = request.command_code
        app = request.app_id

        if cc == CMD_CER:
            self.stats["cer"] += 1
            return self._handle_cer(request)
        if cc == CMD_DWR:
            self.stats["dwr"] += 1
            return self._handle_dwr(request)
        if cc == CMD_DPA:
            return None

        if cc == CMD_CCR and app == APP_GY_3GPP:
            return self._handle_ccr(request)

        self.stats["unknown"] += 1
        logger.warning("OCS: unknown command %d app %d", cc, app)
        return _build_cca(request, CCA_RESULT_CREDIT_CONTROL_NOT_APPLICABLE,
                          self.origin_host, self.origin_realm,
                          error_message="unsupported command")

    def _handle_cer(self, request: Message) -> bytes:
        avps: List[bytes] = [
            _u32(AVP_VENDOR_ID, self.vendor_id, vendor=False),
        ]
        return _build_cea(request, CCA_RESULT_SUCCESS, self.origin_host,
                          self.origin_realm, extra_avps=avps)

    def _handle_dwr(self, request: Message) -> bytes:
        return _build_answer(request, CMD_DWA, CCA_RESULT_SUCCESS,
                             self.origin_host, self.origin_realm)

    def _handle_ccr(self, request: Message) -> bytes:
        ccrt = None
        for a in request.all_avps(AVP_CC_REQUEST_TYPE):
            ccrt = a.as_uint32()
            break

        ccrn = 0
        for a in request.all_avps(AVP_CC_REQUEST_NUMBER):
            ccrn = a.as_uint32()
            break

        session_id = request.avp(AVP_SESSION_ID)
        session_id_str = session_id.as_string() if session_id else ""

        imsi = None
        for a in request.all_avps(AVP_USER_NAME):
            imsi = a.as_string()
            break

        rating_group = None
        for a in request.all_avps(AVP_CC_RATING_GROUP):
            rating_group = a.as_uint32()
            break

        service_identifier = None
        for a in request.all_avps(AVP_CC_SERVICE_IDENTIFIER):
            service_identifier = a.as_uint32()
            break

        logger.info("OCS CCR type=%s number=%d session=%s imsi=%s rg=%d sid=%d",
                    ccrt, ccrn, session_id_str, imsi,
                    rating_group or 0, service_identifier or 0)

        extra: List[bytes] = [
            _u32(AVP_CC_REQUEST_TYPE, ccrt or CCR_TYPE_INITIAL, vendor=False),
            _u32(AVP_CC_REQUEST_NUMBER, ccrn, vendor=False),
        ]
        if session_id_str:
            extra.append(_plain(AVP_SESSION_ID, session_id_str.encode("utf-8")))

        if ccrt == CCR_TYPE_INITIAL:
            self.stats["ccr_i"] += 1
            result = self._grant_credit(imsi, session_id_str, rating_group,
                                        service_identifier)
        elif ccrt == CCR_TYPE_UPDATE:
            self.stats["ccr_u"] += 1
            result = self._update_credit(imsi, session_id_str, rating_group,
                                         service_identifier)
        elif ccrt == CCR_TYPE_TERMINATE:
            self.stats["ccr_t"] += 1
            result = self._terminate_session(imsi, session_id_str)
        else:
            self.stats["ccr_u"] += 1
            result = self._grant_credit(imsi, session_id_str, rating_group,
                                        service_identifier)

        extra.append(_mscc_granted(
            rating_group=rating_group or 100,
            service_identifier=service_identifier,
            granted_units=result["granted_units"],
            validity_time=result["validity_time"],
            final_unit=result["final_unit"],
        ))

        self.stats["cca"] += 1
        return _build_cca(request, result["result_code"], self.origin_host,
                          self.origin_realm, extra_avps=extra)

    def _grant_credit(self, imsi: Optional[str], session_id: str,
                      rating_group: Optional[int],
                      service_identifier: Optional[int]) -> Dict:
        """Grant initial credit for a new session."""
        self.sessions[session_id] = {
            "imsi": imsi,
            "rating_group": rating_group or 100,
            "service_identifier": service_identifier,
            "granted_units": 1000000,
            "used_units": 0,
            "validity_time": 300,
        }
        return {
            "result_code": CCA_RESULT_SUCCESS,
            "granted_units": 1000000,
            "validity_time": 300,
            "final_unit": False,
        }

    def _update_credit(self, imsi: Optional[str], session_id: str,
                       rating_group: Optional[int],
                       service_identifier: Optional[int]) -> Dict:
        """Update credit for an existing session."""
        sess = self.sessions.get(session_id)
        if sess is None:
            return {
                "result_code": CCA_RESULT_CREDIT_CONTROL_NOT_APPLICABLE,
                "granted_units": 0,
                "validity_time": 0,
                "final_unit": True,
            }
        sess["used_units"] += 10000
        remaining = sess["granted_units"] - sess["used_units"]
        if remaining <= 0:
            return {
                "result_code": CCA_RESULT_CREDIT_LIMIT_REACHED,
                "granted_units": 0,
                "validity_time": 0,
                "final_unit": True,
            }
        return {
            "result_code": CCA_RESULT_SUCCESS,
            "granted_units": remaining,
            "validity_time": 300,
            "final_unit": False,
        }

    def _terminate_session(self, imsi: Optional[str], session_id: str) -> Dict:
        """Terminate a credit-control session."""
        self.sessions.pop(session_id, None)
        return {
            "result_code": CCA_RESULT_SUCCESS,
            "granted_units": 0,
                "validity_time": 0,
                "final_unit": False,
        }


async def _read_message(reader: asyncio.StreamReader) -> Optional[bytes]:
    try:
        header = await reader.readexactly(HEADER_LEN)
    except asyncio.IncompleteReadError:
        return None
    length = int.from_bytes(header[1:4], "big")
    if length < HEADER_LEN or length > 65535:
        raise ValueError(f"invalid message length {length}")
    body = b""
    remaining = length - HEADER_LEN
    while remaining:
        chunk = await reader.read(remaining)
        if not chunk:
            return None
        body += chunk
        remaining -= len(chunk)
    return header + body


async def main_async() -> None:
    host = os.getenv("OCS_HOST", "0.0.0.0")
    port = int(os.getenv("OCS_PORT", "3869"))
    origin_host = os.getenv("OCS_ORIGIN_HOST", "ocs.core.local")
    origin_realm = os.getenv("OCS_ORIGIN_REALM", "core.local")

    server = OcsServer(host=host, port=port,
                       origin_host=origin_host, origin_realm=origin_realm)
    await server.start()

    loop = asyncio.get_running_loop()
    stop_event = asyncio.Event()

    def handle_signal():
        stop_event.set()

    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, handle_signal)
        except NotImplementedError:
            pass

    await stop_event.wait()
    await server.stop()


def main() -> None:
    logging.basicConfig(
        level=getattr(logging, os.getenv("LOG_LEVEL", "INFO").upper()),
        format="%(asctime)s %(name)s %(levelname)s %(message)s",
    )
    try:
        from corelib.logging_utils import apply_dual_time
        apply_dual_time()
    except ImportError:
        pass
    asyncio.run(main_async())


if __name__ == "__main__":
    main()
