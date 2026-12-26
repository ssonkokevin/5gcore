#!/usr/bin/env python3
"""
Gx Diameter interface (TS 29.212 / TS 29.213) for the PCF/PCRF.

The PGW (PCEF) connects as a Diameter peer over Gx and sends:
  CCR-I (Credit-Control Request, Initial) when a bearer is established
  CCR-U (Update) when bearer parameters change
  CCR-T (Terminate) when a bearer is released

The PCF answers with CCA carrying PCC-Rule-Install / QoS-Rule /
Charging-Rule-Install AVPs derived from the PCF policy engine.
"""

from __future__ import annotations

import asyncio
import logging
import os
import struct
import sys
import threading
from typing import Any, Dict, List, Optional

# Make the repo root importable so `corelib` resolves in-container (/app/corelib)
# and on the host (<repo>/corelib), regardless of cwd or layout depth.
_here = os.path.dirname(os.path.abspath(__file__))
for _candidate in (_here, os.path.dirname(_here), os.path.dirname(os.path.dirname(_here))):
    if _candidate not in sys.path and os.path.isdir(os.path.join(_candidate, "corelib")):
        sys.path.insert(0, _candidate)

from corelib.diameter import (  # noqa: E402
    APP_GX, APP_CX,
    AVP_AUTH_APPLICATION_ID, AVP_AUTH_SESSION_STATE, AVP_DESTINATION_HOST,
    AVP_DESTINATION_REALM, AVP_ERROR_MESSAGE, AVP_ORIGIN_HOST,
    AVP_ORIGIN_REALM, AVP_RESULT_CODE, AVP_SESSION_ID, AVP_USER_NAME,
    AVP_VENDOR_ID, AVP_VENDOR_SPECIFIC_APPLICATION_ID,
    CMD_CAPABILITIES_EXCHANGE, CMD_DEVICE_WATCHDOG,
    FLAG_ERROR, FLAG_PROXYABLE, FLAG_REQUEST,
    Message, decode_message, decode_avps,
    HEADER_LEN, VERSION,
    VENDOR_3GPP,
    RESULT_SUCCESS, RESULT_UNABLE_TO_COMPLY,
)

PCFEngine = None  # type: ignore[assignment]
SmPolicyContextData = None  # type: ignore[assignment]

logger = logging.getLogger("pcf-gx")

# ---------------------------------------------------------------------------
# Diameter base constants (RFC 6733)
# ---------------------------------------------------------------------------
CMD_CER = 257
CMD_CEA = 257
CMD_DWR = 280
CMD_DWA = 280
CMD_DPA = 282
CMD_CCR = 272   # Credit-Control Request/Answer (RFC 4006, TS 29.212 Gx)

# ---------------------------------------------------------------------------
# Gx / Credit-Control AVP codes (TS 29.212, RFC 4006)
# ---------------------------------------------------------------------------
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
AVP_CC_TARIFF_CHANGE = 452
AVP_CC_USER_NAME = 1
AVP_CC_SUBSCRIPTION_ID = 443
AVP_CC_SUBSCRIPTION_ID_TYPE = 450
AVP_CC_SUBSCRIPTION_ID_DATA = 444
AVP_CC_TIME_QUOTA_THRESHOLD = 451
AVP_CC_VOLUME_QUOTA_THRESHOLD = 455

# CCR types
CCR_TYPE_INITIAL = 1
CCR_TYPE_UPDATE = 2
CCR_TYPE_TERMINATE = 3
CCR_TYPE_EVENT = 4

# Gx-specific AVPs (TS 29.212)
AVP_PCC_RULE_INSTALL = 1221
AVP_PCC_RULE_REMOVE = 1222
AVP_PCC_RULE_NAME = 1223
AVP_PCC_RULE_ACTIVATION_TIME = 1224
AVP_PCC_RULE_DEACTIVATION_TIME = 1225
AVP_FLOW_DESCRIPTION = 1226
AVP_QOS_RULE = 1227
AVP_QOS_RULE_NAME = 1228
AVP_QOS_CLASS_IDENTIFIER = 1035
AVP_MAX_REQUESTED_BANDWIDTH_UL = 513
AVP_MAX_REQUESTED_BANDWIDTH_DL = 514
AVP_GUARANTEED_REQUESTED_BANDWIDTH_UL = 515
AVP_GUARANTEED_REQUESTED_BANDWIDTH_DL = 516
AVP_EVENT_TRIGGER = 1422
AVP_CHARGING_RULE_INSTALL = 1221
AVP_CHARGING_RULE_REMOVE = 1222
AVP_CHARGING_RULE_NAME = 1025
AVP_RAT_TYPE = 1032
AVP_USER_LOCATION_INFO = 1243
AVP_SERVING_NODE = 844
AVP_3GPP_USER_LOCATION_INFO = 26275

# Result codes (Gx)
GX_RESULT_SUCCESS = 2001
GX_RESULT_DIAMETER_SUCCESS = 2001
GX_RESULT_DIAMETER_LIMITED_SUCCESS = 2002

# ---------------------------------------------------------------------------
# AVP encoding helpers (self-contained, RFC 6733 / TS 29.212)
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
    avps.append(_u32(AVP_AUTH_APPLICATION_ID, APP_GX, vendor=False))

    if result_code >= 3000 and error_message:
        avps.append(_plain(AVP_ERROR_MESSAGE, error_message.encode("utf-8"), mandatory=False))

    if extra_avps:
        avps.extend(extra_avps)

    body = b"".join(avps)
    return _build_diameter_message(command_code, FLAG_PROXYABLE, APP_GX,
                                   request.hop_by_hop, request.end_to_end, body)


def _build_cca(request: Message,
               result_code: int,
               origin_host: str,
               origin_realm: str,
               extra_avps: List[bytes] = None,
               error_message: Optional[str] = None) -> bytes:
    """Build a Credit-Control Answer (CCA) echoing the request's
    hop-by-hop and end-to-end identifiers."""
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


# ---------------------------------------------------------------------------
# Gx-specific AVP builders
# ---------------------------------------------------------------------------

def _pcc_rule_install_avp(rule_id: str,
                          flow_desc: Optional[str],
                          flow_direction: Optional[str],
                          flow_id: Optional[int],
                          qos_id: Optional[str],
                          five_qi: Optional[int],
                          maxbr_ul: Optional[str],
                          maxbr_dl: Optional[str],
                          rating_group: Optional[int],
                          service_identifier: Optional[int]) -> bytes:
    """Build a PCC-Rule-Install grouped AVP (TS 29.212 AVP code 1221)."""
    inner: List[bytes] = []

    inner.append(_utf8(AVP_PCC_RULE_NAME, rule_id, vendor=True))

    if flow_desc is not None:
        inner.append(_utf8(AVP_FLOW_DESCRIPTION, flow_desc, vendor=True))
    if flow_direction is not None:
        inner.append(_u32(1229, 0 if flow_direction == "BOTH" else 1, vendor=True))
    if flow_id is not None:
        inner.append(_u32(1230, flow_id, vendor=True))

    if qos_id is not None or five_qi is not None:
        qos_inner: List[bytes] = []
        if qos_id is not None:
            qos_inner.append(_utf8(AVP_QOS_RULE_NAME, qos_id, vendor=True))
        if five_qi is not None:
            qos_inner.append(_u32(AVP_QOS_CLASS_IDENTIFIER, five_qi, vendor=True))
        if maxbr_ul is not None:
            qos_inner.append(_u32(AVP_MAX_REQUESTED_BANDWIDTH_UL,
                                  _rate_to_bps(maxbr_ul), vendor=True))
        if maxbr_dl is not None:
            qos_inner.append(_u32(AVP_MAX_REQUESTED_BANDWIDTH_DL,
                                  _rate_to_bps(maxbr_dl), vendor=True))
        inner.append(_grouped(AVP_QOS_RULE, b"".join(qos_inner), vendor=True))

    if rating_group is not None:
        inner.append(_u32(AVP_CC_RATING_GROUP, rating_group, vendor=True))
    if service_identifier is not None:
        inner.append(_u32(AVP_CC_SERVICE_IDENTIFIER, service_identifier, vendor=True))

    return _grouped(AVP_PCC_RULE_INSTALL, b"".join(inner), vendor=True)


def _rate_to_bps(rate: str) -> int:
    """Convert a rate string like '10000000' to bps."""
    try:
        return int(rate)
    except (ValueError, TypeError):
        return 0


def _mscc_avp(rating_group: int,
              service_identifier: Optional[int],
              granted_units: int = 0,
              validity_time: Optional[int] = None) -> bytes:
    """Build a Multiple-Services-Credit-Control grouped AVP."""
    inner: List[bytes] = [
        _u32(AVP_CC_RATING_GROUP, rating_group, vendor=True),
    ]
    if service_identifier is not None:
        inner.append(_u32(AVP_CC_SERVICE_IDENTIFIER, service_identifier, vendor=True))
    gsu_inner: List[bytes] = [
        _u32(431, granted_units, vendor=True),  # CC-Total-Octets
    ]
    inner.append(_grouped(AVP_CC_GRANTED_SERVICE_UNIT, b"".join(gsu_inner), vendor=True))
    if validity_time is not None:
        inner.append(_u32(AVP_CC_VALIDITY_TIME, validity_time, vendor=True))
    return _grouped(AVP_CC_MULTIPLE_SERVICE_INDICATOR, b"".join(inner), vendor=True)


# ---------------------------------------------------------------------------
# Gx server
# ---------------------------------------------------------------------------

class GxServer:
    """Diameter Gx server for the PCF/PCRF."""

    def __init__(self,
                 host: str = "0.0.0.0",
                 port: int = 3870,
                 engine: Any = None,
                 origin_host: str = "pcf.core.local",
                 origin_realm: str = "core.local",
                 vendor_id: int = VENDOR_3GPP):
        self.host = host
        self.port = port
        self.engine = engine
        self.origin_host = origin_host
        self.origin_realm = origin_realm
        self.vendor_id = vendor_id
        self._server: Optional[asyncio.AbstractServer] = None
        self.stats = {"cer": 0, "dwr": 0, "ccr_i": 0, "ccr_u": 0,
                      "ccr_t": 0, "cca": 0, "unknown": 0}
        # Track SM policy sessions created at CCR-I for cleanup at CCR-T (item 5)
        self._sessions: Dict[str, Any] = {}

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._serve, self.host, self.port)
        sockets = self._server.sockets or ()
        if sockets:
            self.port = sockets[0].getsockname()[1]
        logger.info("Gx server listening on %s:%d (TCP)", self.host, self.port)

    async def stop(self) -> None:
        if self._server is not None:
            self._server.close()
            await self._server.wait_closed()
            self._server = None

    async def _serve(self, reader: asyncio.StreamReader,
                     writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        logger.info("Gx peer connected: %s", peer)
        try:
            while True:
                raw = await _read_message(reader)
                if raw is None:
                    break
                try:
                    request = decode_message(raw)
                except Exception as exc:
                    logger.warning("Gx: malformed message from %s: %s", peer, exc)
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

        # Base protocol
        if cc == CMD_CER:
            self.stats["cer"] += 1
            return self._handle_cer(request)
        if cc == CMD_DWR:
            self.stats["dwr"] += 1
            return self._handle_dwr(request)
        if cc == CMD_DPA:
            return None

        # Gx / Credit-Control
        if cc == CMD_CCR and app == APP_GX:
            return self._handle_ccr(request)

        self.stats["unknown"] += 1
        logger.warning("Gx: unknown command %d app %d", cc, app)
        return _build_cca(request, RESULT_UNABLE_TO_COMPLY,
                          self.origin_host, self.origin_realm,
                          error_message="unsupported command")

    # --- base protocol ---------------------------------------------------

    def _handle_cer(self, request: Message) -> bytes:
        avps: List[bytes] = [
            _u32(AVP_VENDOR_ID, self.vendor_id, vendor=False),
        ]
        return _build_cea(request, GX_RESULT_SUCCESS, self.origin_host,
                          self.origin_realm, extra_avps=avps)

    def _handle_dwr(self, request: Message) -> bytes:
        avps: List[bytes] = []
        return _build_answer(request, CMD_DWA, GX_RESULT_SUCCESS,
                             self.origin_host, self.origin_realm)

    # --- Gx / Credit-Control --------------------------------------------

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
        for a in request.all_avps(AVP_CC_USER_NAME):
            imsi = a.as_string()
            break
        if not imsi:
            for a in request.all_avps(AVP_CC_SUBSCRIPTION_ID_DATA):
                imsi = a.as_string()
                break

        logger.info("Gx CCR type=%s number=%d session=%s imsi=%s",
                    ccrt, ccrn, session_id_str, imsi)

        if ccrt == CCR_TYPE_INITIAL:
            self.stats["ccr_i"] += 1
            # Track the session for cleanup at CCR-T (item 5). Key by the
            # session-id string, not the AVP object.
            self._sessions[session_id_str] = imsi
            return self._ccr_initial(request, imsi, session_id_str, ccrn)
        if ccrt == CCR_TYPE_UPDATE:
            self.stats["ccr_u"] += 1
            return self._ccr_update(request, imsi, session_id_str, ccrn)
        if ccrt == CCR_TYPE_TERMINATE:
            self.stats["ccr_t"] += 1
            return self._ccr_terminate(request, imsi, session_id_str, ccrn)
        if ccrt == CCR_TYPE_EVENT:
            self.stats["ccr_u"] += 1
            return self._ccr_event(request, imsi, session_id_str, ccrn)

        return _build_cca(request, RESULT_UNABLE_TO_COMPLY,
                          self.origin_host, self.origin_realm,
                          error_message="unknown CC-Request-Type")

    def _ccr_initial(self, request: Message, imsi: Optional[str],
                     session_id: str, ccrn: int) -> bytes:
        """Handle CCR-I: create/lookup a policy session and return CCA
        with PCC rules, QoS, and charging decisions."""
        extra: List[bytes] = []

        # Echo request-type and request-number
        extra.append(_u32(AVP_CC_REQUEST_TYPE, CCR_TYPE_INITIAL, vendor=False))
        extra.append(_u32(AVP_CC_REQUEST_NUMBER, ccrn, vendor=False))

        # Session-ID
        if session_id:
            extra.append(_plain(AVP_SESSION_ID, session_id.encode("utf-8")))

        # Build policy decision from the PCF engine if available
        policy_avps = self._build_policy_avps(imsi, session_id)
        extra.extend(policy_avps)

        # MSCC with default rating group
        extra.append(_mscc_avp(rating_group=100, service_identifier=1,
                               granted_units=0, validity_time=0))

        self.stats["cca"] += 1
        return _build_cca(request, GX_RESULT_SUCCESS, self.origin_host,
                          self.origin_realm, extra_avps=extra)

    def _ccr_update(self, request: Message, imsi: Optional[str],
                    session_id: str, ccrn: int) -> bytes:
        extra: List[bytes] = [
            _u32(AVP_CC_REQUEST_TYPE, CCR_TYPE_UPDATE, vendor=False),
            _u32(AVP_CC_REQUEST_NUMBER, ccrn, vendor=False),
        ]
        if session_id:
            extra.append(_plain(AVP_SESSION_ID, session_id.encode("utf-8")))
        extra.extend(self._build_policy_avps(imsi, session_id))
        self.stats["cca"] += 1
        return _build_cca(request, GX_RESULT_SUCCESS, self.origin_host,
                          self.origin_realm, extra_avps=extra)

    def _ccr_terminate(self, request: Message, imsi: Optional[str],
                       session_id: str, ccrn: int) -> bytes:
        extra: List[bytes] = [
            _u32(AVP_CC_REQUEST_TYPE, CCR_TYPE_TERMINATE, vendor=False),
            _u32(AVP_CC_REQUEST_NUMBER, ccrn, vendor=False),
        ]
        if session_id:
            extra.append(_plain(AVP_SESSION_ID, session_id.encode("utf-8")))
        # Delete the SM policy association created at CCR-I (item 1 fix)
        sm_policy_id = self._sessions.pop(session_id, None)
        if sm_policy_id is not None and self.engine is not None:
            try:
                if hasattr(self.engine, "delete_policy"):
                    self.engine.delete_policy(sm_policy_id)
            except Exception as exc:
                logger.warning("Gx: delete_policy failed for %s: %s",
                               session_id, exc)
        self.stats["cca"] += 1
        return _build_cca(request, GX_RESULT_SUCCESS, self.origin_host,
                          self.origin_realm, extra_avps=extra)

    def _ccr_event(self, request: Message, imsi: Optional[str],
                   session_id: str, ccrn: int) -> bytes:
        extra: List[bytes] = [
            _u32(AVP_CC_REQUEST_TYPE, CCR_TYPE_EVENT, vendor=False),
            _u32(AVP_CC_REQUEST_NUMBER, ccrn, vendor=False),
        ]
        if session_id:
            extra.append(_plain(AVP_SESSION_ID, session_id.encode("utf-8")))
        extra.extend(self._build_policy_avps(imsi, session_id))
        self.stats["cca"] += 1
        return _build_cca(request, GX_RESULT_SUCCESS, self.origin_host,
                          self.origin_realm, extra_avps=extra)

    # --- policy decision -> Gx AVPs --------------------------------------

    def _build_policy_avps(self, imsi: Optional[str],
                           session_id: str) -> List[bytes]:
        """Convert PCF engine policy decisions into Gx CCA AVPs."""
        global SmPolicyContextData
        if SmPolicyContextData is None:
            try:  # lazy import breaks circular import with pcf_server
                from pcf_server import SmPolicyContextData as _SPCD  # noqa: E402
                SmPolicyContextData = _SPCD
            except Exception:  # pragma: no cover - pcf_server unavailable
                pass
        avps: List[bytes] = []

        if self.engine is None:
            return avps

        context = None
        if SmPolicyContextData is not None:
            context = SmPolicyContextData(
                supi=imsi or "unknown",
                pdu_session_id=0,
                dnn="internet",
                access_type="3GPP_ACCESS",
                rat_type="LTE",
            )

        try:
            if context is not None and hasattr(self.engine, "create_policy"):
                decision, sm_policy_id = self.engine.create_policy(context)
                # Store policy id for cleanup at CCR-T (item 1 fix)
                if session_id and sm_policy_id is not None:
                    self._sessions[session_id] = sm_policy_id
            else:
                decision = None
        except Exception as exc:
            logger.warning("Gx: policy engine error: %s", exc)
            return avps

        if decision is None:
            return avps

        # Event triggers from the policy decision
        for trigger in decision.policy_ctrl_req_triggers:
            avps.append(_utf8(AVP_EVENT_TRIGGER, trigger, vendor=True))

        # PCC rules
        for rule_id, rule in decision.pcc_rules.items():
            qos_data = None
            chg_data = None
            for ref in rule.ref_qos_data:
                if ref in decision.qos_decs:
                    qos_data = decision.qos_decs[ref]
                    break
            for ref in rule.ref_chg_data:
                if ref in decision.chg_decs:
                    chg_data = decision.chg_decs[ref]
                    break

            avps.append(_pcc_rule_install_avp(
                rule_id=rule_id,
                flow_desc=rule.flow_infos[0].flow_description if rule.flow_infos else None,
                flow_direction=rule.flow_infos[0].flow_direction if rule.flow_infos else None,
                flow_id=rule.flow_infos[0].flow_id if rule.flow_infos else None,
                qos_id=qos_data.qos_id if qos_data else None,
                five_qi=qos_data.five_qi if qos_data else None,
                maxbr_ul=qos_data.maxbr_ul if qos_data else None,
                maxbr_dl=qos_data.maxbr_dl if qos_data else None,
                rating_group=chg_data.rating_group if chg_data else None,
                service_identifier=chg_data.service_id if chg_data else None,
            ))

        # MSCC per charging profile
        for chg_id, chg in decision.chg_decs.items():
            avps.append(_mscc_avp(
                rating_group=chg.rating_group,
                service_identifier=chg.service_id,
                granted_units=0,
                validity_time=0 if chg.online else None,
            ))

        return avps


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


# ---------------------------------------------------------------------------
# Standalone runner
# ---------------------------------------------------------------------------

async def main_async() -> None:
    host = os.getenv("GX_HOST", "0.0.0.0")
    port = int(os.getenv("GX_PORT", "3870"))
    origin_host = os.getenv("GX_ORIGIN_HOST", "pcf.core.local")
    origin_realm = os.getenv("GX_ORIGIN_REALM", "core.local")

    engine = None
    if PCFEngine is not None:
        import yaml
        config_path = os.getenv("PCF_CONFIG", "/app/config/pcf.yaml")
        try:
            with open(config_path, "r") as f:
                config = yaml.safe_load(f) or {}
            engine = PCFEngine(config)
        except FileNotFoundError:
            logger.warning("PCF config not found, running without engine: %s", config_path)
        except Exception as exc:
            logger.warning("Could not init PCF engine: %s", exc)

    server = GxServer(host=host, port=port, engine=engine,
                      origin_host=origin_host, origin_realm=origin_realm)
    await server.start()

    loop = asyncio.get_running_loop()
    stop_event = asyncio.Event()

    def handle_signal():
        stop_event.set()

    for sig in (asyncio.SIGINT, asyncio.SIGTERM):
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
