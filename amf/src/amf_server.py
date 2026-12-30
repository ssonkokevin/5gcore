"""Custom AMF - Access and Mobility Management Function.

Scope of this service, stated honestly:

  implemented   NRF registration/heartbeat with NF type AMF
                Namf_Location ProvideLocationInfo proxied to the LMF
                NG Setup and initial UE NAS over NGAP/SCTP
                5G-AKA challenge/RES* verification through the AUSF,
                with SQN resynchronization
                NAS security mode (NEA2/NIA2), Registration Accept /
                Registration Complete
                N11 PDU session creation via the SMF (SM context +
                UE IP + CN tunnel), NGAP PDU Session Resource Setup
                carrying the NAS Establishment Accept, and the AN
                tunnel update back to the SMF on setup response

  not built     user-plane packet forwarding through the UPF.

The value of this service today is the service-based side: GMLC -> AMF ->
LMF discovery and location request forwarding, with failure causes that do not
pretend a position exists.
"""

from __future__ import annotations

import logging
import hmac
import os
import sys
import threading
import time
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass, field, replace
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

for _p in (os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")), "/app"):
    if _p not in sys.path:
        sys.path.insert(0, _p)
from corelib import wire  # noqa: E402
from corelib.http import TransportError, request_json  # noqa: E402
from corelib.milenage import hxres_star, kamf, knas_enc, knas_int, nea2_encrypt, nia2_mac  # noqa: E402
from corelib.nrf_client import NrfClient, service as nf_service  # noqa: E402
from lib.codecs import ngap as ngap_codec  # noqa: E402
from lib.codecs import nas5g as nas5g_codec  # noqa: E402


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in ("1", "true", "yes", "on"):
        return True
    if normalized in ("0", "false", "no", "off"):
        return False
    raise ValueError(f"{name} must be a boolean value")

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(name)s %(levelname)s %(message)s",
)
try:
    from corelib.logging_utils import apply_dual_time

    apply_dual_time()
except ImportError:
    pass
logger = logging.getLogger("amf")

HOST = os.getenv("AMF_HOST", "0.0.0.0")
PORT = int(os.getenv("AMF_PORT", "8001"))
N2_HOST = os.getenv("AMF_N2_HOST", "0.0.0.0")
N2_PORT = int(os.getenv("AMF_N2_PORT", "38412"))
N2_ENABLED = _env_bool("AMF_N2_ENABLED", True)
NGAP_PPID = 60
PUBLIC_HOST = os.getenv("AMF_PUBLIC_HOST", "amf.core.local")
IPV4 = os.getenv("AMF_IPV4", "")

# SCP support for NRF registration/heartbeat
USE_SCP = _env_bool("AMF_USE_SCP", False)
SCP_ADDR = os.getenv("AMF_SCP_ADDR", "scp5g")
SCP_PORT = int(os.getenv("AMF_SCP_PORT", "8080"))

if USE_SCP:
    NRF_URL = f"http://{SCP_ADDR}:{SCP_PORT}"
    logger.info("AMF using SCP for NRF registration: %s", NRF_URL)
else:
    NRF_URL = f"http://{os.getenv('NRF_ADDR', 's3c-nrf')}:{os.getenv('NRF_PORT', '8000')}"
    logger.info("AMF using direct NRF: %s", NRF_URL)

PLMN = {
    "mcc": os.getenv("PLMN_MCC", "001"),
    "mnc": os.getenv("PLMN_MNC", "010"),
}
AMF_NG_SETUP = ngap_codec.NGSetupConfig(
    plmn=ngap_codec.plmn_identity(PLMN["mcc"], PLMN["mnc"]),
    sst=bytes.fromhex(os.getenv("AMF_SST", "01")),
    sd=bytes.fromhex(os.getenv("AMF_SD", "")) or None,
    name=os.getenv("AMF_NAME", "hamiltel-amf"),
    region_id=int(os.getenv("AMF_REGION_ID", "1")),
    set_id=int(os.getenv("AMF_SET_ID", "1")),
    pointer=int(os.getenv("AMF_POINTER", "0")),
)
LMF_TIMEOUT = float(os.getenv("AMF_LMF_TIMEOUT", "5"))
DISCOVERY_TTL = float(os.getenv("AMF_DISCOVERY_TTL", "10"))
AUSF_TIMEOUT = float(os.getenv("AMF_AUSF_TIMEOUT", "5"))
SMF_URL = os.getenv(
    "SMF_URL",
    f"http://{os.getenv('SMF_ADDR', 's3c-smf')}:{os.getenv('SMF_PORT', '7777')}",
).rstrip("/")
SMF_TIMEOUT = float(os.getenv("AMF_SMF_TIMEOUT", "10"))
PDU_DNN = os.getenv("PDU_DNN", "internet")
MAX_RESYNC_ATTEMPTS = 2
SERVING_NETWORK_NAME = (
    f"5G:mnc{PLMN['mnc'].zfill(3)}.mcc{PLMN['mcc']}.3gppnetwork.org"
)

nf = NrfClient(
    base_url=NRF_URL,
    nf_instance_id=os.getenv("AMF_NF_INSTANCE_ID", f"amf-{uuid.uuid4()}"),
    nf_type="AMF",
    nf_services=[
        nf_service("namf-loc", "namf-loc-1", PORT),
        nf_service("namf-comm", "namf-comm-1", PORT),
    ],
    fqdn=PUBLIC_HOST,
    ipv4=IPV4,
    plmn=PLMN,
    heartbeat_seconds=int(os.getenv("NRF_HEARTBEAT_TIMER", "30")),
)

_lmf_cache: Dict[str, Any] = {"url": None, "at": 0.0}
_ausf_cache: Dict[str, Any] = {"url": None, "at": 0.0}
_cache_lock = threading.Lock()
_n2_server: Optional[wire.Server] = None
_n2_unavailable_reason: Optional[str] = None


@dataclass(frozen=True)
class UeContext:
    ran_ue_ngap_id: int
    amf_ue_ngap_id: int
    peer: str
    state: str
    registration_type: int
    nas_ksi: int
    identity_type: int
    mobile_identity: Dict[str, Any]
    supi_or_suci: str
    ausf_url: Optional[str]
    auth_context_id: Optional[str]
    rand: Optional[bytes]
    hxres_star: Optional[bytes]
    supi: Optional[str]
    kseaf: Optional[bytes]
    kamf: Optional[bytes]
    knas_enc: Optional[bytes]
    knas_int: Optional[bytes]
    dl_count: int
    ul_count: int
    security_active: bool
    resync_attempts: int
    guti: Optional[bytes]
    updated_at: float
    ue_security_capabilities: bytes = b""
    pdu_sessions: Dict[int, Dict[str, Any]] = field(default_factory=dict)
    initial_context_setup_sent: bool = False
    cm_idle: bool = False


_ue_context_lock = threading.Lock()
_ue_contexts: Dict[tuple[str, int], UeContext] = {}
_idle_contexts: Dict[str, UeContext] = {}
_paging_last_at: Dict[str, float] = {}
_registration_requests = 0
_next_amf_ue_ngap_id = 1
_next_five_tmsi = 1
MAX_PENDING_UE_CONTEXTS = 1024
UE_CONTEXT_TTL_SECONDS = 300
IDLE_TTL_SECONDS = 3600


def _prune_ue_contexts(now: float) -> list[str]:
    """Prune stale registered and expired idle contexts.

    Caller must hold _ue_context_lock. Returns the SMF context refs of expired
    CM-IDLE sessions; the caller releases them outside the lock so the N11
    HTTP calls never block while the AMF context lock is held.
    """
    release_refs: list[str] = []
    for key, context in list(_ue_contexts.items()):
        if now - context.updated_at > UE_CONTEXT_TTL_SECONDS:
            if context.state == "registered" and context.pdu_sessions:
                continue
            del _ue_contexts[key]
    for key, context in list(_idle_contexts.items()):
        if now - context.updated_at > IDLE_TTL_SECONDS:
            _idle_contexts.pop(key, None)
            release_refs.extend(
                session["sm_context_ref"]
                for session in context.pdu_sessions.values()
                if isinstance(session.get("sm_context_ref"), str)
            )
    return release_refs


def _idle_key(context: UeContext) -> str:
    """Key a CM-IDLE context by 5G-GUTI (or SUPI/S-TMSI), never the gNB peer/RAN ID."""
    if context.guti:
        return context.guti.hex()
    return context.supi or context.supi_or_suci or f"amf{context.amf_ue_ngap_id}"


def _release_idle_context(context: UeContext) -> None:
    with _ue_context_lock:
        refs = [
            session["sm_context_ref"]
            for session in context.pdu_sessions.values()
            if isinstance(session.get("sm_context_ref"), str)
        ]
        if _idle_contexts.pop(_idle_key(context), None) is None:
            refs = []
    # Release SMF sessions outside the lock (N11 HTTP calls may block).
    for ref in refs:
        _release_sm_context(ref)
    if refs:
        logger.info(
            "Released CM-IDLE context for RAN UE NGAP ID %s (%d SMF session(s))",
            context.ran_ue_ngap_id, len(refs),
        )


def _release_idle_for_identity(identity: Optional[str]) -> int:
    if not identity:
        return 0
    refs: list[str] = []
    released = 0
    with _ue_context_lock:
        for key, context in list(_idle_contexts.items()):
            if context.supi == identity or context.supi_or_suci == identity:
                _idle_contexts.pop(key, None)
                refs.extend(
                    session["sm_context_ref"]
                    for session in context.pdu_sessions.values()
                    if isinstance(session.get("sm_context_ref"), str)
                )
                released += 1
    # Release SMF sessions outside the lock (N11 HTTP calls may block).
    for ref in refs:
        _release_sm_context(ref)
    return released


def _allocate_amf_ue_ngap_id() -> int:
    global _next_amf_ue_ngap_id
    with _ue_context_lock:
        value = _next_amf_ue_ngap_id
        _next_amf_ue_ngap_id = (_next_amf_ue_ngap_id + 1) % (1 << 40)
        if _next_amf_ue_ngap_id == 0:
            _next_amf_ue_ngap_id = 1
        return value


def _generate_guti(context: UeContext) -> bytes:
    """Generate a 5G-GUTI mobile identity value (TS 23.003 §28.8).

    11 octets: 0xF2 type/format octet, PLMN(3), AMF Region ID(1),
    AMF Set ID (10 bits) packed with AMF Pointer (6 bits) in 2 octets,
    5-TMSI(4).
    """
    global _next_five_tmsi
    plmn = ngap_codec.plmn_identity(PLMN["mcc"], PLMN["mnc"])
    region_id = bytes([AMF_NG_SETUP.region_id])
    set_pointer = bytes([
        AMF_NG_SETUP.set_id >> 2,
        ((AMF_NG_SETUP.set_id & 0x03) << 6) | AMF_NG_SETUP.pointer,
    ])
    tmsi = _next_five_tmsi.to_bytes(4, "big")
    _next_five_tmsi = (_next_five_tmsi + 1) % (1 << 32)
    if _next_five_tmsi == 0:
        _next_five_tmsi = 1
    return b"\xf2" + plmn + region_id + set_pointer + tmsi


def _set_ue_context(context: UeContext, expected: Optional[UeContext] = None) -> bool:
    with _ue_context_lock:
        key = (context.peer, context.ran_ue_ngap_id)
        if expected is not None and _ue_contexts.get(key) is not expected:
            return False
        _ue_contexts[key] = context
        return True


def _discover_ausf_url() -> Optional[str]:
    now = time.time()
    with _cache_lock:
        if _ausf_cache["url"] and now - _ausf_cache["at"] < DISCOVERY_TTL:
            return _ausf_cache["url"]

    instances = nf.discover("AUSF", ["nausf-auth"])
    for instance in instances:
        for svc in instance.get("nfServices", []):
            if svc.get("serviceName") != "nausf-auth":
                continue
            for endpoint in svc.get("ipEndPoints", []):
                host = endpoint.get("ipv4Address") or instance.get("fqdn")
                port = endpoint.get("port")
                if host and port:
                    url = f"http://{host}:{port}"
                    with _cache_lock:
                        _ausf_cache.update({"url": url, "at": now})
                    return url
    return None


def _mark_authentication_failed(context: UeContext, reason: str) -> None:
    _set_ue_context(
        replace(context, state="authentication-failed", updated_at=time.time()),
        expected=context,
    )
    logger.warning(
        "5G-AKA authentication failed for RAN UE NGAP ID %s: %s",
        context.ran_ue_ngap_id,
        reason,
    )


def _send_registration_accept(context: UeContext) -> Optional[bytes]:
    """Send Registration Accept integrity-protected and ciphered (SHT=2)."""
    if context.knas_enc is None or context.knas_int is None:
        _mark_authentication_failed(context, "security context lacks NAS keys")
        return None
    guti = _generate_guti(context)
    try:
        tac = int(os.getenv("TAI_TAC", "1"))
        plain = nas5g_codec.registration_accept(
            guti,
            mcc=PLMN["mcc"],
            mnc=PLMN["mnc"],
            tac=tac,
            sst=int(os.getenv("AMF_SST", "01"), 16),
            sd=bytes.fromhex(os.getenv("AMF_SD") or "010203"),
        )
        nas_pdu = nas5g_codec.protect_downlink(
            plain,
            knas_int=context.knas_int,
            knas_enc=context.knas_enc,
            count=context.dl_count,
            ciphered=True,
        )
        downlink = ngap_codec.downlink_nas_transport(
            context.amf_ue_ngap_id,
            context.ran_ue_ngap_id,
            nas_pdu,
        )
    except (nas5g_codec.Nas5gError, ngap_codec.NgapError, ValueError) as exc:
        _mark_authentication_failed(context, f"could not encode Registration Accept: {exc}")
        return None
    _set_ue_context(
        replace(
            context,
            state="registration-pending",
            guti=guti,
            dl_count=(context.dl_count + 1) & 0xFFFFFF,
            security_active=True,
            updated_at=time.time(),
        ),
        expected=context,
    )
    logger.info(
        "sent Registration Accept for RAN UE NGAP ID %s",
        context.ran_ue_ngap_id,
    )
    return downlink


def _slice_sst_sd() -> tuple[int, bytes]:
    return (
        int(os.getenv("AMF_SST", "01"), 16),
        bytes.fromhex(os.getenv("AMF_SD") or "010203"),
    )


def _parse_teid(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if 0 <= value <= 0xFFFFFFFF else None
    if isinstance(value, str):
        text = value.strip()
        try:
            parsed = int(text, 0)
        except ValueError:
            try:
                parsed = int(text, 16)
            except ValueError:
                return None
        return parsed if 0 <= parsed <= 0xFFFFFFFF else None
    return None


def _protect_and_wrap_downlink(context: UeContext, plain_nas: bytes) -> Optional[bytes]:
    """Cipher+integrity-protect a plain NAS PDU and wrap it in NGAP DLNASTransport."""
    if context.knas_enc is None or context.knas_int is None:
        return None
    try:
        nas_pdu = nas5g_codec.protect_downlink(
            plain_nas,
            knas_int=context.knas_int,
            knas_enc=context.knas_enc,
            count=context.dl_count,
            ciphered=True,
        )
        return ngap_codec.downlink_nas_transport(
            context.amf_ue_ngap_id, context.ran_ue_ngap_id, nas_pdu
        )
    except (nas5g_codec.Nas5gError, ngap_codec.NgapError) as exc:
        logger.warning(
            "could not protect downlink NAS for RAN UE NGAP ID %s: %s",
            context.ran_ue_ngap_id, exc,
        )
        return None


def _create_sm_context(
    context: UeContext, psi: int
) -> Optional[Dict[str, Any]]:
    """N11: ask the SMF to create an SM context for this PDU session."""
    sst, sd = _slice_sst_sd()
    try:
        tac = int(os.getenv("TAI_TAC", "1"))
    except ValueError:
        tac = 1
    body = {
        "supi": context.supi,
        "pduSessionId": psi,
        "dnn": PDU_DNN,
        "sNssai": {"sst": sst, "sd": sd.hex()},
        "servingNfId": "amf-1",
        "servingNetwork": SERVING_NETWORK_NAME,
        "anType": "3GPP_ACCESS",
        "accessType": "3GPP_ACCESS",
        "ratType": "NR",
        "pduSessionType": "IPV4",
        "userLocationInfo": {
            "tai": {
                "plmnId": {"mcc": PLMN["mcc"], "mnc": PLMN["mnc"]},
                "tac": tac,
            }
        },
    }
    try:
        status, response = request_json(
            "POST", f"{SMF_URL}/nsmf-pdusession/v1/sm-contexts", body, timeout=SMF_TIMEOUT
        )
    except TransportError as exc:
        logger.warning(
            "SMF create SM context unavailable for RAN UE NGAP ID %s: %s",
            context.ran_ue_ngap_id, exc,
        )
        return None
    if status not in (200, 201) or not isinstance(response, dict):
        logger.warning(
            "SMF rejected SM context for RAN UE NGAP ID %s: HTTP %s %s",
            context.ran_ue_ngap_id, status, response,
        )
        return None
    return response


def _release_sm_context(sm_context_ref: str) -> bool:
    """N11: tell the SMF to release an SM context (frees IP + PFCP session)."""
    try:
        status, response = request_json(
            "POST",
            f"{SMF_URL}/nsmf-pdusession/v1/sm-contexts/{sm_context_ref}/release",
            {},
            timeout=SMF_TIMEOUT,
        )
    except TransportError as exc:
        logger.warning(
            "SMF release for SM context %s unavailable: %s", sm_context_ref, exc
        )
        return False
    if status not in (200, 201, 204):
        logger.warning(
            "SMF release for SM context %s returned HTTP %s: %s",
            sm_context_ref, status, response,
        )
        return False
    logger.info("SMF released SM context %s", sm_context_ref)
    return True


def _notify_sm_upcnx_state(sm_context_ref: str, state: str) -> None:
    """N11: ask the SMF to change the UE user-plane connection state (TS 29.502).

    Used on gNB-initiated AN release to deactivate the user plane
    (upCnxState=DEACTIVATED) while the UE is CM-IDLE: the SMF programs the
    UPF to drop downlink packets but keeps the PDU session and UE IP.
    """
    try:
        status, response = request_json(
            "POST",
            f"{SMF_URL}/nsmf-pdusession/v1/sm-contexts/{sm_context_ref}/modify",
            {"upCnxState": state},
            timeout=SMF_TIMEOUT,
        )
        if status not in (200, 201):
            logger.warning(
                "SMF upCnxState %s for %s returned HTTP %s: %s",
                state, sm_context_ref, status, response,
            )
    except TransportError as exc:
        logger.warning(
            "SMF upCnxState %s for %s unavailable: %s", state, sm_context_ref, exc
        )


def _handle_deregistration_request(
    context: UeContext, body: bytes, connection: wire.Connection
) -> Optional[bytes]:
    """UE-initiated de-registration (TS 24.501 §5.5.2.2).

    Releases every PDU session at the SMF, answers with Deregistration
    Accept unless the UE is switching off, then releases the NGAP context.
    """
    switch_off = nas5g_codec.deregistration_is_switch_off(body)
    with _ue_context_lock:
        key = (context.peer, context.ran_ue_ngap_id)
        if _ue_contexts.get(key) is not context:
            return None
        del _ue_contexts[key]
    refs = [
        session["sm_context_ref"]
        for session in context.pdu_sessions.values()
        if isinstance(session.get("sm_context_ref"), str)
    ]
    logger.info(
        "Deregistration Request from RAN UE NGAP ID %s (switch off: %s); "
        "releasing %d SMF session(s)",
        context.ran_ue_ngap_id, switch_off, len(refs),
    )
    for ref in refs:
        _release_sm_context(ref)
    _release_idle_for_identity(context.supi or context.supi_or_suci)
    if not switch_off:
        accept = _protect_and_wrap_downlink(
            context, nas5g_codec.deregistration_accept()
        )
        if accept is not None:
            connection.send(accept)
            logger.info(
                "sent Deregistration Accept for RAN UE NGAP ID %s",
                context.ran_ue_ngap_id,
            )
    return ngap_codec.ue_context_release_command(
        context.amf_ue_ngap_id, context.ran_ue_ngap_id
    )


def _handle_pdu_session_release(context: UeContext, psi: int, pti: int) -> Optional[bytes]:
    """UE-requested PDU session release (TS 23.502 §4.3.4.2).

    The SMF releases the user plane first; then the gNB gets the release
    with the NAS command for the UE. The UE stays registered.
    """
    session = context.pdu_sessions.get(psi)
    reject_cause = None
    if session is None:
        reject_cause = 43  # invalid PDU session identity
    elif not (isinstance(session.get("sm_context_ref"), str)
              and _release_sm_context(session["sm_context_ref"])):
        reject_cause = 31  # request rejected, unspecified
    try:
        if reject_cause is None:
            sm_message = nas5g_codec.pdu_session_release_command(psi, pti)
        else:
            sm_message = nas5g_codec.pdu_session_release_reject(psi, pti, reject_cause)
        nas_pdu = nas5g_codec.protect_downlink(
            nas5g_codec.dl_nas_transport(psi, sm_message),
            knas_int=context.knas_int,
            knas_enc=context.knas_enc,
            count=context.dl_count,
            ciphered=True,
        )
        if reject_cause is None:
            downlink = ngap_codec.pdu_session_resource_release_command(
                context.amf_ue_ngap_id, context.ran_ue_ngap_id, psi, nas_pdu
            )
        else:
            downlink = ngap_codec.downlink_nas_transport(
                context.amf_ue_ngap_id, context.ran_ue_ngap_id, nas_pdu
            )
    except (nas5g_codec.Nas5gError, ngap_codec.NgapError) as exc:
        logger.warning(
            "could not build PDU session release for RAN UE NGAP ID %s: %s",
            context.ran_ue_ngap_id, exc,
        )
        return None
    sessions = dict(context.pdu_sessions)
    if reject_cause is None:
        del sessions[psi]
    _set_ue_context(
        replace(context, pdu_sessions=sessions,
                dl_count=(context.dl_count + 1) & 0xFFFFFF, updated_at=time.time()),
        expected=context,
    )
    logger.info(
        "PDU Session Release Request (PSI %s) from RAN UE NGAP ID %s: %s",
        psi, context.ran_ue_ngap_id,
        "released, sent Release Command" if reject_cause is None
        else f"rejected with 5GSM cause {reject_cause}",
    )
    return downlink


def _handle_pdu_session_establishment(
    context: UeContext,
    request: nas5g_codec.PduSessionEstablishmentRequest,
) -> Optional[bytes]:
    """Registered-state UL NAS: create an N11 session and answer via NGAP."""
    psi = request.pdu_session_id
    if context.supi is None or context.knas_int is None or context.knas_enc is None:
        logger.warning(
            "PDU session request for RAN UE NGAP ID %s without SUPI/security context; ignoring",
            context.ran_ue_ngap_id,
        )
        return None
    existing = context.pdu_sessions.get(psi)
    if existing is not None and existing.get("state") in ("pending-an", "active"):
        logger.info(
            "duplicate PDU Session Establishment Request (PSI %s) for RAN UE NGAP ID %s; ignoring",
            psi, context.ran_ue_ngap_id,
        )
        return None

    def reject(cause: int, reason: str) -> Optional[bytes]:
        logger.warning(
            "PDU session PSI %s rejected for RAN UE NGAP ID %s: %s (5GSM cause %s)",
            psi, context.ran_ue_ngap_id, reason, cause,
        )
        plain = nas5g_codec.pdu_session_establishment_reject(psi, request.pti, cause)
        downlink = _protect_and_wrap_downlink(
            context, nas5g_codec.dl_nas_transport(psi, plain))
        if downlink is None:
            return None
        _set_ue_context(
            replace(context, dl_count=(context.dl_count + 1) & 0xFFFFFF, updated_at=time.time()),
            expected=context,
        )
        return downlink

    if request.pdu_session_type != nas5g_codec.PDU_SESSION_TYPE_IPV4:
        return reject(31, "only IPv4 PDU session type is supported")

    sm_response = _create_sm_context(context, psi)
    if sm_response is None:
        return reject(111, "SMF session creation failed")

    n2_sm_info = sm_response.get("n2SmInfo") or {}
    cn_tunnel = n2_sm_info.get("cnTunnelInfo") or {}
    cn_ipv4 = cn_tunnel.get("ipv4Addr")
    cn_teid = _parse_teid(cn_tunnel.get("teid"))
    ue_ipv4 = sm_response.get("ipv4Address")
    sm_context_ref = sm_response.get("smContextRef")
    qfi_list = n2_sm_info.get("qfiList") or [9]
    try:
        qfi = int(qfi_list[0])
    except (TypeError, ValueError, IndexError):
        qfi = 9
    qos_profiles = n2_sm_info.get("qosProfiles") or [{}]
    five_qi = 9
    if qos_profiles and isinstance(qos_profiles[0], dict):
        try:
            five_qi = int(qos_profiles[0].get("5qi", 9))
        except (TypeError, ValueError):
            five_qi = 9
    if not isinstance(cn_ipv4, str) or cn_teid is None or not isinstance(ue_ipv4, str) \
            or not isinstance(sm_context_ref, str):
        logger.warning(
            "SMF response for PSI %s lacks tunnel/IP fields: %s",
            psi, sm_response,
        )
        return reject(111, "SMF returned an incomplete session description")

    # Session-AMBR from the SMF's N2 info (bps strings); UL and DL separate.
    ambr = n2_sm_info.get("sessionAmbr") or {}
    try:
        ambr_ul_bps = int(ambr.get("uplink"))
        ambr_dl_bps = int(ambr.get("downlink"))
    except (TypeError, ValueError):
        ambr_ul_bps = ambr_dl_bps = 1_000_000_000
    ul_unit, ul_value = nas5g_codec.ambr_from_bps(ambr_ul_bps)
    dl_unit, dl_value = nas5g_codec.ambr_from_bps(ambr_dl_bps)

    sst, sd = _slice_sst_sd()
    try:
        plain_accept = nas5g_codec.pdu_session_establishment_accept(
            psi, request.pti, ue_ipv4, qfi=qfi, sst=sst, sd=sd,
            ssc_mode=request.ssc_mode or nas5g_codec.SSC_MODE_1,
            ambr_ul_unit=ul_unit, ambr_ul_value=ul_value,
            ambr_dl_unit=dl_unit, ambr_dl_value=dl_value,
        )
        protected_accept = nas5g_codec.protect_downlink(
            nas5g_codec.dl_nas_transport(psi, plain_accept),
            knas_int=context.knas_int,
            knas_enc=context.knas_enc,
            count=context.dl_count,
            ciphered=True,
        )
        setup_request = ngap_codec.pdu_session_resource_setup_request(
            context.amf_ue_ngap_id,
            context.ran_ue_ngap_id,
            psi,
            protected_accept,
            cn_ipv4,
            cn_teid,
            sst=sst,
            sd=sd,
            qfi=qfi,
            five_qi=five_qi,
            ambr_ul_bps=ambr_ul_bps,
            ambr_dl_bps=ambr_dl_bps,
        )
    except (nas5g_codec.Nas5gError, ngap_codec.NgapError) as exc:
        logger.warning(
            "could not build PDU session setup for RAN UE NGAP ID %s: %s",
            context.ran_ue_ngap_id, exc,
        )
        return reject(111, "session setup encoding failed")

    sessions = dict(context.pdu_sessions)
    sessions[psi] = {
        "state": "pending-an",
        "sm_context_ref": sm_context_ref,
        "ue_ipv4": ue_ipv4,
        "cn_ipv4": cn_ipv4,
        "cn_teid": cn_teid,
    }
    updated = replace(
        context,
        pdu_sessions=sessions,
        dl_count=(context.dl_count + 1) & 0xFFFFFF,
        updated_at=time.time(),
    )
    if not _set_ue_context(updated, expected=context):
        logger.info(
            "discarded stale PDU session setup for RAN UE NGAP ID %s",
            context.ran_ue_ngap_id,
        )
        return None
    logger.info(
        "PDU session PSI %s created for RAN UE NGAP ID %s: UE IPv4 %s, "
        "SM context %s; sent PDUSessionResourceSetupRequest",
        psi, context.ran_ue_ngap_id, ue_ipv4, sm_context_ref,
    )
    return setup_request


def _handle_pdu_session_resource_setup_response(pdu: bytes, connection: wire.Connection) -> None:
    response = ngap_codec.parse_pdu_session_resource_setup_response(pdu)
    peer = repr(getattr(connection, "peer", None))
    with _ue_context_lock:
        context = _ue_contexts.get((peer, response.ran_ue_ngap_id))
    if context is None or context.amf_ue_ngap_id != response.amf_ue_ngap_id:
        logger.warning(
            "PDU session setup response without matching UE context (RAN UE NGAP ID %s)",
            response.ran_ue_ngap_id,
        )
        return

    sessions = dict(context.pdu_sessions)
    changed = False
    for result in response.results:
        session = sessions.get(result.pdu_session_id)
        if session is None:
            logger.warning(
                "setup response for unknown PSI %s (RAN UE NGAP ID %s)",
                result.pdu_session_id, context.ran_ue_ngap_id,
            )
            continue
        sm_ref = session.get("sm_context_ref")
        modify_ok = False
        if isinstance(sm_ref, str):
            try:
                status, body = request_json(
                    "POST",
                    f"{SMF_URL}/nsmf-pdusession/v1/sm-contexts/{sm_ref}/modify",
                    {
                        "upCnxState": "ACTIVE",
                        "n2SmInfo": {
                            "anTunnelInfo": {
                                "ipv4Addr": result.dl_ipv4,
                                "teid": str(result.dl_teid),
                            },
                            "acceptedQfiList": list(result.qfis),
                        }
                    },
                    timeout=SMF_TIMEOUT,
                )
                if status in (200, 201):
                    modify_ok = True
                else:
                    logger.warning(
                        "SMF AN tunnel update for PSI %s returned HTTP %s: %s",
                        result.pdu_session_id, status, body,
                    )
            except TransportError as exc:
                logger.warning(
                    "SMF AN tunnel update for PSI %s unavailable: %s",
                    result.pdu_session_id, exc,
                )
        else:
            logger.warning(
                "PDU session PSI %s has no SM context reference; cannot activate",
                result.pdu_session_id,
            )
        session = {
            **session,
            "state": "active" if modify_ok else "failed",
            "an_ipv4": result.dl_ipv4,
            "an_teid": result.dl_teid,
            "qfis": list(result.qfis),
        }
        sessions[result.pdu_session_id] = session
        changed = True
        if modify_ok:
            logger.info(
                "PDU session PSI %s active for RAN UE NGAP ID %s: AN tunnel %s TEID %s",
                result.pdu_session_id, context.ran_ue_ngap_id, result.dl_ipv4, result.dl_teid,
            )
        else:
            logger.warning(
                "PDU session PSI %s for RAN UE NGAP ID %s not activated: "
                "SMF AN tunnel update failed",
                result.pdu_session_id, context.ran_ue_ngap_id,
            )
    for psi in response.failed_session_ids:
        if psi in sessions:
            sessions[psi] = {**sessions[psi], "state": "failed"}
            changed = True
        logger.warning(
            "gNB failed to set up PDU session PSI %s for RAN UE NGAP ID %s",
            psi, context.ran_ue_ngap_id,
        )
    if changed:
        _set_ue_context(
            replace(context, pdu_sessions=sessions, updated_at=time.time()),
            expected=context,
        )


def _handle_initial_ue_message(
    pdu: bytes, connection: wire.Connection
) -> Optional[bytes | list[bytes]]:
    global _registration_requests
    initial = ngap_codec.parse_initial_ue_message(pdu)
    nas_pdu = initial.nas_pdu
    if (len(nas_pdu) >= 3
            and nas_pdu[0] == nas5g_codec.FIVE_GMM_EPD
            and nas_pdu[2] == nas5g_codec.SERVICE_REQUEST):
        return _handle_service_request(initial, connection)
    try:
        registration = nas5g_codec.parse_registration_request(nas_pdu)
    except nas5g_codec.Nas5gError:
        # Not a Registration Request: it may be an integrity-protected
        # Service Request from a retained CM-IDLE UE (TS 24.501 §5.6.1).
        # Try integrity-based lookup against retained contexts; the message
        # type is inside the ciphered payload so it cannot be inspected here.
        return _handle_service_request(initial, connection)
    # Do NOT release retained CM-IDLE sessions here: the Registration Request
    # is unauthenticated (it may carry a GUTI, SUCI, or a SUPI that has not
    # yet been confirmed by the AUSF). Release happens after authentication
    # succeeds, matched by the confirmed SUPI (see _handle_uplink_nas_transport).
    peer = repr(getattr(connection, "peer", None))
    context = UeContext(
        ran_ue_ngap_id=initial.ran_ue_ngap_id,
        amf_ue_ngap_id=_allocate_amf_ue_ngap_id(),
        peer=peer,
        state="authentication-starting",
        registration_type=registration.registration_type,
        nas_ksi=registration.nas_ksi,
        identity_type=registration.identity_type,
        mobile_identity=registration.mobile_identity,
        supi_or_suci=registration.supi_or_suci,
        ausf_url=None,
        auth_context_id=None,
        rand=None,
        hxres_star=None,
        supi=None,
        kseaf=None,
        kamf=None,
        knas_enc=None,
        knas_int=None,
        dl_count=0,
        ul_count=0,
        security_active=False,
        resync_attempts=0,
        guti=None,
        updated_at=time.time(),
        ue_security_capabilities=registration.ue_security_capabilities,
    )
    with _ue_context_lock:
        now = time.time()
        idle_release_refs = _prune_ue_contexts(now)
        _registration_requests += 1
        context_key = (peer, initial.ran_ue_ngap_id)
        if context_key not in _ue_contexts and len(_ue_contexts) >= MAX_PENDING_UE_CONTEXTS:
            rejected = True
        else:
            rejected = False
            _ue_contexts[context_key] = context
    for ref in idle_release_refs:
        _release_sm_context(ref)
    if rejected:
        logger.warning(
            "AMF pending UE context capacity reached; request from %s was not retained",
            peer,
        )
        return None

    if registration.identity_type != 1:
        try:
            downlink = ngap_codec.downlink_nas_transport(
                context.amf_ue_ngap_id,
                context.ran_ue_ngap_id,
                nas5g_codec.identity_request(),
            )
        except ngap_codec.NgapError as exc:
            _mark_authentication_failed(context, f"could not encode Identity Request: {exc}")
            return None
        if not _set_ue_context(
            replace(context, state="identity-pending", updated_at=time.time()),
            expected=context,
        ):
            return None
        logger.info(
            "Registration with a temporary identity from RAN UE NGAP ID %s; "
            "sent Identity Request for the SUCI",
            context.ran_ue_ngap_id,
        )
        return downlink
    return _start_authentication(context, registration.supi_or_suci)


def _handle_service_request(
    initial: ngap_codec.InitialUEMessage, connection: wire.Connection
) -> Optional[bytes | list[bytes]]:
    """UE-triggered Service Request for a retained CM-IDLE UE (TS 24.501 §5.6.1).

    The Service Request is integrity-protected with the UE's retained NAS
    keys. Iterating the retained CM-IDLE contexts and validating the MAC
    implicitly identifies the UE (5G-S-TMSI/GUTI): only the matching context
    holds the key that verifies the message. A message that fails security
    validation is dropped without resurrecting any UE or touching PFCP state.

    On success the UE context is restored to CM-CONNECTED (keyed by the new
    RAN/AMF UE NGAP IDs) while preserving SUPI, GUTI, the NAS security
    context, the PDU sessions and their SMF context references. Stale N3
    tunnel information from before release is cleared; the gNB supplies a
    fresh tunnel via PDUSessionResourceSetupResponse, which the SMF converts
    to a PFCP Session Modification (FORWARD) at the correct point.
    """
    peer = repr(getattr(connection, "peer", None))
    ran_ue_ngap_id = initial.ran_ue_ngap_id
    nas_pdu = initial.nas_pdu

    with _ue_context_lock:
        candidates = list(_idle_contexts.items())

    matched = None
    outer_unwrapped = None
    outer_next_ul_count = None
    outer_nas_count = None

    # TS 24.501 initial NAS protection: when a Service Request carries a
    # NAS message container, the InitialUEMessage NAS-PDU is itself integrity
    # protected (SHT=1). Its cleartext portion contains the outer Service
    # Request and the container holds the protected full request. Verify and
    # unwrap this envelope against retained contexts before parsing the
    # cleartext Service Request fields below.
    if (len(nas_pdu) >= 2
            and nas_pdu[0] == nas5g_codec.FIVE_GMM_EPD
            and nas5g_codec.security_header_type(nas_pdu) != nas5g_codec.SECURITY_HEADER_PLAIN):
        for key, context in candidates:
            if context.knas_int is None or context.knas_enc is None:
                continue
            try:
                initial_nas, next_count = nas5g_codec.unprotect_uplink(
                    nas_pdu,
                    knas_int=context.knas_int,
                    knas_enc=context.knas_enc,
                    ul_count=context.ul_count,
                )
                identity, _container = nas5g_codec.parse_initial_service_request(initial_nas)
            except nas5g_codec.Nas5gError:
                continue
            if not context.guti or identity[1:] != context.guti[-6:]:
                continue
            outer_unwrapped = (key, context, initial_nas)
            outer_next_ul_count = next_count
            outer_nas_count = (next_count - 1) & 0xFFFFFF
            break

        if outer_unwrapped is None:
            logger.warning(
                "integrity-protected initial Service Request from %s did not match a retained UE context",
                peer,
            )
            return None

        _outer_key, _outer_context, nas_pdu = outer_unwrapped

    try:
        service_identity, protected_container = nas5g_codec.parse_initial_service_request(nas_pdu)
    except nas5g_codec.Nas5gError as exc:
        # Include the rejected NAS-PDU in the diagnostic. A UE can emit a
        # second InitialUEMessage during paging/re-establishment; without the
        # bytes, an unexpected message type cannot be distinguished from a
        # malformed Service Request or an already-unwrapped NAS message.
        logger.warning(
            "invalid initial Service Request from %s: %s (NAS-PDU=%s)",
            peer, exc, nas_pdu.hex(),
        )
        return None
    for key, context in candidates:
        if context.knas_int is None or context.knas_enc is None:
            continue
        # The first octet is the 5G-S-TMSI identity type; the remaining six
        # octets are AMF Set ID/Pointer and 5G-TMSI from the retained GUTI.
        if not context.guti or service_identity[1:] != context.guti[-6:]:
            logger.debug("Service Request S-TMSI did not match retained GUTI %s",
                         context.guti.hex() if context.guti else None)
            continue
        if outer_unwrapped is not None:
            if key != outer_unwrapped[0]:
                continue
            try:
                # The outer NAS envelope has already passed NIA2 verification.
                # Decrypt the container value with that same NAS COUNT; it is
                # ciphertext for the full initial NAS message, not a second
                # MAC/sequence-number protected NAS PDU.
                inner = nas5g_codec.decrypt_initial_nas_container(
                    protected_container,
                    knas_enc=context.knas_enc,
                    count=outer_nas_count if outer_nas_count is not None else 0,
                )
                next_ul_count = outer_next_ul_count or context.ul_count
            except nas5g_codec.Nas5gError as exc:
                logger.warning(
                    "could not decipher initial Service Request container for %s: %s",
                    context.supi or service_identity.hex(), exc,
                )
                continue
        else:
            # Compatibility for peers that carry a separately protected
            # request inside a cleartext container. Standards-conformant
            # integrity-protected initial messages use the branch above.
            try:
                inner, next_ul_count = nas5g_codec.unprotect_uplink(
                    bytes((nas5g_codec.FIVE_GMM_EPD,
                           nas5g_codec.SECURITY_HEADER_INTEGRITY_CIPHERED))
                    + protected_container,
                    knas_int=context.knas_int,
                    knas_enc=context.knas_enc,
                    ul_count=context.ul_count,
                )
            except nas5g_codec.Nas5gError as exc:
                logger.warning(
                    "initial Service Request protected container failed for %s "
                    "(request KSI=%s context KSI=%s): %s",
                    context.supi or service_identity.hex(),
                    (nas_pdu[3] >> 4) & 0x07 if len(nas_pdu) > 3 else None,
                    context.nas_ksi,
                    exc,
                )
                continue  # wrong key or tampered message
        try:
            msg_type, _body = nas5g_codec.parse_nas_pdu(inner)
        except nas5g_codec.Nas5gError:
            continue
        if msg_type != nas5g_codec.SERVICE_REQUEST:
            continue
        if outer_unwrapped is not None and (
                len(inner) < 13
                or inner[4:6] != b"\x00\x07"
                or inner[6:13] != service_identity):
            logger.warning(
                "decrypted initial Service Request identity did not match "
                "the cleartext S-TMSI for %s",
                context.supi or service_identity.hex(),
            )
            continue
        matched = (key, context, next_ul_count)
        break

    if matched is None:
        logger.warning(
            "Service Request from %s matches no retained UE context; dropping",
            peer,
        )
        return None

    key, context, next_ul_count = matched

    # Clear stale N3 tunnel information from before release; the gNB supplies
    # a fresh tunnel via PDUSessionResourceSetupResponse.
    sessions = dict(context.pdu_sessions)
    cleared = False
    for _psi, session in sessions.items():
        if session.get("n3_teid") is not None or session.get("n3_ipv4") is not None:
            sessions[_psi] = {**session, "n3_teid": None, "n3_ipv4": None}
            cleared = True
    restored = replace(
        context,
        state="registered",
        cm_idle=False,
        peer=peer,
        ran_ue_ngap_id=ran_ue_ngap_id,
        ul_count=next_ul_count,
        security_active=True,
        updated_at=time.time(),
    )
    if cleared:
        restored = replace(restored, pdu_sessions=sessions, updated_at=time.time())

    with _ue_context_lock:
        _idle_contexts.pop(key, None)
        _ue_contexts[(peer, ran_ue_ngap_id)] = restored

    logger.info(
        "Service Request restored CM-CONNECTED context for RAN UE NGAP ID %s "
        "(GUTI %s, %d PDU session(s))",
        ran_ue_ngap_id,
        context.guti.hex() if context.guti else None,
        len(context.pdu_sessions),
    )

    # Service Accept, integrity+cipher protected (SHT=2), followed by a new
    # Initial Context Setup. Once the gNB acknowledges that procedure, the AMF
    # requests fresh N3 tunnels for the retained PDU sessions.
    try:
        plain = nas5g_codec.service_accept()
        protected = nas5g_codec.protect_downlink(
            plain,
            knas_int=context.knas_int,
            knas_enc=context.knas_enc,
            count=context.dl_count,
            ciphered=True,
        )
        downlink = ngap_codec.downlink_nas_transport(
            context.amf_ue_ngap_id, ran_ue_ngap_id, protected
        )
    except (nas5g_codec.Nas5gError, ngap_codec.NgapError) as exc:
        logger.warning("could not encode Service Accept: %s", exc)
        return None
    _set_ue_context(
        replace(
            restored,
            dl_count=(restored.dl_count + 1) & 0xFFFFFF,
            updated_at=time.time(),
        ),
        expected=restored,
    )
    try:
        setup = ngap_codec.initial_context_setup_request(
            restored.amf_ue_ngap_id, ran_ue_ngap_id
        )
    except ngap_codec.NgapError as exc:
        logger.warning("could not build InitialContextSetupRequest after Service Request: %s", exc)
        return downlink
    return [downlink, setup]


def _handle_initial_context_setup_response(
    pdu: bytes, connection: wire.Connection
) -> list[bytes]:
    """After N2 context setup, ask the gNB to restore retained N3 tunnels."""
    message = ngap_codec.parse(pdu)
    ran_id = message.ie("RAN-UE-NGAP-ID")
    peer = repr(getattr(connection, "peer", None))
    with _ue_context_lock:
        context = _ue_contexts.get((peer, ran_id))
    if context is None:
        logger.warning("InitialContextSetupResponse has no UE context (RAN ID %s)", ran_id)
        return []
    sst, sd = _slice_sst_sd()
    requests = []
    sessions = dict(context.pdu_sessions)
    for psi, session in sessions.items():
        cn_ipv4, cn_teid = session.get("cn_ipv4"), session.get("cn_teid")
        if not isinstance(cn_ipv4, str) or not isinstance(cn_teid, int):
            logger.warning("cannot restore PSI %s: retained SMF tunnel is incomplete", psi)
            continue
        try:
            requests.append(ngap_codec.pdu_session_resource_setup_request(
                context.amf_ue_ngap_id, context.ran_ue_ngap_id, psi, None,
                cn_ipv4, cn_teid, sst=sst, sd=sd,
            ))
            sessions[psi] = {**session, "state": "pending-an"}
        except ngap_codec.NgapError as exc:
            logger.warning("could not rebuild PSI %s after Service Request: %s", psi, exc)
    if requests:
        _set_ue_context(replace(context, pdu_sessions=sessions,
                                initial_context_setup_sent=True,
                                updated_at=time.time()), expected=context)
    return requests


def _start_authentication(context: UeContext, supi_or_suci: str) -> Optional[bytes]:
    """Get a 5G-AKA vector from the AUSF and build the downlink challenge."""
    ausf_url = _discover_ausf_url()
    if not ausf_url:
        _mark_authentication_failed(context, "AUSF not registered with NRF")
        return None

    try:
        status, body = request_json(
            "POST",
            f"{ausf_url}/nausf-auth/v1/ue-authentications",
            {
                "supi_or_suci": supi_or_suci,
                "serving_network_name": SERVING_NETWORK_NAME,
            },
            timeout=AUSF_TIMEOUT,
        )
    except TransportError as exc:
        _mark_authentication_failed(context, f"AUSF unavailable: {exc}")
        return None
    if status != 200 or not isinstance(body, dict):
        _mark_authentication_failed(context, f"AUSF returned HTTP {status}")
        return None

    try:
        auth_context_id = body["auth_context_id"]
        rand = bytes.fromhex(body["rand"])
        autn = bytes.fromhex(body["autn"])
        expected_hxres_star = bytes.fromhex(body["hxres_star"])
    except (KeyError, TypeError, ValueError) as exc:
        _mark_authentication_failed(context, f"AUSF returned malformed challenge: {exc}")
        return None
    if (not isinstance(auth_context_id, str) or not auth_context_id
            or (len(rand), len(autn), len(expected_hxres_star)) != (16, 16, 16)):
        _mark_authentication_failed(context, "AUSF returned invalid challenge lengths")
        return None

    try:
        nas_pdu = nas5g_codec.authentication_request(rand, autn, nas_ksi=0)
        downlink = ngap_codec.downlink_nas_transport(
            context.amf_ue_ngap_id,
            context.ran_ue_ngap_id,
            nas_pdu,
        )
    except (nas5g_codec.Nas5gError, ngap_codec.NgapError) as exc:
        _mark_authentication_failed(context, f"could not encode authentication challenge: {exc}")
        return None

    challenge_context = replace(
        context,
        state="authentication-pending",
        ausf_url=ausf_url,
        auth_context_id=auth_context_id,
        rand=rand,
        hxres_star=expected_hxres_star,
        updated_at=time.time(),
    )
    if not _set_ue_context(challenge_context, expected=context):
        logger.info(
            "discarded stale 5G-AKA challenge for RAN UE NGAP ID %s",
            context.ran_ue_ngap_id,
        )
        return None
    logger.info(
        "sent 5G-AKA Authentication Request for RAN UE NGAP ID %s",
        context.ran_ue_ngap_id,
    )
    return downlink


def _send_authentication_challenge(
    context: UeContext, rand: bytes, autn: bytes, expected_hxres_star: bytes
) -> Optional[bytes]:
    """Encode and downlink a 5G-AKA Authentication Request; returns the NGAP PDU."""
    try:
        nas_pdu = nas5g_codec.authentication_request(rand, autn, nas_ksi=0)
        downlink = ngap_codec.downlink_nas_transport(
            context.amf_ue_ngap_id,
            context.ran_ue_ngap_id,
            nas_pdu,
        )
    except (nas5g_codec.Nas5gError, ngap_codec.NgapError) as exc:
        _mark_authentication_failed(context, f"could not encode authentication challenge: {exc}")
        return None
    return downlink


def _resynchronize_with_ausf(context: UeContext, auts: bytes) -> Optional[Dict[str, Any]]:
    """Ask the AUSF/UDM for a fresh vector using the UE's AUTS.

    Returns the challenge body (auth_context_id, rand, autn, hxres_star) or None.
    """
    if context.rand is None or context.ausf_url is None:
        _mark_authentication_failed(context, "authentication context lacks vector data")
        return None
    try:
        status, body = request_json(
            "POST",
            f"{context.ausf_url}/nausf-auth/v1/ue-authentications",
            {
                "supi_or_suci": context.supi_or_suci,
                "serving_network_name": SERVING_NETWORK_NAME,
                "resynchronization_info": {
                    "rand": context.rand.hex(),
                    "auts": auts.hex(),
                },
            },
            timeout=AUSF_TIMEOUT,
        )
    except TransportError as exc:
        _mark_authentication_failed(context, f"AUSF resync unavailable: {exc}")
        return None
    if status != 200 or not isinstance(body, dict):
        _mark_authentication_failed(context, f"AUSF resync returned HTTP {status}")
        return None
    try:
        auth_context_id = body["auth_context_id"]
        rand = bytes.fromhex(body["rand"])
        autn = bytes.fromhex(body["autn"])
        expected_hxres_star = bytes.fromhex(body["hxres_star"])
    except (KeyError, TypeError, ValueError) as exc:
        _mark_authentication_failed(context, f"AUSF resync malformed challenge: {exc}")
        return None
    if (not isinstance(auth_context_id, str) or not auth_context_id
            or (len(rand), len(autn), len(expected_hxres_star)) != (16, 16, 16)):
        _mark_authentication_failed(context, "AUSF resync returned invalid challenge lengths")
        return None
    return {
        "auth_context_id": auth_context_id,
        "rand": rand,
        "autn": autn,
        "hxres_star": expected_hxres_star,
    }


def _handle_uplink_nas_transport(pdu: bytes, connection: wire.Connection) -> Optional[bytes]:
    uplink = ngap_codec.parse_uplink_nas_transport(pdu)
    peer = repr(getattr(connection, "peer", None))
    with _ue_context_lock:
        context = _ue_contexts.get((peer, uplink.ran_ue_ngap_id))
    if (context is None or context.amf_ue_ngap_id != uplink.amf_ue_ngap_id
            or context.state not in (
                "identity-pending",
                "authentication-pending",
                "security-mode-pending",
                "registration-pending",
                "registered",
            )):
        logger.warning(
            "ignored UplinkNASTransport without a matching authentication context "
            "(RAN UE NGAP ID %s)",
            uplink.ran_ue_ngap_id,
        )
        return

    nas_plain = uplink.nas_pdu
    try:
        sht = nas5g_codec.security_header_type(nas_plain)
    except nas5g_codec.Nas5gError as exc:
        _mark_authentication_failed(context, f"invalid NAS PDU: {exc}")
        return
    if sht != nas5g_codec.SECURITY_HEADER_PLAIN:
        if context.knas_int is None:
            _mark_authentication_failed(
                context, "security-protected NAS received without a security context"
            )
            return
        try:
            nas_plain, next_ul_count = nas5g_codec.unprotect_uplink(
                nas_plain,
                knas_int=context.knas_int,
                knas_enc=context.knas_enc,
                ul_count=context.ul_count,
            )
        except nas5g_codec.Nas5gError as exc:
            _mark_authentication_failed(context, f"NAS security check failed: {exc}")
            return
        updated = replace(context, ul_count=next_ul_count, updated_at=time.time())
        if not _set_ue_context(updated, expected=context):
            logger.info(
                "discarded stale protected NAS for RAN UE NGAP ID %s",
                uplink.ran_ue_ngap_id,
            )
            return
        context = updated

    try:
        msg_type, body = nas5g_codec.parse_nas_pdu(nas_plain)
    except nas5g_codec.Nas5gError as exc:
        _mark_authentication_failed(context, f"invalid NAS PDU: {exc}")
        return

    if msg_type == nas5g_codec.PDU_SESSION_ESTABLISHMENT_REQUEST:
        if context.state != "registered":
            logger.warning(
                "PDU Session Establishment Request before registration completed "
                "for RAN UE NGAP ID %s; discarding",
                uplink.ran_ue_ngap_id,
            )
            return
        return _handle_pdu_session_establishment(context, body)

    if context.state == "identity-pending":
        if msg_type != nas5g_codec.IDENTITY_RESPONSE:
            _mark_authentication_failed(
                context,
                f"expected Identity Response, got {nas5g_codec.message_type_name(msg_type)}",
            )
            return
        try:
            identity, suci = nas5g_codec.parse_identity_response(body)
        except nas5g_codec.Nas5gError as exc:
            _mark_authentication_failed(context, f"invalid Identity Response: {exc}")
            return
        updated = replace(
            context,
            state="authentication-starting",
            identity_type=1,
            mobile_identity=identity,
            supi_or_suci=suci,
            updated_at=time.time(),
        )
        if not _set_ue_context(updated, expected=context):
            return
        return _start_authentication(updated, suci)

    if msg_type in (nas5g_codec.PDU_SESSION_RELEASE_REQUEST,
                    nas5g_codec.PDU_SESSION_RELEASE_COMPLETE):
        if context.state != "registered" or sht == nas5g_codec.SECURITY_HEADER_PLAIN:
            logger.warning(
                "discarded PDU session release message (unprotected or not "
                "registered) for RAN UE NGAP ID %s",
                uplink.ran_ue_ngap_id,
            )
            return
        psi, pti = body
        if msg_type == nas5g_codec.PDU_SESSION_RELEASE_COMPLETE:
            logger.info(
                "PDU Session Release Complete (PSI %s) from RAN UE NGAP ID %s",
                psi, uplink.ran_ue_ngap_id,
            )
            return
        return _handle_pdu_session_release(context, psi, pti)

    if msg_type == nas5g_codec.DEREGISTRATION_REQUEST:
        if context.state != "registered" or sht == nas5g_codec.SECURITY_HEADER_PLAIN:
            logger.warning(
                "discarded Deregistration Request (unprotected or not registered) "
                "for RAN UE NGAP ID %s",
                uplink.ran_ue_ngap_id,
            )
            return
        return _handle_deregistration_request(context, body, connection)

    if msg_type == nas5g_codec.AUTHENTICATION_FAILURE:
        failure: nas5g_codec.AuthenticationFailure = body
        logger.warning(
            "5G-AKA Authentication Failure for RAN UE NGAP ID %s: %s "
            "(cause %s) AUTS=%s",
            uplink.ran_ue_ngap_id,
            nas5g_codec.message_type_name(msg_type),
            failure.cause,
            failure.auts.hex() if failure.auts else None,
        )
        if failure.cause != 21 or failure.auts is None:
            _mark_authentication_failed(
                context, f"authentication failure cause {failure.cause}"
            )
            return
        if context.resync_attempts >= MAX_RESYNC_ATTEMPTS:
            _mark_authentication_failed(
                context, "maximum resynchronization attempts reached"
            )
            return
        challenge = _resynchronize_with_ausf(context, failure.auts)
        if challenge is None:
            return
        downlink = _send_authentication_challenge(
            context, challenge["rand"], challenge["autn"], challenge["hxres_star"]
        )
        if downlink is None:
            return
        challenge_context = replace(
            context,
            state="authentication-pending",
            auth_context_id=challenge["auth_context_id"],
            rand=challenge["rand"],
            hxres_star=challenge["hxres_star"],
            resync_attempts=context.resync_attempts + 1,
            updated_at=time.time(),
        )
        if not _set_ue_context(challenge_context, expected=context):
            logger.info(
                "discarded stale 5G-AKA resync challenge for RAN UE NGAP ID %s",
                uplink.ran_ue_ngap_id,
            )
            return
        logger.info(
            "sent resynchronized 5G-AKA Authentication Request (attempt %d) for RAN UE NGAP ID %s",
            challenge_context.resync_attempts,
            uplink.ran_ue_ngap_id,
        )
        return

    if msg_type == nas5g_codec.SECURITY_MODE_COMPLETE:
        if context.state != "security-mode-pending":
            _mark_authentication_failed(context, "unexpected Security Mode Complete")
            return
        logger.info(
            "Security Mode Complete received for RAN UE NGAP ID %s; "
            "sending Registration Accept",
            uplink.ran_ue_ngap_id,
        )
        return _send_registration_accept(context)

    if msg_type == nas5g_codec.SECURITY_MODE_REJECT:
        logger.warning(
            "UE rejected Security Mode Command for RAN UE NGAP ID %s (raw=%s)",
            uplink.ran_ue_ngap_id,
            nas_plain.hex(),
        )
        _mark_authentication_failed(context, "UE rejected Security Mode Command")
        return

    if msg_type == nas5g_codec.FIVEGMM_STATUS:
        logger.warning(
            "UE sent 5GMM Status for RAN UE NGAP ID %s (raw=%s); discarding",
            uplink.ran_ue_ngap_id,
            nas_plain.hex(),
        )
        return

    if msg_type == nas5g_codec.REGISTRATION_COMPLETE:
        if context.state != "registration-pending":
            _mark_authentication_failed(context, "unexpected Registration Complete")
            return
        try:
            setup_request = ngap_codec.initial_context_setup_request(
                context.amf_ue_ngap_id, context.ran_ue_ngap_id
            )
        except ngap_codec.NgapError as exc:
            logger.warning(
                "could not build InitialContextSetupRequest for RAN UE NGAP ID %s: %s",
                uplink.ran_ue_ngap_id, exc,
            )
            setup_request = None
        _set_ue_context(
            replace(
                context,
                state="registered",
                initial_context_setup_sent=setup_request is not None,
                updated_at=time.time(),
            ),
            expected=context,
        )
        logger.info(
            "Registration Complete received for RAN UE NGAP ID %s; "
            "UE fully registered",
            uplink.ran_ue_ngap_id,
        )
        return setup_request

    if context.state == "registered":
        logger.info(
            "ignoring NAS message %s for registered UE (RAN UE NGAP ID %s)",
            nas5g_codec.message_type_name(msg_type),
            uplink.ran_ue_ngap_id,
        )
        return

    if msg_type != nas5g_codec.AUTHENTICATION_RESPONSE:
        _mark_authentication_failed(
            context, f"unexpected NAS message {nas5g_codec.message_type_name(msg_type)}"
        )
        return

    res_star_value: bytes = body
    if context.rand is None or context.hxres_star is None:
        _mark_authentication_failed(context, "authentication context lacks vector data")
        return
    received_hxres_star = hxres_star(context.rand, res_star_value)
    if not hmac.compare_digest(received_hxres_star, context.hxres_star):
        logger.warning(
            "5G-AKA RES* mismatch for RAN UE NGAP ID %s: %s rand=%s "
            "res_star=%s computed_hxres_star=%s expected_hxres_star=%s",
            uplink.ran_ue_ngap_id,
            nas5g_codec.message_type_name(msg_type),
            context.rand.hex(), res_star_value.hex(),
            received_hxres_star.hex(), context.hxres_star.hex(),
        )
        _mark_authentication_failed(context, "RES* did not match HXRES*")
        return
    if context.ausf_url is None or context.auth_context_id is None:
        _mark_authentication_failed(context, "authentication context lacks AUSF reference")
        return

    try:
        status, body = request_json(
            "PUT",
            f"{context.ausf_url}/nausf-auth/v1/ue-authentications/"
            f"{context.auth_context_id}/5g-aka-confirmation",
            {"res_star": res_star_value.hex().upper()},
            timeout=AUSF_TIMEOUT,
        )
    except TransportError as exc:
        _mark_authentication_failed(context, f"AUSF confirmation unavailable: {exc}")
        return
    if status != 200 or not isinstance(body, dict):
        _mark_authentication_failed(context, f"AUSF confirmation returned HTTP {status}")
        return

    supi = body.get("supi")
    try:
        kseaf_value = bytes.fromhex(body["kseaf"])
    except (KeyError, TypeError, ValueError) as exc:
        _mark_authentication_failed(context, f"AUSF returned malformed KSEAF: {exc}")
        return
    if (not isinstance(supi, str) or not supi.startswith("imsi-")
            or not supi[5:].isascii() or not supi[5:].isdigit()
            or not 6 <= len(supi[5:]) <= 15 or len(kseaf_value) != 32):
        _mark_authentication_failed(context, "AUSF returned invalid SUPI or KSEAF")
        return

    # Authentication succeeded: the AUSF confirmed a valid SUPI + KSEAF.
    # Release any retained CM-IDLE sessions owned by this subscriber so that
    # re-registration (plain IMSI, GUTI with Identity Request/SUCI, or ECIES
    # SUCI) does not leak the retained IP/PDU sessions. Match by the confirmed
    # SUPI, not by the possibly-unauthenticated supi_or_suci from the initial
    # NAS message.
    _release_idle_for_identity(supi)

    # Derive KAMF and K_NAS keys from KSEAF (ABBA is all-zero, matching
    # the Authentication Request sent above).
    k_amf = kamf(kseaf_value, supi)
    k_enc = knas_enc(k_amf)
    k_int = knas_int(k_amf)

    sm_context = replace(
        context,
        state="security-mode-pending",
        supi=supi,
        kseaf=kseaf_value,
        kamf=k_amf,
        knas_enc=k_enc,
        knas_int=k_int,
        # The Security Mode Command consumes downlink COUNT 0 of the
        # new context; the next downlink message uses COUNT 1.
        dl_count=1,
        ul_count=0,
        security_active=True,
        updated_at=time.time(),
    )
    _set_ue_context(sm_context, expected=context)
    context = sm_context
    # Send Security Mode Command, integrity protected with the new
    # context (SHT=3, COUNT 0), replaying the UE security capabilities
    # captured from the Registration Request.
    caps = context.ue_security_capabilities
    if not 2 <= len(caps) <= 8:
        logger.warning(
            "Registration Request carried no usable UE security capability IE "
            "for RAN UE NGAP ID %s; replaying default capabilities",
            context.ran_ue_ngap_id,
        )
        caps = b"\xf0\xf0"
    try:
        plain_smc = nas5g_codec.security_mode_command(
            ngksi=0,
            replayed_ue_security_capabilities=caps,
        )
        nas_pdu = nas5g_codec.protect_downlink(
            plain_smc,
            knas_int=k_int,
            knas_enc=None,
            count=0,
            ciphered=False,
            new_context=True,
        )
        downlink = ngap_codec.downlink_nas_transport(
            context.amf_ue_ngap_id,
            context.ran_ue_ngap_id,
            nas_pdu,
        )
    except (nas5g_codec.Nas5gError, ngap_codec.NgapError) as exc:
        _mark_authentication_failed(context, f"could not encode Security Mode Command: {exc}")
        return
    logger.info(
        "5G-AKA authentication succeeded for RAN UE NGAP ID %s; "
        "sent Security Mode Command",
        uplink.ran_ue_ngap_id,
    )
    return downlink


def _handle_ue_context_release_request(
    pdu: bytes, connection: wire.Connection
) -> Optional[bytes]:
    """gNB-initiated release: drop the UE context and release its SM sessions.

    The UEContextReleaseRequest procedure has no response outcome; the
    AMF cleans up locally and releases each PDU session via N11 so the
    SMF deletes the PFCP session and returns the UE IP to the pool.
    """
    try:
        request = ngap_codec.parse_ue_context_release_request(pdu)
    except ngap_codec.NgapError as exc:
        logger.warning("UE context release request could not be parsed: %s", exc)
        return None
    peer = repr(getattr(connection, "peer", None))
    logger.info(
        "UEContextReleaseRequest from %s: AMF UE NGAP ID %s, RAN UE NGAP ID %s, "
        "cause %s, PDU session(s) %s",
        peer, request.amf_ue_ngap_id, request.ran_ue_ngap_id,
        request.cause, list(request.pdu_session_ids),
    )
    with _ue_context_lock:
        key: Optional[tuple[str, int]] = None
        context: Optional[UeContext] = None
        if request.ran_ue_ngap_id is not None:
            key = (peer, request.ran_ue_ngap_id)
            context = _ue_contexts.get(key)
        if context is None:
            # Fall back to the AMF UE NGAP ID alone: it is allocated by this
            # AMF and unique per context, so it stays matchable even if the
            # SCTP association was re-established (new peer port) between
            # registration and release.
            for candidate_key, candidate in _ue_contexts.items():
                if candidate.amf_ue_ngap_id == request.amf_ue_ngap_id:
                    key, context = candidate_key, candidate
                    break
        if context is None:
            logger.info(
                "UE context release for unknown AMF/RAN UE NGAP ID %s/%s ignored",
                request.amf_ue_ngap_id, request.ran_ue_ngap_id,
            )
            return None
        if context.amf_ue_ngap_id != request.amf_ue_ngap_id:
            logger.warning(
                "UE context release AMF UE NGAP ID mismatch for RAN UE NGAP ID %s; ignoring",
                context.ran_ue_ngap_id,
            )
            return None
        assert key is not None
        _ue_contexts.pop(key, None)
        idle_context = replace(context, cm_idle=True, updated_at=time.time())
        _idle_contexts[_idle_key(idle_context)] = idle_context
        up_cnx_refs = [
            session["sm_context_ref"]
            for session in context.pdu_sessions.values()
            if isinstance(session.get("sm_context_ref"), str)
        ]
    # Deactivate the user plane at the SMF (TS 23.502 4.2.6 / 29.502):
    # downlink packets are dropped at the UPF while the UE is CM-IDLE, but
    # the PDU session and UE IP stay allocated.
    for ref in up_cnx_refs:
        _notify_sm_upcnx_state(ref, "DEACTIVATED")
    logger.info(
        "UE context retained for CM-IDLE for RAN UE NGAP ID %s (cause %s); "
        "keeping %d SMF session(s) keyed by GUTI/S-TMSI; user plane deactivated",
        context.ran_ue_ngap_id, request.cause, len(context.pdu_sessions),
    )
    cause = request.cause
    if cause is None:
        cause = ("nas", "deregister")
    return ngap_codec.ue_context_release_command(
        request.amf_ue_ngap_id, request.ran_ue_ngap_id, cause=cause)


def handle_n2_pdu(
    pdu: bytes, connection: wire.Connection
) -> Optional[bytes | list[bytes]]:
    try:
        message = ngap_codec.parse(pdu)
        if (message.kind, message.procedure, message.name) == (
            ngap_codec.INITIATING,
            ngap_codec.PROC_NG_SETUP,
            "NGSetupRequest",
        ):
            response = ngap_codec.handle_ng_setup_request(pdu, AMF_NG_SETUP)
        elif (message.kind, message.procedure, message.name) == (
            ngap_codec.INITIATING,
            ngap_codec.PROC_INITIAL_UE_MESSAGE,
            "InitialUEMessage",
        ):
            return _handle_initial_ue_message(pdu, connection)
        elif (message.kind, message.procedure, message.name) == (
            ngap_codec.INITIATING,
            ngap_codec.PROC_UPLINK_NAS_TRANSPORT,
            "UplinkNASTransport",
        ):
            return _handle_uplink_nas_transport(pdu, connection)
        elif (message.kind, message.procedure, message.name) == (
            ngap_codec.SUCCESSFUL,
            ngap_codec.PROC_PDU_SESSION_RESOURCE_SETUP,
            "PDUSessionResourceSetupResponse",
        ):
            _handle_pdu_session_resource_setup_response(pdu, connection)
            return None
        elif (message.kind, message.procedure, message.name) in (
            (ngap_codec.SUCCESSFUL, ngap_codec.PROC_INITIAL_CONTEXT_SETUP,
             "InitialContextSetupResponse"),
            (ngap_codec.UNSUCCESSFUL, ngap_codec.PROC_INITIAL_CONTEXT_SETUP,
             "InitialContextSetupFailure"),
        ):
            if message.name == "InitialContextSetupResponse":
                return _handle_initial_context_setup_response(pdu, connection)
            logger.info(
                "received %s for RAN UE NGAP ID %s from %s",
                message.name,
                message.ie("RAN-UE-NGAP-ID"),
                getattr(connection, "peer", None),
            )
            return None
        elif (message.kind, message.procedure, message.name) == (
            ngap_codec.SUCCESSFUL,
            ngap_codec.PROC_PDU_SESSION_RESOURCE_RELEASE,
            "PDUSessionResourceReleaseResponse",
        ):
            logger.info(
                "received PDUSessionResourceReleaseResponse for RAN UE NGAP ID %s",
                message.ie("RAN-UE-NGAP-ID"),
            )
            return None
        elif (message.kind, message.procedure, message.name) == (
            ngap_codec.SUCCESSFUL,
            ngap_codec.PROC_UE_CONTEXT_RELEASE,
            "UEContextReleaseComplete",
        ):
            logger.info(
                "received UEContextReleaseComplete from %s",
                getattr(connection, "peer", None),
            )
            return None
        elif (message.kind, message.procedure, message.name) == (
            ngap_codec.INITIATING,
            ngap_codec.PROC_UE_CONTEXT_RELEASE_REQUEST,
            "UEContextReleaseRequest",
        ):
            return _handle_ue_context_release_request(pdu, connection)
        else:
            logger.info(
                "NGAP procedure %s from %s is not implemented",
                message.name,
                getattr(connection, "peer", None),
            )
            return None
    except ngap_codec.NgapError as exc:
        peer = getattr(connection, "peer", None)
        logger.warning("NGAP PDU from %s was not handled: %s", peer, exc)
        return None
    except nas5g_codec.Nas5gError as exc:
        peer = getattr(connection, "peer", None)
        logger.warning("5GMM NAS PDU from %s was not handled: %s", peer, exc)
        return None
    logger.info("answered NG Setup request from %s", getattr(connection, "peer", None))
    return response


def _start_n2_server() -> tuple[Optional[wire.Server], Optional[str]]:
    if not N2_ENABLED:
        return None, "disabled by AMF_N2_ENABLED"
    if not wire.sctp_available():
        reason = "this host cannot open an SCTP socket"
        logger.warning("custom AMF N2 listener not started: %s", reason)
        return None, reason

    server = wire.Server(
        N2_HOST,
        N2_PORT,
        handle_n2_pdu,
        name="amf-n2",
        carrier=wire.CARRIER_SCTP,
        sctp_ppid=NGAP_PPID,
    )
    server.start()
    return server, None


class LocationQoS(BaseModel):
    hResponseTime: Optional[str] = None
    horizontalAccuracy: Optional[int] = None
    verticalAccuracy: Optional[int] = None
    responseTime: Optional[str] = None


class ProvideLocInfoRequest(BaseModel):
    locationQoS: Optional[LocationQoS] = None
    supportedGADShapes: Optional[List[str]] = None
    ueLcsCapability: Optional[Dict[str, Any]] = None
    lcsServiceType: Optional[int] = None
    lcsClientType: Optional[str] = Field(None, description="emergency, value_added, ...")
    priority: Optional[str] = None


def discover_lmf_url() -> Optional[str]:
    now = time.time()
    with _cache_lock:
        if _lmf_cache["url"] and now - _lmf_cache["at"] < DISCOVERY_TTL:
            return _lmf_cache["url"]

    instances = nf.discover("LMF", ["nlmf-loc"])
    for instance in instances:
        for svc in instance.get("nfServices", []):
            if svc.get("serviceName") != "nlmf-loc":
                continue
            for endpoint in svc.get("ipEndPoints", []):
                host = endpoint.get("ipv4Address") or instance.get("fqdn")
                port = endpoint.get("port")
                if host and port:
                    url = f"http://{host}:{port}"
                    with _cache_lock:
                        _lmf_cache.update({"url": url, "at": now})
                    return url
    return None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _n2_server, _n2_unavailable_reason
    nf.start()
    logger.info("AMF service-based API on %s:%s", HOST, PORT)
    try:
        _n2_server, _n2_unavailable_reason = _start_n2_server()
        yield
    finally:
        if _n2_server is not None:
            _n2_server.stop()
            _n2_server = None
        nf.stop()


app = FastAPI(title="Hamiltel AMF", version="0.1.0", lifespan=lifespan)


@app.get("/health")
def health():
    return {
        "status": "ok" if nf.registered else "degraded",
        "service": "amf",
        "mode": "service-based APIs and initial UE authentication",
        "n2_ngap": (
            "NG Setup, InitialUEMessage and UplinkNASTransport over SCTP"
            if _n2_server is not None
            else "NGAP APER handlers; SCTP not listening"
        ),
        "n2_sctp_listening": _n2_server is not None,
        "n1_nas": (
            "5G-AKA via AUSF; Security Mode and registration completion "
            "not implemented"
        ),
        "ue_attach": False,
        "plmn": PLMN,
        "registry": nf.status(),
    }


@app.get("/n2/status")
def n2_status():
    with _ue_context_lock:
        idle_release_refs = _prune_ue_contexts(time.time())
        ue_context_count = len(_ue_contexts)
        registration_request_count = _registration_requests
        security_active_count = sum(
            context.security_active for context in _ue_contexts.values()
        )
        fully_registered_count = sum(
            context.state == "registered" for context in _ue_contexts.values()
        )
    for ref in idle_release_refs:
        _release_sm_context(ref)
    body = {
        "transport": "sctp",
        "enabled": N2_ENABLED,
        "listening": _n2_server is not None,
        "host": N2_HOST,
        "port": N2_PORT,
        "ppid": NGAP_PPID,
        "ngap_codec": "APER",
        "procedure": "NG Setup, 5G-AKA challenge, Security Mode, Registration",
        "pending_ue_contexts": ue_context_count,
        "registration_requests_received": registration_request_count,
        "security_active_ues": security_active_count,
        "fully_registered_ues": fully_registered_count,
        "reason": _n2_unavailable_reason,
    }
    if _n2_server is not None:
        body.update(_n2_server.stats())
    return body


@app.post("/namf-loc/v1/{supi}/provide-loc-info")
def provide_loc_info(supi: str, req: ProvideLocInfoRequest):
    """TS 29.518 §5.2.2.2: the AMF asks the LMF and relays the answer."""
    lmf_url = discover_lmf_url()
    if not lmf_url:
        raise HTTPException(
            status_code=503,
            detail={"cause": "LMF_NOT_REGISTERED", "detail": "no LMF instance with nlmf-loc in the NRF"},
        )

    payload = {"supi": supi, "source": "amf", **req.model_dump(exclude_none=True)}
    try:
        status, body = request_json(
            "POST", f"{lmf_url}/nlmf-loc/v1/determine-location", payload, timeout=LMF_TIMEOUT
        )
    except TransportError as exc:
        logger.warning("LMF %s unreachable: %s", lmf_url, exc)
        raise HTTPException(
            status_code=504,
            detail={"cause": "LMF_UNREACHABLE", "detail": str(exc)},
        ) from exc

    if status == 200:
        return {"supi": supi, "locationInfo": body}
    raise HTTPException(
        status_code=status if status >= 400 else 502,
        detail={"cause": "LMF_ERROR", "lmf_status": status, "lmf_body": body},
    )


@app.post("/namf-loc/v1/{supi}/event-notify")
def event_notify(supi: str, body: Dict[str, Any]):
    raise HTTPException(
        status_code=501,
        detail={
            "cause": "DEFERRED_LOCATION_NOT_IMPLEMENTED",
            "detail": "periodic and event-triggered location need NGAP/NAS event reporting",
            "supi": supi,
        },
    )


@app.post("/namf-loc/v1/{supi}/cancel-pos-info")
def cancel_pos_info(supi: str, body: Optional[Dict[str, Any]] = None):
    raise HTTPException(
        status_code=501,
        detail={"cause": "DEFERRED_LOCATION_NOT_IMPLEMENTED", "supi": supi},
    )


@app.post("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages")
def n1_n2_messages(supi: str, body: Dict[str, Any]):
    raise HTTPException(
        status_code=501,
        detail={"cause": "NAS_NOT_IMPLEMENTED", "detail": "N1/N2 message transfer requires NAS and NGAP", "supi": supi},
    )


@app.post("/namf-comm/v1/ue-contexts/{supi}/paging")
def page_idle_ue(supi: str, body: Dict[str, Any]):
    """Page a retained CM-IDLE UE after a PFCP Downlink Data Report."""
    now = time.monotonic()
    with _ue_context_lock:
        context = next((item for item in _idle_contexts.values()
                        if item.supi == supi), None)
        if context is None:
            raise HTTPException(status_code=404, detail="no retained CM-IDLE UE context")
        last = _paging_last_at.get(supi, 0.0)
        if now - last < 2.0:
            return {"status": "paging-already-pending", "supi": supi}
        _paging_last_at[supi] = now
    server = _n2_server
    if server is None:
        raise HTTPException(status_code=503, detail="N2 is not available")
    try:
        pdu = ngap_codec.paging(
            context.guti,
            AMF_NG_SETUP.plmn,
            bytes.fromhex(os.getenv("AMF_TAC", "000001")),
        )
    except (ValueError, ngap_codec.NgapError) as exc:
        raise HTTPException(status_code=500, detail=f"could not encode NGAP Paging: {exc}") from exc
    if not server.send_to(context.peer, pdu):
        raise HTTPException(status_code=503, detail="UE's gNB N2 association is not connected")
    logger.info("NGAP Paging sent for CM-IDLE SUPI %s", supi)
    return {"status": "paging-sent", "supi": supi}


def main() -> None:
    import uvicorn

    uvicorn.run(app, host=HOST, port=PORT, log_level=os.getenv("LOG_LEVEL", "info").lower())


if __name__ == "__main__":
    main()
