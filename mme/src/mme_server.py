"""Converged MME - LTE control plane (TS 23.401, TS 24.301, TS 29.272, TS 29.274).

The MME handles:

    S1-MME          S1AP to eNB (S1 setup, InitialUEMessage, NAS transport,
                    UE context release, paging, LPPa relay)
    S11             GTPv2-C to SGW-C (Create/Modify/Delete Session)
    S6a             Diameter to HSS (Send Authentication Info, Update Location)
    EPS NAS         Attach Accept/Complete, Authentication Request/Response,
                    Security Mode Command/Complete, Activate Default EPS
                    Bearer Context Request/Accept

The attach flow:

    1. eNB sends InitialUEMessage (NAS Attach Request, IMSI)
    2. MME sends S6a SAI to HSS → receives 5 authentication vectors
    3. MME sends S11 Create Session Request to SGW-C
    4. MME sends Authentication Request (RAND/AUTN) to UE
    5. UE sends Authentication Response (RES*)
    6. MME verifies RES* → sends Security Mode Command
    7. UE sends Security Mode Complete
    8. MME sends Attach Accept + Activate Default EPS Bearer Context Request
    9. UE sends Attach Complete
    10. MME sends Activate Default EPS Bearer Context Accept (ESM)

The existing SLg/LCS location function is preserved unchanged.
"""

from __future__ import annotations

import asyncio
import dataclasses
import logging
import os
import secrets
import socket
import struct
import sys
import threading
import time
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple, Union

for _p in (os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")),
           os.path.dirname(os.path.abspath(__file__)), "/app", "/app/src"):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from corelib import diameter as d  # noqa: E402
from corelib import sls  # noqa: E402
from corelib import wire  # noqa: E402
from lib.codecs import lcsap, nas, s1ap  # noqa: E402
from corelib.milenage import Milenage, nea2_decrypt, nia2_mac  # noqa: E402
from eps_nas import (  # noqa: E402
    ATTACH_ACCEPT, ATTACH_COMPLETE, ATTACH_REQUEST, ATTACH_REJECT,
    AUTHENTICATION_REQUEST, AUTHENTICATION_RESPONSE, AUTHENTICATION_REJECT,
    AUTHENTICATION_FAILURE,
    SECURITY_MODE_COMMAND, SECURITY_MODE_COMPLETE,
    SECURITY_MODE_REJECT,
    ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_REQUEST,
    ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_ACCEPT,
    PROTOCOL_DISCRIMINATOR_EMM, SECURITY_HEADER_PLAIN,
    NEA_EEA0_NULL, NEA_EEA2_AES, NIA_EIA0_NULL, NIA_EIA2_AES,
    NasHeader, decode_header, parse_attach_complete,
    parse_authentication_response, parse_authentication_failure,
    parse_security_mode_complete,
    parse_activate_default_eps_bearer_context_accept,
    attach_accept, authentication_request, security_mode_command,
    activate_default_eps_bearer_context_request,
    protect_downlink,
    derive_nas_keys,
    SERVICE_REQUEST,
    IDENTITY_RESPONSE,
    identity_request,
    attach_reject,
    pdn_connectivity_reject,
    DETACH_REQUEST,
    SERVICE_REJECT,
    service_reject,
    NasError,
    parse_ue_network_capability,
)
from s11 import (  # noqa: E402
    Gtpv2cMessage, Gtpv2cHeader, MSG_CREATE_SESSION_REQUEST,
    MSG_CREATE_SESSION_RESPONSE, MSG_MODIFY_BEARER_REQUEST,
    MSG_MODIFY_BEARER_RESPONSE, MSG_DELETE_SESSION_REQUEST,
    MSG_DELETE_SESSION_RESPONSE, MSG_ECHO_REQUEST, MSG_ECHO_RESPONSE,
    MSG_DOWNLINK_DATA_NOTIFICATION, MSG_DOWNLINK_DATA_NOTIFICATION_ACK,
    MSG_RELEASE_ACCESS_BEARERS_REQUEST,
    decode_header as decode_gtpc_header, decode_message as decode_gtpc_message,
    decode_ies as decode_gtpc_ies, imsi_ie, cause_ie, fteid_ie,
    apn_ie, selection_mode_ie, rat_type_ie, pdn_address_ie,
    bearer_context_ie, apn_ambr_ie, charging_characteristics_ie,
    ue_time_zone_ie, find_ie, find_ie_all, create_session_request,
    delete_session_request, release_access_bearers_request, echo_request,
    decode_imsi, Gtpv2cError,
    IE_IMSI, IE_CAUSE, IE_F_TEID, IE_PDN_ADDRESS, IE_APN,
    IE_SELECTION_MODE, IE_RAT_TYPE, IE_BEARER_CONTEXT,
    IE_CHARGING_CHARACTERISTICS, IE_APN_AMBR, IE_UE_TIME_ZONE,
)
from s6a import S6aClient, S6aAnswer  # noqa: E402
from corelib.milenage import kdf  # noqa: E402

import cell_plan as cell_plan_module  # noqa: E402
import s1_link  # noqa: E402
import slg  # noqa: E402
import ue_contexts  # noqa: E402
from location_service import LocationService  # noqa: E402

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(name)s %(levelname)s %(message)s",
)
try:
    from corelib.logging_utils import apply_dual_time

    apply_dual_time()
except ImportError:
    pass
logger = logging.getLogger("mme")

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

HOST = os.getenv("MME_HOST", "0.0.0.0")
SLG_PORT = int(os.getenv("MME_SLG_PORT", "3875"))
HTTP_PORT = int(os.getenv("MME_HTTP_PORT", "8075"))
ORIGIN_HOST = os.getenv("MME_ORIGIN_HOST", "mme.core.local")
ORIGIN_REALM = os.getenv("MME_ORIGIN_REALM", "core.local")
PRODUCT_NAME = os.getenv("MME_PRODUCT_NAME", "Hamiltel-MME")
VENDOR_ID = int(os.getenv("DIAMETER_VENDOR_ID", "10415"))
FIRMWARE_REVISION = int(os.getenv("MME_FIRMWARE_REVISION", "1"))

ESMLC_HOST = os.getenv("ESMLC_ADDR", "127.0.0.1")
ESMLC_PORT = int(os.getenv("ESMLC_PORT", "9082"))
ESMLC_TIMEOUT = float(os.getenv("MME_ESMLC_TIMEOUT", "5.0"))
SLS_CARRIER = os.getenv("MME_SLS_CARRIER", sls.CARRIER_TCP)
S1_PORT = int(os.getenv("MME_S1_PORT", str(s1_link.DEFAULT_S1_PORT)))
S1_CARRIER = os.getenv("MME_S1_CARRIER", sls.CARRIER_TCP)
S1_ENABLE = os.getenv("MME_S1_ENABLE", "1").lower() in ("1", "true", "yes")
S1_LPPA_TIMEOUT = float(os.getenv("MME_S1_LPPA_TIMEOUT", "5.0"))
CELL_PLAN_PATH = os.getenv("MME_CELL_PLAN", str(cell_plan_module.DEFAULT_CONFIG))
LAB_MCC = os.getenv("MME_LAB_MCC", "001")
LAB_MNC = os.getenv("MME_LAB_MNC", "01")
LAB_SEED = os.getenv("MME_LAB_SEED", "1").lower() in ("1", "true", "yes")

# S11 (GTPv2-C) to SGW-C
SGW_C_HOST = os.getenv("SGW_C_HOST", "127.0.0.1")
SGW_C_PORT = int(os.getenv("SGW_C_PORT", "2123"))
# SGW S1-U endpoint the eNB sends uplink user-plane packets to.
# Defaults to the SGW container bridge IP (srsenb on the VM host reaches it via
# the docker bridge). If srsenb cannot reach 172.30.0.2:2152 from the host,
# set SGW_S1U_IP=127.0.0.1 and publish the SGW S1-U port as
# 127.0.0.1:2152->2152 (docker-proxy), and bind srsenb's S1-U to 172.30.0.1.
SGW_S1U_IP = os.getenv("SGW_S1U_IP", "127.0.0.1")
MME_S11_TEID = int(os.getenv("MME_S11_TEID", "0x1000"), 0)

# S6a (Diameter) to HSS
HSS_HOST = os.getenv("HSS_HOST", "127.0.0.1")
HSS_PORT = int(os.getenv("HSS_PORT", "3880"))
UDM_HOST = os.getenv("UDM_HOST", "s3c-udm")
UDM_PORT = int(os.getenv("UDM_PORT", "8080"))

# Serving network name for KASME derivation
SERVING_NETWORK_NAME = os.getenv("SERVING_NETWORK_NAME",
                                 "5G:mnc010.mcc001.3gppnetwork.org")

# ---------------------------------------------------------------------------
# UE attach state
# ---------------------------------------------------------------------------

@dataclass
class AttachState:
    """Per-UE attach procedure state."""
    imsi: str
    enb_ue_id: int
    mme_ue_id: int
    association: s1_link.EnbAssociation
    cell: s1ap.Ecgi
    tac: bytes
    vectors: List = field(default_factory=list)
    vector_index: int = 0
    kasme: Optional[bytes] = None
    ks_nas_enc: Optional[bytes] = None
    ks_nas_int: Optional[bytes] = None
    sqn: Optional[int] = None
    s11_teid: Optional[int] = None
    sgw_c_addr: Optional[Tuple[str, int]] = None
    sgw_s1u_ip: Optional[str] = None
    sgw_s1u_teid: Optional[int] = None
    enb_dl_teid: Optional[int] = None
    enb_dl_ip: Optional[str] = None
    eps_bearer_id: int = 5
    pdn_ipv4: Optional[str] = None
    ue_network_capability: bytes = field(default_factory=bytes)
    auth_sent: bool = False
    auth_verified: bool = False
    security_complete: bool = False
    attach_complete: bool = False
    pdu_session_active: bool = False
    idle: bool = False
    last_activity: float = field(default_factory=time.monotonic)
    created_at: float = field(default_factory=time.monotonic)
    s_tmsi: Optional[bytes] = None  # S-TMSI from GUTI, for Service Request lookup
    ul_nas_count: int = 0  # Uplink NAS COUNT (TS 33.401)
    dl_nas_count: int = 0  # Downlink NAS COUNT (TS 33.401)
    previous: Optional["AttachState"] = None  # session this attach replaces
    pti: int = 1  # Procedure Transaction Identity from the UE's Attach Request


@dataclass
class PendingS11:
    """A S11 request awaiting response, keyed by sequence number."""
    sequence: int
    imsi: str
    msg_type: int
    created_at: float = field(default_factory=time.monotonic)


# ---------------------------------------------------------------------------
# S11 GTPv2-C client
# ---------------------------------------------------------------------------
def _lookup_static_ip(imsi: str, apn: str = "internet") -> Optional[str]:
    """Query UDM for a static IPv4 assignment for this IMSI+APN."""
    try:
        import urllib.request, json as _json
        url = f"http://{UDM_HOST}:{UDM_PORT}/subscribers/{imsi}/apn-profiles"
        with urllib.request.urlopen(url, timeout=3) as resp:
            profiles = _json.loads(resp.read())
        for p in profiles or []:
            if p.get("apn") == apn and p.get("ipv4_addr_alloc") == "static":
                ip = p.get("static_ipv4")
                if ip:
                    return ip
    except Exception as exc:
        logger.warning("UDM static IP lookup failed for %s: %s", imsi, exc)
    return None


# ---------------------------------------------------------------------------
# S11 GTPv2-C client
# ---------------------------------------------------------------------------

class S11Client:
    """GTPv2-C client for S11 (MME → SGW-C)."""

    def __init__(self, host: str, port: int, teid: int,
                 bind_host: str = "0.0.0.0", bind_port: int = 0):
        self.host = host
        self.port = port
        self.teid = teid
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((bind_host, bind_port))
        self.sock.settimeout(0.2)
        self.running = False
        self.sequence = 0
        self._pending: Dict[int, PendingS11] = {}
        self._pending_lock = threading.Lock()
        self._responses: Dict[int, Tuple[Gtpv2cMessage, float]] = {}
        self._response_lock = threading.Lock()
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        self.running = True
        self._thread = threading.Thread(target=self._listen, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self.running = False
        if self._thread is not None:
            self._thread.join(timeout=2.0)
        self.sock.close()

    def _listen(self) -> None:
        while self.running:
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                message = decode_gtpc_message(data)
            except Gtpv2cError:
                continue
            with self._response_lock:
                self._responses[message.header.sequence] = (message, addr)

    def next_sequence(self) -> int:
        self.sequence = (self.sequence + 1) & 0xFFFFFF
        return self.sequence

    def send_create_session(self, imsi: str, apn: str, rat_type: int = 6,
                            msisdn: Optional[str] = None,
                            pdn_ip: Optional[str] = None,
                            timeout: float = 5.0) -> Tuple[int, Gtpv2cMessage]:
        """Send Create Session Request, wait for response."""
        seq = self.next_sequence()
        pending = PendingS11(sequence=seq, imsi=imsi, msg_type=MSG_CREATE_SESSION_REQUEST)
        with self._pending_lock:
            self._pending[seq] = pending

        msg = create_session_request(imsi, apn, rat_type=rat_type, msisdn=msisdn,
                                     sequence=seq, pdn_ip=pdn_ip)
        self.sock.sendto(msg.encode(), (self.host, self.port))

        # Wait for response
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._response_lock:
                if seq in self._responses:
                    response, addr = self._responses.pop(seq)
                    with self._pending_lock:
                        self._pending.pop(seq, None)
                    return seq, response
            time.sleep(0.05)

        with self._pending_lock:
            self._pending.pop(seq, None)
        raise TimeoutError(f"S11 Create Session Request seq={seq} timed out")

    def send_echo_request(self, timeout: float = 2.0) -> Optional[Gtpv2cMessage]:
        seq = self.next_sequence()
        msg = echo_request(sequence=seq)
        self.sock.sendto(msg.encode(), (self.host, self.port))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._response_lock:
                if seq in self._responses:
                    response, _ = self._responses.pop(seq)
                    return response
            time.sleep(0.05)
        return None

    def send_modify_bearer_request(self, imsi: str, bearer_ies: List,
                                   remote_teid: int, timeout: float = 5.0
                                   ) -> Optional[Gtpv2cMessage]:
        """Send a Modify Bearer Request, wait for the response."""
        seq = self.next_sequence()
        pending = PendingS11(sequence=seq, imsi=imsi,
                             msg_type=MSG_MODIFY_BEARER_REQUEST)
        with self._pending_lock:
            self._pending[seq] = pending
        msg = Gtpv2cMessage(
            header=Gtpv2cHeader(
                version=2, msg_type=MSG_MODIFY_BEARER_REQUEST,
                msg_len=0, teid=remote_teid, sequence=seq,
                has_teid=True, has_sequence=True,
            ),
            ies=bearer_ies,
        )
        self.sock.sendto(msg.encode(), (self.host, self.port))
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._response_lock:
                if seq in self._responses:
                    response, _ = self._responses.pop(seq)
                    with self._pending_lock:
                        self._pending.pop(seq, None)
                    return response
            time.sleep(0.05)
        with self._pending_lock:
            self._pending.pop(seq, None)
        return None

    def send_delete_session(self, imsi: str, remote_teid: int,
                            bearer_ies: List, timeout: float = 5.0
                            ) -> Optional[Gtpv2cMessage]:
        """Send Delete Session Request, wait for response."""
        seq = self.next_sequence()
        pending = PendingS11(sequence=seq, imsi=imsi,
                             msg_type=MSG_DELETE_SESSION_REQUEST)
        with self._pending_lock:
            self._pending[seq] = pending

        msg = delete_session_request(imsi, seq, teid=remote_teid,
                                     bearer_ies=bearer_ies)
        self.sock.sendto(msg.encode(), (self.host, self.port))

        # Wait for response
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._response_lock:
                if seq in self._responses:
                    response, _ = self._responses.pop(seq)
                    with self._pending_lock:
                        self._pending.pop(seq, None)
                    return response
            time.sleep(0.05)

        with self._pending_lock:
            self._pending.pop(seq, None)
        return None

    def send_release_access_bearers(self, imsi: str, remote_teid: int,
                                    bearer_ies: List, timeout: float = 5.0
                                    ) -> Optional[Gtpv2cMessage]:
        """Send Release Access Bearers Request (TS 29.274, type 170)."""
        seq = self.next_sequence()
        pending = PendingS11(sequence=seq, imsi=imsi,
                             msg_type=MSG_RELEASE_ACCESS_BEARERS_REQUEST)
        with self._pending_lock:
            self._pending[seq] = pending

        msg = release_access_bearers_request(imsi, seq, teid=remote_teid,
                                             bearer_ies=bearer_ies)
        self.sock.sendto(msg.encode(), (self.host, self.port))

        # Wait for response
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._response_lock:
                if seq in self._responses:
                    response, _ = self._responses.pop(seq)
                    with self._pending_lock:
                        self._pending.pop(seq, None)
                    return response
            time.sleep(0.05)

        with self._pending_lock:
            self._pending.pop(seq, None)
        return None

    def handle_modify_bearer_request(self, message: Gtpv2cMessage,
                                     addr: Tuple[str, int]) -> Gtpv2cMessage:
        """Handle Modify Bearer Request from SGW-C (network-initiated bearer)."""
        seq = message.header.sequence
        # Find the UE by IMSI in the message
        imsi_ie_val = find_ie(message, IE_IMSI)
        imsi = decode_imsi(imsi_ie_val.data) if imsi_ie_val else "unknown"
        return Gtpv2cMessage(
            header=Gtpv2cHeader(
                version=2, msg_type=MSG_MODIFY_BEARER_RESPONSE,
                msg_len=0, teid=self.teid, sequence=seq,
                has_teid=True, has_sequence=True,
            ),
            ies=[cause_ie(16)],
        )


# ---------------------------------------------------------------------------
# S6a Diameter client wrapper (async)
# ---------------------------------------------------------------------------

class S6aClientWrapper:
    """Blocking wrapper around the async S6aClient."""

    def __init__(self, host: str, port: int, origin_host: str,
                 origin_realm: str):
        self.client = S6aClient(host=host, port=port,
                                origin_host=origin_host,
                                origin_realm=origin_realm)
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._run_loop, daemon=True)
        self._thread.start()

    def _run_loop(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()

    def stop(self) -> None:
        if self._loop is not None:
            self._loop.call_soon_threadsafe(self._loop.stop)
            if self._thread is not None:
                self._thread.join(timeout=2.0)

    def send_authentication_info(self, imsi: str, visited_plmn: bytes,
                                 num_vectors: int = 5,
                                 timeout: float = 10.0) -> S6aAnswer:
        if self._loop is None:
            raise RuntimeError("S6a client not started")
        coro = self.client.send_authentication_info(
            imsi=imsi, visited_plmn=visited_plmn, num_vectors=num_vectors)
        future = asyncio.run_coroutine_threadsafe(coro, self._loop)
        return future.result(timeout=timeout)


# ---------------------------------------------------------------------------
# MME server
# ---------------------------------------------------------------------------

diameter_server: Optional[d.DiameterServer] = None
s1_server: Optional[s1_link.S1Server] = None
s11_client: Optional[S11Client] = None
s6a_client: Optional[S6aClientWrapper] = None

# Attach states keyed by IMSI
attach_states: Dict[str, AttachState] = {}
attach_lock = threading.RLock()

# S-TMSI (4 octets from GUTI) → IMSI mapping, for Service Request lookup
s_tmsi_to_imsi: Dict[bytes, str] = {}
s_tmsi_lock = threading.RLock()

# M-TMSI allocator (simple counter, unique per MME restart)
_m_tmsi_counter = secrets.randbits(31)  # differs across restarts
_m_tmsi_lock = threading.Lock()

# GUTI attach: attach states waiting for Identity Response, keyed by
# (MME-UE-ID, eNB-UE-ID). Value: (association, cell, tac, nas_pdu).
pending_identity: Dict[Tuple[int, int], Tuple] = {}

# Identity Request (IMSI) - TS 24.301 9.4.18
IDENTITY_REQUEST_IMSI = bytes([0x07, 0x55, 0x01])
DETACH_ACCEPT = 0x46  # TS 24.301 9.8

# S11 pending modify bearer requests
s11_pending_modify: Dict[int, Tuple[str, Tuple[str, int]]] = {}
s11_modify_lock = threading.RLock()


def _capabilities_answer(request: d.Message) -> d.Message:
    avps = [
        d.AVP_U32(d.AVP_RESULT_CODE, d.RESULT_SUCCESS),
        d.AVP_UTF8(d.AVP_ORIGIN_HOST, ORIGIN_HOST),
        d.AVP_UTF8(d.AVP_ORIGIN_REALM, ORIGIN_REALM),
        d.AVP_UTF8(d.AVP_PRODUCT_NAME, PRODUCT_NAME, mandatory=False),
        d.AVP_U32(d.AVP_FIRMWARE_REVISION, FIRMWARE_REVISION, mandatory=False),
        d.AVP_U32(d.AVP_VENDOR_ID, VENDOR_ID, mandatory=False),
        d.AVP_U32(d.AVP_SUPPORTED_VENDOR_ID, VENDOR_ID, mandatory=False),
    ]
    return d.Message(
        command_code=request.command_code,
        app_id=request.app_id,
        avps=avps,
        flags=request.flags & ~d.FLAG_REQUEST,
        hop_by_hop=request.hop_by_hop,
        end_to_end=request.end_to_end,
    )


def _watchdog_answer(request: d.Message) -> d.Message:
    return _capabilities_answer(request)


async def _plr_answer(request: d.Message) -> d.Message:
    session = request.avp(d.AVP_SESSION_ID)
    if session is None:
        return d.answer(
            request, d.RESULT_MISSING_AVP, ORIGIN_HOST, ORIGIN_REALM,
            error_message="Session-Id is mandatory",
        )
    realm = request.avp(d.AVP_DESTINATION_REALM)
    if realm is not None and realm.as_string() != ORIGIN_REALM:
        return d.answer(
            request, d.RESULT_REALM_NOT_SERVED, ORIGIN_HOST, ORIGIN_REALM,
            error_message=f"this MME serves realm {ORIGIN_REALM}",
        )
    identity = slg.subscriber(request)
    logger.info("SLg PLR session=%s subscriber=%s", session.as_string(), identity)
    if identity is None:
        return d.answer(
            request, d.RESULT_MISSING_AVP, ORIGIN_HOST, ORIGIN_REALM,
            error_message="User-Name (IMSI) or MSISDN is mandatory",
        )
    if slg.location_type(request) == slg.LOCATION_TYPE_INITIATE_REPORTING:
        return d.answer(
            request, d.RESULT_UNABLE_TO_COMPLY, ORIGIN_HOST, ORIGIN_REALM,
            error_message="location reporting (LRR/LRA) is not implemented",
        )
    outcome = await asyncio.to_thread(
        LOCATION.locate, identity,
        slg.requested_accuracy(request), slg.client_type(request))
    return d.answer(
        request, outcome.result_code, ORIGIN_HOST, ORIGIN_REALM,
        error_message=outcome.detail or None,
        extra=slg.location_answer_avps(outcome),
    )


async def handle_message(request: d.Message) -> Optional[d.Message]:
    if request.command_code == d.CMD_CAPABILITIES_EXCHANGE:
        return _capabilities_answer(request)
    if request.command_code == d.CMD_DEVICE_WATCHDOG:
        return _watchdog_answer(request)
    if request.command_code == d.CMD_PLR and request.app_id == d.APP_SLG:
        return await _plr_answer(request)
    if request.command_code == d.CMD_RIR:
        return d.answer(
            request, d.RESULT_UNABLE_TO_COMPLY, ORIGIN_HOST, ORIGIN_REALM,
            error_message="SLh is served by the HSS, not by this MME",
        )
    if request.command_code == d.CMD_LRR:
        return d.answer(
            request, d.RESULT_COMMAND_UNSUPPORTED, ORIGIN_HOST, ORIGIN_REALM,
            error_message="LRR/LRA is not implemented",
        )
    return d.answer(
        request, d.RESULT_COMMAND_UNSUPPORTED, ORIGIN_HOST, ORIGIN_REALM,
        error_message=f"command {request.command_code} is not supported",
    )


# ---------------------------------------------------------------------------
# Attach procedure
# ---------------------------------------------------------------------------

def _start_attach(ue: s1_link.S1Ue, imsi: str,
                  association: s1_link.EnbAssociation,
                  cell: s1ap.Ecgi, tac: bytes) -> AttachState:
    state = AttachState(
        imsi=imsi,
        enb_ue_id=ue.enb_ue_id,
        mme_ue_id=ue.mme_ue_id,
        association=association,
        cell=cell,
        tac=tac,
    )
    with attach_lock:
        attach_states[imsi] = state
    return state


def _get_attach_state(imsi: str) -> Optional[AttachState]:
    with attach_lock:
        return attach_states.get(imsi)


def _remove_attach_state(imsi: str) -> None:
    with attach_lock:
        attach_states.pop(imsi, None)


def _run_attach_flow(imsi: str) -> None:
    """Run the attach; keep the old session if the UE never authenticates."""
    state = _get_attach_state(imsi)
    _attach_steps(imsi)
    if state is not None and not state.auth_verified and state.previous:
        with attach_lock:
            if attach_states.get(imsi) in (state, None):
                attach_states[imsi] = state.previous


def _reject_attach(state: AttachState, imsi: str) -> None:
    """Send a protected Attach Reject with PDN Connectivity Reject ESM container,
    then release the UE context and delete attach state. Used for all Create
    Session failure paths."""
    rej_esm = pdn_connectivity_reject(pti=state.pti, esm_cause=26)
    rej = attach_reject(0x13, esm_container=rej_esm)
    _send_downlink_nas(state, protect_downlink(
        rej, state.ks_nas_int, state.ks_nas_enc,
        count=state.dl_nas_count + 1))
    state.dl_nas_count += 1
    _detach_ue(state.imsi)


def _attach_steps(imsi: str) -> None:
    """Execute the full attach procedure in a worker thread.

    Steps:
    1. S6a Send Authentication Info → HSS
    2. S11 Create Session Request → SGW-C
    3. Authentication Request → UE
    4. Wait for Authentication Response
    5. Security Mode Command → UE
    6. Wait for Security Mode Complete
    7. Attach Accept + Activate Default EPS Bearer Context Request → UE
    8. Wait for Attach Complete
    9. PDU session active
    """
    state = _get_attach_state(imsi)
    if state is None:
        logger.error("attach flow: no state for IMSI %s", imsi)
        return

    logger.info("attach flow: starting for IMSI %s (MME-UE-ID=%d)",
                imsi, state.mme_ue_id)

    try:
        # Step 1: S6a Send Authentication Info
        visited_plmn = state.cell.plmn
        answer = s6a_client.send_authentication_info(
            imsi=imsi, visited_plmn=visited_plmn, num_vectors=5)
        if answer.result_code >= 3000:
            logger.error("attach flow: S6a SAI failed for IMSI %s: %s",
                         imsi, answer.error_message)
            return
        if not answer.vectors:
            logger.error("attach flow: no vectors from HSS for IMSI %s", imsi)
            return
        state.vectors = answer.vectors
        logger.info("attach flow: received %d vectors for IMSI %s",
                    len(answer.vectors), imsi)
        if answer.vectors:
            first = answer.vectors[0]
            logger.debug("attach flow: vector 0 RAND=%s AUTN=%s XRES=%s KASME=%s",
                        first.rand.hex(), first.autn.hex(), first.xres.hex(),
                        first.kasme.hex() if first.kasme else None)

        # Step 3: Send Authentication Request to UE
        vector = state.vectors[0]
        nas_rand = vector.rand
        nas_autn = vector.autn
        auth_msg = authentication_request(rand=nas_rand, autn=nas_autn)
        logger.debug("attach flow: Authentication Request hex=%s (RAND=%s AUTN=%s)",
                    auth_msg.hex(), nas_rand.hex(), nas_autn.hex())
        _send_downlink_nas(state, auth_msg)
        state.auth_sent = True
        logger.info("attach flow: Authentication Request sent to IMSI %s", imsi)

        # Step 4: Wait for Authentication Response (polling)
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            state_ref = _get_attach_state(imsi)
            if state_ref is None:
                return
            if state_ref.auth_verified:
                break
            time.sleep(0.1)
        else:
            logger.error("attach flow: Authentication Response timeout for IMSI %s", imsi)
            return

        # Step 5: Use the HSS-provided KASME and derive NAS keys
        vector = state.vectors[state.vector_index]
        kasme = vector.kasme
        if kasme is None:
            logger.warning("attach flow: HSS vector has no KASME for IMSI %s; "
                           "using lab placeholder", imsi)
            mil = Milenage()
            kasme = mil.kdf(
                b"\x00" * 16, b"\x00" * 16,
                b"NAS", SERVING_NETWORK_NAME.encode("ascii"), 128)
        state.kasme = kasme
        ks_nas_enc, ks_nas_int = derive_nas_keys(kasme)
        state.ks_nas_enc = ks_nas_enc
        state.ks_nas_int = ks_nas_int
        logger.debug("attach flow: NAS keys derived for IMSI %s (KASME=%s)",
                    imsi, kasme.hex())

        # Step 6: Send Security Mode Command to UE
        sec_cmd = security_mode_command(
            ks_nas_int=ks_nas_int, ks_nas_enc=ks_nas_enc,
            selected_enc=NEA_EEA2_AES, selected_int=NIA_EIA2_AES,
            ksi=0, replayed_ue_security_capabilities=state.ue_network_capability)
        logger.info("SMC: enc=%s int=%s replayed_caps_len=%d hex=%s",
                    NEA_EEA2_AES, NIA_EIA2_AES,
                    len(state.ue_network_capability),
                    state.ue_network_capability.hex())
        logger.info("SMC full hex=%s", sec_cmd.hex())
        _send_downlink_nas(state, sec_cmd)
        logger.info("attach flow: Security Mode Command sent to IMSI %s", imsi)

        # Step 7: Wait for Security Mode Complete
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            state_ref = _get_attach_state(imsi)
            if state_ref is None:
                return
            if state_ref.security_complete:
                break
            time.sleep(0.1)
        else:
            logger.error("attach flow: Security Mode Complete timeout for IMSI %s", imsi)
            return

        # The UE is authenticated: now drop the session this attach replaces.
        if state.previous is not None:
            _delete_session(state.previous)
            with s_tmsi_lock:
                s_tmsi_to_imsi.pop(state.previous.s_tmsi, None)
            state.previous = None

        # S11 Create Session Request, only for an authenticated UE
        apn = os.getenv("SMF_DNN", "internet")
        static_ip = _lookup_static_ip(imsi, apn)
        if static_ip:
            pdn_ip = static_ip
            logger.info("attach: using static IP %s for IMSI %s", pdn_ip, imsi)
        else:
            # Dynamic: send 0.0.0.0 so the PGW chooses the address
            # (step 1.3 item 3; MME no longer allocates).
            pdn_ip = "0.0.0.0"
            logger.info("attach: requesting dynamic address for IMSI %s", imsi)
        state.pdn_ipv4 = pdn_ip
        try:
            seq, response = s11_client.send_create_session(
                imsi=imsi, apn=apn, rat_type=6, pdn_ip=pdn_ip)
        except TimeoutError:
            logger.error("attach flow: S11 Create Session timed out for IMSI %s; "
                         "sending Delete Session", imsi)
            # Send Delete Session to clean up any session the PGW may have created
            try:
                s11_client.send_delete_session(
                    imsi, state.s11_teid or 0, bearer_ies=[])
            except Exception as exc:
                logger.warning("attach flow: Delete Session after Create "
                               "timeout for IMSI %s failed: %s", imsi, exc)
            _reject_attach(state, imsi)
            return
        cause_ie_val = find_ie(response, IE_CAUSE)
        cause_val = cause_ie_val.data[0] if cause_ie_val else 0
        if cause_val != 16:  # Request accepted
            logger.error("attach flow: S11 Create Session Response cause=%d for IMSI %s",
                          cause_val, imsi)
            _reject_attach(state, imsi)
            return
        # Extract SGW-C F-TEID from response
        sgw_fteid = find_ie(response, IE_F_TEID)
        if sgw_fteid:
            # F-TEID IE: octet0 flags, TEID (octets 1-4), IPv4 (octets 5-8)
            state.s11_teid = struct.unpack("!I", sgw_fteid.data[1:5])[0]
            if len(sgw_fteid.data) >= 9:
                state.sgw_s1u_ip = f"{sgw_fteid.data[5]}.{sgw_fteid.data[6]}.{sgw_fteid.data[7]}.{sgw_fteid.data[8]}"
        # Extract SGW S1-U F-TEID from the bearer context (TS 29.274): this is
        # where the eNB must send uplink user-plane packets.
        bearer_ie = find_ie(response, IE_BEARER_CONTEXT)
        if bearer_ie is not None and bearer_ie.data:
            inner = decode_gtpc_ies(bearer_ie.data)
            s1u_fteid = next((ie for ie in inner if ie.type == IE_F_TEID), None)
            if s1u_fteid is not None and len(s1u_fteid.data) >= 9:
                state.sgw_s1u_teid = struct.unpack("!I", s1u_fteid.data[1:5])[0]
                state.sgw_s1u_ip = f"{s1u_fteid.data[5]}.{s1u_fteid.data[6]}.{s1u_fteid.data[7]}.{s1u_fteid.data[8]}"
        state.sgw_c_addr = (SGW_C_HOST, SGW_C_PORT)
        # Prefer the PDN address returned by the SGW/PGW so the UE IP matches the
        # bearer the PGW actually anchored; fall back to the MME's allocation.
        pdn_from_response = find_ie(response, IE_PDN_ADDRESS)
        if pdn_from_response is not None and len(pdn_from_response.data) >= 5:
            pdn_data = pdn_from_response.data
            state.pdn_ipv4 = f"{pdn_data[1]}.{pdn_data[2]}.{pdn_data[3]}.{pdn_data[4]}"
        elif pdn_ip == "0.0.0.0":
            # Dynamic attach and the PGW returned no address: fail.
            logger.error("attach flow: no PDN address from PGW for dynamic attach "
                          "IMSI %s; rejecting", imsi)
            _reject_attach(state, imsi)
            return
        # static: keep the static IP (already set on state.pdn_ipv4)
        logger.info("attach flow: S11 Create Session Response for IMSI %s, "
                    "SGW-C TEID=%d, PDN IP=%s",
                    imsi, state.s11_teid or 0, state.pdn_ipv4)

        # Step 8: Send Attach Accept + Activate Default EPS Bearer Context Request
        tai = state.cell.plmn + state.tac
        # Allocate S-TMSI (M-TMSI from GUTI) for Service Request lookup
        global _m_tmsi_counter
        with _m_tmsi_lock:
            _m_tmsi_counter = (_m_tmsi_counter + 1) & 0xFFFFFFFF
            state.s_tmsi = struct.pack("!I", _m_tmsi_counter)
        with s_tmsi_lock:
            s_tmsi_to_imsi[state.s_tmsi] = state.imsi
        # Publish the assigned S-TMSI on the S1 UE context so that paging
        # (after release to idle) addresses the UE by S-TMSI instead of IMSI.
        if s1_server is not None:
            with s1_server._lock:
                ue = s1_server._ues.get(state.mme_ue_id)
                if ue is not None:
                    ue.s_tmsi = (bytes([s1_server.mme_code]), state.s_tmsi)
        if not state.pdn_ipv4:
            logger.error("attach flow: no PDN address for IMSI %s; rejecting", imsi)
            _reject_attach(state, imsi)
            return
        accept_msg = attach_accept(
            tai=tai,
            eps_bearer_id=state.eps_bearer_id,
            pdn_ipv4=state.pdn_ipv4,
            apn=apn,
            m_tmsi=state.s_tmsi)
        # Protect Attach Accept: cipher + integrity (downlink COUNT 1)
        accept_msg = protect_downlink(accept_msg, state.ks_nas_int,
                                     state.ks_nas_enc, count=1)
        _send_downlink_nas(state, accept_msg)
        state.dl_nas_count = 2  # SMC used 0, Attach Accept 1
        logger.info("attach flow: Attach Accept sent to IMSI %s, PDN IP=%s",
                    imsi, state.pdn_ipv4)

        # Step 9: Wait for Attach Complete
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            state_ref = _get_attach_state(imsi)
            if state_ref is None:
                return
            if state_ref.attach_complete:
                break
            time.sleep(0.1)
        else:
            logger.error("attach flow: Attach Complete timeout for IMSI %s", imsi)
            return

        state.pdu_session_active = True
        logger.info("attach flow: attach complete for IMSI %s, PDU session active",
                    imsi)

        # Step 10: S1AP Initial Context Setup (radio bearer) + S11 Modify Bearer
        _setup_default_bearer(state)

    except Exception:
        logger.exception("attach flow: error for IMSI %s", imsi)


def _send_downlink_nas(state: AttachState, nas_pdu: bytes) -> None:
    """Send a NAS PDU to the UE via Downlink NAS Transport over S1AP."""
    pdu = s1ap.downlink_nas_transport(
        mme_ue_id=state.mme_ue_id,
        enb_ue_id=state.enb_ue_id,
        nas_pdu=nas_pdu)
    state.association.connection.send(pdu)


def _send_service_reject(connection: wire.Connection, mme_ue_id: int,
                         enb_ue_id: int) -> None:
    """Send Service Reject via Downlink NAS Transport."""
    rej = service_reject(0x09)  # UE identity cannot be derived
    pdu = s1ap.downlink_nas_transport(
        mme_ue_id=mme_ue_id, enb_ue_id=enb_ue_id, nas_pdu=rej)
    try:
        connection.send(pdu)
    except Exception as exc:
        logger.warning("Service Reject send failed: %s", exc)


def _get_attach_state_by_mme_id(mme_ue_id: int) -> Optional[AttachState]:
    with attach_lock:
        for state in attach_states.values():
            if state.mme_ue_id == mme_ue_id:
                return state
    return None


def _handle_initial_context_setup_response(message: s1ap.S1apMessage) -> None:
    """Store the eNB downlink S1-U endpoint from an InitialContextSetupResponse."""
    mme_ue_id, _enb_ue_id = s1ap.ue_ids(message)
    if mme_ue_id is None:
        return
    state = _get_attach_state_by_mme_id(mme_ue_id)
    if state is None:
        return
    for e_rab_id, dl_teid, dl_ip in s1ap.initial_context_setup_response_erabs(message):
        state.enb_dl_teid = dl_teid
        state.enb_dl_ip = dl_ip
        logger.info("bearer setup: ICS response for IMSI %s e-RAB=%d, eNB DL TEID=%d, IP=%s",
                    state.imsi, e_rab_id, dl_teid, dl_ip)


def _setup_default_bearer(state: AttachState, nas_count: int = 0) -> None:
    """Set up the default EPS bearer: S1AP Initial Context Setup + S11 Modify Bearer."""
    imsi = state.imsi
    s1u_ip = SGW_S1U_IP
    s1u_teid = state.sgw_s1u_teid or 0
    if state.kasme is None:
        logger.error("bearer setup: no KASME for IMSI %s", imsi)
        return
    k_enb = kdf(state.kasme, 0x11, nas_count.to_bytes(4, "big"))
    pdu = s1ap.initial_context_setup_request(
        mme_ue_id=state.mme_ue_id,
        enb_ue_id=state.enb_ue_id,
        e_rab_id=state.eps_bearer_id,
        qci=9,
        s1u_ip=s1u_ip,
        s1u_teid=s1u_teid,
        kasme=k_enb,
    )
    state.association.connection.send(pdu)
    logger.info("bearer setup: InitialContextSetupRequest sent for IMSI %s, "
                "SGW S1-U %s TEID=%d, e-RAB=%d",
                imsi, s1u_ip, s1u_teid, state.eps_bearer_id)

    # Wait for the eNB's InitialContextSetupResponse (eNB downlink endpoint).
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        state_ref = _get_attach_state(imsi)
        if state_ref is None:
            return
        if state_ref.enb_dl_teid:
            break
        time.sleep(0.1)
    else:
        logger.error("bearer setup: InitialContextSetupResponse timeout for IMSI %s", imsi)
        return

    state_ref = _get_attach_state(imsi)
    if state_ref is None or not state_ref.enb_dl_teid:
        return

    # Signal the SGW where downlink user plane reaches the eNB.
    bearer_ies = [
        imsi_ie(state_ref.imsi),
        bearer_context_ie([
            fteid_ie(state_ref.enb_dl_teid, state_ref.enb_dl_ip or "172.30.0.2"),
        ]),
    ]
    response = s11_client.send_modify_bearer_request(
        imsi=state_ref.imsi, bearer_ies=bearer_ies,
        remote_teid=state_ref.s11_teid or 0)
    if response is None:
        logger.error("bearer setup: Modify Bearer Request timeout for IMSI %s", imsi)
        return
    cause = find_ie(response, IE_CAUSE)
    cause_val = cause.data[0] if cause else 0
    logger.info("bearer setup: Modify Bearer Response for IMSI %s, cause=%d",
                imsi, cause_val)


def _begin_service_request(state: AttachState, enb_ue_id: int,
                           association: s1_link.EnbAssociation,
                           cell: s1ap.Ecgi, tac: bytes,
                           connection: wire.Connection) -> None:
    """Re-establish bearer for idle UE after Service Request.

    Allocates new S1AP IDs, sends Initial Context Setup with fresh K_eNB,
    then Modify Bearer to SGW with the eNB's downlink TEID.
    """
    imsi = state.imsi

    # Reset eNB DL TEID (will be set by InitialContextSetupResponse)
    state.enb_dl_teid = None
    state.enb_dl_ip = None
    state.association = association

    # Create/update S1 UE context with new MME-UE-ID
    with s1_server._lock:
        old_mme_id = s1_server._by_imsi.get(imsi)
        if old_mme_id is not None:
            old_ue = s1_server._ues.pop(old_mme_id, None)
            if old_ue is not None:
                s1_server._forget(old_ue)
        mme_ue_id = s1_server._allocate_mme_id()
        ue = s1_link.S1Ue(
            mme_ue_id=mme_ue_id, enb_ue_id=enb_ue_id,
            association=association, imsi=imsi, plmn=cell.plmn,
            cell=cell.cell_id, tac=tac,
            s_tmsi=(bytes([s1_server.mme_code]), state.s_tmsi)
            if state.s_tmsi else None)
        s1_server._ues[mme_ue_id] = ue
        s1_server._by_pair[(association.connection, enb_ue_id)] = mme_ue_id
        s1_server._by_imsi[imsi] = mme_ue_id
    state.mme_ue_id = mme_ue_id
    state.enb_ue_id = enb_ue_id

    # Update UE context RRC state
    existing = CONTEXTS.get(imsi)
    CONTEXTS.upsert(ue_contexts.UeContext(
        imsi=imsi, plmn=cell.plmn, cell=cell.cell_id,
        rrc_state=ue_contexts.RRC_CONNECTED,
        answers_pages=(existing.answers_pages if existing else True),
        nas_url=(existing.nas_url if existing else None)))

    # Re-establish bearer (Initial Context Setup + Modify Bearer)
    _setup_default_bearer(state, state.ul_nas_count)


def _touch_activity(imsi: str) -> None:
    with attach_lock:
        state = _get_attach_state(imsi)
        if state is not None:
            state.last_activity = time.monotonic()
            state.idle = False


def _release_to_idle(state) -> None:
    """Transition a UE to idle: send UEContextReleaseCommand, mark idle."""
    imsi = state.imsi
    try:
        s1_server.release(imsi)
    except Exception as exc:
        logger.warning("idle: release failed for IMSI %s: %s", imsi, exc)
    state.idle = True
    state.last_activity = time.monotonic()
    try:
        context = CONTEXTS.get(imsi)
        if context is not None:
            CONTEXTS.upsert(dataclasses.replace(context, rrc_state="idle"))
    except Exception:
        pass
    logger.info("idle: UE %s transitioned to idle", imsi)


def _handle_release_request(message: s1ap.S1apMessage) -> None:
    """eNB requests UE context release (srsenb inactivity timer).

    Send UEContextReleaseCommand back, send Release Access Bearers to SGW,
    mark bearer idle, keep PDN session and IP.
    """
    mme_ue_id, enb_ue_id = s1ap.ue_ids(message)
    state = _get_attach_state_by_mme_id(mme_ue_id)
    if state is None:
        logger.warning("S1AP: UEContextReleaseRequest for unknown MME-UE-ID %d",
                       mme_ue_id)
        return
    _release_to_idle(state)
    # Tell SGW to release access bearers but keep PDN session and IP.
    bearer_ies = [
        imsi_ie(state.imsi),
        bearer_context_ie([
            fteid_ie(state.enb_dl_teid or 0, state.enb_dl_ip or "172.30.0.2"),
        ]),
    ]
    try:
        s11_client.send_release_access_bearers(
            imsi=state.imsi, bearer_ies=bearer_ies,
            remote_teid=state.s11_teid or 0)
    except Exception as exc:
        logger.warning("idle: Release Access Bearers to SGW failed for %s: %s",
                       state.imsi, exc)


def _next_ul_count(stored: int, sn: int) -> int:
    """Full uplink NAS COUNT from its 8-bit sequence number (TS 24.301 4.4.3.1)."""
    count = (stored & ~0xFF) | sn
    return count + 0x100 if count < stored else count


def _verified_nas(state: AttachState, nas_pdu: bytes) -> Optional[bytes]:
    """The plain message inside a protected uplink PDU, or None when this MME
    holds no keys for the UE or the MAC is wrong. Updates the uplink COUNT."""
    if state.ks_nas_int is None or len(nas_pdu) < 7:
        return None
    count = _next_ul_count(state.ul_nas_count, nas_pdu[5])
    plain = _unwrap_uplink_nas(nas_pdu, state.ks_nas_int, state.ks_nas_enc,
                               count=count)
    if plain is not None:
        state.ul_nas_count = count
    return plain


def _bind_s1_ue(imsi: str, enb_ue_id: int,
                association: s1_link.EnbAssociation, cell: s1ap.Ecgi,
                tac: bytes, mme_ue_id: Optional[int] = None) -> s1_link.S1Ue:
    """Create the S1 UE context for this connection, replacing any older one."""
    connection = association.connection
    with s1_server._lock:
        stale = {s1_server._by_imsi.get(imsi),
                 s1_server._by_pair.get((connection, enb_ue_id))}
        for old_id in stale - {None}:
            old = s1_server._ues.pop(old_id, None)
            if old is not None:
                s1_server._forget(old)
        if mme_ue_id is None:
            mme_ue_id = s1_server._allocate_mme_id()
        ue = s1_link.S1Ue(
            mme_ue_id=mme_ue_id, enb_ue_id=enb_ue_id,
            association=association, imsi=imsi, plmn=cell.plmn,
            cell=cell.cell_id, tac=tac)
        s1_server._ues[mme_ue_id] = ue
        s1_server._by_pair[(connection, enb_ue_id)] = mme_ue_id
        s1_server._by_imsi[imsi] = mme_ue_id
        s1_server._paging.pop(imsi, None)
    return ue


def _extract_pti(attach_pdu: bytes) -> int:
    """Best-effort PTI extraction from the UE's Attach Request ESM container.

    Parses the Attach Request by position (TS 24.301 8.2.4): skip the header,
    octet 3, EPS mobile identity (LV), and UE network capability (LV), then
    read the ESM container (LV-E) and extract PTI from the PDN Connectivity
    Request (EBI+PD=0x02, PTI, type=0xD0). Returns 1 when no PTI can be found.
    """
    try:
        i = 3
        i += 1 + attach_pdu[i]   # EPS mobile identity (LV)
        i += 1 + attach_pdu[i]   # UE network capability (LV)
        n = (attach_pdu[i] << 8) | attach_pdu[i + 1]   # ESM container (LV-E)
        esm = attach_pdu[i + 2:i + 2 + n]
        if len(esm) == n and n >= 3 and esm[0] & 0x0F == 0x02 and esm[2] == 0xD0:
            return esm[1]
    except IndexError:
        pass
    return 1


def _begin_attach(imsi: str, enb_ue_id: int,
                  association: s1_link.EnbAssociation, cell: s1ap.Ecgi,
                  tac: bytes, attach_pdu: bytes,
                  mme_ue_id: Optional[int] = None) -> None:
    """Start a fresh, fully authenticated attach for a known IMSI.

    A session left over from an earlier attach stays in place until the UE
    has authenticated, so a spoofed Attach Request cannot tear it down.
    """
    logger.info("attach: starting IMSI %s from eNB UE-ID %d", imsi, enb_ue_id)
    previous = _get_attach_state(imsi)
    if previous is not None and not previous.auth_verified:
        previous = previous.previous
    ue = _bind_s1_ue(imsi, enb_ue_id, association, cell, tac, mme_ue_id)

    existing = CONTEXTS.get(imsi)
    CONTEXTS.upsert(ue_contexts.UeContext(
        imsi=imsi, plmn=cell.plmn, cell=cell.cell_id,
        rrc_state=ue_contexts.RRC_CONNECTED,
        answers_pages=(existing.answers_pages if existing else True),
        nas_url=(existing.nas_url if existing else None)))

    state = _start_attach(ue, imsi, association, cell, tac)
    state.previous = previous
    state.pti = _extract_pti(attach_pdu)
    try:
        state.ue_network_capability = parse_ue_network_capability(attach_pdu)
    except Exception:
        logger.warning("attach: UE network capability unreadable for %s", imsi)
    threading.Thread(target=_run_attach_flow, args=(imsi,), daemon=True).start()


def _ask_identity(enb_ue_id: int, association: s1_link.EnbAssociation,
                  cell: s1ap.Ecgi, tac: bytes, attach_pdu: bytes) -> None:
    """Send Identity Request (IMSI) for a GUTI this MME cannot resolve."""
    with s1_server._lock:
        mme_ue_id = s1_server._allocate_mme_id()
    with attach_lock:
        for key in [k for k, v in pending_identity.items()
                    if k[1] == enb_ue_id and v[0] is association]:
            pending_identity.pop(key)
        pending_identity[(mme_ue_id, enb_ue_id)] = (
            association, cell, tac, attach_pdu)
    association.connection.send(s1ap.downlink_nas_transport(
        mme_ue_id=mme_ue_id, enb_ue_id=enb_ue_id,
        nas_pdu=identity_request(identity_type=1)))
    logger.info("attach: Identity Request (IMSI) sent to MME-UE-ID %d",
                mme_ue_id)


def _handle_identity_response(mme_ue_id: int, enb_ue_id: int,
                              nas_pdu: bytes) -> bool:
    """Continue a GUTI attach. Returns False when none was waiting."""
    with attach_lock:
        pending = pending_identity.get((mme_ue_id, enb_ue_id))
    if pending is None:
        return False
    try:
        imsi = nas.imsi_from_identity_response(nas_pdu)
    except nas.NasError as exc:
        logger.warning("Identity Response unreadable: %s", exc)
        return True
    if imsi is None:
        logger.warning("Identity Response: no IMSI for MME-UE-ID %d", mme_ue_id)
        return True
    with attach_lock:
        pending_identity.pop((mme_ue_id, enb_ue_id), None)
    association, cell, tac, attach_pdu = pending
    _begin_attach(imsi, enb_ue_id, association, cell, tac, attach_pdu,
                  mme_ue_id=mme_ue_id)
    return True


def _handle_service_request(message: s1ap.S1apMessage, nas_pdu: bytes,
                            enb_ue_id: int,
                            association: s1_link.EnbAssociation,
                            cell: s1ap.Ecgi, tac: bytes) -> None:
    """Service Request (TS 24.301 8.2.25): 0xC7, KSI|SN, short MAC."""
    sn = nas_pdu[1] & 0x1F
    state = None
    s_tmsi = s1ap.s_tmsi(message)
    if s_tmsi is not None:
        with s_tmsi_lock:
            imsi = s_tmsi_to_imsi.get(s_tmsi[1])
        state = _get_attach_state(imsi) if imsi else None
    if state is not None and state.ks_nas_int is not None:
        stored = state.ul_nas_count
        count = (stored & ~0x1F) | sn
        if count < stored:
            count += 32
        expected = nia2_mac(state.ks_nas_int, count=count, bearer=0,
                            direction=0, data=nas_pdu[0:2])
        if expected[2:4] == nas_pdu[2:4]:
            logger.info("Service Request: IMSI %s verified, UL count %d",
                        state.imsi, count)
            state.ul_nas_count = count
            state.idle = False
            state.last_activity = time.monotonic()
            threading.Thread(
                target=_begin_service_request,
                args=(state, enb_ue_id, association, cell, tac,
                      association.connection), daemon=True).start()
            return
    logger.warning("Service Request: cannot verify UE, sending Service Reject")
    with s1_server._lock:
        mme_ue_id = s1_server._allocate_mme_id()
    _send_service_reject(association.connection, mme_ue_id, enb_ue_id)
    association.connection.send(
        s1ap.ue_context_release_command(mme_ue_id, enb_ue_id))


def _handle_initial_ue(message: s1ap.S1apMessage,
                       connection: wire.Connection) -> None:
    """Handle InitialUEMessage: attach, Service Request or idle detach."""
    if message.kind != s1ap.INITIATING:
        return
    association = s1_server._enbs.get(connection) if s1_server else None
    if association is None:
        raise s1_link.S1LinkError("InitialUEMessage arrived before S1 setup")
    enb_ue_id = message.ie("ENB-UE-S1AP-ID")
    if not isinstance(enb_ue_id, int):
        raise s1_link.S1LinkError("InitialUEMessage carried no ENB-UE-S1AP-ID")
    cell = s1ap.ecgi(message)
    if cell is None:
        raise s1_link.S1LinkError("InitialUEMessage carried no E-UTRAN CGI")
    tai = s1ap.tai(message)
    tac = tai.tac if tai is not None else association.tac
    nas_pdu = s1ap.nas_pdu(message) or b""

    if len(nas_pdu) >= 4 and nas_pdu[0] == 0xC7:
        _handle_service_request(message, nas_pdu, enb_ue_id, association,
                                cell, tac)
        return

    # Integrity protected, not ciphered: header, MAC, SN, then the message.
    protected = len(nas_pdu) > 8 and nas_pdu[0] in (0x17, 0x37)
    inner = nas_pdu[6:] if protected else nas_pdu
    if len(inner) < 4 or inner[0] != PROTOCOL_DISCRIMINATOR_EMM:
        logger.error("InitialUEMessage: unsupported NAS (%s)", nas_pdu[:8].hex())
        return

    # A GUTI is trusted only when the MAC verifies with the keys behind it.
    known = None
    m_tmsi = nas.mtmsi_from_nas(inner)
    if protected and m_tmsi is not None:
        with s_tmsi_lock:
            imsi = s_tmsi_to_imsi.get(m_tmsi)
        state = _get_attach_state(imsi) if imsi else None
        if state is not None and _verified_nas(state, nas_pdu) is not None:
            known = state

    if inner[1] == ATTACH_REQUEST:
        try:
            imsi = nas.imsi_from_attach_request(inner)
        except nas.NasError as exc:
            logger.warning("Attach Request unreadable: %s", exc)
            return
        if imsi is None and known is not None:
            imsi = known.imsi
        if imsi is None:
            _ask_identity(enb_ue_id, association, cell, tac, inner)
        else:
            _begin_attach(imsi, enb_ue_id, association, cell, tac, inner)
        return

    if inner[1] == DETACH_REQUEST and known is not None:
        ue = _bind_s1_ue(known.imsi, enb_ue_id, association, cell, tac)
        known.mme_ue_id, known.enb_ue_id = ue.mme_ue_id, enb_ue_id
        known.association = association
        _handle_detach_request(known, inner)
        return

    logger.warning("InitialUEMessage: NAS type 0x%02X not handled or not "
                   "verified", inner[1])


def _handle_detach_request(state: AttachState, nas_pdu: bytes) -> None:
    """UE-initiated detach. Octet 3 bit 4 set means switch off: no accept."""
    if not nas_pdu[2] & 0x08:
        _send_downlink_nas(state, protect_downlink(
            bytes([PROTOCOL_DISCRIMINATOR_EMM, DETACH_ACCEPT]),
            state.ks_nas_int, state.ks_nas_enc, count=state.dl_nas_count))
        state.dl_nas_count += 1
    _detach_ue(state.imsi)


def _delete_session(state: AttachState) -> None:
    """Delete the PDN session at the SGW (S11)."""
    if state.s11_teid is None:
        return
    bearer_ies = [
        imsi_ie(state.imsi),
        bearer_context_ie([
            fteid_ie(state.sgw_s1u_teid or 0, state.sgw_s1u_ip or "0.0.0.0"),
        ]),
    ]
    try:
        response = s11_client.send_delete_session(
            imsi=state.imsi, remote_teid=state.s11_teid,
            bearer_ies=bearer_ies)
    except Exception as exc:
        logger.warning("Delete Session failed for IMSI %s: %s", state.imsi, exc)
        return
    cause = find_ie(response, IE_CAUSE) if response is not None else None
    logger.info("Delete Session for IMSI %s: cause=%s", state.imsi,
                cause.data[0] if cause else "no answer")


def _detach_ue(imsi: str) -> None:
    """Detach UE: Delete Session via SGW/PGW, CCR-T on Gx and Gy, free IP/TEIDs.

    TS 23.401: UE-initiated or network-initiated detach releases the PDN session
    and all associated resources.
    """
    state = _get_attach_state(imsi)
    if state is None:
        logger.warning("detach: no attach state for IMSI %s", imsi)
        return

    logger.info("detach: starting for IMSI %s", imsi)

    # 1. Delete the PDN session
    _delete_session(state)

    # 5. Free TEIDs (handled by S1 UE context cleanup below)

    # 6. Remove attach state and S1 UE context
    with attach_lock:
        attach_states.pop(imsi, None)
    with s_tmsi_lock:
        if state.s_tmsi:
            s_tmsi_to_imsi.pop(state.s_tmsi, None)

    # 6. Send UEContextReleaseCommand and remove S1 UE context
    try:
        with s1_server._lock:
            ue = next((u for u in s1_server._ues.values() if u.imsi == imsi), None)
            if ue is not None:
                pdu = s1ap.ue_context_release_command(ue.mme_ue_id, ue.enb_ue_id)
                ue.association.connection.send(pdu)
                s1_server.counters["releases_sent"] += 1
    except Exception as exc:
        logger.warning("detach: UEContextReleaseCommand failed for %s: %s", imsi, exc)
    with s1_server._lock:
        s1_server._by_imsi.pop(imsi, None)
        s1_server._paging.pop(imsi, None)
        # Find and remove S1Ue
        for mme_ue_id, ue in list(s1_server._ues.items()):
            if ue.imsi == imsi:
                s1_server._ues.pop(mme_ue_id, None)
                s1_server._forget(ue)
                break

    # 7. Remove UE context
    try:
        CONTEXTS.remove(imsi)
    except Exception:
        pass

    logger.info("detach: complete for IMSI %s", imsi)

def _res_matches(res_star: bytes, xres: bytes) -> bool:
    """Compare RES* to XRES, accepting the truncated RES* some UEs send.

    srsRAN's MILENAGE implementation returns 8 bytes while the HSS vector
    carries the full 16-byte f2 output; compare the available prefix.
    """
    if not res_star or not xres:
        return False
    return res_star == xres[:len(res_star)]


def _unwrap_uplink_nas(nas_pdu: bytes, ks_nas_int: bytes, ks_nas_enc: bytes,
                       count: Optional[int] = None) -> Optional[bytes]:
    """Unwrap a protected uplink NAS PDU. Returns the inner (plain) NAS PDU
    or None on MAC failure. Plain PDUs are returned as-is."""
    if len(nas_pdu) < 2:
        return None
    header_byte = nas_pdu[0]
    sec_hdr = (header_byte >> 4) & 0x0F
    # Plain NAS (0x00) — no protection
    if sec_hdr == SECURITY_HEADER_PLAIN:
        return nas_pdu
    # Protected: header(1) | MAC(4) | SN(1) | payload
    if len(nas_pdu) < 7:
        return None
    mac = nas_pdu[1:5]
    seq_num = nas_pdu[5]
    payload = nas_pdu[6:]
    count = seq_num if count is None else count
    # Verify EIA2 MAC (uplink, direction=0)
    expected_mac = nia2_mac(ks_nas_int, count=count, bearer=0, direction=0,
                            data=bytes([seq_num]) + payload)
    if mac != expected_mac[:4]:
        logger.warning("uplink NAS: MAC mismatch (got %s, expected %s)",
                       mac.hex(), expected_mac[:4].hex())
        return None
    # Decrypt if ciphered (0x27, 0x47)
    if sec_hdr in (0x02, 0x04):
        payload = nea2_decrypt(ks_nas_enc, count=count, bearer=0, direction=0,
                               data=payload)
    # payload is already a complete plain NAS message (07 <type> ...)
    return payload


def _handle_uplink_nas(message: s1ap.S1apMessage,
                       connection: wire.Connection) -> None:
    """Handle Uplink NAS Transport from UE - Authentication Response,
    Authentication Failure, Security Mode Complete, Attach Complete."""
    mme_ue_id, enb_ue_id = s1ap.ue_ids(message)
    nas_pdu_raw = s1ap.nas_pdu(message)
    if nas_pdu_raw is None:
        return

    if _handle_identity_response(mme_ue_id, enb_ue_id, nas_pdu_raw):
        return

    # Find the UE
    with attach_lock:
        state = None
        for s in attach_states.values():
            if s.mme_ue_id == mme_ue_id and s.enb_ue_id == enb_ue_id:
                state = s
                break
    if state is None:
        logger.warning("uplink NAS: no attach state for MME-UE-ID %d", mme_ue_id)
        return

    _touch_activity(state.imsi)

    # Unwrap protected uplink NAS if needed
    if nas_pdu_raw[0] >> 4:
        nas_pdu = _verified_nas(state, nas_pdu_raw)
    else:
        nas_pdu = nas_pdu_raw
    if nas_pdu is None:
        logger.warning("uplink NAS: MAC verification failed for IMSI %s (%d octets): %s",
                       state.imsi, len(nas_pdu_raw), nas_pdu_raw.hex())
        return

    try:
        header = decode_header(nas_pdu)
    except NasError:
        logger.warning("uplink NAS: undecodable PDU for IMSI %s (%d octets): %s",
                       state.imsi, len(nas_pdu), nas_pdu.hex())
        return

    logger.info("uplink NAS: IMSI %s type=0x%02X len=%d hex=%s",
                state.imsi, header.message_type, len(nas_pdu), nas_pdu.hex())

    if header.message_type == AUTHENTICATION_RESPONSE:
        res_star = parse_authentication_response(nas_pdu)
        if res_star is not None:
            vector = state.vectors[state.vector_index] if state.vectors else None
            if vector is None:
                logger.warning("attach: no authentication vector for IMSI %s", state.imsi)
            elif _res_matches(res_star, vector.xres):
                state.auth_verified = True
                logger.debug("attach: Authentication Response verified for IMSI %s "
                            "(RES*=%s XRES=%s)", state.imsi,
                            res_star.hex(), vector.xres.hex())
            else:
                logger.warning("attach: RES* mismatch for IMSI %s "
                               "(RES*=%s XRES=%s)", state.imsi,
                               res_star.hex(), vector.xres.hex())

    elif header.message_type == AUTHENTICATION_REJECT:
        logger.warning("attach: Authentication Reject received for IMSI %s "
                       "(%d octets): %s", state.imsi, len(nas_pdu), nas_pdu.hex())
        _remove_attach_state(state.imsi)

    elif header.message_type == AUTHENTICATION_FAILURE:
        emm_cause, auth_fail_param = parse_authentication_failure(nas_pdu)
        logger.warning("attach: Authentication Failure received for IMSI %s "
                       "(cause=0x%02X AUTS=%s) (%d octets): %s",
                       state.imsi,
                       emm_cause if emm_cause is not None else -1,
                       auth_fail_param.hex() if auth_fail_param else None,
                       len(nas_pdu), nas_pdu.hex())
        # The UE rejected the network's AUTN (MAC/SQN failure). Reset the auth
        # attempt so a fresh S6a vector can be used on the next attach attempt.
        state.auth_sent = False
        state.auth_verified = False
        state.vector_index = 0
        _remove_attach_state(state.imsi)

    elif header.message_type == SECURITY_MODE_COMPLETE:
        if parse_security_mode_complete(nas_pdu):
            state.security_complete = True
            logger.info("attach: Security Mode Complete for IMSI %s", state.imsi)

    elif header.message_type == SECURITY_MODE_REJECT:
        emm_cause = None
        if len(nas_pdu) > 2:
            emm_cause = nas_pdu[2]
        logger.warning("attach: Security Mode Reject for IMSI %s (EMM cause=0x%02X)",
                       state.imsi, emm_cause if emm_cause is not None else 0)
        state.auth_sent = False
        state.auth_verified = False
        state.vector_index = 0
        _remove_attach_state(state.imsi)

    elif header.message_type == ATTACH_COMPLETE:
        if parse_attach_complete(nas_pdu):
            state.attach_complete = True
            logger.info("attach: Attach Complete for IMSI %s", state.imsi)

    elif header.message_type == SERVICE_REQUEST:
        logger.info("Service Request received for IMSI %s", state.imsi)
        state.idle = False
        state.last_activity = time.monotonic()
        logger.info("UE %s transitioned from idle to connected (Service Request)", state.imsi)
        # Re-establish bearer: fresh K_eNB + Initial Context Setup + Modify Bearer
        _setup_default_bearer(state)

    elif header.message_type == DETACH_REQUEST:
        logger.info("detach: Detach Request received for IMSI %s", state.imsi)
        _handle_detach_request(state, nas_pdu)


# ---------------------------------------------------------------------------
# S1 link handler override
# ---------------------------------------------------------------------------

class MmeS1Server(s1_link.S1Server):
    """S1 server with attach flow integration."""

    def _handle(self, pdu: bytes, connection: wire.Connection) -> Optional[bytes]:
        try:
            message = s1ap.parse(pdu)
        except s1ap.S1apError as exc:
            self.counters["unreadable"] += 1
            logger.warning("unreadable S1AP PDU (%d octets, %s): %s",
                           len(pdu), pdu[:16].hex(), exc)
            return None
        if message.procedure == s1ap.PROC_S1_SETUP:
            return self._s1_setup(message, connection)
        if message.procedure == s1ap.PROC_INITIAL_UE_MESSAGE:
            _handle_initial_ue(message, connection)
            return None
        if message.procedure == s1ap.PROC_UPLINK_NAS_TRANSPORT:
            _handle_uplink_nas(message, connection)
            return None
        if message.procedure == s1ap.PROC_INITIAL_CONTEXT_SETUP:
            if message.kind == s1ap.SUCCESSFUL:
                _handle_initial_context_setup_response(message)
            return None
        if message.procedure == s1ap.PROC_UPLINK_UE_ASSOCIATED_LPPA:
            self._uplink_lppa(message)
            return None
        if message.procedure == s1ap.PROC_UPLINK_NON_UE_ASSOCIATED_LPPA:
            self.counters["unmatched_lppa"] += 1
            return None
        if message.procedure == s1ap.PROC_UE_CONTEXT_RELEASE:
            self._released(message)
            return None
        if message.procedure == 18:  # UEContextReleaseRequest
            _handle_release_request(message)
            return None
        if message.procedure == s1ap.PROC_ERROR_INDICATION:
            return None
        self.counters["unsupported"] += 1
        logger.warning("S1AP procedure %s (%s) is not handled", message.procedure,
                       message.name)
        return None


# ---------------------------------------------------------------------------
# S11 response handler (background thread)
# ---------------------------------------------------------------------------

def _s11_response_listener() -> None:
    """Background listener for S11 responses (Modify Bearer Request etc.)."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("0.0.0.0", 2124))
    sock.settimeout(0.5)
    while True:
        try:
            data, addr = sock.recvfrom(4096)
        except OSError:
            continue
        try:
            message = decode_gtpc_message(data)
        except Gtpv2cError:
            continue
        if message.header.msg_type == MSG_MODIFY_BEARER_REQUEST:
            _handle_modify_bearer_request(message, addr)
        elif message.header.msg_type == MSG_DELETE_SESSION_REQUEST:
            _handle_delete_session_request(message, addr)
        elif message.header.msg_type == MSG_DOWNLINK_DATA_NOTIFICATION:
            _handle_downlink_data_notification(message, addr)


def _handle_modify_bearer_request(message: Gtpv2cMessage,
                                  addr: Tuple[str, int]) -> None:
    seq = message.header.sequence
    imsi_ie_val = find_ie(message, IE_IMSI)
    imsi = decode_imsi(imsi_ie_val.data) if imsi_ie_val else "unknown"
    with s11_modify_lock:
        s11_pending_modify[seq] = (imsi, addr)
    logger.info("S11: Modify Bearer Request seq=%d for IMSI %s from %s",
                seq, imsi, addr)
    # Send Modify Bearer Response
    response = Gtpv2cMessage(
        header=Gtpv2cHeader(
            version=2, msg_type=MSG_MODIFY_BEARER_RESPONSE,
            msg_len=0, teid=MME_S11_TEID, sequence=seq,
            has_teid=True, has_sequence=True,
        ),
        ies=[cause_ie(16)],
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.sendto(response.encode(), addr)
    sock.close()


def _handle_delete_session_request(message: Gtpv2cMessage,
                                   addr: Tuple[str, int]) -> None:
    seq = message.header.sequence
    imsi_ie_val = find_ie(message, IE_IMSI)
    imsi = decode_imsi(imsi_ie_val.data) if imsi_ie_val else "unknown"
    logger.info("S11: Delete Session Request seq=%d for IMSI %s from %s",
                seq, imsi, addr)
    response = Gtpv2cMessage(
        header=Gtpv2cHeader(
            version=2, msg_type=MSG_DELETE_SESSION_RESPONSE,
            msg_len=0, teid=MME_S11_TEID, sequence=seq,
            has_teid=True, has_sequence=True,
        ),
        ies=[cause_ie(16)],
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.sendto(response.encode(), addr)
    sock.close()


def _handle_downlink_data_notification(message: Gtpv2cMessage,
                                       addr: Tuple[str, int]) -> None:
    """Handle DDN from SGW for idle UE: page UE and send Ack."""
    seq = message.header.sequence
    imsi_ie_val = find_ie(message, IE_IMSI)
    imsi = decode_imsi(imsi_ie_val.data) if imsi_ie_val else "unknown"
    logger.info("S11: Downlink Data Notification seq=%d for IMSI %s from %s",
                seq, imsi, addr)
    # Send DDN Ack
    response = Gtpv2cMessage(
        header=Gtpv2cHeader(
            version=2, msg_type=MSG_DOWNLINK_DATA_NOTIFICATION_ACK,
            msg_len=0, teid=MME_S11_TEID, sequence=seq,
            has_teid=True, has_sequence=True,
        ),
        ies=[cause_ie(16)],
    )
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.sendto(response.encode(), addr)
    sock.close()
    # Page the UE if idle
    try:
        s1_server.page(imsi)
    except Exception as exc:
        logger.warning("DDN: page failed for IMSI %s: %s", imsi, exc)


# ---------------------------------------------------------------------------
# FastAPI app
# ---------------------------------------------------------------------------

LOCATION = None  # set in lifespan
CELL_PLAN = None  # set in lifespan

app: Any = None  # set after imports


def _seed_store() -> ue_contexts.UeContextStore:
    store = ue_contexts.UeContextStore()
    if not LAB_SEED:
        return store
    try:
        plmn = lcsap.plmn_identity(LAB_MCC, LAB_MNC)
    except lcsap.LcsApError as exc:
        logger.error("lab PLMN %s-%s is invalid (%s); not seeding UEs",
                     LAB_MCC, LAB_MNC, exc)
        return store
    for imsi, cell in (("001010000000001", 0x00A1B2C),
                       ("001010000000002", 0x00A1B2D),
                       ("001010000000003", 0x00A1B2E)):
        store.upsert(ue_contexts.UeContext(imsi=imsi, plmn=plmn, cell=cell))
    return store


CONTEXTS = _seed_store()

from fastapi import FastAPI, HTTPException  # noqa: E402
from pydantic import BaseModel  # noqa: E402


class SlgShimRequest(BaseModel):
    session_id: str
    subscriber: Optional[str] = None
    destination_realm: Optional[str] = None
    msisdn: Optional[str] = None
    horizontal_accuracy_m: Optional[float] = None
    client_type: Optional[int] = None
    location_type: int = slg.LOCATION_TYPE_CURRENT_OR_LAST_KNOWN


class LabUeRequest(BaseModel):
    imsi: str
    mcc: str = LAB_MCC
    mnc: str = LAB_MNC
    cell: Union[str, int]
    rrc_state: str = ue_contexts.RRC_CONNECTED
    answers_pages: bool = True
    nas_url: Optional[str] = None


class AttachStatusResponse(BaseModel):
    imsi: str
    mme_ue_id: int
    enb_ue_id: int
    auth_sent: bool
    auth_verified: bool
    security_complete: bool
    attach_complete: bool
    pdu_session_active: bool
    pdn_ipv4: Optional[str]
    s11_teid: Optional[int]


@asynccontextmanager
async def lifespan(app: FastAPI):
    global diameter_server, s1_server, s11_client, s6a_client, LOCATION

    # Start S11 listener thread
    s11_thread = threading.Thread(target=_s11_response_listener, daemon=True)
    s11_thread.start()

    # Start S11 client
    s11_client = S11Client(host=SGW_C_HOST, port=SGW_C_PORT, teid=MME_S11_TEID)
    s11_client.start()

    # Start S6a client
    s6a_client = S6aClientWrapper(
        host=HSS_HOST, port=HSS_PORT,
        origin_host=ORIGIN_HOST, origin_realm=ORIGIN_REALM)
    s6a_client.start()

    # Start Diameter SLg server
    diameter_server = d.DiameterServer(HOST, SLG_PORT, handle_message, name="mme-slg")
    await diameter_server.start()

    # Start S1 server
    if S1_ENABLE:
        candidate = MmeS1Server(HOST, S1_PORT, CONTEXTS, name="mme",
                                carrier=S1_CARRIER,
                                lppa_timeout=S1_LPPA_TIMEOUT)
        try:
            candidate.start()
            s1_server = candidate
        except (OSError, wire.WireError) as exc:
            logger.error("S1 endpoint on %s:%s could not start (%s)",
                         HOST, S1_PORT, exc)

    # Location service
    global CELL_PLAN
    try:
        CELL_PLAN = cell_plan_module.CellPlan.from_file(CELL_PLAN_PATH)
    except (OSError, ValueError) as exc:
        logger.error("cell plan %s not loaded (%s)", CELL_PLAN_PATH, exc)
        CELL_PLAN = cell_plan_module.CellPlan([])

    LOCATION = LocationService(
        CONTEXTS, CELL_PLAN,
        esmlc_host=ESMLC_HOST, esmlc_port=ESMLC_PORT,
        timeout=ESMLC_TIMEOUT, carrier=SLS_CARRIER,
        lppa_transport_factory=_lppa_transport)

    logger.info("MME on %s:%s; S11→%s:%s; S6a→%s:%s; %d UE contexts",
                HOST, HTTP_PORT, SGW_C_HOST, SGW_C_PORT,
                HSS_HOST, HSS_PORT, len(CONTEXTS))
    yield

    if s1_server is not None:
        s1_server.stop()
    if s11_client is not None:
        s11_client.stop()
    if s6a_client is not None:
        s6a_client.stop()
    await diameter_server.stop()


def _lppa_transport(imsi: str):
    server = s1_server
    if server is None:
        return None
    return lambda apdu: server.relay_lppa(imsi, apdu)


app = FastAPI(title="Hamiltel MME (Converged 4G/5G)", version="1.0.0", lifespan=lifespan)


@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": "mme",
        "version": "1.0.0",
        "scope": "converged MME: S1-MME + S11 + S6a + EPS NAS",
        "s1ap": {
            "listening": s1_server is not None,
            "port": S1_PORT,
            "enabled": S1_ENABLE,
        },
        "s11": {
            "sgw_c": f"{SGW_C_HOST}:{SGW_C_PORT}",
            "client_running": s11_client is not None,
        },
        "s6a": {
            "hss": f"{HSS_HOST}:{HSS_PORT}",
            "client_running": s6a_client is not None,
        },
        "nas": {
            "stack": "EPS NAS (TS 24.301)",
            "procedures": ["attach", "authentication", "security_mode",
                           "activate_default_eps_bearer"],
        },
        "attach_states": len(attach_states),
        "s1": (s1_server.status() if s1_server is not None else {
            "listening": False, "enabled": S1_ENABLE}),
        "cell_plan": {"path": str(CELL_PLAN_PATH), "cells": len(CELL_PLAN)},
        "ue_contexts": len(CONTEXTS),
        "diameter": {
            "transport": "tcp",
            "port": SLG_PORT,
            "origin_host": ORIGIN_HOST,
            "origin_realm": ORIGIN_REALM,
            **(diameter_server.stats() if diameter_server else {}),
        },
        "location": LOCATION.stats() if LOCATION else {},
    }


@app.get("/slg/status")
def slg_status():
    return {
        "listening": diameter_server is not None,
        "advertised_applications": [d.APP_SLG],
        "stats": diameter_server.stats() if diameter_server else None,
        "location": LOCATION.stats() if LOCATION else {},
    }


@app.post("/slg/plr")
async def slg_plr_shim(request: SlgShimRequest):
    avps = [
        d.AVP_UTF8(d.AVP_SESSION_ID, request.session_id),
        d.AVP_UTF8(d.AVP_ORIGIN_HOST, "shim.core.local"),
        d.AVP_UTF8(d.AVP_ORIGIN_REALM, "core.local"),
        d.AVP_U32(d.AVP_SLG_LOCATION_TYPE, request.location_type,
                  vendor_id=d.VENDOR_3GPP),
    ]
    if request.destination_realm:
        avps.append(d.AVP_UTF8(d.AVP_DESTINATION_REALM, request.destination_realm))
    else:
        avps.append(d.AVP_UTF8(d.AVP_DESTINATION_REALM, ORIGIN_REALM))
    if request.subscriber:
        avps.append(d.AVP_UTF8(d.AVP_USER_NAME, request.subscriber))
    if request.msisdn:
        avps.append(d.AVP(d.AVP_MSISDN, lcsap.tbcd(request.msisdn),
                          vendor_id=d.VENDOR_3GPP))
    if request.horizontal_accuracy_m is not None:
        avps.append(d.AVP_GROUPED(
            d.AVP_LCS_QOS,
            [d.AVP_U32(d.AVP_HORIZONTAL_ACCURACY,
                       lcsap.uncertainty_code(request.horizontal_accuracy_m),
                       vendor_id=d.VENDOR_3GPP)],
            vendor_id=d.VENDOR_3GPP))
    if request.client_type is not None:
        avps.append(d.AVP_U32(d.AVP_LCS_CLIENT_TYPE, request.client_type,
                              vendor_id=d.VENDOR_3GPP))

    synthetic = d.Message(command_code=d.CMD_PLR, app_id=d.APP_SLG, avps=avps)
    answer = await _plr_answer(synthetic)
    result = answer.avp(d.AVP_RESULT_CODE)
    error = answer.avp(d.AVP_ERROR_MESSAGE)
    ecgi = answer.avp(d.AVP_ECGI)
    fulfilment = answer.avp(d.AVP_ACCURACY_FULFILMENT)
    age = answer.avp(d.AVP_AGE_OF_LOCATION)
    last = LOCATION.stats().get("last") or {}
    return {
        "command_code": answer.command_code,
        "app_id": answer.app_id,
        "result_code": result.as_uint32() if result else None,
        "error_message": error.as_string() if error else None,
        "origin_host": ORIGIN_HOST,
        "positioned": last.get("positioned", False),
        "method": last.get("method"),
        "source": last.get("source"),
        "latitude": last.get("latitude"),
        "longitude": last.get("longitude"),
        "uncertainty_m": last.get("uncertainty_m"),
        "accuracy_fulfilled": ("not stated" if fulfilment is None
                               else fulfilment.as_uint32() == slg.FULFILMENT_FULFILLED),
        "age_seconds": age.as_uint32() if age else None,
        "ecgi": ecgi.as_octets()[:7].hex() if ecgi else None,
        "lpp_rounds": last.get("lpp_rounds"),
        "lppa_rounds": last.get("lppa_rounds"),
        "reached_by": last.get("reached_by"),
        "detail": last.get("detail"),
    }


@app.get("/s1/status")
def s1_status():
    if s1_server is None:
        return {"listening": False, "enabled": S1_ENABLE, "host": HOST,
                "port": S1_PORT, "carrier": S1_CARRIER}
    return s1_server.status()


@app.get("/s1/ues")
def s1_ues():
    ues = s1_server.ues() if s1_server is not None else []
    return {"count": len(ues), "ues": ues}


@app.get("/s1/ues/{imsi}")
def s1_ue(imsi: str):
    ue = s1_server.ue_for_imsi(imsi) if s1_server else None
    if ue is None:
        raise HTTPException(status_code=404, detail=f"no S1 UE for IMSI {imsi}")
    return ue


@app.post("/s1/page/{imsi}")
def s1_page(imsi: str):
    if s1_server is None:
        raise HTTPException(status_code=503, detail="the S1 listener is not running")
    try:
        return s1_server.page(imsi)
    except s1_link.S1LinkError as exc:
        raise HTTPException(status_code=404, detail=str(exc))


@app.get("/attach/{imsi}", response_model=AttachStatusResponse)
def attach_status(imsi: str):
    state = _get_attach_state(imsi)
    if state is None:
        raise HTTPException(status_code=404, detail=f"no attach state for IMSI {imsi}")
    return AttachStatusResponse(
        imsi=state.imsi,
        mme_ue_id=state.mme_ue_id,
        enb_ue_id=state.enb_ue_id,
        auth_sent=state.auth_sent,
        auth_verified=state.auth_verified,
        security_complete=state.security_complete,
        attach_complete=state.attach_complete,
        pdu_session_active=state.pdu_session_active,
        pdn_ipv4=state.pdn_ipv4,
        s11_teid=state.s11_teid,
    )


@app.get("/lab/ue")
def lab_list_ues():
    return {"count": len(CONTEXTS), "ues": CONTEXTS.snapshot()}


@app.post("/lab/ue", status_code=201)
def lab_upsert_ue(body: LabUeRequest):
    context = ue_contexts.parse_context(body.model_dump())
    CONTEXTS.upsert(context)
    return context.as_dict()


@app.delete("/lab/ue/{imsi}")
def lab_remove_ue(imsi: str):
    if not CONTEXTS.remove(imsi):
        raise HTTPException(status_code=404, detail=f"no context for IMSI {imsi}")
    return {"removed": imsi}


@app.get("/lab/cells")
def lab_cells():
    return {"cells": [cell.as_dict() for cell in CELL_PLAN.cells()]}


@app.get("/scope")
def scope():
    return {
        "implemented": [
            "S1-MME: S1 setup, InitialUEMessage, NAS transport, paging, release, LPPa relay",
            "S11: Create/Modify/Delete Session Request/Response (GTPv2-C)",
            "S6a: Send Authentication Info, Update Location (Diameter to HSS)",
            "EPS NAS: Attach Accept/Complete, Authentication Request/Response, "
            "Security Mode Command/Complete, Activate Default EPS Bearer Context "
            "Request/Accept",
            "NAS security: KASME derivation, KS_NAS_enc/INT, EEA2/EIA2",
            "UE IP pool allocation",
            "SLg/LCS location function",
        ],
        "not_implemented": [
            "Handover (S10/X2)",
            "Dedicated bearer activation/modification",
            "SGs interface to MSC",
            "CSFB",
            "Idle mode mobility (TAU, RAU)",
            "Paging response tracking",
            "E-SMLC LPP (real positioning)",
        ],
    }


def main():
    import uvicorn
    uvicorn.run(app, host=HOST, port=HTTP_PORT,
                log_level=os.getenv("LOG_LEVEL", "info").lower())


if __name__ == "__main__":
    main()
