"""Serving Gateway (SGW) - TS 23.401, TS 29.274, TS 29.281.

The SGW sits between the eNB (S1-U/S1-MME) and the PGW (S5/S8). It is the
mobility anchor for the user plane:

    S1-U            GTP-U from eNB (UL data), port 2152
    S11             GTPv2-C from MME-C (control), port 2123
    S5/S8-C         GTPv2-C to PGW-C (control), port 2123
    S5/S8-U         GTP-U to PGW-U (DL data), port 2152

The SGW is a Layer-3 anchor: it does not terminate NAS, it only maps TEIDs
and forwards GTP-U packets between the eNB and the PGW. Bearer contexts are
created on Create Session Request and torn down on Delete Session Request.

The data path:

    UE <-> eNB (LTE radio) <-> SGW (S1-U GTP-U) <-> PGW (S5/S8-U GTP-U) <-> PDN

For each bearer the SGW maintains:

    eNB TEID (S1-U uplink)  <->  SGW TEID (S5/S8-U downlink)
    eNB IP                  <->  PGW IP
    EPS bearer ID           <->  QoS / TFT
"""

from __future__ import annotations

import logging
import os
import secrets
import socket
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

for _p in (os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")),
           os.path.dirname(os.path.abspath(__file__)), "/app", "/app/src",
           "/app/src_mme"):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from s11 import (  # noqa: E402
    Gtpv2cMessage, Gtpv2cHeader, MSG_CREATE_SESSION_REQUEST,
    MSG_CREATE_SESSION_RESPONSE, MSG_MODIFY_BEARER_REQUEST,
    MSG_MODIFY_BEARER_RESPONSE, MSG_DELETE_SESSION_REQUEST,
    MSG_DELETE_SESSION_RESPONSE, MSG_ECHO_REQUEST, MSG_ECHO_RESPONSE,
    MSG_DOWNLINK_DATA_NOTIFICATION, MSG_DOWNLINK_DATA_NOTIFICATION_ACK,
    MSG_RELEASE_ACCESS_BEARERS_REQUEST,
    MSG_RELEASE_ACCESS_BEARERS_RESPONSE,
    decode_header as decode_gtpc_header, decode_message as decode_gtpc_message,
    decode_ies as decode_gtpc_ies, imsi_ie, cause_ie, fteid_ie,
    apn_ie, selection_mode_ie, rat_type_ie, pdn_address_ie,
    bearer_context_ie, apn_ambr_ie, charging_characteristics_ie,
    ue_time_zone_ie, find_ie, find_ie_all, create_session_request,
    delete_session_request, eps_bearer_id_ie, bearer_qos_ie,
    decode_imsi, Gtpv2cError,
    IE_IMSI, IE_CAUSE, IE_F_TEID, IE_PDN_ADDRESS, IE_APN,
    IE_SELECTION_MODE, IE_RAT_TYPE, IE_BEARER_CONTEXT,
    IE_CHARGING_CHARACTERISTICS, IE_APN_AMBR, IE_UE_TIME_ZONE,
    IE_EPS_BEARER_ID, IE_BEARER_QOS,
)

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(name)s %(levelname)s %(message)s",
)
try:
    from corelib.logging_utils import apply_dual_time  # noqa: E402

    apply_dual_time()
except ImportError:
    pass
logger = logging.getLogger("sgw")

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

HOST = os.getenv("SGW_HOST", "0.0.0.0")
SGW_S11_PORT = int(os.getenv("SGW_S11_PORT", "2123"))
SGW_S1U_PORT = int(os.getenv("SGW_S1U_PORT", "2152"))
SGW_S1U_IP = os.getenv("SGW_S1U_IP", "172.30.0.2")
SGW_S5S8_U_IP = os.getenv("SGW_S5S8_U_IP", "172.30.0.3")
SGW_S5S8_C_PORT = int(os.getenv("SGW_S5S8_C_PORT", "2124"))
SGW_S5S8_U_PORT = int(os.getenv("SGW_S5S8_U_PORT", "2153"))
SGW_TEID = int(os.getenv("SGW_TEID", "0x2000"), 0)
PGW_C_HOST = os.getenv("PGW_C_HOST", "127.0.0.1")
PGW_C_PORT = int(os.getenv("PGW_C_PORT", "2125"))
PGW_U_HOST = os.getenv("PGW_U_HOST", "127.0.0.1")
PGW_U_PORT = int(os.getenv("PGW_U_PORT", "2154"))
MME_HOST = os.getenv("MME_HOST", "127.0.0.1")
MME_S11_PORT = int(os.getenv("MME_S11_PORT", "2123"))
LOG_LEVEL = os.getenv("LOG_LEVEL", "info")

# ---------------------------------------------------------------------------
# Bearer context
# ---------------------------------------------------------------------------

@dataclass
class BearerContext:
    """One EPS bearer for a UE."""
    imsi: str
    eps_bearer_id: int
    enb_teid: int          # S1-U TEID the eNB uses in uplink GTP-U (SGW S1-U TEID)
    enb_ip: str            # eNB S1-U IP (learned from first UL packet / Modify Bearer)
    enb_port: int          # eNB S1-U UDP port
    enb_dl_teid: int       # eNB downlink GTP-U TEID (from Modify Bearer)
    sgw_s1u_teid: int      # SGW S1-U TEID (DL to eNB)
    sgw_s1u_ip: str        # SGW S1-U IP
    pgw_s5s8_u_teid: int   # PGW's S5/S8-U TEID (UL: SGW -> PGW)
    pgw_s5s8_u_ip: str     # PGW S5/S8-U IP
    s11_teid: int          # S11 TEID to MME
    s5s8_c_teid: int       # S5/S8-C TEID to PGW (SGW-allocated)
    pdn_ipv4: str
    apn: str
    pgw_s5s8_c_teid: int = 0  # PGW's S5/S8-C TEID from Create Session Response
    s5s8_u_teid: int = 0      # SGW's own S5/S8-U TEID (DL: PGW -> SGW)
    qci: int = 9
    idle: bool = False
    created_at: float = field(default_factory=time.monotonic)
    dl_buffer: list = field(default_factory=list)  # buffered DL packets when enb_dl_teid==0 or idle
    dl_buffer_drops: int = 0
    dl_ddn_sent: bool = False  # track whether DDN already sent for current idle period
    dl_ddn_at: float = 0.0  # when the last DDN was sent
    dl_buffer_lock: threading.Lock = field(default_factory=threading.Lock)


@dataclass
class PendingCreateSession:
    """A Create Session Request awaiting PGW response."""
    mme_seq: int          # sequence from MME (echoed back in response to MME)
    pgw_seq: int          # sequence used when forwarding to PGW (echoed back by PGW)
    imsi: str
    mme_addr: Tuple[str, int]
    mme_teid: int
    s5s8_c_teid: int = 0      # SGW's S5/S8-C TEID for this pending create
    s5s8_u_teid: int = 0      # SGW's own S5/S8-U TEID sent to PGW in CSR
    eps_bearer_id: int = 5    # EPS Bearer ID from the MME's request
    qci: int = 9
    created_at: float = field(default_factory=time.monotonic)


# ---------------------------------------------------------------------------
# TEID allocator
# ---------------------------------------------------------------------------

_teid_counter = [SGW_TEID]
_teid_lock = threading.Lock()


def allocate_teid() -> int:
    with _teid_lock:
        _teid_counter[0] = (_teid_counter[0] + 1) & 0xFFFFFFFF
        if _teid_counter[0] == 0:
            _teid_counter[0] = 1
        return _teid_counter[0]


# ---------------------------------------------------------------------------
# Bearer store
# ---------------------------------------------------------------------------

bearers: Dict[str, BearerContext] = {}  # keyed by IMSI
bearers_lock = threading.RLock()

pending_sessions: Dict[int, PendingCreateSession] = {}  # keyed by sequence
pending_lock = threading.RLock()

# ---------------------------------------------------------------------------
# GTPv2-C S11 server (MME <-> SGW-C)
# ---------------------------------------------------------------------------

class S11Server:
    """GTPv2-C server on S11 (port 2123). The SGW is the server here."""

    def __init__(self, host: str, port: int, teid: int,
                 forward_sock: Optional[socket.socket] = None,
                 gtu_forwarder: Optional["GtuForwarder"] = None):
        self.host = host
        self.port = port
        self.teid = teid
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, port))
        self.sock.settimeout(0.2)
        self.forward_sock = forward_sock
        self.gtu_forwarder = gtu_forwarder
        self.running = False
        self.sequence = 0
        self._thread: Optional[threading.Thread] = None

    def start(self) -> None:
        self.running = True
        self._thread = threading.Thread(target=self._listen, daemon=True)
        self._thread.start()
        logger.info("SGW S11 listening on %s:%d", self.host, self.port)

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
            logger.info(
                "SGW S11-C recv %d bytes from %s: %s",
                len(data), addr, data[:48].hex(),
            )
            try:
                message = decode_gtpc_message(data)
            except Gtpv2cError as exc:
                logger.info("SGW S11-C decode failed from %s: %s", addr, exc)
                continue
            logger.info(
                "SGW S11-C decoded type=%d seq=%d teid=%s from %s",
                message.header.msg_type, message.header.sequence,
                message.header.teid, addr,
            )
            try:
                self._handle(message, addr)
            except Exception:
                logger.exception("SGW S11-C _handle failed from %s", addr)

    def next_sequence(self) -> int:
        self.sequence = (self.sequence + 1) & 0xFFFFFF
        return self.sequence

    def _send(self, message: Gtpv2cMessage, addr: Tuple[str, int]) -> None:
        self.sock.sendto(message.encode(), addr)

    def _handle(self, message: Gtpv2cMessage, addr: Tuple[str, int]) -> None:
        msg_type = message.header.msg_type
        seq = message.header.sequence

        if msg_type == MSG_CREATE_SESSION_REQUEST:
            self._handle_create_session(message, addr, seq)
        elif msg_type == MSG_MODIFY_BEARER_REQUEST:
            self._handle_modify_bearer(message, addr, seq)
        elif msg_type == MSG_DELETE_SESSION_REQUEST:
            self._handle_delete_session(message, addr, seq)
        elif msg_type == MSG_RELEASE_ACCESS_BEARERS_REQUEST:
            self._handle_release_access_bearers(message, addr, seq)
        elif msg_type == MSG_ECHO_REQUEST:
            echo = Gtpv2cMessage(
                header=Gtpv2cHeader(
                    version=2, msg_type=MSG_ECHO_RESPONSE,
                    msg_len=0, teid=0, sequence=seq,
                    has_teid=False, has_sequence=True,
                ),
                ies=[],
            )
            self._send(echo, addr)
        else:
            logger.warning("SGW S11: unknown message type %d from %s", msg_type, addr)

    def _handle_create_session(self, message: Gtpv2cMessage,
                               addr: Tuple[str, int], seq: int) -> None:
        imsi_ie_val = find_ie(message, IE_IMSI)
        if imsi_ie_val is None:
            logger.warning("SGW: Create Session Request without IMSI from %s", addr)
            return
        imsi = decode_imsi(imsi_ie_val.data)

        apn_ie_val = find_ie(message, IE_APN)
        apn = apn_ie_val.data.decode("ascii", "replace") if apn_ie_val else "internet"

        pdn_ie_val = find_ie(message, IE_PDN_ADDRESS)
        pdn_ipv4 = None
        if pdn_ie_val is not None and len(pdn_ie_val.data) >= 5:
            # PDN Address IE: octet0 = flags, then IPv4 octets
            pdn_data = pdn_ie_val.data
            pdn_ipv4 = f"{pdn_data[1]}.{pdn_data[2]}.{pdn_data[3]}.{pdn_data[4]}"
        if pdn_ipv4 is None:
            # No PDN address in the request (0.0.0.0 dynamic); pass through
            # to the PGW (step 1.3 item 3) instead of defaulting.
            pdn_ipv4 = "0.0.0.0"

        # Allocate TEIDs
        sgw_s11_teid = allocate_teid()
        sgw_s5s8_c_teid = allocate_teid()
        sgw_s1u_teid = allocate_teid()
        # SGW's own S5/S8-U TEID: the PGW uses this TEID in downlink G-PDUs
        # (TS 29.281 5.1: receiving end allocates the TEID; TS 29.274 7.2.1:
        # S5/S8-U SGW F-TEID, instance 2, is sent in Create Session Request).
        sgw_s5s8_u_teid = allocate_teid()

        # Extract bearer context from MME request (EPS Bearer ID + Bearer QoS)
        bearer_ie = find_ie(message, IE_BEARER_CONTEXT)
        inner_ies = decode_gtpc_ies(bearer_ie.data) if bearer_ie is not None else []
        eps_bearer_id = 5
        qci = 9
        arp = 1
        for ie in inner_ies:
            if ie.type == IE_EPS_BEARER_ID and ie.data:
                eps_bearer_id = ie.data[0]
            if ie.type == IE_BEARER_QOS and len(ie.data) >= 2:
                arp = ie.data[0] & 0x0F
                qci = ie.data[1]

        # Forward to PGW-C via S5/S8-C
        pgw_seq = self.next_sequence()
        forward = create_session_request(
            imsi=imsi, apn=apn, rat_type=6,
            sequence=pgw_seq, pdn_ip=pdn_ipv4,
            bearer_id=eps_bearer_id, qci=qci, arp=arp)
        forward.header.teid = sgw_s5s8_c_teid
        forward.header.has_teid = True
        # Bearer Context with S5/S8-U SGW F-TEID (instance 2) so the PGW knows
        # which TEID to use in downlink G-PDUs toward the SGW.
        forward.ies = [ie for ie in forward.ies if ie.type != IE_BEARER_CONTEXT]
        forward.ies.append(bearer_context_ie([
            eps_bearer_id_ie(eps_bearer_id, instance=0),
            bearer_qos_ie(qci, arp, instance=0),
            fteid_ie(sgw_s5s8_u_teid, SGW_S5S8_U_IP, instance=2),
        ]))

        # Store pending session (awaiting PGW response), keyed by PGW seq
        # so PGW's echo response can be matched back.
        pending = PendingCreateSession(
            mme_seq=seq, pgw_seq=pgw_seq, imsi=imsi,
            mme_addr=addr, mme_teid=message.header.teid or 0,
            s5s8_c_teid=sgw_s5s8_c_teid,
            s5s8_u_teid=sgw_s5s8_u_teid,
            eps_bearer_id=eps_bearer_id, qci=qci)
        with pending_lock:
            pending_sessions[pgw_seq] = pending

        send_sock = self.forward_sock or self.sock
        try:
            send_sock.sendto(forward.encode(), (PGW_C_HOST, PGW_C_PORT))
            logger.info("SGW: Create Session Request forwarded to PGW-C for IMSI %s (pgw_seq=%d)",
                        imsi, pgw_seq)
        except OSError as exc:
            logger.error("SGW: failed to forward Create Session Request to PGW-C: %s", exc)
            with pending_lock:
                pending_sessions.pop(pgw_seq, None)

    def _handle_modify_bearer(self, message: Gtpv2cMessage,
                              addr: Tuple[str, int], seq: int) -> None:
        imsi_ie_val = find_ie(message, IE_IMSI)
        imsi = decode_imsi(imsi_ie_val.data) if imsi_ie_val else "unknown"
        logger.info("SGW: Modify Bearer Request for IMSI %s (seq=%d)", imsi, seq)
        bearer = None
        with bearers_lock:
            bearer = bearers.get(imsi)
        if bearer is not None:
            bearer_ie = find_ie(message, IE_BEARER_CONTEXT)
            if bearer_ie is not None and bearer_ie.data:
                inner = decode_gtpc_ies(bearer_ie.data)
                fteid = next((ie for ie in inner if ie.type == IE_F_TEID), None)
                cause = next((ie for ie in inner if ie.type == IE_CAUSE), None)
                # Release Access Bearers: clear the old eNB TEID and reset DDN
                if cause is not None and len(cause.data) >= 1 and cause.data[0] == 16:
                    bearer.enb_dl_teid = 0
                    bearer.idle = True
                    bearer.dl_ddn_sent = False
                    logger.info("SGW: bearer %s cleared on Release Access Bearers", imsi)
                elif fteid is not None and len(fteid.data) >= 9:
                    new_teid = struct.unpack("!I", fteid.data[1:5])[0]
                    # Clear idle BEFORE flushing so buffered packets are sent
                    bearer.idle = False
                    bearer.enb_dl_teid = new_teid
                    bearer.enb_ip = f"{fteid.data[5]}.{fteid.data[6]}.{fteid.data[7]}.{fteid.data[8]}"
                    bearer.enb_port = SGW_S1U_PORT
                    bearer.dl_ddn_sent = False
                    logger.info("SGW: updated bearer for IMSI %s: eNB DL TEID=%d, IP=%s",
                                imsi, bearer.enb_dl_teid, bearer.enb_ip)
                    # Flush buffered DL packets immediately (not on next DL)
                    if self.gtu_forwarder is not None:
                        self.gtu_forwarder._flush_dl_buffer(bearer)
        response = Gtpv2cMessage(
            header=Gtpv2cHeader(
                version=2, msg_type=MSG_MODIFY_BEARER_RESPONSE,
                msg_len=0, teid=self.teid, sequence=seq,
                has_teid=True, has_sequence=True,
            ),
            ies=[cause_ie(16)],
        )
        self._send(response, addr)

    def _handle_release_access_bearers(self, message: Gtpv2cMessage,
                                       addr: Tuple[str, int], seq: int) -> None:
        imsi_ie_val = find_ie(message, IE_IMSI)
        imsi = decode_imsi(imsi_ie_val.data) if imsi_ie_val else "unknown"
        logger.info("SGW: Release Access Bearers Request for IMSI %s (seq=%d)", imsi, seq)
        bearer = None
        with bearers_lock:
            bearer = bearers.get(imsi)
        if bearer is not None:
            bearer.idle = True
            bearer.enb_dl_teid = 0
            bearer.dl_ddn_sent = False
            logger.info("SGW: bearer %s cleared on Release Access Bearers "
                        "(enb_dl_teid=0, dl_ddn_sent reset)", imsi)
        response = Gtpv2cMessage(
            header=Gtpv2cHeader(
                version=2, msg_type=MSG_RELEASE_ACCESS_BEARERS_RESPONSE,
                msg_len=0, teid=self.teid, sequence=seq,
                has_teid=True, has_sequence=True,
            ),
            ies=[cause_ie(16)],
        )
        self._send(response, addr)

    def _handle_delete_session(self, message: Gtpv2cMessage,
                               addr: Tuple[str, int], seq: int) -> None:
        imsi_ie_val = find_ie(message, IE_IMSI)
        imsi = decode_imsi(imsi_ie_val.data) if imsi_ie_val else "unknown"
        logger.info("SGW: Delete Session Request for IMSI %s (seq=%d)", imsi, seq)
        # Forward Delete Session Request to PGW-C on S5/S8
        try:
            pgw_teid = None
            bearer = None
            with bearers_lock:
                bearer = bearers.get(imsi)
                if bearer is not None:
                    # Use the PGW's S5-C TEID from Create Session Response,
                    # not the SGW-allocated s5s8_c_teid
                    pgw_teid = bearer.pgw_s5s8_c_teid or bearer.s5s8_c_teid
            if pgw_teid is None:
                # No bearer yet: check for a pending Create Session for this
                # IMSI and clean it up (the SGW allocated s5s8_c_teid).
                for pgw_seq, pending in list(pending_sessions.items()):
                    if pending.imsi == imsi:
                        pgw_teid = pending.s5s8_c_teid
                        logger.info("SGW: Delete Session for pending create "
                                    "IMSI %s (pgw_seq=%d)", imsi, pgw_seq)
                        break
            if pgw_teid is not None:
                from s11 import delete_session_request
                # Use SGW-allocated sequence to avoid collision with pending creates
                pgw_seq = allocate_teid()
                pgw_msg = delete_session_request(
                    imsi, pgw_seq, teid=pgw_teid,
                    bearer_ies=[imsi_ie(imsi),
                                bearer_context_ie([cause_ie(16)])])
                self.forward_sock.sendto(pgw_msg.encode(),
                                         (PGW_C_HOST, PGW_C_PORT))
                logger.info("SGW: forwarded Delete Session Request to PGW-C "
                            "for IMSI %s", imsi)
                # Remove any matching pending create
                with pending_lock:
                    for pending_seq, pending in list(pending_sessions.items()):
                        if pending.imsi == imsi:
                            pending_sessions.pop(pending_seq, None)
        except Exception as exc:
            logger.warning("SGW: failed to forward Delete Session to PGW-C "
                           "for IMSI %s: %s", imsi, exc)
        # Clean up local bearer state (all three dicts)
        with bearers_lock:
            bearer = bearers.pop(imsi, None)
            if bearer is not None:
                # Remove from GtuForwarder index dicts (SGW-level TEIDs)
                fwd = globals().get("gtpu_forwarder")
                if fwd is not None:
                    fwd._by_enb_teid.pop(bearer.enb_teid, None)
                    fwd._by_pgw_teid.pop(bearer.s5s8_u_teid, None)
        response = Gtpv2cMessage(
            header=Gtpv2cHeader(
                version=2, msg_type=MSG_DELETE_SESSION_RESPONSE,
                msg_len=0, teid=self.teid, sequence=seq,
                has_teid=True, has_sequence=True,
            ),
            ies=[cause_ie(16)],
        )
        self._send(response, addr)


# ---------------------------------------------------------------------------
# S5/S8-C client (SGW -> PGW-C)
# ---------------------------------------------------------------------------

class S5S8CClient:
    """GTPv2-C client on S5/S8-C (SGW -> PGW-C)."""

    def __init__(self, host: str, port: int, teid: int,
                 bind_host: str = "0.0.0.0", bind_port: int = 0,
                 on_message=None):
        self.host = host
        self.port = port
        self.teid = teid
        self.bind_host = bind_host
        self.bind_port = bind_port
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((bind_host, bind_port))
        self.sock.settimeout(0.2)
        self.running = False
        self.sequence = 0
        self._thread: Optional[threading.Thread] = None
        self._responses: Dict[int, Tuple[Gtpv2cMessage, Tuple[str, int]]] = {}
        self._response_lock = threading.RLock()
        self.on_message = on_message

    def start(self) -> None:
        self.running = True
        self._thread = threading.Thread(target=self._listen, daemon=True)
        self._thread.start()
        logger.info("SGW S5/S8-C client bound to %s:%d -> %s:%d",
                    self.bind_host, self.bind_port, self.host, self.port)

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
            logger.info(
                "SGW S5/S8-C recv %d bytes from %s: %s",
                len(data), addr, data[:48].hex(),
            )
            try:
                message = decode_gtpc_message(data)
            except Gtpv2cError as exc:
                logger.info("SGW S5/S8-C decode failed from %s: %s", addr, exc)
                continue
            logger.info(
                "SGW S5/S8-C decoded type=%d seq=%d teid=%s from %s",
                message.header.msg_type, message.header.sequence,
                message.header.teid, addr,
            )
            seq = message.header.sequence
            with self._response_lock:
                self._responses[seq] = (message, addr)
            if self.on_message is not None:
                try:
                    self.on_message(message, addr)
                except Exception as exc:  # noqa: BLE001
                    logger.error("SGW S5/S8-C on_message callback error: %s", exc)

    def next_sequence(self) -> int:
        self.sequence = (self.sequence + 1) & 0xFFFFFF
        return self.sequence

    def wait_for_response(self, seq: int, timeout: float = 5.0) -> Optional[Tuple[Gtpv2cMessage, Tuple[str, int]]]:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            with self._response_lock:
                if seq in self._responses:
                    return self._responses.pop(seq)
            time.sleep(0.05)
        return None

    def send(self, message: Gtpv2cMessage) -> None:
        self.sock.sendto(message.encode(), (self.host, self.port))


# ---------------------------------------------------------------------------
# GTP-U S1-U and S5/S8-U user plane
# ---------------------------------------------------------------------------

class GtuForwarder:
    """GTP-U forwarder: maps TEIDs and forwards between S1-U and S5/S8-U.

    The forwarder maintains two directions:

        UL: eNB (S1-U)  -> SGW -> PGW (S5/S8-U)
        DL: PGW (S5/S8-U) -> SGW -> eNB (S1-U)

    Each bearer context maps four TEIDs/IPs.
    """

    def __init__(self, s1u_port: int, s5s8_u_port: int,
                 sgw_s1u_ip: str, sgw_s5s8_u_ip: str):
        self.s1u_port = s1u_port
        self.s5s8_u_port = s5s8_u_port
        self.sgw_s1u_ip = sgw_s1u_ip
        self.sgw_s5s8_u_ip = sgw_s5s8_u_ip

        self.s1u_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s1u_sock.bind(("0.0.0.0", s1u_port))
        self.s1u_sock.settimeout(0.2)  # so stop() can end the listener thread

        self.s5s8_u_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.s5s8_u_sock.bind(("0.0.0.0", s5s8_u_port))
        self.s5s8_u_sock.settimeout(0.2)  # so stop() can end the listener thread

        self.running = False
        self._thread_s1u: Optional[threading.Thread] = None
        self._thread_s5s8u: Optional[threading.Thread] = None

        # TEID -> BearerContext (S1-U direction: eNB TEID)
        self._by_enb_teid: Dict[int, BearerContext] = {}
        # TEID -> BearerContext (S5/S8-U direction: PGW TEID)
        self._by_pgw_teid: Dict[int, BearerContext] = {}
        self._forward_lock = threading.RLock()

        self.stats = {
            "uplink_packets": 0,
            "downlink_packets": 0,
            "uplink_bytes": 0,
            "downlink_bytes": 0,
            "unknown_teid": 0,
        }

    def start(self) -> None:
        self.running = True
        self._thread_s1u = threading.Thread(target=self._listen_s1u, daemon=True)
        self._thread_s5s8u = threading.Thread(target=self._listen_s5s8u, daemon=True)
        self._thread_s1u.start()
        self._thread_s5s8u.start()
        logger.info("SGW GTP-U: S1-U on %d, S5/S8-U on %d", self.s1u_port, self.s5s8_u_port)

    def stop(self) -> None:
        self.running = False
        for t in (self._thread_s1u, self._thread_s5s8u):
            if t is not None:
                t.join(timeout=2.0)
        self.s1u_sock.close()
        self.s5s8_u_sock.close()

    def register_bearer(self, bearer: BearerContext) -> None:
        with self._forward_lock:
            self._by_enb_teid[bearer.enb_teid] = bearer
            self._by_pgw_teid[bearer.s5s8_u_teid] = bearer
        logger.info("SGW: bearer registered for IMSI %s: eNB-TEID=%d, SGW-S5/U-TEID=%d, PGW-TEID=%d",
                    bearer.imsi, bearer.enb_teid, bearer.s5s8_u_teid, bearer.pgw_s5s8_u_teid)

    def remove_bearer(self, imsi: str) -> None:
        with bearers_lock:
            bearer = bearers.pop(imsi, None)
        if bearer is not None:
            with self._forward_lock:
                self._by_enb_teid.pop(bearer.enb_teid, None)
                self._by_pgw_teid.pop(bearer.s5s8_u_teid, None)
            logger.info("SGW: bearer removed for IMSI %s", imsi)
        else:
            # Bearer not in module store; still clean up forwarder indexes
            # if a caller passes a bearer via a different path.
            pass

    def _listen_s1u(self) -> None:
        """Listen on S1-U: UL packets from eNB."""
        while self.running:
            try:
                data, addr = self.s1u_sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            self._forward_ul(data, addr)

    def _listen_s5s8u(self) -> None:
        """Listen on S5/S8-U: DL packets from PGW."""
        while self.running:
            try:
                data, addr = self.s5s8_u_sock.recvfrom(65535)
            except socket.timeout:
                continue
            except OSError:
                break
            self._forward_dl(data, addr)

    def _forward_ul(self, packet: bytes, src_addr: Tuple[str, int]) -> None:
        """Forward UL packet from eNB to PGW as GTP-U G-PDU with PGW's TEID."""
        if len(packet) < 8:
            return
        teid = struct.unpack("!I", packet[4:8])[0]
        with self._forward_lock:
            bearer = self._by_enb_teid.get(teid)
        if bearer is None:
            self.stats["unknown_teid"] += 1
            return
        # Store eNB address from first UL packet seen on this bearer
        if bearer.enb_ip == "0.0.0.0":
            bearer.enb_ip = src_addr[0]
            bearer.enb_port = src_addr[1]
        # Strip GTP-U header (8 octets), get inner IP packet
        if packet[1] != 255:                 # not a G-PDU (echo, error ind.)
            return
        offset = 8
        if packet[0] & 0x07:                 # S, PN or E flag set
            offset = 12
            next_type = packet[11] if packet[0] & 0x04 else 0
            while next_type and offset < len(packet) and packet[offset]:
                offset += packet[offset] * 4
                next_type = packet[offset - 1]
        inner = packet[offset:]
        # Encapsulate as GTP-U G-PDU with PGW's S5/S8-U TEID (TS 29.281 5.1:
        # receiving end PGW allocated the TEID; TS 29.274 7.2.2: PGW F-TEID
        # in Create Session Response). PGW looks up bearer by this TEID.
        gtpu = struct.pack("!BBH", 0x30, 255, len(inner))
        gtpu += struct.pack("!I", bearer.pgw_s5s8_u_teid)
        self.s5s8_u_sock.sendto(gtpu + inner,
                                (bearer.pgw_s5s8_u_ip, PGW_U_PORT))
        self.stats["uplink_packets"] += 1
        self.stats["uplink_bytes"] += len(inner)

    def _flush_dl_buffer(self, bearer: BearerContext) -> None:
        """Flush buffered DL packets in order after eNB TEID is set.
        Must be called with bearer.idle == False."""
        now = time.monotonic()
        with bearer.dl_buffer_lock:
            # Expire old buffered packets
            bearer.dl_buffer = [(p, t) for p, t in bearer.dl_buffer if now - t < 10.0]
            to_flush = list(bearer.dl_buffer)
            bearer.dl_buffer.clear()
        for pkt, _ in to_flush:
            inner = pkt[8:]
            gtpu_header = struct.pack("!BBH", 0x30, 255, len(inner))
            gtpu_header += struct.pack("!I", bearer.enb_dl_teid)
            self.s1u_sock.sendto(gtpu_header + inner,
                                 (bearer.enb_ip, bearer.enb_port or SGW_S1U_PORT))
            self.stats["downlink_packets"] += 1
            self.stats["downlink_bytes"] += len(inner)

    def _forward_dl(self, packet: bytes, src_addr: Tuple[str, int]) -> None:
        """Forward DL packet from PGW to eNB."""
        if len(packet) < 8:
            return
        # DL packets from PGW carry the SGW's S5/S8-U TEID in the GTP-U header
        # (TS 29.281 5.1: SGW, as receiving end, allocated the TEID).
        teid = struct.unpack("!I", packet[4:8])[0]
        with self._forward_lock:
            bearer = self._by_pgw_teid.get(teid)
        if bearer is None:
            self.stats["unknown_teid"] += 1
            return
        now = time.monotonic()
        # If enb_dl_teid == 0 or bearer is idle, buffer the packet
        if bearer.enb_dl_teid == 0 or bearer.idle:
            # One DDN per idle period, repeated if no Modify Bearer follows
            if bearer.idle and (not bearer.dl_ddn_sent
                                or now - bearer.dl_ddn_at > 5.0):
                logger.info("SGW: DL data for idle UE %s, sending DDN", bearer.imsi)
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    msg = Gtpv2cMessage(
                        header=Gtpv2cHeader(
                            version=2, msg_type=MSG_DOWNLINK_DATA_NOTIFICATION,
                            msg_len=0, teid=bearer.s11_teid, sequence=0,
                            has_teid=True, has_sequence=True,
                        ),
                        ies=[imsi_ie(bearer.imsi)],
                    )
                    sock.sendto(msg.encode(), (MME_HOST, MME_S11_PORT))
                    sock.close()
                except Exception as exc:
                    logger.warning("SGW: DDN send failed for %s: %s", bearer.imsi, exc)
                bearer.dl_ddn_sent = True
                bearer.dl_ddn_at = now
            # Buffer the packet (max 32, drop oldest) with dl_buffer_lock
            with bearer.dl_buffer_lock:
                # Expire old buffered packets
                bearer.dl_buffer = [(p, t) for p, t in bearer.dl_buffer
                                    if now - t < 10.0]
                if len(bearer.dl_buffer) >= 32:
                    bearer.dl_buffer.pop(0)
                    bearer.dl_buffer_drops += 1
                bearer.dl_buffer.append((packet, now))
            self.stats["downlink_buffered"] = self.stats.get("downlink_buffered", 0) + 1
            return
        # Flush buffered packets first (in order, no overtaking)
        with bearer.dl_buffer_lock:
            to_flush = list(bearer.dl_buffer)
            bearer.dl_buffer.clear()
        for pkt, _ in to_flush:
            inner = pkt[8:]
            gtpu_header = struct.pack("!BBH", 0x30, 255, len(inner))
            gtpu_header += struct.pack("!I", bearer.enb_dl_teid)
            self.s1u_sock.sendto(gtpu_header + inner, (bearer.enb_ip, bearer.enb_port or SGW_S1U_PORT))
            self.stats["downlink_packets"] += 1
            self.stats["downlink_bytes"] += len(inner)
        # Now forward the current packet
        inner = packet[8:]
        gtpu_header = struct.pack("!BBH", 0x30, 255, len(inner))
        gtpu_header += struct.pack("!I", bearer.enb_dl_teid)
        self.s1u_sock.sendto(gtpu_header + inner, (bearer.enb_ip, bearer.enb_port or SGW_S1U_PORT))
        self.stats["downlink_packets"] += 1
        self.stats["downlink_bytes"] += len(inner)


# ---------------------------------------------------------------------------
# Global instances
# ---------------------------------------------------------------------------

s11_server: Optional[S11Server] = None
s5s8_c_client: Optional[S5S8CClient] = None
gtpu_forwarder: Optional[GtuForwarder] = None


def _handle_pgw_create_session_response(
        message: Gtpv2cMessage, addr: Tuple[str, int]) -> None:
    """Handle Create Session Response from PGW-C (S5/S8-C)."""
    seq = message.header.sequence
    msg_type = message.header.msg_type
    # Dispatch by message type: Delete Session Response is logged as unknown
    # and must not consume a pending Create Session entry.
    if msg_type != MSG_CREATE_SESSION_RESPONSE:
        logger.warning("SGW: S5-C response type=%d for seq=%d (not Create Session)",
                      msg_type, seq)
        return
    with pending_lock:
        pending = pending_sessions.pop(seq, None)
    if pending is None:
        logger.warning("SGW: Create Session Response for unknown seq=%d", seq)
        return

    imsi = pending.imsi
    mme_addr = pending.mme_addr
    mme_teid = pending.mme_teid

    # Extract PGW F-TEID and PDN address from the Bearer Context (TS 29.274).
    # The top-level F-TEID is the sender's S5/S8-C F-TEID, not the PGW S5/S8-U.
    bearer_ie = find_ie(message, IE_BEARER_CONTEXT)
    inner_ies = decode_gtpc_ies(bearer_ie.data) if bearer_ie is not None else []
    pgw_fteid = next((ie for ie in inner_ies if ie.type == IE_F_TEID and ie.instance == 2), None)
    # Top-level F-TEID = PGW's S5/S8-C TEID (Delete Session endpoint)
    pgw_top_fteid = find_ie(message, IE_F_TEID)
    pgw_s5s8_c_teid = (struct.unpack("!I", pgw_top_fteid.data[1:5])[0]
                       if pgw_top_fteid and len(pgw_top_fteid.data) >= 5 else 0)
    if pgw_fteid is None:
        pgw_fteid = find_ie(message, IE_F_TEID)
    pdn_ie_val = next((ie for ie in inner_ies if ie.type == IE_PDN_ADDRESS), None)
    if pdn_ie_val is None:
        pdn_ie_val = find_ie(message, IE_PDN_ADDRESS)

    cause_ie_val = find_ie(message, IE_CAUSE)
    cause_val = cause_ie_val.data[0] if cause_ie_val else 0

    if cause_val != 16:
        logger.error("SGW: PGW Create Session Response cause=%d for IMSI %s",
                     cause_val, imsi)
        # Send failure back to MME
        response = Gtpv2cMessage(
            header=Gtpv2cHeader(
                version=2, msg_type=MSG_CREATE_SESSION_RESPONSE,
                msg_len=0, teid=mme_teid, sequence=pending.mme_seq,
                has_teid=True, has_sequence=True,
            ),
            ies=[cause_ie(cause_val)],
        )
        s11_server._send(response, mme_addr) if s11_server else None
        return

    pgw_s5s8_u_teid = struct.unpack("!I", pgw_fteid.data[1:5])[0] if pgw_fteid else allocate_teid()
    pgw_s5s8_u_ip = PGW_U_HOST
    pdn_ipv4 = "0.0.0.0"
    if pdn_ie_val:
        # PDN address IE: octet0 = flags, then IPv4 octets
        pdn_data = pdn_ie_val.data
        if len(pdn_data) >= 5:
            pdn_ipv4 = f"{pdn_data[1]}.{pdn_data[2]}.{pdn_data[3]}.{pdn_data[4]}"
    # step 1.3 item 3: no address from the PGW means the attach cannot
    # proceed; reject instead of inventing 10.60.0.2.
    if pdn_ipv4 == "0.0.0.0":
        logger.error("SGW: PGW Create Session Response for IMSI %s had no PDN "
                     "address; failing the session", imsi)
        response = Gtpv2cMessage(
            header=Gtpv2cHeader(
                version=2, msg_type=MSG_CREATE_SESSION_RESPONSE,
                msg_len=0, teid=mme_teid, sequence=pending.mme_seq,
                has_teid=True, has_sequence=True,
            ),
            ies=[cause_ie(84)],
        )
        s11_server._send(response, mme_addr) if s11_server else None
        return

    apn_ie_val = find_ie(message, IE_APN)
    apn = apn_ie_val.data.decode("ascii", "replace") if apn_ie_val else "internet"

    # Allocate SGW TEIDs
    sgw_s11_teid = allocate_teid()
    sgw_s5s8_c_teid = allocate_teid()
    sgw_s1u_teid = allocate_teid()

    # Create bearer context
    bearer = BearerContext(
        imsi=imsi,
        eps_bearer_id=pending.eps_bearer_id,
        qci=pending.qci,
        enb_teid=sgw_s1u_teid,  # eNB sends uplink GTP-U to the SGW S1-U TEID
        enb_ip="0.0.0.0",
        enb_port=0,
        enb_dl_teid=0,  # set by S11 Modify Bearer (eNB downlink endpoint)
        sgw_s1u_teid=sgw_s1u_teid,
        sgw_s1u_ip=SGW_S1U_IP,  # SGW S1-U IP
        pgw_s5s8_u_teid=pgw_s5s8_u_teid,
        pgw_s5s8_u_ip=pgw_s5s8_u_ip,
        s11_teid=mme_teid,
        s5s8_c_teid=sgw_s5s8_c_teid,
        pgw_s5s8_c_teid=pgw_s5s8_c_teid,
        s5s8_u_teid=pending.s5s8_u_teid,
        pdn_ipv4=pdn_ipv4,
        apn=apn,
    )
    with bearers_lock:
        bearers[imsi] = bearer
    gtpu_forwarder.register_bearer(bearer)

    # Send Create Session Response to MME (S11)
    response = Gtpv2cMessage(
        header=Gtpv2cHeader(
            version=2, msg_type=MSG_CREATE_SESSION_RESPONSE,
            msg_len=0, teid=sgw_s11_teid, sequence=pending.mme_seq,
            has_teid=True, has_sequence=True,
        ),
        ies=[
            cause_ie(16),
            fteid_ie(sgw_s11_teid, "172.30.0.2"),
            pdn_address_ie(pdn_ipv4),
            bearer_context_ie([
                eps_bearer_id_ie(pending.eps_bearer_id, instance=0),
                cause_ie(16, instance=0),
                # SGW S1-U F-TEID: tells the MME where the eNB sends uplink
                # user-plane packets (TS 29.274, bearer context).
                fteid_ie(sgw_s1u_teid, SGW_S1U_IP, instance=0),
            ]),
        ],
    )
    s11_server._send(response, mme_addr) if s11_server else None
    logger.info("SGW: Create Session Response sent to MME for IMSI %s, "
                "PDN IP=%s, S1-U TEID=%d", imsi, pdn_ipv4, sgw_s1u_teid)


# ---------------------------------------------------------------------------
# FastAPI app
# ---------------------------------------------------------------------------

from fastapi import FastAPI  # noqa: E402
from pydantic import BaseModel  # noqa: E402


class BearerStatus(BaseModel):
    imsi: str
    eps_bearer_id: int
    pdn_ipv4: str
    apn: str
    s11_teid: int
    sgw_s1u_teid: int
    pgw_s5s8_u_teid: int
    qci: int


app = FastAPI(title="Hamiltel SGW", version="1.0.0")


@app.get("/health")
def health():
    return {
        "status": "ok",
        "service": "sgw",
        "version": "1.0.0",
        "interfaces": {
            "s11": f"{HOST}:{SGW_S11_PORT}",
            "s1u": f"{HOST}:{SGW_S1U_PORT}",
            "s5s8_c": f"{HOST}:{SGW_S5S8_C_PORT}",
            "s5s8_u": f"{HOST}:{SGW_S5S8_U_PORT}",
        },
        "peers": {
            "pgw_c": f"{PGW_C_HOST}:{PGW_C_PORT}",
            "pgw_u": f"{PGW_U_HOST}:{PGW_U_PORT}",
            "mme": f"{MME_HOST}:{MME_S11_PORT}",
        },
        "bearers": len(bearers),
        "stats": gtpu_forwarder.stats if gtpu_forwarder else {},
    }


@app.get("/bearers")
def list_bearers():
    with bearers_lock:
        return {
            "count": len(bearers),
            "bearers": [
                BearerStatus(
                    imsi=b.imsi,
                    eps_bearer_id=b.eps_bearer_id,
                    pdn_ipv4=b.pdn_ipv4,
                    apn=b.apn,
                    s11_teid=b.s11_teid,
                    sgw_s1u_teid=b.sgw_s1u_teid,
                    pgw_s5s8_u_teid=b.pgw_s5s8_u_teid,
                    qci=b.qci,
                ).model_dump()
                for b in bearers.values()
            ],
        }


@app.get("/scope")
def scope():
    return {
        "implemented": [
            "S11: Create/Modify/Delete Session Request/Response (GTPv2-C server)",
            "S5/S8-C: Create Session Request forwarding to PGW-C",
            "S1-U: GTP-U uplink forwarding from eNB to PGW",
            "S5/S8-U: GTP-U downlink forwarding from PGW to eNB",
            "TEID mapping: eNB TEID <-> SGW TEID <-> PGW TEID",
            "Bearer context store with IP/APN/QoS",
        ],
        "not_implemented": [
            "S11 bearer modification",
            "Downlink data notification (DDN)",
            "Paging initiation",
            "Inter-SGW handover",
            "SRVCC",
        ],
    }


def main():
    import uvicorn
    uvicorn.run(app, host=HOST, port=8076,
                log_level=os.getenv("LOG_LEVEL", "info").lower())


def start_planes() -> None:
    """Create and start S5/S8-C, GTP-U and S11, wired to each other."""
    global s5s8_c_client, s11_server, gtpu_forwarder
    s5s8_c_client = S5S8CClient(
        host=PGW_C_HOST, port=PGW_C_PORT, teid=SGW_TEID,
        bind_port=SGW_S5S8_C_PORT,
        on_message=_handle_pgw_create_session_response)
    s5s8_c_client.start()

    # Before S11: Modify Bearer flushes buffered packets through it.
    gtpu_forwarder = GtuForwarder(
        s1u_port=SGW_S1U_PORT,
        s5s8_u_port=SGW_S5S8_U_PORT,
        sgw_s1u_ip=SGW_S1U_IP,
        sgw_s5s8_u_ip=SGW_S5S8_U_IP,
    )
    gtpu_forwarder.start()

    s11_server = S11Server(host=HOST, port=SGW_S11_PORT, teid=SGW_TEID,
                           forward_sock=s5s8_c_client.sock,
                           gtu_forwarder=gtpu_forwarder)
    s11_server.start()


if __name__ == "__main__":
    start_planes()
    main()
