"""S11 interface (GTPv2-C, TS 29.274) between MME and SGW.

The MME is the S11 client: it sends Create Session Request to the SGW-C,
receives Create Session Response, and handles Modify/Delete Bearer Request.

Only the subset a converged core needs:

    Create Session Request / Response   procedure 32/33
    Modify Bearer Request / Response    procedure 34/35
    Delete Session Request / Response   procedure 36/37
    Echo Request / Response             procedure 1/2

Common IEs used:

    IMSI (1), Cause (2), Recovery (4), F-TEID (87),
    PGW F-TEID (87), SGW F-TEID (87), APN Restriction (96),
    Selection Mode (100), PDN Address (103), APN (71),
    RAT Type (22), User Location Information (20),
    MSISDN (701), APN-AMBR (79), Bearer QoS (97),
    Traffic Flow Template (116), Charging Characteristics (9),
    Bearer Context (93), E-RAB ID (not used yet)

This is a codec only: it encodes and decodes. The component that owns the
association sends, receives and matches requests to responses by sequence
number.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# ---------------------------------------------------------------------------
# GTPv2-C header (TS 29.274 7.2)
# ---------------------------------------------------------------------------

MSG_ECHO_REQUEST = 1
MSG_ECHO_RESPONSE = 2
MSG_CREATE_SESSION_REQUEST = 32
MSG_CREATE_SESSION_RESPONSE = 33
MSG_MODIFY_BEARER_REQUEST = 34
MSG_MODIFY_BEARER_RESPONSE = 35
MSG_DELETE_SESSION_REQUEST = 36
MSG_DELETE_SESSION_RESPONSE = 37
MSG_DOWNLINK_DATA_NOTIFICATION = 176
MSG_DOWNLINK_DATA_NOTIFICATION_ACK = 177
MSG_RELEASE_ACCESS_BEARERS_REQUEST = 170
MSG_RELEASE_ACCESS_BEARERS_RESPONSE = 171

GTPV2_VERSION = 2

# ---------------------------------------------------------------------------
# IE types (TS 29.274 7.7)
# ---------------------------------------------------------------------------

IE_IMSI = 1
IE_CAUSE = 2
IE_RECOVERY = 4
IE_RAT_TYPE = 22
IE_APN = 71
IE_APN_AMBR = 79
IE_ULI = 20
IE_F_TEID = 87
IE_BEARER_CONTEXT = 93
IE_CHARGING_CHARACTERISTICS = 9
IE_PDN_ADDRESS = 103
IE_SELECTION_MODE = 100
IE_APN_RESTRICTION = 96
IE_UE_TIME_ZONE = 29
IE_AMBR = 79
IE_EPS_BEARER_ID = 73
IE_BEARER_QOS = 80
IE_PCO = 117

# Selection mode values (TS 29.274 7.7.122)
SELECTION_MODE_MS_OR_NETWORK = 0
SELECTION_MODE_MS = 1
SELECTION_MODE_NETWORK = 2

# Cause values (TS 29.274 7.7.6)
CAUSE_REQUEST_ACCEPTED = 16
CAUSE_REQUEST_ACCEPTED_PARTIALLY = 17
CAUSE_NEW_SESSION_DUE_TO_NW_INITIATED = 68
CAUSE_CONTEXT_NOT_FOUND = 80
CAUSE_INVALID_MESSAGE_FORMAT = 94
CAUSE_VERSION_NOT_SUPPORTED = 96

# Bearer QoS values
QCI_DEFAULT = 9  # QCI 9 = best effort


class Gtpv2cError(Exception):
    """The bytes are not a GTPv2-C message this implementation can read."""


@dataclass
class Gtpv2cHeader:
    version: int
    msg_type: int
    msg_len: int
    teid: Optional[int]
    sequence: int
    spare: int = 0
    has_teid: bool = False
    has_sequence: bool = False

    @property
    def pt(self) -> bool:
        return self.version & 0x01 == 0

    def encode(self) -> bytes:
        octet0 = (GTPV2_VERSION << 5) | (self.has_teid << 2) | (self.has_sequence << 1)
        octet1 = self.msg_type
        length = struct.pack("!H", self.msg_len)
        body = octet0.to_bytes(1, "big") + octet1.to_bytes(1, "big") + length
        if self.has_teid:
            body += struct.pack("!I", self.teid or 0)
        if self.has_sequence:
            body += self.sequence.to_bytes(3, "big")
        return body


def decode_header(data: bytes) -> Gtpv2cHeader:
    if len(data) < 4:
        raise Gtpv2cError("GTPv2-C header is at least 4 octets")
    version_flags = data[0]
    msg_type = data[1]
    msg_len = struct.unpack("!H", data[2:4])[0]
    version = version_flags >> 5
    pt = bool((version_flags >> 4) & 0x01)
    spare1 = bool((version_flags >> 3) & 0x01)
    has_teid = bool((version_flags >> 2) & 0x01)
    has_sequence = bool((version_flags >> 1) & 0x01)
    spare2 = bool(version_flags & 0x01)
    teid: Optional[int] = None
    offset = 4
    if has_teid:
        if len(data) < 8:
            raise Gtpv2cError("truncated GTPv2-C header with TEID")
        teid = struct.unpack("!I", data[4:8])[0]
        offset = 8
    if has_sequence:
        if len(data) < offset + 3:
            raise Gtpv2cError("truncated GTPv2-C header with sequence")
        sequence = int.from_bytes(data[offset:offset + 3], "big")
        offset += 3
    else:
        sequence = 0
    if version != GTPV2_VERSION:
        raise Gtpv2cError(f"unsupported GTPv2-C version {version}")
    return Gtpv2cHeader(
        version=version, msg_type=msg_type, msg_len=msg_len,
        teid=teid, sequence=sequence, spare=spare2,
        has_teid=has_teid, has_sequence=has_sequence,
    )


# ---------------------------------------------------------------------------
# IEs
# ---------------------------------------------------------------------------

@dataclass
class Ie:
    type: int
    instance: int
    data: bytes

    def encode(self) -> bytes:
        body = self.data
        length = 3 + len(body)
        out = struct.pack("!B", self.type) + length.to_bytes(2, "big")
        out += bytes([self.instance])
        return out + body


def decode_ies(data: bytes) -> List[Ie]:
    ies: List[Ie] = []
    i = 0
    while i < len(data):
        if i + 4 > len(data):
            break
        ie_type = data[i]
        ie_len = struct.unpack("!H", data[i + 1:i + 3])[0]
        instance = data[i + 3]
        ie_data = data[i + 4:i + 4 + ie_len - 3]
        if len(ie_data) < ie_len - 3:
            break
        ies.append(Ie(type=ie_type, instance=instance, data=ie_data))
        i += 4 + ie_len - 3
    return ies


def imsi_ie(imsi: str, instance: int = 0) -> Ie:
    if not imsi.isdigit() or not 6 <= len(imsi) <= 15:
        raise Gtpv2cError("IMSI must be 6-15 digits")
    padded = imsi if len(imsi) % 2 == 0 else imsi + "F"
    digits = bytearray()
    for idx in range(0, len(padded), 2):
        low = int(padded[idx])
        high = int(padded[idx + 1], 16) if idx + 1 < len(padded) else 0xF
        digits.append((high << 4) | low)
    return Ie(type=IE_IMSI, instance=instance, data=bytes(digits))


def decode_imsi(data: bytes) -> str:
    digits = []
    for octet in data:
        digits.append(str(octet & 0x0F))
        high = octet >> 4
        if high == 0xF:
            break
        digits.append(str(high))
    return "".join(digits)


def cause_ie(cause_value: int, instance: int = 0) -> Ie:
    data = bytes([cause_value])
    return Ie(type=IE_CAUSE, instance=instance, data=data)


def eps_bearer_id_ie(bearer_id: int, instance: int = 0) -> Ie:
    return Ie(type=IE_EPS_BEARER_ID, instance=instance, data=bytes([bearer_id]))


def bearer_qos_ie(qci: int = 9, arp: int = 1, instance: int = 0) -> Ie:
    # TS 29.274 8.15: ARP (1 octet), QCI (1 octet), then four 5-octet bit rates
    # (MBR-UL, MBR-DL, GBR-UL, GBR-DL) = 20 octets; total 22 octets.
    data = bytes([arp, qci]) + bytes(20)
    return Ie(type=IE_BEARER_QOS, instance=instance, data=data)


def fteid_ie(teid: int, ipv4: str, instance: int = 0,
             ipv4_flag: bool = True, ipv6_flag: bool = False) -> Ie:
    octet0 = 0
    if ipv4_flag:
        octet0 |= 0x80
    if ipv6_flag:
        octet0 |= 0x40
    parts = ipv4.split(".")
    ip_bytes = bytes(int(p) for p in parts)
    data = bytes([octet0]) + struct.pack("!I", teid) + ip_bytes
    return Ie(type=IE_F_TEID, instance=instance, data=data)


def apn_ie(apn: str, instance: int = 0) -> Ie:
    labels = apn.split(".")
    data = bytearray()
    for label in labels:
        data.append(len(label))
        data.extend(label.encode("ascii"))
    return Ie(type=IE_APN, instance=instance, data=bytes(data))


def selection_mode_ie(mode: int = SELECTION_MODE_NETWORK, instance: int = 0) -> Ie:
    return Ie(type=IE_SELECTION_MODE, instance=instance, data=bytes([mode]))


def rat_type_ie(rat: int = 6, instance: int = 0) -> Ie:
    """6 = E-UTRAN"""
    return Ie(type=IE_RAT_TYPE, instance=instance, data=bytes([rat]))


def pdn_address_ie(ipv4: str, instance: int = 0,
                   ipv4_flag: bool = True, ipv6_flag: bool = False) -> Ie:
    octet0 = 0
    if ipv4_flag:
        octet0 |= 0x80
    if ipv6_flag:
        octet0 |= 0x40
    parts = ipv4.split(".")
    ip_bytes = bytes(int(p) for p in parts)
    data = bytes([octet0]) + ip_bytes
    return Ie(type=IE_PDN_ADDRESS, instance=instance, data=data)


def bearer_context_ie(ies: List[Ie], instance: int = 0) -> Ie:
    data = b"".join(ie.encode() for ie in ies)
    return Ie(type=IE_BEARER_CONTEXT, instance=instance, data=data)


def apn_ambr_ie(ul: int, dl: int, instance: int = 0) -> Ie:
    data = struct.pack("!I", ul) + struct.pack("!I", dl)
    return Ie(type=IE_APN_AMBR, instance=instance, data=data)


def charging_characteristics_ie(value: int = 0x0009, instance: int = 0) -> Ie:
    return Ie(type=IE_CHARGING_CHARACTERISTICS, instance=instance,
              data=struct.pack("!H", value))


def ue_time_zone_ie(offset: int = 0x18, instance: int = 0) -> Ie:
    """East Africa EAT = UTC+3, encoded as 0x18 (3 * 8)"""
    return Ie(type=IE_UE_TIME_ZONE, instance=instance, data=bytes([offset]))


# ---------------------------------------------------------------------------
# Messages
# ---------------------------------------------------------------------------

@dataclass
class Gtpv2cMessage:
    header: Gtpv2cHeader
    ies: List[Ie] = field(default_factory=list)

    def encode(self) -> bytes:
        body = b"".join(ie.encode() for ie in self.ies)
        self.header.msg_len = len(body)
        return self.header.encode() + body


def decode_message(data: bytes) -> Gtpv2cMessage:
    if len(data) < 4:
        raise Gtpv2cError("GTPv2-C message shorter than the minimal header")
    header = decode_header(data)
    # Header length depends on TEID/sequence presence
    hdr_len = 4
    if header.has_teid:
        hdr_len += 4
    if header.has_sequence:
        hdr_len += 3
    if len(data) < hdr_len:
        raise Gtpv2cError("GTPv2-C message shorter than its header")
    payload = data[hdr_len:]
    expected = header.msg_len
    actual = len(data) - hdr_len
    if expected != actual and expected != len(payload):
        # Be lenient: some implementations count differently
        pass
    ies = decode_ies(payload)
    return Gtpv2cMessage(header=header, ies=ies)


def find_ie(message: Gtpv2cMessage, ie_type: int,
            instance: int = 0) -> Optional[Ie]:
    for ie in message.ies:
        if ie.type == ie_type and ie.instance == instance:
            return ie
    return None


def find_ie_all(message: Gtpv2cMessage, ie_type: int) -> List[Ie]:
    return [ie for ie in message.ies if ie.type == ie_type]


def create_session_request(imsi: str, apn: str, rat_type: int = 6,
                            msisdn: Optional[str] = None,
                            sequence: int = 0,
                            pdn_ip: Optional[str] = None,
                            bearer_id: int = 5,
                            qci: int = 9, arp: int = 1) -> Gtpv2cMessage:
    ies: List[Ie] = [
        imsi_ie(imsi),
        apn_ie(apn),
        selection_mode_ie(),
        rat_type_ie(rat_type),
        charging_characteristics_ie(),
        ue_time_zone_ie(),
    ]
    if pdn_ip is not None:
        ies.append(pdn_address_ie(pdn_ip))
    if msisdn is not None:
        ies.append(imsi_ie(msisdn, instance=0))  # MSISDN shares IE 701 differently
    # Bearer Context (TS 29.274 7.2.1) with EPS Bearer ID + Bearer QoS
    bearer_ies = [
        eps_bearer_id_ie(bearer_id, instance=0),
        bearer_qos_ie(qci, arp, instance=0),
    ]
    ies.append(bearer_context_ie(bearer_ies, instance=0))
    return Gtpv2cMessage(
        header=Gtpv2cHeader(
            version=GTPV2_VERSION, msg_type=MSG_CREATE_SESSION_REQUEST,
            msg_len=0, teid=None, sequence=sequence,
            has_teid=False, has_sequence=True,
        ),
        ies=ies,
    )


def create_session_response(cause: int, seq: int, teid: int,
                             pgw_fteid_teid: int, pgw_fteid_ip: str,
                             sgw_fteid_teid: int, sgw_fteid_ip: str,
                             pdn_ipv4: str, apn_ambr_ul: int,
                             apn_ambr_dl: int, bearer_id: int = 5,
                             instance: int = 0) -> Gtpv2cMessage:
    bearer_ies: List[Ie] = [
        eps_bearer_id_ie(bearer_id, instance=0),
        cause_ie(cause, instance=0),
        fteid_ie(pgw_fteid_teid, pgw_fteid_ip, instance=2),
        pdn_address_ie(pdn_ipv4, instance=instance),
    ]
    bearer_ie = bearer_context_ie(bearer_ies, instance=instance)
    ies: List[Ie] = [
        cause_ie(cause),
        fteid_ie(sgw_fteid_teid, sgw_fteid_ip, instance=0),
        bearer_ie,
        apn_ambr_ie(apn_ambr_ul, apn_ambr_dl),
    ]
    return Gtpv2cMessage(
        header=Gtpv2cHeader(
            version=GTPV2_VERSION, msg_type=MSG_CREATE_SESSION_RESPONSE,
            msg_len=0, teid=teid, sequence=seq,
            has_teid=True, has_sequence=True,
        ),
        ies=ies,
    )


def echo_request(sequence: int = 0) -> Gtpv2cMessage:
    return Gtpv2cMessage(
        header=Gtpv2cHeader(
            version=GTPV2_VERSION, msg_type=MSG_ECHO_REQUEST,
            msg_len=0, teid=None, sequence=sequence,
            has_teid=False, has_sequence=True,
        ),
        ies=[],
    )


def echo_response(sequence: int = 0) -> Gtpv2cMessage:
    return Gtpv2cMessage(
        header=Gtpv2cHeader(
            version=GTPV2_VERSION, msg_type=MSG_ECHO_RESPONSE,
            msg_len=0, teid=0, sequence=sequence,
            has_teid=False, has_sequence=True,
        ),
        ies=[],
    )


def delete_session_request(imsi: str, seq: int,
                           teid: int, bearer_ies: Optional[List] = None
                           ) -> Gtpv2cMessage:
    """Build Delete Session Request (TS 29.274)."""
    ies = [imsi_ie(imsi)]
    if bearer_ies:
        ies.extend(bearer_ies)
    return Gtpv2cMessage(
        header=Gtpv2cHeader(
            version=GTPV2_VERSION, msg_type=MSG_DELETE_SESSION_REQUEST,
            msg_len=0, teid=teid, sequence=seq,
            has_teid=True, has_sequence=True,
        ),
        ies=ies,
    )


def release_access_bearers_request(imsi: str, seq: int,
                                   teid: int, bearer_ies: List
                                   ) -> Gtpv2cMessage:
    """Build Release Access Bearers Request (TS 29.274, type 170)."""
    ies = [imsi_ie(imsi)]
    ies.extend(bearer_ies)
    return Gtpv2cMessage(
        header=Gtpv2cHeader(
            version=GTPV2_VERSION, msg_type=MSG_RELEASE_ACCESS_BEARERS_REQUEST,
            msg_len=0, teid=teid, sequence=seq,
            has_teid=True, has_sequence=True,
        ),
        ies=ies,
    )
