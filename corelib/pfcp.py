"""PFCP v1 message framing and information-element helpers (3GPP TS 29.244)."""

from __future__ import annotations

import ipaddress
import struct
from typing import Any, Dict, List, Optional

PFCP_VERSION = 1
PFCP_HEADER_MIN_LENGTH = 8
PFCP_HEADER_SEID_LENGTH = 16


class PFCPError(ValueError):
    pass


def encode_header(msg_type: int, sequence: int, payload_length: int, seid: Optional[int] = None) -> bytes:
    if not 0 <= msg_type <= 0xFF:
        raise PFCPError("PFCP message type must fit in one octet")
    if not 0 <= sequence <= 0xFFFFFF:
        raise PFCPError("PFCP sequence number must fit in three octets")
    if payload_length < 0:
        raise PFCPError("PFCP payload length cannot be negative")
    if seid is not None and not 0 <= seid <= 0xFFFFFFFFFFFFFFFF:
        raise PFCPError("PFCP SEID must fit in eight octets")

    has_seid = seid is not None
    header_length = PFCP_HEADER_SEID_LENGTH if has_seid else PFCP_HEADER_MIN_LENGTH
    message_length = header_length - 4 + payload_length
    if message_length > 0xFFFF:
        raise PFCPError("PFCP message exceeds the 16-bit length field")

    flags = (PFCP_VERSION << 5) | int(has_seid)
    header = struct.pack("!BBH", flags, msg_type, message_length)
    if has_seid:
        header += struct.pack("!Q", seid)
    return header + sequence.to_bytes(3, "big") + b"\x00"


def decode_header(message: bytes) -> Dict[str, Any]:
    if len(message) < PFCP_HEADER_MIN_LENGTH:
        raise PFCPError("PFCP message is shorter than the minimum header")

    flags, msg_type, message_length = struct.unpack("!BBH", message[:4])
    version = flags >> 5
    if version != PFCP_VERSION:
        raise PFCPError(f"unsupported PFCP version {version}")

    has_seid = bool(flags & 0x01)
    header_length = PFCP_HEADER_SEID_LENGTH if has_seid else PFCP_HEADER_MIN_LENGTH
    if len(message) < header_length:
        raise PFCPError("PFCP message is shorter than its indicated header")
    if message_length != len(message) - 4:
        raise PFCPError("PFCP message length does not match the datagram")

    sequence_offset = 12 if has_seid else 4
    return {
        "message_type": msg_type,
        "seid": int.from_bytes(message[4:12], "big") if has_seid else None,
        "sequence": int.from_bytes(message[sequence_offset:sequence_offset + 3], "big"),
        "header_length": header_length,
    }


def encode_ie(ie_type: int, data: bytes, instance: int = 0) -> bytes:
    if not 0 <= ie_type <= 0xFFFF:
        raise PFCPError("PFCP IE type must fit in two octets")
    if len(data) > 0xFFFF:
        raise PFCPError("PFCP IE data exceeds the 16-bit length field")
    if not 0 <= instance <= 0x0F:
        raise PFCPError("PFCP IE instance must fit in four bits")
    return struct.pack("!HHB", ie_type, len(data), instance) + data


def decode_ies(payload: bytes) -> List[Dict[str, Any]]:
    result = []
    offset = 0
    while offset < len(payload):
        if len(payload) - offset < 5:
            raise PFCPError("truncated PFCP IE header")
        ie_type, ie_length, instance = struct.unpack("!HHB", payload[offset:offset + 5])
        offset += 5
        end = offset + ie_length
        if end > len(payload):
            raise PFCPError("PFCP IE length exceeds the remaining payload")
        result.append({
            "type": ie_type,
            "instance": instance & 0x0F,
            "data": payload[offset:end],
        })
        offset = end
    return result


def encode_node_id_fqdn(fqdn: str) -> bytes:
    if fqdn.endswith("."):
        fqdn = fqdn[:-1]
    labels = fqdn.split(".")
    if not labels or any(not label for label in labels):
        raise PFCPError("Node ID FQDN must contain non-empty DNS labels")
    encoded_labels = []
    for label in labels:
        try:
            encoded = label.encode("ascii")
        except UnicodeEncodeError as exc:
            raise PFCPError("Node ID FQDN labels must be ASCII") from exc
        if len(encoded) > 63:
            raise PFCPError("Node ID FQDN label exceeds 63 octets")
        encoded_labels.append(bytes((len(encoded),)) + encoded)
    value = b"\x02" + b"".join(encoded_labels)
    if len(value) > 255:
        raise PFCPError("Node ID FQDN exceeds the PFCP IE length limit")
    return value


def encode_network_instance(instance: str) -> bytes:
    labels = instance.split(".")
    if not labels or any(not label for label in labels):
        raise PFCPError("Network Instance must contain non-empty APN labels")
    result = bytearray()
    for label in labels:
        try:
            encoded = label.encode("ascii")
        except UnicodeEncodeError as exc:
            raise PFCPError("Network Instance labels must be ASCII") from exc
        if len(encoded) > 63:
            raise PFCPError("Network Instance label exceeds 63 octets")
        result.append(len(encoded))
        result.extend(encoded)
    if len(result) > 255:
        raise PFCPError("Network Instance exceeds the PFCP IE length limit")
    return bytes(result)


def encode_f_seid(seid: int, ipv4_address: str) -> bytes:
    if not 0 <= seid <= 0xFFFFFFFFFFFFFFFF:
        raise PFCPError("PFCP SEID must fit in eight octets")
    try:
        address = ipaddress.IPv4Address(ipv4_address).packed
    except ipaddress.AddressValueError as exc:
        raise PFCPError("F-SEID requires a valid IPv4 address") from exc
    return b"\x02" + struct.pack("!Q", seid) + address


def decode_f_seid(data: bytes) -> int:
    if len(data) < 9:
        raise PFCPError("F-SEID is shorter than its flags and SEID fields")
    flags = data[0]
    if flags & 0xFC or not flags & 0x03:
        raise PFCPError("F-SEID has invalid address-presence flags")
    expected_length = 9 + (16 if flags & 0x01 else 0) + (4 if flags & 0x02 else 0)
    if len(data) != expected_length:
        raise PFCPError("F-SEID length does not match its address-presence flags")
    return int.from_bytes(data[1:9], "big")


def has_accepted_cause(payload: bytes) -> bool:
    return any(ie["type"] == 19 and ie["data"] == b"\x01" for ie in decode_ies(payload))
