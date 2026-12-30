"""5GMM NAS decoding for the initial UE Registration Request and AKA exchange."""

from __future__ import annotations

import ipaddress
import logging
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

logger = logging.getLogger("nas5g")


REGISTRATION_REQUEST = 0x41  # 65  TS 24.501 §9.4.1.1
REGISTRATION_ACCEPT = 0x42   # 66  TS 24.501 §9.4.1.6
REGISTRATION_COMPLETE = 0x43 # 67  TS 24.501 §9.4.1.7
DEREGISTRATION_REQUEST = 0x45 # 69  TS 24.501 §8.2.12 (UE originating)
DEREGISTRATION_ACCEPT = 0x46  # 70  TS 24.501 §8.2.13 (UE originating)
IDENTITY_REQUEST = 0x5B      # 91  TS 24.501 §8.2.21
IDENTITY_RESPONSE = 0x5C     # 92  TS 24.501 §8.2.22
AUTHENTICATION_REQUEST = 0x56 # 86  TS 24.501 §9.4.1.2
AUTHENTICATION_RESPONSE = 0x57 # 87  TS 24.501 §9.4.1.3
AUTHENTICATION_REJECT = 0x58 # 88  TS 24.501 §9.4.1.4
AUTHENTICATION_FAILURE = 0x59 # 89  TS 24.501 §9.4.1.5
SECURITY_MODE_COMMAND = 0x5D # 93  TS 24.501 §9.4.3.1
SECURITY_MODE_COMPLETE = 0x5E # 94  TS 24.501 §9.4.3.2
SECURITY_MODE_REJECT = 0x5F  # 95  TS 24.501 §9.4.3.3
SERVICE_REQUEST = 0x4C       # 76  TS 24.501 §8.2.16.1
SERVICE_ACCEPT = 0x4E        # 78  TS 24.501 §8.2.16.2
SERVICE_REJECT = 0x4D        # 77  TS 24.501 §8.2.16.3
FIVEGMM_STATUS = 0x64        # 100 TS 24.501 §9.4.1.13
UL_NAS_TRANSPORT = 0x67      # 103 TS 24.501 §8.4.1
DL_NAS_TRANSPORT = 0x68      # 104 TS 24.501 §8.4.2
PAYLOAD_CONTAINER_N1_SM = 0x1  # TS 24.501 §9.11.4.12, payload container type
FIVE_GMM_EPD = 0x7E           # 126
FIVE_GSM_EPD = 0x2E           # 46, 5GS session management (TS 24.007 §11.2.3.1A)
PDU_SESSION_ESTABLISHMENT_REQUEST = 0xC1  # 193 TS 24.501 §8.2.1
PDU_SESSION_ESTABLISHMENT_ACCEPT = 0xC2   # 194 TS 24.501 §8.2.2
PDU_SESSION_ESTABLISHMENT_REJECT = 0xC3   # 195 TS 24.501 §8.2.3
PDU_SESSION_RELEASE_REQUEST = 0xD1        # 209 TS 24.501 §8.3.12
PDU_SESSION_RELEASE_REJECT = 0xD2         # 210 TS 24.501 §8.3.13
PDU_SESSION_RELEASE_COMMAND = 0xD3        # 211 TS 24.501 §8.3.14
PDU_SESSION_RELEASE_COMPLETE = 0xD4       # 212 TS 24.501 §8.3.15
SECURITY_HEADER_PLAIN = 0
MAX_NAS_PDU_LENGTH = 65535

# Information Element Identifiers (TS 24.501 §9.9.3.x)
IEI_RES_STAR = 0x2D          # RES* in Authentication Response
IEI_AUTH_FAILURE_PARAM = 0x30 # AUTS in Authentication Failure
IEI_5GS_MOBILE_IDENTITY = 0x77 # 5GS mobile identity
IEI_RAND = 0x21              # RAND in Authentication Request
IEI_AUTN = 0x20              # AUTN in Authentication Request
IEI_5GS_REG_TYPE = 0x20      # 5GS registration type
IEI_UE_SECURITY_CAPABILITY = 0x2E  # UE security capability
IEI_PDU_ADDRESS = 0x29             # PDU address (5GSM)
IEI_SNSSAI = 0x22                  # S-NSSAI (5GSM)

# 5GSM PDU session types (TS 24.501 §9.11.4.7) and SSC modes (§9.11.4.16)
PDU_SESSION_TYPE_IPV4 = 1
SSC_MODE_1 = 1

# Security header types (TS 24.501 §9.3): octet 2 = spare half octet
# (high nibble) followed by the security header type (low nibble).
SECURITY_HEADER_INTEGRITY = 1
SECURITY_HEADER_INTEGRITY_CIPHERED = 2
SECURITY_HEADER_INTEGRITY_NEW_CONTEXT = 3
SECURITY_HEADER_INTEGRITY_CIPHERED_NEW_CONTEXT = 4

# Selected NAS security algorithms octet (TS 24.501 §9.11.3.34):
# high nibble = ciphering algorithm, low nibble = integrity algorithm.
ALG_NEA0_NIA0 = 0x00
ALG_NEA1_NIA1 = 0x11
ALG_NEA2_NIA2 = 0x22
ALG_NEA3_NIA3 = 0x33

logger = logging.getLogger("nas5g")


class Nas5gError(ValueError):
    """The bytes are not a supported 5GMM NAS PDU."""


MESSAGE_TYPE_NAMES = {
    REGISTRATION_REQUEST: "REGISTRATION REQUEST",
    REGISTRATION_ACCEPT: "REGISTRATION ACCEPT",
    REGISTRATION_COMPLETE: "REGISTRATION COMPLETE",
    DEREGISTRATION_REQUEST: "DEREGISTRATION REQUEST",
    DEREGISTRATION_ACCEPT: "DEREGISTRATION ACCEPT",
    IDENTITY_REQUEST: "IDENTITY REQUEST",
    IDENTITY_RESPONSE: "IDENTITY RESPONSE",
    AUTHENTICATION_REQUEST: "AUTHENTICATION REQUEST",
    AUTHENTICATION_RESPONSE: "AUTHENTICATION RESPONSE",
    AUTHENTICATION_REJECT: "AUTHENTICATION REJECT",
    AUTHENTICATION_FAILURE: "AUTHENTICATION FAILURE",
    SECURITY_MODE_COMMAND: "SECURITY MODE COMMAND",
    SECURITY_MODE_COMPLETE: "SECURITY MODE COMPLETE",
    SECURITY_MODE_REJECT: "SECURITY MODE REJECT",
    SERVICE_REQUEST: "SERVICE REQUEST",
    SERVICE_ACCEPT: "SERVICE ACCEPT",
    SERVICE_REJECT: "SERVICE REJECT",
    FIVEGMM_STATUS: "5GMM STATUS",
    UL_NAS_TRANSPORT: "UL NAS TRANSPORT",
    DL_NAS_TRANSPORT: "DL NAS TRANSPORT",
    PDU_SESSION_ESTABLISHMENT_REQUEST: "PDU SESSION ESTABLISHMENT REQUEST",
    PDU_SESSION_ESTABLISHMENT_ACCEPT: "PDU SESSION ESTABLISHMENT ACCEPT",
    PDU_SESSION_ESTABLISHMENT_REJECT: "PDU SESSION ESTABLISHMENT REJECT",
}


def message_type_name(msg_type: int) -> str:
    """Return a human-readable name for a 5GMM message type octet."""
    return MESSAGE_TYPE_NAMES.get(msg_type, f"unknown (0x{msg_type:02x})")


def security_header_type(data: bytes) -> int:
    """Security header type from octet 2 (low nibble; TS 24.501 §9.3)."""
    if len(data) < 2:
        raise Nas5gError("NAS PDU too short for a security header")
    return data[1] & 0x0F


def _encode_plmn(mcc: str, mnc: str) -> bytes:
    """Encode MCC/MNC as a 3-octet PLMN identity (TS 24.501 §9.11.2.5)."""
    if not (isinstance(mcc, str) and len(mcc) == 3 and mcc.isdigit()):
        raise Nas5gError(f"invalid MCC: {mcc!r}")
    if not (isinstance(mnc, str) and len(mnc) in (2, 3) and mnc.isdigit()):
        raise Nas5gError(f"invalid MNC: {mnc!r}")
    mnc3 = int(mnc[2]) if len(mnc) == 3 else 0xF
    return bytes((
        (int(mcc[1]) << 4) | int(mcc[0]),
        (mnc3 << 4) | int(mcc[2]),
        (int(mnc[1]) << 4) | int(mnc[0]),
    ))


@dataclass(frozen=True)
class RegistrationRequest:
    nas_ksi: int
    registration_type: int
    identity_type: int
    mobile_identity: Dict[str, Any]
    supi_or_suci: str
    ue_security_capabilities: bytes = b""


@dataclass(frozen=True)
class ServiceRequest:
    """5GMM Service Request (TS 24.501 §9.4.2.2), decoded after NAS unwrapping.

    nas_ksi: NAS key set identifier carried in the message (TSC + KSI).
    s_tmsi: Seven-octet 5G-S-TMSI mobile-identity value.
    """
    nas_ksi: int
    s_tmsi: bytes


@dataclass(frozen=True)
class AuthenticationFailure:
    cause: int
    auts: Optional[bytes]


@dataclass(frozen=True)
class RegistrationAccept:
    guti: bytes


def _bcd_digits(data: bytes, *, allow_filler: bool) -> str:
    nibbles = [nibble for octet in data for nibble in (octet & 0x0F, octet >> 4)]
    digits = []
    for index, nibble in enumerate(nibbles):
        if nibble == 0xF and allow_filler and all(rest == 0xF for rest in nibbles[index:]):
            return "".join(digits)
        if nibble > 9:
            raise Nas5gError("mobile identity contains a non-decimal BCD digit")
        digits.append(str(nibble))
    return "".join(digits)


def _decode_plmn(plmn: bytes) -> tuple[str, str]:
    if not isinstance(plmn, bytes) or len(plmn) != 3:
        raise Nas5gError("SUCI PLMN identity must contain three octets")
    digits = (
        plmn[0] & 0x0F,
        plmn[0] >> 4,
        plmn[1] & 0x0F,
        plmn[2] & 0x0F,
        plmn[2] >> 4,
        plmn[1] >> 4,
    )
    if any(digit > 9 for digit in digits[:5]) or digits[5] not in (*range(10), 0xF):
        raise Nas5gError("SUCI contains an invalid PLMN identity")
    mcc = "".join(str(digit) for digit in digits[:3])
    mnc_digits = digits[3:5] if digits[5] == 0xF else digits[3:6]
    return mcc, "".join(str(digit) for digit in mnc_digits)


def _supi_or_suci(mobile_identity: Dict[str, Any]) -> str:
    if mobile_identity.get("Fmt") != 0:
        raise Nas5gError("only the IMSI-format SUCI is supported")
    value = mobile_identity.get("Value")
    if not isinstance(value, dict):
        raise Nas5gError("SUCI is missing its value fields")

    mcc, mnc = _decode_plmn(value.get("PLMN"))
    routing_indicator = _bcd_digits(value.get("RoutingInd", b""), allow_filler=True)
    if not 1 <= len(routing_indicator) <= 4:
        raise Nas5gError("SUCI routing indicator must contain one to four digits")

    try:
        protection_scheme = value["ProtSchemeID"]
        public_key_id = value["HNPKID"]
        scheme_output = value["Output"]
    except KeyError as exc:
        raise Nas5gError(f"SUCI is missing {exc.args[0]}") from exc
    if not isinstance(scheme_output, bytes) or not scheme_output:
        raise Nas5gError("SUCI scheme output is empty or malformed")

    if protection_scheme == 0:
        output = _bcd_digits(scheme_output, allow_filler=True)
        if not output:
            raise Nas5gError("null-scheme SUCI has no MSIN digits")
    elif protection_scheme in (1, 2):
        output = scheme_output.hex().upper()
    else:
        raise Nas5gError(f"unsupported SUCI protection scheme {protection_scheme}")

    return (
        f"suci-0-{mcc}-{mnc}-{routing_indicator}-{protection_scheme}-"
        f"{public_key_id}-{output}"
    )


def parse_registration_request(data: bytes) -> RegistrationRequest:
    """Decode a plain 5GMM Registration Request without pycrate (TS 24.501 §8.2.6.1).

    Layout after the 3-octet header (EPD, security header, message type):
    one octet packing ngKSI (bits 8-5: TSC + NAS KSI) and the 5GS
    registration type (bit 4 = follow-on-request, bits 3-1 = value),
    then the mandatory 5GS mobile identity IE in LV-E format -- a
    2-octet length followed by the value, with no IEI octet (IEI 0x77
    is only used by the optional Additional GUTI IE). Example:
    ``7e 00 41 79 00 0d 01 ...`` = plain, Registration Request,
    ngKSI 7 / initial registration, mobile identity length 13.
    """
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise Nas5gError("a 5GMM NAS PDU is non-empty bytes")
    if len(data) > MAX_NAS_PDU_LENGTH:
        raise Nas5gError(f"a 5GMM NAS PDU is limited to {MAX_NAS_PDU_LENGTH} octets")
    if len(data) < 6:
        raise Nas5gError("Registration Request too short for header")

    # Validate header: EPD=0x7E, SecHdr=plain(0), Type=0x41
    if data[0] != FIVE_GMM_EPD:
        logger.warning("5GMM NAS PDU raw bytes: %s", data.hex())
        raise Nas5gError("expected 5GMM Extended Protocol Discriminator")
    if (security_header_type(data) == SECURITY_HEADER_INTEGRITY
            and len(data) > 7 and data[7] == FIVE_GMM_EPD):
        # A UE that still holds a security context protects the integrity of
        # its initial message without ciphering it (TS 24.501 §4.4.6). The
        # MAC is not checked: the AMF authenticates the UE again anyway.
        data = bytes(data[7:])
    if security_header_type(data) != SECURITY_HEADER_PLAIN:
        logger.warning("5GMM NAS PDU raw bytes: %s", data.hex())
        raise Nas5gError("expected a plain 5GMM NAS PDU")
    if data[2] != REGISTRATION_REQUEST:
        logger.warning(
            "5GMM NAS PDU raw bytes: %s, expected REGISTRATION REQUEST, got %s",
            data.hex(),
            message_type_name(data[2]),
        )
        raise Nas5gError("expected a plain 5GMM Registration Request")

    # Octet 4 packs two half-octet fields (TS 24.501 §9.11.3.32 / §9.11.3.7):
    # bits 8-5 = TSC + ngKSI, bit 4 = follow-on request, bits 3-1 = reg. type.
    nas_ksi = (data[3] >> 4) & 0x07
    registration_type = data[3] & 0x07

    # Mandatory 5GS mobile identity (LV-E): 2-octet length, then value.
    # Tolerate a single-octet LV length from non-conformant senders when
    # the LV-E length cannot fit the remaining PDU.
    lv_e_length = (data[4] << 8) | data[5]
    if 1 <= lv_e_length <= len(data) - 6:
        value_start = 6
        value_end = value_start + lv_e_length
    elif 1 <= data[4] <= len(data) - 5:
        value_start = 5
        value_end = value_start + data[4]
    else:
        logger.warning("Registration Request raw bytes: %s", data.hex())
        raise Nas5gError("Registration Request missing 5GS mobile identity IE")

    mobile_identity = _parse_5gs_mobile_identity(bytes(data[value_start:value_end]))

    identity_type = mobile_identity.get("Type", 0)

    # UE security capability IE (0x2E, TLV) follows the mobile identity;
    # it is replayed verbatim in the Security Mode Command. Walk the
    # trailing IEs, skipping type-1 TV IEs (0xC-/0xB-/0x9- half-octet
    # IEIs, single octet) which carry no length octet.
    ue_security_capabilities = b""
    idx = value_end
    while idx + 1 < len(data):
        iei = data[idx]
        if iei >> 4 in (0xC, 0xB, 0x9) and iei not in (
                0x10, 0x2E, 0x2F, 0x52, 0x17, 0x40, 0x50, 0x2B, 0x25):
            idx += 1
            continue
        ie_len = data[idx + 1]
        ie_end = idx + 2 + ie_len
        if ie_end > len(data):
            break
        if iei == IEI_UE_SECURITY_CAPABILITY:
            ue_security_capabilities = bytes(data[idx + 2:ie_end])
            break
        idx = ie_end

    return RegistrationRequest(
        nas_ksi=nas_ksi,
        registration_type=registration_type,
        identity_type=identity_type,
        mobile_identity=mobile_identity,
        # Empty for a temporary identity (5G-GUTI, 5G-S-TMSI): the AMF then
        # asks for the SUCI with an Identity Request.
        supi_or_suci=_supi_or_suci(mobile_identity) if identity_type == 1 else "",
        ue_security_capabilities=ue_security_capabilities,
    )


def parse_service_request(data: bytes) -> ServiceRequest:
    """Decode a plain (security-unwrapped) 5GMM Service Request (TS 24.501 §9.4.2.2).

    Header: EPD (octet 1), Security header type (octet 2), Message type
    0x4C (octet 3). Octet 4 packs ngKSI. The request type is not encoded
    there; the 5G-S-TMSI follows as an LV IE.
    """
    if len(data) < 12:
        raise Nas5gError("Service Request too short for header")
    if data[0] != FIVE_GMM_EPD:
        raise Nas5gError("expected 5GMM Extended Protocol Discriminator")
    if data[2] != SERVICE_REQUEST:
        raise Nas5gError(
            f"expected Service Request, got {message_type_name(data[2])}"
        )
    nas_ksi = (data[3] >> 4) & 0x07
    if data[4:6] != b"\x00\x07":
        raise Nas5gError("Service Request has an invalid 5G-S-TMSI length")
    if data[6] & 0x07 != 0x04:
        raise Nas5gError("Service Request identity is not a 5G-S-TMSI")
    if data[13] != 0x71 or len(data) < 16:
        raise Nas5gError("Service Request is missing NAS message container")
    container_len = int.from_bytes(data[14:16], "big")
    if container_len < 7 or len(data) != 16 + container_len:
        raise Nas5gError("Service Request NAS message container has an invalid length")
    return ServiceRequest(
        nas_ksi=nas_ksi, s_tmsi=bytes(data[6:13])
    )


def parse_initial_service_request(data: bytes) -> Tuple[bytes, bytes]:
    """Return the 5G-S-TMSI identity and NAS message container value.

    For a standards-conformant protected initial message, the container value
    is ciphertext for the complete initial NAS message; it is deciphered with
    the COUNT from the integrity-protected enclosing NAS message. The AMF also
    supports older peers that put a separately protected NAS PDU in the value.
    """
    request = parse_service_request(data)
    identity = request.s_tmsi
    container = bytes(data[16:])
    if len(identity) != 7 or len(container) < 5:
        raise Nas5gError("Service Request identity or protected container is truncated")
    return identity, container


def service_accept() -> bytes:
    """Plain (inner) 5GMM Service Accept (TS 24.501 §9.4.2.3)."""
    return bytes((FIVE_GMM_EPD, SECURITY_HEADER_PLAIN, SERVICE_ACCEPT))


def service_reject(cause: int) -> bytes:
    """Plain (inner) 5GMM Service Reject (TS 24.501 §9.4.2.4)."""
    return bytes((FIVE_GMM_EPD, SECURITY_HEADER_PLAIN, SERVICE_REJECT, cause & 0xFF))


def _parse_5gs_mobile_identity(value: bytes) -> Dict[str, Any]:
    """Parse 5GS mobile identity IE value (TS 24.501 §9.11.3.4).

    Octet 1: bit 8 spare/odd-even, bits 7-5 SUPI format (0 = IMSI),
    bit 4 spare, bits 3-1 type of identity (1 = SUCI, 2 = 5G-GUTI).
    For a SUCI (Fig. 9.11.3.4.3): octets 2-4 PLMN, octets 5-6 routing
    indicator (BCD), octet 7 protection scheme (bits 4-1), octet 8
    home network public key ID, octets 9-n scheme output (BCD MSIN
    for the null scheme).
    """
    if not value or len(value) < 1:
        raise Nas5gError("5GS mobile identity IE value is empty")

    type_of_identity = value[0] & 0x07
    supi_format = (value[0] >> 4) & 0x07

    mobile_identity: Dict[str, Any] = {
        "Fmt": supi_format,
        "Type": type_of_identity,
        "Value": {
            "ProtSchemeID": 0,
            "HNPKID": 0,
            "Output": b"",
            "PLMN": b"",
            "RoutingInd": b"",
        },
    }

    if len(value) >= 4:
        mobile_identity["Value"]["PLMN"] = value[1:4]

    if type_of_identity == 1 and supi_format == 0 and len(value) >= 9:
        mobile_identity["Value"]["RoutingInd"] = value[4:6]
        scheme_octet = value[6]
        # Spec: scheme is bits 4-1; tolerate encoders that place a
        # non-zero scheme only in the high nibble.
        mobile_identity["Value"]["ProtSchemeID"] = (
            scheme_octet & 0x0F or (scheme_octet >> 4)
        )
        kid_octet = value[7]
        # UERANSIM/free5GC carry the key ID as a whole octet (0 for the
        # null scheme); the spec reserves the low nibble as spare. The
        # whole octet matches the lab peer and is 0 for null-scheme SUCI.
        mobile_identity["Value"]["HNPKID"] = kid_octet
        mobile_identity["Value"]["Output"] = value[8:]

    return mobile_identity


def authentication_request(rand: bytes, autn: bytes, *, nas_ksi: int = 0) -> bytes:
    """Build a plain 5GMM Authentication Request (TS 24.501 §8.2.1).

    Body: ngKSI octet (TSC=0 native, KSI in low nibble), ABBA LV
    (length 2, zero), RAND IE (0x21, TV -- IEI then 16 octets, no
    length octet), AUTN IE (0x20, TLV, length 16).
    """
    if len(rand) != 16 or len(autn) != 16:
        raise Nas5gError("5G-AKA RAND and AUTN must each contain 16 octets")
    if not 0 <= nas_ksi <= 7:
        raise Nas5gError("NAS key set identifier must be in 0..7")

    header = bytes([FIVE_GMM_EPD, SECURITY_HEADER_PLAIN, AUTHENTICATION_REQUEST])
    ngksi_ie = bytes([nas_ksi & 0x07])
    abba_ie = bytes([2, 0x00, 0x00])
    rand_ie = bytes([IEI_RAND]) + rand
    autn_ie = bytes([IEI_AUTN, 16]) + autn

    return header + ngksi_ie + abba_ie + rand_ie + autn_ie


def registration_accept(
    guti: bytes,
    *,
    mcc: str = "001",
    mnc: str = "010",
    tac: int = 1,
    sst: int = 1,
    sd: bytes = b"\x01\x02\x03",
) -> bytes:
    """Build a plain 5GMM Registration Accept (TS 24.501 §8.2.7).

    The caller wraps the result with :func:`protect_downlink` once NAS
    security is active. ``guti`` is the 11-octet 5GS mobile identity
    value (0xF2 type octet, PLMN, AMF region, packed set/pointer,
    5-TMSI). IEs: 5GS registration result (LV, 3GPP access allowed),
    5G-GUTI (TLV-E 0x77), TAI list (TLV 0x54, one TAI, 3-octet TAC),
    Allowed NSSAI (TLV 0x15, one S-NSSAI with SD).
    """
    if len(guti) != 11:
        raise Nas5gError("5G-GUTI mobile identity value must contain 11 octets")
    if not 0 <= tac <= 0xFFFFFF:
        raise Nas5gError("TAC must fit in three octets")
    if not 0 <= sst <= 0xFF or len(sd) != 3:
        raise Nas5gError("S-NSSAI must be SST (1 octet) plus SD (3 octets) in this encoder")

    header = bytes([FIVE_GMM_EPD, SECURITY_HEADER_PLAIN, REGISTRATION_ACCEPT])
    reg_result_ie = bytes([0x01, 0x01])
    guti_ie = bytes([IEI_5GS_MOBILE_IDENTITY, 0x00, len(guti)]) + guti

    tai_list_value = bytes([0x00]) + _encode_plmn(mcc, mnc) + tac.to_bytes(3, "big")
    tai_list_ie = bytes([0x54, len(tai_list_value)]) + tai_list_value

    nssai_value = bytes([0x04, sst]) + sd
    allowed_nssai_ie = bytes([0x15, len(nssai_value)]) + nssai_value

    return header + reg_result_ie + guti_ie + tai_list_ie + allowed_nssai_ie


def parse_registration_complete(data: bytes) -> None:
    """Parse a 5GMM Registration Complete (TS 24.501 §9.4.1.7).

    Returns None on success; raises Nas5gError on invalid input.
    """
    if len(data) < 3:
        raise Nas5gError("5GMM NAS PDU too short for a 3-octet header")
    if data[0] != FIVE_GMM_EPD:
        raise Nas5gError("expected 5GMM Extended Protocol Discriminator")
    if data[2] != REGISTRATION_COMPLETE:
        raise Nas5gError(
            f"expected Registration Complete, got {message_type_name(data[2])}"
        )


def deregistration_is_switch_off(body: bytes) -> bool:
    """Read the switch-off bit of a UE-originating Deregistration Request.

    ``body`` is what :func:`parse_nas_pdu` returns: the octets after the
    message type. The de-registration type is the low half of the first
    octet and bit 4 is "switch off" (TS 24.501 §9.11.3.20).
    """
    if not body:
        raise Nas5gError("Deregistration Request has no de-registration type")
    return bool(body[0] & 0x08)


def deregistration_accept() -> bytes:
    """Plain 5GMM Deregistration Accept (UE originating), TS 24.501 §8.2.13."""
    return bytes([FIVE_GMM_EPD, SECURITY_HEADER_PLAIN, DEREGISTRATION_ACCEPT])


def identity_request() -> bytes:
    """Plain Identity Request asking for the SUCI (TS 24.501 §8.2.21)."""
    return bytes([FIVE_GMM_EPD, SECURITY_HEADER_PLAIN, IDENTITY_REQUEST, 0x01])


def parse_identity_response(body: bytes) -> Tuple[Dict[str, Any], str]:
    """Return (mobile identity, SUCI string) from an Identity Response body.

    ``body`` is the octets after the message type: the 5GS mobile identity
    in LV-E format (TS 24.501 §8.2.22).
    """
    if len(body) < 3:
        raise Nas5gError("Identity Response is too short")
    length = (body[0] << 8) | body[1]
    if not 1 <= length <= len(body) - 2:
        raise Nas5gError("Identity Response mobile identity length is invalid")
    identity = _parse_5gs_mobile_identity(bytes(body[2:2 + length]))
    if identity.get("Type") != 1:
        raise Nas5gError("Identity Response does not carry a SUCI")
    return identity, _supi_or_suci(identity)


def _validate_header(data: bytes, expected_type: int) -> None:
    if len(data) < 3:
        raise Nas5gError("5GMM NAS PDU too short for a 3-octet header")
    if data[0] != FIVE_GMM_EPD:
        logger.warning("5GMM NAS PDU raw bytes: %s", data.hex())
        raise Nas5gError("expected 5GMM Extended Protocol Discriminator")
    if security_header_type(data) != SECURITY_HEADER_PLAIN:
        logger.warning("5GMM NAS PDU raw bytes: %s", data.hex())
        raise Nas5gError("expected a plain 5GMM NAS PDU")
    if data[2] != expected_type:
        logger.warning(
            "5GMM NAS PDU raw bytes: %s, expected %s, got %s",
            data.hex(),
            message_type_name(expected_type),
            message_type_name(data[2]),
        )
        raise Nas5gError(
            "expected %s (0x%02x), got %s (0x%02x)"
            % (
                message_type_name(expected_type),
                expected_type,
                message_type_name(data[2]),
                data[2],
            )
        )


def _walk_ies(data: bytes, start: int):
    """Yield (iei, length, value) TLV triples from `start` until the PDU ends."""
    idx = start
    while idx + 1 <= len(data):
        iei = data[idx]
        if idx + 2 > len(data):
            break
        length = data[idx + 1]
        end = idx + 2 + length
        if end > len(data):
            break
        yield (iei, length, data[idx + 2:end])
        idx = end


def parse_authentication_response(data: bytes) -> bytes:
    """Parse a plain 5GMM Authentication Response and return RES* (16 octets).

    RES* is carried in IE 0x2D (TS 24.501 §9.4.1.3). The IEs are walked; no
    fixed offset is assumed.
    """
    _validate_header(data, AUTHENTICATION_RESPONSE)

    res_star: Optional[bytes] = None
    for iei, length, value in _walk_ies(data, 3):
        if iei == IEI_RES_STAR and length == 16:
            res_star = value
            break

    if res_star is None:
        logger.warning("Authentication Response raw bytes: %s", data.hex())
        raise Nas5gError("Authentication Response RES* (IEI 0x2D, 16 octets) not found")
    return res_star


def parse_authentication_failure(data: bytes) -> AuthenticationFailure:
    """Parse a plain 5GMM Authentication Failure and return (cause, AUTS).

    The cause octet is at offset 3. When the cause is #21 (synch failure), an
    optional IE 0x30 (Authentication Failure Parameter, 14 octets) carries AUTS.
    """
    _validate_header(data, AUTHENTICATION_FAILURE)
    if len(data) < 4:
        raise Nas5gError("Authentication Failure missing its cause octet")
    cause = data[3]

    auts: Optional[bytes] = None
    if cause == 21:
        for iei, length, value in _walk_ies(data, 4):
            if iei == IEI_AUTH_FAILURE_PARAM and length == 14:
                auts = value
                break

    return AuthenticationFailure(cause=cause, auts=auts)


def security_mode_command(
    ngksi: int = 0,
    replayed_ue_security_capabilities: bytes = b"\xf0\xf0",
    algorithms: int = ALG_NEA2_NIA2,
) -> bytes:
    """Build a plain 5GMM Security Mode Command (TS 24.501 §8.2.25).

    Inner plain message, wrapped by the caller with
    :func:`protect_downlink` using the new security context
    (SHT=3, count 0). Body: selected NAS security algorithms octet
    (ciphering in the high nibble, integrity in the low nibble),
    ngKSI octet (TSC=0, KSI in the low nibble), then the replayed UE
    security capabilities as an LV IE (length octet + value copied
    verbatim from the UE's Registration Request).
    """
    if not 0 <= ngksi <= 7:
        raise Nas5gError("NAS key set identifier must be in 0..7")
    if not 2 <= len(replayed_ue_security_capabilities) <= 8:
        raise Nas5gError("replayed UE security capabilities must contain 2..8 octets")

    header = bytes([FIVE_GMM_EPD, SECURITY_HEADER_PLAIN, SECURITY_MODE_COMMAND])
    ngksi_octet = bytes([ngksi & 0x07])
    replayed_ie = bytes([len(replayed_ue_security_capabilities)]) + replayed_ue_security_capabilities
    return header + bytes([algorithms & 0xFF]) + ngksi_octet + replayed_ie


def parse_security_mode_complete(data: bytes) -> None:
    """Parse a plain (unwrapped) 5GMM Security Mode Complete (TS 24.501 §8.2.26).

    Callers unwrap the protected uplink message with
    :func:`unprotect_uplink` first; the Security Mode Complete
    itself arrives as SHT=4 (integrity + ciphering, new context).
    Returns None on success; raises Nas5gError on invalid input.
    """
    if len(data) < 3:
        raise Nas5gError("5GMM NAS PDU too short for a 3-octet header")
    if data[0] != FIVE_GMM_EPD:
        raise Nas5gError("expected 5GMM Extended Protocol Discriminator")
    if data[2] != SECURITY_MODE_COMPLETE:
        raise Nas5gError(f"expected Security Mode Complete, got {message_type_name(data[2])}")


@dataclass(frozen=True)
class PduSessionEstablishmentRequest:
    pdu_session_id: int
    pti: int
    pdu_session_type: int
    ssc_mode: int
    integrity_protection_max_data_rate: bytes


def _check_sm_header(psi: int, pti: int) -> None:
    if not 0 <= psi <= 15:
        raise Nas5gError("PDU session identity must be in 0..15")
    if not 0 <= pti <= 255:
        raise Nas5gError("procedure transaction identity must be in 0..255")


def parse_pdu_session_establishment_request(data: bytes) -> PduSessionEstablishmentRequest:
    """Parse a plain (unwrapped) 5GSM PDU Session Establishment Request.

    Header: EPD, PDU session identity octet, PTI octet, message type
    (TS 24.501 §9.1, §8.2.1). Callers unwrap the protected uplink
    message with :func:`unprotect_uplink` first. Body starts with the
    mandatory integrity-protection maximum data rate type-3 IE (2 octets), followed
    by optional TV/TLV IEs (PDU session type 0x9, SSC mode 0xA, ...).
    """
    if len(data) < 6:
        raise Nas5gError("5GSM NAS PDU too short for a PDU Session Establishment Request")
    if data[0] != FIVE_GSM_EPD:
        raise Nas5gError("expected 5GSM Extended Protocol Discriminator")
    if data[3] != PDU_SESSION_ESTABLISHMENT_REQUEST:
        raise Nas5gError(f"expected PDU Session Establishment Request, got {message_type_name(data[3])}")
    psi, pti = data[1], data[2]
    # Mandatory integrity protection maximum data rate is a type-3 IE:
    # two fixed octets (uplink rate, downlink rate), no length octet.
    rate = bytes(data[4:6])
    offset = 6
    pdu_session_type = PDU_SESSION_TYPE_IPV4
    ssc_mode = SSC_MODE_1
    while offset < len(data):
        octet = data[offset]
        high = octet >> 4
        if high == 0x9:
            pdu_session_type = octet & 0x0F
            offset += 1
        elif high == 0xA:
            ssc_mode = octet & 0x0F
            offset += 1
        elif high == 0xB:
            offset += 1
        elif octet in (0x28, 0x39, 0x55):
            if offset + 1 >= len(data) or offset + 2 + data[offset + 1] > len(data):
                break
            offset += 2 + data[offset + 1]
        elif octet == 0x7B:
            if offset + 2 >= len(data):
                break
            length = (data[offset + 1] << 8) | data[offset + 2]
            offset += 3 + length
        else:
            break
    return PduSessionEstablishmentRequest(
        pdu_session_id=psi,
        pti=pti,
        pdu_session_type=pdu_session_type,
        ssc_mode=ssc_mode,
        integrity_protection_max_data_rate=rate,
    )


def _authorized_qos_rules(qfi: int) -> bytes:
    """One create-new, default QoS rule mapping all traffic to ``qfi``.

    TS 24.501 §9.11.4.13: rule identifier, 2-octet rule length,
    operation/DQR/packet-filter-count octet (create new = 001,
    DQR = 1, zero packet filters), precedence, segregation/QFI octet.
    """
    if not 1 <= qfi <= 63:
        raise Nas5gError("QFI must be in 1..63")
    rule = bytes([0x01]) + (3).to_bytes(2, "big") + bytes([0x30, 0xFF, qfi])
    return len(rule).to_bytes(2, "big") + rule


def _session_ambr(unit: int, value: int) -> bytes:
    if not 0 <= unit <= 0xFF or not 0 <= value <= 0xFFFF:
        raise Nas5gError("session-AMBR unit/value out of range")
    body = bytes([unit]) + value.to_bytes(2, "big") + bytes([unit]) + value.to_bytes(2, "big")
    return bytes([len(body)]) + body


def _session_ambr_pairs(ul_unit: int, ul_value: int, dl_unit: int, dl_value: int) -> bytes:
    """Session-AMBR with independent UL and DL (TS 24.501 9.11.4.14: DL then UL)."""
    for unit, value in ((ul_unit, ul_value), (dl_unit, dl_value)):
        if not 0 <= unit <= 0xFF or not 0 <= value <= 0xFFFF:
            raise Nas5gError("session-AMBR unit/value out of range")
    body = (bytes([dl_unit]) + dl_value.to_bytes(2, "big")
            + bytes([ul_unit]) + ul_value.to_bytes(2, "big"))
    return bytes([len(body)]) + body


def ambr_unit_bps(unit: int) -> int:
    """Bit rate of one step of a Session-AMBR unit (TS 24.501 9.11.4.14).

    1..5 are 1, 4, 16, 64, 256 kbps; 6..10 the same in Mbps, 11..15 in
    Gbps, and so on up to 25 (256 Pbps).
    """
    if not 1 <= unit <= 25:
        raise Nas5gError("session-AMBR unit out of range")
    decade, power = divmod(unit - 1, 5)
    return 1000 ** (decade + 1) * 4 ** power


def ambr_from_bps(bps: int):
    """Convert a bit rate in bit/s to a Session-AMBR (unit, value) pair.

    Uses 1 Gbps, 1 Mbps or 1 kbps steps when the rate is exact in one of
    them; otherwise the finest unit whose 16-bit value holds it, rounded
    up. A non-positive rate gives the 1 Gbps default.
    """
    bps = int(bps)
    if bps <= 0:
        return 11, 1
    for unit in (11, 6, 1):
        value, rest = divmod(bps, ambr_unit_bps(unit))
        if not rest and value <= 0xFFFF:
            return unit, value
    for unit in range(1, 26):
        step = ambr_unit_bps(unit)
        value = (bps + step - 1) // step
        if value <= 0xFFFF:
            return unit, value
    return 25, 0xFFFF


def pdu_session_establishment_accept(
    psi: int,
    pti: int,
    ue_ipv4: str,
    *,
    qfi: int = 9,
    sst: int = 1,
    sd: bytes = b"\x01\x02\x03",
    ssc_mode: int = SSC_MODE_1,
    pdu_session_type: int = PDU_SESSION_TYPE_IPV4,
    ambr_ul_unit: int = 11,
    ambr_ul_value: int = 1,
    ambr_dl_unit: int = 11,
    ambr_dl_value: int = 1,
) -> bytes:
    """Build a plain 5GSM PDU Session Establishment Accept (TS 24.501 §8.2.2).

    Mandatory IEs: selected SSC mode / PDU session type octet,
    authorized QoS rules (LV-E), session-AMBR (LV). Optional IEs:
    PDU address (IPv4), S-NSSAI. Callers wrap with
    :func:`protect_downlink` (ciphered).
    """
    _check_sm_header(psi, pti)
    if not 0 <= sst <= 0xFF:
        raise Nas5gError("SST must fit in one octet")
    if len(sd) != 3:
        raise Nas5gError("SD must contain exactly 3 octets")
    try:
        ipv4 = ipaddress.IPv4Address(ue_ipv4).packed
    except ValueError as exc:
        raise Nas5gError(f"invalid UE IPv4 address: {ue_ipv4!r}") from exc
    header = bytes([FIVE_GSM_EPD, psi, pti, PDU_SESSION_ESTABLISHMENT_ACCEPT])
    selected = bytes([(ssc_mode << 4) | (pdu_session_type & 0x0F)])
    pdu_address = bytes([IEI_PDU_ADDRESS, 5, pdu_session_type & 0x07]) + ipv4
    snssai = bytes([IEI_SNSSAI, 4, sst]) + bytes(sd)
    return (
        header
        + selected
        + _authorized_qos_rules(qfi)
        + _session_ambr_pairs(ambr_ul_unit, ambr_ul_value, ambr_dl_unit, ambr_dl_value)
        + pdu_address
        + snssai
    )


def pdu_session_establishment_reject(psi: int, pti: int, sm_cause: int) -> bytes:
    """Build a plain 5GSM PDU Session Establishment Reject (TS 24.501 §8.2.3)."""
    _check_sm_header(psi, pti)
    if not 0 <= sm_cause <= 0xFF:
        raise Nas5gError("5GSM cause must fit in one octet")
    return bytes([
        FIVE_GSM_EPD, psi, pti, PDU_SESSION_ESTABLISHMENT_REJECT, sm_cause,
    ])


def pdu_session_release_command(psi: int, pti: int, sm_cause: int = 36) -> bytes:
    """Plain 5GSM PDU Session Release Command; 36 = regular deactivation."""
    _check_sm_header(psi, pti)
    return bytes([FIVE_GSM_EPD, psi, pti, PDU_SESSION_RELEASE_COMMAND, sm_cause])


def pdu_session_release_reject(psi: int, pti: int, sm_cause: int) -> bytes:
    """Plain 5GSM PDU Session Release Reject (TS 24.501 §8.3.13)."""
    _check_sm_header(psi, pti)
    return bytes([FIVE_GSM_EPD, psi, pti, PDU_SESSION_RELEASE_REJECT, sm_cause])


def dl_nas_transport(psi: int, sm_message: bytes) -> bytes:
    """Carry a 5GSM message to the UE (TS 24.501 §8.2.11).

    Payload container type 1 (N1 SM information), the container as LV-E,
    then the PDU session ID (IEI 0x12).
    """
    return (bytes([FIVE_GMM_EPD, SECURITY_HEADER_PLAIN, DL_NAS_TRANSPORT, 0x01])
            + len(sm_message).to_bytes(2, "big") + sm_message
            + bytes([0x12, psi]))


def parse_ul_nas_transport(data: bytes) -> Tuple[int, bytes, Optional[int]]:
    """Parse a plain (already security-unwrapped) UL NAS TRANSPORT PDU.

    Layout (TS 24.501 §8.4.1): EPD, security header type (0 when plain),
    message type 0x67, payload container type octet (low nibble),
    payload container as a type-6 LV-E IE (2-octet BE length + value,
    no IEI), then optional IEs. The PDU session ID2 IE (IEI 0x12, TV)
    is returned when present.

    Returns (payload_container_type, payload_container, psi).
    """
    if len(data) < 6:
        raise Nas5gError("UL NAS TRANSPORT PDU too short")
    if data[0] != FIVE_GMM_EPD or data[2] != UL_NAS_TRANSPORT:
        raise Nas5gError("expected an UL NAS TRANSPORT PDU")
    container_type = data[3] & 0x0F
    length = (data[4] << 8) | data[5]
    if 6 + length > len(data):
        raise Nas5gError("UL NAS TRANSPORT payload container exceeds PDU length")
    payload = bytes(data[6:6 + length])
    psi: Optional[int] = None
    rest = data[6 + length:]
    if len(rest) >= 2 and rest[0] == 0x12:
        psi = rest[1] & 0x0F
    return container_type, payload, psi


def parse_nas_pdu(data: bytes) -> Tuple[int, Any]:
    """Classify a 5GMM NAS PDU and return (message_type, parsed_body).

    Supported bodies: AuthenticationResponse -> bytes (RES*),
    AuthenticationFailure -> AuthenticationFailure,
    SecurityModeComplete -> None,
    RegistrationComplete -> None.

    Authentication messages require a plain security header. Security Mode
    Complete and Registration Complete are classified by message type;
    callers unwrap protected uplink PDUs with :func:`unprotect_uplink`
    before calling. Unknown message types are passed through so the
    caller can apply state-based handling.
    """
    if len(data) < 3:
        raise Nas5gError("5GMM NAS PDU too short for a 3-octet header")
    if data[0] == FIVE_GSM_EPD:
        if len(data) < 4:
            raise Nas5gError("5GSM NAS PDU too short for a 4-octet header")
        sm_type = data[3]
        if sm_type == PDU_SESSION_ESTABLISHMENT_REQUEST:
            return sm_type, parse_pdu_session_establishment_request(data)
        if sm_type in (PDU_SESSION_RELEASE_REQUEST, PDU_SESSION_RELEASE_COMPLETE):
            return sm_type, (data[1], data[2])  # PDU session ID, PTI
        return sm_type, data[4:]
    if data[0] != FIVE_GMM_EPD:
        raise Nas5gError("expected 5GMM Extended Protocol Discriminator")
    msg_type = data[2]
    if msg_type == SECURITY_MODE_COMPLETE:
        return msg_type, parse_security_mode_complete(data)
    if msg_type == REGISTRATION_COMPLETE:
        return msg_type, parse_registration_complete(data)
    if msg_type == UL_NAS_TRANSPORT:
        # UEs carry 5GSM messages inside UL NAS TRANSPORT as an N1 SM
        # payload container; classify by the inner SM message instead.
        container_type, payload, _psi = parse_ul_nas_transport(data)
        if container_type == PAYLOAD_CONTAINER_N1_SM and payload[:1] == bytes([FIVE_GSM_EPD]):
            return parse_nas_pdu(payload)
        return msg_type, data[3:]
    # Authentication messages must be plain; unknown types are passed through
    # so callers can apply state-based handling (e.g. security-mode-pending).
    if msg_type in (AUTHENTICATION_RESPONSE, AUTHENTICATION_FAILURE):
        if security_header_type(data) != SECURITY_HEADER_PLAIN:
            raise Nas5gError("expected a plain 5GMM NAS PDU")
        if msg_type == AUTHENTICATION_RESPONSE:
            return msg_type, parse_authentication_response(data)
        return msg_type, parse_authentication_failure(data)
    # Unknown message type: return raw bytes for caller to handle.
    return msg_type, data[3:]


# ---------------------------------------------------------------------------
# NAS security protection (TS 24.501 §9.1.1, TS 33.501 §6.4)
# ---------------------------------------------------------------------------
#
# Protected message: EPD, security header type (low nibble of octet 2),
# MAC (4 octets), sequence number (1 octet = low 8 bits of NAS COUNT),
# then the inner plain NAS message -- ciphered as a whole when the
# header type says so. The MAC is computed over SN || payload with
# bearer 1 (3GPP access) and direction 0 (uplink) / 1 (downlink),
# using the full 24-bit COUNT. Keys come from corelib.milenage
# (128-NEA2 / 128-NIA2), which the AMF already imports.

NAS_BEARER_3GPP = 1
_DIRECTION_UPLINK = 0
_DIRECTION_DOWNLINK = 1


def _sync_count(current: int, sequence_number: int) -> int:
    """Reconstruct the full NAS COUNT from its low octet (TS 24.501 §4.4.3.1)."""
    count = current & 0xFFFFFF
    if sequence_number != (count & 0xFF):
        if sequence_number < (count & 0xFF):
            count += 0x100
        count = (count & ~0xFF) | sequence_number
    return count & 0xFFFFFF


def protect_downlink(
    plain_nas: bytes,
    *,
    knas_int: bytes,
    knas_enc: Optional[bytes] = None,
    count: int,
    ciphered: bool = True,
    new_context: bool = False,
) -> bytes:
    """Wrap a plain inner NAS message for the downlink.

    ``new_context=True`` (Security Mode Command) sets SHT=3 and is
    never ciphered; callers pass count=0. Established-context
    messages use SHT=2 (integrity + ciphering) or SHT=1 when
    ``ciphered`` is False.
    """
    if not plain_nas:
        raise Nas5gError("cannot protect an empty NAS message")
    if knas_int is None or len(knas_int) != 16:
        raise Nas5gError("K_NAS_int must contain 16 octets")
    count &= 0xFFFFFF
    if new_context:
        ciphered = False
        sht = SECURITY_HEADER_INTEGRITY_NEW_CONTEXT
    elif ciphered:
        if knas_enc is None or len(knas_enc) != 16:
            raise Nas5gError("K_NAS_enc must contain 16 octets for ciphered NAS")
        sht = SECURITY_HEADER_INTEGRITY_CIPHERED
    else:
        sht = SECURITY_HEADER_INTEGRITY

    try:
        from corelib.milenage import nea2_encrypt, nia2_mac

        payload = (
            nea2_encrypt(knas_enc, count, NAS_BEARER_3GPP, _DIRECTION_DOWNLINK, bytes(plain_nas))
            if ciphered
            else bytes(plain_nas)
        )
        sequence_number = count & 0xFF
        mac = nia2_mac(
            knas_int,
            count,
            NAS_BEARER_3GPP,
            _DIRECTION_DOWNLINK,
            bytes([sequence_number]) + payload,
        )
    except Nas5gError:
        raise
    except Exception as exc:  # e.g. milenage CryptoUnavailable (no AES backend)
        raise Nas5gError(f"NAS downlink protection failed: {exc}") from exc
    # The security header always carries the 5GMM EPD, even when the
    # ciphered inner message is a 5GSM PDU (whose own EPD stays inside
    # the ciphered payload); receivers dispatch on the outer EPD.
    return bytes([FIVE_GMM_EPD, sht]) + mac + bytes([sequence_number]) + payload


def protect_uplink(
    plain_nas: bytes,
    *,
    knas_int: bytes,
    knas_enc: Optional[bytes] = None,
    count: int,
    ciphered: bool = True,
) -> bytes:
    """Wrap a plain inner NAS message for the uplink (mirror of protect_downlink).

    Uses the uplink direction for ciphering and integrity, matching what
    unprotect_uplink expects.
    """
    if not plain_nas:
        raise Nas5gError("cannot protect an empty NAS message")
    if knas_int is None or len(knas_int) != 16:
        raise Nas5gError("K_NAS_int must contain 16 octets")
    count &= 0xFFFFFF
    if ciphered:
        if knas_enc is None or len(knas_enc) != 16:
            raise Nas5gError("K_NAS_enc must contain 16 octets for ciphered NAS")
        sht = SECURITY_HEADER_INTEGRITY_CIPHERED
    else:
        sht = SECURITY_HEADER_INTEGRITY

    try:
        from corelib.milenage import nea2_encrypt, nia2_mac

        payload = (
            nea2_encrypt(knas_enc, count, NAS_BEARER_3GPP, _DIRECTION_UPLINK, bytes(plain_nas))
            if ciphered
            else bytes(plain_nas)
        )
        sequence_number = count & 0xFF
        mac = nia2_mac(
            knas_int,
            count,
            NAS_BEARER_3GPP,
            _DIRECTION_UPLINK,
            bytes([sequence_number]) + payload,
        )
    except Nas5gError:
        raise
    except Exception as exc:  # e.g. milenage CryptoUnavailable (no AES backend)
        raise Nas5gError(f"NAS uplink protection failed: {exc}") from exc
    return bytes([FIVE_GMM_EPD, sht]) + mac + bytes([sequence_number]) + payload


def unprotect_uplink(
    data: bytes,
    *,
    knas_int: bytes,
    knas_enc: Optional[bytes] = None,
    ul_count: int,
) -> Tuple[bytes, int]:
    """Verify, decipher and unwrap an uplink protected NAS message.

    Returns ``(inner_plain_nas, next_ul_count)``. Raises Nas5gError
    on a plain header, malformed PDU or MAC mismatch.
    """
    if len(data) < 7:
        raise Nas5gError("protected NAS PDU too short for the 7-octet security header")
    sht = security_header_type(data)
    if sht == SECURITY_HEADER_PLAIN:
        raise Nas5gError("expected a security-protected NAS PDU")
    if sht not in (
        SECURITY_HEADER_INTEGRITY,
        SECURITY_HEADER_INTEGRITY_CIPHERED,
        SECURITY_HEADER_INTEGRITY_NEW_CONTEXT,
        SECURITY_HEADER_INTEGRITY_CIPHERED_NEW_CONTEXT,
    ):
        raise Nas5gError(f"unsupported NAS security header type {sht}")
    if knas_int is None or len(knas_int) != 16:
        raise Nas5gError("K_NAS_int must contain 16 octets")

    sequence_number = data[6]
    count = _sync_count(ul_count, sequence_number)
    payload = bytes(data[7:])

    try:
        from corelib.milenage import nea2_decrypt, nia2_mac

        expected_mac = nia2_mac(
            knas_int,
            count,
            NAS_BEARER_3GPP,
            _DIRECTION_UPLINK,
            bytes([sequence_number]) + payload,
        )
    except Nas5gError:
        raise
    except Exception as exc:  # e.g. milenage CryptoUnavailable (no AES backend)
        raise Nas5gError(f"NAS uplink protection failed: {exc}") from exc
    if expected_mac != bytes(data[2:6]):
        logger.warning(
            "NAS integrity check failed (count=%d, sht=%d, raw=%s)",
            count,
            sht,
            bytes(data).hex(),
        )
        raise Nas5gError("NAS integrity check failed")

    if sht in (SECURITY_HEADER_INTEGRITY_CIPHERED, SECURITY_HEADER_INTEGRITY_CIPHERED_NEW_CONTEXT):
        if knas_enc is None or len(knas_enc) != 16:
            raise Nas5gError("K_NAS_enc must contain 16 octets for ciphered NAS")
        try:
            inner = nea2_decrypt(knas_enc, count, NAS_BEARER_3GPP, _DIRECTION_UPLINK, payload)
        except Exception as exc:  # e.g. milenage CryptoUnavailable (no AES backend)
            raise Nas5gError(f"NAS uplink deciphering failed: {exc}") from exc
    else:
        inner = payload

    return inner, (count + 1) & 0xFFFFFF


def decrypt_initial_nas_container(
    container: bytes, *, knas_enc: bytes, count: int
) -> bytes:
    """Decipher the value of a protected initial NAS message container.

    TS 24.501 §4.4.6 / TS 33.501 §6.4.6 protect the complete initial NAS
    message by ciphering the container value and integrity-protecting the
    enclosing initial NAS message. The container value is ciphertext, not a
    second NAS MAC/sequence-number envelope; it uses the enclosing message's
    uplink NAS COUNT.
    """
    if not isinstance(container, (bytes, bytearray)) or not container:
        raise Nas5gError("initial NAS message container is empty")
    if knas_enc is None or len(knas_enc) != 16:
        raise Nas5gError("K_NAS_enc must contain 16 octets for initial NAS container")
    if not 0 <= int(count) <= 0xFFFFFF:
        raise Nas5gError("initial NAS container COUNT is out of range")
    try:
        from corelib.milenage import nea2_decrypt

        return nea2_decrypt(
            knas_enc, int(count), NAS_BEARER_3GPP, _DIRECTION_UPLINK,
            bytes(container),
        )
    except Nas5gError:
        raise
    except Exception as exc:
        raise Nas5gError(f"initial NAS container deciphering failed: {exc}") from exc


if __name__ == "__main__":
    import doctest

    doctest.testmod()
