"""5GMM NAS decoding for the initial UE Registration Request and AKA exchange."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

logger = logging.getLogger("nas5g")


REGISTRATION_REQUEST = 0x41  # 65  TS 24.501 §9.4.1.1
REGISTRATION_ACCEPT = 0x42   # 66  TS 24.501 §9.4.1.6
REGISTRATION_COMPLETE = 0x43 # 67  TS 24.501 §9.4.1.7
AUTHENTICATION_REQUEST = 0x56 # 86  TS 24.501 §9.4.1.2
AUTHENTICATION_RESPONSE = 0x57 # 87  TS 24.501 §9.4.1.3
AUTHENTICATION_REJECT = 0x58 # 88  TS 24.501 §9.4.1.4
AUTHENTICATION_FAILURE = 0x59 # 89  TS 24.501 §9.4.1.5
SECURITY_MODE_COMMAND = 0x5D # 93  TS 24.501 §9.4.3.1
SECURITY_MODE_COMPLETE = 0x5E # 94  TS 24.501 §9.4.3.2
FIVE_GMM_EPD = 0x7E           # 126
SECURITY_HEADER_PLAIN = 0
MAX_NAS_PDU_LENGTH = 65535

# Information Element Identifiers (TS 24.501 §9.9.3.x)
IEI_RES_STAR = 0x2D          # RES* in Authentication Response
IEI_AUTH_FAILURE_PARAM = 0x30 # AUTS in Authentication Failure
IEI_5GS_MOBILE_IDENTITY = 0x77 # 5GS mobile identity
IEI_RAND = 0x21              # RAND in Authentication Request
IEI_AUTN = 0x20              # AUTN in Authentication Request
IEI_5GS_REG_TYPE = 0x20      # 5GS registration type

logger = logging.getLogger("nas5g")


class Nas5gError(ValueError):
    """The bytes are not a supported 5GMM NAS PDU."""


MESSAGE_TYPE_NAMES = {
    REGISTRATION_REQUEST: "REGISTRATION REQUEST",
    REGISTRATION_ACCEPT: "REGISTRATION ACCEPT",
    REGISTRATION_COMPLETE: "REGISTRATION COMPLETE",
    AUTHENTICATION_REQUEST: "AUTHENTICATION REQUEST",
    AUTHENTICATION_RESPONSE: "AUTHENTICATION RESPONSE",
    AUTHENTICATION_REJECT: "AUTHENTICATION REJECT",
    AUTHENTICATION_FAILURE: "AUTHENTICATION FAILURE",
    SECURITY_MODE_COMMAND: "SECURITY MODE COMMAND",
    SECURITY_MODE_COMPLETE: "SECURITY MODE COMPLETE",
}


def message_type_name(msg_type: int) -> str:
    """Return a human-readable name for a 5GMM message type octet."""
    return MESSAGE_TYPE_NAMES.get(msg_type, f"unknown (0x{msg_type:02x})")


@dataclass(frozen=True)
class RegistrationRequest:
    nas_ksi: int
    registration_type: int
    identity_type: int
    mobile_identity: Dict[str, Any]
    supi_or_suci: str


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
    if (data[1] >> 4) != SECURITY_HEADER_PLAIN:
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
    if identity_type != 1:
        raise Nas5gError("Registration Request must carry a SUCI, not a stored UE identity")

    return RegistrationRequest(
        nas_ksi=nas_ksi,
        registration_type=registration_type,
        identity_type=identity_type,
        mobile_identity=mobile_identity,
        supi_or_suci=_supi_or_suci(mobile_identity),
    )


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
    """Build a plain 5GMM Authentication Request without pycrate (TS 24.501 §9.4.1.2)."""
    if len(rand) != 16 or len(autn) != 16:
        raise Nas5gError("5G-AKA RAND and AUTN must each contain 16 octets")
    if not 0 <= nas_ksi <= 7:
        raise Nas5gError("NAS key set identifier must be in 0..7")

    # Header: EPD=0x7E, SecHdr=plain(0), NAS-KSI=nas_ksi, Type=0x56
    header = bytes([FIVE_GMM_EPD, (SECURITY_HEADER_PLAIN << 4) | nas_ksi, AUTHENTICATION_REQUEST])

    # RAND IE (IEI 0x21, length 16)
    rand_ie = bytes([IEI_RAND, 16]) + rand

    # AUTN IE (IEI 0x20, length 16)
    autn_ie = bytes([IEI_AUTN, 16]) + autn

    return header + rand_ie + autn_ie


def registration_accept(guti: bytes, *, nas_ksi: int = 7) -> bytes:
    """Build a plain 5GMM Registration Accept (TS 24.501 §9.4.1.6).

    Includes: 5GMM header, 5GS registration result (3GPP access allowed),
    5G-GUTI IE, TAI list IE, Allowed NSSAI IE.
    """
    if len(guti) != 12:
        raise Nas5gError("5G-GUTI must contain 12 octets")
    if not 0 <= nas_ksi <= 7:
        raise Nas5gError("NAS key set identifier must be in 0..7")

    # Header: EPD=0x7E, SecHdr=plain(0), NAS-KSI=nas_ksi, Type=0x42
    header = bytes([FIVE_GMM_EPD, (SECURITY_HEADER_PLAIN << 4) | nas_ksi, REGISTRATION_ACCEPT])

    # 5GS registration result: 3GPP access allowed (bit 1 = 1)
    reg_result = bytes([0x01])

    # 5G-GUTI IE (IEI 0x77, length 12)
    # Value: PLMN(3) + AMF Region ID(2) + AMF Set ID(2) + AMF Pointer(1) + 5-TMSI(4)
    guti_ie = bytes([IEI_5GS_MOBILE_IDENTITY, 12]) + guti

    # TAI list IE (IEI 0x57)
    # PLMN for MCC=001, MNC=01 (2-digit): 0x00 0xf1 0x10
    # TAC: 0x00 0x01
    tai_plmn = bytes([0x00, 0xf1, 0x10])
    tai_tac = bytes([0x00, 0x01])
    # Type of list: 0x01 = 1 TAI entry (PLMN + TAC)
    tai_list_value = bytes([0x01]) + tai_plmn + tai_tac
    tai_list_ie = bytes([0x57, len(tai_list_value)]) + tai_list_value

    # Allowed NSSAI IE (IEI 0x20)
    # Value: Number of NSSAI(1 octet) + SST(1 octet) + SD(3 octets)
    nssai_value = bytes([0x01, 0x01, 0x01, 0x02, 0x03])  # 1 NSSAI: SST=1, SD=010203
    nssai_ie = bytes([0x20, len(nssai_value)]) + nssai_value

    return header + reg_result + guti_ie + tai_list_ie + nssai_ie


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


def _validate_header(data: bytes, expected_type: int) -> None:
    if len(data) < 3:
        raise Nas5gError("5GMM NAS PDU too short for a 3-octet header")
    if data[0] != FIVE_GMM_EPD:
        logger.warning("5GMM NAS PDU raw bytes: %s", data.hex())
        raise Nas5gError("expected 5GMM Extended Protocol Discriminator")
    if (data[1] >> 4) != SECURITY_HEADER_PLAIN:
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


def security_mode_command(ngksi: int = 7) -> bytes:
    """Build a plain 5GMM Security Mode Command (TS 24.501 §9.4.3.1).

    Sent before NAS security is active, so the security header is plain.
    Selects 128-NIA2 for integrity and 128-NEA2 for ciphering.
    """
    if not 0 <= ngksi <= 7:
        raise Nas5gError("NAS key set identifier must be in 0..7")
    # Header: EPD=0x7E, sec_hdr=plain(0), NAS-KSI=ngksi (all in octet 2), Type=0x5D
    header = bytes([FIVE_GMM_EPD, (SECURITY_HEADER_PLAIN << 4) | ngksi, SECURITY_MODE_COMMAND])
    # Selected NAS security algorithms: integrity=128-NIA2(1) | ciphering=128-NEA2(1)
    selected_algs = 0x11
    # Replayed UE security capabilities (IEI 0x50): integrity=NIA2, ciphering=NEA2
    replayed = bytes([0x50, 0x02, 0x11, 0x11])
    return header + bytes([selected_algs]) + replayed


def parse_security_mode_complete(data: bytes) -> None:
    """Parse a 5GMM Security Mode Complete (TS 24.501 §9.4.3.2).

    Accepts any security header type because UERANSIM may send it
    integrity-protected even though TS 24.501 §9.4.3.2 specifies plain.
    Returns None on success; raises Nas5gError on invalid input.
    """
    if len(data) < 3:
        raise Nas5gError("5GMM NAS PDU too short for a 3-octet header")
    if data[0] != FIVE_GMM_EPD:
        raise Nas5gError("expected 5GMM Extended Protocol Discriminator")
    if data[2] != SECURITY_MODE_COMPLETE:
        raise Nas5gError(f"expected Security Mode Complete, got {message_type_name(data[2])}")


def parse_nas_pdu(data: bytes) -> Tuple[int, Any]:
    """Classify a 5GMM NAS PDU and return (message_type, parsed_body).

    Supported bodies: AuthenticationResponse -> bytes (RES*),
    AuthenticationFailure -> AuthenticationFailure,
    SecurityModeComplete -> None,
    RegistrationComplete -> None.

    Authentication messages require a plain security header. Security Mode
    Complete and Registration Complete are accepted regardless of security
    header type because UERANSIM may send them integrity-protected even
    though TS 24.501 specifies plain. Unknown message types are passed
    through so the caller can apply state-based handling.
    """
    if len(data) < 3:
        raise Nas5gError("5GMM NAS PDU too short for a 3-octet header")
    if data[0] != FIVE_GMM_EPD:
        raise Nas5gError("expected 5GMM Extended Protocol Discriminator")
    msg_type = data[2]
    if msg_type == SECURITY_MODE_COMPLETE:
        return msg_type, parse_security_mode_complete(data)
    if msg_type == REGISTRATION_COMPLETE:
        return msg_type, parse_registration_complete(data)
    # Authentication messages must be plain; unknown types are passed through
    # so callers can apply state-based handling (e.g. security-mode-pending).
    if msg_type in (AUTHENTICATION_RESPONSE, AUTHENTICATION_FAILURE):
        if (data[1] >> 4) != SECURITY_HEADER_PLAIN:
            raise Nas5gError("expected a plain 5GMM NAS PDU")
        if msg_type == AUTHENTICATION_RESPONSE:
            return msg_type, parse_authentication_response(data)
        return msg_type, parse_authentication_failure(data)
    # Unknown message type: return raw bytes for caller to handle.
    return msg_type, data[3:]


if __name__ == "__main__":
    import doctest

    doctest.testmod()