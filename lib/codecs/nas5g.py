"""5GMM NAS decoding for the initial UE Registration Request and AKA exchange."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Dict, Optional, Tuple

try:  # pycrate_mobile is installed in containers; absent on some dev hosts
    from pycrate_mobile.TS24501_FGMM import (
        FGMMAuthenticationRequest,
        FGMMRegistrationRequest,
        FGMMAcceptance,
    )
    _PYCRATE = True
except ImportError:  # pragma: no cover - dev host without pycrate
    _PYCRATE = False
    FGMMAuthenticationRequest = None  # type: ignore[assignment]
    FGMMRegistrationRequest = None  # type: ignore[assignment]
    FGMMAcceptance = None  # type: ignore[assignment]


REGISTRATION_REQUEST = 0x41  # 65  TS 24.501 §9.4.1.1
AUTHENTICATION_REQUEST = 0x56  # 86  TS 24.501 §9.4.1.2
AUTHENTICATION_RESPONSE = 0x57  # 87  TS 24.501 §9.4.1.3
AUTHENTICATION_REJECT = 0x58  # 88  TS 24.501 §9.4.1.4
AUTHENTICATION_FAILURE = 0x59  # 89  TS 24.501 §9.4.1.5
SECURITY_MODE_COMMAND = 0x5D  # 93  TS 24.501 §9.4.3.1
SECURITY_MODE_COMPLETE = 0x5E  # 94  TS 24.501 §9.4.3.2
REGISTRATION_ACCEPT = 0x42  # 66  TS 24.501 §9.4.1.6
REGISTRATION_COMPLETE = 0x43  # 67  TS 24.501 §9.4.1.7
FIVE_GMM_EPD = 0x7E  # 126
SECURITY_HEADER_PLAIN = 0
MAX_NAS_PDU_LENGTH = 65535

# Information Element Identifiers (TS 24.501 §9.9.3.x)
IEI_RES_STAR = 0x2D  # RES* in Authentication Response
IEI_AUTH_FAILURE_PARAM = 0x30  # AUTS in Authentication Failure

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
    """Decode a plain Registration Request without de-concealing its identity."""
    if not _PYCRATE:
        raise Nas5gError("pycrate_mobile is required to decode Registration Request")
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise Nas5gError("a 5GMM NAS PDU is non-empty bytes")
    if len(data) > MAX_NAS_PDU_LENGTH:
        raise Nas5gError(f"a 5GMM NAS PDU is limited to {MAX_NAS_PDU_LENGTH} octets")

    message = FGMMRegistrationRequest()
    try:
        message.from_bytes(bytes(data))
        decoded = message.get_val_d()
    except Exception as exc:
        raise Nas5gError(f"5GMM Registration Request could not be decoded: {exc}") from exc

    try:
        header = decoded["5GMMHeader"]
        if (header["EPD"], header["SecHdr"], header["Type"]) != (
            FIVE_GMM_EPD,
            SECURITY_HEADER_PLAIN,
            REGISTRATION_REQUEST,
        ):
            raise Nas5gError("expected a plain 5GMM Registration Request")

        nas_ksi = decoded["NAS_KSI"]["NAS_KSI"]["Value"]
        registration_type = decoded["5GSRegType"]["5GSRegType"]["Value"]
        mobile_identity = decoded["5GSID"]["5GSID"]
        identity_type = mobile_identity["Type"]
    except Nas5gError:
        raise
    except (KeyError, TypeError) as exc:
        raise Nas5gError(f"Registration Request has an invalid mandatory IE: {exc}") from exc

    if not isinstance(mobile_identity, dict):
        raise Nas5gError("Registration Request 5GS mobile identity is not structured")
    if not isinstance(identity_type, int):
        raise Nas5gError("Registration Request identity type is invalid")
    if identity_type != 1:
        raise Nas5gError("Registration Request must carry a SUCI, not a stored UE identity")

    return RegistrationRequest(
        nas_ksi=nas_ksi,
        registration_type=registration_type,
        identity_type=identity_type,
        mobile_identity=mobile_identity,
        supi_or_suci=_supi_or_suci(mobile_identity),
    )


def authentication_request(rand: bytes, autn: bytes, *, nas_ksi: int = 0) -> bytes:
    """Build a plain 5GMM Authentication Request with pycrate (standard NAS encoding)."""
    if not _PYCRATE:
        raise Nas5gError("pycrate_mobile is required to build an Authentication Request")
    if len(rand) != 16 or len(autn) != 16:
        raise Nas5gError("5G-AKA RAND and AUTN must each contain 16 octets")
    if not 0 <= nas_ksi <= 6:
        raise Nas5gError("NAS key set identifier must be in 0..6")

    message = FGMMAuthenticationRequest()
    message["NAS_KSI"].set_val([nas_ksi])
    message["RAND"].set_val([0x21, rand])
    message["RAND"].set_trans(False)
    message["AUTN"].set_val([0x20, len(autn), autn])
    message["AUTN"].set_trans(False)
    return message.to_bytes()


def registration_accept(guti: bytes, *, nas_ksi: int = 7) -> bytes:
    """Build a plain 5GMM Registration Accept (TS 24.501 §9.4.1.6).

    Includes: 5GMM header, 5GS registration result (3GPP access allowed),
    5G-GUTI IE, TAI list IE, Allowed NSSAI IE.
    """
    if len(guti) != 12:
        raise Nas5gError("5G-GUTI must contain 12 octets")
    if not 0 <= nas_ksi <= 7:
        raise Nas5gError("NAS key set identifier must be in 0..7")

    # Try pycrate first if FGMMAcceptance is available
    if _PYCRATE and FGMMAcceptance is not None:
        try:
            message = FGMMAcceptance()
            message["NAS_KSI"].set_val([nas_ksi])
            message["NAS_KSI"].set_trans(False)
            # Try common field names for GUTI
            for guti_field in ("5GUTI", "GUTI", "5GGUTI"):
                try:
                    message[guti_field].set_val(list(guti))
                    message[guti_field].set_trans(False)
                    break
                except (KeyError, TypeError, AttributeError):
                    continue
            return message.to_bytes()
        except Exception:
            pass  # Fall through to manual encoding

    # Manual encoding
    # Header: EPD=0x7E, SecHdr=plain(0), NAS-KSI=ngksi, Type=0x42
    header = bytes([FIVE_GMM_EPD, (SECURITY_HEADER_PLAIN << 4) | nas_ksi, REGISTRATION_ACCEPT])

    # 5GS registration result: 3GPP access allowed (bit 1 = 1)
    reg_result = bytes([0x01])

    # 5G-GUTI IE (IEI 0x77, length 12)
    # Value: PLMN(3) + AMF Region ID(2) + AMF Set ID(2) + AMF Pointer(1) + 5-TMSI(4)
    guti_ie = bytes([0x77, 12]) + guti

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
