"""5GMM NAS decoding for the initial UE Registration Request."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Dict

from pycrate_mobile.TS24501_FGMM import (
    FGMMAuthenticationRequest,
    FGMMRegistrationRequest,
)


REGISTRATION_REQUEST = 65
AUTHENTICATION_RESPONSE = 89
FIVE_GMM_EPD = 126
SECURITY_HEADER_PLAIN = 0
MAX_NAS_PDU_LENGTH = 65535

logger = logging.getLogger("nas5g")


class Nas5gError(ValueError):
    """The bytes are not a supported 5GMM Registration Request."""


@dataclass(frozen=True)
class RegistrationRequest:
    nas_ksi: int
    registration_type: int
    identity_type: int
    mobile_identity: Dict[str, Any]
    supi_or_suci: str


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


def parse_authentication_response(data: bytes) -> bytes:
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise Nas5gError("a 5GMM NAS PDU is non-empty bytes")
    if len(data) > MAX_NAS_PDU_LENGTH:
        raise Nas5gError(f"a 5GMM NAS PDU is limited to {MAX_NAS_PDU_LENGTH} octets")

    # Manual parse of raw 5GMM Authentication Response (TS 24.501 §9.4.1.3).
    # pycrate's FGMMAuthenticationResponse.from_bytes() expects ASN.1 PER
    # encoding and cannot decode raw 3GPP NAS bytes from a live RAN.
    if len(data) < 4:
        raise Nas5gError("Authentication Response too short")
    if data[0] != FIVE_GMM_EPD:
        logger.warning("Authentication Response raw bytes: %s", data.hex())
        raise Nas5gError("expected 5GMM Extended Protocol Discriminator")
    if (data[1] >> 4) != SECURITY_HEADER_PLAIN:
        logger.warning("Authentication Response raw bytes: %s", data.hex())
        raise Nas5gError("expected a plain 5GMM Authentication Response")
    if data[2] != AUTHENTICATION_RESPONSE:
        logger.warning(
            "Authentication Response raw bytes: %s, expected message type %d (0x%02x), got %d (0x%02x)",
            data.hex(), AUTHENTICATION_RESPONSE, AUTHENTICATION_RESPONSE, data[2], data[2],
        )
        raise Nas5gError(
            "expected Authentication Response message type %d (0x%02x), got %d (0x%02x)"
            % (AUTHENTICATION_RESPONSE, AUTHENTICATION_RESPONSE, data[2], data[2])
        )

    # UERANSIM encodes Authentication Response as:
    #   3-octet 5GMM header + 1-octet NAS-KSI + 16-octet RES* value
    # with no IEI wrapper around RES*. Standard-compliant UEs may wrap RES*
    # in IEI 0x2D; try that first, then fall back to the direct offset.
    res_star = None

    # Standard scan: look for RES* IE (IEI 0x2D) after the 3-octet header.
    idx = 3
    while idx + 1 < len(data):
        if data[idx] == 0x2D:
            length = data[idx + 1]
            candidate = data[idx + 2:idx + 2 + length]
            if len(candidate) == length:
                res_star = candidate
                break
        if idx + 2 <= len(data):
            idx += 2 + data[idx + 1]
        else:
            break

    # Fallback: UERANSIM sends RES* as raw 16 octets at offset 4
    # (3-octet header + 1-octet NAS-KSI, no IEI wrapper).
    if res_star is None and len(data) >= 20:
        res_star = data[4:20]

    if res_star is None:
        logger.warning("Authentication Response raw bytes: %s", data.hex())
        raise Nas5gError("Authentication Response RES* not found")
    if len(res_star) != 16:
        raise Nas5gError(f"Authentication Response RES* must contain 16 octets, got {len(res_star)}")
    return res_star
