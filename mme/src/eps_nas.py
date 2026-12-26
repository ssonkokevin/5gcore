"""EPS NAS (TS 24.301) stack for the MME.

The MME is the NAS server: it sends Attach Accept, Authentication Request,
Security Mode Command, Activate Default EPS Bearer Context Request and
receives Attach Complete, Authentication Response, Security Mode Complete,
Activate Default EPS Bearer Context Accept.

Message layout (TS 24.301 9.x):

    Protocol discriminator (1 octet, EMM = 0x07)
    Security header type (1 octet, bits 1-4) + spare (bits 5-8)
    Message type (1 octet)
    ... IEs (TS 24.301 9.9)

Security-protected messages carry a NAS message container with MAC and
sequence number (TS 33.401 6.1). The MME derives KASME from the HSS
vector, then NAS keys (KS_NAS_int, KS_NAS_enc) via KDF (TS 33.401 Annex A).

IE references:

    EPS mobile identity (9.9.3.12)
    GUTI (9.9.3.4)
    TAI (9.9.3.15)
    ESM message container (9.9.3.19)
    NAS key set identifier (9.9.3.21)
    Authentication parameter RAND (9.9.3.2)
    Authentication parameter AUTN (9.9.3.3)
    NAS security algorithms (9.9.3.22)
    EPS bearer identity (9.9.3.24)
    PDN address (9.9.3.13)
    APN (9.9.3.17)
    QoS (9.9.4.18)
    TMSI status (9.9.3.31)
    GUTI type (9.9.3.29)
    Location area identification (9.9.3.16)
    Tracking area identity list (9.9.3.15)
    EPS attach result (9.9.3.2)
    EPS attach type (9.9.3.1)
    DRX parameter (9.9.4.12)
    MS network capability (9.9.4.16)
    UE network capability (9.9.4.17)
    Additional update type (9.9.3.32)
    T3412 value (9.9.4.10)
    T3402 value (9.9.4.11)
    GUTI (9.9.3.4)
    Routing area identification (9.9.3.20)
    EPS bearer identity (9.9.3.24)
    PDN address (9.9.3.13)
    APN (9.9.3.17)
    Negotiated QoS (9.9.4.17)
    Negotiated T3512 (9.9.4.10)
    Protocol configuration options (9.9.3.32)
    ESM cause (9.9.3.19)
    Protocol configuration options (9.9.3.32)
    Access point name (9.9.3.17)
    Protocol configuration options (9.9.3.32)
"""

from __future__ import annotations

import os
import secrets
import struct
import sys
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

for _p in (os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")),
           os.path.dirname(os.path.abspath(__file__)), "/app", "/app/src"):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from corelib.milenage import Milenage, kdf  # noqa: E402

# ---------------------------------------------------------------------------
# NAS constants (TS 24.301)
# ---------------------------------------------------------------------------

PROTOCOL_DISCRIMINATOR_EMM = 0x07
SECURITY_HEADER_PLAIN = 0x00

# EMM message types (TS 24.301 9.8)
ATTACH_REQUEST = 0x41
ATTACH_ACCEPT = 0x42
ATTACH_COMPLETE = 0x43
SERVICE_REQUEST = 0x4D
ATTACH_REJECT = 0x44
DETACH_REQUEST = 0x45
SERVICE_REJECT = 0x4E
AUTHENTICATION_REQUEST = 0x52
AUTHENTICATION_RESPONSE = 0x53
AUTHENTICATION_REJECT = 0x54
AUTHENTICATION_FAILURE = 0x5C
SECURITY_MODE_COMMAND = 0x5D
SECURITY_MODE_COMPLETE = 0x5E
SECURITY_MODE_REJECT = 0x5F
IDENTITY_REQUEST = 0x55
IDENTITY_RESPONSE = 0x56
ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_REQUEST = 0x4E
ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_ACCEPT = 0x4F
ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_REJECT = 0x50

# NAS key set identifier
NAS_KSI_NO_KEY_AVAILABLE = 0b111

# Integrity algorithms (TS 33.401 6.1.1)
NIA_EIA0_NULL = 0b0000
NIA_EIA1_SNOW3G = 0b0001
NIA_EIA2_AES = 0b0010

# Ciphering algorithms (TS 33.401 6.1.2)
NEA_EEA0_NULL = 0b0000
NEA_EEA1_SNOW3G = 0b0001
NEA_EEA2_AES = 0b0010

# Security header type
SECURITY_HEADER_PLAIN = 0x00  # plain NAS, not integrity protected
SECURITY_HEADER_PROTECTED = 0x06  # integrity protected and ciphered
SECURITY_HEADER_TYPE_INTEGRITY_WITH_NEW_EPS_SECURITY_CONTEXT = 0x03  # integrity protected with new EPS security context (no ciphering)

# Attach result (TS 24.301 9.9.3.2)
ATTACH_RESULT_EPS = 0b001
ATTACH_RESULT_COMBINED = 0b010

# QCI for default bearer (TS 23.501)
QCI_DEFAULT = 9

# ESM message types (TS 24.301 9.9.3.19)
ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_REQUEST_ESM = 0xC0
ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_ACCEPT_ESM = 0xC1
ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_REJECT_ESM = 0xC2
DEACTIVATE_EPS_BEARER_CONTEXT_REQUEST_ESM = 0xC3
DEACTIVATE_EPS_BEARER_CONTEXT_ACCEPT_ESM = 0xC4
BEARER_RESOURCE_MODIFICATION_REQUEST_ESM = 0xC5
BEARER_RESOURCE_MODIFICATION_ACCEPT_ESM = 0xC6
BEARER_RESOURCE_MODIFICATION_REJECT_ESM = 0xC7
DEACTIVATE_EPS_BEARER_CONTEXT_REQUEST_ESM_V2 = 0xC8


class NasError(Exception):
    """The bytes are not a NAS message this implementation can read."""


@dataclass
class NasHeader:
    protocol_discriminator: int
    security_header_type: int
    spare: int
    message_type: int

    def encode(self) -> bytes:
        octet0 = (self.protocol_discriminator & 0x0F) | ((self.security_header_type << 4) & 0xF0)
        octet1 = self.message_type
        return bytes([octet0, octet1])


def decode_header(data: bytes) -> NasHeader:
    if len(data) < 2:
        raise NasError("NAS header is at least 2 octets")
    octet0 = data[0]
    octet1 = data[1]
    return NasHeader(
        protocol_discriminator=octet0 & 0x0F,
        security_header_type=(octet0 >> 4) & 0x0F,
        spare=0,
        message_type=octet1,
    )


# ---------------------------------------------------------------------------
# NAS key derivation (TS 33.401 Annex A)
# ---------------------------------------------------------------------------

def derive_nas_keys(kasme: bytes, count: int = 0, bearer: int = 0,
                    direction: int = 0) -> Tuple[bytes, bytes]:
    """Derive KS_NAS_enc/KS_NAS_int from KASME per TS 33.401 A.7.

    The KDF is TS 33.220 Annex B.2. FC=0x15, P0 is the algorithm type
    distinguisher (0x01 NAS-enc-alg / 0x02 NAS-int-alg), P1 is the algorithm
    identity (EEA2/EIA2 = 0x02), and the 128 least significant bits of the
    256-bit KDF output form the key. The NAS COUNT/bearer/direction are not
    inputs to A.7; they are part of the MAC/cipher input, not the key. The
    extra arguments are accepted for call-site compatibility.
    """
    enc = kdf(kasme, 0x15, b"\x01", b"\x02")[16:]
    int_key = kdf(kasme, 0x15, b"\x02", b"\x02")[16:]
    return enc, int_key


# ---------------------------------------------------------------------------
# EMM messages
# ---------------------------------------------------------------------------

def attach_accept(tai: bytes, eps_bearer_id: int = 5, pdn_ipv4: str = "10.60.0.2",
                  apn: str = "internet", pti: int = 1,
                  m_tmsi: bytes = b"\x00\x00\x00\x01") -> bytes:
    """Attach Accept, TS 24.301 8.2.1. tai is PLMN (3 octets) + TAC (2 octets)."""
    esm = activate_default_eps_bearer_context_request(
        eps_bearer_id=eps_bearer_id, pdn_ipv4=pdn_ipv4, apn=apn, pti=pti)
    plmn = tai[:3]
    guti = b"\xf6" + plmn + b"\x00\x01" + b"\x01" + m_tmsi   # MMEGI 1, MMEC 1
    return (bytes([PROTOCOL_DISCRIMINATOR_EMM, ATTACH_ACCEPT,
                   ATTACH_RESULT_EPS,            # EPS only
                   0x49])                        # T3412 = 54 minutes
            + bytes([6, 0x00]) + tai             # TAI list: one TAI
            + len(esm).to_bytes(2, "big") + esm  # ESM message container (LV-E)
            + bytes([0x50, len(guti)]) + guti)   # GUTI


def authentication_request(rand: bytes, autn: bytes,
                           ksi: int = 0) -> bytes:
    """Encode Authentication Request (TS 24.301 9.4.1.2)."""
    parts = bytearray()

    parts.append(PROTOCOL_DISCRIMINATOR_EMM | (SECURITY_HEADER_PLAIN << 4))
    parts.append(AUTHENTICATION_REQUEST)

    # NAS key set identifier (9.9.3.21): bits 1-3 = KSI, bits 4-8 = spare.
    # KSI=0 must match the Security Mode Command KSI so the UE accepts it.
    parts.append((ksi & 0x07) | 0xF0)

    # Authentication parameter RAND (9.9.3.2): 16 octets (fixed-length, no length octet per srsRAN packing)
    parts.extend(rand)

    # Authentication parameter AUTN length (9.9.3.3): 0x10 = 16 octets.
    # srsRAN reads this octet between RAND and AUTN.
    parts.append(len(autn))

    # Authentication parameter AUTN (9.9.3.3): 16 octets (fixed-length, no length octet per srsRAN packing)
    parts.extend(autn)

    return bytes(parts)


def security_mode_command(ks_nas_int: bytes, ks_nas_enc: bytes,
                          selected_enc: int = NEA_EEA2_AES,
                          selected_int: int = NIA_EIA2_AES,
                          ksi: int = 0,
                          replayed_ue_security_capabilities: bytes = b"") -> bytes:
    """Encode Security Mode Command (TS 24.301 9.4.4.2).

    srsUE requires INTEGRITY_WITH_NEW_EPS_SECURITY_CONTEXT (0x04) header for
    Security Mode Command (nas.cc:510-525 drops PLAIN_NAS SMC). The outer
    header carries a 4-byte EIA2 MAC and sequence number; the inner message
    uses PLAIN_NAS header. MAC is computed over seq_number || inner_message
    using KS_NAS_int (TS 33.401 Annex B / 128-EIA2).
    """
    from corelib.milenage import nia2_mac

    if not replayed_ue_security_capabilities:
        replayed_ue_security_capabilities = bytes([1 << 5, 1 << 5, 1 << 5, 1 << 5])

    # Build inner message (PLAIN_NAS header inside integrity protection)
    inner = bytearray()
    inner.append(PROTOCOL_DISCRIMINATOR_EMM | (SECURITY_HEADER_PLAIN << 4))  # 0x70
    inner.append(SECURITY_MODE_COMMAND)  # 0x5D
    inner.append((selected_enc << 4) | selected_int)  # Selected NAS algs
    inner.append((0 << 3) | (ksi & 0x07))  # NAS KSI & spare (tsc_flag=0)
    inner.append(len(replayed_ue_security_capabilities))
    inner.extend(replayed_ue_security_capabilities)

    # MAC input: sequence number (0x00) + inner message
    seq_num = 0x00
    mac_input = bytes([seq_num]) + bytes(inner)

    # Compute 4-byte EIA2 MAC over seq_num || inner_message
    if selected_int == NIA_EIA0_NULL:
        mac = bytes(4)
    else:
        mac = nia2_mac(ks_nas_int, count=0, bearer=0, direction=1, data=mac_input)

    # Outer message: PD|sec_hdr_type | MAC(4) | seq_num(1) | inner_message
    parts = bytearray()
    parts.append(PROTOCOL_DISCRIMINATOR_EMM |
                 (SECURITY_HEADER_TYPE_INTEGRITY_WITH_NEW_EPS_SECURITY_CONTEXT << 4))  # 0x47
    parts.extend(mac)
    parts.append(seq_num)
    parts.extend(inner)

    return bytes(parts)


def activate_default_eps_bearer_context_request(
    eps_bearer_id: int = 5, pdn_ipv4: str = "10.60.0.2",
    apn: str = "internet", pti: int = 1) -> bytes:
    """Activate Default EPS Bearer Context Request, TS 24.301 8.3.6.

    Packed per srsRAN's ESM container expectation (validated against srsUE's
    decoder): EBI (high nibble, low nibble = 0x02 ESM PD), PTI, ESM type 0xC1,
    EPS QoS (len, QCI), APN (len, label-encoded), PDN address (len, type 1, addr).
    """
    name = b"".join(bytes([len(x)]) + x.encode("ascii") for x in apn.split("."))
    addr = bytes(int(x) for x in pdn_ipv4.split("."))
    return (bytes([(eps_bearer_id << 4) | 0x02, pti, 0xC1])  # EBI | ESM PD, PTI, type
            + bytes([1, 9])                                  # EPS QoS: QCI 9
            + bytes([len(name)]) + name                      # APN
            + bytes([5, 0x01]) + addr)                       # PDN address: IPv4


def parse_attach_complete(data: bytes) -> bool:
    """Parse Attach Complete (TS 24.301 9.2.1.3). Returns True if valid."""
    if len(data) < 2:
        return False
    header = decode_header(data)
    return (header.protocol_discriminator == PROTOCOL_DISCRIMINATOR_EMM
            and header.message_type == ATTACH_COMPLETE)


def parse_authentication_response(data: bytes) -> Optional[bytes]:
    """Parse Authentication Response (TS 24.301 9.4.1.3). Returns RES*."""
    if len(data) < 4:
        return None
    header = decode_header(data)
    if header.message_type != AUTHENTICATION_RESPONSE:
        return None
    # Authentication parameter RES* (9.9.3.5): variable length
    offset = 2
    if offset >= len(data):
        return None
    length = data[offset]
    offset += 1
    if offset + length > len(data):
        return None
    return bytes(data[offset:offset + length])


def parse_authentication_failure(data: bytes) -> Tuple[Optional[int], Optional[bytes]]:
    """Parse Authentication Failure (TS 24.301 9.4.1.4).

    Returns (emm_cause, auth_fail_param) where auth_fail_param is AUTS on synch
    failure, or None otherwise.
    """
    if len(data) < 4:
        return None, None
    header = decode_header(data)
    if header.message_type != AUTHENTICATION_FAILURE:
        return None, None
    offset = 2
    if offset >= len(data):
        return None, None
    emm_cause = data[offset]
    offset += 1
    # Authentication Failure Parameter (9.9.3.1): optional AUTS (14 octets)
    auth_fail_param = None
    if offset < len(data):
        length = data[offset]
        offset += 1
        if offset + length <= len(data):
            auth_fail_param = bytes(data[offset:offset + length])
    return emm_cause, auth_fail_param


def parse_security_mode_complete(data: bytes) -> bool:
    """Parse Security Mode Complete (TS 24.301 9.4.4.3)."""
    if len(data) < 2:
        return False
    header = decode_header(data)
    return (header.protocol_discriminator == PROTOCOL_DISCRIMINATOR_EMM
            and header.message_type == SECURITY_MODE_COMPLETE)


def parse_ue_network_capability(data: bytes) -> bytes:
    """Extract the UE network capability IE value from an Attach Request.

    Returns the raw capability bytes (EEA/EIA/UEA/UIA bitmaps) or empty
    bytes if not present.
    """
    if len(data) < 4:
        return b""
    if data[0] & 0x0F != PROTOCOL_DISCRIMINATOR_EMM:
        return b""
    if data[1] != ATTACH_REQUEST:
        return b""
    # Skip EPS attach type + KSI (1 octet) then EPS mobile identity (LV)
    idx = 2  # attach type + KSI
    idx += 1
    if idx >= len(data):
        return b""
    # EPS mobile identity: length octet + value
    if idx + 1 > len(data):
        return b""
    id_len = data[idx]
    idx += 1 + id_len
    # UE network capability: LV format (length + value) without IEI,
    # or TLV with IEI 0x58.
    if idx >= len(data):
        return b""
    if data[idx] == 0x58 and idx + 2 < len(data):
        ie_len = data[idx + 1]
        if idx + 2 + ie_len <= len(data):
            return bytes(data[idx + 2:idx + 2 + ie_len])
    # LV format: first byte is length
    ie_len = data[idx]
    if ie_len > 0 and idx + 1 + ie_len <= len(data):
        return bytes(data[idx + 1:idx + 1 + ie_len])
    return b""
def protect_downlink(plain_nas: bytes, ks_nas_int: bytes, ks_nas_enc: bytes,
                    count: int = 1, bearer: int = 0) -> bytes:
    """Protect a downlink NAS message: cipher with EEA2, MAC with EIA2.

    Returns: header(0x27) | MAC(4) | SN(1) | ciphertext
    """
    from corelib.milenage import nea2_encrypt, nia2_mac

    seq_num = count & 0xFF
    # Cipher the plain NAS with EEA2 (downlink, direction=1)
    ciphertext = nea2_encrypt(ks_nas_enc, count=count, bearer=bearer,
                              direction=1, data=plain_nas)
    # MAC over seq_num || ciphertext (downlink, direction=1)
    mac_input = bytes([seq_num]) + ciphertext
    mac = nia2_mac(ks_nas_int, count=count, bearer=bearer, direction=1,
                   data=mac_input)
    parts = bytearray()
    parts.append(PROTOCOL_DISCRIMINATOR_EMM | (0x02 << 4))  # 0x27
    parts.extend(mac[:4])
    parts.append(seq_num)
    parts.extend(ciphertext)
    return bytes(parts)


def parse_activate_default_eps_bearer_context_accept(data: bytes) -> bool:
    """Parse Activate Default EPS Bearer Context Accept (TS 24.301 9.4.1.3)."""
    if len(data) < 2:
        return False
    header = decode_header(data)
    if header.message_type != ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_ACCEPT:
        return False
    # ESM message container: check message type = 0xC1
    offset = 2
    if offset >= len(data):
        return False
    esm_type = data[offset]
    return esm_type == ACTIVATE_DEFAULT_EPS_BEARER_CONTEXT_ACCEPT_ESM


def identity_request(identity_type: int = 1) -> bytes:
    """Encode Identity Request (TS 24.301 9.4.18). identity_type=1 => IMSI."""
    parts = bytearray()
    parts.append(PROTOCOL_DISCRIMINATOR_EMM | (SECURITY_HEADER_PLAIN << 4))
    parts.append(IDENTITY_REQUEST)
    parts.append((identity_type & 0x0F) | 0xF0)  # Identity type + spare
    return bytes(parts)


def imsi_from_identity_response(data: bytes) -> Optional[str]:
    """Extract IMSI from Identity Response (TS 24.301 9.4.19).
    
    Expects plain (unprotected) NAS PDU: header | message_type(0x56) |
    KSI_and_spare | Mobile Identity IE (type 0x11 = IMSI).
    
    Mobile Identity IE per TS 24.301 9.9.2.3:
      Octet 1: Type of Identity (bits 1-3), odd/even (bit 4), spare (bits 5-8)
      Octets 2-n: digits packed BCD, two digits per octet.
    
    Returns IMSI string or None.
    """
    if len(data) < 4:
        return None
    header = decode_header(data)
    if header.message_type != IDENTITY_RESPONSE:
        return None
    # Mobile Identity IE starts at octet 3 (after PD|msg_type + KSI_spare)
    offset = 3
    if offset >= len(data):
        return None
    # Mobile Identity IEI would be 0x11 for IMSI if present as a full IE;
    # srsRAN sends just the value part without IEI in some cases. Skip the
    # Type-of-Identity byte.
    type_octet = data[offset]
    type_of_identity = type_octet & 0x07
    if type_of_identity != 1:  # 1 = IMSI
        return None
    odd_even = (type_octet >> 4) & 0x01
    offset += 1
    if offset >= len(data):
        return None
    # Digits are BCD-packed: high nibble = digit, low nibble = digit.
    # Number of digit pairs = remaining octets. Odd/even indicates whether
    # the last nibble is used.
    remaining = len(data) - offset
    if remaining == 0:
        return None
    digits = []
    for b in data[offset:]:
        digits.append(str(b >> 4))
        digits.append(str(b & 0x0F))
    num_digits = len(digits) - 1 if odd_even else len(digits)
    # Spare nibbles in the last octet (if odd) are F; strip them.
    digits = [d for d in digits if d != "F"]
    if len(digits) < num_digits:
        return None
    imsi = "".join(digits[:num_digits])
    return imsi if imsi else None


def service_reject(cause: int = 0x2F) -> bytes:
    """Encode Service Reject (TS 24.301 9.4.18).
    
    cause: EMM cause code (default 0x2F = Protocol error, unspecified)
    """
    parts = bytearray()
    parts.append(PROTOCOL_DISCRIMINATOR_EMM | (SECURITY_HEADER_PLAIN << 4))
    parts.append(0x4E)  # SERVICE_REJECT
    parts.append(cause)
    return bytes(parts)
