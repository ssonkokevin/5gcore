"""NGAP (TS 38.413) APER codec and the NG Setup procedure subset.

This module handles NG Setup Request parsing and builds its Response or
Failure. SCTP association management and subsequent UE procedures are outside
its scope.
"""

from __future__ import annotations

import copy
import ipaddress
import logging
import threading
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from pycrate_asn1dir.NGAP import NGAP_IEs, NGAP_PDU_Descriptions

logger = logging.getLogger("ngap")

_CODEC_LOCK = threading.RLock()
_PDU = NGAP_PDU_Descriptions.NGAP_PDU

INITIATING = "initiatingMessage"
SUCCESSFUL = "successfulOutcome"
UNSUCCESSFUL = "unsuccessfulOutcome"

PROC_NG_SETUP = 21
PROC_DOWNLINK_NAS_TRANSPORT = 4
PROC_INITIAL_UE_MESSAGE = 15
PROC_UPLINK_NAS_TRANSPORT = 46
PROC_PDU_SESSION_RESOURCE_SETUP = 29
PROC_PDU_SESSION_RESOURCE_RELEASE = 28
PROC_INITIAL_CONTEXT_SETUP = 14
PROC_UE_CONTEXT_RELEASE_REQUEST = 42
PROC_UE_CONTEXT_RELEASE = 41
PROC_PAGING = 24

IE_AMF_UE_NGAP_ID = 10
IE_AMF_NAME = 1
IE_CAUSE = 15
IE_DEFAULT_PAGING_DRX = 21
IE_GLOBAL_RAN_NODE_ID = 27
IE_NAS_PDU = 38
IE_PLMN_SUPPORT_LIST = 80
IE_RAN_UE_NGAP_ID = 85
IE_RELATIVE_AMF_CAPACITY = 86
IE_SERVED_GUAMI_LIST = 96
IE_SUPPORTED_TA_LIST = 102
IE_RRC_ESTABLISHMENT_CAUSE = 90
IE_USER_LOCATION_INFORMATION = 121
IE_UE_NGAP_IDS = 114
IE_PDU_SESSION_RESOURCE_TO_RELEASE_LIST = 79
IE_PDU_SESSION_RESOURCE_SETUP_LIST_SUREQ = 74
IE_PDU_SESSION_RESOURCE_SETUP_LIST_SURES = 75
IE_UE_AGGREGATE_MAXIMUM_BIT_RATE = 110
IE_PDU_SESSION_RESOURCE_LIST_CXT_REL_REQ = 133
IE_UE_PAGING_ID = 115
IE_PAGING_DRX = 50
IE_TAI_LIST_FOR_PAGING = 103

MAX_PDU_LENGTH = 1024 * 1024
MAX_NAS_PDU_LENGTH = 65535


class NgapError(ValueError):
    """The bytes are not a supported NGAP message or cannot be encoded."""


@dataclass(frozen=True)
class NgapMessage:
    kind: str
    procedure: int
    criticality: str
    name: str
    ies: List[Tuple[int, str, str, Any]] = field(default_factory=list)

    def ie(self, type_name: str) -> Optional[Any]:
        for _, _, name, value in self.ies:
            if name == type_name:
                return value
        return None


@dataclass(frozen=True)
class InitialUEMessage:
    ran_ue_ngap_id: int
    nas_pdu: bytes
    user_location: Any


@dataclass(frozen=True)
class UplinkNASTransport:
    amf_ue_ngap_id: int
    ran_ue_ngap_id: int
    nas_pdu: bytes


@dataclass(frozen=True)
class UeContextReleaseRequest:
    amf_ue_ngap_id: int
    ran_ue_ngap_id: Optional[int] = None
    cause: Any = None
    pdu_session_ids: Tuple[int, ...] = ()


@dataclass(frozen=True)
class PduSessionResourceSetupResult:
    pdu_session_id: int
    dl_ipv4: str
    dl_teid: int
    qfis: Tuple[int, ...] = ()


@dataclass(frozen=True)
class PduSessionResourceSetupResponse:
    amf_ue_ngap_id: int
    ran_ue_ngap_id: int
    results: Tuple[PduSessionResourceSetupResult, ...] = ()
    failed_session_ids: Tuple[int, ...] = ()


@dataclass(frozen=True)
class NGSetupConfig:
    plmn: bytes
    sst: bytes = b"\x01"
    sd: Optional[bytes] = None
    name: str = "hamiltel-amf"
    region_id: int = 1
    set_id: int = 1
    pointer: int = 0
    relative_capacity: int = 255

    def __post_init__(self) -> None:
        _check_plmn(self.plmn)
        _check_octets(self.sst, "an S-NSSAI SST", 1, 1)
        if self.sd is not None:
            _check_octets(self.sd, "an S-NSSAI SD", 3, 3)
        _check_name(self.name, "an AMF name")
        _check_id(self.region_id, 0xFF, "an AMF region ID")
        _check_id(self.set_id, 0x3FF, "an AMF set ID")
        _check_id(self.pointer, 0x3F, "an AMF pointer")
        _check_id(self.relative_capacity, 0xFF, "relative AMF capacity")


def plmn_identity(mcc: str, mnc: str) -> bytes:
    """Encode a 3-digit MCC and 2- or 3-digit MNC as PLMN-Identity."""
    if (not isinstance(mcc, str) or len(mcc) != 3
            or not all(char in "0123456789" for char in mcc)):
        raise NgapError("MCC must contain exactly three decimal digits")
    if (not isinstance(mnc, str) or len(mnc) not in (2, 3)
            or not all(char in "0123456789" for char in mnc)):
        raise NgapError("MNC must contain two or three decimal digits")
    mnc3 = int(mnc[2]) if len(mnc) == 3 else 0xF
    return bytes((
        (int(mcc[1]) << 4) | int(mcc[0]),
        (mnc3 << 4) | int(mcc[2]),
        (int(mnc[1]) << 4) | int(mnc[0]),
    ))


def _check_plmn(value: bytes) -> bytes:
    if not isinstance(value, (bytes, bytearray)) or len(value) != 3:
        raise NgapError("a PLMN identity is three octets")
    return bytes(value)


def _check_id(value: int, maximum: int, label: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise NgapError(f"{label} is an integer")
    if not 0 <= value <= maximum:
        raise NgapError(f"{label} {value} is outside 0..{maximum}")
    return value


def _check_octets(value: bytes, label: str, low: int, high: int) -> bytes:
    if not isinstance(value, (bytes, bytearray)):
        raise NgapError(f"{label} is an octet string")
    if not low <= len(value) <= high:
        raise NgapError(f"{label} is {low}..{high} octets, not {len(value)}")
    return bytes(value)


def _check_name(value: str, label: str) -> str:
    if not isinstance(value, str) or not 1 <= len(value) <= 150:
        raise NgapError(f"{label} is a string of 1..150 characters")
    if not all(32 <= ord(ch) <= 126 for ch in value):
        raise NgapError(f"{label} is a printable string")
    return value


def _ie(ie_id: int, criticality: str, type_name: str, value: Any) -> Dict[str, Any]:
    return {
        "id": ie_id,
        "criticality": criticality,
        "value": (type_name, value),
    }


def _encode(
    kind: str,
    name: str,
    ies: List[Dict[str, Any]],
    procedure: int = PROC_NG_SETUP,
    criticality: str = "reject",
) -> bytes:
    try:
        with _CODEC_LOCK:
            _PDU.set_val((kind, {
                "procedureCode": procedure,
                "criticality": criticality,
                "value": (name, {"protocolIEs": ies}),
            }))
            return _PDU.to_aper()
    except Exception as exc:
        raise NgapError(f"{name} could not be encoded: {exc}") from exc


def parse(data: bytes) -> NgapMessage:
    if not isinstance(data, (bytes, bytearray)) or not data:
        raise NgapError("an NGAP PDU is non-empty bytes")
    if len(data) > MAX_PDU_LENGTH:
        raise NgapError(f"an NGAP PDU is limited to {MAX_PDU_LENGTH} octets")
    try:
        with _CODEC_LOCK:
            _PDU.from_aper(bytes(data))
            decoded = _PDU.get_val()
    except Exception as exc:
        raise NgapError(f"NGAP PDU could not be decoded: {exc}") from exc

    try:
        kind, outer = decoded
        procedure = outer["procedureCode"]
        criticality = outer["criticality"]
        name, body = outer["value"]
        ies = [
            (
                item["id"],
                item["criticality"],
                item["value"][0],
                item["value"][1],
            )
            for item in body["protocolIEs"]
        ]
    except (KeyError, TypeError, ValueError) as exc:
        raise NgapError(f"decoded NGAP PDU has an invalid shape: {exc}") from exc

    return NgapMessage(kind, procedure, criticality, name, ies)


def ng_setup_response(config: NGSetupConfig) -> bytes:
    """Build the mandatory NG Setup Response IEs for this AMF's PLMN/slice."""
    snssai: Dict[str, bytes] = {"sST": _check_octets(config.sst, "an S-NSSAI SST", 1, 1)}
    if config.sd is not None:
        snssai["sD"] = _check_octets(config.sd, "an S-NSSAI SD", 3, 3)
    return _encode(SUCCESSFUL, "NGSetupResponse", [
        _ie(IE_AMF_NAME, "reject", "AMFName",
            _check_name(config.name, "an AMF name")),
        _ie(IE_SERVED_GUAMI_LIST, "reject", "ServedGUAMIList", [{
            "gUAMI": {
                "pLMNIdentity": _check_plmn(config.plmn),
                "aMFRegionID": (config.region_id, 8),
                "aMFSetID": (config.set_id, 10),
                "aMFPointer": (config.pointer, 6),
            },
        }]),
        _ie(IE_RELATIVE_AMF_CAPACITY, "ignore", "RelativeAMFCapacity",
            config.relative_capacity),
        _ie(IE_PLMN_SUPPORT_LIST, "reject", "PLMNSupportList", [{
            "pLMNIdentity": _check_plmn(config.plmn),
            "sliceSupportList": [{"s-NSSAI": snssai}],
        }]),
    ])


def ng_setup_failure(cause: Tuple[str, str] = ("misc", "unspecified")) -> bytes:
    if not isinstance(cause, tuple) or len(cause) != 2:
        raise NgapError("an NG Setup failure cause is a (category, value) pair")
    return _encode(UNSUCCESSFUL, "NGSetupFailure", [
        _ie(IE_CAUSE, "ignore", "Cause", cause),
    ])


def handle_ng_setup_request(data: bytes, config: NGSetupConfig) -> bytes:
    """Validate the mandatory request IEs and return a success or failure PDU."""
    message = parse(data)
    if (message.kind, message.procedure, message.name) != (
            INITIATING, PROC_NG_SETUP, "NGSetupRequest"):
        raise NgapError("expected an initiating NGSetupRequest")

    by_id: Dict[int, Tuple[str, str, Any]] = {}
    for ie_id, criticality, type_name, value in message.ies:
        if ie_id in by_id:
            raise NgapError(f"NGSetupRequest contains duplicate IE id {ie_id}")
        by_id[ie_id] = (criticality, type_name, value)
    for required_id in (
            IE_GLOBAL_RAN_NODE_ID, IE_SUPPORTED_TA_LIST, IE_DEFAULT_PAGING_DRX):
        if required_id not in by_id:
            raise NgapError(f"NGSetupRequest is missing mandatory IE id {required_id}")

    expected_criticalities = {
        IE_GLOBAL_RAN_NODE_ID: "reject",
        IE_SUPPORTED_TA_LIST: "reject",
        IE_DEFAULT_PAGING_DRX: "ignore",
    }
    for ie_id, expected in expected_criticalities.items():
        if by_id[ie_id][0] != expected:
            raise NgapError(f"NGSetupRequest IE id {ie_id} has invalid criticality")

    if by_id[IE_GLOBAL_RAN_NODE_ID][1] != "GlobalRANNodeID":
        raise NgapError("NGSetupRequest GlobalRANNodeID IE has the wrong type")
    if by_id[IE_DEFAULT_PAGING_DRX][1] != "PagingDRX":
        raise NgapError("NGSetupRequest DefaultPagingDRX IE has the wrong type")
    if by_id[IE_SUPPORTED_TA_LIST][1] != "SupportedTAList":
        raise NgapError("NGSetupRequest SupportedTAList IE has the wrong type")

    supported_tas = by_id[IE_SUPPORTED_TA_LIST][2]
    if not isinstance(supported_tas, list):
        raise NgapError("NGSetupRequest SupportedTAList is not a list")
    plmn_supported = False
    config_bytes = bytes(config.plmn)
    for tai in supported_tas:
        if not isinstance(tai, dict) or not isinstance(tai.get("broadcastPLMNList"), list):
            raise NgapError("NGSetupRequest contains a malformed SupportedTAItem")
        for broadcast_plmn in tai["broadcastPLMNList"]:
            if isinstance(broadcast_plmn, dict):
                plmn_val = broadcast_plmn.get("pLMNIdentity")
                logger.debug(
                    "PLMN compare: broadcast=%r (type=%s), config=%r (type=%s)",
                    plmn_val, type(plmn_val).__name__, config.plmn, type(config.plmn).__name__,
                )
                plmn_bytes = None
                if isinstance(plmn_val, (bytes, bytearray)):
                    plmn_bytes = bytes(plmn_val)
                elif isinstance(plmn_val, (list, tuple)):
                    try:
                        plmn_bytes = bytes(int(b) & 0xFF for b in plmn_val)
                    except (TypeError, ValueError):
                        plmn_bytes = None
                if plmn_bytes is not None and plmn_bytes == config_bytes:
                    plmn_supported = True
                    break

    if not plmn_supported:
        return ng_setup_failure(("misc", "unknown-PLMN-or-SNPN"))
    return ng_setup_response(config)


def parse_initial_ue_message(data: bytes) -> InitialUEMessage:
    """Validate the mandatory IEs needed to dispatch an InitialUEMessage."""
    message = parse(data)
    if (message.kind, message.procedure, message.name) != (
        INITIATING,
        PROC_INITIAL_UE_MESSAGE,
        "InitialUEMessage",
    ):
        raise NgapError("expected an initiating InitialUEMessage")

    by_id: Dict[int, Tuple[str, str, Any]] = {}
    for ie_id, criticality, type_name, value in message.ies:
        if ie_id in by_id:
            raise NgapError(f"InitialUEMessage contains duplicate IE id {ie_id}")
        by_id[ie_id] = (criticality, type_name, value)

    required = {
        IE_RAN_UE_NGAP_ID: ("reject", "RAN-UE-NGAP-ID"),
        IE_NAS_PDU: ("reject", "NAS-PDU"),
        IE_USER_LOCATION_INFORMATION: ("reject", "UserLocationInformation"),
        IE_RRC_ESTABLISHMENT_CAUSE: ("ignore", "RRCEstablishmentCause"),
    }
    for ie_id, (criticality, type_name) in required.items():
        if ie_id not in by_id:
            raise NgapError(f"InitialUEMessage is missing mandatory IE id {ie_id}")
        actual_criticality, actual_type, _ = by_id[ie_id]
        if actual_criticality != criticality or actual_type != type_name:
            raise NgapError(f"InitialUEMessage IE id {ie_id} has an invalid type or criticality")

    ran_ue_ngap_id = by_id[IE_RAN_UE_NGAP_ID][2]
    nas_pdu = by_id[IE_NAS_PDU][2]
    user_location = by_id[IE_USER_LOCATION_INFORMATION][2]
    if (not isinstance(ran_ue_ngap_id, int) or isinstance(ran_ue_ngap_id, bool)
            or not 0 <= ran_ue_ngap_id <= 0xFFFFFFFF):
        raise NgapError("InitialUEMessage RAN-UE-NGAP-ID is outside 0..2^32-1")
    if not isinstance(nas_pdu, (bytes, bytearray)) or not 1 <= len(nas_pdu) <= MAX_NAS_PDU_LENGTH:
        raise NgapError(f"InitialUEMessage NAS-PDU must contain 1..{MAX_NAS_PDU_LENGTH} octets")
    if not isinstance(user_location, tuple) or len(user_location) != 2:
        raise NgapError("InitialUEMessage UserLocationInformation has an invalid shape")

    return InitialUEMessage(
        ran_ue_ngap_id=ran_ue_ngap_id,
        nas_pdu=bytes(nas_pdu),
        user_location=user_location,
    )


def initial_ue_message(
    ran_ue_ngap_id: int,
    nas_pdu: bytes,
    user_location: Any,
) -> bytes:
    """Encode NGAP InitialUEMessage (initiating, proc 15).

    Carries the RAN UE NGAP ID, the NAS-PDU and the User Location
    Information. Used by the gNB to signal a new or resumed UE context.
    """
    _check_id(ran_ue_ngap_id, 0xFFFFFFFF, "a RAN UE NGAP ID")
    if not isinstance(nas_pdu, (bytes, bytearray)) or not 1 <= len(nas_pdu) <= MAX_NAS_PDU_LENGTH:
        raise NgapError(f"a NAS-PDU must contain 1..{MAX_NAS_PDU_LENGTH} octets")
    return _encode(
        INITIATING,
        "InitialUEMessage",
        [
            _ie(IE_RAN_UE_NGAP_ID, "reject", "RAN-UE-NGAP-ID", ran_ue_ngap_id),
            _ie(IE_NAS_PDU, "reject", "NAS-PDU", bytes(nas_pdu)),
            _ie(IE_USER_LOCATION_INFORMATION, "reject", "UserLocationInformation", user_location),
            _ie(IE_RRC_ESTABLISHMENT_CAUSE, "ignore", "RRCEstablishmentCause", "emergency"),
        ],
        procedure=PROC_INITIAL_UE_MESSAGE,
        criticality="ignore",
    )


def downlink_nas_transport(
    amf_ue_ngap_id: int,
    ran_ue_ngap_id: int,
    nas_pdu: bytes,
) -> bytes:
    """Encode NGAP DownlinkNASTransport for an existing UE association."""
    _check_id(amf_ue_ngap_id, (1 << 40) - 1, "an AMF UE NGAP ID")
    _check_id(ran_ue_ngap_id, (1 << 32) - 1, "a RAN UE NGAP ID")
    if not isinstance(nas_pdu, (bytes, bytearray)) or not 1 <= len(nas_pdu) <= MAX_NAS_PDU_LENGTH:
        raise NgapError(f"a NAS-PDU must contain 1..{MAX_NAS_PDU_LENGTH} octets")
    return _encode(
        INITIATING,
        "DownlinkNASTransport",
        [
            _ie(IE_AMF_UE_NGAP_ID, "reject", "AMF-UE-NGAP-ID", amf_ue_ngap_id),
            _ie(IE_RAN_UE_NGAP_ID, "reject", "RAN-UE-NGAP-ID", ran_ue_ngap_id),
            _ie(IE_NAS_PDU, "reject", "NAS-PDU", bytes(nas_pdu)),
        ],
        procedure=PROC_DOWNLINK_NAS_TRANSPORT,
        criticality="ignore",
    )


def paging(fiveg_guti: bytes, plmn: bytes, tac: bytes = b"\x00\x00\x01") -> bytes:
    """Encode NGAP Paging for a UE identified by its retained 5G-GUTI."""
    if not isinstance(fiveg_guti, (bytes, bytearray)) or len(fiveg_guti) != 11:
        raise NgapError("Paging requires an 11-octet 5G-GUTI")
    plmn = _check_plmn(plmn)
    if not isinstance(tac, (bytes, bytearray)) or len(tac) != 3:
        raise NgapError("Paging TAC is three octets")
    packed = int.from_bytes(fiveg_guti[5:7], "big")
    identity = ("fiveG-S-TMSI", {
        "aMFSetID": (packed >> 6, 10),
        "aMFPointer": (packed & 0x3F, 6),
        "fiveG-TMSI": bytes(fiveg_guti[7:11]),
    })
    return _encode(INITIATING, "Paging", [
        _ie(IE_UE_PAGING_ID, "ignore", "UEPagingIdentity", identity),
        _ie(IE_PAGING_DRX, "ignore", "PagingDRX", "v128"),
        _ie(IE_TAI_LIST_FOR_PAGING, "ignore", "TAIListForPaging", [{
            "tAI": {"pLMNIdentity": plmn, "tAC": bytes(tac)},
        }]),
    ], procedure=PROC_PAGING, criticality="ignore")


def parse_uplink_nas_transport(data: bytes) -> UplinkNASTransport:
    message = parse(data)
    if (message.kind, message.procedure, message.name) != (
        INITIATING,
        PROC_UPLINK_NAS_TRANSPORT,
        "UplinkNASTransport",
    ):
        raise NgapError("expected an initiating UplinkNASTransport")

    by_id: Dict[int, Tuple[str, str, Any]] = {}
    for ie_id, criticality, type_name, value in message.ies:
        if ie_id in by_id:
            raise NgapError(f"UplinkNASTransport contains duplicate IE id {ie_id}")
        by_id[ie_id] = (criticality, type_name, value)

    required = {
        IE_AMF_UE_NGAP_ID: ("reject", "AMF-UE-NGAP-ID"),
        IE_RAN_UE_NGAP_ID: ("reject", "RAN-UE-NGAP-ID"),
        IE_NAS_PDU: ("reject", "NAS-PDU"),
        IE_USER_LOCATION_INFORMATION: ("ignore", "UserLocationInformation"),
    }
    for ie_id, (criticality, type_name) in required.items():
        if ie_id not in by_id:
            raise NgapError(f"UplinkNASTransport is missing mandatory IE id {ie_id}")
        actual_criticality, actual_type, _ = by_id[ie_id]
        if actual_criticality != criticality or actual_type != type_name:
            raise NgapError(f"UplinkNASTransport IE id {ie_id} has an invalid type or criticality")

    amf_ue_ngap_id = by_id[IE_AMF_UE_NGAP_ID][2]
    ran_ue_ngap_id = by_id[IE_RAN_UE_NGAP_ID][2]
    nas_pdu = by_id[IE_NAS_PDU][2]
    if (not isinstance(amf_ue_ngap_id, int) or isinstance(amf_ue_ngap_id, bool)
            or not 0 <= amf_ue_ngap_id <= (1 << 40) - 1):
        raise NgapError("UplinkNASTransport AMF-UE-NGAP-ID is outside 0..2^40-1")
    if (not isinstance(ran_ue_ngap_id, int) or isinstance(ran_ue_ngap_id, bool)
            or not 0 <= ran_ue_ngap_id <= 0xFFFFFFFF):
        raise NgapError("UplinkNASTransport RAN-UE-NGAP-ID is outside 0..2^32-1")
    if not isinstance(nas_pdu, (bytes, bytearray)) or not 1 <= len(nas_pdu) <= MAX_NAS_PDU_LENGTH:
        raise NgapError(f"UplinkNASTransport NAS-PDU must contain 1..{MAX_NAS_PDU_LENGTH} octets")

    return UplinkNASTransport(
        amf_ue_ngap_id=amf_ue_ngap_id,
        ran_ue_ngap_id=ran_ue_ngap_id,
        nas_pdu=bytes(nas_pdu),
    )


def ue_context_release_request(
    amf_ue_ngap_id: int,
    ran_ue_ngap_id: Optional[int] = None,
    cause: Tuple[str, str] = ("radioNetwork", "user-inactivity"),
    pdu_session_ids: Tuple[int, ...] = (),
) -> bytes:
    """Encode NGAP UEContextReleaseRequest (gNB-initiated release, proc 42)."""
    _check_id(amf_ue_ngap_id, (1 << 40) - 1, "an AMF UE NGAP ID")
    if not isinstance(cause, tuple) or len(cause) != 2:
        raise NgapError("a UE context release cause is a (category, value) pair")
    ies = [_ie(IE_AMF_UE_NGAP_ID, "reject", "AMF-UE-NGAP-ID", amf_ue_ngap_id)]
    if ran_ue_ngap_id is not None:
        _check_id(ran_ue_ngap_id, 0xFFFFFFFF, "a RAN UE NGAP ID")
        ies.append(_ie(IE_RAN_UE_NGAP_ID, "reject", "RAN-UE-NGAP-ID", ran_ue_ngap_id))
    if pdu_session_ids:
        items = []
        for psi in pdu_session_ids:
            _check_id(psi, 255, "a PDU session ID")
            items.append({"pDUSessionID": psi})
        ies.append(_ie(IE_PDU_SESSION_RESOURCE_LIST_CXT_REL_REQ, "reject",
                       "PDUSessionResourceListCxtRelReq", items))
    ies.append(_ie(IE_CAUSE, "ignore", "Cause", cause))
    return _encode(
        INITIATING,
        "UEContextReleaseRequest",
        ies,
        procedure=PROC_UE_CONTEXT_RELEASE_REQUEST,
        criticality="ignore",
    )


def parse_ue_context_release_request(data: bytes) -> UeContextReleaseRequest:
    """Parse a gNB-initiated UEContextReleaseRequest (TS 38.413, proc 42)."""
    message = parse(data)
    if (message.kind, message.procedure, message.name) != (
        INITIATING,
        PROC_UE_CONTEXT_RELEASE_REQUEST,
        "UEContextReleaseRequest",
    ):
        raise NgapError("expected an initiating UEContextReleaseRequest")

    by_name: Dict[str, Any] = {}
    by_id: Dict[int, Any] = {}
    for ie_id, _, type_name, value in message.ies:
        if type_name in by_name:
            raise NgapError(f"UEContextReleaseRequest contains duplicate IE {type_name}")
        by_name[type_name] = value
        by_id[ie_id] = value

    amf_ue_ngap_id = by_name.get("AMF-UE-NGAP-ID")
    if (not isinstance(amf_ue_ngap_id, int) or isinstance(amf_ue_ngap_id, bool)
            or not 0 <= amf_ue_ngap_id <= (1 << 40) - 1):
        raise NgapError("UEContextReleaseRequest AMF-UE-NGAP-ID is missing or invalid")
    ran_ue_ngap_id = by_name.get("RAN-UE-NGAP-ID")
    if ran_ue_ngap_id is not None and (
            not isinstance(ran_ue_ngap_id, int) or isinstance(ran_ue_ngap_id, bool)
            or not 0 <= ran_ue_ngap_id <= 0xFFFFFFFF):
        raise NgapError("UEContextReleaseRequest RAN-UE-NGAP-ID is invalid")

    session_ids: List[int] = []
    raw_sessions = by_name.get("PDUSessionResourceListCxtRelReq") or by_id.get(
        IE_PDU_SESSION_RESOURCE_LIST_CXT_REL_REQ
    )
    if isinstance(raw_sessions, list):
        for item in raw_sessions:
            if isinstance(item, dict):
                psi = item.get("pDUSessionID")
                if isinstance(psi, int) and not isinstance(psi, bool):
                    session_ids.append(psi)

    return UeContextReleaseRequest(
        amf_ue_ngap_id=amf_ue_ngap_id,
        ran_ue_ngap_id=ran_ue_ngap_id,
        # pycrate maps the Cause IE (id 15) by name for this procedure;
        # fall back to the raw id-15 value if the type name is unmapped.
        cause=by_name.get("Cause") or by_id.get(IE_CAUSE),
        pdu_session_ids=tuple(session_ids),
    )


# PDUSessionResourceSetupRequestTransfer IE ids (TS 38.413 Â§9.3.8):
# the transfer container is a ProtocolIE list encoded as an OCTET STRING.
_TRANSFER_IE_AMBR = 130
_TRANSFER_IE_SESSION_TYPE = 134
_TRANSFER_IE_QOS_FLOW_SETUP_LIST = 136
_TRANSFER_IE_UL_NGU_UP_TNL = 139


def _ipv4_bitstring(value: str) -> Tuple[int, int]:
    try:
        packed = ipaddress.IPv4Address(value).packed
    except ValueError as exc:
        raise NgapError(f"invalid IPv4 address: {value!r}") from exc
    return (int.from_bytes(packed, "big"), 32)


def _encode_session_transfer(
    cn_ipv4: str,
    cn_teid: int,
    *,
    qfi: int = 9,
    five_qi: int = 9,
    ambr_ul_bps: int = 1_000_000_000,
    ambr_dl_bps: int = 1_000_000_000,
) -> bytes:
    """APER-encode one PDUSessionResourceSetupRequestTransfer container."""
    _check_id(cn_teid, 0xFFFFFFFF, "a CN tunnel TEID")
    _check_id(qfi, 63, "a QFI")
    _check_id(five_qi, 63, "a 5QI")
    _check_id(ambr_ul_bps, (1 << 40) - 1, "an UL aggregate maximum bit rate")
    _check_id(ambr_dl_bps, (1 << 40) - 1, "a DL aggregate maximum bit rate")
    ies = [
        _ie(_TRANSFER_IE_AMBR, "ignore", "PDUSessionAggregateMaximumBitRate", {
            "pDUSessionAggregateMaximumBitRateDL": ambr_dl_bps,
            "pDUSessionAggregateMaximumBitRateUL": ambr_ul_bps,
        }),
        _ie(_TRANSFER_IE_SESSION_TYPE, "ignore", "PDUSessionType", "ipv4"),
        _ie(_TRANSFER_IE_QOS_FLOW_SETUP_LIST, "ignore", "QosFlowSetupRequestList", [{
            "qosFlowIdentifier": qfi,
            "qosFlowLevelQosParameters": {
                "qosCharacteristics": ("nonDynamic5QI", {"fiveQI": five_qi}),
                "allocationAndRetentionPriority": {
                    "priorityLevelARP": 8,
                    "pre-emptionCapability": "shall-not-trigger-pre-emption",
                    "pre-emptionVulnerability": "not-pre-emptable",
                },
            },
        }]),
        _ie(_TRANSFER_IE_UL_NGU_UP_TNL, "ignore", "UPTransportLayerInformation", (
            "gTPTunnel", {
                "transportLayerAddress": _ipv4_bitstring(cn_ipv4),
                "gTP-TEID": cn_teid.to_bytes(4, "big"),
            },
        )),
    ]
    try:
        with _CODEC_LOCK:
            transfer = copy.deepcopy(NGAP_IEs.PDUSessionResourceSetupRequestTransfer)
            transfer.set_val({"protocolIEs": ies})
            return transfer.to_aper()
    except Exception as exc:
        raise NgapError(f"PDUSessionResourceSetupRequestTransfer could not be encoded: {exc}") from exc


def pdu_session_resource_setup_request(
    amf_ue_ngap_id: int,
    ran_ue_ngap_id: int,
    pdu_session_id: int,
    nas_pdu: Optional[bytes],
    cn_ipv4: str,
    cn_teid: int,
    *,
    sst: int = 1,
    sd: bytes = b"\x01\x02\x03",
    qfi: int = 9,
    five_qi: int = 9,
    ambr_ul_bps: int = 1_000_000_000,
    ambr_dl_bps: int = 1_000_000_000,
) -> bytes:
    """Encode NGAP PDUSessionResourceSetupRequest (initiating, proc 29).

    Carries one session: the NAS Establishment Accept inside the
    setup item, plus the core-network (UPF N3) GTP tunnel endpoint
    in the transfer container.
    """
    _check_id(amf_ue_ngap_id, (1 << 40) - 1, "an AMF UE NGAP ID")
    _check_id(ran_ue_ngap_id, (1 << 32) - 1, "a RAN UE NGAP ID")
    _check_id(pdu_session_id, 255, "a PDU session ID")
    _check_id(sst, 0xFF, "an SST")
    if nas_pdu is not None and (
            not isinstance(nas_pdu, (bytes, bytearray))
            or not 1 <= len(nas_pdu) <= MAX_NAS_PDU_LENGTH):
        raise NgapError(f"a NAS-PDU must contain 1..{MAX_NAS_PDU_LENGTH} octets")
    if not isinstance(sd, (bytes, bytearray)) or len(sd) != 3:
        raise NgapError("an SD must contain exactly 3 octets")
    item: Dict[str, Any] = {
        "pDUSessionID": pdu_session_id,
        "s-NSSAI": {"sST": bytes([sst]), "sD": bytes(sd)},
        "pDUSessionResourceSetupRequestTransfer": _encode_session_transfer(
            cn_ipv4, cn_teid, qfi=qfi, five_qi=five_qi,
            ambr_ul_bps=ambr_ul_bps, ambr_dl_bps=ambr_dl_bps,
        ),
    }
    if nas_pdu is not None:
        item["pDUSessionNAS-PDU"] = bytes(nas_pdu)
    return _encode(
        INITIATING,
        "PDUSessionResourceSetupRequest",
        [
            _ie(IE_AMF_UE_NGAP_ID, "reject", "AMF-UE-NGAP-ID", amf_ue_ngap_id),
            _ie(IE_RAN_UE_NGAP_ID, "reject", "RAN-UE-NGAP-ID", ran_ue_ngap_id),
            _ie(IE_PDU_SESSION_RESOURCE_SETUP_LIST_SUREQ, "ignore",
                "PDUSessionResourceSetupListSUReq", [item]),
        ],
        procedure=PROC_PDU_SESSION_RESOURCE_SETUP,
        criticality="reject",
    )


def pdu_session_resource_release_command(
    amf_ue_ngap_id: int,
    ran_ue_ngap_id: int,
    pdu_session_id: int,
    nas_pdu: bytes,
) -> bytes:
    """Encode NGAP PDUSessionResourceReleaseCommand (TS 38.413 Â§8.2.2, proc 28)."""
    _check_id(amf_ue_ngap_id, (1 << 40) - 1, "an AMF UE NGAP ID")
    _check_id(ran_ue_ngap_id, (1 << 32) - 1, "a RAN UE NGAP ID")
    _check_id(pdu_session_id, 255, "a PDU session ID")
    try:
        with _CODEC_LOCK:
            transfer = NGAP_IEs.PDUSessionResourceReleaseCommandTransfer
            transfer.set_val({"cause": ("nas", "normal-release")})
            encoded = transfer.to_aper()
    except Exception as exc:
        raise NgapError(f"release command transfer could not be encoded: {exc}") from exc
    return _encode(
        INITIATING,
        "PDUSessionResourceReleaseCommand",
        [
            _ie(IE_AMF_UE_NGAP_ID, "reject", "AMF-UE-NGAP-ID", amf_ue_ngap_id),
            _ie(IE_RAN_UE_NGAP_ID, "reject", "RAN-UE-NGAP-ID", ran_ue_ngap_id),
            _ie(IE_NAS_PDU, "ignore", "NAS-PDU", bytes(nas_pdu)),
            _ie(IE_PDU_SESSION_RESOURCE_TO_RELEASE_LIST, "reject",
                "PDUSessionResourceToReleaseListRelCmd", [{
                    "pDUSessionID": pdu_session_id,
                    "pDUSessionResourceReleaseCommandTransfer": encoded,
                }]),
        ],
        procedure=PROC_PDU_SESSION_RESOURCE_RELEASE,
        criticality="reject",
    )


def initial_context_setup_request(
    amf_ue_ngap_id: int,
    ran_ue_ngap_id: int,
    *,
    dl_ambr_bps: int = 1_000_000_000,
    ul_ambr_bps: int = 1_000_000_000,
) -> bytes:
    """Encode NGAP InitialContextSetupRequest (initiating, proc 14).

    Sent by the AMF after Registration Complete. The gNB creates its
    per-UE GTP context on receipt (UERANSIM: UE_CONTEXT_UPDATE); without
    it, a later PDUSessionResourceSetupRequest is rejected with
    "UE context not found". No PDU session resources are carried here â€”
    sessions are set up afterwards with procedure 29.
    """
    _check_id(amf_ue_ngap_id, (1 << 40) - 1, "an AMF UE NGAP ID")
    _check_id(ran_ue_ngap_id, (1 << 32) - 1, "a RAN UE NGAP ID")
    _check_id(dl_ambr_bps, (1 << 40) - 1, "a DL AMBR")
    _check_id(ul_ambr_bps, (1 << 40) - 1, "an UL AMBR")
    return _encode(
        INITIATING,
        "InitialContextSetupRequest",
        [
            _ie(IE_AMF_UE_NGAP_ID, "reject", "AMF-UE-NGAP-ID", amf_ue_ngap_id),
            _ie(IE_RAN_UE_NGAP_ID, "reject", "RAN-UE-NGAP-ID", ran_ue_ngap_id),
            _ie(IE_UE_AGGREGATE_MAXIMUM_BIT_RATE, "ignore",
                "UEAggregateMaximumBitRate", {
                    "uEAggregateMaximumBitRateDL": dl_ambr_bps,
                    "uEAggregateMaximumBitRateUL": ul_ambr_bps,
                }),
        ],
        procedure=PROC_INITIAL_CONTEXT_SETUP,
        criticality="reject",
    )


def initial_context_setup_response(amf_ue_ngap_id: int, ran_ue_ngap_id: int) -> bytes:
    """Encode the mandatory identity IEs of InitialContextSetupResponse."""
    _check_id(amf_ue_ngap_id, (1 << 40) - 1, "an AMF UE NGAP ID")
    _check_id(ran_ue_ngap_id, 0xFFFFFFFF, "a RAN UE NGAP ID")
    return _encode(SUCCESSFUL, "InitialContextSetupResponse", [
        _ie(IE_AMF_UE_NGAP_ID, "reject", "AMF-UE-NGAP-ID", amf_ue_ngap_id),
        _ie(IE_RAN_UE_NGAP_ID, "reject", "RAN-UE-NGAP-ID", ran_ue_ngap_id),
    ], procedure=PROC_INITIAL_CONTEXT_SETUP, criticality="reject")


def ue_context_release_command(
    amf_ue_ngap_id: int,
    ran_ue_ngap_id: int,
    *,
    cause: Tuple[str, str] = ("nas", "deregister"),
) -> bytes:
    """Encode NGAP UEContextReleaseCommand (TS 38.413 Â§8.3.3, proc 41)."""
    _check_id(amf_ue_ngap_id, (1 << 40) - 1, "an AMF UE NGAP ID")
    _check_id(ran_ue_ngap_id, (1 << 32) - 1, "a RAN UE NGAP ID")
    return _encode(
        INITIATING,
        "UEContextReleaseCommand",
        [
            _ie(IE_UE_NGAP_IDS, "reject", "UE-NGAP-IDs", ("uE-NGAP-ID-pair", {
                "aMF-UE-NGAP-ID": amf_ue_ngap_id,
                "rAN-UE-NGAP-ID": ran_ue_ngap_id,
            })),
            _ie(IE_CAUSE, "ignore", "Cause", cause),
        ],
        procedure=PROC_UE_CONTEXT_RELEASE,
        criticality="reject",
    )


def _transport_layer_address(value: Any) -> str:
    if isinstance(value, tuple) and len(value) == 2 and isinstance(value[0], int):
        number, bit_length = value
        if bit_length != 32:
            raise NgapError("only IPv4 transport layer addresses are supported")
        return str(ipaddress.IPv4Address(number))
    if isinstance(value, (bytes, bytearray)) and len(value) == 4:
        return str(ipaddress.IPv4Address(bytes(value)))
    raise NgapError(f"unsupported transport layer address form: {type(value).__name__}")


def pdu_session_resource_setup_response(
    amf_ue_ngap_id: int,
    ran_ue_ngap_id: int,
    pdu_session_id: int,
    dl_ipv4: str,
    dl_teid: int,
    *,
    qfi: int = 9,
) -> bytes:
    """Encode NGAP PDUSessionResourceSetupResponse (successful, proc 29).

    Carries the gNB's downlink NGU tunnel (outer header creation) for one
    PDU session, used by the AMF to reactivate the user plane after a
    Service Request.
    """
    _check_id(amf_ue_ngap_id, (1 << 40) - 1, "an AMF UE NGAP ID")
    _check_id(ran_ue_ngap_id, 0xFFFFFFFF, "a RAN UE NGAP ID")
    _check_id(pdu_session_id, 255, "a PDU session ID")
    _check_id(qfi, 63, "a QFI")
    try:
        packed = ipaddress.IPv4Address(dl_ipv4).packed
    except ValueError as exc:
        raise NgapError(f"invalid IPv4 address: {dl_ipv4!r}") from exc
    transfer = NGAP_IEs.PDUSessionResourceSetupResponseTransfer
    transfer.reset_val()
    transfer.set_val({
        "dLQosFlowPerTNLInformation": {
            "uPTransportLayerInformation": ("gTPTunnel", {
                "transportLayerAddress": (int.from_bytes(packed, "big"), 32),
                "gTP-TEID": int(dl_teid).to_bytes(4, "big"),
            }),
            "associatedQosFlowList": [{"qosFlowIdentifier": qfi}],
        },
    })
    return _encode(
        SUCCESSFUL,
        "PDUSessionResourceSetupResponse",
        [
            _ie(IE_AMF_UE_NGAP_ID, "reject", "AMF-UE-NGAP-ID", amf_ue_ngap_id),
            _ie(IE_RAN_UE_NGAP_ID, "reject", "RAN-UE-NGAP-ID", ran_ue_ngap_id),
            _ie(IE_PDU_SESSION_RESOURCE_SETUP_LIST_SURES, "ignore",
                "PDUSessionResourceSetupListSURes", [{
                    "pDUSessionID": pdu_session_id,
                    "pDUSessionResourceSetupResponseTransfer": transfer.to_aper(),
                }]),
        ],
        procedure=PROC_PDU_SESSION_RESOURCE_SETUP,
        criticality="ignore",
    )


def _decode_response_transfer(value: Any) -> Dict[str, Any]:
    """Normalise a setup-response transfer (structured tuple or bytes)."""
    if isinstance(value, tuple) and len(value) == 2 and isinstance(value[1], dict):
        return value[1]
    if isinstance(value, dict):
        return value
    if isinstance(value, (bytes, bytearray)):
        try:
            with _CODEC_LOCK:
                transfer = copy.deepcopy(NGAP_IEs.PDUSessionResourceSetupResponseTransfer)
                transfer.from_aper(bytes(value))
                decoded = transfer.get_val()
        except Exception as exc:
            raise NgapError(f"PDUSessionResourceSetupResponseTransfer could not be decoded: {exc}") from exc
        if isinstance(decoded, tuple):
            decoded = decoded[1]
        if isinstance(decoded, dict):
            return decoded
    raise NgapError(f"unsupported response transfer form: {type(value).__name__}")


def parse_pdu_session_resource_setup_response(
    data: bytes,
) -> PduSessionResourceSetupResponse:
    """Parse a successful PDUSessionResourceSetupResponse (proc 29)."""
    message = parse(data)
    if (message.kind, message.procedure, message.name) != (
        SUCCESSFUL,
        PROC_PDU_SESSION_RESOURCE_SETUP,
        "PDUSessionResourceSetupResponse",
    ):
        raise NgapError("expected a successful PDUSessionResourceSetupResponse")

    amf_ue_ngap_id = message.ie("AMF-UE-NGAP-ID")
    ran_ue_ngap_id = message.ie("RAN-UE-NGAP-ID")
    if not isinstance(amf_ue_ngap_id, int) or not isinstance(ran_ue_ngap_id, int):
        raise NgapError("setup response is missing UE NGAP IDs")

    results: List[PduSessionResourceSetupResult] = []
    failed: List[int] = []
    for _ie_id, _crit, type_name, value in message.ies:
        if type_name == "PDUSessionResourceSetupListSURes" and isinstance(value, list):
            for item in value:
                if not isinstance(item, dict) or "pDUSessionID" not in item:
                    continue
                transfer = _decode_response_transfer(
                    item.get("pDUSessionResourceSetupResponseTransfer")
                )
                per_tnl = transfer.get("dLQosFlowPerTNLInformation") or {}
                choice, tunnel = per_tnl.get("uPTransportLayerInformation") or (None, None)
                if choice != "gTPTunnel" or not isinstance(tunnel, dict):
                    raise NgapError("setup response item has no GTP tunnel")
                teid_bytes = tunnel.get("gTP-TEID")
                if not isinstance(teid_bytes, (bytes, bytearray)) or len(teid_bytes) != 4:
                    raise NgapError("setup response item has an invalid TEID")
                qfis = tuple(
                    int(flow["qosFlowIdentifier"])
                    for flow in per_tnl.get("associatedQosFlowList") or []
                    if isinstance(flow, dict) and "qosFlowIdentifier" in flow
                )
                results.append(PduSessionResourceSetupResult(
                    pdu_session_id=int(item["pDUSessionID"]),
                    dl_ipv4=_transport_layer_address(tunnel.get("transportLayerAddress")),
                    dl_teid=int.from_bytes(bytes(teid_bytes), "big"),
                    qfis=qfis,
                ))
        elif "Failed" in type_name and isinstance(value, list):
            for item in value:
                if isinstance(item, dict) and "pDUSessionID" in item:
                    failed.append(int(item["pDUSessionID"]))

    return PduSessionResourceSetupResponse(
        amf_ue_ngap_id=amf_ue_ngap_id,
        ran_ue_ngap_id=ran_ue_ngap_id,
        results=tuple(results),
        failed_session_ids=tuple(failed),
    )
