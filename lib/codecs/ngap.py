"""NGAP (TS 38.413) APER codec and the NG Setup procedure subset.

This module handles NG Setup Request parsing and builds its Response or
Failure. SCTP association management and subsequent UE procedures are outside
its scope.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from pycrate_asn1dir.NGAP import NGAP_PDU_Descriptions

_CODEC_LOCK = threading.RLock()
_PDU = NGAP_PDU_Descriptions.NGAP_PDU

INITIATING = "initiatingMessage"
SUCCESSFUL = "successfulOutcome"
UNSUCCESSFUL = "unsuccessfulOutcome"

PROC_NG_SETUP = 21

IE_AMF_NAME = 1
IE_CAUSE = 15
IE_DEFAULT_PAGING_DRX = 21
IE_GLOBAL_RAN_NODE_ID = 27
IE_PLMN_SUPPORT_LIST = 80
IE_RELATIVE_AMF_CAPACITY = 86
IE_SERVED_GUAMI_LIST = 96
IE_SUPPORTED_TA_LIST = 102

MAX_PDU_LENGTH = 1024 * 1024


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


def _encode(kind: str, name: str, ies: List[Dict[str, Any]]) -> bytes:
    try:
        with _CODEC_LOCK:
            _PDU.set_val((kind, {
                "procedureCode": PROC_NG_SETUP,
                "criticality": "reject",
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
    for tai in supported_tas:
        if not isinstance(tai, dict) or not isinstance(tai.get("broadcastPLMNList"), list):
            raise NgapError("NGSetupRequest contains a malformed SupportedTAItem")
        for broadcast_plmn in tai["broadcastPLMNList"]:
            if (isinstance(broadcast_plmn, dict)
                    and broadcast_plmn.get("pLMNIdentity") == config.plmn):
                plmn_supported = True
                break

    if not plmn_supported:
        return ng_setup_failure(("misc", "unknown-PLMN-or-SNPN"))
    return ng_setup_response(config)
