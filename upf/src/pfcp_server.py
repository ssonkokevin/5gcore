"""In-memory PFCP control plane for the custom lab UPF."""

from __future__ import annotations

import copy
import ipaddress
import logging
import socket
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from corelib.pfcp import (
    PFCPError,
    decode_f_seid,
    decode_header,
    decode_ies,
    encode_f_seid,
    encode_header,
    encode_ie,
    encode_node_id_fqdn,
)

log = logging.getLogger("upf.pfcp")

IE_CAUSE = 19
IE_F_TEID = 21
IE_NODE_ID = 60
IE_RECOVERY_TIME_STAMP = 96
IE_PDR_ID = 56
IE_F_SEID = 57
IE_CREATED_PDR = 8
IE_CREATE_PDR = 1
IE_UPDATE_FAR = 10
IE_CREATE_FAR = 3
IE_FAR_ID = 108
IE_QER_ID = 109
IE_CREATE_URR = 6
IE_URR_ID = 81
IE_USAGE_REPORT = 80
IE_VOLUME_MEASUREMENT = 66
IE_REPORT_TYPE = 39
IE_DOWNLINK_DATA_REPORT = 83

CAUSE_ACCEPTED = 1
CAUSE_REQUEST_REJECTED = 64
CAUSE_SESSION_CONTEXT_NOT_FOUND = 65


@dataclass
class PFCPSession:
    cp_seid: int
    up_seid: int
    peer: Tuple[str, int]
    pdrs: Dict[int, Dict] = field(default_factory=dict)
    fars: Dict[int, Dict] = field(default_factory=dict)
    qers: Dict[int, Dict] = field(default_factory=dict)
    urrs: Dict[int, Dict] = field(default_factory=dict)
    # Per-QER token buckets owned by the forwarder; lifecycle tied to
    # the session so deletion needs no extra bookkeeping.
    qer_buckets: Dict[str, Dict] = field(default_factory=dict)
    # Per-URR usage counters (octets/packets/duration), same lifecycle.
    urr_counters: Dict[int, Dict] = field(default_factory=dict)
    downlink_reported_pdrs: set[int] = field(default_factory=set)
    created_at: float = field(default_factory=time.time)


class PFCPServer:
    def __init__(
        self,
        node_id: str = "upf.core.local",
        n4_address: Optional[str] = None,
        n3_address: Optional[str] = None,
        cache_size: int = 4096,
    ):
        self.node_id = node_id
        self.n4_address = n4_address or self._local_ipv4()
        self.n3_address = n3_address or self.n4_address
        try:
            ipaddress.IPv4Address(self.n4_address)
            ipaddress.IPv4Address(self.n3_address)
        except ipaddress.AddressValueError as exc:
            raise ValueError("PFCP N4 and N3 addresses must be IPv4 addresses") from exc
        if cache_size < 1:
            raise ValueError("PFCP transaction cache size must be positive")
        self.cache_size = cache_size
        self.associations = set()
        self.sessions: Dict[int, PFCPSession] = {}
        self._next_seid = 1
        self._next_teid = 1
        self._recovery_timestamp = int(time.time()) + 2_208_988_800
        self._transactions: OrderedDict[Tuple, Tuple[bytes, bytes]] = OrderedDict()
        self._lock = threading.RLock()
        self._transport = None
        self._report_sequence = 0
        self.on_session_modified = None

    @staticmethod
    def _local_ipv4() -> str:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("192.0.2.1", 9))
            return probe.getsockname()[0]
        finally:
            probe.close()

    @staticmethod
    def _find(ies: List[Dict], ie_type: int, required: bool = False) -> Optional[Dict]:
        matches = [ie for ie in ies if ie["type"] == ie_type]
        if len(matches) > 1:
            raise PFCPError(f"duplicate PFCP IE {ie_type}")
        if not matches:
            if required:
                raise PFCPError(f"missing PFCP IE {ie_type}")
            return None
        return matches[0]

    @staticmethod
    def _uint(ie: Dict, size: int) -> int:
        if len(ie["data"]) != size:
            raise PFCPError(f"PFCP IE {ie['type']} must be {size} octets")
        return int.from_bytes(ie["data"], "big")

    @staticmethod
    def _group(ie: Dict) -> List[Dict]:
        return decode_ies(ie["data"])

    @staticmethod
    def _decode_f_teid(data: bytes) -> Dict:
        if len(data) < 1:
            raise PFCPError("F-TEID has no flags octet")
        flags = data[0]
        choose_id = bool(flags & 0x08)
        choose = bool(flags & 0x04)
        has_v6 = bool(flags & 0x02)
        has_v4 = bool(flags & 0x01)
        if flags & 0xF0:
            raise PFCPError("F-TEID contains non-zero spare bits")
        if choose_id:
            raise PFCPError("CHOOSE ID is not supported by this UPF")
        if choose:
            if not has_v4 and not has_v6 or len(data) != 1:
                raise PFCPError("CHOOSE F-TEID needs an address family and no TEID")
            return {"choose": True, "ipv4": has_v4, "ipv6": has_v6}

        offset = 1
        if len(data) < offset + 4:
            raise PFCPError("F-TEID is missing its TEID")
        teid = int.from_bytes(data[offset:offset + 4], "big")
        offset += 4
        result = {"choose": False, "teid": teid}
        if has_v4:
            if len(data) < offset + 4:
                raise PFCPError("F-TEID is missing its IPv4 address")
            result["ipv4"] = str(ipaddress.IPv4Address(data[offset:offset + 4]))
            offset += 4
        if has_v6:
            if len(data) < offset + 16:
                raise PFCPError("F-TEID is missing its IPv6 address")
            result["ipv6"] = str(ipaddress.IPv6Address(data[offset:offset + 16]))
            offset += 16
        if offset != len(data):
            raise PFCPError("F-TEID contains trailing octets")
        if not has_v4 and not has_v6:
            raise PFCPError("F-TEID must include an IPv4 or IPv6 address")
        return result

    @staticmethod
    def _encode_f_teid(teid: int, ipv4_address: str) -> bytes:
        if not 0 <= teid <= 0xFFFFFFFF:
            raise PFCPError("F-TEID TEID must fit in four octets")
        try:
            ipv4 = ipaddress.IPv4Address(ipv4_address).packed
        except ipaddress.AddressValueError as exc:
            raise PFCPError("F-TEID requires a valid IPv4 address") from exc
        return b"\x01" + teid.to_bytes(4, "big") + ipv4

    def _parse_pdr(self, grouped_ie: Dict, allocate_teid: bool) -> Tuple[int, Dict, Optional[bytes]]:
        fields = self._group(grouped_ie)
        pdr_id_ie = self._find(fields, IE_PDR_ID, required=True)
        pdr_id = self._uint(pdr_id_ie, 2)
        precedence_ie = self._find(fields, 29, required=True)
        precedence = self._uint(precedence_ie, 4)
        pdi_ie = self._find(fields, 2, required=True)
        pdi_fields = self._group(pdi_ie)
        source_ie = self._find(pdi_fields, 20, required=True)
        source_interface = self._uint(source_ie, 1)
        local_fteid_ie = self._find(pdi_fields, IE_F_TEID)
        local_fteid = None
        created_pdr = None
        if local_fteid_ie:
            local_fteid = self._decode_f_teid(local_fteid_ie["data"])
            if local_fteid["choose"]:
                if not allocate_teid:
                    raise PFCPError("F-TEID allocation is not allowed in this update")
                teid = self._allocate_teid()
                local_fteid = {
                    "choose": False,
                    "teid": teid,
                    "ipv4": self.n3_address,
                }
                created_data = (
                    encode_ie(IE_PDR_ID, pdr_id.to_bytes(2, "big"))
                    + encode_ie(IE_F_TEID, self._encode_f_teid(teid, self.n3_address))
                )
                created_pdr = encode_ie(IE_CREATED_PDR, created_data)

        ue_ip_ie = self._find(pdi_fields, 93)
        if ue_ip_ie:
            ue_ip = ue_ip_ie["data"]
            if (
                len(ue_ip) != 5
                or not ue_ip[0] & 0x02
                or ue_ip[0] & ~0x22
            ):
                raise PFCPError("UE IP Address IE is not a supported IPv4 PDI")
        far_id_ie = self._find(fields, IE_FAR_ID)
        qer_id_ies = [ie for ie in fields if ie["type"] == IE_QER_ID]
        urr_id_ies = [ie for ie in fields if ie["type"] == 81]
        record = {
            "pdr_id": pdr_id,
            "precedence": precedence,
            "source_interface": source_interface,
            "local_fteid": local_fteid,
            "ue_ip": ue_ip_ie["data"] if ue_ip_ie else None,
            "pdi": pdi_fields,
            "far_id": self._uint(far_id_ie, 4) if far_id_ie else None,
            "qer_ids": [self._uint(ie, 4) for ie in qer_id_ies],
            "urr_ids": [self._uint(ie, 4) for ie in urr_id_ies],
        }
        return pdr_id, record, created_pdr

    @staticmethod
    def _parse_urr(grouped_ie: Dict) -> Tuple[int, Dict]:
        fields = decode_ies(grouped_ie["data"])
        urr_id = PFCPServer._uint(
            PFCPServer._find(fields, IE_URR_ID, required=True), 4
        )

        def _byte(ie_type: int, default: int = 0) -> int:
            ie = PFCPServer._find(fields, ie_type)
            if ie is None or not ie["data"]:
                return default
            return ie["data"][0]

        volume_threshold = 0
        volume_ul = 0
        volume_dl = 0
        vol_ie = PFCPServer._find(fields, 31)
        if vol_ie is not None and vol_ie["data"]:
            data = vol_ie["data"]
            if len(data) == 8:
                volume_threshold = int.from_bytes(data, "big")
            else:
                flags = data[0]
                offset = 1

                def _next_u64() -> int:
                    nonlocal offset
                    if offset + 8 > len(data):
                        raise PFCPError("Volume Threshold IE truncated")
                    value = int.from_bytes(data[offset:offset + 8], "big")
                    offset += 8
                    return value

                if flags & 0x01:
                    volume_threshold = _next_u64()
                if flags & 0x02:
                    volume_ul = _next_u64()
                if flags & 0x04:
                    volume_dl = _next_u64()

        time_threshold = 0
        time_ie = PFCPServer._find(fields, 32)
        if time_ie is not None and time_ie["data"]:
            time_threshold = int.from_bytes(time_ie["data"], "big")

        measurement = _byte(62, 0) or _byte(1, 0x02)
        return urr_id, {
            "ies": fields,
            "urr_id": urr_id,
            "reporting_triggers": _byte(37),
            "volume_threshold": volume_threshold,
            "volume_threshold_ul": volume_ul,
            "volume_threshold_dl": volume_dl,
            "time_threshold": time_threshold,
            "measurement_method": measurement,
        }

    def send_usage_report(self, session, urr_id: int, counters: Dict) -> bool:
        """Send a PFCP Session Report Request (type 56) with one Usage Report."""
        if self._transport is None:
            log.debug("no PFCP transport bound; usage report for URR %s dropped", urr_id)
            return False

        ul_octets = int(counters.get("ul_octets", 0))
        dl_octets = int(counters.get("dl_octets", 0))
        ul_packets = int(counters.get("ul_packets", 0))
        dl_packets = int(counters.get("dl_packets", 0))
        volume_flags = 0x3F
        volume_data = bytes((volume_flags,)) + (
            (ul_octets + dl_octets).to_bytes(8, "big")
            + ul_octets.to_bytes(8, "big")
            + dl_octets.to_bytes(8, "big")
            + (ul_packets + dl_packets).to_bytes(8, "big")
            + ul_packets.to_bytes(8, "big")
            + dl_packets.to_bytes(8, "big")
        )
        inner = (
            encode_ie(IE_URR_ID, int(urr_id).to_bytes(4, "big"))
            + encode_ie(IE_VOLUME_MEASUREMENT, volume_data)
        )
        payload = encode_ie(IE_USAGE_REPORT, inner)
        with self._lock:
            self._report_sequence = (self._report_sequence + 1) % 0xFFFFFF
            sequence = self._report_sequence
        packet = encode_header(56, sequence, len(payload), seid=session.cp_seid)
        packet += payload
        try:
            self._transport(packet, session.peer)
            return True
        except Exception as exc:
            log.warning("usage report send to %s failed: %s", session.peer, exc)
            return False

    def send_downlink_data_report(self, session, pdr_id: int) -> bool:
        """Send one PFCP Session Report Request per idle PDR activation."""
        if self._transport is None:
            return False
        report = encode_ie(IE_REPORT_TYPE, b"\x01")  # DLDR is bit 1
        downlink = encode_ie(IE_DOWNLINK_DATA_REPORT,
                             encode_ie(IE_PDR_ID, int(pdr_id).to_bytes(2, "big")))
        payload = report + downlink
        with self._lock:
            if pdr_id in session.downlink_reported_pdrs:
                return False
            self._report_sequence = (self._report_sequence + 1) % 0xFFFFFF
            sequence = self._report_sequence
            session.downlink_reported_pdrs.add(pdr_id)
        packet = encode_header(56, sequence, len(payload), seid=session.cp_seid) + payload
        try:
            self._transport(packet, session.peer)
            return True
        except Exception as exc:
            session.downlink_reported_pdrs.discard(pdr_id)
            log.warning("PFCP downlink report send to %s failed: %s", session.peer, exc)
            return False

    @staticmethod
    def _parse_far(grouped_ie: Dict) -> Tuple[int, Dict]:
        fields = decode_ies(grouped_ie["data"])
        far_id_ie = PFCPServer._find(fields, IE_FAR_ID, required=True)
        far_id = PFCPServer._uint(far_id_ie, 4)
        apply_action = PFCPServer._find(fields, 44, required=True)
        forwarding = PFCPServer._find(fields, 4)
        action = PFCPServer._uint(apply_action, 1)
        if action not in (0x01, 0x02):
            raise PFCPError("this UPF supports only DROP or FORW FAR actions")
        if action == 0x02 and forwarding is None:
            raise PFCPError("forwarding FAR is missing Forwarding Parameters")
        result = {"apply_action": action}
        if forwarding:
            forwarding_fields = PFCPServer._group(forwarding)
            destination = PFCPServer._find(forwarding_fields, 42, required=True)
            PFCPServer._uint(destination, 1)
            outer_header = PFCPServer._find(forwarding_fields, 84)
            if outer_header:
                outer_data = outer_header["data"]
                if len(outer_data) != 10 or outer_data[:2] != b"\x01\x00":
                    raise PFCPError("only GTP-U/UDP/IPv4 Outer Header Creation is supported")
            result["forwarding_parameters"] = forwarding_fields
        return far_id, result

    @staticmethod
    def _parse_qer(grouped_ie: Dict) -> Tuple[int, Dict]:
        fields = decode_ies(grouped_ie["data"])
        qer_id = PFCPServer._uint(
            PFCPServer._find(fields, IE_QER_ID, required=True), 4
        )

        def _rates(ie_type: int) -> Tuple[int, int]:
            ie = PFCPServer._find(fields, ie_type)
            if ie is None:
                return 0, 0
            if len(ie["data"]) != 10:
                raise PFCPError(f"QER rate IE {ie_type} must be 10 octets (UL/DL uint40 kbit/s)")
            # Wire unit is kbit/s (uint40 per direction); store bit/s.
            return (
                int.from_bytes(ie["data"][0:5], "big") * 1000,
                int.from_bytes(ie["data"][5:10], "big") * 1000,
            )

        gate_ie = PFCPServer._find(fields, 25)
        gate = gate_ie["data"][0] if gate_ie and gate_ie["data"] else 0
        mbr_ul, mbr_dl = _rates(26)
        gbr_ul, gbr_dl = _rates(27)
        qfi_ie = PFCPServer._find(fields, 124)
        result = {
            "ies": fields,
            "qer_id": qer_id,
            "gate": gate,
            "ul_open": not gate & 0x01,
            "dl_open": not gate & 0x02,
            "mbr_ul_bps": mbr_ul,
            "mbr_dl_bps": mbr_dl,
            "gbr_ul_bps": gbr_ul,
            "gbr_dl_bps": gbr_dl,
            "qfi": qfi_ie["data"][0] if qfi_ie and qfi_ie["data"] else None,
        }
        return qer_id, result

    @staticmethod
    def pdr_ue_ipv4(pdr: Dict) -> Optional[str]:
        ue_ip = pdr.get("ue_ip") or b""
        if len(ue_ip) == 5 and ue_ip[0] & 0x02:
            return str(ipaddress.IPv4Address(ue_ip[1:5]))
        return None

    def lookup_by_teid(self, teid: int):
        """Return (session, pdr) whose local F-TEID matches, else (None, None)."""
        with self._lock:
            for session in self.sessions.values():
                for pdr in session.pdrs.values():
                    fteid = pdr.get("local_fteid") or {}
                    if fteid.get("teid") == teid:
                        return session, pdr
        return None, None

    def lookup_by_ue_ipv4(self, ipv4: str):
        """Return the DL (source-interface 1) (session, pdr) for a UE IPv4."""
        with self._lock:
            for session in self.sessions.values():
                for pdr in session.pdrs.values():
                    if pdr.get("source_interface") != 1:
                        continue
                    if self.pdr_ue_ipv4(pdr) == ipv4:
                        return session, pdr
        return None, None

    def _prune_superseded_sessions(self, new_pdrs: Dict) -> None:
        """Drop existing sessions superseded by a new establishment.

        A restarted SMF cannot delete its pre-restart PFCP
        sessions (it has forgotten them; AMF releases get 404 at
        the new SMF), so orphans holding the same UE IPv4 would
        linger at the UPF. lookup_by_ue_ipv4 returns the oldest
        match, which would send DL traffic to the orphan's stale
        FAR (observed on the VM 2026-12-15: ping 100% loss after
        an SMF recreate while UL/registration were healthy).
        A new session for a UE IPv4 supersedes any existing one.
        """
        new_ue_ips = {
            self.pdr_ue_ipv4(pdr)
            for pdr in new_pdrs.values()
            if pdr.get("source_interface") == 1
        }
        new_ue_ips.discard(None)
        if not new_ue_ips:
            return
        for up_seid, session in list(self.sessions.items()):
            stale = any(
                pdr.get("source_interface") == 1
                and self.pdr_ue_ipv4(pdr) in new_ue_ips
                for pdr in session.pdrs.values()
            )
            if stale:
                log.warning(
                    "replacing superseded PFCP session UP-SEID=%s "
                    "(UE IPv4 %s) with a new establishment",
                    up_seid, sorted(new_ue_ips),
                )
                del self.sessions[up_seid]

    @staticmethod
    def far_destination(far: Optional[Dict]) -> Tuple[Optional[int], Optional[int], Optional[str]]:
        """Extract (destination_interface, outer_teid, outer_ipv4) from a parsed FAR."""
        if not far or not far.get("forwarding_parameters"):
            return None, None, None
        fields = far["forwarding_parameters"]
        destination = PFCPServer._find(fields, 42)
        dest_value = destination["data"][0] if destination and destination["data"] else None
        outer = PFCPServer._find(fields, 84)
        teid = outer_ipv4 = None
        if outer and len(outer["data"]) == 10:
            teid = int.from_bytes(outer["data"][2:6], "big")
            outer_ipv4 = str(ipaddress.IPv4Address(outer["data"][6:10]))
        return dest_value, teid, outer_ipv4

    def _allocate_teid(self) -> int:
        for _ in range(0xFFFFFFFF):
            candidate = self._next_teid
            self._next_teid = (self._next_teid + 1) & 0xFFFFFFFF
            if self._next_teid == 0:
                self._next_teid = 1
            if all(
                (pdr.get("local_fteid") or {}).get("teid") != candidate
                for session in self.sessions.values()
                for pdr in session.pdrs.values()
            ):
                return candidate
        raise PFCPError("no local GTP-U TEIDs are available")

    def _response(self, message_type: int, sequence: int, seid: Optional[int], payload: bytes) -> bytes:
        return encode_header(message_type, sequence, len(payload), seid=seid) + payload

    def _cause_response(
        self, message_type: int, sequence: int, seid: Optional[int], cause: int
    ) -> bytes:
        return self._response(message_type, sequence, seid, encode_ie(IE_CAUSE, bytes((cause,))))

    def _handle_association(self, sequence: int, peer: Tuple[str, int]) -> bytes:
        self.associations.add(peer)
        payload = (
            encode_ie(IE_CAUSE, bytes((CAUSE_ACCEPTED,)))
            + encode_ie(IE_NODE_ID, encode_node_id_fqdn(self.node_id))
            + encode_ie(IE_RECOVERY_TIME_STAMP, self._recovery_timestamp.to_bytes(4, "big"))
            + encode_ie(43, b"\x00")
        )
        return self._response(6, sequence, None, payload)

    def _handle_session_establishment(
        self, header: Dict, fields: List[Dict], peer: Tuple[str, int]
    ) -> bytes:
        cp_f_seid_ie = self._find(fields, IE_F_SEID, required=True)
        cp_seid = decode_f_seid(cp_f_seid_ie["data"])
        if cp_seid == 0:
            raise PFCPError("CP F-SEID must be non-zero")
        if peer not in self.associations:
            return self._cause_response(
                51, header["sequence"], cp_seid, CAUSE_REQUEST_REJECTED
            )
        if header["seid"] != 0:
            return self._cause_response(
                51, header["sequence"], cp_seid, CAUSE_REQUEST_REJECTED
            )
        pdr_ies = [ie for ie in fields if ie["type"] == IE_CREATE_PDR]
        far_ies = [ie for ie in fields if ie["type"] == IE_CREATE_FAR]
        qer_ies = [ie for ie in fields if ie["type"] == 7]
        if not pdr_ies or not far_ies:
            return self._cause_response(51, header["sequence"], cp_seid, CAUSE_REQUEST_REJECTED)

        pdrs = {}
        created_pdrs = []
        for pdr_ie in pdr_ies:
            pdr_id, pdr, created = self._parse_pdr(pdr_ie, allocate_teid=True)
            if pdr_id in pdrs:
                return self._cause_response(51, header["sequence"], cp_seid, CAUSE_REQUEST_REJECTED)
            pdrs[pdr_id] = pdr
            if created:
                created_pdrs.append(created)

        fars = {}
        for far_ie in far_ies:
            far_id, far = self._parse_far(far_ie)
            if far_id in fars:
                return self._cause_response(51, header["sequence"], cp_seid, CAUSE_REQUEST_REJECTED)
            fars[far_id] = far

        qers = {}
        for qer_ie in qer_ies:
            qer_id, qer = self._parse_qer(qer_ie)
            if qer_id in qers:
                return self._cause_response(51, header["sequence"], cp_seid, CAUSE_REQUEST_REJECTED)
            qers[qer_id] = qer

        urrs = {}
        for urr_ie in (ie for ie in fields if ie["type"] == IE_CREATE_URR):
            urr_id, urr = self._parse_urr(urr_ie)
            if urr_id in urrs:
                return self._cause_response(51, header["sequence"], cp_seid, CAUSE_REQUEST_REJECTED)
            urrs[urr_id] = urr

        if any(pdr["far_id"] not in fars for pdr in pdrs.values()):
            return self._cause_response(51, header["sequence"], cp_seid, CAUSE_REQUEST_REJECTED)
        if any(qer_id not in qers for pdr in pdrs.values() for qer_id in pdr["qer_ids"]):
            return self._cause_response(51, header["sequence"], cp_seid, CAUSE_REQUEST_REJECTED)
        if any(urr_id not in urrs for pdr in pdrs.values() for urr_id in pdr["urr_ids"]):
            return self._cause_response(51, header["sequence"], cp_seid, CAUSE_REQUEST_REJECTED)

        self._prune_superseded_sessions(pdrs)
        up_seid = self._allocate_seid()
        session = PFCPSession(cp_seid=cp_seid, up_seid=up_seid, peer=peer, pdrs=pdrs, fars=fars, qers=qers, urrs=urrs)
        self.sessions[up_seid] = session
        payload = (
            encode_ie(IE_CAUSE, bytes((CAUSE_ACCEPTED,)))
            + encode_ie(IE_F_SEID, encode_f_seid(up_seid, self.n4_address))
            + b"".join(created_pdrs)
        )
        return self._response(51, header["sequence"], cp_seid, payload)

    def _handle_session_modification(
        self, header: Dict, fields: List[Dict], peer: Tuple[str, int]
    ) -> bytes:
        session = self.sessions.get(header["seid"])
        if session is None or session.peer != peer:
            return self._cause_response(
                53, header["sequence"], header["seid"], CAUSE_SESSION_CONTEXT_NOT_FOUND
            )
        updated = copy.deepcopy(session)
        if not fields:
            return self._cause_response(
                53, header["sequence"], header["seid"], CAUSE_REQUEST_REJECTED
            )
        for ie in fields:
            if ie["type"] == IE_UPDATE_FAR:
                far_id, changes = self._parse_far(ie)
                if far_id not in updated.fars:
                    return self._cause_response(53, header["sequence"], header["seid"], CAUSE_REQUEST_REJECTED)
                updated.fars[far_id].update(changes)
                if changes.get("apply_action") == 0x02:
                    updated.downlink_reported_pdrs.clear()
            else:
                return self._cause_response(53, header["sequence"], header["seid"], CAUSE_REQUEST_REJECTED)
        self.sessions[header["seid"]] = updated
        if self.on_session_modified is not None:
            try:
                self.on_session_modified(updated)
            except Exception:
                log.exception("session modification callback failed")
        return self._cause_response(53, header["sequence"], header["seid"], CAUSE_ACCEPTED)

    def _handle_session_deletion(
        self, header: Dict, peer: Tuple[str, int]
    ) -> bytes:
        session = self.sessions.get(header["seid"])
        if session is None or session.peer != peer:
            return self._cause_response(
                55, header["sequence"], header["seid"], CAUSE_SESSION_CONTEXT_NOT_FOUND
            )
        del self.sessions[header["seid"]]
        return self._cause_response(55, header["sequence"], header["seid"], CAUSE_ACCEPTED)

    def handle_packet(self, packet: bytes, peer: Tuple[str, int]) -> Optional[bytes]:
        try:
            header = decode_header(packet)
            payload = packet[header["header_length"]:]
            fields = decode_ies(payload)
        except PFCPError as exc:
            log.warning("Discarding malformed PFCP packet from %s:%s: %s", peer[0], peer[1], exc)
            return None

        if header["message_type"] == 57:
            return None  # Session Report Response for an UPF-originated report
        if header["message_type"] not in (1, 5, 50, 52, 54):
            return None
        transaction_key = (peer, header["message_type"], header["sequence"])
        with self._lock:
            cached = self._transactions.get(transaction_key)
            if cached is not None:
                self._transactions.move_to_end(transaction_key)
                cached_request, cached_response = cached
                if packet == cached_request:
                    return cached_response
                log.warning(
                    "Rejecting PFCP transaction ID reused with different contents from %s:%s",
                    peer[0],
                    peer[1],
                )
                response_type = {50: 51, 52: 53, 54: 55}.get(header["message_type"])
                response_seid = header["seid"]
                if header["message_type"] == 50:
                    try:
                        cp_f_seid_ie = self._find(fields, IE_F_SEID, required=True)
                        response_seid = decode_f_seid(cp_f_seid_ie["data"])
                    except PFCPError:
                        return None
                if response_type is None or response_seid is None:
                    return None
                return self._cause_response(
                    response_type,
                    header["sequence"],
                    response_seid,
                    CAUSE_REQUEST_REJECTED,
                )
            try:
                if header["message_type"] == 1:
                    response_payload = encode_ie(
                        IE_RECOVERY_TIME_STAMP, self._recovery_timestamp.to_bytes(4, "big")
                    )
                    response = self._response(2, header["sequence"], None, response_payload)
                elif header["message_type"] == 5:
                    response = self._handle_association(header["sequence"], peer)
                elif header["message_type"] == 50:
                    response = self._handle_session_establishment(header, fields, peer)
                elif header["message_type"] == 52:
                    response = self._handle_session_modification(header, fields, peer)
                else:
                    response = self._handle_session_deletion(header, peer)
            except (PFCPError, ValueError, KeyError) as exc:
                log.warning("Rejecting PFCP message %s from %s:%s: %s",
                            header["message_type"], peer[0], peer[1], exc)
                response_type = {50: 51, 52: 53, 54: 55}.get(header["message_type"])
                response_seid = header["seid"]
                if header["message_type"] == 50:
                    try:
                        cp_f_seid_ie = self._find(fields, IE_F_SEID, required=True)
                        response_seid = decode_f_seid(cp_f_seid_ie["data"])
                    except PFCPError:
                        return None
                if response_type is None or response_seid is None:
                    return None
                response = self._cause_response(
                    response_type, header["sequence"], response_seid, CAUSE_REQUEST_REJECTED
                )
            self._transactions[transaction_key] = (packet, response)
            while len(self._transactions) > self.cache_size:
                self._transactions.popitem(last=False)
            return response

    def _allocate_seid(self) -> int:
        for _ in range(0xFFFFFFFFFFFFFFFF):
            candidate = self._next_seid
            self._next_seid = (self._next_seid + 1) & 0xFFFFFFFFFFFFFFFF
            if self._next_seid == 0:
                self._next_seid = 1
            if candidate not in self.sessions:
                return candidate
        raise PFCPError("no PFCP session identifiers are available")

    def serve_forever(self, host: str, port: int, stop: threading.Event) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((host, port))
        sock.settimeout(1)
        self._transport = sock.sendto
        log.info("PFCP/N4 listener on UDP %s:%s", host, port)
        try:
            while not stop.is_set():
                try:
                    packet, peer = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                except OSError:
                    if not stop.is_set():
                        raise
                    break
                try:
                    response = self.handle_packet(packet, peer)
                    if response:
                        sock.sendto(response, peer)
                except Exception:
                    # A single malformed PFCP packet must never kill the
                    # control-plane listener (and with it the whole UPF).
                    log.exception("PFCP packet handling failed from %s:%s", peer[0], peer[1])
        finally:
            sock.close()
