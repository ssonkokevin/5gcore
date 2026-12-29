#!/usr/bin/env python3
"""
SMF - Session Management Function
Implements TS 29.502 Nsmf_PDUSession (N11 interface)
PFCP Client (TS 29.244) for N4 interface
GTPv2-C Server (TS 29.274) for S5/S8 PGW-C interface
UE IP allocation, UPF selection, DHCPv4/v6, N10/N40/NRF clients
"""

import json
import ipaddress
import logging
import os
import queue
import signal
import socket
import struct
import threading
import time
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, unquote, urlparse

import requests
import yaml
from corelib.pfcp import (
    decode_header as decode_pfcp_header,
    decode_f_seid,
    decode_ies as decode_pfcp_ies,
    encode_f_seid,
    encode_header as encode_pfcp_header,
    encode_ie as encode_pfcp_ie,
    encode_node_id_fqdn,
    encode_network_instance,
    has_accepted_cause,
)

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
try:
    from corelib.logging_utils import apply_dual_time

    apply_dual_time()
except ImportError:
    pass
log = logging.getLogger("smf")

CONFIG_PATH = os.getenv("SMF_CONFIG", "/app/config/smf.yaml")
UPF_TOPOLOGY_PATH = os.getenv("SMF_UPF_TOPOLOGY", "/app/config/upf_topology.json")
PFCP_NODE_ID = os.getenv("SMF_PFCP_NODE_ID", "smf.core.local")


def _segment_route(path: str, collection: str) -> Tuple[Optional[str], Optional[str]]:
    """Return (ref, action) for .../{collection}/{ref}/{action} paths."""
    segments = [unquote(s) for s in urlparse(path).path.split("/") if s]
    if collection not in segments:
        return None, None
    idx = segments.index(collection)
    ref = segments[idx + 1] if len(segments) > idx + 1 else None
    action = segments[idx + 2] if len(segments) > idx + 2 else None
    return ref, action


def _endpoint_url(config: Dict, section: str, addr_env: str, port_env: str,
                  default_host: str, default_port: int) -> str:
    """Resolve a peer NF endpoint: env override wins, then config, then lab default."""
    if os.getenv(addr_env):
        return f"http://{os.getenv(addr_env)}:{os.getenv(port_env, str(default_port))}"
    endpoint = (config.get(section, {}) or {}).get("endpoint")
    if endpoint:
        return endpoint.rstrip("/")
    return f"http://{default_host}:{default_port}"


_PDU_SESSION_TYPES = {"ipv4": "IPv4", "ipv6": "IPv6", "ipv4v6": "IPv4v6", "non-ip": "Non-IP"}


def _normalize_sm_data(payload: Dict, dnn: str) -> Dict:
    """Map a UDM Nudm_SDM sm-data response onto the flat keys the SMF reads.

    Our UDM returns snake_case ``dnn_configurations`` keyed by DNN (TS
    29.503 shape); a standards-shaped UDM may instead return flat
    camelCase keys, which pass through unchanged.
    """
    if not isinstance(payload, dict):
        return {}
    configs = payload.get("dnnConfigurations") or payload.get("dnn_configurations") or {}
    if not isinstance(configs, dict) or not configs:
        return payload
    entry = configs.get(dnn)
    if not isinstance(entry, dict):
        entry = next((v for v in configs.values() if isinstance(v, dict)), None)
    if entry is None:
        return payload

    result = dict(payload)
    ambr = entry.get("sessionAmbr") or entry.get("session_ambr") or {}
    if isinstance(ambr, dict) and ambr:
        result["subsSessAmbr"] = {"uplink": ambr.get("uplink"), "downlink": ambr.get("downlink")}
    qos = entry.get("5gQosProfile") or entry.get("5g_qos_profile") or {}
    if isinstance(qos, dict) and qos:
        arp = qos.get("arp") or {}
        result["subsDefQos"] = {
            "5qi": qos.get("5qi"),
            "arp": {
                "priorityLevel": arp.get("priorityLevel", arp.get("priority_level")),
                "preemptCap": arp.get("preemptCap", arp.get("preempt_cap")),
                "preemptVuln": arp.get("preemptVuln", arp.get("preempt_vuln")),
            },
        }
    pst = entry.get("pduSessionTypes") or entry.get("pdu_session_types") or {}
    allowed = []
    if isinstance(pst, dict):
        allowed = pst.get("allowedSessionTypes") or pst.get("allowed_session_types") or []
    mapped = [_PDU_SESSION_TYPES.get(str(v).lower(), v) for v in allowed]
    if mapped:
        result["allowedPduSessionTypes"] = mapped
    ssc = entry.get("sscModes") or entry.get("ssc_modes") or {}
    modes = []
    if isinstance(ssc, dict):
        modes = ssc.get("allowedSscModes") or ssc.get("allowed_ssc_modes") or []
    if modes:
        result["allowedSscModes"] = modes
    charging = entry.get("3gppChargingCharacteristics", entry.get("3gpp_charging_characteristics"))
    if charging is not None:
        result["chargingCharacteristics"] = charging
    static_entries = (
        entry.get("staticIpAddress") or entry.get("static_ip_address")
        or entry.get("staticIpv4") or entry.get("static_ipv4")
    )
    static_ip = None
    if isinstance(static_entries, list) and static_entries:
        first = static_entries[0]
        if isinstance(first, dict):
            static_ip = first.get("ipv4Addr") or first.get("ipv4_addr") or first.get("ipv4")
        elif isinstance(first, str):
            static_ip = first
    elif isinstance(static_entries, str):
        static_ip = static_entries
    if static_ip:
        result["staticIpv4"] = static_ip
    return result


class RequestType(Enum):
    INITIAL_REQUEST = "INITIAL_REQUEST"
    EXISTING_PDU_SESSION = "EXISTING_PDU_SESSION"
    EMERGENCY_REQUEST = "EMERGENCY_REQUEST"
    EXISTING_EMERGENCY_PDU_SESSION = "EXISTING_EMERGENCY_PDU_SESSION"


class PduSessionType(Enum):
    IPV4 = "IPv4"
    IPV6 = "IPv6"
    IPV4V6 = "IPv4v6"
    ETHERNET = "Ethernet"
    UNSTRUCTURED = "Unstructured"


class SscMode(Enum):
    SSC_MODE_1 = 1
    SSC_MODE_2 = 2
    SSC_MODE_3 = 3


class AccessType(Enum):
    ACCESS_3GPP = "3GPP_ACCESS"
    ACCESS_NON_3GPP = "NON_3GPP_ACCESS"


class RatType(Enum):
    NR = "NR"
    EUTRA = "EUTRA"
    WLAN = "WLAN"
    VIRTUAL = "VIRTUAL"
    NB_IOT = "NB-IoT"
    WIRELINE = "WIRELINE"
    WIRELINE_CABLE = "WIRELINE_CABLE"
    WIRELINE_BF = "WIRELINE_BF"
    LTE_M = "LTE-M"
    NR_U = "NR-U"


class UpCnxState(Enum):
    ACTIVATING = "ACTIVATING"
    ACTIVE = "ACTIVE"
    DEACTIVATED = "DEACTIVATED"
    DEACTIVATING = "DEACTIVATING"
    INACTIVE = "INACTIVE"


class Cause(Enum):
    SUCCESS = "SUCCESS"
    USER_NOT_FOUND = "USER_NOT_FOUND"
    DNN_NOT_SUPPORTED = "DNN_NOT_SUPPORTED"
    S_NSSAI_NOT_SUPPORTED = "S_NSSAI_NOT_SUPPORTED"
    PDU_SESSION_NOT_FOUND = "PDU_SESSION_NOT_FOUND"
    INSUFFICIENT_RESOURCES = "INSUFFICIENT_RESOURCES"
    UE_NOT_AUTHORIZED = "UE_NOT_AUTHORIZED"
    NO_NETWORK_SLICES_AVAILABLE = "NO_NETWORK_SLICES_AVAILABLE"
    UNSPECIFIED = "UNSPECIFIED"


@dataclass
class ARP:
    priority_level: int
    preempt_cap: str = "NOT_PREEMPT"
    preempt_vuln: str = "PREEMPTABLE"


@dataclass
class QosFlowProfile:
    five_qi: int
    arp: ARP
    priority_level: Optional[int] = None
    aver_window: Optional[int] = None
    max_data_burst_vol: Optional[int] = None
    gbr_ul: Optional[str] = None
    gbr_dl: Optional[str] = None
    maxbr_ul: Optional[str] = None
    maxbr_dl: Optional[str] = None
    reflective_qos: bool = False
    qnc: bool = False


@dataclass
class QosFlowItem:
    qfi: int
    qos_flow_profile: QosFlowProfile
    qos_flow_setup_item: Optional[Dict] = None


@dataclass
class TunnelInfo:
    ipv4_addr: Optional[str] = None
    ipv6_addr: Optional[str] = None
    teid: Optional[str] = None
    port_number: Optional[int] = None


@dataclass
class QosFlowTunnel:
    qfi: int
    ul_tunnel: TunnelInfo
    dl_tunnel: Optional[TunnelInfo] = None


@dataclass
class N2SmInfo:
    pdu_session_id: int
    qfi_list: List[int]
    qos_profiles: List[Dict]
    cn_tunnel_info: TunnelInfo
    s_nssai: Dict
    session_ambr: Dict[str, str]
    pdu_session_type: str
    up_security_enforcement: Optional[Dict] = None
    ue_integrity_protection_max_data_rate: Optional[Dict] = None
    rsn: Optional[int] = None
    pdu_session_pair_id: Optional[int] = None


@dataclass
class SmContext:
    sm_context_ref: str
    supi: str
    pdu_session_id: int
    dnn: str
    s_nssai: Dict
    serving_nf_id: str
    guami: Dict
    request_type: RequestType
    access_type: AccessType
    rat_type: RatType
    ue_location: Optional[Dict] = None
    ue_time_zone: Optional[str] = None
    n1_sm_msg: Optional[str] = None
    sm_context_status_uri: str = ""
    pcf_id: Optional[str] = None
    same_pcf_selection: bool = False
    pei: Optional[str] = None
    old_pdu_session_id: Optional[int] = None
    ladn_indication: bool = False
    ma_pdu_indication: bool = False
    priority_access: bool = False
    dnn_selection_mode: Optional[str] = None
    trace_requirements: Optional[Dict] = None
    
    # Session state
    pcf_smpolicy_id: Optional[str] = None
    upf_node_id: Optional[str] = None
    upf_ipv4: Optional[str] = None
    upf_n4_port: int = 8805
    upf_n3_ipv4: Optional[str] = None
    upf_n3_teid: Optional[str] = None
    upf_n3_port: int = 2152
    cp_f_seid: int = 0
    up_f_seid: int = 0
    dl_far_id: int = 0
    urr_id: int = 0
    usage_ul_octets: int = 0
    usage_dl_octets: int = 0
    upf_teid_allocated: bool = False
    ue_ipv4: Optional[str] = None
    static_ipv4: Optional[str] = None
    ue_ipv6_prefix: Optional[str] = None
    ue_ipv6_if_id: Optional[str] = None
    pdu_session_type: PduSessionType = PduSessionType.IPV4
    ssc_mode: SscMode = SscMode.SSC_MODE_1
    up_cnx_state: UpCnxState = UpCnxState.ACTIVATING
    qos_flows: List[QosFlowItem] = field(default_factory=list)
    n3_teid: Optional[str] = None
    n3_ipv4: Optional[str] = None
    ebi_list: List[int] = field(default_factory=list)
    eps_bearer_info: List[Dict] = field(default_factory=list)
    eps_interworking: bool = False
    created_at: datetime = field(default_factory=datetime.utcnow)
    updated_at: datetime = field(default_factory=datetime.utcnow)
    
    # Charging
    charging_id: Optional[int] = None
    charging_characteristics: Optional[str] = None

    # Converged charging (Option B): Nchf session granted by CHF
    charging_data_ref: Optional[str] = None
    granted_volume_bytes: int = 0
    granted_time_sec: int = 0
    gpsi: Optional[str] = None
    rating_group: int = 1
    
    # Policy
    session_ambr: Dict[str, str] = field(default_factory=dict)
    default_qos: Optional[QosFlowProfile] = None
    pcc_rules: Dict = field(default_factory=dict)
    
    # PDRs/FARs/QERs/URRs
    pdrs: Dict = field(default_factory=dict)
    fars: Dict = field(default_factory=dict)
    qers: Dict = field(default_factory=dict)
    urrs: Dict = field(default_factory=dict)
    pdr_counter: int = 1
    far_counter: int = 1
    qer_counter: int = 1
    urr_counter: int = 7


class IPPoolManager:
    def __init__(self, pools: List[Dict]):
        self.pools = {}
        self._lock = threading.Lock()
        for pool in pools:
            blackout = pool.get("blackout_seconds", pool.get("blackoutInterval", 0)) or 0
            self.pools[pool["name"]] = {
                "cidr": pool["cidr"],
                "gateway": pool.get("gateway"),
                "dns_primary": pool.get("dns_primary"),
                "dns_secondary": pool.get("dns_secondary"),
                "allocated": set(),
                # Statically assigned UE IPs (from UDM). Sticky: the
                # dynamic scan always skips them, including while the
                # owner is attached and after its session ends, until
                # the reservation is explicitly released.
                "reserved": set(),
                "blackout_seconds": float(blackout),
                "blackout_until": {},
                "network": self._parse_cidr(pool["cidr"]),
            }

    @staticmethod
    def _ip_to_int(ip) -> Optional[int]:
        try:
            parts = [int(x) for x in str(ip).split(".")]
        except (TypeError, ValueError):
            return None
        if len(parts) != 4 or any(not 0 <= p <= 255 for p in parts):
            return None
        return (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]

    @staticmethod
    def _int_to_ip(value: int) -> str:
        return ".".join(str((value >> (8 * j)) & 0xFF) for j in (3, 2, 1, 0))

    def _parse_cidr(self, cidr: str) -> Tuple[int, int]:
        if ":" in cidr:
            # IPv6 - simplified
            return (0, 0)
        network_str, prefix = cidr.split("/")
        prefix = int(prefix)
        ip_int = self._ip_to_int(network_str)
        if ip_int is None:
            raise ValueError(f"invalid pool CIDR {cidr!r}")
        mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
        network = ip_int & mask
        return (network, prefix)

    def allocate(self, pool_name: str, requested_ip: Optional[str] = None) -> Optional[str]:
        pool = self.pools.get(pool_name)
        if not pool:
            return None

        with self._lock:
            if requested_ip:
                ip_int = self._ip_to_int(requested_ip)
                if ip_int is None:
                    return None
                ip_str = self._int_to_ip(ip_int)
                if ip_str == pool["gateway"]:
                    return None
                if not self._ip_in_pool(ip_str, pool):
                    return None
                if ip_int in pool["allocated"]:
                    return None
                pool["allocated"].add(ip_int)
                pool["blackout_until"].pop(ip_int, None)
                return ip_str

            network, prefix = pool["network"]
            if prefix == 0:  # IPv6
                return "2001:db8::1"

            now = time.time()
            for i in range(1, (1 << (32 - prefix)) - 1):
                ip_int = network | i
                if ip_int in pool["allocated"]:
                    continue
                if ip_int in pool["reserved"]:
                    continue
                blackout_until = pool["blackout_until"].get(ip_int)
                if blackout_until is not None:
                    if blackout_until > now:
                        continue
                    del pool["blackout_until"][ip_int]
                ip_str = self._int_to_ip(ip_int)
                if ip_str == pool["gateway"]:
                    continue
                pool["allocated"].add(ip_int)
                return ip_str
            return None

    def validate_static_ip(self, pool_name: str, ip: str) -> Tuple[bool, str]:
        """Pre-flight check for a static assignment (GUI batch validation).

        Returns (ok, reason). ``reserved_by_other`` is reported as ok=False
        only when the address is currently allocated to a live session:
        re-reserving an already reserved address is idempotent.
        """
        pool = self.pools.get(pool_name)
        if not pool:
            return False, "unknown_pool"
        ip_int = self._ip_to_int(ip)
        if ip_int is None:
            return False, "invalid_ipv4"
        ip_str = self._int_to_ip(ip_int)
        if ip_str == pool["gateway"]:
            return False, "gateway_address"
        if not self._ip_in_pool(ip_str, pool):
            return False, "outside_pool"
        if ip_int in pool["allocated"]:
            return False, "already_allocated"
        return True, "ok"

    def reserve(self, pool_name: str, ip: str) -> bool:
        pool = self.pools.get(pool_name)
        if not pool:
            return False
        ok, reason = self.validate_static_ip(pool_name, ip)
        # An already-allocated address can still be reserved: the
        # reservation is sticky protection that takes effect when
        # the current session ends (seeding while the owner UE is
        # attached must work). Dynamic allocation skips it either way.
        if not ok and reason != "already_allocated":
            return False
        ip_int = self._ip_to_int(ip)
        with self._lock:
            pool["reserved"].add(ip_int)
            pool["blackout_until"].pop(ip_int, None)
        return True

    def release_reservation(self, pool_name: str, ip: str) -> bool:
        pool = self.pools.get(pool_name)
        if not pool:
            return False
        ip_int = self._ip_to_int(ip)
        if ip_int is None:
            return False
        with self._lock:
            if ip_int not in pool["reserved"]:
                return False
            pool["reserved"].discard(ip_int)
        return True

    def is_reserved(self, pool_name: str, ip: str) -> bool:
        pool = self.pools.get(pool_name)
        if not pool:
            return False
        ip_int = self._ip_to_int(ip)
        return ip_int is not None and ip_int in pool["reserved"]

    def release(self, pool_name: str, ip: str):
        pool = self.pools.get(pool_name)
        if not pool:
            return
        ip_int = self._ip_to_int(ip)
        if ip_int is None:
            return
        with self._lock:
            pool["allocated"].discard(ip_int)
            if pool["blackout_seconds"] > 0:
                pool["blackout_until"][ip_int] = time.time() + pool["blackout_seconds"]

    def _ip_in_pool(self, ip: str, pool: Dict) -> bool:
        ip_int = self._ip_to_int(ip)
        if ip_int is None:
            return False
        network, prefix = pool["network"]
        if prefix == 0:
            return False
        mask = (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF
        return (ip_int & mask) == network

    def get_pool_info(self, pool_name: str) -> Dict:
        pool = self.pools.get(pool_name)
        if not pool:
            return {}
        network, prefix = pool["network"]
        reserved_ips = sorted(self._int_to_ip(v) for v in pool["reserved"]
                               if self._ip_in_pool(self._int_to_ip(v), pool)) \
            if prefix else []
        now = time.time()
        active_blackout = {
            v for v, until in pool["blackout_until"].items() if until > now
        }
        if prefix and prefix < 31:
            usable = (1 << (32 - prefix)) - 2
            used = len(pool["allocated"] | pool["reserved"] | active_blackout)
            if pool.get("gateway") and self._ip_in_pool(pool["gateway"], pool):
                usable -= 1
            free = max(usable - used, 0)
        else:
            usable = None
            free = None
        return {
            "cidr": pool["cidr"],
            "gateway": pool["gateway"],
            "dns_primary": pool.get("dns_primary"),
            "dns_secondary": pool.get("dns_secondary"),
            "allocated_count": len(pool["allocated"]),
            "reserved_count": len(pool["reserved"]),
            "reserved_ips": reserved_ips[:1000],
            "reserved_truncated": len(reserved_ips) > 1000,
            "blackout_seconds": pool.get("blackout_seconds", 0),
            "blackout_count": len(active_blackout),
            "usable_addresses": usable,
            "free_addresses": free,
        }

    def snapshot(self) -> Dict:
        return {name: self.get_pool_info(name) for name in self.pools}


class UPFSelector:
    def __init__(self, topology_file: str):
        with open(topology_file, "r") as f:
            self.topology = json.load(f)
        n4_address = os.getenv("N4_SMF_UPF_ADDR")
        if n4_address:
            upfs = self.topology.get("upfs", [])
            if not upfs:
                raise ValueError("UPF topology has no entries for N4_SMF_UPF_ADDR")
            custom_upf = upfs[0]
            custom_upf["ipv4"] = n4_address
            custom_upf["n4_port"] = int(os.getenv("PFCP_PORT", custom_upf.get("n4_port", 8805)))
            n3_address = os.getenv("N3_UPF_ADDR")
            if n3_address:
                custom_upf["n3_ipv4"] = n3_address
            self.topology["upfs"] = [custom_upf]
    
    def select_upf(self, dnn: str, s_nssai: Dict, ue_location: Optional[Dict] = None) -> Optional[Dict]:
        candidates = []
        for upf in self.topology.get("upfs", []):
            if dnn not in upf.get("dnn_list", []):
                continue
            if not self._snssai_matches(s_nssai, upf.get("snssai_list", [])):
                continue
            if ue_location and not self._tai_matches(ue_location, upf.get("tai_list", [])):
                continue
            candidates.append(upf)
        
        if not candidates:
            return None
        
        # Select by lowest load ratio
        best = min(candidates, key=lambda u: u.get("current_load", 0) / max(u.get("capacity", 1), 1))
        best["current_load"] = best.get("current_load", 0) + 1
        return best
    
    def _snssai_matches(self, requested: Dict, supported: List[Dict]) -> bool:
        if not requested:
            return True
        sst = requested.get("sst")
        sd = requested.get("sd")
        for snssai in supported:
            if snssai.get("sst") == sst:
                if sd is None or snssai.get("sd") == sd:
                    return True
        return False
    
    def _tai_matches(self, ue_location: Dict, tai_list: List[Dict]) -> bool:
        plmn_id = ue_location.get("plmn_id")
        tac = ue_location.get("tac")
        if not plmn_id or not tac:
            return True
        for tai in tai_list:
            if tai.get("plmn_id") == plmn_id and tai.get("tac") == tac:
                return True
        return False
    
    def release_upf(self, node_id: str):
        for upf in self.topology.get("upfs", []):
            if upf.get("node_id") == node_id:
                upf["current_load"] = max(0, upf.get("current_load", 1) - 1)
                break


class PFCPClient:
    def __init__(self, config: Dict):
        self.config = config
        self.sockets: Dict[str, socket.socket] = {}
        self.associations: Dict[str, Dict] = {}
        self.sequence_numbers: Dict[str, int] = {}
        self.lock = threading.Lock()
        self._response_queues: Dict[str, queue.Queue] = {}
        self._reader_keys = set()
        self.usage_reports: List[Dict] = []
        self.on_usage_report = None
        self.downlink_reports: List[Dict] = []
        self.on_downlink_report = None

    def _get_socket(self, upf_ip: str, upf_port: int) -> socket.socket:
        key = f"{upf_ip}:{upf_port}"
        if key not in self.sockets:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(5)
            sock.bind(("0.0.0.0", 0))
            sock.connect((upf_ip, upf_port))
            self.sockets[key] = sock
            self._response_queues[key] = queue.Queue()
        if key not in self._reader_keys:
            self._reader_keys.add(key)
            threading.Thread(
                target=self._reader_loop,
                args=(key, upf_ip, self.sockets[key]),
                daemon=True,
                name=f"pfcp-rx-{key}",
            ).start()
        return self.sockets[key]

    def _reader_loop(self, key: str, upf_ip: str, sock: socket.socket) -> None:
        responses = self._response_queues[key]
        while True:
            try:
                data = sock.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                header = decode_pfcp_header(data)
            except Exception:
                log.debug("discarding undecodable PFCP packet from UPF %s", upf_ip)
                continue
            if header.get("message_type") == 56:
                self._handle_session_report(data, header, upf_ip)
            else:
                responses.put(data)

    def _recv_response(self, upf_ip: str, upf_port: int) -> bytes:
        key = f"{upf_ip}:{upf_port}"
        responses = self._response_queues.get(key)
        if responses is not None:
            return responses.get(timeout=5)
        return self._get_socket(upf_ip, upf_port).recv(4096)

    def _handle_session_report(self, data: bytes, header: Dict, upf_ip: str) -> None:
        try:
            payload = data[header["header_length"]:]
            ies = decode_pfcp_ies(payload)
            # Acknowledge promptly before invoking CHF/AMF callbacks that may
            # involve HTTP timeouts on another control-plane interface.
            response = encode_pfcp_header(
                57, header["sequence"], 4, seid=header.get("seid")
            ) + encode_pfcp_ie(19, b"\x01")
            for key, sock in list(self.sockets.items()):
                if key.startswith(f"{upf_ip}:"):
                    sock.send(response)
                    break
            report_type = next((ie["data"][0] for ie in ies
                                if ie["type"] == 39 and ie["data"]), 0)
            dld = bool(report_type & 0x01)
            if dld:
                entry = {
                    "upf_ip": upf_ip,
                    "cp_seid": header.get("seid"),
                    "pdr_ids": [
                        int.from_bytes(field_ie["data"][:2], "big")
                        for ie in ies if ie["type"] == 83
                        for field_ie in decode_pfcp_ies(ie["data"])
                        if field_ie["type"] == 56 and len(field_ie["data"]) >= 2
                    ],
                }
                self.downlink_reports.append(entry)
                log.info("PFCP Downlink Data Report from UPF %s SEID=%s PDRs=%s",
                         upf_ip, entry["cp_seid"], entry["pdr_ids"])
                if self.on_downlink_report is not None:
                    self.on_downlink_report(entry)
            else:
                for ie in ies:
                    if ie["type"] != 80:
                        continue
                    entry: Dict[str, Any] = {
                        "upf_ip": upf_ip,
                        "cp_seid": header.get("seid"),
                        "urr_id": None,
                    }
                    for field_ie in decode_pfcp_ies(ie["data"]):
                        if field_ie["type"] == 81 and len(field_ie["data"]) >= 4:
                            entry["urr_id"] = int.from_bytes(field_ie["data"][:4], "big")
                        elif field_ie["type"] == 66 and field_ie["data"]:
                            raw = field_ie["data"]
                            flags = raw[0]
                            offset = 1
                            for name, bit in (
                                ("total_octets", 0x01), ("ul_octets", 0x02),
                                ("dl_octets", 0x04), ("total_packets", 0x08),
                                ("ul_packets", 0x10), ("dl_packets", 0x20),
                            ):
                                if flags & bit and offset + 8 <= len(raw):
                                    entry[name] = int.from_bytes(raw[offset:offset + 8], "big")
                                    offset += 8
                    self.usage_reports.append(entry)
                    log.info(
                        "PFCP usage report from UPF %s SEID=%s URR=%s UL=%s DL=%s octets",
                        upf_ip, entry["cp_seid"], entry["urr_id"],
                        entry.get("ul_octets", 0), entry.get("dl_octets", 0),
                    )
                    if self.on_usage_report is not None:
                        self.on_usage_report(entry)

        except Exception:
            log.warning("failed to parse PFCP Session Report from UPF %s", upf_ip, exc_info=True)
    
    def _next_sequence(self, upf_ip: str) -> int:
        with self.lock:
            seq = self.sequence_numbers.get(upf_ip, 0) + 1
            self.sequence_numbers[upf_ip] = seq % 0xFFFFFF
            return seq
    
    def _build_header(self, msg_type: int, seid: int, sequence: int, flags: int = 0) -> bytes:
        has_seid = bool(flags & 0x01)
        return encode_pfcp_header(
            msg_type, sequence, 0, seid=seid if has_seid else None
        )
    
    def _encode_ie(self, ie_type: int, data: bytes) -> bytes:
        return encode_pfcp_ie(ie_type, data)
    
    def _encode_fteid(self, fteid: Dict) -> bytes:
        if fteid.get("choose"):
            return self._encode_ie(21, b"\x05")

        flags = 0
        data = bytearray()
        teid = int(fteid.get("teid", 0))
        if not 0 <= teid <= 0xFFFFFFFF:
            raise ValueError("PFCP F-TEID TEID must fit in four octets")
        data.extend(teid.to_bytes(4, "big"))
        if fteid.get("ipv4"):
            flags |= 0x01
            data.extend(ipaddress.IPv4Address(fteid["ipv4"]).packed)
        if fteid.get("ipv6"):
            flags |= 0x02
            data.extend(ipaddress.IPv6Address(fteid["ipv6"]).packed)
        if not fteid.get("ipv4") and not fteid.get("ipv6"):
            raise ValueError("PFCP F-TEID requires an IPv4 or IPv6 address")
        return self._encode_ie(21, bytes((flags,)) + bytes(data))
    
    def _encode_pdi(self, pdi: Dict) -> bytes:
        # IE 2: PDI
        data = b""
        if "source_interface" in pdi:
            data += self._encode_ie(20, struct.pack("!B", pdi["source_interface"]))
        if "local_fteid" in pdi:
            data += self._encode_fteid(pdi["local_fteid"])
        if "ue_ipv4" in pdi:
            flags = 0x02 | (0x20 if pdi.get("ue_ip_is_destination") else 0)
            data += self._encode_ie(93, bytes((flags,)) + ipaddress.IPv4Address(pdi["ue_ipv4"]).packed)
        if "network_instance" in pdi:
            data += self._encode_ie(22, encode_network_instance(pdi["network_instance"]))
        if "qfi" in pdi:
            data += self._encode_ie(124, struct.pack("!B", pdi["qfi"]))
        if "application_id" in pdi:
            data += self._encode_ie(24, pdi["application_id"].encode())
        return self._encode_ie(2, data)
    
    def _encode_far(self, far: Dict, ie_type: int = 3) -> bytes:
        data = self._encode_ie(108, int(far["far_id"]).to_bytes(4, "big"))
        data += self._encode_ie(44, struct.pack("!B", far.get("apply_action", 2)))
        if "forwarding_params" in far:
            fp = far["forwarding_params"]
            fp_data = b""
            if "destination_interface" in fp:
                fp_data += self._encode_ie(42, struct.pack("!B", fp["destination_interface"]))
            if "network_instance" in fp:
                fp_data += self._encode_ie(22, encode_network_instance(fp["network_instance"]))
            if "outer_header" in fp:
                outer = fp["outer_header"]
                if not outer.get("ipv4") or "teid" not in outer:
                    raise ValueError("PFCP GTP-U Outer Header Creation needs IPv4 and TEID")
                outer_data = (
                    b"\x01\x00"
                    + int(outer["teid"]).to_bytes(4, "big")
                    + ipaddress.IPv4Address(outer["ipv4"]).packed
                )
                fp_data += self._encode_ie(84, outer_data)
            data += self._encode_ie(4, fp_data)
        return self._encode_ie(ie_type, data)
    
    def _encode_qer(self, qer: Dict, qer_id: int) -> bytes:
        data = self._encode_ie(109, qer_id.to_bytes(4, "big"))
        data += self._encode_ie(25, bytes((int(qer.get("gate", 0)) & 0x03,)))
        if "mbr" in qer:
            mbr = qer["mbr"]
            ul = int(mbr.get("ul", 0))
            dl = int(mbr.get("dl", 0))
            if ul or dl:
                data += self._encode_ie(
                    26,
                    ((ul + 999) // 1000).to_bytes(5, "big")
                    + ((dl + 999) // 1000).to_bytes(5, "big"),
                )
        if "gbr" in qer:
            gbr = qer["gbr"]
            ul = int(gbr.get("ul", 0))
            dl = int(gbr.get("dl", 0))
            if ul or dl:
                data += self._encode_ie(
                    27,
                    ((ul + 999) // 1000).to_bytes(5, "big")
                    + ((dl + 999) // 1000).to_bytes(5, "big"),
                )
        if "qfi" in qer:
            data += self._encode_ie(124, struct.pack("!B", qer["qfi"]))
        return self._encode_ie(7, data)

    def _encode_pdr(
        self, pdr_id: int, precedence: int, pdi: Dict, far_id: int, qer_id: int,
        urr_id: int = 0,
    ) -> bytes:
        data = self._encode_ie(56, pdr_id.to_bytes(2, "big"))
        data += self._encode_ie(29, struct.pack("!I", precedence))
        data += self._encode_pdi(pdi)
        data += self._encode_ie(108, far_id.to_bytes(4, "big"))
        data += self._encode_ie(109, qer_id.to_bytes(4, "big"))
        if urr_id:
            data += self._encode_ie(81, int(urr_id).to_bytes(4, "big"))
        return self._encode_ie(1, data)

    @staticmethod
    def _decode_created_fteid(data: bytes) -> Dict:
        if len(data) < 5:
            raise ValueError("PFCP Created PDR F-TEID is truncated")
        flags = data[0]
        if flags & 0xF0 or flags & 0x04 or flags & 0x08:
            raise ValueError("PFCP Created PDR F-TEID has unsupported flags")
        has_v4 = bool(flags & 0x01)
        has_v6 = bool(flags & 0x02)
        if not has_v4 and not has_v6:
            raise ValueError("PFCP Created PDR F-TEID has no IP address")
        offset = 1
        teid = int.from_bytes(data[offset:offset + 4], "big")
        offset += 4
        result = {"teid": teid}
        if has_v4:
            if len(data) < offset + 4:
                raise ValueError("PFCP Created PDR F-TEID lacks IPv4 address")
            result["ipv4"] = str(ipaddress.IPv4Address(data[offset:offset + 4]))
            offset += 4
        if has_v6:
            if len(data) < offset + 16:
                raise ValueError("PFCP Created PDR F-TEID lacks IPv6 address")
            result["ipv6"] = str(ipaddress.IPv6Address(data[offset:offset + 16]))
            offset += 16
        if offset != len(data):
            raise ValueError("PFCP Created PDR F-TEID has trailing bytes")
        return result
    
    def _encode_urr(self, urr: Dict, urr_id: Optional[int] = None) -> bytes:
        data = b""
        if urr_id is not None:
            data += self._encode_ie(81, int(urr_id).to_bytes(4, "big"))
        triggers = int(urr.get("reporting_triggers", 0)) & 0xFF
        data += self._encode_ie(37, bytes((triggers, 0x00)))
        if "volume_threshold" in urr:
            data += self._encode_ie(
                31, b"\x01" + int(urr["volume_threshold"]).to_bytes(8, "big")
            )
        if "time_threshold" in urr:
            data += self._encode_ie(
                32, int(urr["time_threshold"]).to_bytes(4, "big")
            )
        if "measurement_method" in urr:
            data += self._encode_ie(62, bytes((int(urr["measurement_method"]) & 0x07,)))
        return self._encode_ie(6, data)
    
    @staticmethod
    def _env_int(name: str, default: int) -> int:
        try:
            return int(os.getenv(name, "") or default)
        except ValueError:
            return default

    def _session_ambr_qers(self, sm_context: SmContext) -> Dict:
        """QER dicts carrying the session AMBR as UL/DL MBR (PFCP IE 26)."""
        qfi = sm_context.qos_flows[0].qfi if sm_context.qos_flows else 9
        ambr = (
            {
                "ul": int(sm_context.session_ambr.get("uplink", 0)),
                "dl": int(sm_context.session_ambr.get("downlink", 0)),
            }
            if sm_context.session_ambr
            else {}
        )
        return {"qfi": qfi, "mbr": ambr}

    def session_establishment(self, upf_ip: str, upf_port: int, sm_context: SmContext) -> Tuple[bool, Dict]:
        sock = self._get_socket(upf_ip, upf_port)

        cp_f_seid = sm_context.cp_f_seid or (int(time.time() * 1000) & 0xFFFFFFFFFFFF)
        sm_context.cp_f_seid = cp_f_seid
        
        # Build Session Establishment Request
        msg = bytearray()
        msg += self._encode_ie(60, encode_node_id_fqdn(PFCP_NODE_ID))
        msg += self._encode_ie(57, encode_f_seid(cp_f_seid, sock.getsockname()[0]))

        ul_pdr_id = sm_context.pdr_counter
        dl_pdr_id = ul_pdr_id + 1
        ul_far_id = sm_context.far_counter
        dl_far_id = ul_far_id + 1
        ul_qer_id = sm_context.qer_counter
        dl_qer_id = ul_qer_id + 1
        qfi = sm_context.qos_flows[0].qfi if sm_context.qos_flows else 9

        ul_pdi = {
            "source_interface": 0,
            "local_fteid": {"choose": True},
            "ue_ipv4": sm_context.ue_ipv4,
            "network_instance": sm_context.dnn,
            "qfi": qfi,
        }
        dl_pdi = {
            "source_interface": 1,
            "ue_ipv4": sm_context.ue_ipv4,
            "ue_ip_is_destination": True,
            "network_instance": sm_context.dnn,
            "qfi": qfi,
        }

        urr_id = sm_context.urr_counter
        sm_context.urr_counter += 1
        sm_context.urr_id = urr_id
        msg += self._encode_pdr(ul_pdr_id, 100, ul_pdi, ul_far_id, ul_qer_id, urr_id=urr_id)
        msg += self._encode_pdr(dl_pdr_id, 100, dl_pdi, dl_far_id, dl_qer_id, urr_id=urr_id)
        msg += self._encode_far({
            "far_id": ul_far_id,
            "apply_action": 2,
            "forwarding_params": {
                "destination_interface": 1,
                "network_instance": sm_context.dnn,
            },
        })
        msg += self._encode_far({
            "far_id": dl_far_id,
            "apply_action": 1,
        })

        qer = self._session_ambr_qers(sm_context)
        msg += self._encode_qer(qer, ul_qer_id)
        msg += self._encode_qer(qer, dl_qer_id)
        msg += self._encode_urr(
            {
                "reporting_triggers": 0x06,
                "volume_threshold": self._env_int("URR_VOLUME_THRESHOLD_BYTES", 1048576),
                "time_threshold": self._env_int("URR_TIME_THRESHOLD_SEC", 60),
                "measurement_method": 0x02,
            },
            urr_id=urr_id,
        )
        sm_context.pdr_counter = dl_pdr_id + 1
        sm_context.far_counter = dl_far_id + 1
        sm_context.qer_counter = dl_qer_id + 1
        sm_context.dl_far_id = dl_far_id
        
        # Send; on failure (e.g. UPF restarted alone and dropped our
        # cached association), invalidate the cached association,
        # re-associate, and retry once with a fresh sequence number.
        # The fresh sequence matters: the UPF transaction cache would
        # otherwise replay the first attempt's rejection verbatim.
        for attempt in range(2):
            sequence = self._next_sequence(upf_ip)
            full_msg = encode_pfcp_header(50, sequence, len(msg), seid=0) + msg
            try:
                sock.send(full_msg)
                data = self._recv_response(upf_ip, upf_port)
                response = decode_pfcp_header(data)
                if (
                    response["message_type"] == 51
                    and response["sequence"] == sequence
                    and response["seid"] == cp_f_seid
                ):
                    response_payload = data[response["header_length"]:]
                    if not has_accepted_cause(response_payload):
                        log.warning(
                            "PFCP Session Establishment rejected by UPF %s (attempt %d)",
                            upf_ip, attempt + 1,
                        )
                    else:
                        ies = decode_pfcp_ies(response_payload)
                        up_f_seid = next((ie["data"] for ie in ies if ie["type"] == 57), None)
                        if up_f_seid is not None:
                            sm_context.up_f_seid = decode_f_seid(up_f_seid)
                            for created_pdr in (ie for ie in ies if ie["type"] == 8):
                                created_fields = decode_pfcp_ies(created_pdr["data"])
                                fteid_ie = next(
                                    (ie for ie in created_fields if ie["type"] == 21), None
                                )
                                if fteid_ie is not None:
                                    allocated_fteid = self._decode_created_fteid(fteid_ie["data"])
                                    if allocated_fteid.get("ipv4"):
                                        sm_context.upf_n3_ipv4 = allocated_fteid["ipv4"]
                                    sm_context.upf_n3_teid = str(allocated_fteid["teid"])
                            log.info("PFCP Session established with UPF %s, UP F-SEID=%d", upf_ip, sm_context.up_f_seid)
                            return True, {"up_f_seid": sm_context.up_f_seid}
            except Exception as e:
                log.error("PFCP Session Establishment failed: %s", e)
            if attempt == 0:
                log.info(
                    "Re-associating with UPF %s and retrying PFCP Session Establishment",
                    upf_ip,
                )
                self.associations.pop(upf_ip, None)
                if not self.association_setup(upf_ip, upf_port):
                    break
        return False, {}
    
    def session_modification(self, upf_ip: str, upf_port: int, sm_context: SmContext,
                             n3_teid: Optional[str] = None, n3_ipv4: Optional[str] = None,
                             apply_action: int = 2) -> bool:
        sock = self._get_socket(upf_ip, upf_port)
        sequence = self._next_sequence(upf_ip)
        
        msg = bytearray()
        # Update DL FAR. apply_action 2 = FORWARD (tunnel ready), 1 = DROP
        # (UE CM-IDLE / user plane deactivated, TS 29.244).
        dl_far = {
            "far_id": sm_context.dl_far_id or 2,
            "apply_action": apply_action,
        }
        if apply_action == 2:
            dl_far["forwarding_params"] = {
                "destination_interface": 0,
                "network_instance": sm_context.dnn,
                "outer_header": {
                    "ipv4": n3_ipv4,
                    "teid": int(n3_teid, 16) if isinstance(n3_teid, str) and n3_teid.startswith("0x") else int(n3_teid),
                }
            }
        msg += self._encode_far(dl_far, ie_type=10)
        
        full_msg = encode_pfcp_header(52, sequence, len(msg), seid=sm_context.up_f_seid) + msg
        
        try:
            sock.send(full_msg)
            data = self._recv_response(upf_ip, upf_port)
            response = decode_pfcp_header(data)
            if (
                response["message_type"] == 53
                and response["sequence"] == sequence
                and response["seid"] == sm_context.up_f_seid
                and has_accepted_cause(data[response["header_length"]:])
            ):
                log.info("PFCP Session Modification successful")
                return True
        except Exception as e:
            log.error("PFCP Session Modification failed: %s", e)
        return False
    
    def session_deletion(self, upf_ip: str, upf_port: int, sm_context: SmContext) -> bool:
        sock = self._get_socket(upf_ip, upf_port)
        sequence = self._next_sequence(upf_ip)
        
        msg = bytearray()
        full_msg = encode_pfcp_header(54, sequence, len(msg), seid=sm_context.up_f_seid) + msg
        
        try:
            sock.send(full_msg)
            data = self._recv_response(upf_ip, upf_port)
            response = decode_pfcp_header(data)
            if (
                response["message_type"] == 55
                and response["sequence"] == sequence
                and                 response["seid"] == sm_context.up_f_seid
                and has_accepted_cause(data[response["header_length"]:])
            ):
                log.info("PFCP Session Deletion successful")
                return True
        except Exception as e:
            log.error("PFCP Session Deletion failed: %s", e)
        return False

    def pfcp_session_update(self, upf_ip: str, upf_port: int, seid: int, ies: bytes) -> bool:
        """Generic PFCP Update Session (type 52) carrying arbitrary IEs.

        Used by B2 to program Volume Quota (IE 73) into a URR via
        Update URR (IE 7).
        """
        sock = self._get_socket(upf_ip, upf_port)
        sequence = self._next_sequence(upf_ip)
        full_msg = encode_pfcp_header(52, sequence, len(ies), seid=seid) + ies
        try:
            sock.send(full_msg)
            data = self._recv_response(upf_ip, upf_port)
            response = decode_pfcp_header(data)
            if (
                response["message_type"] == 53
                and response["sequence"] == sequence
                and response["seid"] == seid
                and has_accepted_cause(data[response["header_length"]:])
            ):
                log.info("PFCP Session Update successful")
                return True
        except Exception as e:
            log.error("PFCP Session Update failed: %s", e)
        return False


    def association_setup(self, upf_ip: str, upf_port: int) -> bool:
        sock = self._get_socket(upf_ip, upf_port)
        sequence = self._next_sequence(upf_ip)
        
        msg = bytearray()
        msg += self._encode_ie(60, encode_node_id_fqdn(PFCP_NODE_ID))
        
        full_msg = encode_pfcp_header(5, sequence, len(msg)) + msg
        
        try:
            sock.send(full_msg)
            data = self._recv_response(upf_ip, upf_port)
            response = decode_pfcp_header(data)
            if (
                response["message_type"] == 6
                and response["sequence"] == sequence
                and response["seid"] is None
                and has_accepted_cause(data[response["header_length"]:])
            ):
                log.info("PFCP Association established with UPF %s", upf_ip)
                self.associations[upf_ip] = {"established": True}
                return True
        except Exception as e:
            log.error("PFCP Association Setup failed: %s", e)
        return False


class NchfClient:
    """Nchf_ConvergedCharging client (TS 32.290 / 32.291), sync HTTP.

    SMF acts as the charging consumer (CTF). Creates one charging session
    per PDU session, reports usage over its lifetime, and releases it on
    teardown. Runs in bypass mode when CHF is down so sessions are never
    blocked by charging.
    """

    def __init__(self, addr: str, port: int, timeout: int = 5):
        self.addr = addr
        self.port = port
        self.base = f"http://{addr}:{port}/nchf-convergedcharging/v3"
        self.timeout = timeout

    def _post(self, path: str, body: Dict) -> Tuple[Optional[int], Optional[Dict]]:
        try:
            r = requests.post(self.base + path, json=body, timeout=self.timeout)
            return r.status_code, (r.json() if r.text.strip() else {})
        except Exception as e:
            log.warning("Nchf %s failed: %s", path, e)
            return None, None

    def create(
        self,
        supi: str,
        dnn: str,
        pdu_session_id: int,
        s_nssai: Dict,
        notify_uri: str,
        charging_characteristics: Optional[str],
        rating_group: int = 1,
    ) -> Optional[Dict]:
        """INITIAL: create a charging session and return granted quota."""
        body = {
            "nfConsumerIdentification": {"supi": supi},
            "invocationTimeStamp": datetime.utcnow().isoformat() + "Z",
            "invocationSequenceNumber": 1,
            "notifyUri": notify_uri,
            "subscriberIdentifier": supi,
            "pDUSessionChargingInformation": {
                "pduSessionInformation": {
                    "dnnId": dnn,
                    "pduSessionID": pdu_session_id,
                    "pduSessionType": "IPV4",
                    "ratType": "NR",
                    "networkSlicingInfo": {"sNSSAI": s_nssai or {"sst": 1}},
                    "qoSInformation": {"5qi": 9},
                }
            },
            "requestType": "INITIAL_REQUEST",
            "chargingCharacteristics": charging_characteristics or "",
            "ratingGroup": rating_group,
        }
        code, resp = self._post("/chargingdata", body)
        if code == 201 and resp:
            mui = (resp.get("multipleUnitInformation") or [{}])[0]
            gu = mui.get("grantedUnit", {})
            return {
                "charging_data_ref": resp.get("chargingDataRef"),
                "granted_volume_bytes": int(gu.get("totalVolume", 0)),
                "granted_time_sec": int(gu.get("time", 0)),
                "rating_group": int(mui.get("ratingGroup", 1)),
                "triggers": resp.get("triggers", []),
            }
        log.warning("Nchf CREATE returned %s %s", code, resp)
        return None

    def update(self, charging_data_ref: str, ul_bytes: int, dl_bytes: int) -> Optional[Dict]:
        """UPDATE: report accumulated usage and request additional quota."""
        body = {
            "nfConsumerIdentification": {"supi": ""},
            "invocationTimeStamp": datetime.utcnow().isoformat() + "Z",
            "invocationSequenceNumber": 2,
            "multipleUnitUsage": [
                {
                    "usedUnitContainer": [
                        {"totalVolume": {"totalVolume": ul_bytes + dl_bytes}},
                    ],
                },
            ],
            "requestType": "UPDATE_REQUEST",
        }
        code, resp = self._post(f"/chargingdata/{charging_data_ref}/update", body)
        if code == 200 and resp:
            mui = (resp.get("multipleUnitInformation") or [{}])[0]
            gu = mui.get("grantedUnit", {})
            return {
                "granted_volume_bytes": int(gu.get("totalVolume", 0)),
                "granted_time_sec": int(gu.get("time", 0)),
            }
        log.warning("Nchf UPDATE returned %s %s", code, resp)
        return None

    def release(self, charging_data_ref: str, ul_bytes: int, dl_bytes: int) -> bool:
        """TERMINATE: report final usage and end the charging session."""
        body = {
            "nfConsumerIdentification": {"supi": ""},
            "invocationTimeStamp": datetime.utcnow().isoformat() + "Z",
            "invocationSequenceNumber": 3,
            "multipleUnitUsage": [
                {
                    "usedUnitContainer": [
                        {"totalVolume": {"totalVolume": ul_bytes + dl_bytes}},
                    ],
                },
            ],
            "requestType": "TERMINATION_REQUEST",
        }
        code, _ = self._post(f"/chargingdata/{charging_data_ref}/release", body)
        return code == 204
    
class GTPv2CServer:
    def __init__(self, config: Dict, smf_engine):
        self.config = config
        self.smf_engine = smf_engine
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("0.0.0.0", config.get("gtpc_port", 2123)))
        self.running = False
        self.sequence = 0
        self.teid_counter = 1
    
    def start(self):
        self.running = True
        threading.Thread(target=self._listen, daemon=True).start()
    
    def stop(self):
        self.running = False
        self.sock.close()
    
    def _listen(self):
        while self.running:
            try:
                data, addr = self.sock.recvfrom(4096)
                threading.Thread(target=self._handle_message, args=(data, addr), daemon=True).start()
            except OSError:
                break
    
    def _handle_message(self, data: bytes, addr: Tuple):
        if len(data) < 12:
            return
        
        version_flags = data[0]
        msg_type = data[1]
        msg_len = struct.unpack("!H", data[2:4])[0]
        teid = struct.unpack("!I", data[4:8])[0]
        seq = int.from_bytes(data[8:11], "big")
        
        # Parse IEs (simplified)
        ies = self._parse_ies(data[12:])
        
        if msg_type == 32:  # Create Session Request
            self._handle_create_session(ies, addr, seq)
        elif msg_type == 34:  # Modify Bearer Request
            self._handle_modify_bearer(ies, addr, seq)
        elif msg_type == 36:  # Delete Session Request
            self._handle_delete_session(ies, addr, seq)
        elif msg_type == 1:  # Echo Request
            self._send_echo_response(addr, seq, teid)
    
    def _parse_ies(self, data: bytes) -> Dict:
        ies = {}
        i = 0
        while i < len(data):
            if i + 4 > len(data):
                break
            ie_type = data[i]
            ie_len = struct.unpack("!H", data[i+1:i+3])[0]
            ie_instance = data[i+3]
            ie_data = data[i+4:i+4+ie_len]
            ies[ie_type] = {"instance": ie_instance, "data": ie_data, "len": ie_len}
            i += 4 + ie_len
        return ies
    
    def _handle_create_session(self, ies: Dict, addr: Tuple, seq: int):
        # Extract IMSI (IE 1), APN (IE 71), RAT Type (IE 22), ULI (IE 20), etc.
        imsi = self._decode_imsi(ies.get(1, {}).get("data", b""))
        apn = self._decode_apn(ies.get(71, {}).get("data", b""))
        rat_type = ies.get(22, {}).get("data", b"\x06")[0]  # Default EUTRA
        uli = self._decode_uli(ies.get(20, {}).get("data", b""))
        sender_fteid = self._decode_fteid(ies.get(87, {}).get("data", b""))
        apn_ambr = self._decode_ambr(ies.get(79, {}).get("data", b""))
        bearer_ctx = ies.get(93, {}).get("data", b"")
        
        # Create SM context for EPS
        # This would map to N7 CreateSMPolicy via PCF
        log.info("GTPv2-C Create Session Request: IMSI=%s APN=%s RAT=%d", imsi, apn, rat_type)
        
        # For now, send a basic Create Session Response
        self._send_create_session_response(addr, seq, sender_fteid.get("teid", 0), imsi, apn)
    
    def _handle_modify_bearer(self, ies: Dict, addr: Tuple, seq: int):
        log.info("GTPv2-C Modify Bearer Request")
        self._send_modify_bearer_response(addr, seq)
    
    def _handle_delete_session(self, ies: Dict, addr: Tuple, seq: int):
        log.info("GTPv2-C Delete Session Request")
        self._send_delete_session_response(addr, seq)
    
    def _decode_imsi(self, data: bytes) -> str:
        if not data:
            return ""
        # BCD encoding
        imsi = ""
        for b in data:
            imsi += str(b & 0xF)
            imsi += str((b >> 4) & 0xF)
        return imsi.rstrip("fF")
    
    def _decode_apn(self, data: bytes) -> str:
        if not data:
            return ""
        apn = ""
        i = 0
        while i < len(data):
            length = data[i]
            if length == 0:
                break
            apn += data[i+1:i+1+length].decode() + "."
            i += 1 + length
        return apn.rstrip(".")
    
    def _decode_uli(self, data: bytes) -> Dict:
        if len(data) < 2:
            return {}
        uli_type = data[0]
        result = {"type": uli_type}
        if uli_type == 0:  # CGI
            pass
        elif uli_type == 1:  # SAI
            pass
        elif uli_type == 2:  # RAI
            pass
        elif uli_type == 3:  # TAI
            if len(data) >= 7:
                plmn = data[1:4]
                tac = struct.unpack("!H", data[5:7])[0]
                result["plmn_id"] = self._decode_plmn(plmn)
                result["tac"] = tac
        elif uli_type == 4:  # ECGI
            pass
        return result
    
    def _decode_plmn(self, data: bytes) -> str:
        if len(data) != 3:
            return ""
        mcc = ((data[0] & 0xF) * 100) + ((data[0] >> 4) * 10) + (data[1] & 0xF)
        mnc = ((data[1] >> 4) * 100) + ((data[2] & 0xF) * 10) + (data[2] >> 4)
        return f"{mcc}{mnc:02d}"
    
    def _decode_fteid(self, data: bytes) -> Dict:
        if len(data) < 9:
            return {}
        v4 = (data[0] >> 6) & 1
        v6 = (data[0] >> 5) & 1
        interface = data[0] & 0x1F
        teid = struct.unpack("!I", data[1:5])[0]
        result = {"interface": interface, "teid": teid}
        if v4 and len(data) >= 9:
            ip = ".".join(str(b) for b in data[5:9])
            result["ipv4"] = ip
        return result
    
    def _decode_ambr(self, data: bytes) -> Dict:
        if len(data) < 8:
            return {}
        ul = struct.unpack("!I", data[:4])[0]
        dl = struct.unpack("!I", data[4:8])[0]
        return {"ul": ul, "dl": dl}
    
    def _send_create_session_response(self, addr: Tuple, seq: int, sender_teid: int, imsi: str, apn: str):
        # Build Create Session Response
        self.sequence = (self.sequence + 1) % 0xFFFFFF
        teid = self.teid_counter
        self.teid_counter += 1
        
        # Header
        msg = bytearray()
        msg.append(0x48)  # Version 2, P=0, T=1
        msg.append(33)  # Create Session Response
        msg.extend(struct.pack("!H", 0))  # Length placeholder
        msg.extend(struct.pack("!I", teid))
        msg.extend(self.sequence.to_bytes(3, "big"))
        
        # Cause IE (2)
        msg.append(2)
        msg.extend(struct.pack("!H", 2))
        msg.append(0)
        msg.extend(struct.pack("!H", 16))  # Request accepted
        
        # PGW S5/S8 F-TEID (87)
        msg.append(87)
        msg.extend(struct.pack("!H", 9))
        msg.append(0)
        msg.append(0xC5)  # V4=1, V6=0, Interface=5 (S5/S8)
        msg.extend(struct.pack("!I", teid))
        msg.extend(socket.inet_aton("10.0.0.30"))  # UPF IP
        
        # PGW S5/S8 IP (94) - optional
        
        # PAA (79) - PDN Address Allocation
        msg.append(79)
        msg.extend(struct.pack("!H", 6))
        msg.append(0)
        msg.append(0x01)  # IPv4
        msg.extend(socket.inet_aton("10.60.0.2"))  # UE IP
        
        # APN Restriction (101)
        msg.append(101)
        msg.extend(struct.pack("!H", 1))
        msg.append(0)
        msg.append(0)  # No restriction
        
        # Update length
        msg_len = len(msg) - 4
        msg[2:4] = struct.pack("!H", msg_len)
        
        self.sock.sendto(msg, addr)
    
    def _send_modify_bearer_response(self, addr: Tuple, seq: int):
        self.sequence = (self.sequence + 1) % 0xFFFFFF
        msg = bytearray()
        msg.append(0x48)
        msg.append(35)  # Modify Bearer Response
        msg.extend(struct.pack("!H", 2))
        msg.extend(struct.pack("!I", 0))
        msg.extend(self.sequence.to_bytes(3, "big"))
        msg.append(2)
        msg.extend(struct.pack("!H", 2))
        msg.append(0)
        msg.extend(struct.pack("!H", 16))
        msg[2:4] = struct.pack("!H", len(msg) - 4)
        self.sock.sendto(msg, addr)
    
    def _send_delete_session_response(self, addr: Tuple, seq: int):
        self.sequence = (self.sequence + 1) % 0xFFFFFF
        msg = bytearray()
        msg.append(0x48)
        msg.append(37)  # Delete Session Response
        msg.extend(struct.pack("!H", 2))
        msg.extend(struct.pack("!I", 0))
        msg.extend(self.sequence.to_bytes(3, "big"))
        msg.append(2)
        msg.extend(struct.pack("!H", 2))
        msg.append(0)
        msg.extend(struct.pack("!H", 16))
        msg[2:4] = struct.pack("!H", len(msg) - 4)
        self.sock.sendto(msg, addr)
    
    def _send_echo_response(self, addr: Tuple, seq: int, teid: int):
        self.sequence = (self.sequence + 1) % 0xFFFFFF
        msg = bytearray()
        msg.append(0x40)  # Version 2, T=0
        msg.append(2)  # Echo Response
        msg.extend(struct.pack("!H", 0))
        msg.extend(b"\x00\x00\x00\x00")
        msg.extend(self.sequence.to_bytes(3, "big"))
        msg[2:4] = struct.pack("!H", len(msg) - 4)
        self.sock.sendto(msg, addr)


class SMFEngine:
    def __init__(self, config: Dict):
        self.config = config
        self.sm_contexts: Dict[str, SmContext] = {}
        self.ip_pools = IPPoolManager(config.get("ip_pools", []))
        self.upf_selector = UPFSelector(config.get("upf", {}).get("topology_file", UPF_TOPOLOGY_PATH))
        self.pfcp_client = PFCPClient(config.get("n4", {}))
        self.pfcp_client.on_usage_report = self._on_pfcp_usage_report
        self.pfcp_client.on_downlink_report = self._on_pfcp_downlink_report
        self.gtpc_server = GTPv2CServer(config.get("gtpc", {}), self)
        self.context_lock = threading.Lock()
        # Converged charging (Option B): SMF is the Nchf consumer (CTF).
        # SMF_CHF_ADDR/PORT default to s3c-chf:8080; set SMF_CHF_ADDR=scp5g
        # to route Nchf through the 5G SCP (slice-6 opt-in).
        self.chf_addr = config.get("chf_addr") or os.getenv("SMF_CHF_ADDR") or "s3c-chf"
        self.chf_port = int(config.get("chf_port") or os.getenv("SMF_CHF_PORT") or 8080)
        self.nchf_client = NchfClient(self.chf_addr, self.chf_port)
        self._register_with_nrf()

    def _on_pfcp_downlink_report(self, entry: Dict) -> None:
        cp_seid = entry.get("cp_seid")
        with self.context_lock:
            ctx = next((c for c in self.sm_contexts.values()
                        if c.cp_f_seid == cp_seid), None)
            if ctx is None:
                log.warning("PFCP Downlink Data Report for unknown CP F-SEID %s", cp_seid)
                return
            if ctx.up_cnx_state != UpCnxState.DEACTIVATED:
                log.warning("ignoring PFCP Downlink Data Report for %s: upCnxState=%s",
                            ctx.supi, ctx.up_cnx_state.value)
                return
            supi = ctx.supi
        amf_url = os.getenv("SMF_AMF_URL", "http://s3c-amf:8001").rstrip("/")
        try:
            response = requests.post(
                f"{amf_url}/namf-comm/v1/ue-contexts/{supi}/paging",
                json={"source": "pfcp-downlink-data-report",
                      "pduSessionId": ctx.pdu_session_id},
                timeout=3,
            )
            if response.status_code >= 400:
                log.warning("AMF paging request failed for %s: HTTP %s %s",
                            supi, response.status_code, response.text[:200])
            else:
                log.info("AMF paging triggered for %s from PFCP Downlink Data Report", supi)
        except requests.RequestException as exc:
            log.warning("AMF paging request failed for %s: %s", supi, exc)
    
    def _on_pfcp_usage_report(self, entry: Dict) -> None:
        cp_seid = entry.get("cp_seid")
        with self.context_lock:
            ctx = next(
                (c for c in self.sm_contexts.values() if c.cp_f_seid == cp_seid),
                None,
            )
            if ctx is None:
                log.warning(
                    "usage report for unknown CP F-SEID %s dropped", cp_seid
                )
                return
            ctx.usage_ul_octets = getattr(ctx, "usage_ul_octets", 0) + int(
                entry.get("ul_octets", 0) or 0
            )
            ctx.usage_dl_octets = getattr(ctx, "usage_dl_octets", 0) + int(
                entry.get("dl_octets", 0) or 0
            )
        log.info(
            "usage for %s: UL=%d DL=%d octets (cumulative)",
            ctx.supi, ctx.usage_ul_octets, ctx.usage_dl_octets,
        )
        # Converged charging (Option B): if a charging session exists and
        # cumulative usage reached the granted volume, ask CHF for more
        # quota and reprogram the URR at the UPF.
        if (
            ctx.charging_data_ref
            and ctx.granted_volume_bytes
            and (ctx.usage_ul_octets + ctx.usage_dl_octets) >= ctx.granted_volume_bytes
        ):
            grant = self.nchf_client.update(
                ctx.charging_data_ref, ctx.usage_ul_octets, ctx.usage_dl_octets
            )
            if grant:
                ctx.granted_volume_bytes = grant["granted_volume_bytes"]
                ctx.granted_time_sec = grant["granted_time_sec"]
                self._program_volume_quota(ctx, grant["granted_volume_bytes"])
                log.info(
                    "charging quota re-granted for %s ref=%s vol=%d time=%d",
                    ctx.supi, ctx.charging_data_ref,
                    grant["granted_volume_bytes"], grant["granted_time_sec"],
                )
            else:
                log.warning(
                    "charging UPDATE failed for %s ref=%s; quota exhausted",
                    ctx.supi, ctx.charging_data_ref,
                )

    def _program_volume_quota(self, ctx: SmContext, volume_bytes: int) -> None:
        """Program Volume Quota (IE 73) into the URR via PFCP Update Session.

        Update URR (IE 7) carries URR ID (IE 81) + Volume Quota (IE 73).
        """
        urr_update = bytearray()
        urr_update += self.pfcp_client._encode_ie(81, int(ctx.urr_id).to_bytes(4, "big"))
        urr_update += self.pfcp_client._encode_ie(73, int(volume_bytes).to_bytes(8, "big"))
        ies = self.pfcp_client._encode_ie(7, bytes(urr_update))
        ok = self.pfcp_client.pfcp_session_update(
            ctx.upf_ipv4, ctx.upf_n4_port, ctx.up_f_seid, ies
        )
        if ok:
            log.info(
                "volume quota programmed at UPF for %s ref=%s urr=%d vol=%d",
                ctx.supi, ctx.charging_data_ref, ctx.urr_id, volume_bytes,
            )
        else:
            log.warning(
                "failed to program volume quota at UPF for %s ref=%s",
                ctx.supi, ctx.charging_data_ref,
            )

    def _register_with_nrf(self):
        nrf_endpoint = _endpoint_url(
            self.config, "nrf", "NRF_ADDR", "NRF_PORT", "s3c-nrf", 8000
        )
        try:
            resp = requests.put(
                f"{nrf_endpoint}/nnrf-nfm/v1/nf-instances/smf-instance",
                json={
                    "nfInstanceId": "smf-instance",
                    "nfType": "SMF",
                    "nfStatus": "REGISTERED",
                    "smfInfo": {
                        "sNssaiSmfInfoList": [
                            {"sNssai": {"sst": 1, "sd": "010203"}, "dnnSmfInfoList": [{"dnn": "internet"}]},
                            {"sNssai": {"sst": 2, "sd": "040506"}, "dnnSmfInfoList": [{"dnn": "ims"}]},
                        ],
                        "taiList": [{"plmnId": "64108", "tac": 1}, {"plmnId": "64108", "tac": 2}],
                        "taiRangeList": [],
                        "pgwFqdn": "pgw.example.com",
                        "accessType": ["3GPP_ACCESS", "NON_3GPP_ACCESS"],
                        "priority": 10,
                    },
                    "ipv4Addresses": ["10.0.0.10"],
                    "fqdn": "smf.example.com",
                    "capacity": 100000,
                    "load": 0,
                    "loadTimeStamp": datetime.utcnow().isoformat() + "Z",
                },
                timeout=5,
            )
            if resp.status_code in (200, 201):
                log.info("Registered with NRF")
        except Exception as e:
            log.warning("Could not register with NRF: %s", e)
    
    def create_sm_context(self, data: Dict) -> Tuple[Dict, int, Dict]:
        supi = data.get("supi", "")
        pdu_session_id = data.get("pduSessionId", 0)
        dnn = data.get("dnn", "internet")
        s_nssai = data.get("sNssai", {"sst": 1})
        request_type = RequestType(data.get("requestType", "INITIAL_REQUEST"))
        access_type = AccessType(data.get("anType", "3GPP_ACCESS"))
        rat_type = RatType(data.get("ratType", "NR"))
        
        # Generate SM Context Ref
        sm_context_ref = str(uuid.uuid4())
        
        # Get subscription data from UDM
        subs_data = self._get_subscription_data(supi, dnn, s_nssai)
        
        # Create SM Context
        ctx = SmContext(
            sm_context_ref=sm_context_ref,
            supi=supi,
            gpsi=data.get("gpsi"),
            pdu_session_id=pdu_session_id,
            dnn=dnn,
            s_nssai=s_nssai,
            serving_nf_id=data.get("servingNfId", "amf-1"),
            guami=data.get("guami", {}),
            request_type=request_type,
            access_type=access_type,
            rat_type=rat_type,
            ue_location=data.get("userLocationInfo"),
            ue_time_zone=data.get("ueTimeZone"),
            n1_sm_msg=data.get("n1SmMsg"),
            sm_context_status_uri=data.get("smContextStatusUri", ""),
            pcf_id=data.get("pcfId"),
            same_pcf_selection=data.get("samePcfSelection", False),
            pei=data.get("pei"),
            old_pdu_session_id=data.get("oldPduSessionId"),
            ladn_indication=data.get("ladnIndication", False),
            ma_pdu_indication=data.get("maPduIndication", False),
            priority_access=data.get("priorityAccess", False),
            dnn_selection_mode=data.get("dnnSelectionMode"),
            trace_requirements=data.get("traceRequirements"),
        )
        
        # Apply subscription data
        ambr_source = "default"
        if subs_data:
            ctx.session_ambr = subs_data.get("subsSessAmbr", {"uplink": "1000000000", "downlink": "1000000000"})
            ambr_source = "UDM" if subs_data.get("subsSessAmbr") else "default"
            default_qos = subs_data.get("subsDefQos", {})
            ctx.default_qos = QosFlowProfile(
                five_qi=default_qos.get("5qi", 9),
                arp=ARP(
                    priority_level=default_qos.get("arp", {}).get("priorityLevel", 8),
                    preempt_cap=default_qos.get("arp", {}).get("preemptCap", "NOT_PREEMPT"),
                    preempt_vuln=default_qos.get("arp", {}).get("preemptVuln", "PREEMPTABLE"),
                ),
                priority_level=default_qos.get("priorityLevel"),
                aver_window=default_qos.get("averWindow"),
                max_data_burst_vol=default_qos.get("maxDataBurstVol"),
            )
            ctx.charging_characteristics = subs_data.get("chargingCharacteristics", "1")
            ctx.pdu_session_type = PduSessionType(subs_data.get("allowedPduSessionTypes", ["IPv4"])[0])
            ctx.ssc_mode = SscMode(subs_data.get("allowedSscModes", [1])[0])
        else:
            log.warning(
                "SM context %s: no UDM subscription data for %s, using default QoS/AMBR",
                sm_context_ref, supi,
            )
        
        # Re-registration race: a restarted UE creates a new session
        # before the AMF has released the previous one. Release any
        # lingering context for this SUPI+PSI first so its (static) IP
        # is free instead of rejecting with IP_ADDRESS_UNAVAILABLE.
        self._release_stale_contexts(supi, pdu_session_id)

        # Select UPF
        upf = self.upf_selector.select_upf(dnn, s_nssai, ctx.ue_location)
        if not upf:
            return {"cause": "NO_UPF_AVAILABLE"}, 500, {}
        
        ctx.upf_node_id = upf.get("node_id")
        ctx.upf_ipv4 = upf.get("ipv4")
        ctx.upf_n4_port = upf.get("n4_port", 8805)
        ctx.upf_n3_ipv4 = upf.get("n3_ipv4")
        ctx.upf_n3_port = upf.get("n3_port", 2152)
        
        # Allocate UE IP. A subscriber with a static IPv4 in its UDM APN
        # profile gets exactly that address or the session is rejected;
        # everyone else takes the lowest free pool address.
        dnn_config = self.config.get("dnn_configs", {}).get(dnn, {})
        ip_pools = dnn_config.get("ip_pools", ["default-ipv4", "default-ipv6"])
        requested_static = subs_data.get("staticIpv4") if subs_data else None
        ctx.static_ipv4 = requested_static
        ctx.ue_ipv4 = self.ip_pools.allocate(ip_pools[0], requested_ip=requested_static)
        if not ctx.ue_ipv4:
            if requested_static:
                log.warning(
                    "SM context %s: static UE IPv4 %s unavailable in pool %s; rejecting session",
                    sm_context_ref, requested_static, ip_pools[0],
                )
            return {"cause": "IP_ADDRESS_UNAVAILABLE"}, 500, {}
        
        # Setup PFCP association
        if not self.pfcp_client.associations.get(ctx.upf_ipv4):
            if not self.pfcp_client.association_setup(ctx.upf_ipv4, ctx.upf_n4_port):
                self.ip_pools.release(ip_pools[0], ctx.ue_ipv4)
                self.upf_selector.release_upf(ctx.upf_node_id)
                return {"cause": "PFCP_ASSOCIATION_SETUP_FAILED"}, 502, {}
        
        # Create policy association with PCF before the PFCP session so the
        # effective session-AMBR (sessRules authSessAmbr, else the request's
        # subsSessAmbr) is in place before the N2 info and the PFCP QER MBR.
        pcf_resp = self._create_pcf_policy(ctx)
        if pcf_resp:
            ctx.pcf_smpolicy_id = pcf_resp.get("smPolicyId")
            ctx.pcc_rules = pcf_resp.get("pccRules", {})
            # Apply session AMBR (PCF rule value else request/subs value)
            self._apply_policy_session_ambr(ctx, pcf_resp, ambr_source)
            # Apply QoS from policy
            self._apply_policy_qos(ctx, pcf_resp)
            # Extract charging profile (ratingGroup) from PCF chgDecs
            self._apply_policy_charging(ctx, pcf_resp)
        else:
            log.warning(
                "SM context %s: no PCF policy created, using default QoS flows",
                sm_context_ref,
            )
        # Establish PFCP session
        success, pfcp_resp = self.pfcp_client.session_establishment(ctx.upf_ipv4, ctx.upf_n4_port, ctx)
        if not success:
            self.ip_pools.release(ip_pools[0], ctx.ue_ipv4)
            self.upf_selector.release_upf(ctx.upf_node_id)
            return {"cause": "PFCP_SESSION_ESTABLISHMENT_FAILED"}, 500, {}


        # Converged charging (Option B): create charging session at CHF.
        # On failure the session still comes up without charging (graceful
        # degradation) so a momentarily-down CHF never blocks attach.
        nchf_client = getattr(self, "nchf_client", None)
        charging_result = None
        if nchf_client:
            notify_uri = f"http://{self.config.get('smf', {}).get('host', 's3c-smf')}:{self.config.get('smf', {}).get('sbi_port', 7777)}/nchf-notify"
            charging_result = nchf_client.create(
                supi=ctx.supi,
                dnn=ctx.dnn,
                pdu_session_id=ctx.pdu_session_id,
                s_nssai=ctx.s_nssai,
                notify_uri=notify_uri,
                charging_characteristics=ctx.charging_characteristics,
                rating_group=ctx.rating_group,
            )
        if charging_result:
            ctx.charging_data_ref = charging_result["charging_data_ref"]
            ctx.granted_volume_bytes = charging_result["granted_volume_bytes"]
            ctx.granted_time_sec = charging_result["granted_time_sec"]
            log.info(
                "charging session created for %s ref=%s grant vol=%d time=%d rg=%d",
                ctx.supi, ctx.charging_data_ref,
                charging_result["granted_volume_bytes"],
                charging_result["granted_time_sec"],
                charging_result["rating_group"],
            )
            # Program the granted Volume Quota (IE 73) into the URR at the UPF.
            self._program_volume_quota(ctx, charging_result["granted_volume_bytes"])
        else:
            log.warning(
                "CHF create failed for %s; session continues without charging",
                ctx.supi,
            )
        
        # Create QoS flows
        self._create_qos_flows(ctx)
        
        # Allocate EBI for EPS interworking
        if self.config.get("eps_interworking", {}).get("enabled"):
            ctx.ebi_list = list(range(5, 15))
        
        with self.context_lock:
            self.sm_contexts[sm_context_ref] = ctx
        
        # Build response
        response = {
            "cause": "SUCCESS",
            "smContextRef": sm_context_ref,
            "ipv4Address": ctx.ue_ipv4,
            "upCnxState": ctx.up_cnx_state.value,
            "n2SmInfo": self._build_n2_sm_info(ctx),
            "n2SmInfoType": "PDU_RES_SETUP",
            "selectedSmfId": "smf-instance",
        }
        
        headers = {"Location": f"/nsmf-pdusession/v1/sm-contexts/{sm_context_ref}"}
        return response, 201, headers
    
    def _pool_for_dnn(self, dnn: Optional[str] = None, pool: Optional[str] = None) -> Optional[str]:
        # Strict on purpose (admin/seed paths): an unknown DNN must not
        # silently reserve in the default pool. Session creation keeps
        # its own lenient ip_pools[0] fallback.
        if pool:
            return pool if pool in self.ip_pools.pools else None
        dnn_config = self.config.get("dnn_configs", {}).get(dnn or "")
        if dnn_config is None:
            return None
        pools = dnn_config.get("ip_pools") or []
        return pools[0] if pools else None

    def check_static_ip(self, dnn: Optional[str], pool: Optional[str], ip: str) -> Dict:
        pool_name = self._pool_for_dnn(dnn, pool)
        if pool_name is None:
            return {"valid": False, "reason": "unknown_dnn_or_pool", "dnn": dnn}
        ok, reason = self.ip_pools.validate_static_ip(pool_name, ip)
        return {
            "valid": ok,
            "reason": reason,
            "dnn": dnn,
            "pool": pool_name,
            "static_ipv4": ip,
            "allocated": not ok and reason == "already_allocated",
            "reserved": self.ip_pools.is_reserved(pool_name, ip),
        }

    def reserve_static_ip(self, body: Dict) -> Tuple[Dict, int]:
        dnn = body.get("dnn") or body.get("apn")
        pool_name = self._pool_for_dnn(dnn, body.get("pool"))
        ip = body.get("static_ipv4") or body.get("staticIpv4")
        if pool_name is None:
            return {"cause": "UNKNOWN_DNN_OR_POOL", "dnn": dnn}, 400
        if not ip:
            return {"cause": "MISSING_STATIC_IPV4"}, 400
        if self.ip_pools.reserve(pool_name, ip):
            log.info("SMF reserved static UE IP %s in pool %s (dnn=%s imsi=%s)",
                     ip, pool_name, dnn, body.get("imsi"))
            return {"reserved": True, "pool": pool_name, "static_ipv4": ip,
                    "dnn": dnn, "imsi": body.get("imsi")}, 201
        _ok, reason = self.ip_pools.validate_static_ip(pool_name, ip)
        return {"cause": "STATIC_IP_NOT_RESERVABLE", "reason": reason,
                "pool": pool_name, "static_ipv4": ip}, 409

    def release_static_reservation(self, body: Dict) -> Tuple[Dict, int]:
        dnn = body.get("dnn") or body.get("apn")
        pool_name = self._pool_for_dnn(dnn, body.get("pool"))
        ip = body.get("static_ipv4") or body.get("staticIpv4")
        if pool_name is None:
            return {"cause": "UNKNOWN_DNN_OR_POOL", "dnn": dnn}, 400
        if not ip:
            return {"cause": "MISSING_STATIC_IPV4"}, 400
        released = self.ip_pools.release_reservation(pool_name, ip)
        return {"released": released, "pool": pool_name, "static_ipv4": ip,
                "dnn": dnn}, 200

    def seed_ip_reservations(self) -> int:
        """Reserve every static IP in UDM so dynamic allocation can
        never hand out an address promised to a subscriber."""
        udm_endpoint = _endpoint_url(self.config, "udm", "UDM_ADDR", "UDM_PORT", "s3c-udm", 8080)
        try:
            resp = requests.get(f"{udm_endpoint}/subscribers/static-ips", timeout=5)
            if resp.status_code != 200:
                log.warning("Static-IP seed from UDM at %s returned HTTP %s",
                            udm_endpoint, resp.status_code)
                return 0
            assignments = resp.json().get("assignments", [])
        except Exception as e:
            log.warning("Static-IP seed from UDM at %s failed: %s", udm_endpoint, e)
            return 0
        seeded = 0
        for entry in assignments:
            pool_name = self._pool_for_dnn(entry.get("dnn"), entry.get("pool"))
            ip = entry.get("static_ipv4")
            if pool_name and ip and self.ip_pools.reserve(pool_name, ip):
                seeded += 1
            elif pool_name and ip:
                log.warning("Static-IP seed: %s (imsi=%s) not reservable in pool %s",
                            ip, entry.get("imsi"), pool_name)
        log.info("Seeded %d/%d static IP reservations from UDM", seeded, len(assignments))
        return seeded

    def _get_subscription_data(self, supi: str, dnn: str, s_nssai: Dict) -> Optional[Dict]:
        udm_endpoint = _endpoint_url(self.config, "udm", "UDM_ADDR", "UDM_PORT", "s3c-udm", 8080)
        # The UDM SDM API is keyed by bare IMSI digits; the SUPI carries
        # an "imsi-" scheme prefix that would miss the database row.
        imsi = supi[len("imsi-"):] if supi.startswith("imsi-") else supi
        try:
            resp = requests.get(
                f"{udm_endpoint}/nudm-sdm/v2/{imsi}/sm-data",
                params={"dnn": dnn},
                timeout=5,
            )
            if resp.status_code == 200:
                return _normalize_sm_data(resp.json(), dnn)
            log.warning(
                "UDM sm-data lookup for %s at %s returned HTTP %s, using defaults",
                supi, udm_endpoint, resp.status_code,
            )
        except Exception as e:
            log.warning("Failed to get subscription data from UDM at %s: %s, using defaults", udm_endpoint, e)
        return None
    
    def _create_pcf_policy(self, ctx: SmContext) -> Optional[Dict]:
        pcf_endpoint = _endpoint_url(self.config, "pcf", "PCF_ADDR", "PCF_PORT", "s3c-pcf", 7777)
        smf_addr = os.getenv("SMF_ADDR", "s3c-smf")
        smf_port = os.getenv("SMF_PORT", "7777")
        try:
            resp = requests.post(
                f"{pcf_endpoint}/npcf-smpolicycontrol/v1/sm-policies",
                json={
                    "supi": ctx.supi,
                    "gpsi": ctx.gpsi,
                    "pduSessionId": ctx.pdu_session_id,
                    "pduSessionType": ctx.pdu_session_type.value,
                    "dnn": ctx.dnn,
                    "sliceInfo": ctx.s_nssai,
                    "servingNetwork": ctx.serving_nf_id,
                    "userLocationInfo": ctx.ue_location,
                    "ueTimeZone": ctx.ue_time_zone,
                    "pei": ctx.pei,
                    "accessType": ctx.access_type.value,
                    "ratType": ctx.rat_type.value,
                    "ipv4Address": ctx.ue_ipv4,
                    "ipv6AddressPrefix": ctx.ue_ipv6_prefix,
                    "subsSessAmbr": ctx.session_ambr,
                    "subsDefQos": {
                        "5qi": ctx.default_qos.five_qi if ctx.default_qos else 9,
                        "arp": {
                            "priorityLevel": ctx.default_qos.arp.priority_level if ctx.default_qos else 8,
                            "preemptCap": ctx.default_qos.arp.preempt_cap if ctx.default_qos else "NOT_PREEMPT",
                            "preemptVuln": ctx.default_qos.arp.preempt_vuln if ctx.default_qos else "PREEMPTABLE",
                        },
                    } if ctx.default_qos else None,
                    "chargingCharacteristics": ctx.charging_characteristics,
                    "online": False,
                    "offline": True,
                    "notificationUri": f"http://{smf_addr}:{smf_port}/npcf-smpolicycontrol/v1/sm-policies/{{smPolicyId}}/notify",
                    "suppFeat": self.config.get("supported_features", "ffff"),
                },
                timeout=10,
            )
            if resp.status_code in (200, 201):
                return resp.json()
            log.warning(
                "PCF sm-policy creation at %s returned HTTP %s, using defaults",
                pcf_endpoint, resp.status_code,
            )
        except Exception as e:
            log.warning("Failed to create PCF policy at %s: %s, using defaults", pcf_endpoint, e)
        return None
    
    def _apply_policy_session_ambr(self, ctx: SmContext, policy: Dict, ambr_source: str):
        """Effective session-AMBR from PCF sessRules[].authSessAmbr.

        The PCF sets each applicable session rule's authSessAmbr to the
        rule's own value when present, else the request's subsSessAmbr
        (SMF-supplied, UDM-derived or default). If no rule carries one,
        keep the current UDM/default value and log the source.
        """
        sess_rules = policy.get("sessRules") or {}
        for sid, rule in sess_rules.items():
            ambr = rule.get("authSessAmbr")
            if (isinstance(ambr, dict)
                    and ambr.get("uplink") is not None
                    and ambr.get("downlink") is not None):
                ul, dl = str(ambr["uplink"]), str(ambr["downlink"])
                ctx.session_ambr = {"uplink": ul, "downlink": dl}
                log.info(
                    "session AMBR from PCF rule %s for %s PSI %s: UL=%s DL=%s",
                    sid, ctx.supi, ctx.pdu_session_id, ul, dl,
                )
                return
        log.info(
            "session AMBR from %s for %s PSI %s: UL=%s DL=%s",
            ambr_source, ctx.supi, ctx.pdu_session_id,
            ctx.session_ambr.get("uplink"), ctx.session_ambr.get("downlink"),
        )

    def _apply_policy_qos(self, ctx: SmContext, policy: Dict):
        qos_decs = policy.get("qosDecs", {})
        for qos_id, qos in qos_decs.items():
            if qos_id == "default-qos" or qos_id == "ims-qos":
                ctx.default_qos = QosFlowProfile(
                    five_qi=qos.get("5qi", 9),
                    arp=ARP(
                        priority_level=qos.get("arp", {}).get("priorityLevel", 8),
                        preempt_cap=qos.get("arp", {}).get("preemptCap", "NOT_PREEMPT"),
                        preempt_vuln=qos.get("arp", {}).get("preemptVuln", "PREEMPTABLE"),
                    ),
                    priority_level=qos.get("priorityLevel"),
                    aver_window=qos.get("averWindow"),
                    max_data_burst_vol=qos.get("maxDataBurstVol"),
                    gbr_ul=qos.get("gbrUl"),
                    gbr_dl=qos.get("gbrDl"),
                    maxbr_ul=qos.get("maxbrUl"),
                    maxbr_dl=qos.get("maxbrDl"),
                    qnc=qos.get("qnc", False),
                    reflective_qos=qos.get("reflectiveQos", False),
                )
                break

    def _apply_policy_charging(self, ctx: SmContext, policy: Dict):
        """Extract charging profile (ratingGroup) from PCF chgDecs.

        PCF provisions per-APN charging profiles via chgDecs. The first
        ratingGroup found is applied to the charging session so that the
        CHF knows which APN traffic is being billed under which rating
        group (PCF -> APN policy -> CHF rating group).
        """
        chg_decs = policy.get("chgDecs", {}) or {}
        for chg_id, chg in chg_decs.items():
            rg = chg.get("ratingGroup")
            if rg is not None:
                try:
                    ctx.rating_group = int(rg)
                except (TypeError, ValueError):
                    pass
                break

    def _create_qos_flows(self, ctx: SmContext):
        # Default QoS flow
        qfi = 9
        ctx.qos_flows = [QosFlowItem(
            qfi=qfi,
            qos_flow_profile=ctx.default_qos or QosFlowProfile(
                five_qi=9,
                arp=ARP(priority_level=8),
            )
        )]
        
        # Additional QoS flows from PCC rules
        for rule_id, rule in ctx.pcc_rules.items():
            if rule.get("refQosData"):
                for qos_ref in rule["refQosData"]:
                    # Would create additional QoS flow
                    pass
    
    def _build_n2_sm_info(self, ctx: SmContext) -> Dict:
        return {
            "pduSessionId": ctx.pdu_session_id,
            "qfiList": [qf.qfi for qf in ctx.qos_flows],
            "qosProfiles": [
                {
                    "5qi": qf.qos_flow_profile.five_qi,
                    "arp": {
                        "priorityLevel": qf.qos_flow_profile.arp.priority_level,
                        "preemptCap": qf.qos_flow_profile.arp.preempt_cap,
                        "preemptVuln": qf.qos_flow_profile.arp.preempt_vuln,
                    },
                    "gbrUl": qf.qos_flow_profile.gbr_ul,
                    "gbrDl": qf.qos_flow_profile.gbr_dl,
                    "maxbrUl": qf.qos_flow_profile.maxbr_ul,
                    "maxbrDl": qf.qos_flow_profile.maxbr_dl,
                }
                for qf in ctx.qos_flows
            ],
            "cnTunnelInfo": {
                "ipv4Addr": ctx.upf_n3_ipv4,
                "teid": ctx.upf_n3_teid or "0",
            },
            "sNssai": ctx.s_nssai,
            "sessionAmbr": ctx.session_ambr,
            "pduSessionType": ctx.pdu_session_type.value,
            "upSecurityEnforcement": None,
        }
    
    def update_sm_context(self, sm_context_ref: str, data: Dict) -> Tuple[Dict, int]:
        with self.context_lock:
            ctx = self.sm_contexts.get(sm_context_ref)
        if not ctx:
            return {"cause": "CONTEXT_NOT_FOUND"}, 404
        
        # Handle N2 SM information (gNB F-TEID)
        n2_sm_info = data.get("n2SmInfo", {})
        if n2_sm_info:
            ctx.n3_teid = n2_sm_info.get("anTunnelInfo", {}).get("teid")
            ctx.n3_ipv4 = n2_sm_info.get("anTunnelInfo", {}).get("ipv4Addr")
            accepted_qfis = n2_sm_info.get("acceptedQfiList", [])
            rejected_qfis = n2_sm_info.get("rejectedQfiList", [])
            
            # Update PFCP with gNB F-TEID
            if ctx.n3_teid and ctx.n3_ipv4:
                self.pfcp_client.session_modification(
                    ctx.upf_ipv4, ctx.upf_n4_port, ctx, ctx.n3_teid, ctx.n3_ipv4
                )
            
            # Remove rejected QFIs
            for qfi in rejected_qfis:
                ctx.qos_flows = [qf for qf in ctx.qos_flows if qf.qfi != qfi]
        
        # Handle N1 SM message
        n1_sm_msg = data.get("n1SmMsg")
        if n1_sm_msg:
            pass  # Process N1 message

        # Handle N2 user-plane connection state (e.g. DEACTIVATED on AN
        # release, TS 23.502 4.2.6 / 29.502): deactivate the user plane by
        # dropping downlink at the UPF while keeping the PDU session and UE
        # IP allocated.
        up_cnx_state = data.get("upCnxState")
        if up_cnx_state:
            try:
                ctx.up_cnx_state = UpCnxState(up_cnx_state)
            except ValueError:
                pass
            if ctx.up_cnx_state == UpCnxState.DEACTIVATED:
                self.pfcp_client.session_modification(
                    ctx.upf_ipv4, ctx.upf_n4_port, ctx, apply_action=1
                )
        
        # Handle release
        if data.get("release", False):
            return self.release_sm_context(sm_context_ref)
        
        return {"cause": "SUCCESS"}, 200
    
    def _release_stale_contexts(self, supi: str, pdu_session_id) -> None:
        """Release lingering contexts for (supi, PSI) before reallocation."""
        with self.context_lock:
            stale_refs = [
                ref for ref, existing in self.sm_contexts.items()
                if existing.supi == supi
                and existing.pdu_session_id == pdu_session_id
            ]
        for stale_ref in stale_refs:
            log.info(
                "Releasing stale SM context %s for %s PSI %s before reallocation",
                stale_ref, supi, pdu_session_id,
            )
            self.release_sm_context(stale_ref)

    def release_sm_context(self, sm_context_ref: str) -> Tuple[Dict, int]:
        with self.context_lock:
            ctx = self.sm_contexts.pop(sm_context_ref, None)
        if not ctx:
            return {"cause": "CONTEXT_NOT_FOUND"}, 404
        
        # Delete PFCP session
        self.pfcp_client.session_deletion(ctx.upf_ipv4, ctx.upf_n4_port, ctx)

        # Converged charging (Option B): release the charging session at CHF.
        charging_data_ref = getattr(ctx, "charging_data_ref", None)
        if charging_data_ref:
            released = self.nchf_client.release(
                charging_data_ref,
                getattr(ctx, "usage_ul_octets", 0),
                getattr(ctx, "usage_dl_octets", 0),
            )
            if released:
                log.info(
                    "charging session released for %s ref=%s vol=%d time=%d",
                    ctx.supi, charging_data_ref,
                    getattr(ctx, "usage_ul_octets", 0) + getattr(ctx, "usage_dl_octets", 0),
                    getattr(ctx, "granted_time_sec", 0),
                )
            else:
                log.warning(
                    "CHF release failed for %s ref=%s",
                    ctx.supi, charging_data_ref,
                )
        # Delete PCF policy
        if ctx.pcf_smpolicy_id:
            pcf_endpoint = _endpoint_url(self.config, "pcf", "PCF_ADDR", "PCF_PORT", "s3c-pcf", 7777)
            try:
                requests.delete(
                    f"{pcf_endpoint}/npcf-smpolicycontrol/v1/sm-policies/{ctx.pcf_smpolicy_id}",
                    timeout=5,
                )
            except Exception as e:
                log.warning("Failed to delete PCF policy: %s", e)
        
        # Release IP
        dnn_config = self.config.get("dnn_configs", {}).get(ctx.dnn, {})
        ip_pools = dnn_config.get("ip_pools", ["default-ipv4"])
        if ctx.ue_ipv4:
            self.ip_pools.release(ip_pools[0], ctx.ue_ipv4)
        
        # Release UPF
        self.upf_selector.release_upf(ctx.upf_node_id)
        
        # Notify AMF
        if ctx.sm_context_status_uri:
            try:
                requests.post(ctx.sm_context_status_uri, json={
                    "smContextStatus": "RELEASED",
                    "smContextRef": sm_context_ref,
                }, timeout=5)
            except Exception as e:
                log.warning("Failed to notify AMF: %s", e)
        
        return {"cause": "SUCCESS"}, 200
    
    def get_sm_context(self, sm_context_ref: str) -> Optional[SmContext]:
        with self.context_lock:
            return self.sm_contexts.get(sm_context_ref)
    
    def notify_status(self, sm_context_ref: str, data: Dict) -> Tuple[Dict, int]:
        # AMF notifies SMF of context status change
        return {"cause": "SUCCESS"}, 200
    
    def send_mo_data(self, sm_context_ref: str, data: Dict) -> Tuple[Dict, int]:
        return {"cause": "SUCCESS"}, 200
    
    def create_pdu_session(self, data: Dict) -> Tuple[Dict, int]:
        # SMF-to-SMF (home-routed)
        return {"cause": "NOT_IMPLEMENTED"}, 501
    
    def update_pdu_session(self, data: Dict) -> Tuple[Dict, int]:
        return {"cause": "NOT_IMPLEMENTED"}, 501
    
    def release_pdu_session(self, data: Dict) -> Tuple[Dict, int]:
        return {"cause": "NOT_IMPLEMENTED"}, 501
    
    def retrieve_pdu_session(self, data: Dict) -> Tuple[Dict, int]:
        return {"cause": "NOT_IMPLEMENTED"}, 501
    
    def transfer_mo_data(self, data: Dict) -> Tuple[Dict, int]:
        return {"cause": "NOT_IMPLEMENTED"}, 501


class SMFHandler(BaseHTTPRequestHandler):
    engine: SMFEngine = None

    def _send(self, code: int, payload: Dict = None, headers: Dict = None):
        body = json.dumps(payload).encode("utf-8") if payload else b""
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        if headers:
            for k, v in headers.items():
                self.send_header(k, v)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _parse_json_body(self) -> Dict:
        content_length = int(self.headers.get("Content-Length", 0))
        if content_length:
            return json.loads(self.rfile.read(content_length).decode("utf-8"))
        return {}

    @staticmethod
    def _context_summary(ctx) -> Dict:
        return {
            "smContextRef": getattr(ctx, "sm_context_ref", None),
            "supi": getattr(ctx, "supi", None),
            "pduSessionId": getattr(ctx, "pdu_session_id", None),
            "dnn": getattr(ctx, "dnn", None),
            "ipv4Address": getattr(ctx, "ue_ipv4", None),
            "staticIpv4": getattr(ctx, "static_ipv4", None),
            "usageUlOctets": getattr(ctx, "usage_ul_octets", 0),
            "usageDlOctets": getattr(ctx, "usage_dl_octets", 0),
            "upCnxState": getattr(getattr(ctx, "up_cnx_state", None), "value", None),
        }

    def do_GET(self):
        admin_path = urlparse(self.path).path
        if admin_path in ("/admin/ip-pools", "/admin/ip-reservations/check"):
            if admin_path == "/admin/ip-pools":
                self._send(200, {"pools": self.engine.ip_pools.snapshot()})
            else:
                query = parse_qs(urlparse(self.path).query)
                ip = (query.get("static_ipv4") or query.get("ip") or [None])[0]
                if not ip:
                    self._send(400, {"cause": "MISSING_STATIC_IPV4"})
                    return
                self._send(200, self.engine.check_static_ip(
                    (query.get("dnn") or query.get("apn") or [None])[0],
                    (query.get("pool") or [None])[0], ip))
            return

        if self.path in ("/health", "/healthz"):
            self._send(200, {"status": "ok", "nf": "smf", "contexts": len(self.engine.sm_contexts)})
            return

        ref, action = _segment_route(self.path, "sm-contexts")
        if ref is not None:
            ctx = self.engine.get_sm_context(ref)
            if ctx is None:
                self._send(404, {"cause": "CONTEXT_NOT_FOUND"})
            elif action in (None, "retrieve"):
                self._send(200, self._context_summary(ctx))
            else:
                self._send(404, {"cause": "NOT_FOUND"})
            return
        if "sm-contexts" in [unquote(s) for s in urlparse(self.path).path.split("/") if s]:
            self._send(200, {"contexts": list(self.engine.sm_contexts.keys())})
            return

        self._send(404, {"cause": "NOT_FOUND"})

    def do_POST(self):
        admin_path = urlparse(self.path).path
        if admin_path in ("/admin/ip-reservations", "/admin/ip-reservations/release",
                          "/admin/ip-reservations/seed"):
            if admin_path == "/admin/ip-reservations/seed":
                seeded = self.engine.seed_ip_reservations()
                self._send(200, {"seeded": seeded})
                return
            body = self._parse_json_body()
            if admin_path == "/admin/ip-reservations/release":
                response, code = self.engine.release_static_reservation(body)
            else:
                response, code = self.engine.reserve_static_ip(body)
            self._send(code, response)
            return

        ref, action = _segment_route(self.path, "sm-contexts")
        if ref is None and action is None:
            body = self._parse_json_body()
            response, code, headers = self.engine.create_sm_context(body)
            self._send(code, response, headers)
            return

        if ref is not None:
            body = self._parse_json_body()
            if action in ("modify", "update"):
                response, code = self.engine.update_sm_context(ref, body)
                self._send(code, response)
            elif action == "release":
                response, code = self.engine.release_sm_context(ref)
                self._send(code, response)
            elif action == "retrieve":
                ctx = self.engine.get_sm_context(ref)
                if ctx is None:
                    self._send(404, {"cause": "CONTEXT_NOT_FOUND"})
                else:
                    self._send(200, self._context_summary(ctx))
            elif action == "send-mo-data":
                if self.engine.get_sm_context(ref) is None:
                    self._send(404, {"cause": "CONTEXT_NOT_FOUND"})
                else:
                    response, code = self.engine.send_mo_data(ref, body)
                    self._send(code, response)
            elif action == "status-notify":
                if self.engine.get_sm_context(ref) is None:
                    self._send(404, {"cause": "CONTEXT_NOT_FOUND"})
                else:
                    response, code = self.engine.notify_status(ref, body)
                    self._send(code, response)
            else:
                self._send(404, {"cause": "NOT_FOUND"})
            return

        pdu_ref, pdu_action = _segment_route(self.path, "pdu-sessions")
        if pdu_ref is None and pdu_action is None:
            body = self._parse_json_body()
            response, code = self.engine.create_pdu_session(body)
            self._send(code, response)
            return

        if pdu_ref is not None:
            body = self._parse_json_body()
            if pdu_action == "modify":
                response, code = self.engine.update_pdu_session(body)
            elif pdu_action == "release":
                response, code = self.engine.release_pdu_session(body)
            elif pdu_action == "retrieve":
                response, code = self.engine.retrieve_pdu_session(body)
            elif pdu_action == "transfer-mo-data":
                response, code = self.engine.transfer_mo_data(body)
            else:
                response, code = {"cause": "NOT_FOUND"}, 404
            self._send(code, response)
            return

        self._send(404, {"cause": "NOT_FOUND"})

    def log_message(self, fmt, *args):
        log.info("%s - %s", self.address_string(), fmt % args)


def main():
    with open(CONFIG_PATH, "r") as f:
        config = yaml.safe_load(f)
    
    smf_config = config.get("smf", config)
    
    SMFHandler.engine = SMFEngine(smf_config)

    # Protect statically assigned UE IPs from UDM before the first
    # dynamic allocation can hand one out (best-effort at boot; the
    # provisioning importer pushes later assignments, and
    # POST /admin/ip-reservations/seed re-runs this).
    SMFHandler.engine.seed_ip_reservations()

    host = smf_config.get("host", "0.0.0.0")
    sbi_port = smf_config.get("sbi_port", 7777)
    
    log.info("Starting SMF on %s:%s", host, sbi_port)
    
    # Start GTPv2-C server
    SMFHandler.engine.gtpc_server.start()
    log.info("GTPv2-C server started on port %s", smf_config.get("gtpc_port", 2123))
    
    server = HTTPServer((host, sbi_port), SMFHandler)
    
    def shutdown(*_):
        log.info("Shutting down SMF")
        SMFHandler.engine.gtpc_server.stop()
        server.shutdown()
    
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    
    server.serve_forever()


if __name__ == "__main__":
    main()
