"""Minimal GTP-U user-plane forwarding for the lab UPF (TS 29.281).

The PFCP server holds the session/PDR/FAR/QER state programmed by the
SMF; this module consults that state per packet:

* UL (N3 -> N6): GTP-U packet arrives on a TEID owned by an
  Access-source PDR. The inner IPv4 packet is validated against the
  PDR's UE IP, checked against the PDR's QERs (gate status and MBR
  token bucket), then injected raw on the TUN device (kernel
  forwards + NATs it out of the N6 side).
* DL (N6 -> N3): an IPv4 packet read from the TUN is matched by
  destination UE IP to a Core-source PDR, checked against the
  PDR's QERs, then its FAR must be FORW to Access with an Outer
  Header Creation tunnel; the packet is then encapsulated in
  GTP-U toward the gNB.

Session deletion needs no extra bookkeeping here: lookups go through
the live PFCP session table, so a deleted session stops forwarding
immediately, and per-QER token buckets / per-URR counters live on
the session object itself. MBR is enforced with a token bucket
(burst = burst_seconds of traffic); GBR is parsed and stored but
not scheduled — guaranteed-bit-rate scheduling is a scheduler
concern, not a policer. A QER with no MBR (0) rate is unlimited.
"""

import ipaddress
import logging
import struct
import subprocess
import threading
import time
from dataclasses import dataclass
from typing import Callable, Optional, Tuple

log = logging.getLogger("upf-gtpu")

GTPU_PORT = 2152

MSG_ECHO_REQUEST = 0x01
MSG_ECHO_RESPONSE = 0x02
MSG_ERROR_INDICATION = 0x1A
MSG_G_PDU = 0xFF

INTERFACE_ACCESS = 0
INTERFACE_CORE = 1

ACTION_DROP = 0x01
ACTION_FORW = 0x02


def run_best_effort(cmd) -> bool:
    """Run a network-setup command; missing binaries/failures only warn."""
    try:
        result = subprocess.run(cmd, capture_output=True, text=True)
    except OSError as exc:
        log.warning("%s unavailable: %s", cmd[0], exc)
        return False
    if result.returncode != 0:
        log.warning("%s failed: %s", " ".join(cmd), result.stderr.strip())
        return False
    return True


def enable_ip_forward() -> bool:
    """Set net.ipv4.ip_forward via /proc (no sysctl binary needed)."""
    path = "/proc/sys/net/ipv4/ip_forward"
    try:
        with open(path, "r", encoding="utf-8") as f:
            if f.read().strip() == "1":
                return True
        with open(path, "w", encoding="utf-8") as f:
            f.write("1\n")
        return True
    except OSError as exc:
        log.warning("could not enable IPv4 forwarding: %s", exc)
        return False


def forwarding_rules(ue_subnet: str, tun_name: str):
    """iptables argument lists to forward/NAT UE-subnet traffic out of N6."""
    return [
        ["-t", "nat", "-A", "POSTROUTING", "-s", ue_subnet,
         "!", "-o", tun_name, "-j", "MASQUERADE"],
        ["-A", "FORWARD", "-i", tun_name, "-j", "ACCEPT"],
        ["-A", "FORWARD", "-o", tun_name, "-j", "ACCEPT"],
    ]


def iptables_best_effort(args) -> bool:
    """Apply an iptables rule, falling back from nft to legacy backend.

    Some container/host kernel combos reject nat-table rules via the
    nft backend; the legacy backend then works. Either success is fine.
    """
    if run_best_effort(["iptables"] + list(args)):
        return True
    return run_best_effort(["iptables-legacy"] + list(args))


class GtpuError(ValueError):
    """Malformed or unsupported GTP-U / inner packet."""


@dataclass(frozen=True)
class GtpuMessage:
    msg_type: int
    teid: int
    seq: int
    payload: bytes


def decode_gtpu(data: bytes) -> GtpuMessage:
    if len(data) < 8:
        raise GtpuError("GTP-U packet shorter than the 8-octet header")
    flags = data[0]
    if flags >> 5 != 0b001:
        raise GtpuError(f"unsupported GTP-U version bits in flags {flags:#04x}")
    msg_type = data[1]
    length = struct.unpack("!H", data[2:4])[0]
    if length + 8 > len(data):
        raise GtpuError("GTP-U length field exceeds packet size")
    teid = struct.unpack("!I", data[4:8])[0]
    offset = 8
    seq = 0
    if flags & 0x07:  # E, S or PN flag: 4-octet optional field follows
        if len(data) < offset + 4:
            raise GtpuError("GTP-U optional fields truncated")
        seq = struct.unpack("!H", data[offset:offset + 2])[0]
        next_ext_type = data[offset + 3]
        offset += 4
        while next_ext_type != 0:  # extension header chain (e.g. PDU Session Container)
            if offset >= 8 + length:
                raise GtpuError("GTP-U extension header truncated")
            ext_len = data[offset] * 4
            if ext_len < 4 or offset + ext_len > 8 + length:
                raise GtpuError("GTP-U extension header length invalid")
            next_ext_type = data[offset + ext_len - 1]
            offset += ext_len
    return GtpuMessage(msg_type, teid, seq, bytes(data[offset:8 + length]))


def encode_gtpu(teid: int, payload: bytes, msg_type: int = MSG_G_PDU, seq: int = 0) -> bytes:
    if not 0 <= teid <= 0xFFFFFFFF:
        raise GtpuError("TEID must fit in four octets")
    if msg_type == MSG_ECHO_RESPONSE:
        header = struct.pack("!BBHI", 0x32, msg_type, len(payload), teid)
        header += struct.pack("!HBB", seq & 0xFFFF, 0, 0)
        return header + payload
    header = struct.pack("!BBHI", 0x30, msg_type, len(payload), teid)
    return header + payload


def ipv4_addrs(packet: bytes) -> Tuple[str, str]:
    if len(packet) < 20:
        raise GtpuError("inner packet shorter than an IPv4 header")
    if packet[0] >> 4 != 4:
        raise GtpuError("inner packet is not IPv4")
    ihl = (packet[0] & 0x0F) * 4
    if ihl < 20 or len(packet) < ihl:
        raise GtpuError("inner IPv4 header length invalid")
    src = str(ipaddress.IPv4Address(packet[12:16]))
    dst = str(ipaddress.IPv4Address(packet[16:20]))
    return src, dst


class GTPUForwarder:
    """Per-packet forwarding decision against the PFCP session table."""

    def __init__(
        self,
        pfcp_server,
        send_n3: Callable[[bytes, Tuple[str, int]], None],
        inject_n6: Callable[[bytes], None],
        n3_port: int = GTPU_PORT,
        time_fn: Callable[[], float] = time.monotonic,
        burst_seconds: float = 1.0,
    ):
        self.pfcp = pfcp_server
        self.send_n3 = send_n3
        self.inject_n6 = inject_n6
        self.n3_port = n3_port
        self.time_fn = time_fn
        self.burst_seconds = burst_seconds
        self._qer_lock = threading.Lock()
        self._dl_buffer_lock = threading.Lock()
        self._pending_dl = {}
        self.ul_forwarded = 0
        self.dl_forwarded = 0
        self.dropped = 0
        self.qer_gate_drops = 0
        self.qer_rate_drops = 0

    def _qer_admit(self, session, pdr, direction: str, nbytes: int) -> bool:
        """Gate + MBR token-bucket check for one packet; consumes on pass.

        direction is "ul" or "dl". All QERs referenced by the PDR must
        admit the packet; tokens are consumed only when every QER
        admits it. Missing QER records impose no constraint.
        """
        now = self.time_fn()
        with self._qer_lock:
            admitted = []
            for qer_id in pdr.get("qer_ids") or []:
                qer = session.qers.get(qer_id)
                if qer is None:
                    continue
                if direction == "ul" and not qer.get("ul_open", True):
                    self.qer_gate_drops += 1
                    log.debug("UL gate closed on QER %s; dropping", qer_id)
                    return False
                if direction == "dl" and not qer.get("dl_open", True):
                    self.qer_gate_drops += 1
                    log.debug("DL gate closed on QER %s; dropping", qer_id)
                    return False
                bps = qer.get("mbr_ul_bps" if direction == "ul" else "mbr_dl_bps", 0) or 0
                if bps <= 0:
                    continue
                capacity = max(1, int(bps / 8 * self.burst_seconds))
                key = f"{qer_id}:{direction}"
                bucket = session.qer_buckets.get(key)
                if bucket is None:
                    bucket = {"tokens": capacity, "updated": now}
                    session.qer_buckets[key] = bucket
                refill = bps / 8 * max(0.0, now - bucket["updated"])
                bucket["tokens"] = min(capacity, bucket["tokens"] + refill)
                bucket["updated"] = now
                # An oversize packet may pass once the bucket is full,
                # draining it completely; otherwise it needs nbytes.
                if bucket["tokens"] < nbytes and bucket["tokens"] < capacity:
                    self.qer_rate_drops += 1
                    log.debug(
                        "QER %s %s rate exceeded (%d bit/s); dropping %d bytes",
                        qer_id, direction.upper(), bps, nbytes,
                    )
                    return False
                admitted.append((bucket, capacity))
            for bucket, capacity in admitted:
                bucket["tokens"] = max(0.0, min(bucket["tokens"] - nbytes, capacity))
            return True

    def _account_usage(self, session, pdr, direction: str, nbytes: int) -> None:
        """Count one forwarded packet against the PDR's URRs; report on threshold."""
        now = self.time_fn()
        for urr_id in pdr.get("urr_ids") or []:
            urr = session.urrs.get(urr_id)
            if urr is None:
                continue
            counters = session.urr_counters.setdefault(
                urr_id,
                {
                    "ul_octets": 0, "dl_octets": 0,
                    "ul_packets": 0, "dl_packets": 0,
                    "window_start": now,
                },
            )
            counters[f"{direction}_octets"] += nbytes
            counters[f"{direction}_packets"] += 1
            volume_threshold = urr.get("volume_threshold", 0) or 0
            volume_ul = urr.get("volume_threshold_ul", 0) or 0
            volume_dl = urr.get("volume_threshold_dl", 0) or 0
            time_threshold = urr.get("time_threshold", 0) or 0
            volume_hit = (
                (volume_threshold > 0 and (
                    counters["ul_octets"] + counters["dl_octets"] >= volume_threshold
                ))
                or (volume_ul > 0 and counters["ul_octets"] >= volume_ul)
                or (volume_dl > 0 and counters["dl_octets"] >= volume_dl)
            )
            time_hit = time_threshold > 0 and (
                now - counters["window_start"] >= time_threshold
            )
            if volume_hit or time_hit:
                snapshot = dict(counters)
                counters["ul_octets"] = counters["dl_octets"] = 0
                counters["ul_packets"] = counters["dl_packets"] = 0
                counters["window_start"] = now
                send = getattr(self.pfcp, "send_usage_report", None)
                if send is not None:
                    send(session, urr_id, snapshot)

    def _far_for(self, session, pdr) -> Optional[dict]:
        far_id = pdr.get("far_id")
        if far_id is None:
            return None
        return session.fars.get(far_id)

    def handle_n3_packet(self, data: bytes, addr: Tuple[str, int]) -> None:
        try:
            msg = decode_gtpu(data)
        except GtpuError as exc:
            self.dropped += 1
            log.debug("dropping malformed GTP-U from %s: %s", addr, exc)
            return
        if msg.msg_type == MSG_ECHO_REQUEST:
            self.send_n3(encode_gtpu(msg.teid, b"", MSG_ECHO_RESPONSE, msg.seq), addr)
            return
        if msg.msg_type != MSG_G_PDU:
            self.dropped += 1
            log.debug("dropping GTP-U type %#04x from %s", msg.msg_type, addr)
            return

        session, pdr = self.pfcp.lookup_by_teid(msg.teid)
        if pdr is None or pdr.get("source_interface") != INTERFACE_ACCESS:
            self.dropped += 1
            log.warning("no UL PDR for TEID %s from %s; dropping", msg.teid, addr)
            return
        far = self._far_for(session, pdr)
        if far is None or far.get("apply_action") != ACTION_FORW:
            self.dropped += 1
            log.warning("UL FAR for TEID %s is not FORW; dropping", msg.teid)
            return
        destination, _, _ = self.pfcp.far_destination(far)
        if destination != INTERFACE_CORE:
            self.dropped += 1
            log.warning("UL FAR destination %s is not Core; dropping", destination)
            return
        try:
            src, _dst = ipv4_addrs(msg.payload)
        except GtpuError as exc:
            self.dropped += 1
            log.debug("dropping UL packet on TEID %s: %s", msg.teid, exc)
            return
        ue_ipv4 = self.pfcp.pdr_ue_ipv4(pdr)
        if ue_ipv4 is not None and src != ue_ipv4:
            self.dropped += 1
            log.warning(
                "UL source %s does not match UE IP %s on TEID %s; dropping",
                src, ue_ipv4, msg.teid,
            )
            return
        if not self._qer_admit(session, pdr, "ul", len(msg.payload)):
            self.dropped += 1
            return
        self._account_usage(session, pdr, "ul", len(msg.payload))
        self.inject_n6(msg.payload)
        self.ul_forwarded += 1

    def handle_n6_packet(self, packet: bytes) -> None:
        try:
            _src, dst = ipv4_addrs(packet)
        except GtpuError as exc:
            self.dropped += 1
            log.debug("dropping N6 packet: %s", exc)
            return
        session, pdr = self.pfcp.lookup_by_ue_ipv4(dst)
        if pdr is None:
            self.dropped += 1
            log.debug("no DL PDR for UE IP %s; dropping", dst)
            return
        far = self._far_for(session, pdr)
        if far is None or far.get("apply_action") != ACTION_FORW:
            self.dropped += 1
            log.debug("DL FAR for UE IP %s is not FORW; buffering and reporting", dst)
            key = (session.cp_seid, int(pdr.get("pdr_id", 0)))
            with self._dl_buffer_lock:
                queue = self._pending_dl.setdefault(key, [])
                if len(queue) < 32 and sum(len(item) for item in queue) + len(packet) <= 262144:
                    queue.append(bytes(packet))
            report = getattr(self.pfcp, "send_downlink_data_report", None)
            if report is not None:
                report(session, int(pdr.get("pdr_id", 0)))
            return
        destination, teid, ipv4 = self.pfcp.far_destination(far)
        if destination != INTERFACE_ACCESS or teid is None or ipv4 is None:
            self.dropped += 1
            log.warning(
                "DL FAR for UE IP %s lacks Access outer tunnel; dropping", dst
            )
            return
        if not self._qer_admit(session, pdr, "dl", len(packet)):
            self.dropped += 1
            return
        self._account_usage(session, pdr, "dl", len(packet))
        self.send_n3(encode_gtpu(teid, packet), (ipv4, self.n3_port))
        self.dl_forwarded += 1

    def flush_pending_downlink(self, session) -> int:
        """Flush bounded packets buffered while a session FAR was DROP."""
        keys = [key for key in self._pending_dl if key[0] == session.cp_seid]
        packets = []
        with self._dl_buffer_lock:
            for key in keys:
                packets.extend(self._pending_dl.pop(key, []))
        for packet in packets:
            self.handle_n6_packet(packet)
        return len(packets)
