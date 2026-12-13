"""Minimal GTP-U user-plane forwarding for the lab UPF (TS 29.281).

The PFCP server holds the session/PDR/FAR/QER state programmed by the
SMF; this module consults that state per packet:

* UL (N3 -> N6): GTP-U packet arrives on a TEID owned by an
  Access-source PDR. The inner IPv4 packet is validated against the
  PDR's UE IP, then injected raw on the TUN device (kernel forwards
  + NATs it out of the N6 side).
* DL (N6 -> N3): an IPv4 packet read from the TUN is matched by
  destination UE IP to a Core-source PDR. Its FAR must be FORW to
  Access with an Outer Header Creation tunnel; the packet is then
  encapsulated in GTP-U toward the gNB.

Session deletion needs no extra bookkeeping here: lookups go through
the live PFCP session table, so a deleted session stops forwarding
immediately. QERs are consulted only structurally (a PDR's QER list
must exist); rate enforcement is out of scope for the lab.
"""

import ipaddress
import logging
import struct
import subprocess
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
    ):
        self.pfcp = pfcp_server
        self.send_n3 = send_n3
        self.inject_n6 = inject_n6
        self.n3_port = n3_port
        self.ul_forwarded = 0
        self.dl_forwarded = 0
        self.dropped = 0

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
            log.warning("DL FAR for UE IP %s is not FORW; dropping", dst)
            return
        destination, teid, ipv4 = self.pfcp.far_destination(far)
        if destination != INTERFACE_ACCESS or teid is None or ipv4 is None:
            self.dropped += 1
            log.warning(
                "DL FAR for UE IP %s lacks Access outer tunnel; dropping", dst
            )
            return
        self.send_n3(encode_gtpu(teid, packet), (ipv4, self.n3_port))
        self.dl_forwarded += 1
