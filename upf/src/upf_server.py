import json
import logging
import os
import select
import signal
import socket
import struct
import threading

try:
    import fcntl
except ImportError:  # non-Linux dev host: TUN unavailable, PFCP still runs
    fcntl = None

from pfcp_server import PFCPServer

from gtpu_forward import (
    GTPUForwarder,
    enable_ip_forward,
    forwarding_rules,
    iptables_best_effort,
    run_best_effort,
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
log = logging.getLogger("upf")

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000


def load_json(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def open_tun(name):
    """Create a TUN device and return its fd, or None if unavailable."""
    if fcntl is None:
        log.warning("fcntl unavailable; TUN forwarding disabled")
        return None
    try:
        fd = os.open("/dev/net/tun", os.O_RDWR)
        flags = IFF_TUN | IFF_NO_PI
        fcntl.ioctl(fd, TUNSETIFF, struct.pack("16sH", name.encode(), flags), True)
        return fd
    except OSError as exc:
        log.warning("could not open TUN device %s: %s (forwarding disabled)", name, exc)
        return None


def ensure_network(name, ue_subnet):
    """Address/route the TUN and NAT UE-subnet traffic out of N6 (best effort)."""
    import ipaddress

    network = ipaddress.IPv4Network(ue_subnet)
    gateway = str(network.network_address + 1)
    run_best_effort(["ip", "addr", "add", f"{gateway}/{network.prefixlen}", "dev", name])
    run_best_effort(["ip", "link", "set", name, "up"])
    enable_ip_forward()
    for rule in forwarding_rules(str(network), name):
        iptables_best_effort(rule)


def gtpu_listener(port, stop, pfcp_server, tun_fd, forwarder_ready=None):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.settimeout(1)

    def send_n3(data, addr):
        s.sendto(data, addr)

    def inject_n6(packet):
        if tun_fd is None:
            log.warning("dropping UL packet: no TUN device")
            return
        os.write(tun_fd, packet)

    forwarder = GTPUForwarder(pfcp_server, send_n3, inject_n6, n3_port=port)
    pfcp_server.on_session_modified = forwarder.flush_pending_downlink
    if forwarder_ready is not None:
        forwarder_ready(forwarder)
    log.info("GTP-U/N3 listener on UDP %s", port)
    try:
        while not stop.is_set():
            try:
                data, addr = s.recvfrom(65535)
                forwarder.handle_n3_packet(data, addr)
            except socket.timeout:
                continue
    finally:
        s.close()
    return forwarder


def dl_reader(tun_fd, stop, forwarder_holder):
    while not stop.is_set():
        ready, _, _ = select.select([tun_fd], [], [], 1)
        if not ready:
            continue
        try:
            packet = os.read(tun_fd, 65535)
        except OSError as exc:
            log.warning("TUN read failed: %s", exc)
            return
        forwarder = forwarder_holder()
        if forwarder is not None:
            forwarder.handle_n6_packet(packet)
        else:
            log.debug("discarding DL packet from TUN: forwarder not ready")


def main():
    cfg_dir = os.getenv("UPF_CONFIG_DIR", "/app/config")
    dpe = load_json(os.path.join(cfg_dir, "dpe.json"))
    cpe = load_json(os.path.join(cfg_dir, "cpe.json"))
    mgr = load_json(os.path.join(cfg_dir, "dpeMgr.json"))

    n4_port = int(os.getenv("PFCP_PORT", "8805"))
    n3_port = int(os.getenv("GTPU_PORT", "2152"))
    tun_name = os.getenv("UPF_TUN_NAME", "gtpu0")
    ue_subnet = os.getenv("UPF_UE_SUBNET", "10.61.0.0/16")
    mode = os.getenv("DATA_PATH_MODE", "single_pass")

    log.info("Starting custom UPF PFCP control plane (mode=%s, dpdk=%s, dpi=%s, cgnat=%s)",
             mode, os.getenv("DPDK_ENABLED", "false"),
             os.getenv("DPI_ENABLED", "false"), os.getenv("CGNAT_ENABLED", "false"))
    log.info("DPE config: group=%s features=%s", dpe.get("dpe_group"), dpe.get("up_function_features"))
    log.info("CPE config: max_session=%s threads=%s", cpe.get("single_dpe_max_session"), cpe.get("max_thread_num"))
    log.info("DPE mgr: port=%s container=%s", mgr.get("mgmt_port"), mgr.get("container_deployment"))

    stop = threading.Event()

    def _shutdown(*_):
        log.info("Shutdown signal received")
        stop.set()

    signal.signal(signal.SIGTERM, _shutdown)
    signal.signal(signal.SIGINT, _shutdown)

    pfcp_server = PFCPServer(
        node_id=os.getenv("UPF_PFCP_NODE_ID", "upf.core.local"),
        n4_address=os.getenv("UPF_N4_ADDRESS") or None,
        n3_address=os.getenv("UPF_N3_ADDRESS") or None,
    )

    tun_fd = open_tun(tun_name)
    if tun_fd is not None:
        ensure_network(tun_name, ue_subnet)
        log.info("GTP-U forwarding via TUN %s (UE subnet %s, NAT on N6)", tun_name, ue_subnet)
    else:
        log.warning("GTP-U forwarding limited: UL packets cannot be injected without TUN")

    forwarder_holder = {"forwarder": None}

    def _listener(*args):
        gtpu_listener(
            *args,
            forwarder_ready=lambda f: forwarder_holder.__setitem__("forwarder", f),
        )

    threads = [
        threading.Thread(
            target=pfcp_server.serve_forever,
            args=("0.0.0.0", n4_port, stop),
            name="pfcp-n4",
            daemon=True,
        ),
        threading.Thread(
            target=_listener,
            args=(n3_port, stop, pfcp_server, tun_fd),
            name="gtpu-n3",
            daemon=True,
        ),
    ]
    if tun_fd is not None:
        threads.append(threading.Thread(
            target=dl_reader,
            args=(tun_fd, stop, lambda: forwarder_holder["forwarder"]),
            name="gtpu-dl",
            daemon=True,
        ))
    for thread in threads:
        thread.start()

    try:
        while not stop.wait(1):
            if any(not thread.is_alive() for thread in threads):
                raise RuntimeError("UPF listener exited unexpectedly")
    finally:
        stop.set()
        for thread in threads:
            thread.join(timeout=2)


if __name__ == "__main__":
    main()
