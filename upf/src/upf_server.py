import json
import logging
import os
import signal
import socket
import threading

from pfcp_server import PFCPServer

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
log = logging.getLogger("upf")

log.warning(
    "Custom UPF user-plane forwarding is not implemented; GTP-U packets are discarded."
)


def load_json(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return {}


def gtpu_listener(port, stop):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.settimeout(1)
    log.info("GTP-U/N3 listener on UDP %s (control-plane only; no forwarding)", port)
    try:
        while not stop.is_set():
            try:
                data, addr = s.recvfrom(65535)
                log.info(
                    "GTP-U/N3 received %s bytes from %s (not forwarded)",
                    len(data),
                    addr,
                )
            except socket.timeout:
                continue
    finally:
        s.close()


def main():
    cfg_dir = os.getenv("UPF_CONFIG_DIR", "/app/config")
    dpe = load_json(os.path.join(cfg_dir, "dpe.json"))
    cpe = load_json(os.path.join(cfg_dir, "cpe.json"))
    mgr = load_json(os.path.join(cfg_dir, "dpeMgr.json"))

    n4_port = int(os.getenv("PFCP_PORT", "8805"))
    n3_port = int(os.getenv("GTPU_PORT", "2152"))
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
    threads = [
        threading.Thread(
            target=pfcp_server.serve_forever,
            args=("0.0.0.0", n4_port, stop),
            name="pfcp-n4",
            daemon=True,
        ),
        threading.Thread(
            target=gtpu_listener,
            args=(n3_port, stop),
            name="gtpu-n3",
            daemon=True,
        ),
    ]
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
