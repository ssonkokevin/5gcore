"""5G SCP - Service Communication Proxy (TS 23.501 clause 6, lab subset).

Indirect SBI communication: an NF calls the SCP instead of the target
NF directly; the SCP routes by SBI service prefix (first path segment,
e.g. /nsmf-pdusession/v1/...) and, when present, honours the
3gpp-Sbi-Target-Nf-Id header via a static NF-instance map.

Lab scope (deliberately minimal, stdlib only):
  * HTTP/1.1 reverse proxy; method, path+query, headers and body are
    forwarded verbatim (hop-by-hop headers stripped, response reframed
    with Content-Length).
  * Routing table is env-configured: SCP5G_ROUTES (JSON object
    prefix -> base URL) merged over DEFAULT_ROUTES, and
    SCP5G_NF_TARGETS (JSON object nfInstanceId -> base URL).
  * No NRF discovery, OAuth2 (TS 29.510 / 33.501) or TLS termination
    policy of its own: https upstreams work via http.client, but NF
    registration/discovery remains direct+Nrf in this lab. SEPP is
    the inter-PLMN variant and is out of scope.

This is NOT the legacy CAMEL/INAP SCP (see camel_scp/); the name
collision is historical (both are "Service Control/Communication
Proxies" in their own generations, like STP vs SEPP at the edges).

Run:  python scp5g_server.py   (SCP5G_HOST/SCP5G_PORT, default 0.0.0.0:8080)
"""

import http.client
import json
import logging
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, Optional, Tuple
from urllib.parse import urlsplit

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s %(message)s",
)
try:
    from corelib.logging_utils import apply_dual_time

    apply_dual_time()
except ImportError:
    pass
log = logging.getLogger("scp5g")

DEFAULT_ROUTES: Dict[str, str] = {
    "namf-comm": "http://custom-amf:8001",
    "nsmf-pdusession": "http://custom-smf:7777",
    "nsmf-event-exposure": "http://custom-smf:7777",
    "nnrf-nfm": "http://custom-nrf:8000",
    "nnrf-disc": "http://custom-nrf:8000",
    "nausf-auth": "http://custom-ausf:8085",
    "nudm-sdm": "http://custom-udm:8080",
    "nudm-uecm": "http://custom-udm:8080",
    "nudm-ueau": "http://custom-udm:8080",
    "nudr-dr": "http://custom-udr:8006",
    "npcf-policyauthorization": "http://custom-pcf:7777",
}

HOP_BY_HOP = {
    "host", "content-length", "connection", "keep-alive",
    "proxy-authenticate", "proxy-authorization", "te", "trailer",
    "transfer-encoding", "upgrade",
}


def _load_json_env(name: str) -> Dict[str, str]:
    raw = os.getenv(name, "")
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except ValueError:
        log.warning("ignoring invalid JSON in %s", name)
        return {}
    if not isinstance(parsed, dict):
        log.warning("ignoring non-object JSON in %s", name)
        return {}
    return {str(k): str(v) for k, v in parsed.items()}


def load_routes() -> Dict[str, str]:
    routes = dict(DEFAULT_ROUTES)
    routes.update(_load_json_env("SCP5G_ROUTES"))
    return {k.strip("/"): v.rstrip("/") for k, v in routes.items()}


def load_nf_targets() -> Dict[str, str]:
    return {k: v.rstrip("/") for k, v in _load_json_env("SCP5G_NF_TARGETS").items()}


def resolve_target(
    path: str,
    target_nf_id: Optional[str],
    routes: Dict[str, str],
    nf_targets: Dict[str, str],
) -> Optional[Tuple[str, str]]:
    """Return (upstream base URL, route label) or None when unroutable."""
    if target_nf_id and target_nf_id in nf_targets:
        return nf_targets[target_nf_id].rstrip("/"), f"nf:{target_nf_id}"
    first = path.split("?", 1)[0].strip("/").split("/", 1)[0]
    if first in routes:
        return routes[first].rstrip("/"), first
    return None


class SCP5GHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    routes: Dict[str, str] = {}
    nf_targets: Dict[str, str] = {}
    upstream_timeout = 10.0

    def log_message(self, fmt, *args):  # route through logging, not stderr
        log.info("%s - %s", self.client_address[0], fmt % args)

    def _send_json(self, status: int, payload: Dict) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/problem+json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _proxy(self) -> None:
        if self.path == "/health":
            self._send_json(200, {"status": "ok", "service": "scp5g"})
            return
        resolved = resolve_target(
            self.path,
            self.headers.get("3gpp-Sbi-Target-Nf-Id"),
            self.routes,
            self.nf_targets,
        )
        if resolved is None:
            self._send_json(404, {
                "title": "no SCP5G route for path",
                "status": 404,
                "detail": self.path,
            })
            return
        base, label = resolved
        parts = urlsplit(base)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            self._send_json(502, {
                "title": "invalid upstream configured for route",
                "status": 502,
                "detail": label,
            })
            return
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length > 0 else None
        headers = {
            k: v for k, v in self.headers.items()
            if k.lower() not in HOP_BY_HOP
        }
        headers["X-Forwarded-For"] = self.client_address[0]
        conn_cls = (
            http.client.HTTPSConnection
            if parts.scheme == "https"
            else http.client.HTTPConnection
        )
        conn = conn_cls(
            parts.hostname, parts.port or (443 if parts.scheme == "https" else 80),
            timeout=self.upstream_timeout,
        )
        try:
            conn.request(self.command, self.path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
        except (OSError, http.client.HTTPException) as exc:
            log.warning("upstream %s (%s) failed: %s", base, label, exc)
            self._send_json(502, {
                "title": "upstream unreachable",
                "status": 502,
                "detail": f"{label}: {exc}",
            })
            return
        finally:
            conn.close()
        log.info("%s %s -> %s [%s] -> %d", self.command, self.path, base, label, resp.status)
        self.send_response(resp.status)
        for key, value in resp.getheaders():
            if key.lower() not in HOP_BY_HOP:
                self.send_header(key, value)
        self.send_header("X-SCP5G-Route", label)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    do_GET = _proxy
    do_POST = _proxy
    do_PUT = _proxy
    do_PATCH = _proxy
    do_DELETE = _proxy
    do_HEAD = _proxy


def make_server(host: str, port: int, routes=None, nf_targets=None):
    handler = type("BoundSCP5GHandler", (SCP5GHandler,), {
        "routes": routes if routes is not None else load_routes(),
        "nf_targets": nf_targets if nf_targets is not None else load_nf_targets(),
    })
    return ThreadingHTTPServer((host, port), handler)


def main() -> None:
    host = os.getenv("SCP5G_HOST", "0.0.0.0")
    port = int(os.getenv("SCP5G_PORT", "8080"))
    server = make_server(host, port)
    log.info(
        "SCP5G listening on %s:%d routes=%s",
        host, port, sorted(server.RequestHandlerClass.routes),
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
