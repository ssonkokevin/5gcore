"""5G SCP - Service Communication Proxy (TS 23.501 clause 6, lab subset).

Indirect SBI communication: an NF calls the SCP instead of the target
NF directly; the SCP routes by SBI service prefix (first path segment,
e.g. /nsmf-pdusession/v1/...) and, when present, honours the
3gpp-Sbi-Target-Nf-Id header.

Slice 1 — NRF-backed dynamic routing:
  * NRF discovery via GET /nnrf-disc/v1/nf-instances?target-nf-type=<TYPE>
    (cached with TTL from NRF validityPeriod).
  * NRF instance read via GET /nnrf-nfm/v1/nf-instances/{id} for
    3gpp-Sbi-Target-Nf-Id resolution → nfType → base URL.
  * Round-robin across discovered instances of a type.
  * Graceful degradation: if NRF is unreachable or returns no matches,
    fall back to static routes / nf_base_urls; never hard-fail the SCP.

Lab scope (deliberately minimal, stdlib only):
  * HTTP/1.1 reverse proxy; method, path+query, headers and body are
    forwarded verbatim (hop-by-hop headers stripped, response reframed
    with Content-Length).
  * Routing table is env-configured: SCP5G_ROUTES (JSON object
    prefix -> base URL) merged over DEFAULT_ROUTES.
  * NF base URLs: SCP5G_NF_BASE_URLS (JSON object nfType -> base URL).
  * NRF targets: SCP5G_NF_TARGETS (JSON object nfInstanceId -> base URL).
  * No OAuth2 (TS 29.510 / 33.501) or TLS termination yet. SEPP is
    the inter-PLMN variant and is out of scope.

This is NOT the legacy CAMEL/INAP SCP (see camel_scp/); the name
collision is historical.

Run:  python scp5g_server.py   (SCP5G_HOST/SCP5G_PORT, default 0.0.0.0:8080)
"""

import http.client
import json
import logging
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Optional, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit
from urllib.request import Request, urlopen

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

# Path prefix -> NF type used when no static route matches and NRF
# discovery is needed to find a live instance of that type.
DEFAULT_PREFIX_TO_NF_TYPE: Dict[str, str] = {
    "namf-comm": "AMF",
    "nsmf-pdusession": "SMF",
    "nsmf-event-exposure": "SMF",
    "nnrf-nfm": "NRF",
    "nnrf-disc": "NRF",
    "nausf-auth": "AUSF",
    "nudm-sdm": "UDM",
    "nudm-uecm": "UDM",
    "nudm-ueau": "UDM",
    "nudr-dr": "UDR",
    "npcf-policyauthorization": "PCF",
}

# NF type -> default base URL (Docker service names on core-net).
DEFAULT_NF_BASE_URLS: Dict[str, str] = {
    "AMF": "http://custom-amf:8001",
    "SMF": "http://custom-smf:7777",
    "NRF": "http://custom-nrf:8000",
    "AUSF": "http://custom-ausf:8085",
    "UDM": "http://custom-udm:8080",
    "UDR": "http://custom-udr:8006",
    "PCF": "http://custom-pcf:7777",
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


def load_nf_base_urls() -> Dict[str, str]:
    urls = dict(DEFAULT_NF_BASE_URLS)
    urls.update(_load_json_env("SCP5G_NF_BASE_URLS"))
    return urls


class NRFClient:
    """Thin client over the NRF north-bound discovery / registration API.

    Caches discovery results with a TTL derived from NRF's
    validityPeriod (heartbeat-driven expiry). Never raises: network
    failures return empty lists / None so the SCP can fall back to
    static configuration.
    """

    def __init__(
        self,
        base_url: str,
        timeout: float = 3.0,
        max_cache_ttl: float = 60.0,
    ):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.max_cache_ttl = max_cache_ttl
        self._discovery_cache: Dict[
            Tuple[str, Optional[Tuple[str, ...]]], Tuple[List[str], float]
        ] = {}
        self._profile_cache: Dict[str, Tuple[Dict, float]] = {}
        self._rr_index: Dict[Tuple[str, Optional[Tuple[str, ...]]], int] = {}
        self._lock = threading.Lock()

    def _get(self, path: str) -> Optional[Dict]:
        url = f"{self.base_url}{path}"
        try:
            req = Request(url, headers={"Accept": "application/json"})
            with urlopen(req, timeout=self.timeout) as resp:
                body = resp.read().decode()
                return json.loads(body) if body else None
        except (URLError, HTTPError, OSError, ValueError) as exc:
            log.debug("NRF request %s failed: %s", url, exc)
            return None

    def discover(
        self, nf_type: str, service_names: Optional[List[str]] = None
    ) -> List[str]:
        """Return live nfInstanceIds for the given type (cached)."""
        key = (nf_type, tuple(sorted(service_names or [])) or None)
        now = time.time()
        with self._lock:
            cached = self._discovery_cache.get(key)
            if cached and cached[1] > now:
                return list(cached[0])
        params = [("target-nf-type", nf_type)]
        if service_names:
            for name in service_names:
                params.append(("service-names", name))
        query = urlencode(params)
        data = self._get(f"/nnrf-disc/v1/nf-instances?{query}")
        instances: List[str] = []
        if data:
            instances = [
                inst.get("nfInstanceId")
                for inst in data.get("nfInstances", [])
                if inst.get("nfInstanceId")
            ]
            validity = float(data.get("validityPeriod", self.max_cache_ttl))
        else:
            validity = 2.0  # short TTL on failure so we retry quickly
        ttl = max(1.0, min(validity, self.max_cache_ttl))
        with self._lock:
            self._discovery_cache[key] = (instances, now + ttl)
            self._rr_index.setdefault(key, 0)
        return instances

    def read_profile(self, nf_instance_id: str) -> Optional[Dict]:
        """Return the registered NF profile (cached)."""
        now = time.time()
        with self._lock:
            cached = self._profile_cache.get(nf_instance_id)
            if cached and cached[1] > now:
                return cached[0]
        data = self._get(f"/nnrf-nfm/v1/nf-instances/{nf_instance_id}")
        if not data:
            return None
        with self._lock:
            self._profile_cache[nf_instance_id] = (data, now + self.max_cache_ttl)
        return data

    def next_instance(
        self, nf_type: str, service_names: Optional[List[str]] = None
    ) -> Optional[str]:
        """Round-robin pick one live instance ID for the given type."""
        instances = self.discover(nf_type, service_names)
        if not instances:
            return None
        key = (nf_type, tuple(sorted(service_names or [])) or None)
        with self._lock:
            idx = self._rr_index.get(key, 0) % len(instances)
            self._rr_index[key] = idx + 1
        return instances[idx]


def resolve_target(
    path: str,
    target_nf_id: Optional[str],
    routes: Dict[str, str],
    nf_targets: Dict[str, str],
    nrf_client: Optional[NRFClient],
    nf_base_urls: Dict[str, str],
    prefix_to_nf_type: Dict[str, str],
) -> Optional[Tuple[str, str]]:
    """Return (upstream base URL, route label) or None when unroutable.

    Resolution order:
      1. explicit 3gpp-Sbi-Target-Nf-Id -> nf_targets override
      2. explicit 3gpp-Sbi-Target-Nf-Id -> NRF profile -> nfType base URL
      3. static prefix route (SCP5G_ROUTES / DEFAULT_ROUTES)
      4. NRF discovery by prefix->nfType -> round-robin instance ->
         nf_targets[instance] or nf_base_urls[nfType]
    """
    if target_nf_id:
        if target_nf_id in nf_targets:
            return nf_targets[target_nf_id], f"nf:{target_nf_id}"
        if nrf_client:
            profile = nrf_client.read_profile(target_nf_id)
            if profile:
                nf_type = profile.get("nfType")
                base = nf_base_urls.get(nf_type) if nf_type else None
                if base:
                    return base, f"nf:{target_nf_id}({nf_type})"
    first = path.split("?", 1)[0].strip("/").split("/", 1)[0]
    if first in routes:
        return routes[first].rstrip("/"), first
    if nrf_client and first in prefix_to_nf_type:
        nf_type = prefix_to_nf_type[first]
        instance_id = nrf_client.next_instance(nf_type)
        if instance_id:
            base = nf_targets.get(instance_id) or nf_base_urls.get(nf_type)
            if base:
                return base, f"nrf:{nf_type}:{instance_id}"
    return None


class SCP5GHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    routes: Dict[str, str] = {}
    nf_targets: Dict[str, str] = {}
    nrf_client: Optional[NRFClient] = None
    nf_base_urls: Dict[str, str] = {}
    prefix_to_nf_type: Dict[str, str] = {}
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
            self.nrf_client,
            self.nf_base_urls,
            self.prefix_to_nf_type,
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


def make_server(
    host: str,
    port: int,
    routes=None,
    nf_targets=None,
    nrf_client=None,
    nf_base_urls=None,
    prefix_to_nf_type=None,
):
    handler = type("BoundSCP5GHandler", (SCP5GHandler,), {
        "routes": routes if routes is not None else load_routes(),
        "nf_targets": nf_targets if nf_targets is not None else load_nf_targets(),
        "nrf_client": nrf_client,
        "nf_base_urls": nf_base_urls if nf_base_urls is not None else load_nf_base_urls(),
        "prefix_to_nf_type": prefix_to_nf_type
        if prefix_to_nf_type is not None
        else dict(DEFAULT_PREFIX_TO_NF_TYPE),
    })
    return ThreadingHTTPServer((host, port), handler)


def main() -> None:
    host = os.getenv("SCP5G_HOST", "0.0.0.0")
    port = int(os.getenv("SCP5G_PORT", "8080"))
    nrf_addr = os.getenv("SCP5G_NRF_ADDR", "custom-nrf")
    nrf_port = int(os.getenv("SCP5G_NRF_PORT", "8000"))
    nrf_client = NRFClient(f"http://{nrf_addr}:{nrf_port}")
    server = make_server(host, port, nrf_client=nrf_client)
    log.info(
        "SCP5G listening on %s:%d nrf=%s routes=%s",
        host, port, nrf_client.base_url, sorted(server.RequestHandlerClass.routes),
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
