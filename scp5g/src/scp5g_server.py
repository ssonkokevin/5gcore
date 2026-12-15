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

Slice 2 — weighted selection + observability (Omnicore-aligned):
  * Smooth weighted round-robin by nfCapacity within the lowest
    nfPriority tier (TS 29.510 hints); outlier ejection after
    SCP5G_FAILURE_THRESHOLD consecutive upstream failures for
    SCP5G_EJECT_SECONDS (NRF heartbeat expiry remains the primary
    health signal).
  * X-Trace-Id propagated on every hop (generated when absent);
    Prometheus /metrics and a /status topology endpoint. The SCP
    stays stateless and optional: NFs still work direct via NRF
    when it is not in their path.

Slice 3 — OAuth2 bearer validation (optional, TS 29.510 / 33.501):
  * When SCP5G_OAUTH2_ENABLED=true, proxied requests must carry a
    valid HS256 JWT (Authorization: Bearer ...) verified locally
    with SCP5G_OAUTH2_HMAC_SECRET; optional iss/aud enforcement
    via SCP5G_OAUTH2_ISSUER / SCP5G_OAUTH2_AUDIENCE.
  * Fail-closed: enabled-but-unconfigured rejects every proxied
    request with 401 (never silently open). Disabled by default
    so existing lab flows are unchanged. /health, /metrics and
    /status stay reachable for probes/scraping.
  * Consumer identity (JWT sub) is forwarded as X-Consumer-Nf-Id
    and logged; the Authorization header itself is forwarded to
    the producer NF unchanged. RS256/JWKS (NRF token endpoint)
    is a later slice.

Slice 4 — tenant-aware + sticky routing (TS 23.501 Annex E):
  * Tenant key from lab headers X-Tenant-Id, else
    X-Plmn[:X-S-Nssai]; SCP5G_TENANT_NF_BASE_URLS maps
    tenant -> nfType -> base URL and overrides the global
    nfType base (and static prefix routes) for that tenant.
  * Sticky: a 3gpp-Sbi-Binding request header pins to that
    producer instance (unless ejected/unknown). When the SCP
    selects an instance it returns 3gpp-Sbi-Binding: <id> so
    follow-up requests pin (indirect mode 2). X-Sticky-Key or a
    SUPI (imsi-...) in the path hashes deterministically onto
    the healthy lowest-priority tier (capacity-weighted).
  * SCP5G_DISCOVERY_FIRST lists prefixes that prefer NRF
    discovery over the static route (fallback: static).
    All of this is inert unless the headers/config are used.

Slice 5 — TLS/mTLS termination (stdlib ssl, optional):
  * SCP5G_TLS_ENABLED=true wraps the listener with
    SCP5G_TLS_CERT/SCP5G_TLS_KEY; SCP5G_TLS_CA additionally
    requires client certificates (CERT_REQUIRED = mTLS).
    Enabled without cert/key fails fast at startup.
  * SCP5G_UPSTREAM_TLS_CA / _CERT / _KEY build the client
    context used for https:// producer upstreams.
  * Disabled by default: plain HTTP lab behaviour unchanged.
    Cert rotation is restart/recreate-based in this slice
    (mount fresh PEMs, bounce the SCP); zero-downtime rotation
    via per-connection contexts is a later hardening item.

Slice 6 — NF-through-SCP opt-in (config only, no NF changes):
  * AUSF and SMF already build producer URLs from env
    (UDM_ADDR/UDM_PORT, PCF_ADDR/PCF_PORT); compose now wires
    those through ${AUSF_UDM_ADDR:-s3c-udm} etc. Setting
    AUSF_UDM_ADDR=s3c-scp / SMF_UDM_ADDR=s3c-scp / SMF_PCF_ADDR=s3c-scp
    (port 8080) with the scaffold scp5g running puts those SBI
    calls on the indirect (via-SCP) path. Defaults stay direct.
  * DEFAULT_ROUTES/PREFIX map gained nudm-ueid (AUSF SUCI
    deconceal -> UDM) and namf-loc (-> AMF), used in-tree but
    previously unroutable via the SCP. npcf-smpolicycontrol
    (-> PCF, SMF sm-policy creation) added the same way after
    the VM attach test exposed its 404 (Problem 34).
  * Early responses (401/404/502) drain the request body first:
    on HTTP/1.1 keep-alive an unread body desyncs the next
    request parse (Problem 34).

Lab scope (deliberately minimal, stdlib only):
  * HTTP/1.1 reverse proxy; method, path+query, headers and body are
    forwarded verbatim (hop-by-hop headers stripped, response reframed
    with Content-Length).
  * Routing table is env-configured: SCP5G_ROUTES (JSON object
    prefix -> base URL) merged over DEFAULT_ROUTES.
  * NF base URLs: SCP5G_NF_BASE_URLS (JSON object nfType -> base URL).
  * NRF targets: SCP5G_NF_TARGETS (JSON object nfInstanceId -> base URL).
  * Optional OAuth2 validation (HS256, slice 3) and optional
    TLS/mTLS termination (slice 5); SEPP is the inter-PLMN
    variant and is out of scope.

This is NOT the legacy CAMEL/INAP SCP (see camel_scp/); the name
collision is historical.

Run:  python scp5g_server.py   (SCP5G_HOST/SCP5G_PORT, default 0.0.0.0:8080)
"""

import base64
import hashlib
import hmac
import http.client
import json
import logging
import os
import re
import ssl
import threading
import time
import uuid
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
log = logging.getLogger("s3c-scp")

DEFAULT_ROUTES: Dict[str, str] = {
    "namf-comm": "http://s3c-amf:8001",
    "namf-loc": "http://s3c-amf:8001",
    "nsmf-pdusession": "http://s3c-smf:7777",
    "nsmf-event-exposure": "http://s3c-smf:7777",
    "nnrf-nfm": "http://s3c-nrf:8000",
    "nnrf-disc": "http://s3c-nrf:8000",
    "nausf-auth": "http://s3c-ausf:8085",
    "nudm-sdm": "http://s3c-udm:8080",
    "nudm-uecm": "http://s3c-udm:8080",
    "nudm-ueau": "http://s3c-udm:8080",
    "nudm-ueid": "http://s3c-udm:8080",
    "nudr-dr": "http://s3c-udr:8006",
    "npcf-policyauthorization": "http://s3c-pcf:7777",
    "npcf-smpolicycontrol": "http://s3c-pcf:7777",
    # Non-3GPP UDM provisioning API, routed only so an SMF whose
    # UDM address is the SCP (slice-6 opt-in) can seed its static-IP
    # reservations from GET /subscribers/static-ips at startup.
    "subscribers": "http://s3c-udm:8080",
    # Converged charging (Option B): SMF reaches CHF over Nchf via the
    # SCP when SMF_CHF_ADDR=scp5g (env-wired opt-in; default remains direct).
    "nchf-convergedcharging": "http://s3c-chf:8080",
}

# Path prefix -> NF type used when no static route matches and NRF
# discovery is needed to find a live instance of that type.
DEFAULT_PREFIX_TO_NF_TYPE: Dict[str, str] = {
    "namf-comm": "AMF",
    "namf-loc": "AMF",
    "nsmf-pdusession": "SMF",
    "nsmf-event-exposure": "SMF",
    "nnrf-nfm": "NRF",
    "nnrf-disc": "NRF",
    "nausf-auth": "AUSF",
    "nudm-sdm": "UDM",
    "nudm-uecm": "UDM",
    "nudm-ueau": "UDM",
    "nudm-ueid": "UDM",
    "nudr-dr": "UDR",
    "npcf-policyauthorization": "PCF",
    "npcf-smpolicycontrol": "PCF",
    "subscribers": "UDM",
    "nchf-convergedcharging": "CHF",
}

# NF type -> default base URL (Docker service names on core-net).
DEFAULT_NF_BASE_URLS: Dict[str, str] = {
    "AMF": "http://s3c-amf:8001",
    "SMF": "http://s3c-smf:7777",
    "NRF": "http://s3c-nrf:8000",
    "AUSF": "http://s3c-ausf:8085",
    "UDM": "http://s3c-udm:8080",
    "UDR": "http://s3c-udr:8006",
    "PCF": "http://s3c-pcf:7777",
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


def load_tenant_base_urls() -> Dict[str, Dict[str, str]]:
    """SCP5G_TENANT_NF_BASE_URLS: tenant -> nfType -> base URL."""
    raw = os.getenv("SCP5G_TENANT_NF_BASE_URLS", "")
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
    except ValueError:
        log.warning("ignoring invalid JSON in SCP5G_TENANT_NF_BASE_URLS")
        return {}
    if not isinstance(parsed, dict):
        log.warning("ignoring non-object SCP5G_TENANT_NF_BASE_URLS")
        return {}
    tenants: Dict[str, Dict[str, str]] = {}
    for tenant, urls in parsed.items():
        if isinstance(urls, dict):
            tenants[str(tenant)] = {
                str(k): str(v).rstrip("/") for k, v in urls.items()
            }
    return tenants


def load_discovery_first() -> set:
    """SCP5G_DISCOVERY_FIRST: comma-separated prefixes preferring NRF."""
    raw = os.getenv("SCP5G_DISCOVERY_FIRST", "")
    return {p.strip("/") for p in raw.split(",") if p.strip()}


class AuthError(ValueError):
    """Bearer token missing/invalid — proxied request is rejected 401."""


def _b64url_decode(segment: str) -> bytes:
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


class OAuth2Validator:
    """Local HS256 JWT bearer validation (stdlib only).

    Lab-grade slice of TS 29.510 OAuth2: the SCP verifies the
    consumer NF's access token before routing. Enabled-but-
    unconfigured (no secret) fails closed. exp is required;
    iss/aud are enforced only when configured on the validator.
    """

    def __init__(self, secret=None, audience=None, issuer=None, leeway=0.0):
        self._secret = secret.encode() if isinstance(secret, str) else secret
        self.audience = audience or None
        self.issuer = issuer or None
        self.leeway = float(leeway)

    @property
    def configured(self) -> bool:
        return bool(self._secret)

    def validate(self, authorization: Optional[str]) -> Dict:
        if not self._secret:
            raise AuthError("oauth2 validator not configured")
        if not authorization:
            raise AuthError("missing Authorization header")
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token.strip():
            raise AuthError("expected Bearer token")
        parts = token.strip().split(".")
        if len(parts) != 3:
            raise AuthError("malformed JWT")
        try:
            header = json.loads(_b64url_decode(parts[0]))
            claims = json.loads(_b64url_decode(parts[1]))
            signature = _b64url_decode(parts[2])
        except ValueError as exc:
            raise AuthError(f"malformed JWT: {exc}") from exc
        if not isinstance(header, dict) or header.get("alg") != "HS256":
            raise AuthError("unsupported JWT alg (HS256 only)")
        expected = hmac.new(
            self._secret,
            f"{parts[0]}.{parts[1]}".encode(),
            hashlib.sha256,
        ).digest()
        if not hmac.compare_digest(expected, signature):
            raise AuthError("bad JWT signature")
        if not isinstance(claims, dict):
            raise AuthError("JWT claims must be an object")
        now = time.time()
        exp = claims.get("exp")
        if exp is None:
            raise AuthError("JWT missing exp")
        try:
            exp = float(exp)
        except (TypeError, ValueError) as exc:
            raise AuthError("JWT exp is not numeric") from exc
        if now > exp + self.leeway:
            raise AuthError("JWT expired")
        nbf = claims.get("nbf")
        if nbf is not None:
            try:
                if now < float(nbf) - self.leeway:
                    raise AuthError("JWT not yet valid")
            except (TypeError, ValueError) as exc:
                raise AuthError("JWT nbf is not numeric") from exc
        if self.issuer and claims.get("iss") != self.issuer:
            raise AuthError("JWT issuer mismatch")
        if self.audience:
            aud = claims.get("aud")
            audiences = [aud] if isinstance(aud, str) else list(aud or [])
            if self.audience not in audiences:
                raise AuthError("JWT audience mismatch")
        return claims


def load_oauth2_validator(environ=None) -> Optional[OAuth2Validator]:
    env = os.environ if environ is None else environ
    if env.get("SCP5G_OAUTH2_ENABLED", "").strip().lower() not in (
        "1", "true", "yes", "on",
    ):
        return None
    secret = env.get("SCP5G_OAUTH2_HMAC_SECRET", "") or None
    validator = OAuth2Validator(
        secret,
        audience=env.get("SCP5G_OAUTH2_AUDIENCE") or None,
        issuer=env.get("SCP5G_OAUTH2_ISSUER") or None,
    )
    if not secret:
        log.warning(
            "SCP5G_OAUTH2_ENABLED but SCP5G_OAUTH2_HMAC_SECRET unset; "
            "failing closed (all proxied requests 401)"
        )
    return validator


def _env_truthy(env, name: str) -> bool:
    return env.get(name, "").strip().lower() in ("1", "true", "yes", "on")


def load_tls_context(environ=None) -> Optional[ssl.SSLContext]:
    """Server TLS context, or None when SCP5G_TLS_ENABLED is off.

    SCP5G_TLS_CERT + SCP5G_TLS_KEY are required when enabled
    (fail fast). SCP5G_TLS_CA turns on client-cert verification
    (mTLS, CERT_REQUIRED); without it the listener is plain TLS.
    """
    env = os.environ if environ is None else environ
    if not _env_truthy(env, "SCP5G_TLS_ENABLED"):
        return None
    cert = env.get("SCP5G_TLS_CERT", "") or None
    key = env.get("SCP5G_TLS_KEY", "") or None
    if not cert or not key:
        raise ValueError(
            "SCP5G_TLS_ENABLED but SCP5G_TLS_CERT/SCP5G_TLS_KEY unset"
        )
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=cert, keyfile=key)
    ca = env.get("SCP5G_TLS_CA", "") or None
    if ca:
        ctx.load_verify_locations(cafile=ca)
        ctx.verify_mode = ssl.CERT_REQUIRED
    else:
        log.warning(
            "SCP5G TLS enabled without SCP5G_TLS_CA; "
            "client certificates are not verified (plain TLS)"
        )
    return ctx


def load_upstream_tls_context(environ=None) -> Optional[ssl.SSLContext]:
    """Client context for https:// producer upstreams, or None.

    Built when SCP5G_UPSTREAM_TLS_CA or _CERT is set. Without a
    CA, hostname/cert verification is disabled with a warning
    (lab self-signed upstreams); with a CA, defaults are kept.
    """
    env = os.environ if environ is None else environ
    ca = env.get("SCP5G_UPSTREAM_TLS_CA", "") or None
    cert = env.get("SCP5G_UPSTREAM_TLS_CERT", "") or None
    key = env.get("SCP5G_UPSTREAM_TLS_KEY", "") or None
    if not ca and not cert:
        return None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    if ca:
        ctx.load_verify_locations(cafile=ca)
    else:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        log.warning(
            "SCP5G upstream TLS without SCP5G_UPSTREAM_TLS_CA; "
            "producer certificates are not verified"
        )
    if cert:
        ctx.load_cert_chain(certfile=cert, keyfile=key)
    return ctx


class SCPMetrics:
    """Thread-safe in-process counters rendered as Prometheus text."""

    def __init__(self):
        self._lock = threading.Lock()
        self._requests: Dict[Tuple[str, int], int] = {}
        self._upstream_errors: Dict[str, int] = {}
        self._auth_failures = 0

    @staticmethod
    def _label(value: str) -> str:
        return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")

    def inc_request(self, route: str, status: int) -> None:
        with self._lock:
            key = (route, status)
            self._requests[key] = self._requests.get(key, 0) + 1

    def inc_upstream_error(self, route: str) -> None:
        with self._lock:
            self._upstream_errors[route] = self._upstream_errors.get(route, 0) + 1

    def inc_auth_failure(self) -> None:
        with self._lock:
            self._auth_failures += 1

    def render(self, nrf_client: Optional["NRFClient"] = None) -> str:
        lines = [
            "# HELP scp5g_requests_total Proxied requests by route and upstream status.",
            "# TYPE scp5g_requests_total counter",
        ]
        with self._lock:
            requests = dict(self._requests)
            errors = dict(self._upstream_errors)
            auth_failures = self._auth_failures
        for (route, status), count in sorted(requests.items()):
            lines.append(
                'scp5g_requests_total{route="%s",status="%d"} %d'
                % (self._label(route), status, count)
            )
        lines.append("# HELP scp5g_upstream_errors_total Upstream connect/read failures by route.")
        lines.append("# TYPE scp5g_upstream_errors_total counter")
        for route, count in sorted(errors.items()):
            lines.append(
                'scp5g_upstream_errors_total{route="%s"} %d' % (self._label(route), count)
            )
        lines.append("# HELP scp5g_nrf_discovery_requests_total NRF discovery calls.")
        lines.append("# TYPE scp5g_nrf_discovery_requests_total counter")
        lines.append(
            "scp5g_nrf_discovery_requests_total %d"
            % (nrf_client.discovery_requests if nrf_client else 0)
        )
        lines.append("# HELP scp5g_nrf_discovery_failures_total NRF discovery failures.")
        lines.append("# TYPE scp5g_nrf_discovery_failures_total counter")
        lines.append(
            "scp5g_nrf_discovery_failures_total %d"
            % (nrf_client.discovery_failures if nrf_client else 0)
        )
        lines.append("# HELP scp5g_auth_failures_total Rejected unauthenticated proxied requests.")
        lines.append("# TYPE scp5g_auth_failures_total counter")
        lines.append("scp5g_auth_failures_total %d" % auth_failures)
        return "\n".join(lines) + "\n"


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
        failure_threshold: int = 3,
        eject_seconds: float = 30.0,
        default_capacity: int = 100,
    ):
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self.max_cache_ttl = max_cache_ttl
        self.failure_threshold = max(1, failure_threshold)
        self.eject_seconds = eject_seconds
        self.default_capacity = default_capacity if default_capacity > 0 else 1
        self.discovery_requests = 0
        self.discovery_failures = 0
        self._discovery_cache: Dict[
            Tuple[str, Optional[Tuple[str, ...]]], Tuple[List[Dict], float]
        ] = {}
        self._profile_cache: Dict[str, Tuple[Dict, float]] = {}
        self._swrr_current: Dict[str, int] = {}
        self._consecutive_failures: Dict[str, int] = {}
        self._ejected_until: Dict[str, float] = {}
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

    def _discover_profiles(
        self, nf_type: str, service_names: Optional[List[str]] = None
    ) -> List[Dict]:
        key = (nf_type, tuple(sorted(service_names or [])) or None)
        now = time.time()
        with self._lock:
            cached = self._discovery_cache.get(key)
            if cached and cached[1] > now:
                return list(cached[0])
            self.discovery_requests += 1
        params = [("target-nf-type", nf_type)]
        if service_names:
            for name in service_names:
                params.append(("service-names", name))
        query = urlencode(params)
        data = self._get(f"/nnrf-disc/v1/nf-instances?{query}")
        profiles: List[Dict] = []
        if data:
            profiles = [
                inst for inst in data.get("nfInstances", []) if inst.get("nfInstanceId")
            ]
            validity = float(data.get("validityPeriod", self.max_cache_ttl))
        else:
            self.discovery_failures += 1
            validity = 2.0  # short TTL on failure so we retry quickly
        ttl = max(1.0, min(validity, self.max_cache_ttl))
        with self._lock:
            self._discovery_cache[key] = (profiles, now + ttl)
        return profiles

    def discover(
        self, nf_type: str, service_names: Optional[List[str]] = None
    ) -> List[str]:
        """Return live nfInstanceIds for the given type (cached)."""
        return [
            p["nfInstanceId"]
            for p in self._discover_profiles(nf_type, service_names)
        ]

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

    def _effective(self, profile: Dict) -> Tuple[int, int]:
        """(priority, capacity) with TS 29.510 defaults when absent."""
        try:
            priority = int(profile.get("nfPriority", 0))
        except (TypeError, ValueError):
            priority = 0
        try:
            capacity = int(profile.get("nfCapacity", 0))
        except (TypeError, ValueError):
            capacity = 0
        return priority, capacity if capacity > 0 else self.default_capacity

    def record_outcome(self, nf_instance_id: str, success: bool) -> None:
        """Feed upstream success/failure into outlier ejection."""
        with self._lock:
            if success:
                self._consecutive_failures.pop(nf_instance_id, None)
                return
            count = self._consecutive_failures.get(nf_instance_id, 0) + 1
            self._consecutive_failures[nf_instance_id] = count
            if count >= self.failure_threshold:
                self._ejected_until[nf_instance_id] = time.time() + self.eject_seconds

    def ejected_instances(self) -> List[str]:
        now = time.time()
        with self._lock:
            return sorted(
                iid for iid, until in self._ejected_until.items() if until > now
            )

    def cached_topology(self) -> Dict[str, int]:
        now = time.time()
        with self._lock:
            return {
                key[0]: len(profiles)
                for key, (profiles, expiry) in self._discovery_cache.items()
                if expiry > now
            }

    def next_instance(
        self,
        nf_type: str,
        service_names: Optional[List[str]] = None,
        sticky_key: Optional[str] = None,
    ) -> Optional[str]:
        """Smooth weighted round-robin within the lowest priority tier.

        Selection follows TS 29.510 hints advertised in NF profiles:
        lower nfPriority is preferred; within a tier, nfCapacity
        weights the share. Ejected instances (repeated upstream
        failures) are skipped unless every candidate is ejected.

        With sticky_key, the healthy lowest-priority tier is
        instead picked by a deterministic capacity-weighted hash
        of the key (SUPI / X-Sticky-Key), so follow-up requests
        for the same subscriber land on the same instance while
        it stays healthy; SWRR counters are not touched.
        """
        profiles = self._discover_profiles(nf_type, service_names)
        if not profiles:
            return None
        now = time.time()
        with self._lock:
            healthy = [
                p for p in profiles
                if self._ejected_until.get(p["nfInstanceId"], 0) <= now
            ]
            candidates = healthy or profiles
            weighted = [(p, *self._effective(p)) for p in candidates]
            min_priority = min(prio for _p, prio, _cap in weighted)
            tier = [
                (p["nfInstanceId"], cap)
                for p, prio, cap in weighted if prio == min_priority
            ]
            total = sum(cap for _iid, cap in tier)
            if sticky_key and len(tier) > 1:
                slot = int.from_bytes(
                    hashlib.sha256(sticky_key.encode()).digest()[:8], "big"
                ) % total
                acc = 0
                for iid, cap in tier:
                    acc += cap
                    if slot < acc:
                        return iid
                return tier[-1][0]
            best_id = None
            best_current = None
            for iid, cap in tier:
                current = self._swrr_current.get(iid, 0) + cap
                self._swrr_current[iid] = current
                if best_current is None or current > best_current:
                    best_current = current
                    best_id = iid
            self._swrr_current[best_id] -= total
            return best_id


def resolve_target_full(
    path: str,
    target_nf_id: Optional[str],
    routes: Dict[str, str],
    nf_targets: Dict[str, str],
    nrf_client: Optional[NRFClient],
    nf_base_urls: Dict[str, str],
    prefix_to_nf_type: Dict[str, str],
    binding_id: Optional[str] = None,
    sticky_key: Optional[str] = None,
    tenant_id: Optional[str] = None,
    tenant_base_urls: Optional[Dict[str, Dict[str, str]]] = None,
    discovery_first: Optional[set] = None,
) -> Optional[Tuple[str, str, Optional[str]]]:
    """Like resolve_target, plus the selected NF instance ID (if any).

    Resolution order:
      1. explicit 3gpp-Sbi-Target-Nf-Id -> nf_targets override
      2. explicit 3gpp-Sbi-Target-Nf-Id -> NRF profile -> nfType base URL
      3. 3gpp-Sbi-Binding pin -> nf_targets / NRF profile (unless ejected)
      4. tenant routing (tenant_base_urls[tenant][nfType] wins)
      5. discovery-first prefixes: NRF discovery -> weighted/sticky instance
      6. static prefix route (SCP5G_ROUTES / DEFAULT_ROUTES)
      7. NRF discovery by prefix->nfType -> weighted/sticky instance ->
         nf_targets[instance] or nf_base_urls[nfType]
    """
    tenant_base_urls = tenant_base_urls or {}
    discovery_first = discovery_first or set()
    first = path.split("?", 1)[0].strip("/").split("/", 1)[0]

    def _discover(tenant_urls: Optional[Dict[str, str]] = None):
        if not nrf_client or first not in prefix_to_nf_type:
            return None
        nf_type = prefix_to_nf_type[first]
        if sticky_key:
            instance_id = nrf_client.next_instance(
                nf_type, sticky_key=sticky_key
            )
        else:
            instance_id = nrf_client.next_instance(nf_type)
        if not instance_id:
            return None
        base = (
            (tenant_urls.get(nf_type) if tenant_urls else None)
            or nf_targets.get(instance_id)
            or nf_base_urls.get(nf_type)
        )
        if not base:
            return None
        if tenant_urls:
            return base, f"tenant:{tenant_id}:{nf_type}:{instance_id}", instance_id
        return base, f"nrf:{nf_type}:{instance_id}", instance_id

    if target_nf_id:
        if target_nf_id in nf_targets:
            return nf_targets[target_nf_id], f"nf:{target_nf_id}", target_nf_id
        if nrf_client:
            profile = nrf_client.read_profile(target_nf_id)
            if profile:
                nf_type = profile.get("nfType")
                base = nf_base_urls.get(nf_type) if nf_type else None
                if base:
                    return base, f"nf:{target_nf_id}({nf_type})", target_nf_id
    if binding_id:
        ejected: List[str] = []
        if nrf_client:
            try:
                ejected = nrf_client.ejected_instances()
            except Exception:
                ejected = []
        if binding_id not in ejected:
            if binding_id in nf_targets:
                return nf_targets[binding_id], f"binding:{binding_id}", binding_id
            if nrf_client:
                profile = nrf_client.read_profile(binding_id)
                if profile:
                    nf_type = profile.get("nfType")
                    base = nf_base_urls.get(nf_type) if nf_type else None
                    if base:
                        return (
                            base,
                            f"binding:{binding_id}({nf_type})",
                            binding_id,
                        )
    tenant_urls = tenant_base_urls.get(tenant_id) if tenant_id else None
    if tenant_urls:
        discovered = _discover(tenant_urls)
        if discovered:
            return discovered
        nf_type = prefix_to_nf_type.get(first)
        if nf_type and nf_type in tenant_urls:
            return tenant_urls[nf_type], f"tenant:{tenant_id}:{nf_type}", None
    if first in discovery_first:
        discovered = _discover()
        if discovered:
            return discovered
    if first in routes:
        return routes[first].rstrip("/"), first, None
    return _discover()


def resolve_target(
    path: str,
    target_nf_id: Optional[str],
    routes: Dict[str, str],
    nf_targets: Dict[str, str],
    nrf_client: Optional[NRFClient],
    nf_base_urls: Dict[str, str],
    prefix_to_nf_type: Dict[str, str],
) -> Optional[Tuple[str, str]]:
    """Return (upstream base URL, route label) or None when unroutable."""
    resolved = resolve_target_full(
        path, target_nf_id, routes, nf_targets,
        nrf_client, nf_base_urls, prefix_to_nf_type,
    )
    if resolved is None:
        return None
    base, label, _instance_id = resolved
    return base, label


class SCP5GHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    routes: Dict[str, str] = {}
    nf_targets: Dict[str, str] = {}
    nrf_client: Optional[NRFClient] = None
    nf_base_urls: Dict[str, str] = {}
    prefix_to_nf_type: Dict[str, str] = {}
    metrics: SCPMetrics = SCPMetrics()
    oauth2_validator: Optional[OAuth2Validator] = None
    tenant_base_urls: Dict[str, Dict[str, str]] = {}
    discovery_first: set = set()
    upstream_tls_context: Optional[ssl.SSLContext] = None
    started_at: float = time.time()
    upstream_timeout = 10.0

    def log_message(self, fmt, *args):  # route through logging, not stderr
        log.info("%s - %s", self.client_address[0], fmt % args)

    def _trace_id(self) -> str:
        return (
            self.headers.get("X-Trace-Id")
            or self.headers.get("X-Request-Id")
            or uuid.uuid4().hex
        )

    def _tenant_id(self) -> Optional[str]:
        explicit = (self.headers.get("X-Tenant-Id") or "").strip()
        if explicit:
            return explicit
        plmn = (self.headers.get("X-Plmn") or "").strip()
        snssai = (self.headers.get("X-S-Nssai") or "").strip()
        if plmn and snssai:
            return f"{plmn}:{snssai}"
        return plmn or None

    def _sticky_key(self) -> Optional[str]:
        explicit = (self.headers.get("X-Sticky-Key") or "").strip()
        if explicit:
            return explicit
        match = re.search(r"imsi-([0-9A-Za-z]+)", self.path)
        return match.group(1) if match else None

    def _send_json(self, status: int, payload: Dict, extra_headers=None) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/problem+json")
        self.send_header("X-Trace-Id", getattr(self, "_trace_id_value", ""))
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _record_outcome(self, instance_id: Optional[str], success: bool) -> None:
        if instance_id and self.nrf_client is not None:
            self.nrf_client.record_outcome(instance_id, success)

    def _drain_body(self) -> None:
        """Discard an unread request body before an early response.

        The handler speaks HTTP/1.1 keep-alive: responding (401/404/
        502) without consuming Content-Length bytes leaves the body
        to be parsed as the next request line, desyncing the
        connection (observed live: SMF->PCF POST body parsed as
        'Bad request version').
        """
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length > 0:
            try:
                self.rfile.read(length)
            except OSError:
                self.close_connection = True

    def _status_payload(self) -> Dict:
        client = self.nrf_client
        return {
            "service": "s3c-scp",
            "uptime_seconds": round(time.time() - self.started_at, 3),
            "routes": sorted(self.routes),
            "tenants": sorted(self.tenant_base_urls),
            "discovery_first": sorted(self.discovery_first),
            "nrf": (
                {
                    "base_url": client.base_url,
                    "discovered": client.cached_topology(),
                    "discovery_requests": client.discovery_requests,
                    "discovery_failures": client.discovery_failures,
                    "ejected": client.ejected_instances(),
                }
                if client is not None
                else None
            ),
            "oauth2": (
                {
                    "enabled": True,
                    "configured": self.oauth2_validator.configured,
                    "fail_closed": not self.oauth2_validator.configured,
                    "audience": self.oauth2_validator.audience,
                    "issuer": self.oauth2_validator.issuer,
                }
                if self.oauth2_validator is not None
                else {"enabled": False}
            ),
        }

    def _proxy(self) -> None:
        self._trace_id_value = self._trace_id()
        if self.path == "/health":
            self._drain_body()
            self._send_json(200, {"status": "ok", "service": "s3c-scp"})
            return
        if self.path == "/metrics":
            self._drain_body()
            body = self.metrics.render(self.nrf_client).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("X-Trace-Id", self._trace_id_value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            return
        if self.path == "/status":
            self._drain_body()
            self._send_json(200, self._status_payload())
            return
        self._consumer_id = None
        if self.oauth2_validator is not None:
            try:
                claims = self.oauth2_validator.validate(
                    self.headers.get("Authorization")
                )
            except AuthError as exc:
                self.metrics.inc_auth_failure()
                self.metrics.inc_request("unauthenticated", 401)
                log.info(
                    "auth rejected %s %s trace=%s: %s",
                    self.command, self.path, self._trace_id_value, exc,
                )
                self._drain_body()
                self._send_json(
                    401,
                    {
                        "title": "unauthenticated",
                        "status": 401,
                        "detail": str(exc),
                    },
                    {"WWW-Authenticate": "Bearer"},
                )
                return
            consumer = claims.get("sub") or claims.get("nfInstanceId")
            self._consumer_id = str(consumer) if consumer else None
        resolved = resolve_target_full(
            self.path,
            self.headers.get("3gpp-Sbi-Target-Nf-Id"),
            self.routes,
            self.nf_targets,
            self.nrf_client,
            self.nf_base_urls,
            self.prefix_to_nf_type,
            binding_id=self.headers.get("3gpp-Sbi-Binding"),
            sticky_key=self._sticky_key(),
            tenant_id=self._tenant_id(),
            tenant_base_urls=self.tenant_base_urls,
            discovery_first=self.discovery_first,
        )
        if resolved is None:
            self.metrics.inc_request("unrouted", 404)
            self._drain_body()
            self._send_json(404, {
                "title": "no SCP5G route for path",
                "status": 404,
                "detail": self.path,
            })
            return
        base, label, instance_id = resolved
        parts = urlsplit(base)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            self.metrics.inc_request(label, 502)
            self._record_outcome(instance_id, False)
            self._drain_body()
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
        headers["X-Trace-Id"] = self._trace_id_value
        if self._consumer_id and "x-consumer-nf-id" not in {
            k.lower() for k in headers
        }:
            headers["X-Consumer-Nf-Id"] = self._consumer_id
        conn_cls = (
            http.client.HTTPSConnection
            if parts.scheme == "https"
            else http.client.HTTPConnection
        )
        conn_kwargs = {}
        if parts.scheme == "https":
            conn_kwargs["context"] = self.upstream_tls_context
        conn = conn_cls(
            parts.hostname, parts.port or (443 if parts.scheme == "https" else 80),
            timeout=self.upstream_timeout,
            **conn_kwargs,
        )
        try:
            conn.request(self.command, self.path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
        except (OSError, http.client.HTTPException) as exc:
            log.warning(
                "upstream %s (%s) failed trace=%s: %s",
                base, label, self._trace_id_value, exc,
            )
            self.metrics.inc_request(label, 502)
            self.metrics.inc_upstream_error(label)
            self._record_outcome(instance_id, False)
            self._send_json(502, {
                "title": "upstream unreachable",
                "status": 502,
                "detail": f"{label}: {exc}",
            })
            return
        finally:
            conn.close()
        self.metrics.inc_request(label, resp.status)
        self._record_outcome(instance_id, resp.status < 500)
        log.info(
            "%s %s -> %s [%s] -> %d trace=%s consumer=%s",
            self.command, self.path, base, label, resp.status,
            self._trace_id_value, self._consumer_id,
        )
        self.send_response(resp.status)
        for key, value in resp.getheaders():
            if key.lower() not in HOP_BY_HOP:
                self.send_header(key, value)
        self.send_header("X-SCP5G-Route", label)
        self.send_header("X-Trace-Id", self._trace_id_value)
        if instance_id:
            self.send_header("3gpp-Sbi-Binding", instance_id)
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
    metrics=None,
    oauth2_validator=None,
    tenant_base_urls=None,
    discovery_first=None,
    tls_context=None,
    upstream_tls_context=None,
):
    handler = type("BoundSCP5GHandler", (SCP5GHandler,), {
        "routes": routes if routes is not None else load_routes(),
        "nf_targets": nf_targets if nf_targets is not None else load_nf_targets(),
        "nrf_client": nrf_client,
        "nf_base_urls": nf_base_urls if nf_base_urls is not None else load_nf_base_urls(),
        "prefix_to_nf_type": prefix_to_nf_type
        if prefix_to_nf_type is not None
        else dict(DEFAULT_PREFIX_TO_NF_TYPE),
        "metrics": metrics if metrics is not None else SCPMetrics(),
        "oauth2_validator": oauth2_validator,
        "tenant_base_urls": (
            tenant_base_urls if tenant_base_urls is not None
            else load_tenant_base_urls()
        ),
        "discovery_first": (
            discovery_first if discovery_first is not None
            else load_discovery_first()
        ),
        "upstream_tls_context": upstream_tls_context,
        "started_at": time.time(),
    })
    server = ThreadingHTTPServer((host, port), handler)
    if tls_context is not None:
        server.socket = tls_context.wrap_socket(
            server.socket, server_side=True
        )
    return server


def main() -> None:
    host = os.getenv("SCP5G_HOST", "0.0.0.0")
    port = int(os.getenv("SCP5G_PORT", "8080"))
    nrf_addr = os.getenv("SCP5G_NRF_ADDR", "s3c-nrf")
    nrf_port = int(os.getenv("SCP5G_NRF_PORT", "8000"))
    nrf_client = NRFClient(
        f"http://{nrf_addr}:{nrf_port}",
        failure_threshold=int(os.getenv("SCP5G_FAILURE_THRESHOLD", "3")),
        eject_seconds=float(os.getenv("SCP5G_EJECT_SECONDS", "30")),
    )
    oauth2_validator = load_oauth2_validator()
    tls_context = load_tls_context()
    upstream_tls_context = load_upstream_tls_context()
    server = make_server(
        host, port, nrf_client=nrf_client, oauth2_validator=oauth2_validator,
        tls_context=tls_context, upstream_tls_context=upstream_tls_context,
    )
    log.info(
        "SCP5G listening on %s:%d nrf=%s oauth2=%s tls=%s routes=%s tenants=%s discovery_first=%s",
        host, port, nrf_client.base_url,
        "enabled" if oauth2_validator is not None else "disabled",
        (
            "mtls" if tls_context is not None
            and tls_context.verify_mode == ssl.CERT_REQUIRED
            else "enabled" if tls_context is not None else "disabled"
        ),
        sorted(server.RequestHandlerClass.routes),
        sorted(server.RequestHandlerClass.tenant_base_urls),
        sorted(server.RequestHandlerClass.discovery_first),
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
