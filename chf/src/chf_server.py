"""s3c-CHF — Converged Charging Function (Nchf_ConvergedCharging, TS 32.290/32.291/32.298/32.251).

Serves /nchf-convergedcharging/v3 on the SBI:
  POST /chargingdata              -> Create (INITIAL)
  POST /chargingdata/{ref}/update -> Update (UPDATE)
  POST /chargingdata/{ref}/release-> Release (TERMINATE)
  POST /notify                    -> Charging Notify callback trigger

Modelled on Omnicore OmniCHF:
  * one in-memory session per PDU session, keyed by chargingDataRef (UUID)
  * Create allocates a chargingDataRef, grants initial quota (bypass: fixed grant)
  * Update accumulates usage, increments sequence number, grants quota
  * Release reports final usage, generates a CDR, stops the session
  * CGRateS bypass mode returns a fixed default grant (safe to run without CGRateS)
  * Charging Notify (REAUTHORIZATION / ABORT_CHARGING) toward notifyUri
  * NRF registration + heartbeat, Per-DNN rating groups, per-instance node_id

Run:  python chf_server.py   (SMF reaches it via SBI; compose publishes core-net only)
"""

import ipaddress
import json
import logging
import os
import signal
import threading
import time
import uuid
import asyncio
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import requests
import yaml

try:
    from ocs_client import OCSClient
    from ocs_client import CreditControlSession
except ImportError:
    try:
        from ocs.src.ocs_client import OCSClient
        from ocs.src.ocs_client import CreditControlSession
    except ImportError:
        OCSClient = None
        CreditControlSession = None

ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = os.environ.get("CHF_CONFIG", str(ROOT / "config" / "chf.yaml"))

log = logging.getLogger("chf")


def _env_truthy(value: Optional[str]) -> bool:
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _load_config() -> Dict[str, Any]:
    with open(CONFIG_PATH, "r") as f:
        cfg = yaml.safe_load(f) or {}
    chf_cfg = cfg.get("chf", cfg)
    return {
        "host": chf_cfg.get("host", "0.0.0.0"),
        "port": int(chf_cfg.get("port", 8080)),
        "nrf_endpoint": chf_cfg.get("nrf", {}).get("endpoint", "http://s3c-nrf:8000"),
        "nrf_interval": int(chf_cfg.get("nrf", {}).get("registration_interval", 30)),
        "mcc": chf_cfg.get("mcc", "001"),
        "mnc": chf_cfg.get("mnc", "010"),
        "cgrates_enabled": _env_truthy(chf_cfg.get("cgrates_enabled", "false")),
        "cgrates_url": chf_cfg.get("cgrates_url", "http://localhost:2080/jsonrpc"),
        "cgrates_tenant": chf_cfg.get("cgrates_tenant", "cgrates.org"),
        "cgrates_timeout": int(chf_cfg.get("cgrates_timeout", 5000)),
        "bypass_grant": int(chf_cfg.get("bypass_grant", 86400)),
        "quota_threshold_pct": int(chf_cfg.get("quota_threshold_pct", 50)),
        "time_limit_sec": int(chf_cfg.get("time_limit_sec", 3600)),
        "rating_groups": chf_cfg.get("rating_groups", {}) or {},
        "default_rating_group": int(chf_cfg.get("default_rating_group", 1)),
        "node_id": int(chf_cfg.get("node_id", 1)) & 0xFF,
        "offline_charging_enabled": _env_truthy(chf_cfg.get("offline_charging_enabled", "false")),
        "cdr_output_dir": chf_cfg.get("cdr_output_dir", "/var/log/s3c-chf/cdr"),
        "log_level": chf_cfg.get("log_level", "INFO"),
        # OCS / Gy credit control (TS 32.299, RFC 4006, Diameter 3869).
        "ocs_enabled": _env_truthy(chf_cfg.get("ocs_enabled", "false")),
        "ocs_host": chf_cfg.get("ocs_host", "ocs"),
        "ocs_port": int(chf_cfg.get("ocs_port", 3869)),
        "ocs_timeout": int(chf_cfg.get("ocs_timeout", 5000)),
    }


CONFIG = _load_config()
logging.basicConfig(level=getattr(logging, CONFIG["log_level"], logging.INFO))


# ---------------------------------------------------------------------------
# in-memory charging session state
# ---------------------------------------------------------------------------
class ChargingSession:
    """Per-PDU-session charging state (in-memory; owner of its chargingDataRef)."""

    def __init__(self, charging_data_ref: str, req: Dict[str, Any]):
        self.charging_data_ref = charging_data_ref
        self.supi: str = req.get("subscriberIdentifier") or req.get("nfConsumerIdentification", {}).get("supi", "unknown")
        self.dnn: str = self._extract_dnn(req)
        self.pdu_session_id: int = self._extract_pdu_session_id(req)
        self.snssai: Dict[str, Any] = self._extract_snssai(req)
        self.rating_group: int = self._resolve_rating_group()
        self.notify_uri: Optional[str] = req.get("notifyUri")
        self.request_type: str = req.get("requestType", "INITIAL_REQUEST")
        self.created_at: str = datetime.now(timezone.utc).isoformat()

        self.invocation_sequence: int = 0
        self.granted_volume_bytes: int = 0
        self.granted_time_sec: int = 0
        self.accumulated_volume_bytes: int = 0
        self.accumulated_time_sec: int = 0
        self.active: bool = True
        self.cdr_emitted: bool = False
        self.lock = threading.Lock()

    def _extract_dnn(self, req: Dict[str, Any]) -> str:
        pdu = req.get("pDUSessionChargingInformation") or {}
        info = pdu.get("pduSessionInformation") or {}
        return str(info.get("dnnId") or info.get("dnn") or "internet")

    def _extract_pdu_session_id(self, req: Dict[str, Any]) -> int:
        pdu = req.get("pDUSessionChargingInformation") or {}
        info = pdu.get("pduSessionInformation") or {}
        try:
            return int(info.get("pduSessionID", 0))
        except (TypeError, ValueError):
            return 0

    def _extract_snssai(self, req: Dict[str, Any]) -> Dict[str, Any]:
        pdu = req.get("pDUSessionChargingInformation") or {}
        info = pdu.get("pduSessionInformation") or {}
        return info.get("networkSlicingInfo", {}).get("sNSSAI", {})

    def _resolve_rating_group(self) -> int:
        mapping = CONFIG["rating_groups"]
        if self.dnn in mapping:
            try:
                return int(mapping[self.dnn])
            except (TypeError, ValueError):
                pass
        return CONFIG["default_rating_group"]

    def _accumulate(self, multiple_unit_usage: List[Dict[str, Any]]) -> None:
        """Sum usedUnitContainer entries across all usage containers."""
        for usage_container in multiple_unit_usage:
            for container in usage_container.get("usedUnitContainer", []) or []:
                total = container.get("totalVolume", {})
                if total:
                    self.accumulated_volume_bytes += int(total.get("totalVolume", 0))
                ul = container.get("uplinkVolume", {})
                dl = container.get("downlinkVolume", {})
                if ul or dl:
                    self.accumulated_volume_bytes += int(ul.get("uplinkVolume", 0)) + int(dl.get("downlinkVolume", 0))
                tm = container.get("duration", {}) or container.get("time", {})
                if tm:
                    self.accumulated_time_sec += int(tm.get("duration", 0))
                rg = container.get("ratingGroup")
                if rg is not None:
                    try:
                        self.rating_group = int(rg)
                    except (TypeError, ValueError):
                        pass

    def grant_units(self, volume_bytes: int, time_sec: int) -> None:
        self.granted_volume_bytes = volume_bytes
        self.granted_time_sec = time_sec

    def to_dict(self) -> Dict[str, Any]:
        with self.lock:
            return {
                "chargingDataRef": self.charging_data_ref,
                "supi": self.supi,
                "dnn": self.dnn,
                "pduSessionId": self.pdu_session_id,
                "snssai": self.snssai,
                "ratingGroup": self.rating_group,
                "active": self.active,
                "invocationSequence": self.invocation_sequence,
                "grantedVolumeBytes": self.granted_volume_bytes,
                "grantedTimeSec": self.granted_time_sec,
                "accumulatedVolumeBytes": self.accumulated_volume_bytes,
                "accumulatedTimeSec": self.accumulated_time_sec,
                "createdAt": self.created_at,
            }


SESSIONS: Dict[str, ChargingSession] = {}
SESSIONS_LOCK = threading.Lock()

# In-memory CDR store for GUI console billing monitoring (Appendix B).
# CDRs are appended on session release and can be queried by ref/supi/dnn.
CDRS: List[Dict[str, Any]] = []
CDRS_LOCK = threading.Lock()

# Charging ID sequence per TS 32.251 clause 5.2.1.6 (24 bits per node_id)
charging_id_seq = 0
charging_id_lock = threading.Lock()


def next_charging_id() -> int:
    global charging_id_seq
    with charging_id_lock:
        charging_id_seq = (charging_id_seq + 1) & 0xFFFFFF
        return (CONFIG["node_id"] << 24) | charging_id_seq


# ---------------------------------------------------------------------------
# CGRateS client (bypass = fixed grant)
# ---------------------------------------------------------------------------
class CGRateSClient:
    def __init__(self, cfg: Dict[str, Any]):
        self.enabled = cfg["cgrates_enabled"]
        self.url = cfg["cgrates_url"]
        self.tenant = cfg["cgrates_tenant"]
        self.timeout_ms = cfg["cgrates_timeout"]

    def health(self) -> Dict[str, Any]:
        if not self.enabled:
            return {"reachable": False, "cgrates_url": self.url, "mode": "disabled"}
        try:
            payload = {
                "method": "SessionSv1.GetActiveSessions",
                "params": {"Tenant": self.tenant, "Limit": 1},
                "id": "chf-health",
            }
            requests.post(self.url, json=payload, timeout=min(self.timeout_ms / 1000.0, 3.0))
            return {"reachable": True, "cgrates_url": self.url, "mode": "enabled"}
        except Exception as exc:
            log.warning("CGRateS health check failed: %s", exc)
            return {"reachable": False, "cgrates_url": self.url, "mode": "enabled"}

    def initiate(self, ref: str, supi: str, dnn: str, rating_group: int) -> int:
        if not self.enabled:
            return CONFIG["bypass_grant"]
        try:
            payload = {
                "method": "SessionSv1.InitiateSession",
                "params": {
                    "Tenant": self.tenant,
                    "ID": ref,
                    "Account": supi,
                    "Destination": dnn,
                    "Usage": 0,
                    "RatingGroup": rating_group,
                },
                "id": ref,
            }
            resp = requests.post(self.url, json=payload, timeout=self.timeout_ms / 1000.0)
            resp.raise_for_status()
            data = resp.json()
            return int(data.get("result", {}).get("MaxUsage", CONFIG["bypass_grant"]))
        except Exception as exc:
            log.warning("CGRateS InitiateSession failed for %s: %s; falling back to bypass grant", ref, exc)
            return CONFIG["bypass_grant"]

    def update(self, ref: str, usage_bytes: int) -> int:
        if not self.enabled:
            return CONFIG["bypass_grant"]
        try:
            payload = {
                "method": "SessionSv1.UpdateSession",
                "params": {"Tenant": self.tenant, "ID": ref, "Usage": usage_bytes},
                "id": ref,
            }
            resp = requests.post(self.url, json=payload, timeout=self.timeout_ms / 1000.0)
            resp.raise_for_status()
            data = resp.json()
            return int(data.get("result", {}).get("MaxUsage", CONFIG["bypass_grant"]))
        except Exception as exc:
            log.warning("CGRateS UpdateSession failed for %s: %s; returning current grant", ref, exc)
            return CONFIG["bypass_grant"]

    def terminate(self, ref: str) -> bool:
        if not self.enabled:
            return True
        try:
            payload = {
                "method": "SessionSv1.TerminateSession",
                "params": {"Tenant": self.tenant, "ID": ref},
                "id": ref,
            }
            resp = requests.post(self.url, json=payload, timeout=self.timeout_ms / 1000.0)
            return resp.status_code < 400
        except Exception as exc:
            log.warning("CGRateS TerminateSession failed for %s: %s", ref, exc)
            return False

    def balance(self, account: str) -> Optional[int]:
        """Query remaining balance for a subscriber account.

        Uses SessionSv1.GetActiveSessions to find the session for
        ``account`` and returns its MaxUsage (remaining credit) or None
        if not found / CGRateS unavailable.
        """
        if not self.enabled:
            return None
        try:
            payload = {
                "method": "SessionSv1.GetActiveSessions",
                "params": {"Tenant": self.tenant, "Limit": 1000},
                "id": "chf-balance",
            }
            resp = requests.post(self.url, json=payload, timeout=self.timeout_ms / 1000.0)
            resp.raise_for_status()
            data = resp.json()
            sessions = data.get("result", {}).get("Sessions", [])
            for s in sessions:
                if s.get("Account") == account:
                    return int(s.get("MaxUsage", 0))
            return None
        except Exception as exc:
            log.warning("CGRateS balance query failed for %s: %s", account, exc)
            return None


CG = CGRateSClient(CONFIG)

# ---------------------------------------------------------------------------
# OCS / Gy credit control client (TS 32.299, RFC 4006, Diameter 3869).
# Bridges async OCSClient to CHF's synchronous HTTP handler via asyncio.run().
# ---------------------------------------------------------------------------
_ocs_client: Optional[OCSClient] = None
_ocs_loop: Optional[asyncio.AbstractEventLoop] = None


def _get_ocs_client() -> Optional[OCSClient]:
    """Lazy-initialize a single OCS client for Gy credit control."""
    global _ocs_client, _ocs_loop
    if not CONFIG["ocs_enabled"] or OCSClient is None:
        return None
    if _ocs_client is None:
        _ocs_client = OCSClient(CONFIG["ocs_host"], CONFIG["ocs_port"])
        _ocs_loop = asyncio.new_event_loop()
    return _ocs_client


def _ocs_credit_control(session_id: str, cc_request_type: int,
                        requested_units: Optional[Dict] = None,
                        service_identifier: Optional[str] = None,
                        rating_group: Optional[int] = None) -> Optional[Dict]:
    """Send CCR-I/U/T to OCS via Gy and return the answer.

    Runs the async OCSClient in a dedicated event loop so CHF's sync
    HTTP handler can use it. Returns None on any failure (caller decides
    fail-open or fail-closed based on OCS_FAILURE_HANDLING).
    """
    client = _get_ocs_client()
    if client is None or _ocs_loop is None:
        return None
    try:
        # OCSClient tracks sessions by ID; CHF's chargingDataRef is the
        # session ID. Auto-create if absent so send_ccr can look it up.
        if session_id not in client.sessions:
            if CreditControlSession is not None:
                client.sessions[session_id] = CreditControlSession(
                    session_id, "unknown", "unknown"
                )
        coro = client.send_ccr(
            session_id, cc_request_type, requested_units,
            service_identifier, rating_group,
        )
        return _ocs_loop.run_until_complete(
            asyncio.wait_for(coro, timeout=CONFIG["ocs_timeout"] / 1000.0)
        )
    except Exception as exc:
        log.warning("OCS Gy credit control failed: %s", exc)
        return None


# ---------------------------------------------------------------------------
# CDR builder (offline charging, TS 32.251/32.298)
# ---------------------------------------------------------------------------
def emit_cdr(session: ChargingSession, success: bool, cause: str = "") -> None:
    cdr = {
        "chargingDataRef": session.charging_data_ref,
        "supi": session.supi,
        "dnn": session.dnn,
        "pduSessionId": session.pdu_session_id,
        "ratingGroup": session.rating_group,
        "chargingId": session.charging_data_ref[-8:],  # short reference for lab CDR
        "startTime": session.created_at,
        "endTime": datetime.now(timezone.utc).isoformat(),
        "durationSec": session.accumulated_time_sec,
        "totalVolumeBytes": session.accumulated_volume_bytes,
        "grantedVolumeBytes": session.granted_volume_bytes,
        "grantedTimeSec": session.granted_time_sec,
        "success": success,
        "cause": cause,
    }
    log.info("CDR %s %s %s vol=%d time=%d success=%s",
             session.charging_data_ref, session.supi, session.dnn,
             session.accumulated_volume_bytes, session.accumulated_time_sec, success)
    if CONFIG["offline_charging_enabled"]:
        try:
            out_dir = Path(CONFIG["cdr_output_dir"])
            out_dir.mkdir(parents=True, exist_ok=True)
            day = datetime.now(timezone.utc).strftime("%Y%m%d")
            path = out_dir / f"cdr_{day}.jsonl"
            with path.open("a") as f:
                f.write(json.dumps(cdr) + "\n")
        except Exception as exc:
            log.warning("Failed to write offline CDR file: %s", exc)
    with CDRS_LOCK:
        CDRS.append(cdr)
        # Keep only the last 10000 CDRs in memory
        if len(CDRS) > 10000:
            del CDRS[:-10000]


# ---------------------------------------------------------------------------
# quota triggers (TS 32.291)
# ---------------------------------------------------------------------------
def build_triggers(granted_volume: int) -> List[Dict[str, Any]]:
    threshold_bytes = int(granted_volume * CONFIG["quota_threshold_pct"] / 100.0) if granted_volume else 0
    return [
        {
            "triggerType": "QUOTA_THRESHOLD",
            "triggerValue": threshold_bytes,
            "reportMode": "IMMEDIATE_REPORT",
        },
        {
            "triggerType": "TIME_LIMIT",
            "triggerValue": CONFIG["time_limit_sec"],
            "reportMode": "DEFERRED_REPORT",
        },
    ]


# ---------------------------------------------------------------------------
# NRF registration / heartbeat
# ---------------------------------------------------------------------------
nrf_stop = threading.Event()


def nrf_heartbeat_loop() -> None:
    profile = {
        "nfInstanceId": f"s3c-chf-{uuid.uuid4().hex[:12]}",
        "nfType": "CHF",
        "nfStatus": "REGISTERED",
        "plmnId": {"mcc": CONFIG["mcc"], "mnc": CONFIG["mnc"]},
        "nfServices": [{
            "serviceInstanceId": f"chf-{uuid.uuid4().hex[:8]}",
            "serviceName": "nchf-convergedcharging",
            "versions": [{"apiVersion": "v3", "apiVersionInUri": "v3"}],
            "scheme": "http",
            "nfServiceStatus": "REGISTERED",
            "apiPrefix": f"http://s3c-chf:{CONFIG['port']}/nchf-convergedcharging",
            "capacity": 100,
        }],
        "heartbeatInfo": {"heartbeatInterval": CONFIG["nrf_interval"]},
    }
    while not nrf_stop.is_set():
        nrf_stop.wait(CONFIG["nrf_interval"])
        if nrf_stop.is_set():
            break
        try:
            resp = requests.post(f"{CONFIG['nrf_endpoint']}/nnrf-nfm/v1/nf-instances/{profile['nfInstanceId']}",
                                 json=profile, timeout=5)
            if resp.status_code in (200, 201, 204):
                log.debug("NRF heartbeat OK (%s)", resp.status_code)
            else:
                log.warning("NRF heartbeat returned HTTP %s", resp.status_code)
        except Exception as exc:
            log.warning("NRF heartbeat failed: %s", exc)


# ---------------------------------------------------------------------------
# HTTP request handler
# ---------------------------------------------------------------------------
class CHFHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def _send_json(self, code: int, body: Dict[str, Any], headers: Optional[Dict[str, str]] = None) -> None:
        data = json.dumps(body).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def _read_body(self) -> Dict[str, Any]:
        length = int(self.headers.get("Content-Length", 0))
        if length:
            try:
                return json.loads(self.rfile.read(length).decode("utf-8"))
            except Exception:
                return {}
        return {}

    def log_message(self, fmt, *args):  # noqa: D401
        log.info("%s - %s", self.address_string(), fmt % args)

    def do_POST(self) -> None:
        path = self.path.rstrip("/")
        body = self._read_body()

        if path == "/nchf-convergedcharging/v3/chargingdata":
            self._create_session(body)
            return
        if path == "/nchf-convergedcharging/v3/notify":
            self._notify(body)
            return
        if path == "/abort":
            self._abort_session(body)
            return

        # /chargingdata/{ref}/update or /release
        parts = path.split("/")
        # expect: .../nchf-convergedcharging/v3/chargingdata/{ref}/update|release
        if len(parts) == 6 and parts[1] == "nchf-convergedcharging" and parts[2] == "v3" \
                and parts[3] == "chargingdata" and parts[5] in ("update", "release"):
            ref = parts[4]
            if parts[5] == "update":
                self._update_session(ref, body)
            else:
                self._release_session(ref, body)
            return

        self._send_json(404, {"cause": "NOT_FOUND", "path": self.path})

    # ---- create (INITIAL) --------------------------------------------------
    def _create_session(self, body: Dict[str, Any]) -> None:
        mandatory = ["nfConsumerIdentification", "invocationTimeStamp", "invocationSequenceNumber"]
        missing = [k for k in mandatory if k not in body]
        if missing:
            self._send_json(400, {"cause": "MANDATORY_IE_MISSING", "missing": missing})
            return

        charging_data_ref = f"ch-{uuid.uuid4().hex[:16]}"
        session = ChargingSession(charging_data_ref, body)

        # PCF-provisioned ratingGroup overrides the DNN-based default.
        # This is how "PCF creates policy for an APN -> CHF bills that APN's
        # traffic" works: PCF provisions a charging profile with a ratingGroup
        # per DNN, SMF passes it here, and CHF uses it for CGRateS and CDR.
        rg_override = body.get("ratingGroup")
        if rg_override is not None:
            try:
                session.rating_group = int(rg_override)
            except (TypeError, ValueError):
                pass

        # OCS / Gy credit control: verify credit before granting quota.
        # CCR-I (Initial) asks OCS to authorize the session. If OCS returns
        # credit limit reached (4012), reject the session. OCS granted units
        # take precedence over CGRateS/bypass grant.
        ocs_result = _ocs_credit_control(
            charging_data_ref, 1,  # CCR_TYPE_INITIAL
            requested_units=None,
            service_identifier=session.dnn,
            rating_group=session.rating_group,
        )
        if ocs_result and ocs_result.get("result_code") == 4012:
            # Credit limit reached — reject the session
            self._send_json(403, {
                "cause": "CREDIT_LIMIT_REACHED",
                "chargingDataRef": charging_data_ref,
                "ratingGroup": session.rating_group,
            })
            return
        ocs_granted = ocs_result.get("granted_units") if ocs_result else None

        quota = CG.initiate(charging_data_ref, session.supi, session.dnn, session.rating_group)
        # Use OCS granted units if available, otherwise CGRateS/bypass grant
        if ocs_granted is not None:
            quota = ocs_granted

        # Per-subscriber balance enforcement (CGRateS production mode).
        # Cap the granted quota at the remaining balance so a subscriber
        # can never be granted more credit than they have available.
        if CONFIG["cgrates_enabled"]:
            remaining = CG.balance(session.supi)
            if remaining is None:
                # No balance record found — treat as zero balance
                remaining = 0
            if remaining <= 0:
                self._send_json(403, {
                    "cause": "CREDIT_LIMIT_REACHED",
                    "chargingDataRef": charging_data_ref,
                    "ratingGroup": session.rating_group,
                    "reason": "insufficient_balance",
                })
                return
            quota = min(quota, remaining)

        session.grant_units(quota, CONFIG["time_limit_sec"])
        session.invocation_sequence = 1

        with SESSIONS_LOCK:
            SESSIONS[charging_data_ref] = session

        resp = {
            "invocationSequenceNumber": session.invocation_sequence,
            "invocationTimeStamp": datetime.now(timezone.utc).isoformat(),
            "chargingDataRef": charging_data_ref,
            "multipleUnitInformation": [{
                "resultCode": "SUCCESS",
                "grantedUnit": {
                    "totalVolume": quota,
                    "time": CONFIG["time_limit_sec"],
                },
                "ratingGroup": session.rating_group,
            }],
            "triggers": build_triggers(quota),
        }
        self._send_json(201, resp, {"Location": f"/nchf-convergedcharging/v3/chargingdata/{charging_data_ref}"})
        log.info("Create session %s supi=%s dnn=%s rg=%d grant=%d",
                 charging_data_ref, session.supi, session.dnn, session.rating_group, quota)

    # ---- update ------------------------------------------------------------
    def _update_session(self, ref: str, body: Dict[str, Any]) -> None:
        mandatory = ["nfConsumerIdentification", "invocationTimeStamp", "invocationSequenceNumber", "multipleUnitUsage"]
        missing = [k for k in mandatory if k not in body]
        if missing:
            self._send_json(400, {"cause": "MANDATORY_IE_MISSING", "missing": missing})
            return

        with SESSIONS_LOCK:
            session = SESSIONS.get(ref)
        if session is None:
            self._send_json(404, {"cause": "SESSION_NOT_FOUND", "chargingDataRef": ref})
            return

        usage_list = body.get("multipleUnitUsage") or []
        with session.lock:
            session._accumulate(usage_list)
            session.invocation_sequence += 1

        # OCS / Gy credit control: report accumulated usage and request
        # additional quota (CCR-U). If OCS returns credit limit reached,
        # reject further quota.
        ocs_result = _ocs_credit_control(
            ref, 2,  # CCR_TYPE_UPDATE
            requested_units={
                "cc_input_octets": session.accumulated_volume_bytes,
                "cc_output_octets": 0,
                "cc_time": session.accumulated_time_sec,
            },
            service_identifier=session.dnn,
            rating_group=session.rating_group,
        )
        if ocs_result and ocs_result.get("result_code") == 4012:
            # Credit limit reached — reject further quota
            self._send_json(403, {
                "cause": "CREDIT_LIMIT_REACHED",
                "chargingDataRef": ref,
                "ratingGroup": session.rating_group,
            })
            return
        ocs_granted = ocs_result.get("granted_units") if ocs_result else None

        quota = CG.update(ref, session.accumulated_volume_bytes)
        if ocs_granted is not None:
            quota = ocs_granted

        # Per-subscriber balance enforcement (CGRateS production mode).
        if CONFIG["cgrates_enabled"]:
            remaining = CG.balance(session.supi)
            if remaining is None:
                remaining = 0
            if remaining <= 0:
                self._send_json(403, {
                    "cause": "CREDIT_LIMIT_REACHED",
                    "chargingDataRef": ref,
                    "ratingGroup": session.rating_group,
                    "reason": "insufficient_balance",
                })
                return
            quota = min(quota, remaining)

        with session.lock:
            session.grant_units(quota, CONFIG["time_limit_sec"])

        resp = {
            "invocationSequenceNumber": session.invocation_sequence,
            "invocationTimeStamp": datetime.now(timezone.utc).isoformat(),
            "multipleUnitInformation": [{
                "resultCode": "SUCCESS",
                "grantedUnit": {
                    "totalVolume": quota,
                    "time": CONFIG["time_limit_sec"],
                },
                "ratingGroup": session.rating_group,
            }],
            "triggers": build_triggers(quota),
        }
        self._send_json(200, resp)
        log.info("Update session %s seq=%d acc_vol=%d grant=%d",
                 ref, session.invocation_sequence, session.accumulated_volume_bytes, quota)

    # ---- release -----------------------------------------------------------
    def _release_session(self, ref: str, body: Dict[str, Any]) -> None:
        mandatory = ["nfConsumerIdentification", "invocationTimeStamp", "invocationSequenceNumber"]
        missing = [k for k in mandatory if k not in body]
        if missing:
            self._send_json(400, {"cause": "MANDATORY_IE_MISSING", "missing": missing})
            return

        with SESSIONS_LOCK:
            session = SESSIONS.pop(ref, None)
        if session is None:
            self._send_json(404, {"cause": "SESSION_NOT_FOUND", "chargingDataRef": ref})
            return

        usage_list = body.get("multipleUnitUsage") or []
        with session.lock:
            session._accumulate(usage_list)
            session.active = False

        # OCS / Gy credit control: report final usage and terminate
        # the credit-control session (CCR-T).
        _ocs_credit_control(
            ref, 3,  # CCR_TYPE_TERMINATE
            requested_units={
                "cc_input_octets": session.accumulated_volume_bytes,
                "cc_output_octets": 0,
                "cc_time": session.accumulated_time_sec,
            },
            service_identifier=session.dnn,
            rating_group=session.rating_group,
        )

        cgr_ok = CG.terminate(ref)
        emit_cdr(session, success=cgr_ok, cause="" if cgr_ok else "SYSTEM_FAILURE")

        code = 204
        body_out: Dict[str, Any] = {}
        if not cgr_ok:
            code = 500
            body_out = {"cause": "SYSTEM_FAILURE", "title": "Charging Termination Failed"}
        self._send_json(code, body_out)
        log.info("Release session %s supi=%s vol=%d time=%d cgr_ok=%s",
                 ref, session.supi, session.accumulated_volume_bytes,
                 session.accumulated_time_sec, cgr_ok)

    # ---- abort (OAM: manual session termination) ---------------------------
    def _abort_session(self, body: Dict[str, Any]) -> None:
        """Manual abort of a charging session (OAM / console action).

        Body: { chargingDataRef, reason? }
        Sends CCR-T to OCS, terminates CGRateS session, emits CDR,
        and removes the session from memory.
        """
        charging_data_ref = body.get("chargingDataRef")
        if not charging_data_ref:
            self._send_json(400, {"cause": "MISSING_CHARGING_DATA_REF"})
            return

        with SESSIONS_LOCK:
            session = SESSIONS.pop(charging_data_ref, None)
        if session is None:
            self._send_json(404, {"cause": "SESSION_NOT_FOUND", "chargingDataRef": charging_data_ref})
            return

        # Report final usage to OCS and terminate credit-control session.
        _ocs_credit_control(
            charging_data_ref, 3,  # CCR_TYPE_TERMINATE
            requested_units={
                "cc_input_octets": session.accumulated_volume_bytes,
                "cc_output_octets": 0,
                "cc_time": session.accumulated_time_sec,
            },
            service_identifier=session.dnn,
            rating_group=session.rating_group,
        )

        cgr_ok = CG.terminate(charging_data_ref)
        emit_cdr(session, success=cgr_ok, cause="ABORTED" if cgr_ok else "ABORTED_SYSTEM_FAILURE")

        code = 204
        body_out: Dict[str, Any] = {}
        if not cgr_ok:
            code = 500
            body_out = {"cause": "SYSTEM_FAILURE", "title": "Charging Termination Failed"}
        self._send_json(code, body_out)
        log.info("Abort session %s supi=%s vol=%d time=%d cgr_ok=%s",
                 charging_data_ref, session.supi,
                 session.accumulated_volume_bytes,
                 session.accumulated_time_sec, cgr_ok)

    # ---- notify ------------------------------------------------------------
    def _notify(self, body: Dict[str, Any]) -> None:
        notification_type = body.get("notificationType")
        if notification_type not in ("REAUTHORIZATION", "ABORT_CHARGING"):
            self._send_json(400, {"cause": "INVALID_NOTIFICATION_TYPE", "notificationType": notification_type})
            return

        charging_data_ref = body.get("chargingDataRef")
        if not charging_data_ref:
            self._send_json(400, {"cause": "MISSING_CHARGING_DATA_REF"})
            return

        with SESSIONS_LOCK:
            session = SESSIONS.get(charging_data_ref)
        if session is None:
            self._send_json(404, {"cause": "SESSION_NOT_FOUND", "chargingDataRef": charging_data_ref})
            return

        notify_uri = session.notify_uri
        if notify_uri:
            try:
                payload = {
                    "notificationType": notification_type,
                    "chargingDataRef": charging_data_ref,
                    "supi": session.supi,
                }
                requests.post(notify_uri, json=payload, timeout=5)
                log.info("Notify %s sent to %s", notification_type, notify_uri)
            except Exception as exc:
                log.warning("Notify %s to %s failed: %s", notification_type, notify_uri, exc)
        self._send_json(204, {})

    # ---- observability -----------------------------------------------------
    def do_GET(self) -> None:
        from urllib.parse import urlparse, parse_qs
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")
        query = parse_qs(parsed.query)
        if path == "/health":
            self._send_json(200, {
                "status": "ok",
                "service": "s3c-chf",
                "sessions": len(SESSIONS),
                "cgrates": CG.health(),
            })
            return
        if path == "/status":
            self._send_json(200, {
                "service": "s3c-chf",
                "sessions": [s.to_dict() for s in SESSIONS.values()],
                "sessionCount": len(SESSIONS),
                "config": {k: CONFIG[k] for k in ("mcc", "mnc", "node_id", "cgrates_enabled",
                                                   "bypass_grant", "rating_groups", "default_rating_group")},
                "cgrates": CG.health(),
            })
            return
        if path == "/metrics":
            lines = [
                "# HELP s3c_chf_sessions_active Number of active charging sessions",
                "# TYPE s3c_chf_sessions_active gauge",
                f"s3c_chf_sessions_active {len(SESSIONS)}",
                "# HELP s3c_chf_charging_creates_total Charging sessions created",
                "# TYPE s3c_chf_charging_creates_total counter",
                f"s3c_chf_charging_creates_total {len(SESSIONS)}",
                "# HELP s3c_chf_cgrates_reachable CGRateS reachable (1=enabled+ok)",
                f"s3c_chf_cgrates_reachable {1 if CONFIG['cgrates_enabled'] and CG.health()['reachable'] else 0}",
            ]
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.end_headers()
            self.wfile.write("\n".join(lines).encode("utf-8") + b"\n")
            return
        if path == "/cdr":
            # CDR search for GUI console billing monitoring.
            # Query params: ref (chargingDataRef), supi, dnn, limit
            ref = (query.get("ref") or [None])[0]
            supi = (query.get("supi") or [None])[0]
            dnn = (query.get("dnn") or [None])[0]
            try:
                limit = int((query.get("limit") or ["100"])[0])
            except ValueError:
                limit = 100
            with CDRS_LOCK:
                results = list(CDRS)
            if ref:
                results = [c for c in results if c["chargingDataRef"] == ref]
            if supi:
                results = [c for c in results if c["supi"] == supi]
            if dnn:
                results = [c for c in results if c["dnn"] == dnn]
            results = results[-limit:]
            self._send_json(200, {"cdrs": results, "count": len(results), "returned": len(results)})
            return
        if path == "/cdr/session-count":
            with CDRS_LOCK:
                count = len(CDRS)
            self._send_json(200, {"totalCdrCount": count})
            return
        self._send_json(404, {"cause": "NOT_FOUND", "path": self.path})


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------
def main() -> None:
    host = CONFIG["host"]
    port = CONFIG["port"]
    log.info("Starting s3c-CHF on %s:%d (cgrates_enabled=%s node_id=%d bypass_grant=%d)",
             host, port, CONFIG["cgrates_enabled"], CONFIG["node_id"], CONFIG["bypass_grant"])

    # start NRF heartbeat
    hb_thread = threading.Thread(target=nrf_heartbeat_loop, daemon=True)
    hb_thread.start()

    server = ThreadingHTTPServer((host, port), CHFHandler)

    def shutdown(*_) -> None:
        log.info("Shutting down s3c-CHF")
        nrf_stop.set()
        server.shutdown()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    server.serve_forever()


if __name__ == "__main__":
    main()