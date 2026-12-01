"""Custom AMF - Access and Mobility Management Function.

Scope of this service, stated honestly:

  implemented   NRF registration/heartbeat with NF type AMF
                Namf_Location ProvideLocationInfo proxied to the LMF
                NGAP APER codec and NG Setup over SCTP when supported
                Explicit 501 causes where the procedure needs NAS

  not built     N1/NAS security, N11/N14/N15 signalling, UE context storage,
                and the remaining UE-associated NGAP procedures. A UE cannot
                attach through this process. For attach testing use the
                free5gc profile, or continue implementing the custom AMF.

The value of this service today is the service-based side: GMLC -> AMF ->
LMF discovery and location request forwarding, with failure causes that do not
pretend a position exists.
"""

from __future__ import annotations

import logging
import os
import sys
import threading
import time
import uuid
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

for _p in (os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")), "/app"):
    if _p not in sys.path:
        sys.path.insert(0, _p)
from corelib import wire  # noqa: E402
from corelib.http import TransportError, request_json  # noqa: E402
from corelib.nrf_client import NrfClient, service as nf_service  # noqa: E402
from lib.codecs import ngap as ngap_codec  # noqa: E402


def _env_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in ("1", "true", "yes", "on"):
        return True
    if normalized in ("0", "false", "no", "off"):
        return False
    raise ValueError(f"{name} must be a boolean value")

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(name)s %(levelname)s %(message)s",
)
logger = logging.getLogger("amf")

HOST = os.getenv("AMF_HOST", "0.0.0.0")
PORT = int(os.getenv("AMF_PORT", "8001"))
N2_HOST = os.getenv("AMF_N2_HOST", "0.0.0.0")
N2_PORT = int(os.getenv("AMF_N2_PORT", "38412"))
N2_ENABLED = _env_bool("AMF_N2_ENABLED", True)
NGAP_PPID = 60
PUBLIC_HOST = os.getenv("AMF_PUBLIC_HOST", "amf.core.local")
IPV4 = os.getenv("AMF_IPV4", "")
NRF_URL = f"http://{os.getenv('NRF_ADDR', 'custom-nrf')}:{os.getenv('NRF_PORT', '8000')}"
PLMN = {
    "mcc": os.getenv("PLMN_MCC", "641"),
    "mnc": os.getenv("PLMN_MNC", "020"),
}
AMF_NG_SETUP = ngap_codec.NGSetupConfig(
    plmn=ngap_codec.plmn_identity(PLMN["mcc"], PLMN["mnc"]),
    sst=bytes.fromhex(os.getenv("AMF_SST", "01")),
    sd=bytes.fromhex(os.getenv("AMF_SD", "")) or None,
    name=os.getenv("AMF_NAME", "hamiltel-amf"),
    region_id=int(os.getenv("AMF_REGION_ID", "1")),
    set_id=int(os.getenv("AMF_SET_ID", "1")),
    pointer=int(os.getenv("AMF_POINTER", "0")),
)
LMF_TIMEOUT = float(os.getenv("AMF_LMF_TIMEOUT", "5"))
DISCOVERY_TTL = float(os.getenv("AMF_DISCOVERY_TTL", "10"))

nf = NrfClient(
    base_url=NRF_URL,
    nf_instance_id=os.getenv("AMF_NF_INSTANCE_ID", f"amf-{uuid.uuid4()}"),
    nf_type="AMF",
    nf_services=[
        nf_service("namf-loc", "namf-loc-1", PORT),
        nf_service("namf-comm", "namf-comm-1", PORT),
    ],
    fqdn=PUBLIC_HOST,
    ipv4=IPV4,
    plmn=PLMN,
    heartbeat_seconds=int(os.getenv("NRF_HEARTBEAT_TIMER", "30")),
)

_lmf_cache: Dict[str, Any] = {"url": None, "at": 0.0}
_cache_lock = threading.Lock()
_n2_server: Optional[wire.Server] = None
_n2_unavailable_reason: Optional[str] = None


def handle_n2_pdu(pdu: bytes, connection: wire.Connection) -> Optional[bytes]:
    try:
        response = ngap_codec.handle_ng_setup_request(pdu, AMF_NG_SETUP)
    except ngap_codec.NgapError as exc:
        peer = getattr(connection, "peer", None)
        logger.warning("NGAP PDU from %s was not handled: %s", peer, exc)
        return None
    logger.info("answered NG Setup request from %s", getattr(connection, "peer", None))
    return response


def _start_n2_server() -> tuple[Optional[wire.Server], Optional[str]]:
    if not N2_ENABLED:
        return None, "disabled by AMF_N2_ENABLED"
    if not wire.sctp_available():
        reason = "this host cannot open an SCTP socket"
        logger.warning("custom AMF N2 listener not started: %s", reason)
        return None, reason

    server = wire.Server(
        N2_HOST,
        N2_PORT,
        handle_n2_pdu,
        name="amf-n2",
        carrier=wire.CARRIER_SCTP,
        sctp_ppid=NGAP_PPID,
    )
    server.start()
    return server, None


class LocationQoS(BaseModel):
    hResponseTime: Optional[str] = None
    horizontalAccuracy: Optional[int] = None
    verticalAccuracy: Optional[int] = None
    responseTime: Optional[str] = None


class ProvideLocInfoRequest(BaseModel):
    locationQoS: Optional[LocationQoS] = None
    supportedGADShapes: Optional[List[str]] = None
    ueLcsCapability: Optional[Dict[str, Any]] = None
    lcsServiceType: Optional[int] = None
    lcsClientType: Optional[str] = Field(None, description="emergency, value_added, ...")
    priority: Optional[str] = None


def discover_lmf_url() -> Optional[str]:
    now = time.time()
    with _cache_lock:
        if _lmf_cache["url"] and now - _lmf_cache["at"] < DISCOVERY_TTL:
            return _lmf_cache["url"]

    instances = nf.discover("LMF", ["nlmf-loc"])
    for instance in instances:
        for svc in instance.get("nfServices", []):
            if svc.get("serviceName") != "nlmf-loc":
                continue
            for endpoint in svc.get("ipEndPoints", []):
                host = endpoint.get("ipv4Address") or instance.get("fqdn")
                port = endpoint.get("port")
                if host and port:
                    url = f"http://{host}:{port}"
                    with _cache_lock:
                        _lmf_cache.update({"url": url, "at": now})
                    return url
    return None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _n2_server, _n2_unavailable_reason
    nf.start()
    logger.info("AMF service-based API on %s:%s", HOST, PORT)
    try:
        _n2_server, _n2_unavailable_reason = _start_n2_server()
        yield
    finally:
        if _n2_server is not None:
            _n2_server.stop()
            _n2_server = None
        nf.stop()


app = FastAPI(title="Hamiltel AMF", version="0.1.0", lifespan=lifespan)


@app.get("/health")
def health():
    return {
        "status": "ok" if nf.registered else "degraded",
        "service": "amf",
        "mode": "service-based APIs and NG Setup",
        "n2_ngap": (
            "NG Setup over SCTP"
            if _n2_server is not None
            else "NG Setup APER codec; SCTP not listening"
        ),
        "n2_sctp_listening": _n2_server is not None,
        "n1_nas": "not implemented",
        "ue_attach": False,
        "plmn": PLMN,
        "registry": nf.status(),
    }


@app.get("/n2/status")
def n2_status():
    body = {
        "transport": "sctp",
        "enabled": N2_ENABLED,
        "listening": _n2_server is not None,
        "host": N2_HOST,
        "port": N2_PORT,
        "ppid": NGAP_PPID,
        "ngap_codec": "APER",
        "procedure": "NG Setup request validation and response/failure encoding",
        "reason": _n2_unavailable_reason,
    }
    if _n2_server is not None:
        body.update(_n2_server.stats())
    return body


@app.post("/namf-loc/v1/{supi}/provide-loc-info")
def provide_loc_info(supi: str, req: ProvideLocInfoRequest):
    """TS 29.518 §5.2.2.2: the AMF asks the LMF and relays the answer."""
    lmf_url = discover_lmf_url()
    if not lmf_url:
        raise HTTPException(
            status_code=503,
            detail={"cause": "LMF_NOT_REGISTERED", "detail": "no LMF instance with nlmf-loc in the NRF"},
        )

    payload = {"supi": supi, "source": "amf", **req.model_dump(exclude_none=True)}
    try:
        status, body = request_json(
            "POST", f"{lmf_url}/nlmf-loc/v1/determine-location", payload, timeout=LMF_TIMEOUT
        )
    except TransportError as exc:
        logger.warning("LMF %s unreachable: %s", lmf_url, exc)
        raise HTTPException(
            status_code=504,
            detail={"cause": "LMF_UNREACHABLE", "detail": str(exc)},
        ) from exc

    if status == 200:
        return {"supi": supi, "locationInfo": body}
    raise HTTPException(
        status_code=status if status >= 400 else 502,
        detail={"cause": "LMF_ERROR", "lmf_status": status, "lmf_body": body},
    )


@app.post("/namf-loc/v1/{supi}/event-notify")
def event_notify(supi: str, body: Dict[str, Any]):
    raise HTTPException(
        status_code=501,
        detail={
            "cause": "DEFERRED_LOCATION_NOT_IMPLEMENTED",
            "detail": "periodic and event-triggered location need NGAP/NAS event reporting",
            "supi": supi,
        },
    )


@app.post("/namf-loc/v1/{supi}/cancel-pos-info")
def cancel_pos_info(supi: str, body: Optional[Dict[str, Any]] = None):
    raise HTTPException(
        status_code=501,
        detail={"cause": "DEFERRED_LOCATION_NOT_IMPLEMENTED", "supi": supi},
    )


@app.post("/namf-comm/v1/ue-contexts/{supi}/n1-n2-messages")
def n1_n2_messages(supi: str, body: Dict[str, Any]):
    raise HTTPException(
        status_code=501,
        detail={"cause": "NAS_NOT_IMPLEMENTED", "detail": "N1/N2 message transfer requires NAS and NGAP", "supi": supi},
    )


def main() -> None:
    import uvicorn

    uvicorn.run(app, host=HOST, port=PORT, log_level=os.getenv("LOG_LEVEL", "info").lower())


if __name__ == "__main__":
    main()
