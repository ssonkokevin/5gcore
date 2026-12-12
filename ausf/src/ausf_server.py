"""Custom AUSF 5G-AKA challenge and confirmation service."""

from __future__ import annotations

import hmac
import logging
import os
import re
import sys
import threading
import time
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Dict, Optional
from urllib.parse import quote

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

for _path in (os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..")), "/app"):
    if _path not in sys.path:
        sys.path.insert(0, _path)
from corelib.http import TransportError, request_json  # noqa: E402
from corelib.milenage import hxres_star, kseaf  # noqa: E402
from corelib.nrf_client import NrfClient, service as nf_service  # noqa: E402

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(name)s %(levelname)s %(message)s",
)
try:
    from corelib.logging_utils import apply_dual_time

    apply_dual_time()
except ImportError:
    pass
logger = logging.getLogger("ausf")

HOST = os.getenv("AUSF_HOST", "0.0.0.0")
PORT = int(os.getenv("AUSF_PORT", "8085"))
PUBLIC_HOST = os.getenv("AUSF_PUBLIC_HOST", "custom-ausf")
NRF_URL = f"http://{os.getenv('NRF_ADDR', 'custom-nrf')}:{os.getenv('NRF_PORT', '8000')}"
UDM_URL = f"http://{os.getenv('UDM_ADDR', 'custom-udm')}:{os.getenv('UDM_PORT', '8080')}"
AUTH_TIMEOUT = float(os.getenv("AUSF_UDM_TIMEOUT", "5"))
AUTH_CONTEXT_TTL_SECONDS = 300
MAX_AUTH_CONTEXTS = 2048
PLMN_MCC = os.getenv("PLMN_MCC", "001")
PLMN_MNC = os.getenv("PLMN_MNC", "010")
if (
    len(PLMN_MCC) != 3
    or not PLMN_MCC.isascii()
    or not PLMN_MCC.isdigit()
    or len(PLMN_MNC) not in (2, 3)
    or not PLMN_MNC.isascii()
    or not PLMN_MNC.isdigit()
):
    raise ValueError("PLMN_MCC must be three digits and PLMN_MNC must be two or three digits")
SERVING_NETWORK_NAME = (
    f"5G:mnc{PLMN_MNC.zfill(3)}.mcc{PLMN_MCC}.3gppnetwork.org"
)
SUPI_RE = re.compile(r"^imsi-[0-9]{6,15}$")

nf = NrfClient(
    base_url=NRF_URL,
    nf_instance_id=os.getenv("AUSF_NF_INSTANCE_ID", f"ausf-{uuid.uuid4()}"),
    nf_type="AUSF",
    nf_services=[nf_service("nausf-auth", "nausf-auth-1", PORT)],
    fqdn=PUBLIC_HOST,
    plmn={"mcc": PLMN_MCC, "mnc": PLMN_MNC},
    heartbeat_seconds=int(os.getenv("NRF_HEARTBEAT_TIMER", "30")),
)


class AuthenticationStartRequest(BaseModel):
    supi_or_suci: str = Field(..., min_length=6, max_length=512)
    serving_network_name: str = Field(..., min_length=1, max_length=255)
    resynchronization_info: Optional[Dict[str, str]] = None


class AuthenticationConfirmationRequest(BaseModel):
    res_star: str = Field(..., min_length=32, max_length=32, pattern=r"^[0-9A-Fa-f]{32}$")


@dataclass
class AuthenticationContext:
    supi: str
    serving_network_name: str
    created_at: float
    state: str = "pending"
    rand: Optional[bytes] = None
    xres_star: Optional[bytes] = None
    kausf: Optional[bytes] = None


_contexts: Dict[str, AuthenticationContext] = {}
_context_lock = threading.Lock()


def _prune_contexts(now: float) -> None:
    for context_id, context in list(_contexts.items()):
        if now - context.created_at > AUTH_CONTEXT_TTL_SECONDS:
            del _contexts[context_id]


def _udm_post(path: str, payload: Dict) -> Dict:
    try:
        status, body = request_json(
            "POST",
            f"{UDM_URL}{path}",
            payload,
            timeout=AUTH_TIMEOUT,
        )
    except TransportError as exc:
        logger.warning("UDM request failed: %s", exc)
        raise HTTPException(status_code=503, detail="UDM unavailable") from exc

    if status < 200 or status >= 300:
        response_status = status if 400 <= status < 600 else 502
        raise HTTPException(
            status_code=response_status,
            detail={"cause": "UDM_AUTHENTICATION_DATA_FAILED", "response": body},
        )
    if not isinstance(body, dict):
        raise HTTPException(status_code=502, detail="UDM returned an invalid response")
    return body


def _resolve_supi(supi_or_suci: str) -> str:
    if SUPI_RE.fullmatch(supi_or_suci):
        return supi_or_suci
    if supi_or_suci.isascii() and supi_or_suci.isdigit() and 6 <= len(supi_or_suci) <= 15:
        return f"imsi-{supi_or_suci}"
    if not supi_or_suci.startswith("suci-"):
        raise HTTPException(status_code=400, detail="SUPI or SUCI is malformed")

    body = _udm_post(
        "/nudm-ueid/v1/deconceal",
        {"suci": supi_or_suci},
    )
    supi = body.get("supi")
    if not isinstance(supi, str) or not SUPI_RE.fullmatch(supi):
        raise HTTPException(status_code=502, detail="UDM returned an invalid SUPI")
    return supi


def _decode_vector(body: Dict) -> tuple[bytes, bytes, bytes, bytes]:
    vectors = body.get("auth_vectors")
    if body.get("auth_type") != "5G_AKA" or not isinstance(vectors, list) or not vectors:
        raise HTTPException(status_code=502, detail="UDM returned no 5G-AKA vector")
    vector = vectors[0]
    if not isinstance(vector, dict):
        raise HTTPException(status_code=502, detail="UDM returned a malformed 5G-AKA vector")
    try:
        rand = bytes.fromhex(vector["rand"])
        xres_star_value = bytes.fromhex(vector["xres_star"])
        autn = bytes.fromhex(vector["autn"])
        kausf_value = bytes.fromhex(vector["kausf"])
    except (KeyError, TypeError, ValueError) as exc:
        raise HTTPException(status_code=502, detail="UDM returned malformed vector fields") from exc
    if (len(rand), len(xres_star_value), len(autn), len(kausf_value)) != (16, 16, 16, 32):
        raise HTTPException(status_code=502, detail="UDM returned invalid 5G-AKA vector lengths")
    return rand, xres_star_value, autn, kausf_value


@asynccontextmanager
async def lifespan(app: FastAPI):
    nf.start()
    try:
        yield
    finally:
        nf.stop()


app = FastAPI(title="Hamiltel AUSF", version="0.1.0", lifespan=lifespan)


@app.get("/health")
def health():
    return {
        "status": "ok" if nf.registered else "degraded",
        "service": "ausf",
        "authentication": "5G-AKA challenge and confirmation",
        "registry": nf.status(),
    }


@app.post("/nausf-auth/v1/ue-authentications")
def start_authentication(req: AuthenticationStartRequest):
    if req.serving_network_name != SERVING_NETWORK_NAME:
        raise HTTPException(status_code=403, detail="serving network is not authorized")
    supi = _resolve_supi(req.supi_or_suci)
    context_id = str(uuid.uuid4())
    context = AuthenticationContext(
        supi=supi,
        serving_network_name=req.serving_network_name,
        created_at=time.time(),
    )

    with _context_lock:
        _prune_contexts(time.time())
        if len(_contexts) >= MAX_AUTH_CONTEXTS:
            raise HTTPException(status_code=503, detail="AUSF authentication capacity reached")
        _contexts[context_id] = context

    payload: Dict = {"serving_network_name": req.serving_network_name}
    if req.resynchronization_info is not None:
        payload["resynchronization_info"] = req.resynchronization_info
    vector_ready = False
    try:
        vector_body = _udm_post(
            f"/nudm-ueau/v1/{quote(supi, safe='')}/security-information/generate-auth-data",
            payload,
        )
        rand, xres_star_value, autn, kausf_value = _decode_vector(vector_body)
        hxres_star_value = hxres_star(rand, xres_star_value)
        vector_ready = True
    finally:
        if not vector_ready:
            with _context_lock:
                _contexts.pop(context_id, None)

    with _context_lock:
        context.rand = rand
        context.xres_star = xres_star_value
        context.kausf = kausf_value
        context.state = "challenge-issued"

    return {
        "auth_context_id": context_id,
        "rand": rand.hex().upper(),
        "autn": autn.hex().upper(),
        "hxres_star": hxres_star_value.hex().upper(),
    }


@app.put("/nausf-auth/v1/ue-authentications/{context_id}/5g-aka-confirmation")
def confirm_authentication(context_id: str, req: AuthenticationConfirmationRequest):
    try:
        received_res_star = bytes.fromhex(req.res_star)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail="RES* must be hexadecimal") from exc

    with _context_lock:
        _prune_contexts(time.time())
        context = _contexts.pop(context_id, None)
    if context is None or context.state != "challenge-issued":
        raise HTTPException(status_code=404, detail="authentication context not found")
    if context.xres_star is None or context.kausf is None:
        raise HTTPException(status_code=500, detail="authentication context is incomplete")

    if not hmac.compare_digest(received_res_star, context.xres_star):
        logger.warning("5G-AKA confirmation failed for an authentication context")
        raise HTTPException(status_code=403, detail="5G-AKA response mismatch")

    return {
        "supi": context.supi,
        "kseaf": kseaf(context.kausf, context.serving_network_name).hex().upper(),
    }


def main() -> None:
    import uvicorn

    uvicorn.run(app, host=HOST, port=PORT, log_level=os.getenv("LOG_LEVEL", "info").lower())


if __name__ == "__main__":
    main()
