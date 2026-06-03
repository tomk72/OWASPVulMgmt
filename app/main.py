"""FastAPI-App – Phase 0.

Enthält den Healthcheck und einen ``POST /scans``-Endpoint, der in Phase 0
ausschließlich das Authorization-Gate demonstriert (kein echter Scan-Start).
Die Scan-Orchestrierung folgt in Phase 1.
"""

from __future__ import annotations

from fastapi import FastAPI, HTTPException, status
from pydantic import BaseModel, Field

from app.config import get_settings
from app.logging_conf import configure_logging, get_logger
from app.security.authorization import AuthorizationError, AuthorizationGate

settings = get_settings()
configure_logging(level=settings.log_level, json_logs=settings.log_json)
log = get_logger(__name__)

app = FastAPI(
    title="OSS Web-App Vulnerability Scanning & Reporting Stack",
    description="Lab-only Orchestrierung von Scan-Engines mit Allowlist-Gate.",
    version="0.1.0-phase0",
)


def get_gate() -> AuthorizationGate:
    return AuthorizationGate.from_file(settings.allowlist_path)


# --- Schemas ----------------------------------------------------------------


class ScanRequest(BaseModel):
    target_url: str = Field(..., examples=["http://juice-shop:3000"])
    profile: str = Field(default="baseline", examples=["baseline", "full"])


class HealthResponse(BaseModel):
    status: str
    app: str
    version: str


# --- Endpoints --------------------------------------------------------------


@app.get("/health", response_model=HealthResponse, tags=["system"])
def health() -> HealthResponse:
    return HealthResponse(status="ok", app=settings.app_name, version=app.version)


@app.post("/scans", tags=["scans"], status_code=status.HTTP_202_ACCEPTED)
def create_scan(req: ScanRequest) -> dict:
    """Phase 0: prüft das Ziel gegen die Allowlist (Authorization-Gate).

    Bei Freigabe wird (noch) kein Scan gestartet, sondern die Autorisierung
    bestätigt. Die eigentliche Orchestrierung kommt in Phase 1.
    """
    gate = get_gate()
    try:
        result = gate.authorize(req.target_url)
    except AuthorizationError as exc:
        log.warning(
            "scan_rejected", target=req.target_url, reason=str(exc)
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Ziel nicht autorisiert: {exc}",
        ) from exc

    log.info(
        "scan_authorized",
        target=result.target_url,
        hostname=result.hostname,
        resolved_ips=list(result.resolved_ips),
        matched_rule=result.matched_rule,
        profile=req.profile,
    )
    return {
        "status": "authorized",
        "detail": "Ziel ist autorisiert. Scan-Orchestrierung folgt in Phase 1.",
        "target_url": result.target_url,
        "hostname": result.hostname,
        "resolved_ips": list(result.resolved_ips),
        "matched_rule": result.matched_rule,
        "profile": req.profile,
    }
