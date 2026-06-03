"""FastAPI-App (Phase 1–4).

Endpoints:
  GET  /health                      Healthcheck
  GET  /targets                     Allowlist (für UI)
  POST /scans                       Scan anlegen (Gate-geprüft) + enqueuen
  GET  /scans                       Scans auflisten
  GET  /scans/{id}                  Status
  GET  /scans/{id}/findings         Findings
  GET  /scans/{id}/assets           Assets
  POST /scans/{id}/report           Report generieren (enqueuen)
  GET  /scans/{id}/report           Report als Markdown
  GET  /scans/{id}/report.pdf       Report als PDF-Download
"""

from __future__ import annotations

from contextlib import asynccontextmanager

import yaml
from fastapi import FastAPI, HTTPException, status
from fastapi.responses import FileResponse, PlainTextResponse
from pydantic import BaseModel, Field

from app.config import get_settings
from app.db import repository as repo
from app.db.base import init_db, session_scope
from app.logging_conf import configure_logging, get_logger
from app.security.authorization import AuthorizationError, AuthorizationGate

settings = get_settings()
configure_logging(level=settings.log_level, json_logs=settings.log_json)
log = get_logger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    log.info("api_startup", engine_mode=settings.engine_mode)
    yield


app = FastAPI(
    title="OSS Web-App Vulnerability Scanning & Reporting Stack",
    description="Lab-only Orchestrierung von Scan-Engines mit Allowlist-Gate.",
    version="1.0.0",
    lifespan=lifespan,
)


def get_gate() -> AuthorizationGate:
    return AuthorizationGate.from_file(settings.allowlist_path)


# Maximal plausible Scan-Dauer; danach gilt ein 'running'-Scan als hängend.
def _max_scan_seconds() -> int:
    return settings.zap_timeout + settings.nuclei_timeout + 600


# --- Schemas ----------------------------------------------------------------


class ScanRequest(BaseModel):
    target_url: str = Field(..., examples=["http://juice-shop:3000"])
    profile: str = Field(default="baseline", examples=["baseline", "full"])


# --- Endpoints --------------------------------------------------------------


@app.get("/health", tags=["system"])
def health() -> dict:
    return {"status": "ok", "app": settings.app_name, "version": app.version,
            "engine_mode": settings.engine_mode}


@app.get("/targets", tags=["system"])
def targets() -> dict:
    try:
        with open(settings.allowlist_path, encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}
    except FileNotFoundError:
        data = {}
    return {
        "hosts": data.get("hosts", []),
        "cidrs": data.get("cidrs", []),
        "private_only": data.get("private_only", True),
    }


@app.post("/scans", tags=["scans"], status_code=status.HTTP_202_ACCEPTED)
def create_scan(req: ScanRequest) -> dict:
    gate = get_gate()
    try:
        result = gate.authorize(req.target_url)
    except AuthorizationError as exc:
        log.warning("scan_rejected", target=req.target_url, reason=str(exc))
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail=f"Ziel nicht autorisiert: {exc}") from exc

    with session_scope() as session:
        scan = repo.create_scan(session, req.target_url, req.profile)
        scan_id = scan.id

    # Asynchron enqueuen (im Eager-Mode synchron ausgeführt).
    from app.workers.tasks import run_scan_task

    run_scan_task.delay(scan_id)

    log.info("scan_created", scan_id=scan_id, target=result.target_url,
             matched_rule=result.matched_rule)
    return {"id": scan_id, "status": "queued", "target_url": result.target_url,
            "matched_rule": result.matched_rule}


@app.get("/scans", tags=["scans"])
def list_scans() -> list[dict]:
    with session_scope() as session:
        repo.reap_stale_running(session, _max_scan_seconds())
        return [
            {"id": s.id, "target_url": s.target_url, "profile": s.profile,
             "status": s.status, "engines": s.engines,
             "created_at": s.created_at.isoformat() if s.created_at else None}
            for s in repo.list_scans(session)
        ]


@app.get("/scans/{scan_id}", tags=["scans"])
def get_scan(scan_id: str) -> dict:
    with session_scope() as session:
        repo.reap_stale_running(session, _max_scan_seconds())
        scan = repo.get_scan(session, scan_id)
        if scan is None:
            raise HTTPException(404, "Scan nicht gefunden")
        n = len(repo.get_findings(session, scan_id))
        return {"id": scan.id, "target_url": scan.target_url, "profile": scan.profile,
                "status": scan.status, "engines": scan.engines, "error": scan.error,
                "findings_count": n,
                "created_at": scan.created_at.isoformat() if scan.created_at else None,
                "updated_at": scan.updated_at.isoformat() if scan.updated_at else None}


@app.get("/scans/{scan_id}/findings", tags=["scans"])
def get_findings(scan_id: str) -> list[dict]:
    with session_scope() as session:
        if repo.get_scan(session, scan_id) is None:
            raise HTTPException(404, "Scan nicht gefunden")
        return [
            {"id": f.finding_id, "title": f.title, "severity": f.severity,
             "confidence": f.confidence, "priority": f.priority,
             "category": f.category, "cwe": f.cwe,
             "affected_assets": f.affected_assets,
             "source_engines": f.source_engines,
             "recommendation": f.recommendation, "evidence": f.evidence}
            for f in repo.get_findings(session, scan_id)
        ]


@app.get("/scans/{scan_id}/assets", tags=["scans"])
def get_assets(scan_id: str) -> list[dict]:
    with session_scope() as session:
        if repo.get_scan(session, scan_id) is None:
            raise HTTPException(404, "Scan nicht gefunden")
        return [
            {"id": a.asset_id, "value": a.value, "type": a.asset_type,
             "exposure": a.exposure}
            for a in repo.get_assets(session, scan_id)
        ]


@app.post("/scans/{scan_id}/cancel", tags=["scans"])
def cancel_scan(scan_id: str) -> dict:
    with session_scope() as session:
        if repo.get_scan(session, scan_id) is None:
            raise HTTPException(404, "Scan nicht gefunden")
        ok = repo.cancel_scan(session, scan_id)
    if not ok:
        raise HTTPException(409, "Scan ist nicht (mehr) abbrechbar.")
    return {"scan_id": scan_id, "status": "cancelled"}


@app.post("/scans/{scan_id}/report", tags=["report"], status_code=status.HTTP_202_ACCEPTED)
def create_report(scan_id: str) -> dict:
    with session_scope() as session:
        scan = repo.get_scan(session, scan_id)
        if scan is None:
            raise HTTPException(404, "Scan nicht gefunden")
        if scan.status != "done":
            raise HTTPException(409, f"Scan noch nicht abgeschlossen (Status: {scan.status})")

    from app.workers.tasks import generate_report_task

    generate_report_task.delay(scan_id)
    return {"scan_id": scan_id, "status": "report_queued"}


@app.get("/scans/{scan_id}/report", tags=["report"], response_class=PlainTextResponse)
def get_report(scan_id: str) -> str:
    with session_scope() as session:
        row = repo.latest_report(session, scan_id)
        if row is None:
            raise HTTPException(404, "Noch kein Report generiert")
        return row.markdown


@app.get("/scans/{scan_id}/report/audiences", tags=["report"])
def list_audience_views(scan_id: str) -> list[dict]:
    with session_scope() as session:
        if repo.get_scan(session, scan_id) is None:
            raise HTTPException(404, "Scan nicht gefunden")
        return [
            {"audience": v.audience, "title": v.title, "model": v.model,
             "offline": v.generated_offline}
            for v in repo.get_audience_views(session, scan_id)
        ]


@app.get("/scans/{scan_id}/report/audience/{audience}", tags=["report"],
         response_class=PlainTextResponse)
def get_audience_view(scan_id: str, audience: str) -> str:
    with session_scope() as session:
        row = repo.get_audience_view(session, scan_id, audience)
        if row is None:
            raise HTTPException(404, "Keine Sicht für diese Zielgruppe vorhanden")
        return row.markdown


@app.get("/scans/{scan_id}/report.pdf", tags=["report"])
def get_report_pdf(scan_id: str):
    with session_scope() as session:
        row = repo.latest_report(session, scan_id)
        if row is None or not row.pdf_path:
            raise HTTPException(404, "Kein PDF-Report verfügbar")
        pdf_path = row.pdf_path
    import os

    if not os.path.exists(pdf_path):
        raise HTTPException(404, "PDF-Datei nicht gefunden")
    return FileResponse(pdf_path, media_type="application/pdf",
                        filename=f"report_{scan_id}.pdf")
