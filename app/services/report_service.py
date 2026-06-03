"""Report-Service: Payload -> Claude/Offline -> Markdown -> PDF -> persistieren."""

from __future__ import annotations

import os
from datetime import date

from app.config import get_settings
from app.db import repository as repo
from app.db.base import session_scope
from app.logging_conf import get_logger
from app.reporting.audience_report import generate_audience_views
from app.reporting.generator import generate_markdown
from app.reporting.payload import build_payload

log = get_logger(__name__)


def generate_report(scan_id: str, llm_client=None, local_llm_client=None) -> dict:
    settings = get_settings()
    with session_scope() as session:
        scan = repo.get_scan(session, scan_id)
        if scan is None:
            raise ValueError(f"Scan {scan_id} nicht gefunden")
        findings = repo.get_findings(session, scan_id)
        assets = repo.get_assets(session, scan_id)
        payload = build_payload(scan, findings, assets)

    report_date = date.today().isoformat()
    result = generate_markdown(payload, report_date, llm_client=llm_client)

    # Zielgruppengerechte Sichten über den lokalen LLM-Layer (Ollama/Mistral),
    # mit Offline-Fallback. Grundet auf demselben Finding-JSON.
    audience_views = generate_audience_views(payload, client=local_llm_client)

    # PDF best-effort (WeasyPrint braucht System-Libs; Fehler bricht nicht ab).
    pdf_path = None
    try:
        from app.reporting.pdf import render_pdf

        out = os.path.join(settings.report_output_dir, f"report_{scan_id}.pdf")
        pdf_path = render_pdf(result.markdown, out)
    except Exception as exc:  # noqa: BLE001
        log.warning("pdf_render_skipped", error=str(exc))

    with session_scope() as session:
        row = repo.save_report(
            session,
            scan_id=scan_id,
            markdown=result.markdown,
            model=result.model,
            pdf_path=pdf_path,
            generated_offline=result.offline,
        )
        report_id = row.id
        repo.replace_audience_views(session, scan_id, audience_views)

    log.info(
        "report_generated",
        scan_id=scan_id,
        offline=result.offline,
        pdf=bool(pdf_path),
        audiences=[(v.audience, v.model) for v in audience_views],
    )
    return {
        "report_id": report_id,
        "offline": result.offline,
        "model": result.model,
        "pdf_path": pdf_path,
        "markdown": result.markdown,
        "audiences": [
            {"audience": v.audience, "title": v.title, "model": v.model,
             "offline": v.offline}
            for v in audience_views
        ],
    }
