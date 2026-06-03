"""Celery-Tasks – dünne Wrapper um die Service-Logik (Phase 1/3)."""

from __future__ import annotations

from app.workers.celery_app import celery_app


@celery_app.task(name="scan.run", bind=True, max_retries=0)
def run_scan_task(self, scan_id: str) -> str:
    from app.services.scan_service import execute_scan

    execute_scan(scan_id)
    return scan_id


@celery_app.task(name="report.generate", bind=True, max_retries=0)
def generate_report_task(self, scan_id: str) -> str:
    from app.services.report_service import generate_report

    generate_report(scan_id)
    return scan_id
