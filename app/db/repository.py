"""CRUD-Helfer für Scans, Findings, Assets, Reports (Phase 1/2/3)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import (
    AssetRow,
    AudienceReportRow,
    FindingRow,
    ReportRow,
    Scan,
    ScanStatus,
)
from app.schemas.finding import Asset, Finding


def create_scan(session: Session, target_url: str, profile: str) -> Scan:
    scan = Scan(target_url=target_url, profile=profile, status=ScanStatus.QUEUED.value)
    session.add(scan)
    session.flush()
    return scan


def get_scan(session: Session, scan_id: str) -> Scan | None:
    return session.get(Scan, scan_id)


def list_scans(session: Session, limit: int = 50) -> list[Scan]:
    stmt = select(Scan).order_by(Scan.created_at.desc()).limit(limit)
    return list(session.scalars(stmt))


def set_status(
    session: Session, scan_id: str, status: ScanStatus, error: str | None = None
) -> None:
    scan = session.get(Scan, scan_id)
    if scan is None:
        return
    scan.status = status.value
    if error is not None:
        scan.error = error
    session.flush()


def reap_stale_running(session: Session, max_seconds: int) -> int:
    """Markiert Scans, die zu lange in queued/running hängen, als failed.

    Schützt vor 'ewig running' (z.B. abgestürzter Worker). Vergleicht das
    letzte Update gegen die maximal plausible Scan-Dauer.
    """
    cutoff = datetime.now(timezone.utc) - timedelta(seconds=max_seconds)
    stmt = select(Scan).where(Scan.status.in_([ScanStatus.QUEUED.value,
                                               ScanStatus.RUNNING.value]))
    reaped = 0
    for scan in session.scalars(stmt):
        updated = scan.updated_at
        if updated is None:
            continue
        if updated.tzinfo is None:
            updated = updated.replace(tzinfo=timezone.utc)
        if updated < cutoff:
            scan.status = ScanStatus.FAILED.value
            scan.error = (
                f"Zeitüberschreitung: kein Abschluss innerhalb {max_seconds}s "
                "(als fehlgeschlagen markiert; ggf. Worker-Logs prüfen)."
            )
            reaped += 1
    if reaped:
        session.flush()
    return reaped


def cancel_scan(session: Session, scan_id: str) -> bool:
    """Bricht einen laufenden/wartenden Scan ab (markiert ihn als failed)."""
    scan = session.get(Scan, scan_id)
    if scan is None or scan.status not in (ScanStatus.QUEUED.value,
                                           ScanStatus.RUNNING.value):
        return False
    scan.status = ScanStatus.FAILED.value
    scan.error = "Vom Benutzer abgebrochen."
    session.flush()
    return True


def set_engines(session: Session, scan_id: str, engines: list[str]) -> None:
    scan = session.get(Scan, scan_id)
    if scan:
        scan.engines = engines
        session.flush()


def replace_findings(
    session: Session, scan_id: str, findings: list[Finding]
) -> list[FindingRow]:
    session.query(FindingRow).filter(FindingRow.scan_id == scan_id).delete()
    rows: list[FindingRow] = []
    for f in findings:
        row = FindingRow(
            scan_id=scan_id,
            finding_id=f.id,
            dedup_key=f.dedup_key,
            title=f.title,
            severity=f.severity.value,
            confidence=f.confidence.value,
            priority=f.priority.value,
            category=f.category,
            finding_type=f.finding_type,
            cwe=f.cwe,
            affected_assets=f.affected_assets,
            evidence=[e.model_dump() for e in f.evidence],
            source_engines=f.source_engines,
            recommendation=f.recommendation,
        )
        session.add(row)
        rows.append(row)
    session.flush()
    return rows


def replace_assets(
    session: Session, scan_id: str, assets: list[Asset]
) -> list[AssetRow]:
    session.query(AssetRow).filter(AssetRow.scan_id == scan_id).delete()
    rows: list[AssetRow] = []
    for a in assets:
        row = AssetRow(
            scan_id=scan_id,
            asset_id=a.id,
            value=a.value,
            asset_type=a.asset_type.value,
            exposure=a.exposure,
        )
        session.add(row)
        rows.append(row)
    session.flush()
    return rows


def get_findings(session: Session, scan_id: str) -> list[FindingRow]:
    stmt = select(FindingRow).where(FindingRow.scan_id == scan_id)
    return list(session.scalars(stmt))


def get_assets(session: Session, scan_id: str) -> list[AssetRow]:
    stmt = select(AssetRow).where(AssetRow.scan_id == scan_id)
    return list(session.scalars(stmt))


def save_report(
    session: Session,
    scan_id: str,
    markdown: str,
    model: str,
    pdf_path: str | None = None,
    generated_offline: bool = False,
) -> ReportRow:
    row = ReportRow(
        scan_id=scan_id,
        markdown=markdown,
        model=model,
        pdf_path=pdf_path,
        generated_offline=generated_offline,
    )
    session.add(row)
    session.flush()
    return row


def replace_audience_views(session: Session, scan_id: str, views) -> None:
    """Ersetzt die zielgruppengerechten Sichten eines Scans."""
    session.query(AudienceReportRow).filter(
        AudienceReportRow.scan_id == scan_id
    ).delete()
    for v in views:
        session.add(
            AudienceReportRow(
                scan_id=scan_id,
                audience=v.audience,
                title=v.title,
                markdown=v.markdown,
                model=v.model,
                generated_offline=v.offline,
            )
        )
    session.flush()


def get_audience_views(session: Session, scan_id: str) -> list[AudienceReportRow]:
    stmt = select(AudienceReportRow).where(AudienceReportRow.scan_id == scan_id)
    return list(session.scalars(stmt))


def get_audience_view(
    session: Session, scan_id: str, audience: str
) -> AudienceReportRow | None:
    stmt = select(AudienceReportRow).where(
        AudienceReportRow.scan_id == scan_id,
        AudienceReportRow.audience == audience,
    )
    return session.scalars(stmt).first()


def latest_report(session: Session, scan_id: str) -> ReportRow | None:
    stmt = (
        select(ReportRow)
        .where(ReportRow.scan_id == scan_id)
        .order_by(ReportRow.created_at.desc())
        .limit(1)
    )
    return session.scalars(stmt).first()
