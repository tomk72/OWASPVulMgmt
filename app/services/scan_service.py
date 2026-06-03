"""Orchestrierungslogik (Phase 1/2).

Plain-Funktionen ohne Celery-Abhängigkeit, damit sie direkt testbar sind. Der
Celery-Task ist nur ein dünner Wrapper.

Flow:
  1. Re-Authorisierung (Defense-in-Depth, Gate ist nicht umgehbar)
  2. Discovery (subfinder + httpx) -> Assets
  3. Scan (ZAP + Nuclei) -> Roh-Findings
  4. Normalisierung -> Finding-Schema
  5. Dedup
  6. Persistenz (Findings + Assets)
"""

from __future__ import annotations

from app.config import get_settings
from app.db import repository as repo
from app.db.base import session_scope
from app.db.models import ScanStatus
from app.logging_conf import get_logger
from app.normalize.adapters import nuclei_results_to_findings, zap_alerts_to_findings
from app.normalize.dedup import deduplicate
from app.scanners import demo
from app.scanners.base import RawResult
from app.scanners.discovery import discover_assets
from app.scanners.nuclei import NucleiRunner
from app.scanners.zap import ZapRunner
from app.schemas.finding import Asset, Finding
from app.security.authorization import AuthorizationGate

log = get_logger(__name__)


# Scan-Profile steuern die Tiefe (und damit die Laufzeit). 'baseline' ist
# bewusst schnell (Spider + passive Checks, kein aktiver Scan, keine
# Subdomain-Enumeration); 'full' nutzt aktiven Scan + subfinder.
def _profile_config(profile: str) -> dict:
    settings = get_settings()
    if profile == "full":
        return {
            "active_scan": settings.enable_zap_active_scan,
            "subfinder": settings.enable_subfinder,
        }
    # baseline (Default)
    return {"active_scan": False, "subfinder": False}


def _run_engines(
    target_url: str, profile: str = "baseline"
) -> tuple[list[RawResult], list[Asset], list[str]]:
    settings = get_settings()
    used: list[str] = []
    cfg = _profile_config(profile)

    if settings.engine_mode == "demo":
        log.info("engine_mode_demo", target=target_url, profile=profile)
        zap_res = demo.demo_zap_alerts(target_url)
        nuclei_res = demo.demo_nuclei_results(target_url)
        assets = [
            Asset(value=target_url, asset_type="url", exposure={"role": "scan-target", "demo": True})  # type: ignore[arg-type]
        ]
        return [zap_res, nuclei_res], assets, ["zap(demo)", "nuclei(demo)"]

    # Discovery
    try:
        assets = discover_assets(target_url, enable_subfinder=cfg["subfinder"])
    except Exception as exc:  # noqa: BLE001
        log.warning("discovery_failed", error=str(exc))
        assets = []

    zap_res = ZapRunner(
        base_url=settings.zap_base_url,
        api_key=settings.zap_api_key,
        timeout=settings.zap_timeout,
        active_scan=cfg["active_scan"],
    ).run(target_url)
    if zap_res.ok or zap_res.error:
        used.append("zap" if zap_res.ok else f"zap(failed:{zap_res.error})")

    nuclei_res = NucleiRunner(timeout=settings.nuclei_timeout).run(target_url)
    if nuclei_res.ok or nuclei_res.error:
        used.append("nuclei" if nuclei_res.ok else f"nuclei(failed)")

    return [zap_res, nuclei_res], assets, used


def normalize_raw(results: list[RawResult]) -> list[Finding]:
    findings: list[Finding] = []
    for res in results:
        if not res.ok:
            continue
        if res.engine == "zap":
            findings.extend(zap_alerts_to_findings(res.raw))
        elif res.engine == "nuclei":
            findings.extend(nuclei_results_to_findings(res.raw))
    return deduplicate(findings)


def execute_scan(scan_id: str) -> None:
    """Führt den kompletten Scan-Flow für eine persistierte Scan-ID aus."""
    settings = get_settings()

    with session_scope() as session:
        scan = repo.get_scan(session, scan_id)
        if scan is None:
            log.error("scan_not_found", scan_id=scan_id)
            return
        target_url = scan.target_url
        profile = scan.profile
        repo.set_status(session, scan_id, ScanStatus.RUNNING)

    # Re-Authorisierung: das Gate ist auch hier nicht umgehbar.
    try:
        gate = AuthorizationGate.from_file(settings.allowlist_path)
        gate.authorize(target_url)
    except Exception as exc:  # noqa: BLE001
        log.warning("scan_reauth_failed", scan_id=scan_id, error=str(exc))
        with session_scope() as session:
            repo.set_status(
                session, scan_id, ScanStatus.FAILED, error=f"Nicht autorisiert: {exc}"
            )
        return

    try:
        results, assets, used = _run_engines(target_url, profile)
        findings = normalize_raw(results)

        with session_scope() as session:
            repo.set_engines(session, scan_id, used)
            repo.replace_assets(session, scan_id, assets)
            repo.replace_findings(session, scan_id, findings)
            repo.set_status(session, scan_id, ScanStatus.DONE)

        log.info(
            "scan_done",
            scan_id=scan_id,
            findings=len(findings),
            assets=len(assets),
            engines=used,
        )
    except Exception as exc:  # noqa: BLE001
        log.exception("scan_failed", scan_id=scan_id)
        with session_scope() as session:
            repo.set_status(session, scan_id, ScanStatus.FAILED, error=str(exc))
