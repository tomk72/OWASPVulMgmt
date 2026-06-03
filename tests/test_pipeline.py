"""End-to-End-Tests der Pipeline im Demo-Modus (Phase 1–3)."""

from app.db import repository as repo
from app.db.base import session_scope
from app.reporting.generator import generate_markdown
from app.reporting.payload import build_payload
from app.services.report_service import generate_report
from app.services.scan_service import execute_scan


# 127.0.0.1 ist via CIDR autorisiert und braucht kein DNS (Tests laufen ohne
# Docker-Netz; im echten Compose-Stack löst 'juice-shop' auf eine private IP auf).
def _create_scan(target="http://127.0.0.1:3000"):
    with session_scope() as session:
        scan = repo.create_scan(session, target, "baseline")
        return scan.id


def test_execute_scan_demo_persists_findings():
    scan_id = _create_scan()
    execute_scan(scan_id)
    with session_scope() as session:
        scan = repo.get_scan(session, scan_id)
        findings = repo.get_findings(session, scan_id)
        assets = repo.get_assets(session, scan_id)
    assert scan.status == "done"
    assert len(findings) > 0
    assert len(assets) >= 1
    # Demo enthält XSS (CWE-79) und SQLi (CWE-89).
    cwes = {c for f in findings for c in f.cwe}
    assert "CWE-79" in cwes and "CWE-89" in cwes


def test_payload_evidence_register_traceability():
    scan_id = _create_scan()
    execute_scan(scan_id)
    with session_scope() as session:
        scan = repo.get_scan(session, scan_id)
        payload = build_payload(scan, repo.get_findings(session, scan_id),
                                repo.get_assets(session, scan_id))
    # Jede Evidence-ID ist eindeutig und jedem Finding sind IDs zugeordnet.
    ev_ids = [e["evidence_id"] for e in payload["evidence_register"]]
    assert len(ev_ids) == len(set(ev_ids))
    all_finding_ev = {e for f in payload["findings"] for e in f["evidence_ids"]}
    assert all_finding_ev.issubset(set(ev_ids))
    # Risk-Score korrekt im Bereich /25.
    for f in payload["findings"]:
        assert 1 <= f["risk"]["score"] <= 25


def test_offline_report_renders_all_sections():
    scan_id = _create_scan()
    execute_scan(scan_id)
    with session_scope() as session:
        scan = repo.get_scan(session, scan_id)
        payload = build_payload(scan, repo.get_findings(session, scan_id),
                                repo.get_assets(session, scan_id))
    result = generate_markdown(payload, "2026-06-03")
    md = result.markdown
    assert result.offline is True
    for section in ["## 1. Header", "## 2. Executive Summary",
                    "## 5. Risikobewertung", "## 7. Betroffene Assets",
                    "## 10. Quellenverzeichnis", "## 11. SOC Appendix"]:
        assert section in md
    # Evidence-IDs tauchen im Report auf (Traceability).
    assert "E1" in md


def test_reap_stale_running_marks_failed():
    from datetime import datetime, timedelta, timezone
    from app.db.models import ScanStatus

    with session_scope() as session:
        scan = repo.create_scan(session, "http://127.0.0.1:3000", "full")
        repo.set_status(session, scan.id, ScanStatus.RUNNING)
        scan_id = scan.id
        # Künstlich altern lassen (Update-Zeit weit in der Vergangenheit).
        scan.updated_at = datetime.now(timezone.utc) - timedelta(seconds=99999)

    with session_scope() as session:
        reaped = repo.reap_stale_running(session, max_seconds=3600)
    assert reaped == 1
    with session_scope() as session:
        assert repo.get_scan(session, scan_id).status == "failed"


def test_baseline_profile_disables_active_scan(monkeypatch):
    # baseline -> kein ZAP Active Scan, kein subfinder (schnell).
    from app.services import scan_service
    assert scan_service._profile_config("baseline") == {
        "active_scan": False, "subfinder": False
    }
    full = scan_service._profile_config("full")
    assert "active_scan" in full and "subfinder" in full


def test_report_service_offline_path():
    scan_id = _create_scan()
    execute_scan(scan_id)
    out = generate_report(scan_id)
    assert out["offline"] is True
    with session_scope() as session:
        row = repo.latest_report(session, scan_id)
    assert row is not None and "Vulnerability Assessment Report" in row.markdown


def test_report_uses_injected_llm_client_with_caching():
    """Verifiziert Prompt-Caching-Nutzung und JSON-Übergabe an den Client."""
    scan_id = _create_scan()
    execute_scan(scan_id)
    with session_scope() as session:
        scan = repo.get_scan(session, scan_id)
        payload = build_payload(scan, repo.get_findings(session, scan_id),
                                repo.get_assets(session, scan_id))

    captured = {}

    class FakeBlock:
        type = "text"
        text = "# Vulnerability Assessment Report\n(via Claude-Mock)"

    class FakeMessages:
        def create(self, **kwargs):
            captured.update(kwargs)
            class R:
                content = [FakeBlock()]
            return R()

    class FakeClient:
        messages = FakeMessages()

    result = generate_markdown(payload, "2026-06-03", llm_client=FakeClient())
    assert result.offline is False
    # System-Prompt nutzt cache_control (Prompt-Caching).
    assert captured["system"][0]["cache_control"]["type"] == "ephemeral"
    # Findings werden als JSON übergeben.
    assert "```json" in captured["messages"][0]["content"]
