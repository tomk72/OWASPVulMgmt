"""Tests für den lokalen LLM-Aufbereitungs-Layer (zielgruppengerechte Sichten)."""

from app.db import repository as repo
from app.db.base import session_scope
from app.reporting.audience_report import generate_audience_views
from app.reporting.payload import build_payload
from app.services.report_service import generate_report
from app.services.scan_service import execute_scan


def _payload():
    with session_scope() as session:
        scan = repo.create_scan(session, "http://127.0.0.1:3000", "baseline")
        scan_id = scan.id
    execute_scan(scan_id)
    with session_scope() as session:
        scan = repo.get_scan(session, scan_id)
        return scan_id, build_payload(
            scan, repo.get_findings(session, scan_id),
            repo.get_assets(session, scan_id),
        )


def test_offline_audience_views_all_three():
    _, payload = _payload()
    views = generate_audience_views(payload, client=None)  # offline (kein Ollama)
    ids = {v.audience for v in views}
    assert ids == {"executive", "actions", "prioritized"}
    for v in views:
        assert v.offline is True
        assert v.markdown.strip()
    ex = next(v for v in views if v.audience == "executive")
    # Executive Summary enthält eine Risiko-Ampel.
    assert any(x in ex.markdown for x in ("ROT", "GELB", "GRÜN"))


def test_audience_views_use_injected_local_client():
    _, payload = _payload()

    class FakeOllama:
        model = "mistral"
        def generate(self, system, prompt):
            assert "json" in prompt  # Findings-JSON wird übergeben
            return f"# Sicht\n(lokal erzeugt) für: {system[:20]}"

    views = generate_audience_views(payload, client=FakeOllama())
    assert all(not v.offline for v in views)
    assert all(v.model == "mistral" for v in views)
    assert all("lokal erzeugt" in v.markdown for v in views)


def test_local_client_failure_falls_back_offline():
    _, payload = _payload()

    class BrokenOllama:
        model = "mistral"
        def generate(self, system, prompt):
            raise RuntimeError("connection refused")

    views = generate_audience_views(payload, client=BrokenOllama())
    assert all(v.offline for v in views)
    assert all("fallback" in v.model for v in views)


def test_report_service_persists_audience_views():
    scan_id, _ = _payload()
    out = generate_report(scan_id)  # local_llm_client=None -> offline
    assert len(out["audiences"]) == 3
    with session_scope() as session:
        rows = repo.get_audience_views(session, scan_id)
        assert {r.audience for r in rows} == {"executive", "actions", "prioritized"}
        one = repo.get_audience_view(session, scan_id, "executive")
        assert one is not None and one.markdown.strip()
