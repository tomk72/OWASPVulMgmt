"""API-Tests mit TestClient (Celery-Eager + Demo-Engine)."""

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_targets_lists_allowlist(client):
    r = client.get("/targets")
    assert r.status_code == 200
    assert "juice-shop" in r.json()["hosts"]


def test_scan_rejected_for_public_target(client):
    r = client.post("/scans", json={"target_url": "https://example.com"})
    assert r.status_code == 403
    assert "nicht autorisiert" in r.json()["detail"].lower()


def test_full_flow_authorized_demo(client):
    # Scan starten (läuft im Eager-Mode sofort durch). 127.0.0.1 ist via CIDR
    # autorisiert und braucht kein DNS (im Compose-Stack: 'juice-shop').
    r = client.post("/scans", json={"target_url": "http://127.0.0.1:3000",
                                     "profile": "baseline"})
    assert r.status_code == 202
    scan_id = r.json()["id"]

    detail = client.get(f"/scans/{scan_id}").json()
    assert detail["status"] == "done"
    assert detail["findings_count"] > 0

    findings = client.get(f"/scans/{scan_id}/findings").json()
    assert any(f["severity"] == "high" for f in findings)
    assert all(f["evidence"] for f in findings)

    assets = client.get(f"/scans/{scan_id}/assets").json()
    assert len(assets) >= 1

    # Report generieren + abrufen.
    r = client.post(f"/scans/{scan_id}/report")
    assert r.status_code == 202
    md = client.get(f"/scans/{scan_id}/report")
    assert md.status_code == 200
    assert "Vulnerability Assessment Report" in md.text


def test_report_before_scan_done_conflict(client):
    # Scan-ID ohne Lauf existiert nicht -> 404.
    r = client.post("/scans/doesnotexist/report")
    assert r.status_code == 404


def test_cancel_unknown_scan_404(client):
    assert client.post("/scans/nope/cancel").status_code == 404


def test_cancel_done_scan_conflict(client):
    # Demo-Scan läuft sofort durch -> done -> nicht mehr abbrechbar.
    scan_id = client.post("/scans", json={"target_url": "http://127.0.0.1:3000"}).json()["id"]
    assert client.get(f"/scans/{scan_id}").json()["status"] == "done"
    assert client.post(f"/scans/{scan_id}/cancel").status_code == 409
