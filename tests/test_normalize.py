"""Tests für Normalisierung: Adapter, CWE-Mapping, Dedup (Phase 2)."""

from app.normalize.adapters import nuclei_results_to_findings, zap_alerts_to_findings
from app.normalize.cwe_map import (
    cwe_from_keywords,
    normalize_cwe_id,
    nuclei_severity,
    zap_severity,
)
from app.normalize.dedup import deduplicate
from app.schemas.finding import Confidence, Severity, normalize_url


def test_normalize_cwe_id():
    assert normalize_cwe_id("79") == "CWE-79"
    assert normalize_cwe_id("CWE-89") == "CWE-89"
    assert normalize_cwe_id(89) == "CWE-89"
    assert normalize_cwe_id("-1") is None
    assert normalize_cwe_id("abc") is None


def test_cwe_from_keywords():
    assert "CWE-89" in cwe_from_keywords("sql-injection-error")
    assert "CWE-79" in cwe_from_keywords(["xss", "reflected"])
    assert cwe_from_keywords("nothing-here") == []


def test_severity_mappers():
    assert nuclei_severity("HIGH") == Severity.HIGH
    assert nuclei_severity(None) == Severity.INFO
    assert zap_severity("3") == Severity.HIGH
    assert zap_severity(0) == Severity.INFO


def test_normalize_url():
    assert normalize_url("HTTP://Example.com/a/") == "http://example.com/a"
    assert normalize_url("example.com/x?y=1#z") == "http://example.com/x"


def test_zap_adapter():
    alerts = [{
        "name": "XSS", "riskcode": "3", "confidence": "3",
        "url": "http://t/a?q=1", "param": "q", "cweid": "79",
        "pluginId": "40012", "evidence": "<script>", "solution": "encode",
    }]
    findings = zap_alerts_to_findings(alerts)
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == Severity.HIGH
    assert f.confidence == Confidence.HIGH
    assert f.cwe == ["CWE-79"]
    assert f.evidence[0].source_engine == "zap"
    assert f.id.startswith("F-")


def test_nuclei_adapter():
    results = [{
        "template-id": "sqli", "matched-at": "http://t/x",
        "info": {"name": "SQLi", "severity": "high",
                 "classification": {"cwe-id": ["CWE-89"]}, "tags": ["sqli"]},
    }]
    findings = nuclei_results_to_findings(results)
    assert findings[0].cwe == ["CWE-89"]
    assert findings[0].confidence == Confidence.HIGH


def test_dedup_merges_cross_engine():
    # Gleiche CWE + URL + finding_type -> aber finding_type unterscheidet Engines.
    # Dedup greift bei identischem dedup_key. Hier: zwei ZAP-Alerts gleicher Art.
    alerts = [
        {"name": "XSS", "riskcode": "2", "confidence": "1",
         "url": "http://t/a", "cweid": "79", "pluginId": "40012", "evidence": "x"},
        {"name": "XSS", "riskcode": "3", "confidence": "3",
         "url": "http://t/a", "cweid": "79", "pluginId": "40012", "evidence": "y"},
    ]
    findings = zap_alerts_to_findings(alerts)
    merged = deduplicate(findings)
    assert len(merged) == 1
    # Höchste Severity/Konfidenz gewinnt, Evidenz vereint.
    assert merged[0].severity == Severity.HIGH
    assert merged[0].confidence == Confidence.HIGH
    assert len(merged[0].evidence) == 2


def test_dedup_keeps_distinct():
    findings = zap_alerts_to_findings([
        {"name": "XSS", "riskcode": "3", "url": "http://t/a", "cweid": "79",
         "pluginId": "1"},
        {"name": "SQLi", "riskcode": "3", "url": "http://t/b", "cweid": "89",
         "pluginId": "2"},
    ])
    assert len(deduplicate(findings)) == 2
