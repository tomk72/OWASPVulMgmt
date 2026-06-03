"""Adapter: Engine-Rohausgaben -> einheitliches Finding-Schema (Phase 2)."""

from __future__ import annotations

from app.normalize.cwe_map import (
    cwe_from_keywords,
    normalize_cwe_id,
    nuclei_severity,
    zap_severity,
)
from app.schemas.finding import Confidence, Evidence, Finding, normalize_url


def _truncate(text: str | None, limit: int = 500) -> str:
    if not text:
        return ""
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


# --- ZAP --------------------------------------------------------------------

# ZAP confidence: 0=false positive,1=low,2=medium,3=high,4=confirmed
_ZAP_CONFIDENCE = {
    "4": Confidence.HIGH,
    "3": Confidence.HIGH,
    "2": Confidence.MEDIUM,
    "1": Confidence.LOW,
    "0": Confidence.LOW,
}


def zap_alerts_to_findings(alerts: list[dict]) -> list[Finding]:
    """Wandelt ZAP-Alerts (alert/core API JSON) in Findings um."""
    findings: list[Finding] = []
    for alert in alerts or []:
        url = alert.get("url", "")
        cwe_id = normalize_cwe_id(alert.get("cweid"))
        cwes = [cwe_id] if cwe_id else cwe_from_keywords(alert.get("name"))
        evidence = Evidence(
            source_engine="zap",
            locator=f"{url} param={alert.get('param', '')}".strip(),
            excerpt=_truncate(alert.get("evidence") or alert.get("description")),
            reference=(alert.get("reference") or "").split("\n")[0] or None,
        )
        findings.append(
            Finding(
                title=alert.get("name", "ZAP Finding"),
                severity=zap_severity(alert.get("riskcode")),
                confidence=_ZAP_CONFIDENCE.get(
                    str(alert.get("confidence")), Confidence.MEDIUM
                ),
                category=alert.get("name", "web"),
                finding_type=f"zap:{alert.get('pluginId', alert.get('pluginid', ''))}",
                affected_assets=[url] if url else [],
                cwe=cwes,
                evidence=[evidence],
                recommendation=_truncate(alert.get("solution"), 800),
                normalized_url=normalize_url(url),
            )
        )
    return findings


# --- Nuclei -----------------------------------------------------------------


def nuclei_results_to_findings(results: list[dict]) -> list[Finding]:
    """Wandelt Nuclei-JSONL-Objekte in Findings um."""
    findings: list[Finding] = []
    for r in results or []:
        info = r.get("info", {}) or {}
        url = r.get("matched-at") or r.get("host", "")
        template_id = r.get("template-id", r.get("templateID", ""))
        classification = info.get("classification", {}) or {}

        cwes: list[str] = []
        for raw in classification.get("cwe-id", []) or []:
            cid = normalize_cwe_id(raw)
            if cid and cid not in cwes:
                cwes.append(cid)
        if not cwes:
            cwes = cwe_from_keywords(template_id, info.get("tags"), info.get("name"))

        excerpt = _truncate(
            r.get("extracted-results")
            or r.get("matcher-name")
            or info.get("description")
        )
        evidence = Evidence(
            source_engine="nuclei",
            locator=f"{url} template={template_id}".strip(),
            excerpt=excerpt,
            reference=(info.get("reference") or [None])[0]
            if isinstance(info.get("reference"), list)
            else info.get("reference"),
        )
        findings.append(
            Finding(
                title=info.get("name", template_id or "Nuclei Finding"),
                severity=nuclei_severity(info.get("severity")),
                # Nuclei matched dynamisch -> i.d.R. hohe Konfidenz.
                confidence=Confidence.HIGH,
                category=", ".join(info.get("tags", []) or []) or "nuclei",
                finding_type=f"nuclei:{template_id}",
                affected_assets=[url] if url else [],
                cwe=cwes,
                evidence=[evidence],
                recommendation=_truncate(info.get("remediation"), 800),
                normalized_url=normalize_url(url),
            )
        )
    return findings
