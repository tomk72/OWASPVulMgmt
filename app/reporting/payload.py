"""Strukturierte Report-Eingabe für Claude (Phase 3).

Baut deterministisch das JSON, das an das LLM übergeben wird: Findings,
Evidence-Register (jede Aussage rückführbar), beobachtete Assets,
Risikobewertung (Likelihood × Impact /25) und Metadaten (u.a.
Single-Source-Hinweis). Das LLM erklärt/verknüpft nur diese Daten – es darf
keine Findings erfinden.
"""

from __future__ import annotations

from app.db.models import AssetRow, FindingRow, Scan

_SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
_CONF_ADJ = {"high": 0, "medium": -1, "low": -2}


def _risk(severity: str, confidence: str) -> dict:
    impact = _SEV_RANK.get(severity, 1)
    likelihood = max(1, impact + _CONF_ADJ.get(confidence, 0))
    return {
        "likelihood": likelihood,
        "impact": impact,
        "score": likelihood * impact,
        "max": 25,
    }


def build_payload(scan: Scan, findings: list[FindingRow], assets: list[AssetRow]) -> dict:
    evidence_register: list[dict] = []
    findings_out: list[dict] = []
    engines_seen: set[str] = set()

    for f in findings:
        ev_ids: list[str] = []
        for ev in f.evidence or []:
            eid = f"E{len(evidence_register) + 1}"
            engine = ev.get("source_engine", "")
            engines_seen.add(engine)
            evidence_register.append(
                {
                    "evidence_id": eid,
                    "finding_id": f.finding_id,
                    "source_engine": engine,
                    "locator": ev.get("locator", ""),
                    "excerpt": ev.get("excerpt", ""),
                    "reference": ev.get("reference"),
                }
            )
            ev_ids.append(eid)

        findings_out.append(
            {
                "finding_id": f.finding_id,
                "title": f.title,
                "severity": f.severity,
                "confidence": f.confidence,
                "priority": f.priority,
                "category": f.category,
                "cwe": f.cwe or [],
                "affected_assets": f.affected_assets or [],
                "recommendation": f.recommendation or "",
                "source_engines": f.source_engines or [],
                "evidence_ids": ev_ids,
                "risk": _risk(f.severity, f.confidence),
            }
        )

    assets_out = [
        {
            "asset_id": a.asset_id,
            "value": a.value,
            "type": a.asset_type,
            "exposure": a.exposure or {},
        }
        for a in assets
    ]

    engines = sorted(e for e in engines_seen if e)
    sev_counts = {s: 0 for s in _SEV_RANK}
    for f in findings:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

    return {
        "scan": {
            "id": scan.id,
            "target_url": scan.target_url,
            "profile": scan.profile,
            "status": scan.status,
            "engines_used": scan.engines or [],
            "created_at": scan.created_at.isoformat() if scan.created_at else None,
        },
        "summary": {
            "total_findings": len(findings),
            "severity_counts": sev_counts,
            "distinct_engines": engines,
            "single_source": len(engines) <= 1,
            "asset_count": len(assets_out),
        },
        "findings": findings_out,
        "assets": assets_out,
        "evidence_register": evidence_register,
    }
