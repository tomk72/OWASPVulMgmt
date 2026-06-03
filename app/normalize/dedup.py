"""Deduplizierung über (cwe, normalized_url, finding_type) – Phase 2.

Duplikate werden zusammengeführt: Evidenz wird vereinigt, höchste Severity und
Konfidenz gewinnen, betroffene Assets werden gemerged. So entsteht aus
Mehrfach-Findings unterschiedlicher Engines ein konsolidiertes Finding mit
mehreren Quellen (Cross-Engine-Korrelation).
"""

from __future__ import annotations

from app.schemas.finding import Confidence, Finding

_CONF_RANK = {Confidence.HIGH: 3, Confidence.MEDIUM: 2, Confidence.LOW: 1}


def deduplicate(findings: list[Finding]) -> list[Finding]:
    merged: dict[str, Finding] = {}
    for f in findings:
        key = f.dedup_key
        if key not in merged:
            merged[key] = f.model_copy(deep=True)
            continue
        existing = merged[key]
        # Höchste Severity / Konfidenz gewinnt.
        if f.severity.rank > existing.severity.rank:
            existing.severity = f.severity
        if _CONF_RANK[f.confidence] > _CONF_RANK[existing.confidence]:
            existing.confidence = f.confidence
        # Evidenz, Assets, CWE vereinigen.
        existing.evidence.extend(f.evidence)
        for asset in f.affected_assets:
            if asset not in existing.affected_assets:
                existing.affected_assets.append(asset)
        for cwe in f.cwe:
            if cwe not in existing.cwe:
                existing.cwe.append(cwe)
        if not existing.recommendation and f.recommendation:
            existing.recommendation = f.recommendation

    # Stabil nach Severity (desc) dann Titel sortieren.
    return sorted(
        merged.values(),
        key=lambda x: (-x.severity.rank, x.title.lower()),
    )
