"""Zielgruppengerechte Report-Sichten (lokaler LLM-Aufbereitungs-Layer).

Drei Sichten aus demselben strukturierten Finding-JSON:
  - executive   : Geschäftsführung – nicht-technisch, Risiko & Handlungsbedarf
  - actions     : Betrieb/Dev – konkrete, priorisierte Maßnahmen
  - prioritized : Technik – zusammengefasste, nach Risiko priorisierte Findings

Jede Sicht hat einen System-Prompt (für Mistral/Ollama) UND einen
deterministischen Offline-Renderer (Tests / kein Ollama). Beide Wege nutzen
NUR die gelieferten Findings – keine erfundenen Inhalte.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

_GUARDRAIL = (
    "Nutze ausschliesslich die gelieferten Findings (JSON). Erfinde nichts. "
    "Beziehe dich bei Aussagen auf Finding-IDs. Antworte auf Deutsch in Markdown."
)


def _ampel(payload: dict) -> tuple[str, str]:
    c = payload["summary"]["severity_counts"]
    if c.get("critical") or c.get("high"):
        return "🔴 ROT", "Akuter Handlungsbedarf"
    if c.get("medium"):
        return "🟡 GELB", "Zeitnah handeln"
    return "🟢 GRÜN", "Kein akuter Handlungsbedarf"


def _top_by_score(payload: dict, n: int) -> list[dict]:
    return sorted(payload["findings"], key=lambda f: -f["risk"]["score"])[:n]


def _effort(severity: str) -> str:
    return {"critical": "M", "high": "M", "medium": "S", "low": "S", "info": "S"}.get(
        severity, "S"
    )


_SEV_RANK = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
_PRIO_RANK = {"P0": 0, "P1": 1, "P2": 2, "P3": 3}


def group_findings(payload: dict) -> list[dict]:
    """Bündelt gleichartige Findings über mehrere Assets zu Themen.

    Schlüssel: (primäre CWE, Titel). Damit wird z.B. 'Fehlender CSP-Header' auf
    20 Seiten zu EINEM Thema mit asset_count=20 zusammengefasst, statt 20-mal
    aufgezählt zu werden. Severity/Score/Priorität = jeweils das Maximum.
    """
    groups: dict[tuple, dict] = {}
    for f in payload["findings"]:
        primary_cwe = (f["cwe"][0] if f["cwe"] else "NA")
        key = (primary_cwe, f["title"].strip().lower())
        g = groups.get(key)
        if g is None:
            g = {
                "title": f["title"],
                "severity": f["severity"],
                "priority": f["priority"],
                "cwe": list(f["cwe"]),
                "score": f["risk"]["score"],
                "recommendation": f["recommendation"],
                "affected_assets": [],
                "finding_ids": [],
                "evidence_ids": [],
                "source_engines": [],
            }
            groups[key] = g
        if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(g["severity"], 0):
            g["severity"] = f["severity"]
        if _PRIO_RANK.get(f["priority"], 9) < _PRIO_RANK.get(g["priority"], 9):
            g["priority"] = f["priority"]
        g["score"] = max(g["score"], f["risk"]["score"])
        if not g["recommendation"] and f["recommendation"]:
            g["recommendation"] = f["recommendation"]
        for a in f["affected_assets"]:
            if a not in g["affected_assets"]:
                g["affected_assets"].append(a)
        g["finding_ids"].append(f["finding_id"])
        for e in f["evidence_ids"]:
            if e not in g["evidence_ids"]:
                g["evidence_ids"].append(e)
        for s in f["source_engines"]:
            if s not in g["source_engines"]:
                g["source_engines"].append(s)
    return sorted(groups.values(), key=lambda x: -x["score"])


def _assets_phrase(assets: list[str]) -> str:
    n = len(assets)
    if n == 0:
        return "die Anwendung"
    if n == 1:
        return assets[0]
    if n <= 3:
        return f"{n} Stellen ({', '.join(assets)})"
    return f"{n} Stellen (u.a. {', '.join(assets[:2])} …)"


def _ids_phrase(ids: list[str]) -> str:
    if len(ids) <= 3:
        return ", ".join(ids)
    return f"{', '.join(ids[:3])} +{len(ids) - 3}"


# --- Offline-Renderer -------------------------------------------------------


def _offline_executive(payload: dict) -> str:
    ampel, verdict = _ampel(payload)
    s = payload["summary"]
    c = s["severity_counts"]
    top = _top_by_score(payload, 3)
    lines = [
        "## Executive Summary",
        f"**Gesamtrisiko: {ampel}** – {verdict}.",
        "",
        f"Die Prüfung von `{payload['scan']['target_url']}` ergab "
        f"**{s['total_findings']} Befunde** "
        f"(kritisch {c.get('critical',0)}, hoch {c.get('high',0)}, "
        f"mittel {c.get('medium',0)}, niedrig {c.get('low',0)}).",
    ]
    if s.get("single_source"):
        lines.append(
            "\n> Hinweis: Befunde stützen sich auf nur eine Prüfquelle – "
            "die Aussagekraft ist eingeschränkt."
        )
    lines.append("\n**Wichtigste Geschäftsrisiken:**")
    if top:
        for f in top:
            lines.append(
                f"- **{f['title']}** (Risiko {f['risk']['score']}/25) – "
                f"betrifft {', '.join(f['affected_assets']) or 'die Anwendung'} [{f['finding_id']}]"
            )
    else:
        lines.append("- Keine nennenswerten Risiken identifiziert.")
    lines.append(
        "\n**Empfehlung:** "
        + (
            "Sofortige Behebung der rot markierten Punkte einplanen und Budget freigeben."
            if "ROT" in ampel
            else "Behebung im regulären Wartungszyklus einplanen."
        )
    )
    return "\n".join(lines)


def _offline_actions(payload: dict) -> str:
    groups = group_findings(payload)
    lines = ["## Konkrete Handlungsempfehlungen"]
    boxes = {
        "P0": "sofort (24–48h)",
        "P1": "diese Woche",
        "P2": "diesen Monat",
        "P3": "nächstes Wartungsfenster",
    }
    any_item = False
    for prio, box in boxes.items():
        items = [g for g in groups if g["priority"] == prio]
        if not items:
            continue
        any_item = True
        lines.append(f"\n### {prio} – {box}")
        for g in items:
            rec = g["recommendation"] or "Maßnahme gemäß CWE-Empfehlung umsetzen."
            n = len(g["affected_assets"])
            scope = f"betrifft {_assets_phrase(g['affected_assets'])}" if n else ""
            lines.append(
                f"- **{g['title']}** ({', '.join(g['cwe']) or 'n/a'}) – "
                f"Aufwand {_effort(g['severity'])}"
                + (f" · {scope}" if scope else "")
                + f" [{_ids_phrase(g['finding_ids'])}]"
            )
            lines.append(f"    - Einmalige Maßnahme (gilt für alle betroffenen Stellen): {rec}")
    if not any_item:
        lines.append("\nKeine offenen Maßnahmen.")
    return "\n".join(lines)


def _offline_prioritized(payload: dict) -> str:
    groups = group_findings(payload)
    lines = [
        "## Priorisierte Schwachstellen (thematisch zusammengefasst)",
        "| # | Schwachstelle | Severity | Risiko (/25) | Betroffen | CWE | Quelle |",
        "|---|---|---|---|---|---|---|",
    ]
    for i, g in enumerate(groups, 1):
        n = len(g["affected_assets"])
        betroffen = f"{n} Stelle" + ("n" if n != 1 else "")
        lines.append(
            f"| {i} | {g['title']} | {g['severity']} | {g['score']} | "
            f"{betroffen} | {', '.join(g['cwe']) or '–'} | "
            f"{', '.join(g['source_engines'])} |"
        )
    if not groups:
        lines.append("| – | keine Findings | – | – | – | – | – |")
    return "\n".join(lines)


@dataclass(frozen=True)
class Audience:
    id: str
    title: str
    system: str
    offline: Callable[[dict], str]


AUDIENCES: list[Audience] = [
    Audience(
        id="executive",
        title="Executive Summary",
        system=(
            "Du bist Security-Berater und schreibst eine Executive Summary für "
            "die Geschäftsführung. Nicht-technisch, fokussiert auf Geschäftsrisiko "
            "und Handlungsbedarf. Beginne mit einer Risiko-Ampel (ROT/GELB/GRÜN), "
            "nenne die 3 wichtigsten Risiken in Geschäftssprache und eine klare "
            "Empfehlung. Max. ~200 Wörter. " + _GUARDRAIL
        ),
        offline=_offline_executive,
    ),
    Audience(
        id="actions",
        title="Handlungsempfehlungen",
        system=(
            "Du schreibst für das Betriebs- und Entwicklungsteam konkrete, "
            "umsetzbare Handlungsempfehlungen. Gruppiere nach Priorität (P0–P3) "
            "mit Zeitbox. WICHTIG: Fasse gleichartige Befunde, die auf mehreren "
            "Seiten/Assets auftreten, zu EINEM Eintrag zusammen (z.B. 'Fehlender "
            "CSP-Header – betrifft 20 Seiten') statt sie pro URL zu wiederholen; "
            "nutze dafür das Feld 'grouped_by_theme'. Je Maßnahme: was genau zu "
            "tun ist (einmal, gilt für alle betroffenen Stellen), Anzahl/Beispiele "
            "betroffener Assets, grober Aufwand (S/M/L) und Verweis auf die "
            "Finding-IDs. Keine Wiederholung derselben Maßnahme pro URL. " + _GUARDRAIL
        ),
        offline=_offline_actions,
    ),
    Audience(
        id="prioritized",
        title="Priorisierte Schwachstellen",
        system=(
            "Du fasst die Schwachstellen für ein technisches Publikum zusammen. "
            "WICHTIG: Fasse identische Befunde über mehrere Seiten/Assets zu EINER "
            "Zeile zusammen (nutze 'grouped_by_theme') und gib stattdessen die "
            "Anzahl betroffener Stellen an – keine Auflistung pro URL. Ranke streng "
            "nach Risiko-Score und stelle das Ergebnis als priorisierte Tabelle dar "
            "(Schwachstelle, Severity, Score, Anzahl betroffener Stellen, CWE, "
            "Quelle). Knapp und präzise. " + _GUARDRAIL
        ),
        offline=_offline_prioritized,
    ),
]


def build_user_message(payload_json: str) -> str:
    return (
        "Hier sind die normalisierten Scan-Findings als JSON. Erstelle die "
        "angeforderte Sicht ausschliesslich auf Basis dieser Daten:\n\n"
        f"```json\n{payload_json}\n```"
    )
