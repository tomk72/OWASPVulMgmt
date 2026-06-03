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
    lines = ["## Konkrete Handlungsempfehlungen"]
    boxes = {
        "P0": "sofort (24–48h)",
        "P1": "diese Woche",
        "P2": "diesen Monat",
        "P3": "nächstes Wartungsfenster",
    }
    any_item = False
    for prio, box in boxes.items():
        items = [f for f in payload["findings"] if f["priority"] == prio]
        if not items:
            continue
        any_item = True
        lines.append(f"\n### {prio} – {box}")
        for f in items:
            rec = f["recommendation"] or "Maßnahme gemäß CWE-Empfehlung umsetzen."
            lines.append(
                f"- **{f['title']}** ({', '.join(f['cwe']) or 'n/a'}) – "
                f"Aufwand {_effort(f['severity'])} · Assets: "
                f"{', '.join(f['affected_assets']) or '–'} [{f['finding_id']}]"
            )
            lines.append(f"    - Maßnahme: {rec}")
    if not any_item:
        lines.append("\nKeine offenen Maßnahmen.")
    return "\n".join(lines)


def _offline_prioritized(payload: dict) -> str:
    ranked = sorted(payload["findings"], key=lambda f: -f["risk"]["score"])
    lines = [
        "## Priorisierte Schwachstellen",
        "| # | Schwachstelle | Severity | Risiko (/25) | CWE | Quelle | ID |",
        "|---|---|---|---|---|---|---|",
    ]
    for i, f in enumerate(ranked, 1):
        lines.append(
            f"| {i} | {f['title']} | {f['severity']} | {f['risk']['score']} | "
            f"{', '.join(f['cwe']) or '–'} | {', '.join(f['source_engines'])} | "
            f"{f['finding_id']} |"
        )
    if not ranked:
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
            "mit Zeitbox. Je Maßnahme: was genau zu tun ist, betroffene Assets, "
            "grober Aufwand (S/M/L) und Verweis auf die Finding-ID. " + _GUARDRAIL
        ),
        offline=_offline_actions,
    ),
    Audience(
        id="prioritized",
        title="Priorisierte Schwachstellen",
        system=(
            "Du fasst die Schwachstellen für ein technisches Publikum zusammen. "
            "Gruppiere verwandte Findings, ranke streng nach Risiko-Score und "
            "stelle das Ergebnis als priorisierte Tabelle/Liste dar (Severity, "
            "Score, CWE, Quelle, ID). Knapp und präzise. " + _GUARDRAIL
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
