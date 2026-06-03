"""Report-Generierung via Claude (Phase 3).

- Findings als strukturiertes JSON an Claude, Report als Markdown zurück.
- Prompt-Caching für die statischen Instruktionen (cache_control).
- Offline-Fallback: deterministischer Markdown-Renderer aus dem Payload, falls
  kein API-Key vorhanden ist (z.B. in Tests / lokalem Lab ohne Anthropic).
"""

from __future__ import annotations

import json

from app.config import get_settings
from app.logging_conf import get_logger
from app.reporting.prompt import SYSTEM_PROMPT, build_user_message

log = get_logger(__name__)


class GeneratedReport:
    def __init__(self, markdown: str, model: str, offline: bool):
        self.markdown = markdown
        self.model = model
        self.offline = offline


def generate_markdown(payload: dict, report_date: str, llm_client=None) -> GeneratedReport:
    settings = get_settings()
    is_demo = bool(payload.get("scan", {}).get("engines_used")) and any(
        "demo" in str(e) for e in payload["scan"]["engines_used"]
    )
    payload_json = json.dumps(payload, ensure_ascii=False, indent=2)
    user_msg = build_user_message(payload_json, report_date, demo=is_demo)

    # Kein API-Key und kein injizierter Client -> deterministischer Offline-Report.
    if llm_client is None and not settings.anthropic_api_key:
        log.info("report_offline_fallback")
        return GeneratedReport(
            markdown=render_offline(payload, report_date, demo=is_demo),
            model="offline-renderer",
            offline=True,
        )

    client = llm_client or _anthropic_client(settings.anthropic_api_key)
    resp = client.messages.create(
        model=settings.report_model,
        max_tokens=8000,
        system=[
            {
                "type": "text",
                "text": SYSTEM_PROMPT,
                # Statische Instruktionen cachen (Prompt-Caching).
                "cache_control": {"type": "ephemeral"},
            }
        ],
        messages=[{"role": "user", "content": user_msg}],
    )
    markdown = "".join(
        block.text for block in resp.content if getattr(block, "type", "") == "text"
    )
    return GeneratedReport(markdown=markdown, model=settings.report_model, offline=False)


def _anthropic_client(api_key: str):
    from anthropic import Anthropic  # lazy

    return Anthropic(api_key=api_key)


# --- Offline-Renderer (deterministisch, ohne LLM) ---------------------------


def render_offline(payload: dict, report_date: str, demo: bool = False) -> str:
    scan = payload["scan"]
    summary = payload["summary"]
    lines: list[str] = []
    a = lines.append

    a("# Vulnerability Assessment Report")
    if demo:
        a("\n> ⚠️ **DEMO-REPORT** – synthetische Beispieldaten, nicht für reale Bewertungen.")
    a("\n## 1. Header")
    a(f"- **TLP-Klassifizierung:** TLP:AMBER")
    a(f"- **Ziel:** {scan['target_url']}")
    a(f"- **Scan-ID:** {scan['id']}")
    a(f"- **Profil:** {scan['profile']}")
    a(f"- **Erstellungsdatum:** {report_date}")
    a(f"- **Eingesetzte Engines:** {', '.join(scan['engines_used']) or '–'}")

    a("\n## 2. Executive Summary")
    sc = summary["severity_counts"]
    a(
        f"Der Scan identifizierte **{summary['total_findings']} Findings** "
        f"(kritisch: {sc.get('critical',0)}, hoch: {sc.get('high',0)}, "
        f"mittel: {sc.get('medium',0)}, niedrig: {sc.get('low',0)}, "
        f"info: {sc.get('info',0)})."
    )
    if summary["single_source"]:
        a(
            "\n> **Single-Source-Hinweis:** Die Findings stützen sich auf nur eine "
            "Engine. Die Korroboration ist eingeschränkt (Konfidenz entsprechend "
            "vorsichtig bewerten)."
        )

    a("\n## 3. Wahrscheinlichste Angriffspfade (Attack Chains)")
    high = [f for f in payload["findings"] if f["severity"] in ("critical", "high")]
    if high:
        for f in high:
            ev = ", ".join(f["evidence_ids"])
            a(f"- *(abgeleitet, MEDIUM)* Einstieg über **{f['title']}** [{ev}] "
              f"kann zu weiterführender Kompromittierung führen.")
    else:
        a("- Keine hochpriorisierten Findings für eine belastbare Angriffskette.")

    a("\n## 4. Intelligence Judgments")
    for f in payload["findings"]:
        ev = ", ".join(f["evidence_ids"])
        a(f"- **{f['title']}** — Konfidenz: {f['confidence'].upper()}; "
          f"Implikation: {f['category']} [{ev}]")

    a("\n## 5. Risikobewertung")
    a("| Finding-ID | Titel | Likelihood | Impact | Score (/25) | Priorität |")
    a("|---|---|---|---|---|---|")
    for f in payload["findings"]:
        r = f["risk"]
        a(f"| {f['finding_id']} | {f['title']} | {r['likelihood']} | "
          f"{r['impact']} | {r['score']} | {f['priority']} |")

    a("\n## 6. Visibility Gaps & Limitationen")
    a(f"- Eingesetzte Engines: {', '.join(scan['engines_used']) or '–'}.")
    if summary["single_source"]:
        a("- Nur eine Evidenzquelle (Single-Source).")
    a("- Kein authentifizierter Scan; nur extern beobachtbare Oberfläche.")
    if demo:
        a("- DEMO-Lauf mit synthetischen Daten.")

    a("\n## 7. Betroffene Assets")
    a("| Asset-ID | Wert | Typ | Exposure |")
    a("|---|---|---|---|")
    for asset in payload["assets"]:
        exp = ", ".join(f"{k}={v}" for k, v in (asset["exposure"] or {}).items() if v)
        a(f"| {asset['asset_id']} | {asset['value']} | {asset['type']} | {exp or '–'} |")

    a("\n## 8. Findings (Detail)")
    for f in payload["findings"]:
        ev = ", ".join(f["evidence_ids"])
        a(f"\n### {f['finding_id']} – {f['title']}")
        a(f"- **Severity:** {f['severity']} | **Konfidenz:** {f['confidence']} "
          f"| **CWE:** {', '.join(f['cwe']) or '–'}")
        a(f"- **Betroffene Assets:** {', '.join(f['affected_assets']) or '–'}")
        a(f"- **Begründung:** Durch {', '.join(f['source_engines'])} verifiziert [{ev}].")
        a(f"- **Empfehlung:** {f['recommendation'] or 'Siehe Maßnahmenplan.'}")

    a("\n## 9. Maßnahmenplan")
    boxes = {
        "P0": "sofort (24–48h)",
        "P1": "innerhalb 1 Woche",
        "P2": "innerhalb 1 Monat",
        "P3": "nächstes Wartungsfenster",
    }
    for prio, box in boxes.items():
        items = [f for f in payload["findings"] if f["priority"] == prio]
        if items:
            a(f"\n**{prio}** ({box}):")
            for f in items:
                a(f"- {f['title']} ({', '.join(f['cwe']) or 'n/a'})")

    a("\n## 10. Quellenverzeichnis & Evidence Register")
    a("| Evidence-ID | Finding-ID | Engine | Locator | Auszug |")
    a("|---|---|---|---|---|")
    for ev in payload["evidence_register"]:
        excerpt = (ev["excerpt"] or "").replace("|", "\\|")[:80]
        a(f"| {ev['evidence_id']} | {ev['finding_id']} | {ev['source_engine']} | "
          f"{ev['locator']} | {excerpt} |")

    a("\n## 11. SOC Appendix: MITRE ATT&CK Mapping")
    attack = {
        "CWE-79": ("T1059.007", "JavaScript Execution (XSS-Kontext)"),
        "CWE-89": ("T1190", "Exploit Public-Facing Application (SQLi)"),
        "CWE-942": ("T1190", "Exploit Public-Facing Application (CORS)"),
        "CWE-200": ("T1592", "Gather Victim Host Information"),
        "CWE-693": ("T1190", "Exploit Public-Facing Application"),
    }
    a("| Finding-ID | CWE | ATT&CK-Technik | Hinweis |")
    a("|---|---|---|---|")
    for f in payload["findings"]:
        primary = f["cwe"][0] if f["cwe"] else None
        tech = attack.get(primary)
        if tech:
            a(f"| {f['finding_id']} | {primary} | {tech[0]} – {tech[1]} | abgeleitet (MEDIUM) |")
    return "\n".join(lines)
