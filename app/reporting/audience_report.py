"""Erzeugt zielgruppengerechte Sichten über den lokalen LLM-Layer (Ollama).

Fällt sauber auf deterministische Offline-Renderer zurück, wenn der lokale
LLM deaktiviert/nicht erreichbar ist oder ein Aufruf fehlschlägt.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from app.config import get_settings
from app.logging_conf import get_logger
from app.reporting.audiences import AUDIENCES, build_user_message, group_findings
from app.reporting.local_llm import OllamaClient

log = get_logger(__name__)


@dataclass
class AudienceView:
    audience: str
    title: str
    markdown: str
    model: str
    offline: bool


def generate_audience_views(payload: dict, client=None) -> list[AudienceView]:
    settings = get_settings()
    # Thematisch gebündelte Sicht zusätzlich mitgeben, damit das LLM gleichartige
    # Befunde über mehrere Assets zusammenfasst statt sie pro URL aufzuzählen.
    enriched = dict(payload)
    enriched["grouped_by_theme"] = group_findings(payload)
    payload_json = json.dumps(enriched, ensure_ascii=False, indent=2)

    # Client bestimmen: injiziert > Ollama (falls aktiviert & erreichbar) > offline.
    active_client = client
    if active_client is None and settings.local_llm_enabled:
        candidate = OllamaClient(
            settings.ollama_base_url, settings.ollama_model, settings.local_llm_timeout
        )
        if candidate.available():
            active_client = candidate
        else:
            log.info("local_llm_offline_fallback")

    user_msg = build_user_message(payload_json)
    views: list[AudienceView] = []
    for spec in AUDIENCES:
        if active_client is None:
            views.append(
                AudienceView(spec.id, spec.title, spec.offline(payload),
                             "offline-renderer", True)
            )
            continue
        try:
            md = active_client.generate(spec.system, user_msg)
            if not md:
                raise ValueError("leere Antwort vom lokalen LLM")
            model = getattr(active_client, "model", "local-llm")
            views.append(AudienceView(spec.id, spec.title, md, model, False))
        except Exception as exc:  # noqa: BLE001
            log.warning("audience_llm_failed", audience=spec.id, error=str(exc))
            views.append(
                AudienceView(spec.id, spec.title, spec.offline(payload),
                             "offline-renderer(fallback)", True)
            )
    return views
