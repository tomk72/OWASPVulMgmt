"""Zentrale Konfiguration aus Umgebungsvariablen (12-Factor, Secrets via .env)."""

from __future__ import annotations

from functools import lru_cache

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # Allgemein
    app_name: str = "owasp-vulmgmt"
    log_level: str = "INFO"
    log_json: bool = True

    # Authorization-Gate
    allowlist_path: str = Field(default="targets_allowlist.yaml")

    # Datenbank / Broker (Phase 1+)
    database_url: str = Field(
        default="postgresql+psycopg2://vulmgmt:vulmgmt@postgres:5432/vulmgmt"
    )
    redis_url: str = Field(default="redis://redis:6379/0")

    # Scan-Engines (Phase 1+)
    zap_base_url: str = Field(default="http://zap:8090")
    zap_api_key: str = Field(default="")

    # Scan-Orchestrierung (Phase 1)
    # ENGINE_MODE: "real" (Subprozesse/ZAP-Daemon) oder "demo" (synthetische Daten)
    engine_mode: str = Field(default="real")
    enable_zap_active_scan: bool = Field(default=True)
    enable_subfinder: bool = Field(default=True)
    nuclei_timeout: int = Field(default=900)
    zap_timeout: int = Field(default=1200)
    celery_task_always_eager: bool = Field(default=False)

    # Report-Layer (Phase 3)
    anthropic_api_key: str = Field(default="")
    report_model: str = Field(default="claude-sonnet-4-6")
    report_output_dir: str = Field(default="/data/reports")

    # Lokaler LLM-Aufbereitungs-Layer (Ollama / Mistral) – zielgruppengerechte
    # Sichten. Bleibt offline-fähig: ist Ollama nicht erreichbar, greift ein
    # deterministischer Offline-Renderer.
    local_llm_enabled: bool = Field(default=True)
    ollama_base_url: str = Field(default="http://ollama:11434")
    ollama_model: str = Field(default="mistral")
    local_llm_timeout: int = Field(default=180)


@lru_cache
def get_settings() -> Settings:
    return Settings()
