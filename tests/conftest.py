"""Test-Konfiguration: SQLite-In-Memory + Demo-Engine + Celery-Eager."""

import os

# Muss VOR dem Import der App-Module gesetzt sein (lru_cache auf Settings).
os.environ.setdefault("DATABASE_URL", "sqlite://")
os.environ.setdefault("ENGINE_MODE", "demo")
os.environ.setdefault("CELERY_TASK_ALWAYS_EAGER", "true")
os.environ.setdefault("ANTHROPIC_API_KEY", "")
os.environ.setdefault("LOCAL_LLM_ENABLED", "false")
os.environ.setdefault("LOG_JSON", "false")

import pytest

from app.db.base import init_db, init_engine


@pytest.fixture(autouse=True)
def fresh_db():
    # Frische In-Memory-DB pro Test.
    init_engine("sqlite://")
    init_db()
    yield
