"""Datenbank-Setup (SQLAlchemy 2.0).

Lazy Engine: liest standardmäßig ``settings.database_url`` (PostgreSQL in
Compose). Für Tests/Dev kann via ``init_engine("sqlite://")`` umgestellt
werden. Findings & Asset-Inventar werden hier persistiert (Phase 2).
"""

from __future__ import annotations

from contextlib import contextmanager

from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import get_settings


class Base(DeclarativeBase):
    pass


_engine = None
_SessionLocal: sessionmaker | None = None


def init_engine(url: str | None = None, **kwargs):
    """(Re-)Initialisiert die Engine. Ohne ``url`` wird settings.database_url genutzt."""
    global _engine, _SessionLocal
    url = url or get_settings().database_url
    connect_args = {}
    if url.startswith("sqlite"):
        connect_args = {"check_same_thread": False}
        if ":memory:" in url or url == "sqlite://":
            kwargs.setdefault("poolclass", StaticPool)
    _engine = create_engine(url, future=True, connect_args=connect_args, **kwargs)
    _SessionLocal = sessionmaker(
        bind=_engine, autoflush=False, expire_on_commit=False, future=True
    )
    return _engine


def get_engine():
    if _engine is None:
        init_engine()
    return _engine


def init_db() -> None:
    # Modelle importieren, damit sie auf Base registriert sind.
    from app.db import models  # noqa: F401

    Base.metadata.create_all(bind=get_engine())


def get_sessionmaker() -> sessionmaker:
    if _SessionLocal is None:
        init_engine()
    return _SessionLocal  # type: ignore[return-value]


@contextmanager
def session_scope():
    session = get_sessionmaker()()
    try:
        yield session
        session.commit()
    except Exception:
        session.rollback()
        raise
    finally:
        session.close()
