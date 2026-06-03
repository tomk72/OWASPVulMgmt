"""Einheitliches Finding-Schema (Phase 2).

Engine-unabhängige, normalisierte Repräsentation eines Findings inkl. Evidenz
für volle Traceability im Report (Phase 3).
"""

from __future__ import annotations

import hashlib
from enum import Enum
from urllib.parse import urlsplit, urlunsplit

from pydantic import BaseModel, Field, computed_field


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {
            "critical": 5,
            "high": 4,
            "medium": 3,
            "low": 2,
            "info": 1,
        }[self.value]


class Confidence(str, Enum):
    HIGH = "high"      # dynamisch verifizierter Engine-Fakt (FIRM)
    MEDIUM = "medium"  # plausibel, teils abgeleitet
    LOW = "low"        # schwache Evidenz / Ableitung


class Priority(str, Enum):
    P0 = "P0"
    P1 = "P1"
    P2 = "P2"
    P3 = "P3"


class Evidence(BaseModel):
    """Ein konkreter Evidenz-Datensatz aus einer Engine."""

    source_engine: str
    locator: str = ""          # URL, Parameter, Template-ID o.ä.
    excerpt: str = ""          # kurzer maschinell erfasster Auszug
    reference: str | None = None


def normalize_url(raw: str) -> str:
    """Normalisiert eine URL für Dedup (Schema+Host lower, Pfad ohne / am Ende,
    ohne Query/Fragment)."""
    if not raw:
        return ""
    candidate = raw.strip()
    if "://" not in candidate:
        candidate = "http://" + candidate
    parts = urlsplit(candidate)
    scheme = (parts.scheme or "http").lower()
    netloc = parts.netloc.lower()
    path = parts.path.rstrip("/") or "/"
    return urlunsplit((scheme, netloc, path, "", ""))


def severity_to_priority(severity: Severity, confidence: Confidence) -> Priority:
    base = {
        Severity.CRITICAL: Priority.P0,
        Severity.HIGH: Priority.P1,
        Severity.MEDIUM: Priority.P2,
        Severity.LOW: Priority.P3,
        Severity.INFO: Priority.P3,
    }[severity]
    # Niedrige Konfidenz dämpft die Priorität (außer P0 bleibt P0 bei kritisch).
    if confidence == Confidence.LOW and base == Priority.P1:
        return Priority.P2
    return base


class Finding(BaseModel):
    title: str
    severity: Severity
    confidence: Confidence
    category: str
    finding_type: str = Field(
        default="", description="Engine-spezifischer Typ (pluginId/template-id)"
    )
    affected_assets: list[str] = Field(default_factory=list)
    cwe: list[str] = Field(default_factory=list)
    evidence: list[Evidence] = Field(default_factory=list)
    recommendation: str = ""
    normalized_url: str = ""

    @computed_field  # type: ignore[prop-decorator]
    @property
    def source_engines(self) -> list[str]:
        return sorted({e.source_engine for e in self.evidence})

    @computed_field  # type: ignore[prop-decorator]
    @property
    def priority(self) -> Priority:
        return severity_to_priority(self.severity, self.confidence)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def dedup_key(self) -> str:
        primary_cwe = self.cwe[0] if self.cwe else "NA"
        return f"{primary_cwe}|{self.normalized_url}|{self.finding_type}"

    @computed_field  # type: ignore[prop-decorator]
    @property
    def id(self) -> str:
        return "F-" + hashlib.sha1(self.dedup_key.encode()).hexdigest()[:10].upper()


class AssetType(str, Enum):
    DOMAIN = "domain"
    SUBDOMAIN = "subdomain"
    URL = "url"
    IP = "ip"


class Asset(BaseModel):
    value: str
    asset_type: AssetType
    exposure: dict = Field(default_factory=dict)  # ports, scheme, status, tech

    @computed_field  # type: ignore[prop-decorator]
    @property
    def id(self) -> str:
        return "A-" + hashlib.sha1(self.value.encode()).hexdigest()[:10].upper()
