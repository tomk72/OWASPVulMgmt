"""Authorization-Gate.

Zentrale, nicht umgehbare Prüfung: Ein Scan darf nur gegen Ziele laufen, die
explizit in ``targets_allowlist.yaml`` freigegeben sind. Jeder Scan-Request
muss durch :meth:`AuthorizationGate.authorize` laufen.

Sicherheitsmodell:
- Default-Deny: ohne Allowlist-Treffer wird abgelehnt.
- Hostname-Matching ist exakt (case-insensitive), keine Wildcards.
- DNS-Rebinding-Schutz: Hostnamen werden aufgelöst; ist ``private_only`` aktiv
  bzw. ``allow_public`` deaktiviert, müssen *alle* aufgelösten IPs in einem
  erlaubten Bereich liegen. Damit nützt ein gelisteter Hostname nichts, wenn
  er auf eine öffentliche/nicht erlaubte IP zeigt.
"""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import yaml


class AuthorizationError(Exception):
    """Wird ausgelöst, wenn ein Ziel nicht autorisiert ist."""


@dataclass(frozen=True)
class AllowlistConfig:
    private_only: bool = True
    allow_public: bool = False
    hosts: frozenset[str] = field(default_factory=frozenset)
    cidrs: tuple[ipaddress._BaseNetwork, ...] = ()

    @classmethod
    def from_dict(cls, data: dict) -> "AllowlistConfig":
        hosts = frozenset(
            str(h).strip().lower() for h in (data.get("hosts") or []) if str(h).strip()
        )
        cidrs: list[ipaddress._BaseNetwork] = []
        for entry in data.get("cidrs") or []:
            cidrs.append(ipaddress.ip_network(str(entry).strip(), strict=False))
        return cls(
            private_only=bool(data.get("private_only", True)),
            allow_public=bool(data.get("allow_public", False)),
            hosts=hosts,
            cidrs=tuple(cidrs),
        )


@dataclass(frozen=True)
class AuthorizationResult:
    target_url: str
    hostname: str
    resolved_ips: tuple[str, ...]
    matched_rule: str


# Resolver-Hook: in Tests monkeypatch-bar, ohne echtes DNS zu treffen.
def _resolve(hostname: str) -> list[str]:
    infos = socket.getaddrinfo(hostname, None)
    # sockaddr[0] ist die IP für AF_INET/AF_INET6
    return sorted({info[4][0] for info in infos})


class AuthorizationGate:
    """Prüft Scan-Ziele gegen die Allowlist."""

    def __init__(self, config: AllowlistConfig, resolver=_resolve):
        self._config = config
        self._resolve = resolver

    @classmethod
    def from_file(cls, path: str | Path, resolver=_resolve) -> "AuthorizationGate":
        path = Path(path)
        if not path.exists():
            # Fail-closed: ohne Allowlist-Datei ist nichts autorisiert.
            raise AuthorizationError(
                f"Allowlist-Datei nicht gefunden: {path}. "
                "Ohne Allowlist ist kein Scan autorisiert (Default-Deny)."
            )
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        if not isinstance(data, dict):
            raise AuthorizationError("Allowlist-Datei hat ein ungültiges Format.")
        return cls(AllowlistConfig.from_dict(data), resolver=resolver)

    # -- interne Helfer -------------------------------------------------------

    def _ip_allowed(self, ip: ipaddress._BaseAddress) -> bool:
        in_cidr = any(ip in net for net in self._config.cidrs)
        if self._config.private_only or not self._config.allow_public:
            is_local = ip.is_private or ip.is_loopback or ip.is_link_local
            if not is_local:
                # Öffentliche IP -> nur erlaubt, wenn allow_public UND
                # explizit per CIDR gelistet.
                return self._config.allow_public and in_cidr
        return in_cidr

    @staticmethod
    def _extract_hostname(target_url: str) -> str:
        candidate = target_url.strip()
        if "://" not in candidate:
            candidate = "http://" + candidate
        parts = urlsplit(candidate)
        host = parts.hostname
        if not host:
            raise AuthorizationError(f"Kein gültiger Host in Ziel-URL: {target_url!r}")
        return host.lower()

    # -- öffentliche API ------------------------------------------------------

    def authorize(self, target_url: str) -> AuthorizationResult:
        """Autorisiert ein Ziel oder wirft :class:`AuthorizationError`."""
        if not target_url or not str(target_url).strip():
            raise AuthorizationError("Leere Ziel-URL ist nicht erlaubt.")

        hostname = self._extract_hostname(str(target_url))

        # Fall A: Ziel ist bereits eine IP-Adresse.
        try:
            literal_ip = ipaddress.ip_address(hostname)
        except ValueError:
            literal_ip = None

        if literal_ip is not None:
            if not self._ip_allowed(literal_ip):
                raise AuthorizationError(
                    f"Ziel-IP {hostname} ist nicht in der Allowlist freigegeben "
                    f"(Lab-only / private_only={self._config.private_only})."
                )
            return AuthorizationResult(
                target_url=str(target_url),
                hostname=hostname,
                resolved_ips=(hostname,),
                matched_rule=f"cidr:{hostname}",
            )

        # Fall B: Hostname. Exakter Allowlist-Treffer ist Pflicht.
        if hostname not in self._config.hosts:
            raise AuthorizationError(
                f"Host '{hostname}' ist nicht in der Allowlist (hosts) freigegeben. "
                "Trage das Ziel in targets_allowlist.yaml ein, falls autorisiert."
            )

        # IPs best-effort auflösen (für Ergebnis/Logging und den Lab-only-Check).
        try:
            resolved = self._resolve(hostname)
            resolve_error: OSError | None = None
        except OSError as exc:
            resolved = []
            resolve_error = exc

        if self._config.allow_public:
            # Explizit gelisteter Hostname gilt als autorisiertes Ziel; der
            # Eintrag IST die Freigabe (unabhängig von der aufgelösten IP).
            return AuthorizationResult(
                target_url=str(target_url),
                hostname=hostname,
                resolved_ips=tuple(resolved),
                matched_rule=f"host:{hostname}:public-authorized",
            )

        # Lab-only (allow_public=false): strikter DNS-Rebinding-Schutz –
        # alle aufgelösten IPs müssen erlaubt (privat/gelistet) sein.
        if resolve_error is not None:
            raise AuthorizationError(
                f"Host '{hostname}' konnte nicht aufgelöst werden: {resolve_error}."
            ) from resolve_error
        if not resolved:
            raise AuthorizationError(
                f"Host '{hostname}' lieferte keine IP-Adresse (nicht autorisierbar)."
            )

        for ip_str in resolved:
            ip = ipaddress.ip_address(ip_str)
            if not self._ip_allowed(ip):
                raise AuthorizationError(
                    f"Host '{hostname}' löst auf nicht erlaubte IP {ip_str} auf "
                    "(möglicher DNS-Rebinding-Versuch). Scan abgelehnt."
                )

        return AuthorizationResult(
            target_url=str(target_url),
            hostname=hostname,
            resolved_ips=tuple(resolved),
            matched_rule=f"host:{hostname}",
        )

    def is_authorized(self, target_url: str) -> bool:
        try:
            self.authorize(target_url)
            return True
        except AuthorizationError:
            return False
