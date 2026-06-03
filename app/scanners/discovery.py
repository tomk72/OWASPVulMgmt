"""Asset-/Subdomain-Discovery via subfinder + httpx (Phase 1).

Deckt das CORS/Subdomain-Szenario ab: subfinder findet Subdomains, httpx
probed Liveness/Ports/Tech. Liefert normalisierte Assets.
"""

from __future__ import annotations

import json
import subprocess
from urllib.parse import urlsplit

from app.scanners.base import run_command
from app.schemas.finding import Asset, AssetType


def _hostname(target_url: str) -> str:
    candidate = target_url if "://" in target_url else "http://" + target_url
    return urlsplit(candidate).hostname or target_url


def run_subfinder(domain: str, binary: str = "subfinder", timeout: int = 300) -> list[str]:
    cmd = [binary, "-d", domain, "-silent", "-all"]
    try:
        proc = run_command(cmd, timeout=timeout)
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return []
    return [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]


def run_httpx(hosts: list[str], binary: str = "httpx", timeout: int = 300) -> list[dict]:
    if not hosts:
        return []
    cmd = [binary, "-json", "-silent", "-status-code", "-tech-detect", "-title"]
    try:
        proc = run_command(cmd, timeout=timeout, input_text="\n".join(hosts))
    except (subprocess.TimeoutExpired, FileNotFoundError):
        return []
    out: list[dict] = []
    for line in (proc.stdout or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def discover_assets(target_url: str, enable_subfinder: bool = True) -> list[Asset]:
    host = _hostname(target_url)
    assets: dict[str, Asset] = {}

    # Basis-Asset: das Ziel selbst.
    assets[target_url] = Asset(
        value=target_url,
        asset_type=AssetType.URL,
        exposure={"role": "scan-target"},
    )

    candidate_hosts = {host}
    if enable_subfinder and not _is_ip(host) and "." in host:
        for sub in run_subfinder(host):
            candidate_hosts.add(sub)

    for probe in run_httpx(sorted(candidate_hosts)):
        url = probe.get("url") or probe.get("input") or ""
        value = url or probe.get("host") or ""
        if not value:
            continue
        is_sub = value != target_url and host in value
        assets[value] = Asset(
            value=value,
            asset_type=AssetType.SUBDOMAIN if is_sub else AssetType.URL,
            exposure={
                "status_code": probe.get("status_code"),
                "port": probe.get("port"),
                "scheme": probe.get("scheme"),
                "tech": probe.get("tech") or probe.get("technologies"),
                "title": probe.get("title"),
            },
        )
    return list(assets.values())


def _is_ip(host: str) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False
