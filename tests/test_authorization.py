"""Tests für das Authorization-Gate (Phase 0)."""

import ipaddress

import pytest

from app.security.authorization import (
    AllowlistConfig,
    AuthorizationError,
    AuthorizationGate,
)


def make_gate(resolved: dict[str, list[str]] | None = None, **overrides):
    """Gate mit fixem In-Memory-Resolver (kein echtes DNS)."""
    resolved = resolved or {}
    config = AllowlistConfig.from_dict(
        {
            "private_only": True,
            "allow_public": False,
            "hosts": ["localhost", "juice-shop"],
            "cidrs": ["127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
            **overrides,
        }
    )

    def resolver(hostname: str) -> list[str]:
        if hostname in resolved:
            return resolved[hostname]
        raise OSError(f"unbekannter Host: {hostname}")

    return AuthorizationGate(config, resolver=resolver)


def test_private_ip_literal_allowed():
    gate = make_gate()
    result = gate.authorize("http://10.0.0.5:3000")
    assert result.hostname == "10.0.0.5"
    assert result.matched_rule.startswith("cidr:")


def test_public_ip_literal_rejected():
    gate = make_gate()
    with pytest.raises(AuthorizationError):
        gate.authorize("http://8.8.8.8")


def test_listed_host_with_private_resolution_allowed():
    gate = make_gate(resolved={"juice-shop": ["172.18.0.4"]})
    result = gate.authorize("http://juice-shop:3000")
    assert result.matched_rule == "host:juice-shop"
    assert result.resolved_ips == ("172.18.0.4",)


def test_unlisted_host_rejected():
    gate = make_gate(resolved={"example.com": ["10.0.0.1"]})
    with pytest.raises(AuthorizationError):
        gate.authorize("https://example.com")


def test_dns_rebinding_listed_host_resolving_public_rejected():
    # Hostname ist gelistet, löst aber auf eine öffentliche IP auf -> abgelehnt.
    gate = make_gate(resolved={"juice-shop": ["93.184.216.34"]})
    with pytest.raises(AuthorizationError, match="DNS-Rebinding"):
        gate.authorize("http://juice-shop")


def test_mixed_resolution_one_public_rejected():
    gate = make_gate(resolved={"juice-shop": ["172.18.0.4", "1.2.3.4"]})
    with pytest.raises(AuthorizationError):
        gate.authorize("http://juice-shop")


def test_empty_target_rejected():
    gate = make_gate()
    with pytest.raises(AuthorizationError):
        gate.authorize("")


def test_url_without_scheme_handled():
    gate = make_gate(resolved={"localhost": ["127.0.0.1"]})
    result = gate.authorize("localhost:8080")
    assert result.hostname == "localhost"


def test_is_authorized_bool_api():
    gate = make_gate(resolved={"juice-shop": ["10.1.2.3"]})
    assert gate.is_authorized("http://juice-shop") is True
    assert gate.is_authorized("https://google.com") is False


def test_allow_public_listed_host_allowed_regardless_of_ip():
    # allow_public=True: explizit gelisteter Hostname ist erlaubt, egal welche
    # (auch öffentliche) IP er auflöst – der Eintrag IST die Freigabe.
    gate = make_gate(
        resolved={"secdrills.com": ["185.158.133.1"]},
        allow_public=True,
        private_only=False,
        hosts=["secdrills.com"],
        cidrs=["10.0.0.0/8"],
    )
    result = gate.authorize("https://secdrills.com")
    assert result.matched_rule == "host:secdrills.com:public-authorized"
    assert result.resolved_ips == ("185.158.133.1",)


def test_allow_public_unlisted_host_still_rejected():
    gate = make_gate(
        resolved={"evil.example": ["203.0.113.9"]},
        allow_public=True,
        private_only=False,
        hosts=["secdrills.com"],
        cidrs=["10.0.0.0/8"],
    )
    with pytest.raises(AuthorizationError):
        gate.authorize("https://evil.example")


def test_allow_public_ip_literal_still_requires_cidr():
    # Auch bei allow_public muss ein IP-LITERAL in einem CIDR stehen.
    gate = make_gate(
        allow_public=True, private_only=False,
        hosts=["secdrills.com"], cidrs=["10.0.0.0/8"],
    )
    with pytest.raises(AuthorizationError):
        gate.authorize("http://8.8.8.8")


def test_missing_allowlist_file_fails_closed(tmp_path):
    with pytest.raises(AuthorizationError):
        AuthorizationGate.from_file(tmp_path / "does-not-exist.yaml")
