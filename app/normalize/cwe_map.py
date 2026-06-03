"""CWE-Mapping und Severity-Normalisierung für Engine-Adapter (Phase 2)."""

from __future__ import annotations

from app.schemas.finding import Severity

# Nuclei-Severity-Strings -> einheitliche Severity
_NUCLEI_SEVERITY = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "info": Severity.INFO,
    "unknown": Severity.INFO,
}

# ZAP-Risk-Codes (riskcode als String) -> Severity
_ZAP_RISK = {
    "3": Severity.HIGH,
    "2": Severity.MEDIUM,
    "1": Severity.LOW,
    "0": Severity.INFO,
}


def nuclei_severity(value: str | None) -> Severity:
    return _NUCLEI_SEVERITY.get((value or "").lower(), Severity.INFO)


def zap_severity(riskcode: str | int | None) -> Severity:
    return _ZAP_RISK.get(str(riskcode), Severity.INFO)


# ZAP liefert CWE i.d.R. direkt als cweid. Für Nuclei und als Fallback dient
# ein Mapping über Tags/Template-Namen auf gängige CWEs.
_KEYWORD_CWE: dict[str, str] = {
    "sql-injection": "CWE-89",
    "sqli": "CWE-89",
    "xss": "CWE-79",
    "cross-site-scripting": "CWE-79",
    "lfi": "CWE-22",
    "path-traversal": "CWE-22",
    "rce": "CWE-94",
    "command-injection": "CWE-78",
    "ssrf": "CWE-918",
    "open-redirect": "CWE-601",
    "cors": "CWE-942",
    "csrf": "CWE-352",
    "xxe": "CWE-611",
    "ssti": "CWE-1336",
    "idor": "CWE-639",
    "default-login": "CWE-1392",
    "exposure": "CWE-200",
    "disclosure": "CWE-200",
    "misconfig": "CWE-16",
    "missing-csp": "CWE-693",
    "csp": "CWE-693",
    "clickjacking": "CWE-1021",
    "hsts": "CWE-319",
    "cookie": "CWE-614",
    "outdated": "CWE-1104",
    "cve": "CWE-1395",
}


def cwe_from_keywords(*sources: object) -> list[str]:
    """Leitet CWE(s) aus Tags/Namen/IDs ab. Liefert eindeutige, sortierte Liste."""
    haystack_parts: list[str] = []
    for src in sources:
        if src is None:
            continue
        if isinstance(src, (list, tuple, set)):
            haystack_parts.extend(str(x) for x in src)
        else:
            haystack_parts.append(str(src))
    haystack = " ".join(haystack_parts).lower()
    found: list[str] = []
    for keyword, cwe in _KEYWORD_CWE.items():
        if keyword in haystack and cwe not in found:
            found.append(cwe)
    return found


def normalize_cwe_id(value: object) -> str | None:
    """Normalisiert eine CWE-Angabe ('79', 79, 'CWE-79') -> 'CWE-79'."""
    if value is None:
        return None
    s = str(value).strip().upper()
    if not s or s in {"-1", "CWE--1"}:
        return None
    if s.startswith("CWE-"):
        s = s[4:]
    if not s.isdigit():
        return None
    return f"CWE-{s}"
