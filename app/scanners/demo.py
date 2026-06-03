"""Demo-/Offline-Engine-Modus (ENGINE_MODE=demo).

Liefert realistische, an OWASP Juice Shop angelehnte Roh-Outputs, damit die
komplette Pipeline (Normalisierung, Dedup, Persistenz, Report, UI) ohne die
schweren Engine-Container end-to-end getestet werden kann.

WICHTIG: Diese Daten sind SYNTHETISCH und nur zum Testen des Flows. Scans im
Demo-Modus werden im Report deutlich als solche markiert.
"""

from __future__ import annotations

from app.scanners.base import RawResult


def demo_zap_alerts(target_url: str) -> RawResult:
    alerts = [
        {
            "name": "Cross Site Scripting (Reflected)",
            "riskcode": "3",
            "confidence": "3",
            "url": f"{target_url}/rest/products/search?q=test",
            "param": "q",
            "cweid": "79",
            "pluginId": "40012",
            "evidence": "<script>alert(1)</script>",
            "description": "Reflektiertes XSS in Suchparameter q.",
            "solution": "Ausgabe kontextabhängig kodieren; CSP einsetzen.",
            "reference": "https://owasp.org/www-community/attacks/xss/",
        },
        {
            "name": "Content Security Policy (CSP) Header Not Set",
            "riskcode": "2",
            "confidence": "2",
            "url": target_url,
            "param": "",
            "cweid": "693",
            "pluginId": "10038",
            "evidence": "",
            "description": "Kein CSP-Header gesetzt.",
            "solution": "Content-Security-Policy-Header konfigurieren.",
            "reference": "https://developer.mozilla.org/docs/Web/HTTP/CSP",
        },
        {
            "name": "Cross-Domain Misconfiguration (CORS)",
            "riskcode": "2",
            "confidence": "2",
            "url": f"{target_url}/api/",
            "param": "Access-Control-Allow-Origin",
            "cweid": "942",
            "pluginId": "10098",
            "evidence": "Access-Control-Allow-Origin: *",
            "description": "Permissive CORS-Konfiguration erlaubt beliebige Origins.",
            "solution": "Erlaubte Origins explizit einschränken.",
            "reference": "https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny",
        },
    ]
    return RawResult("zap", ok=True, raw=alerts)


def demo_nuclei_results(target_url: str) -> RawResult:
    results = [
        {
            "template-id": "sql-injection-error-based",
            "matched-at": f"{target_url}/rest/products/search?q=%27",
            "host": target_url,
            "matcher-name": "mysql-error",
            "info": {
                "name": "Error-Based SQL Injection",
                "severity": "high",
                "tags": ["sqli", "injection"],
                "classification": {"cwe-id": ["CWE-89"]},
                "remediation": "Prepared Statements / parametrisierte Queries verwenden.",
                "reference": ["https://owasp.org/www-community/attacks/SQL_Injection"],
            },
        },
        {
            "template-id": "missing-csp",
            "matched-at": target_url,
            "host": target_url,
            "matcher-name": "csp-missing",
            "info": {
                "name": "Missing Content-Security-Policy Header",
                "severity": "low",
                "tags": ["misconfig", "csp"],
                "classification": {"cwe-id": ["CWE-693"]},
                "remediation": "CSP-Header setzen.",
            },
        },
        {
            "template-id": "exposed-swagger-api",
            "matched-at": f"{target_url}/api-docs",
            "host": target_url,
            "matcher-name": "swagger-ui",
            "info": {
                "name": "Exposed Swagger/OpenAPI Documentation",
                "severity": "info",
                "tags": ["exposure", "disclosure"],
                "classification": {"cwe-id": ["CWE-200"]},
                "remediation": "API-Dokumentation in Produktion nicht öffentlich exponieren.",
            },
        },
    ]
    return RawResult("nuclei", ok=True, raw=results)
