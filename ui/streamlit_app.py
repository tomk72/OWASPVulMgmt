"""Streamlit-UI – Platzhalter (volle Implementierung in Phase 4).

Zeigt in Phase 0 die Allowlist und prüft die API-Erreichbarkeit, damit der
Service im Compose-Stack lauffähig ist.
"""

from __future__ import annotations

import os

import httpx
import streamlit as st
import yaml

API_URL = os.environ.get("API_URL", "http://api:8000")
ALLOWLIST_PATH = os.environ.get("ALLOWLIST_PATH", "targets_allowlist.yaml")

st.set_page_config(page_title="VulMgmt – Lab Scanner", page_icon="🛡️")
st.title("🛡️ Web-App Vulnerability Scanner (Lab)")
st.caption("Phase 0 – Gerüst. Scan-UI folgt in Phase 4.")

# API-Health
try:
    resp = httpx.get(f"{API_URL}/health", timeout=3.0)
    if resp.status_code == 200:
        st.success(f"API erreichbar: {resp.json()}")
    else:
        st.error(f"API-Healthcheck fehlgeschlagen: HTTP {resp.status_code}")
except Exception as exc:  # noqa: BLE001
    st.warning(f"API nicht erreichbar ({API_URL}): {exc}")

# Allowlist anzeigen
st.subheader("Autorisierte Ziele (Allowlist)")
try:
    with open(ALLOWLIST_PATH, encoding="utf-8") as fh:
        allow = yaml.safe_load(fh) or {}
    st.json(allow)
except FileNotFoundError:
    st.info("Allowlist-Datei im UI-Container nicht gemountet.")

st.info(
    "In Phase 4 kannst du hier ein Ziel aus der Allowlist wählen, einen Scan "
    "starten, den Live-Status sehen und den PDF-Report herunterladen."
)
