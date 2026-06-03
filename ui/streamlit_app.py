"""Streamlit-UI (Phase 4).

Ziel aus Allowlist wählen, Scan starten, Live-Status, Findings-Tabelle,
Report generieren und als PDF/Markdown herunterladen.
"""

from __future__ import annotations

import os
import time

import httpx
import pandas as pd
import streamlit as st

API_URL = os.environ.get("API_URL", "http://api:8000")

st.set_page_config(page_title="VulMgmt – Lab Scanner", page_icon="🛡️", layout="wide")
st.title("🛡️ Web-App Vulnerability Scanner (Lab-only)")

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
_SEV_EMOJI = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵", "info": "⚪"}


def api_get(path: str):
    return httpx.get(f"{API_URL}{path}", timeout=10.0)


def api_post(path: str, json=None):
    return httpx.post(f"{API_URL}{path}", json=json, timeout=15.0)


# --- Sidebar: Health + Konfiguration ---------------------------------------
with st.sidebar:
    st.header("Konfiguration")
    try:
        h = api_get("/health").json()
        st.success(f"API ok · Engine-Modus: **{h.get('engine_mode')}**")
    except Exception as exc:  # noqa: BLE001
        st.error(f"API nicht erreichbar: {exc}")
        st.stop()

    targets = {}
    try:
        targets = api_get("/targets").json()
    except Exception:  # noqa: BLE001
        pass

    st.subheader("Ziel wählen (Allowlist)")
    host_options = [f"http://{h}:3000" for h in targets.get("hosts", [])]
    preset = st.selectbox("Freigegebene Ziele", options=host_options or ["–"])
    custom = st.text_input("oder eigenes Ziel (muss in Allowlist sein)", value="")
    target_url = custom.strip() or preset
    profile = st.selectbox("Scan-Profil", ["baseline", "full"])

    if st.button("🚀 Scan starten", type="primary", use_container_width=True):
        resp = api_post("/scans", json={"target_url": target_url, "profile": profile})
        if resp.status_code == 202:
            st.session_state["scan_id"] = resp.json()["id"]
            st.success(f"Scan gestartet: {resp.json()['id']}")
        else:
            st.error(f"Abgelehnt ({resp.status_code}): {resp.json().get('detail')}")

    st.caption("Nur Allowlist-Ziele sind erlaubt. Öffentliche Ziele werden abgelehnt.")


# --- Scan-Auswahl -----------------------------------------------------------
scans = []
try:
    scans = api_get("/scans").json()
except Exception:  # noqa: BLE001
    pass

scan_ids = [s["id"] for s in scans]
default = st.session_state.get("scan_id")
idx = scan_ids.index(default) if default in scan_ids else 0 if scan_ids else None

if not scan_ids:
    st.info("Noch keine Scans. Starte links einen Scan.")
    st.stop()

selected = st.selectbox(
    "Scan", scan_ids, index=idx or 0,
    format_func=lambda sid: next(
        (f"{s['status'].upper()} · {s['target_url']} · {sid[:8]}"
         for s in scans if s["id"] == sid), sid),
)

col_a, col_b = st.columns([1, 4])
with col_a:
    if st.button("🔄 Aktualisieren"):
        st.rerun()

detail = api_get(f"/scans/{selected}").json()
status_val = detail["status"]
badge = {"queued": "🕐", "running": "⏳", "done": "✅", "failed": "❌"}.get(status_val, "")
st.subheader(f"{badge} Status: {status_val}")
st.write({"Ziel": detail["target_url"], "Profil": detail["profile"],
          "Engines": detail.get("engines"), "Findings": detail.get("findings_count")})
if detail.get("error"):
    st.error(detail["error"])

# Auto-Refresh solange running/queued
if status_val in ("queued", "running"):
    time.sleep(2)
    st.rerun()


# --- Findings ---------------------------------------------------------------
if status_val == "done":
    findings = api_get(f"/scans/{selected}/findings").json()
    st.markdown("### Findings")
    if findings:
        rows = [{
            "Severity": f"{_SEV_EMOJI.get(f['severity'],'')} {f['severity']}",
            "_sort": _SEV_ORDER.get(f["severity"], 9),
            "Titel": f["title"], "Konfidenz": f["confidence"],
            "Prio": f["priority"], "CWE": ", ".join(f["cwe"]),
            "Engines": ", ".join(f["source_engines"]),
            "Assets": ", ".join(f["affected_assets"])[:60],
        } for f in findings]
        df = pd.DataFrame(rows).sort_values("_sort").drop(columns="_sort")
        st.dataframe(df, use_container_width=True, hide_index=True)
    else:
        st.info("Keine Findings.")

    # --- Assets ---
    assets = api_get(f"/scans/{selected}/assets").json()
    if assets:
        with st.expander(f"Beobachtete Assets ({len(assets)})"):
            st.dataframe(pd.DataFrame(assets), use_container_width=True, hide_index=True)

    # --- Report ---
    st.markdown("### Report")
    c1, c2 = st.columns(2)
    with c1:
        if st.button("📝 Report generieren", type="primary"):
            r = api_post(f"/scans/{selected}/report")
            if r.status_code == 202:
                st.success("Report wird generiert … gleich aktualisieren.")
            else:
                st.error(r.text)
    with c2:
        if st.button("🔄 Report laden"):
            st.rerun()

    rep = api_get(f"/scans/{selected}/report")
    if rep.status_code == 200 and rep.text.strip():
        pdf = api_get(f"/scans/{selected}/report.pdf")
        if pdf.status_code == 200:
            st.download_button("⬇️ PDF herunterladen", data=pdf.content,
                               file_name=f"report_{selected}.pdf",
                               mime="application/pdf")
        st.download_button("⬇️ Markdown herunterladen", data=rep.text,
                           file_name=f"report_{selected}.md", mime="text/markdown")
        with st.expander("Report-Vorschau (Markdown)", expanded=True):
            st.markdown(rep.text)
    else:
        st.caption("Noch kein Report generiert.")
