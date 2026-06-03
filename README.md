# OSS Web-App Vulnerability Scanning & Reporting Stack (Laborumgebung)

Open-Source-Orchestrierung bestehender Scan-Engines (OWASP ZAP, Nuclei,
subfinder, httpx) mit Normalisierung der Findings und LLM-gestütztem
Reporting (Anthropic Claude). **Die Scan-Engines werden nicht selbst
implementiert**, sondern als Container bzw. Subprozesse eingebunden.

> ⚠️ **Nur für autorisierte, isolierte Laborumgebungen.** Das System scannt
> ausschließlich Ziele, die explizit in `targets_allowlist.yaml` freigegeben
> sind. Die Allowlist-Prüfung (Authorization-Gate) ist nicht umgehbar und
> per Default auf private IP-Ranges / localhost beschränkt.

---

## Status: Phase 0 – Gerüst & Sicherheit

Diese Phase liefert das lauffähige Grundgerüst:

- Repo-Struktur + `docker-compose` mit allen Services
- `.env.example` für Secrets
- **Authorization-Gate** (`targets_allowlist.yaml` + `app/security/authorization.py`)
- Healthcheck-Endpoint + strukturiertes Logging (structlog)
- OWASP Juice Shop als lokales Test-Ziel im Compose-Stack

Die Scan-Orchestrierung (Phase 1), Normalisierung (Phase 2), der Report-Layer
(Phase 3) und die Streamlit-UI (Phase 4) sind als klar getrennte Module
vorbereitet, aber noch nicht implementiert. `POST /scans` liefert in Phase 0
nur das Ergebnis der Allowlist-Prüfung zurück (Authorization-Gate-Demo).

---

## Architektur

```
ZAP + Nuclei + subfinder + httpx   ← Scan-Engines (Docker / Subprozesse)
        │
   FastAPI (REST) ──► Celery Worker ──► Redis (Queue)
        │
   Normalisierung → einheitliches Finding-Schema (Pydantic) → PostgreSQL
        │
   Claude API (Report) → WeasyPrint (PDF)
        │
   Streamlit UI (Scan starten, Status, Report-Download)
```

## Repo-Struktur

```
OWASPVulMgmt/
├── docker-compose.yml          # Alle Services (Lab-only)
├── .env.example                # Secrets-Vorlage (echte .env wird ignoriert)
├── targets_allowlist.yaml      # Authorization-Gate: erlaubte Ziele
├── requirements.txt
├── docker/
│   ├── backend.Dockerfile      # FastAPI-Image
│   └── worker.Dockerfile       # Celery-Worker inkl. nuclei/httpx/subfinder
├── app/
│   ├── main.py                 # FastAPI-App, Healthcheck, /scans (Gate-Demo)
│   ├── config.py               # Settings aus Umgebungsvariablen
│   ├── logging_conf.py         # structlog-Konfiguration
│   ├── security/
│   │   └── authorization.py    # Allowlist-Gate (nicht umgehbar)
│   ├── schemas/                # Pydantic-Schemata (Phase 2)
│   ├── scanners/               # Engine-Adapter (Phase 1/2)
│   ├── workers/                # Celery-App + Tasks (Phase 1)
│   └── reporting/              # Claude-Report-Layer (Phase 3)
├── ui/
│   └── streamlit_app.py        # Streamlit-UI (Phase 4, Platzhalter)
└── tests/
    └── test_authorization.py   # Tests für das Authorization-Gate
```

---

## Setup

### 1. Voraussetzungen
- Docker + Docker Compose v2
- Optional für lokale Entwicklung: Python 3.12

### 2. Secrets konfigurieren

```bash
cp .env.example .env
# .env editieren: mindestens POSTGRES_PASSWORD und (für Phase 3) ANTHROPIC_API_KEY
```

Die echte `.env` ist in `.gitignore` und wird nie committet.

### 3. Allowlist prüfen

`targets_allowlist.yaml` enthält per Default nur localhost, private
IP-Ranges und den Compose-internen Hostnamen `juice-shop`. Nur hier
gelistete Ziele dürfen gescannt werden.

### 4. Stack starten

```bash
docker compose up -d --build
```

Services:

| Service       | Port (Host)     | Beschreibung                          |
|---------------|-----------------|---------------------------------------|
| `api`         | 8000            | FastAPI Backend                       |
| `worker`      | –               | Celery Worker (Scan-Jobs)             |
| `redis`       | 6379            | Celery Broker / Result-Backend        |
| `postgres`    | 5432            | Findings & Asset-Inventar             |
| `zap`         | 8090            | OWASP ZAP im Daemon/API-Mode          |
| `streamlit`   | 8501            | UI (Phase 4)                          |
| `juice-shop`  | 3000            | OWASP Juice Shop (Lab-Test-Ziel)      |

### 5. Healthcheck

```bash
curl http://localhost:8000/health
# {"status":"ok",...}
```

### 6. Authorization-Gate testen

```bash
# Erlaubt (Juice Shop im Lab):
curl -s -X POST http://localhost:8000/scans \
  -H 'Content-Type: application/json' \
  -d '{"target_url":"http://juice-shop:3000","profile":"baseline"}'

# Abgelehnt (öffentliches Ziel):
curl -s -X POST http://localhost:8000/scans \
  -H 'Content-Type: application/json' \
  -d '{"target_url":"https://example.com","profile":"baseline"}'
# -> 403 mit klarer Fehlermeldung
```

---

## Tests

```bash
pip install -r requirements.txt
pytest -q
```

Die Tests decken das Authorization-Gate ab (Allowlist-Treffer, Ablehnung
öffentlicher Ziele, DNS-Rebinding-Schutz, ungültige Eingaben).

---

## Sicherheitsmodell (Authorization-Gate)

1. **Default-Deny:** Ohne expliziten Allowlist-Eintrag wird jeder Scan abgelehnt.
2. **Lab-only by default:** Nur localhost und private IP-Ranges
   (RFC 1918, loopback) sind vorkonfiguriert.
3. **DNS-Rebinding-Schutz:** Hostnamen werden aufgelöst; alle aufgelösten
   IPs müssen ebenfalls erlaubt (privat/gelistet) sein.
4. **Nicht umgehbar:** Jeder Scan-Request läuft serverseitig durch
   `AuthorizationGate.authorize()`. Es gibt keinen Codepfad, der einen Scan
   ohne diese Prüfung startet.

---

## Roadmap

- **Phase 0** ✅ Gerüst & Sicherheit (diese Phase)
- **Phase 1** Scan-Orchestrierung (ZAP, Nuclei, subfinder, httpx via Celery)
- **Phase 2** Normalisierung (einheitliches Finding-Schema, Dedup, Persistenz)
- **Phase 3** Report-Layer (Claude → Markdown → WeasyPrint-PDF)
- **Phase 4** Streamlit-UI & End-to-End-Test gegen Juice Shop
