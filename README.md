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

## Status: Phasen 0–4 implementiert

- **Phase 0** – Authorization-Gate, docker-compose, Healthcheck, Logging
- **Phase 1** – Scan-Orchestrierung: FastAPI-Endpoints, Celery-Tasks, ZAP +
  Nuclei + subfinder/httpx, Status-Tracking, Timeouts
- **Phase 2** – Normalisierung: einheitliches Finding-Schema, Engine-Adapter
  mit CWE-Mapping, Deduplizierung, Persistenz (PostgreSQL) + Asset-Inventar
- **Phase 3** – Report-Layer: Claude (Prompt-Caching, strukturiertes JSON →
  Markdown), 11-Sektionen-Report mit Guardrails, WeasyPrint → PDF
- **Phase 4** – Streamlit-UI: Ziel wählen, Scan starten, Live-Status,
  Findings-Tabelle, Report-Generierung + PDF/Markdown-Download

### Demo-Modus (ohne Engine-Container testbar)

Mit `ENGINE_MODE=demo` läuft die **komplette Pipeline** (Normalisierung,
Dedup, Persistenz, Report, UI) gegen realistische, synthetische Beispieldaten
(Juice-Shop-typische Findings) – ideal zum Testen ohne ZAP/Nuclei. Demo-Läufe
werden im Report deutlich als synthetisch markiert. Default ist `real`.

Ist kein `ANTHROPIC_API_KEY` gesetzt, erzeugt ein deterministischer
**Offline-Renderer** denselben 11-Sektionen-Report (für Tests/Air-Gap).

### Zielgruppengerechte Aufbereitung (lokales Mistral via Ollama)

Zusätzlich zum ausführlichen Report bereitet ein **lokales LLM (Mistral via
Ollama)** den Befund für drei Zielgruppen auf – die Findings bleiben dabei
lokal:

- **Executive Summary** – nicht-technisch, Risiko-Ampel, Top-Risiken, Empfehlung
- **Handlungsempfehlungen** – konkrete, nach P0–P3 priorisierte Maßnahmen
- **Priorisierte Schwachstellen** – technische Rangliste nach Risiko-Score

Beide Wege grunden auf demselben Finding-JSON (keine erfundenen Inhalte, volle
Traceability per Finding-ID). Ist Ollama nicht erreichbar, greift ein
deterministischer Offline-Renderer.

**Ollama-Anbindung – zwei Varianten:**

- **A) Ollama läuft bereits auf dem Host** (empfohlen): Default. `.env` setzt
  `OLLAMA_BASE_URL=http://host.docker.internal:11434`; api/worker erreichen die
  Host-Instanz (auf Linux via `host-gateway`). Modell auf dem Host bereitstellen:
  `ollama pull mistral`. Der Ollama-Container wird **nicht** gestartet.
- **B) Containerisierte Ollama:** `docker compose --profile ollama up -d` und in
  `.env` `OLLAMA_BASE_URL=http://ollama:11434` setzen, dann
  `docker compose exec ollama ollama pull mistral`.

Abruf: in der UI unter „Zielgruppengerechte Aufbereitung" (Tabs) oder per API
`GET /scans/{id}/report/audiences` und `GET /scans/{id}/report/audience/{audience}`.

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
│   ├── main.py                 # FastAPI-App + alle Endpoints
│   ├── config.py               # Settings aus Umgebungsvariablen
│   ├── logging_conf.py         # structlog-Konfiguration
│   ├── security/authorization.py   # Allowlist-Gate (nicht umgehbar)
│   ├── schemas/finding.py      # Finding-/Asset-Schema (Pydantic v2)
│   ├── scanners/               # Engine-Runner: zap, nuclei, discovery, demo
│   ├── normalize/              # Adapter, CWE-Mapping, Dedup
│   ├── db/                     # SQLAlchemy: base, models, repository
│   ├── services/               # Orchestrierung: scan_service, report_service
│   ├── workers/                # Celery-App + Tasks
│   └── reporting/              # payload, prompt, generator (Claude), pdf
├── ui/
│   └── streamlit_app.py        # Streamlit-UI (Phase 4)
└── tests/                      # 29 Tests: Gate, Normalisierung, Pipeline, API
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

## Smoke-Test (gegen laufenden Stack)

Nach `docker compose up` prüft ein Skript den End-to-End-Fluss (Health → Scan →
Findings → Report → Zielgruppen-Sichten):

```bash
scripts/smoke.sh http://juice-shop:3000
# oder gegen ein anderes Allowlist-Ziel:
API_URL=http://localhost:8000 scripts/smoke.sh https://crm.kutschi.consulting
```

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

## Nutzung (Web-UI & API)

**Streamlit-UI:** http://localhost:8501 – Ziel aus der Allowlist wählen, Scan
starten, Live-Status verfolgen, Findings-Tabelle ansehen, Report generieren
und als PDF/Markdown herunterladen.

**Ziel-URL & Port:** Die UI schlägt je Host eine sinnvolle Default-URL vor
(`juice-shop` → `http://juice-shop:3000`, externe Hosts → `https://host`) und
lässt Schema/Port frei anpassen. Es gibt **keinen** hart kodierten Port – ein
Ziel muss tatsächlich auf dem gewählten Port lauschen, sonst läuft der Scan in
den Timeout.

**Scan-Profile:**
- `baseline` – schnell: ZAP Spider + passive Checks, kein aktiver Scan, keine
  Subdomain-Enumeration. Empfohlen für den ersten Durchlauf.
- `full` – gründlich: ZAP Active Scan + subfinder/httpx-Discovery. Kann je nach
  Ziel **viele Minuten** dauern (Status bleibt entsprechend lange `running`).

Hängende/abgestürzte Läufe werden nach Ablauf der maximalen Scan-Dauer
automatisch als `failed` markiert; laufende Scans lassen sich in der UI per
„Scan abbrechen" bzw. `POST /scans/{id}/cancel` stoppen.

**API-Endpoints:**

| Methode & Pfad                  | Zweck                                  |
|---------------------------------|----------------------------------------|
| `GET  /health`                  | Healthcheck                            |
| `GET  /targets`                 | Allowlist (für UI)                     |
| `POST /scans`                   | Scan anlegen (Gate-geprüft) + enqueuen |
| `GET  /scans`                   | Scans auflisten                        |
| `GET  /scans/{id}`              | Status                                 |
| `GET  /scans/{id}/findings`     | Findings                               |
| `GET  /scans/{id}/assets`       | Asset-Inventar                         |
| `POST /scans/{id}/cancel`       | Laufenden Scan abbrechen               |
| `POST /scans/{id}/report`       | Report generieren                      |
| `GET  /scans/{id}/report`       | Report (Markdown)                      |
| `GET  /scans/{id}/report.pdf`   | Report (PDF-Download)                  |
| `GET  /scans/{id}/report/audiences`          | Zielgruppen-Sichten (Liste) |
| `GET  /scans/{id}/report/audience/{audience}`| Sicht (executive/actions/prioritized) |

Schneller Demo-Durchlauf ohne Engines:

```bash
echo "ENGINE_MODE=demo" >> .env
docker compose up -d --build
# UI: http://localhost:8501  → Ziel "http://juice-shop:3000" → Scan starten
```

## Roadmap / Ausblick

- ✅ **Phasen 0–4** implementiert und getestet (29 Tests, `pytest`)
- Nächste Schritte: authentifizierte Scans (ZAP-Context/Session), zusätzliche
  Engines, Scan-Scheduling, Multi-User-Auth fürs Frontend.
