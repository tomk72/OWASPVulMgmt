# Celery-Worker-Image inkl. ProjectDiscovery-Tools (nuclei, httpx, subfinder).
# Die Scan-Engines werden NICHT selbst implementiert, sondern als Binaries
# eingebunden und in Phase 1 als Subprozesse aufgerufen.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
        curl \
        unzip \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# ProjectDiscovery-Tools (vorkompilierte Binaries, pin auf konkrete Versionen).
ARG TARGETARCH=amd64
ARG NUCLEI_VERSION=3.3.7
ARG HTTPX_VERSION=1.6.10
ARG SUBFINDER_VERSION=2.6.7
RUN set -eux; \
    base="https://github.com/projectdiscovery"; \
    curl -sSL "$base/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_${TARGETARCH}.zip" -o /tmp/nuclei.zip; \
    curl -sSL "$base/httpx/releases/download/v${HTTPX_VERSION}/httpx_${HTTPX_VERSION}_linux_${TARGETARCH}.zip" -o /tmp/httpx.zip; \
    curl -sSL "$base/subfinder/releases/download/v${SUBFINDER_VERSION}/subfinder_${SUBFINDER_VERSION}_linux_${TARGETARCH}.zip" -o /tmp/subfinder.zip; \
    unzip -o /tmp/nuclei.zip -d /usr/local/bin nuclei; \
    unzip -o /tmp/httpx.zip -d /usr/local/bin httpx; \
    unzip -o /tmp/subfinder.zip -d /usr/local/bin subfinder; \
    chmod +x /usr/local/bin/nuclei /usr/local/bin/httpx /usr/local/bin/subfinder; \
    rm -f /tmp/*.zip; \
    nuclei -version

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Phase 1 ersetzt diesen Platzhalter durch den echten Celery-Worker-Start:
#   celery -A app.workers.celery_app worker --loglevel=INFO
CMD ["python", "-c", "print('Worker-Image bereit. Celery-Tasks folgen in Phase 1.'); import time; time.sleep(2**31)"]
