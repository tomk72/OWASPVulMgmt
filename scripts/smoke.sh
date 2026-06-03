#!/usr/bin/env bash
# Smoke-Test gegen einen laufenden Stack (docker compose up).
# Prüft Health, startet einen Scan, wartet auf Abschluss, zeigt Findings und
# erzeugt den Report inkl. zielgruppengerechter Sichten.
#
# Nutzung:
#   scripts/smoke.sh [ZIEL-URL]
#   API_URL=http://localhost:8000 scripts/smoke.sh http://juice-shop:3000
set -euo pipefail

API="${API_URL:-http://localhost:8000}"
TARGET="${1:-http://juice-shop:3000}"
PROFILE="${PROFILE:-baseline}"

jqpy() { python3 -c "import sys,json; d=json.load(sys.stdin); print($1)"; }

echo "== Health =="
curl -fsS "$API/health"; echo

echo "== Scan starten ($TARGET, Profil $PROFILE) =="
SID=$(curl -fsS -X POST "$API/scans" -H 'Content-Type: application/json' \
  -d "{\"target_url\":\"$TARGET\",\"profile\":\"$PROFILE\"}" | jqpy 'd["id"]')
echo "Scan-ID: $SID"

echo -n "== Warte auf Abschluss "
for _ in $(seq 1 200); do
  ST=$(curl -fsS "$API/scans/$SID" | jqpy 'd["status"]')
  case "$ST" in
    done) echo " -> done ==";  break ;;
    failed) echo " -> failed =="; curl -fsS "$API/scans/$SID"; echo; exit 1 ;;
    *) echo -n "."; sleep 3 ;;
  esac
done

echo "== Findings =="
curl -fsS "$API/scans/$SID/findings" | \
  jqpy 'f"{len(d)} Findings" + "".join(chr(10)+" - "+x["severity"]+": "+x["title"] for x in d)'
echo

echo "== Report generieren =="
curl -fsS -X POST "$API/scans/$SID/report" >/dev/null
sleep 3

echo "== Zielgruppen-Sichten =="
curl -fsS "$API/scans/$SID/report/audiences"; echo
echo "--- Executive Summary ---"
curl -fsS "$API/scans/$SID/report/audience/executive"; echo

echo "== Smoke OK (Scan $SID) =="
