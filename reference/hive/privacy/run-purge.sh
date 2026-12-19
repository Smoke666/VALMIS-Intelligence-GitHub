#!/bin/bash
set -Eeuo pipefail
umask 077

BASE="/volume1/valmis-private/maintenance/privacy-retention"
APP="/volume1/valmis-defense-proxy/app"
PY="/usr/local/bin/python3.9"

exec 9>"$BASE/purge.lock"
flock -n 9 || exit 1

REPORT="$BASE/http-retention-report.json"
TMP="$(mktemp "$BASE/.http-retention-XXXXXX")"

trap 'rm -f "$TMP"' EXIT

echo "=== PURGE HTTP ORDINAIRE ==="

sudo -u http "$PY" -B \
    "$APP/http_retention.py" --apply > "$TMP"

mv -f "$TMP" "$REPORT"
cat "$REPORT"

echo "=== SIMULATION LOGIN GUARD ==="

# Maintien en simulation jusqu'a validation
# du registre de protection des investigations.
"$PY" -B "$BASE/login_retention.py" --simulate

echo "=== INTEGRITE SQLITE ==="

sudo -u http sqlite3 \
    /volume1/valmis-defense-proxy/data/http-details.sqlite \
    "PRAGMA integrity_check;"

echo "=== ACTUALISATION DU RAPPORT ==="

"$PY" -B "$BASE/retention.py"
"$PY" -B "$BASE/publish.py"

echo "=== TRAITEMENT TERMINE ==="
