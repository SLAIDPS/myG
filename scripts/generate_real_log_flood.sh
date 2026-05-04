#!/usr/bin/env bash
set -euo pipefail

COUNT="${1:-200}"
WEB_URL="${WEB_URL:-http://127.0.0.1/}"
WORK_DIR="${WORK_DIR:-/tmp/slaid-real-flood}"

mkdir -p "$WORK_DIR"

echo "Generating real host log flood with count=$COUNT"

echo "1. Writing syslog/journald events via logger"
for i in $(seq 1 "$COUNT"); do
  logger -p user.info "SLAID real-flood info event $i"
  logger -p authpriv.notice "SLAID real-flood auth-style event $i" || true
done

echo "2. Generating filesystem/process activity for auditd if enabled"
for i in $(seq 1 "$COUNT"); do
  file="$WORK_DIR/file-$i.txt"
  printf 'event-%s %s\n' "$i" "$(date --iso-8601=seconds 2>/dev/null || date)" > "$file"
  cat "$file" > /dev/null
  rm -f "$file"
done

echo "3. Generating optional web access if a local web server is present"
for i in $(seq 1 "$COUNT"); do
  curl -fsS "$WEB_URL?seq=$i" > /dev/null 2>&1 || true
done

echo "4. Generating suspicious web requests if a local web server is present"
curl -fsS "${WEB_URL}?q=' OR 1=1" > /dev/null 2>&1 || true
curl -fsS "${WEB_URL}<script>alert(1)</script>" > /dev/null 2>&1 || true
curl -fsS "${WEB_URL}../../etc/passwd" > /dev/null 2>&1 || true

echo "5. Generating auth noise through sudo if available"
for i in $(seq 1 5); do
  sudo -k >/dev/null 2>&1 || true
  sudo -n true >/dev/null 2>&1 || true
done

echo "Real log flood complete."
echo "If audit/web volumes still look low, your host may not have auditd or a local web server enabled."
