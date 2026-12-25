#!/usr/bin/env bash
# Lightweight Linux log shipper for Mini-SIEM.
# Authenticates using a scoped `ingest`-only API key (never an admin token).
# Usage:
#   SIEM_URL="https://siem.example.com" SIEM_API_KEY="msiem_xxx" \
#     ./ship_logs.sh auth /var/log/auth.log
#   SIEM_URL="https://siem.example.com" SIEM_API_KEY="msiem_xxx" \
#     ./ship_logs.sh nginx /var/log/nginx/access.log
#   SIEM_URL="https://siem.example.com" SIEM_API_KEY="msiem_xxx" \
#     ./ship_logs.sh journal sshd

set -euo pipefail

: "${SIEM_URL:?Set SIEM_URL (e.g. https://siem.example.com)}"
: "${SIEM_API_KEY:?Set SIEM_API_KEY to a scoped ingest key (msiem_...)}"

PARSER="${1:-auto}"
SOURCE="${2:-}"
ENDPOINT="${SIEM_URL%/}/api/ingest/raw"

send_line() {
  local line="$1"
  [ -z "$line" ] && return 0
  # Safely JSON-encode line using python3 if available (avoids jq dependency).
  local payload
  payload="$(python3 -c 'import json,sys; print(json.dumps({"parser": sys.argv[1], "line": sys.stdin.read().rstrip("\n")}))' "$PARSER" <<< "$line")"
  curl -fsS -m 5 -X POST "$ENDPOINT" \
    -H "Authorization: Bearer ${SIEM_API_KEY}" \
    -H "Content-Type: application/json" \
    --data "$payload" >/dev/null || echo "[shipper] WARN: failed to forward line to $ENDPOINT" >&2
}

if [ "$PARSER" = "journal" ]; then
  UNIT="${SOURCE:-ssh}"
  PARSER="auth"
  echo "[shipper] Streaming journalctl -u ${UNIT} -> ${ENDPOINT}"
  journalctl -f -n 0 -u "$UNIT" -o short-iso | while IFS= read -r line; do
    send_line "$line"
  done
else
  if [ -z "$SOURCE" ] || [ ! -f "$SOURCE" ]; then
    echo "Usage: $0 <auth|nginx|suricata|auto> <log-file-path> | journal <systemd-unit>" >&2
    exit 1
  fi
  echo "[shipper] Tailing ${SOURCE} (parser=${PARSER}) -> ${ENDPOINT}"
  tail -n 0 -F "$SOURCE" | while IFS= read -r line; do
    send_line "$line"
  done
fi
