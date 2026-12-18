#!/usr/bin/env bash
set -euo pipefail

PORT="${1:-18443}"
HOST="${2:-127.0.0.1}"

systemctl is-active --quiet l3ap-server
echo "service: active"

ss -tulnp | grep -E ":${PORT}\b" || { echo "port ${PORT} not listening"; exit 1; }
echo "sockets: ok (${PORT})"

# Active probe check: unauthenticated GET must match decoy upstream status/body.
curl -k --http2 -sS -o /tmp/l3ap_probe.body -w "h2_root_status=%{http_code} size=%{size_download}\n" "https://${HOST}:${PORT}/"
curl -k --http2 -sS -o /tmp/l3ap_probe404.body -w "h2_tunnel_status=%{http_code} size=%{size_download}\n" "https://${HOST}:${PORT}/api/v1/sync"
rm -f /tmp/l3ap_probe.body /tmp/l3ap_probe404.body
