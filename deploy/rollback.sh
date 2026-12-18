#!/usr/bin/env bash
set -euo pipefail

if systemctl list-unit-files | grep -q '^l3ap-server\.service'; then
    systemctl disable --now l3ap-server.service || true
    rm -f /etc/systemd/system/l3ap-server.service
    systemctl daemon-reload
fi

echo "l3ap-server stopped and removed. /etc/l3ap and /opt/l3ap preserved for inspection (delete manually if desired)."
