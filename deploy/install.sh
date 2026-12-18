#!/usr/bin/env bash
set -euo pipefail

# Installs l3ap/2 on an isolated test port without touching existing VPN services.
# Usage: sudo bash install.sh /path/to/libl3ap.so /path/to/fullchain.pem /path/to/privkey.pem

LIB_SRC="${1:?path to libl3ap.so required}"
CERT_SRC="${2:?path to fullchain.pem required}"
KEY_SRC="${3:?path to privkey.pem required}"
REPO_DIR="$(cd "$(dirname "$0")/.." && pwd)"

if ! id -u l3ap >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin l3ap
fi

install -d -m 0755 /opt/l3ap/lib /opt/l3ap/transport
install -d -m 0750 -o root -g l3ap /etc/l3ap

install -m 0755 "$LIB_SRC" /opt/l3ap/lib/libl3ap.so
install -m 0644 "$REPO_DIR/transport/l3ap_bridge.py" /opt/l3ap/transport/l3ap_bridge.py
install -m 0644 "$REPO_DIR/transport/l3ap_node.py" /opt/l3ap/transport/l3ap_node.py
install -m 0640 -o root -g l3ap "$CERT_SRC" /etc/l3ap/fullchain.pem
install -m 0640 -o root -g l3ap "$KEY_SRC" /etc/l3ap/privkey.pem

if [ ! -f /etc/l3ap/config.json ]; then
    PSK="$(openssl rand -hex 32)"
    sed "s/REPLACE_WITH_64_HEX_CHARS_FROM_OPENSSL_RAND_HEX_32/$PSK/" \
        "$REPO_DIR/deploy/config.example.json" > /etc/l3ap/config.json
    chown root:l3ap /etc/l3ap/config.json
    chmod 0640 /etc/l3ap/config.json
    echo "generated /etc/l3ap/config.json (PSK hidden; edit decoy_upstream_port and listen_port if needed)"
fi

if [ ! -d /opt/l3ap/venv ]; then
    python3 -m venv /opt/l3ap/venv
fi
/opt/l3ap/venv/bin/pip install --upgrade pip >/dev/null
/opt/l3ap/venv/bin/pip install -r "$REPO_DIR/lab/requirements.txt" >/dev/null

install -m 0644 "$REPO_DIR/deploy/l3ap-server.service" /etc/systemd/system/l3ap-server.service
systemctl daemon-reload
echo "installed. review /etc/l3ap/config.json, open your test port (e.g. 18443/tcp,udp), then: systemctl enable --now l3ap-server"
