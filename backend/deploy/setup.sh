#!/usr/bin/env bash
# ==============================================================================
# PQVault Backend: Single-Binary Provisioning Script (Ubuntu x86_64 / ARM64)
# Designed for 1 GB RAM micro VMs: SQLite WAL, MemoryMax=128M, systemd + cloudflared
# ==============================================================================

set -euo pipefail

APP_NAME="pqvault"
APP_USER="${APP_USER:-ubuntu}"
APP_DIR="${APP_DIR:-/opt/pqvault}"
APP_PORT="${APP_PORT:-8090}"
TUNNEL_SERVICE="pqvault-cloudflared"

if [ "$EUID" -ne 0 ]; then
  echo "Please run with sudo: sudo bash $0"
  exit 1
fi

echo "=== [1/4] Preparing directories in ${APP_DIR} ==="
install -d -o "${APP_USER}" -g "${APP_USER}" -m 0755 "${APP_DIR}" "${APP_DIR}/bin" "${APP_DIR}/data"

ENV_FILE="${APP_DIR}/.env"
if [ ! -f "${ENV_FILE}" ]; then
  echo "=== [2/4] Generating ${ENV_FILE} with fresh 256-bit keys ==="
  MASTER_KEY="${MASTER_KEY:-$(openssl rand -hex 32)}"
  JWT_SECRET="${JWT_SECRET:-$(openssl rand -hex 32)}"
  CORS_ORIGINS="${CORS_ALLOWED_ORIGINS:-http://localhost:5173}"
  cat > "${ENV_FILE}" <<EOF
LISTEN_HOST=127.0.0.1
PORT=${APP_PORT}
APP_ENV=production
DB_PATH=${APP_DIR}/data/pqvault.db
MASTER_KEY=${MASTER_KEY}
JWT_SECRET=${JWT_SECRET}
CORS_ALLOWED_ORIGINS=${CORS_ORIGINS}
ALLOW_SELF_SIGNUP=false
TRUST_PROXY=true
EOF
  chown "${APP_USER}:${APP_USER}" "${ENV_FILE}"
  chmod 0600 "${ENV_FILE}"
else
  echo "=== [2/4] Keeping existing ${ENV_FILE} ==="
fi

echo "=== [3/4] Configuring systemd service (${APP_NAME}.service) ==="
cat > "/etc/systemd/system/${APP_NAME}.service" <<EOF
[Unit]
Description=PQVault Go Secrets Server
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${APP_USER}
Group=${APP_USER}
WorkingDirectory=${APP_DIR}
EnvironmentFile=${ENV_FILE}
Environment=GOMEMLIMIT=64MiB
ExecStart=${APP_DIR}/bin/${APP_NAME}
Restart=always
RestartSec=3s
MemoryMax=128M
LimitNOFILE=8192
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
EOF

echo "=== [4/4] Configuring Cloudflare Tunnel (${TUNNEL_SERVICE}.service) ==="
if ! command -v cloudflared >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq
  apt-get install -y -qq curl ca-certificates gnupg lsb-release
  curl -fsSL https://pkg.cloudflare.com/cloudflare-main.gpg | tee /usr/share/keyrings/cloudflare-main.gpg >/dev/null
  echo "deb [signed-by=/usr/share/keyrings/cloudflare-main.gpg] https://pkg.cloudflare.com/cloudflared $(lsb_release -cs) main" > /etc/apt/sources.list.d/cloudflared.list
  apt-get update -qq
  apt-get install -y -qq cloudflared
fi

if [ -n "${CLOUDFLARE_TUNNEL_TOKEN:-}" ]; then
  cat > "/etc/systemd/system/${TUNNEL_SERVICE}.service" <<EOF
[Unit]
Description=Cloudflare Named Tunnel for PQVault
After=network-online.target ${APP_NAME}.service
Wants=network-online.target ${APP_NAME}.service

[Service]
Type=simple
User=${APP_USER}
Group=${APP_USER}
ExecStart=/usr/bin/cloudflared tunnel --no-autoupdate run --token ${CLOUDFLARE_TUNNEL_TOKEN}
Restart=always
RestartSec=5s

[Install]
WantedBy=multi-user.target
EOF
else
  cat > "/usr/local/bin/run-${TUNNEL_SERVICE}.sh" <<EOF
#!/usr/bin/env bash
set -uo pipefail
TUNNEL_URL_FILE="${APP_DIR}/tunnel_url.txt"
rm -f "\${TUNNEL_URL_FILE}"
echo "Starting Cloudflare Quick Tunnel for http://127.0.0.1:${APP_PORT}..."

cloudflared tunnel --no-autoupdate --url "http://127.0.0.1:${APP_PORT}" 2>&1 | while IFS= read -r line; do
  echo "\$line"
  if [[ "\$line" =~ (https://[a-zA-Z0-9.-]+\.trycloudflare\.com) ]]; then
    URL="\${BASH_REMATCH[1]}"
    echo "\$URL" > "\${TUNNEL_URL_FILE}"
    chmod 0644 "\${TUNNEL_URL_FILE}"
    echo "ACTIVE CLOUDFLARE TUNNEL URL: \$URL"
  fi
done
EOF
  chmod 0755 "/usr/local/bin/run-${TUNNEL_SERVICE}.sh"

  cat > "/etc/systemd/system/${TUNNEL_SERVICE}.service" <<EOF
[Unit]
Description=Cloudflare Quick Tunnel for PQVault
After=network-online.target ${APP_NAME}.service
Wants=network-online.target ${APP_NAME}.service

[Service]
Type=simple
User=${APP_USER}
Group=${APP_USER}
ExecStart=/usr/local/bin/run-${TUNNEL_SERVICE}.sh
Restart=always
RestartSec=5s

[Install]
WantedBy=multi-user.target
EOF
fi

systemctl daemon-reload
systemctl enable "${APP_NAME}" "${TUNNEL_SERVICE}"

if [ -x "${APP_DIR}/bin/${APP_NAME}" ]; then
  systemctl restart "${APP_NAME}"
  systemctl restart "${TUNNEL_SERVICE}"
  echo "Services started."
else
  echo "Host provisioned. Awaiting first binary deploy to ${APP_DIR}/bin/${APP_NAME}."
fi
