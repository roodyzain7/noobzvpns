#!/bin/bash
# ROODYZAIN Panel NoobzVPN - installer satu perintah
# Pakai: bash install-panel.sh [password-panel]
set -e
[ "$(id -u)" = "0" ] || { echo "Jalankan sebagai root"; exit 1; }
PASS="${1:-}"
if [ -z "$PASS" ]; then
  PASS="zain$(head -c 3 /dev/urandom | od -An -tx1 | tr -d ' \n')"
fi
URL="https://github.com/roodyzain7/noobzvpns/releases/download/v1.0.0-panel/noobzvpns-api.gz"
SHA="831006e3900857e431089ee7fa38c75d6b579a8aae5db7597f8c30fa3b30bc42"
export DEBIAN_FRONTEND=noninteractive
command -v curl >/dev/null || { apt-get update -qq && apt-get install -y -qq curl ca-certificates; }
mkdir -p /etc/noobzvpns
echo "Download panel..."
curl -fsSL --max-time 300 -o /tmp/noobzvpns-api.gz "$URL"
echo "$SHA  /tmp/noobzvpns-api.gz" | sha256sum -c -
gzip -dc /tmp/noobzvpns-api.gz > /etc/noobzvpns/noobzvpns-api
chmod 755 /etc/noobzvpns/noobzvpns-api
rm -f /tmp/noobzvpns-api.gz
if [ ! -f /etc/noobzvpns/.env ]; then
  SALT="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  printf 'PORT=3000\nAPI_PASSWORD=%s\nSERVICE_MODE=panel\nKEY_SALT=%s\n' "$PASS" "$SALT" > /etc/noobzvpns/.env
  chmod 600 /etc/noobzvpns/.env
else
  PASS="(password lama di /etc/noobzvpns/.env)"
fi
cat > /etc/systemd/system/noobzvpns-api.service <<'EOF'
[Unit]
Description=Noobzvpns API
After=network.target
[Service]
Type=simple
User=root
WorkingDirectory=/etc/noobzvpns
ExecStart=/etc/noobzvpns/noobzvpns-api
Restart=always
RestartSec=5
Environment=NODE_ENV=production
LimitNOFILE=65535
[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable noobzvpns-api >/dev/null 2>&1 || true
systemctl restart noobzvpns-api
sleep 2
IP="$(curl -fsSL --max-time 10 https://api.ipify.org || hostname -I | awk '{print $1}')"
echo ""
echo "Panel ROODYZAIN terpasang."
echo "Buka : http://$IP:3000/panel/"
echo "Password: $PASS"
echo "Login lalu Start Installation untuk pasang HAProxy+Nginx+Xray+NoobzVPN."
