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
[ -f /etc/noobzvpns/panel-version ] || echo "v1.0.0-panel" > /etc/noobzvpns/panel-version
# Halaman pendamping SlowDNS + update otomatis (file dari master repo;
# dilewati tanpa gagal bila belum ada di master)
RAW="https://raw.githubusercontent.com/roodyzain7/noobzvpns/master"
fetch() { curl -fsSL --max-time 60 -o "$2" "$RAW/$1" 2>/dev/null; }
if fetch slowdns-output.py /tmp/slowdns-output.py && python3 -m py_compile /tmp/slowdns-output.py 2>/dev/null; then
  install -m 755 /tmp/slowdns-output.py /usr/local/bin/slowdns-output.py
  fetch slowdns-output.example.json /etc/noobzvpns/slowdns-output.example.json || true
  fetch slowdns-output.service /etc/systemd/system/slowdns-output.service || true
fi
if fetch roodyzain-panel-update.sh /tmp/roodyzain-panel-update.sh && bash -n /tmp/roodyzain-panel-update.sh; then
  install -m 755 /tmp/roodyzain-panel-update.sh /usr/local/bin/roodyzain-panel-update.sh
  fetch roodyzain-panel-update.service /etc/systemd/system/roodyzain-panel-update.service || true
  fetch roodyzain-panel-update.timer /etc/systemd/system/roodyzain-panel-update.timer || true
fi
fetch install-panel.sh /usr/local/bin/install-panel.sh && chmod 755 /usr/local/bin/install-panel.sh || true
# Binary SlowDNS gabungan ROODYZAIN (HC + 1FTunnel + DNSTT DeemXray, UDP 53).
# Di repo dikemas gzip+base64 terpotong; rakit + verifikasi SHA-256 dulu.
# Dilewati tanpa gagal bila belum ada di master. Service TIDAK diaktifkan
# otomatis: domain nameserver + kunci per VPS harus diisi dulu
# (contoh unit: slowdns-roodyzain.service.example).
if fetch slowdns-roodyzain/slowdns-roodyzain.sha256 /tmp/slowdns-roodyzain.sha256; then
  ok=1
  : > /tmp/slowdns-roodyzain.gz.b64
  for p in 1 2 3 4; do
    fetch "slowdns-roodyzain/slowdns-roodyzain.gz.b64.part$p" "/tmp/slowdns-part$p" || ok=0
    cat "/tmp/slowdns-part$p" >> /tmp/slowdns-roodyzain.gz.b64 2>/dev/null || ok=0
  done
  if [ "$ok" = 1 ] && base64 -d /tmp/slowdns-roodyzain.gz.b64 2>/dev/null | gzip -dc > /tmp/slowdns-roodyzain 2>/dev/null \
     && echo "$(awk '{print $1}' /tmp/slowdns-roodyzain.sha256)  /tmp/slowdns-roodyzain" | sha256sum -c - >/dev/null 2>&1; then
    install -m 755 /tmp/slowdns-roodyzain /usr/local/bin/slowdns-roodyzain
    fetch slowdns-roodyzain.service.example /etc/noobzvpns/slowdns-roodyzain.service.example || true
    echo "Binary SlowDNS ROODYZAIN terpasang: /usr/local/bin/slowdns-roodyzain"
  else
    echo "Binary SlowDNS ROODYZAIN: rakit/verifikasi gagal, dilewati"
  fi
  rm -f /tmp/slowdns-roodyzain.gz.b64 /tmp/slowdns-roodyzain /tmp/slowdns-roodyzain.sha256 /tmp/slowdns-part1 /tmp/slowdns-part2 /tmp/slowdns-part3 /tmp/slowdns-part4
fi
rm -f /tmp/slowdns-output.py /tmp/roodyzain-panel-update.sh
systemctl daemon-reload
systemctl enable noobzvpns-api >/dev/null 2>&1 || true
systemctl restart noobzvpns-api
[ -f /etc/systemd/system/slowdns-output.service ] && systemctl enable --now slowdns-output.service >/dev/null 2>&1 || true
[ -f /etc/systemd/system/roodyzain-panel-update.timer ] && systemctl enable --now roodyzain-panel-update.timer >/dev/null 2>&1 || true
sleep 2
IP="$(curl -fsSL --max-time 10 https://api.ipify.org || hostname -I | awk '{print $1}')"
echo ""
echo "Panel ROODYZAIN terpasang."
echo "Buka : http://$IP:3000/panel/"
echo "Password: $PASS"
echo "Login lalu Start Installation untuk pasang HAProxy+Nginx+Xray+NoobzVPN."
echo "Halaman SlowDNS: isi /etc/noobzvpns/slowdns-output.json (contoh: slowdns-output.example.json),"
echo "lalu routing nginx /slowdns/ ke 127.0.0.1:3001 sesudah Start Installation (belum otomatis)."
echo "SlowDNS gabungan: binary di /usr/local/bin/slowdns-roodyzain; isi domain+kunci"
echo "di /etc/noobzvpns/slowdns-roodyzain.service.example lalu pasang sebagai service"
echo "slowdns-roodyzain (delegasi NS slow/x1ft/dnstt ke VPS ini dulu)."
echo "Update otomatis: timer roodyzain-panel-update cek release repo tiap 6 jam."
