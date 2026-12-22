#!/bin/bash
# ROODYZAIN Panel NoobzVPN - installer satu perintah
# Pakai: bash install-panel.sh [password-panel] [domain-panel]
# Domain boleh juga lewat env RZ_DOMAIN; bila diisi, SlowDNS + konverter
# disiapkan otomatis (kunci, config, unit, inbound sesudah Start
# Installation lewat update pertama). Record NS Cloudflare tetap manual.
set -e
[ "$(id -u)" = "0" ] || { echo "Jalankan sebagai root"; exit 1; }
# Cek awal: binary panel/SlowDNS/core Xray semuanya x86_64 + systemd.
ARCH="$(uname -m)"
if [ "$ARCH" != "x86_64" ]; then
  echo "ERROR: arsitektur $ARCH tidak didukung, installer ini khusus x86_64"
  exit 1
fi
if [ ! -d /run/systemd/system ] || ! command -v systemctl >/dev/null; then
  echo "ERROR: systemd tidak jalan di VPS ini, installer butuh systemd"
  exit 1
fi
OS_ID="?"
[ -f /etc/os-release ] && OS_ID="$(. /etc/os-release; echo "${ID:-?} ${VERSION_ID:-}")"
case "$OS_ID" in
  debian*|ubuntu*) echo "OS: $OS_ID (x86_64, systemd OK)" ;;
  *) echo "PERINGATAN: OS $OS_ID belum teruji, yang didukung Debian/Ubuntu" ;;
esac
# Port yang dipakai stack panel; terpakai = peringatan (install ulang
# memang begitu), ketutup firewall provider tidak bisa dicek dari sini.
if command -v ss >/dev/null; then
  for spec in "80/tcp" "443/tcp" "53/udp" "8443/tcp" "8880/tcp" "3000/tcp"; do
    port="${spec%/*}"; proto="${spec#*/}"
    if [ "$proto" = udp ]; then flag=-lun; else flag=-ltn; fi
    if ss $flag 2>/dev/null | awk '{print $5}' | grep -qE "[:.]$port$"; then
      echo "PERINGATAN: port $spec sudah dipakai proses lain di VPS ini"
    fi
  done
  echo "Pastikan firewall/security group provider membuka: 80/tcp 443/tcp 53/udp 8443/tcp 8880/tcp, dan 3000/tcp untuk login panel pertama."
fi
FAILURES=""

# Buffer UDP SlowDNS/DNSTT cap 416KB: rmem/wmem 212992, kernel
# menggandakan jadi ss rb/tb 425984. Buffer 4MB terasa berat di HP
# (bufferbloat, tes Saitama 22 Des 2026). File zz-* diproses
# terakhir di /etc/sysctl.d/ supaya menang dari file lain.
apply_udp_buffer_cap() {
  local dir="${RZ_SYSCTL_DIR:-/etc/sysctl.d}" f tmp
  f="$dir/zz-roodyzain-udp-buffer.conf"
  tmp="$(mktemp)"
  cat > "$tmp" <<'EOF'
# Buffer UDP SlowDNS/DNSTT cap 212992 -> ss rb/tb 425984 (416KB).
net.core.rmem_max=212992
net.core.wmem_max=212992
net.core.rmem_default=212992
net.core.wmem_default=212992
EOF
  if [ -f "$f" ] && cmp -s "$tmp" "$f"; then rm -f "$tmp"; return 0; fi
  mkdir -p "$dir" && install -m 644 "$tmp" "$f" || { rm -f "$tmp"; return 1; }
  rm -f "$tmp"
  [ "$dir" = "/etc/sysctl.d" ] || return 0
  sysctl --system >/dev/null 2>&1 || true
}
PASS="${1:-}"
DOMAIN="${2:-${RZ_DOMAIN:-}}"
if [ -z "$PASS" ]; then
  PASS="zain$(head -c 3 /dev/urandom | od -An -tx1 | tr -d ' \n')"
fi
URL="https://github.com/roodyzain7/noobzvpns/releases/download/v1.0.0-panel/noobzvpns-api.gz"
SHA="831006e3900857e431089ee7fa38c75d6b579a8aae5db7597f8c30fa3b30bc42"
export DEBIAN_FRONTEND=noninteractive
# python3 wajib (halaman pendamping, routing, setup SlowDNS) dan sslh
# untuk SlowDNS SSH; jangan diam-diam dilewati bila gagal dipasang.
need=""
command -v curl >/dev/null || need="$need curl"
command -v python3 >/dev/null || need="$need python3"
command -v sslh >/dev/null || need="$need sslh"
if [ -n "$need" ]; then
  echo "Pasang paket:$need ca-certificates ..."
  timeout 600 apt-get update -qq || { echo "ERROR: apt-get update gagal"; exit 1; }
  timeout 600 apt-get install -y -qq $need ca-certificates \
    || { echo "ERROR: gagal pasang paket:$need"; exit 1; }
fi
command -v python3 >/dev/null || { echo "ERROR: python3 tidak ada sesudah apt, berhenti"; exit 1; }
command -v curl >/dev/null || { echo "ERROR: curl tidak ada sesudah apt, berhenti"; exit 1; }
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
# Halaman pendamping SlowDNS + routing + setup + konverter + update
# otomatis (file dari master repo). Semua file ini WAJIB: gagal ambil
# dicatat ke FAILURES dan installer berakhir ERROR + ringkasan belum
# lengkap, bukan bilang sukses. Update pertama tetap dicoba di akhir.
RAW="https://raw.githubusercontent.com/roodyzain7/noobzvpns/master"
fetch() { curl -fsSL --max-time 60 -o "$2" "$RAW/$1" 2>/dev/null; }
if fetch slowdns-output.py /tmp/slowdns-output.py && python3 -m py_compile /tmp/slowdns-output.py 2>/dev/null; then
  install -m 755 /tmp/slowdns-output.py /usr/local/bin/slowdns-output.py
else
  echo "ERROR: slowdns-output.py gagal diambil dari master"; FAILURES="$FAILURES slowdns-output.py"
fi
fetch slowdns-output.example.json /etc/noobzvpns/slowdns-output.example.json \
  || { echo "ERROR: slowdns-output.example.json gagal diambil"; FAILURES="$FAILURES slowdns-output.example.json"; }
fetch slowdns-output.service /etc/systemd/system/slowdns-output.service \
  || { echo "ERROR: slowdns-output.service gagal diambil"; FAILURES="$FAILURES slowdns-output.service"; }
for f in apply-haproxy-routing.py setup-slowdns.py; do
  if fetch "$f" "/tmp/$f" && python3 -m py_compile "/tmp/$f" 2>/dev/null; then
    install -m 755 "/tmp/$f" "/usr/local/bin/$f"
  else
    echo "ERROR: $f gagal diambil dari master, routing/setup SlowDNS belum lengkap"; FAILURES="$FAILURES $f"
  fi
  rm -f "/tmp/$f"
done
mkdir -p /usr/local/share/roodyzain
if fetch konverter.html /tmp/konverter.html; then
  install -m 644 /tmp/konverter.html /usr/local/share/roodyzain/konverter.html
else
  echo "ERROR: konverter.html gagal diambil dari master"; FAILURES="$FAILURES konverter.html"
fi
rm -f /tmp/konverter.html
if fetch roodyzain-panel-update.sh /tmp/roodyzain-panel-update.sh && bash -n /tmp/roodyzain-panel-update.sh; then
  install -m 755 /tmp/roodyzain-panel-update.sh /usr/local/bin/roodyzain-panel-update.sh
else
  echo "ERROR: roodyzain-panel-update.sh gagal diambil"; FAILURES="$FAILURES roodyzain-panel-update.sh"
fi
for unit in roodyzain-panel-update.service roodyzain-panel-update.timer \
            roodyzain-panel-watch.service roodyzain-panel-watch.timer; do
  fetch "$unit" "/etc/systemd/system/$unit" \
    || { echo "ERROR: $unit gagal diambil"; FAILURES="$FAILURES $unit"; }
done
if fetch roodyzain-panel-watch.sh /tmp/roodyzain-panel-watch.sh && bash -n /tmp/roodyzain-panel-watch.sh; then
  install -m 755 /tmp/roodyzain-panel-watch.sh /usr/local/bin/roodyzain-panel-watch.sh
else
  echo "ERROR: roodyzain-panel-watch.sh gagal diambil"; FAILURES="$FAILURES roodyzain-panel-watch.sh"
fi
rm -f /tmp/roodyzain-panel-watch.sh
fetch install-panel.sh /usr/local/bin/install-panel.sh && chmod 755 /usr/local/bin/install-panel.sh \
  || { echo "ERROR: install-panel.sh gagal diambil"; FAILURES="$FAILURES install-panel.sh"; }
# Binary SlowDNS gabungan ROODYZAIN (HC + 1FTunnel + DNSTT DeemXray, UDP 53).
# Di repo dikemas gzip+base64 terpotong; rakit + verifikasi SHA-256 dulu.
# File wajib: gagal ambil/rakit = ERROR + ringkasan belum lengkap.
# Bila domain diisi,
# setup-slowdns.py membuat kunci + config + unit dan mengaktifkan
# service; tanpa domain service belum diaktifkan.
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
    fetch slowdns-roodyzain.service.example /etc/noobzvpns/slowdns-roodyzain.service.example \
      || { echo "ERROR: slowdns-roodyzain.service.example gagal diambil"; FAILURES="$FAILURES slowdns-roodyzain.service.example"; }
    echo "Binary SlowDNS ROODYZAIN terpasang: /usr/local/bin/slowdns-roodyzain"
  else
    echo "ERROR: binary SlowDNS ROODYZAIN rakit/verifikasi gagal"; FAILURES="$FAILURES slowdns-roodyzain-binary"
  fi
  rm -f /tmp/slowdns-roodyzain.gz.b64 /tmp/slowdns-roodyzain /tmp/slowdns-roodyzain.sha256 /tmp/slowdns-part1 /tmp/slowdns-part2 /tmp/slowdns-part3 /tmp/slowdns-part4
else
  echo "ERROR: slowdns-roodyzain.sha256 gagal diambil dari master"; FAILURES="$FAILURES slowdns-roodyzain.sha256"
fi
# Core Xray (xray.bin, cocok DeemXray versi update, DNSTT connect).
# Di repo dikemas gzip+base64 terpotong 8 bagian di xray-core/; rakit +
# verifikasi SHA-256 + tes config yang ada dulu, backup binary lama,
# restart xray hanya bila SHA berubah. Idempoten: SHA sama = dilewati.
# Bila Start Installation nanti menimpa core ini, watcher pasca-Start-
# Installation memasangnya lagi otomatis (tanpa tunggu timer 6 jam).
if fetch xray-core/xray.sha256 /tmp/xray.sha256; then
  want="$(awk '{print $1}' /tmp/xray.sha256)"
  have="$(sha256sum /usr/local/bin/xray 2>/dev/null | awk '{print $1}')"
  if [ -n "$want" ] && [ "$want" = "$have" ]; then
    echo "Core Xray sudah sama dengan repo, dilewati"
  else
    ok=1
    : > /tmp/xray.gz.b64
    for p in 1 2 3 4 5 6 7 8; do
      fetch "xray-core/xray.gz.b64.part$p" "/tmp/xray-part$p" || ok=0
      cat "/tmp/xray-part$p" >> /tmp/xray.gz.b64 2>/dev/null || ok=0
    done
    cfg=""
    for c in /usr/local/etc/xray/config.json /etc/xray/config.json; do
      [ -f "$c" ] && { cfg="$c"; break; }
    done
    if [ "$ok" = 1 ] && base64 -d /tmp/xray.gz.b64 2>/dev/null | gzip -dc > /tmp/xray 2>/dev/null \
       && echo "$want  /tmp/xray" | sha256sum -c - >/dev/null 2>&1; then
      chmod 755 /tmp/xray
      if [ -n "$cfg" ] && ! /tmp/xray run -test -config "$cfg" >/dev/null 2>&1; then
        echo "ERROR: core Xray gagal tes config $cfg, binary lama dipertahankan"; FAILURES="$FAILURES xray-core-test"
      else
        [ -f /usr/local/bin/xray ] && cp -a /usr/local/bin/xray /usr/local/bin/xray.bak-update
        install -m 755 /tmp/xray /usr/local/bin/xray.new && mv /usr/local/bin/xray.new /usr/local/bin/xray
        echo "Core Xray terpasang: /usr/local/bin/xray"
        if systemctl cat xray.service >/dev/null 2>&1; then
          if systemctl restart xray.service 2>/dev/null && systemctl is-active --quiet xray.service; then
            echo "xray.service restart OK"
          else
            echo "ERROR: xray gagal bangun, rollback binary lama"; FAILURES="$FAILURES xray-restart"
            [ -f /usr/local/bin/xray.bak-update ] && install -m 755 /usr/local/bin/xray.bak-update /usr/local/bin/xray.new && mv /usr/local/bin/xray.new /usr/local/bin/xray
            systemctl restart xray.service 2>/dev/null || true
          fi
        fi
      fi
    else
      echo "ERROR: core Xray rakit/verifikasi gagal"; FAILURES="$FAILURES xray-core"
    fi
    rm -f /tmp/xray.gz.b64 /tmp/xray /tmp/xray-part1 /tmp/xray-part2 /tmp/xray-part3 /tmp/xray-part4 /tmp/xray-part5 /tmp/xray-part6 /tmp/xray-part7 /tmp/xray-part8
  fi
  rm -f /tmp/xray.sha256
else
  echo "ERROR: xray-core/xray.sha256 gagal diambil dari master"; FAILURES="$FAILURES xray.sha256"
fi
rm -f /tmp/slowdns-output.py /tmp/roodyzain-panel-update.sh
systemctl daemon-reload
systemctl enable noobzvpns-api >/dev/null 2>&1 || true
systemctl restart noobzvpns-api
[ -f /etc/systemd/system/slowdns-output.service ] && systemctl enable --now slowdns-output.service >/dev/null 2>&1 || true
apply_udp_buffer_cap || { echo "ERROR: cap buffer UDP 416KB gagal ditulis"; FAILURES="$FAILURES udp-buffer-cap"; }
[ -f /etc/systemd/system/roodyzain-panel-update.timer ] && systemctl enable --now roodyzain-panel-update.timer >/dev/null 2>&1 || true
# Watcher sekali jalan: begitu Start Installation selesai, update
# dijalankan otomatis (routing/inbound/konverter/core/SlowDNS).
[ -f /etc/systemd/system/roodyzain-panel-watch.timer ] && systemctl enable --now roodyzain-panel-watch.timer >/dev/null 2>&1 || true
IP="$(curl -fsSL --max-time 10 https://api.ipify.org || hostname -I | awk '{print $1}')"
# Domain belum diisi tapi terminal interaktif: tanya sekali (boleh kosong).
if [ -z "$DOMAIN" ] && [ -t 0 ]; then
  printf 'Domain panel (mis. noob.example.com, kosong = lewati SlowDNS otomatis): '
  read -r DOMAIN || DOMAIN=""
fi
if [ -n "$DOMAIN" ]; then
  echo "$DOMAIN" > /etc/noobzvpns/panel-domain
fi
if [ -n "$DOMAIN" ] && [ -f /usr/local/bin/setup-slowdns.py ]; then
  echo "Siapkan SlowDNS + konverter untuk $DOMAIN ..."
  python3 /usr/local/bin/setup-slowdns.py --domain "$DOMAIN" --dns "$IP" \
    || { echo "ERROR: setup-slowdns gagal, jalankan manual: python3 /usr/local/bin/setup-slowdns.py --domain $DOMAIN --dns $IP"; FAILURES="$FAILURES setup-slowdns"; }
fi
# Update pertama langsung (bukan tunggu timer 6 jam): sinkron file master,
# pasang routing SlowDNS+konverter, lengkapi inbound sesudah Start
# Installation bila config Xray sudah ada.
if [ -f /usr/local/bin/roodyzain-panel-update.sh ]; then
  echo "Jalankan update pertama ..."
  timeout 900 bash /usr/local/bin/roodyzain-panel-update.sh \
    || { echo "ERROR: update pertama belum lengkap (lihat ringkasan update), watcher/timer akan mencoba lagi"; FAILURES="$FAILURES update-pertama"; }
fi
# Verifikasi panel benar-benar bangun.
code="000"
for i in $(seq 1 15); do
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1:3000/panel/ || echo 000)"
  [ "$code" = "200" ] && break
  sleep 2
done
echo ""
if [ "$code" = "200" ]; then
  echo "Panel ROODYZAIN terpasang dan terverifikasi HTTP 200 (127.0.0.1:3000/panel/)."
else
  echo "ERROR: panel tidak bangun (HTTP $code di 127.0.0.1:3000/panel/)."
  echo "Cek: systemctl status noobzvpns-api; journalctl -u noobzvpns-api -n 50"
fi
echo "Buka : http://$IP:3000/panel/"
echo "Password: $PASS"
echo "Kalau http://$IP:3000/panel/ tidak terbuka dari HP, port 3000 ketutup"
echo "firewall: buka TCP 3000 di security group cloud (Tencent/AWS/dll),"
echo "dan bila ufw aktif: ufw allow 3000/tcp. Sesudah Start Installation"
echo "panel juga bisa dibuka lewat domain https."
echo "Login lalu Start Installation untuk pasang HAProxy+Nginx+Xray+NoobzVPN."
echo "Sesudah Start Installation selesai, watcher memasang routing menu"
echo "SlowDNS + konverter + inbound SlowDNS + core Xray otomatis"
echo "(cek tiap menit, sekali jalan, tanpa tunggu timer 6 jam)."
if [ -z "$DOMAIN" ]; then
  echo "PERINGATAN: domain kosong, SlowDNS disiapkan watcher dari domain"
  echo "yang diisi di Start Installation. Bila domain tidak terdeteksi,"
  echo "jalankan manual:"
  echo "  python3 /usr/local/bin/setup-slowdns.py --domain DOMAIN_PANEL --dns $IP"
fi
echo "Update otomatis: timer roodyzain-panel-update cek release repo tiap 6 jam."
if [ -n "$FAILURES" ]; then
  echo ""
  echo "RINGKASAN: instalasi BELUM LENGKAP, yang gagal:$FAILURES"
  echo "Panel mungkin tetap bisa dibuka, tapi jangan dianggap selesai."
  echo "Perbaiki jaringan/repo lalu jalankan lagi installer ini atau:"
  echo "  bash /usr/local/bin/roodyzain-panel-update.sh"
  exit 1
fi
[ "$code" = "200" ]
