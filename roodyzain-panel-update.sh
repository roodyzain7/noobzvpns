#!/bin/bash
# ROODYZAIN panel auto-update: cek release terbaru roodyzain7/noobzvpns,
# verifikasi SHA-256 dari digest GitHub, backup, ganti binary, restart,
# verifikasi panel HTTP 200, rollback otomatis bila panel tidak bangun.
# Sekalian sinkron install-panel.sh + slowdns-output.py dari master bila berubah.
# Dipanggil timer systemd tiap 6 jam dan tombol "Update sekarang" di /slowdns/.
set -u
REPO="roodyzain7/noobzvpns"
RAW="https://raw.githubusercontent.com/$REPO/master"
BIN="/etc/noobzvpns/noobzvpns-api"
VERSION_FILE="/etc/noobzvpns/panel-version"
CONFIG="/etc/noobzvpns/slowdns-output.json"
LOG="/var/log/roodyzain-panel-update.log"
exec 9>/tmp/roodyzain-panel-update.lock
flock -n 9 || { echo "update lain sedang jalan, lewati"; exit 0; }
log() { echo "[$(date '+%F %T')] $*" | tee -a "$LOG"; }
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

# --- sinkron file master (install-panel.sh, halaman pendamping, script ini) ---
sync_master() { # $1=nama file di repo $2=tujuan $3=perintah cek sintaks
  curl -fsSL --max-time 60 -o "$TMP/$1" "$RAW/$1" 2>/dev/null || { log "$1: tidak ada di master, lewati"; return 0; }
  cmp -s "$TMP/$1" "$2" && return 0
  $3 "$TMP/$1" >/dev/null 2>&1 || { log "$1: cek sintaks gagal, lewati"; return 0; }
  [ -f "$2" ] && cp -a "$2" "$2.bak-update"
  install -m 755 "$TMP/$1" "$2.new" && mv "$2.new" "$2" && log "$1 diperbarui dari master"
  return 1
}

# Bila config halaman pendamping belum ada tapi file lama masih hardcode
# nilai VPS ini, pindahkan nilai itu ke config sebelum file diganti,
# supaya output akun tidak berubah sesudah update.
migrate_config() {
  [ -f "$CONFIG" ] && return 0
  [ -f /usr/local/bin/slowdns-output.py ] || return 0
  python3 - "$CONFIG" <<'PYEOF'
import json, re, sys
src = open("/usr/local/bin/slowdns-output.py").read()
def grab(pat):
    m = re.search(pat, src)
    return m.group(1) if m else ""
cfg = {
    "host": grab(r'HOST\s*=\s*"([^"]+)"'),
    "dns": grab(r'DNS\s*=\s*"([^"]+)"'),
    "hc_ns": grab(r'HC_NS,\s*HC_KEY\s*=\s*"([^"]+)"'),
    "hc_key": grab(r'HC_NS,\s*HC_KEY\s*=\s*"[^"]+",\s*"([^"]+)"'),
    "ft_ns": grab(r'FT_NS,\s*FT_KEY\s*=\s*"([^"]+)"'),
    "ft_key": grab(r'FT_NS,\s*FT_KEY\s*=\s*"[^"]+",\s*"([^"]+)"'),
}
if cfg["host"]:
    json.dump(cfg, open(sys.argv[1], "w"), indent=2)
    print("config slowdns-output.json dibuat dari file lama")
PYEOF
}

sync_master install-panel.sh /usr/local/bin/install-panel.sh "bash -n"
migrate_config
if ! sync_master slowdns-output.py /usr/local/bin/slowdns-output.py "python3 -m py_compile"; then
  systemctl try-restart slowdns-output.service 2>/dev/null || true
fi
sync_master roodyzain-panel-update.sh /usr/local/bin/roodyzain-panel-update.sh "bash -n"
sync_master apply-haproxy-routing.py /usr/local/bin/apply-haproxy-routing.py "python3 -m py_compile"
sync_master setup-slowdns.py /usr/local/bin/setup-slowdns.py "python3 -m py_compile"
mkdir -p /usr/local/share/roodyzain
sync_master konverter.html /usr/local/share/roodyzain/konverter.html "true"
# Routing SlowDNS+konverter di dalam panel dipasang ulang tiap update,
# supaya tidak hilang kalau panel menulis ulang haproxy.cfg.
if [ -f /usr/local/bin/apply-haproxy-routing.py ]; then
  python3 /usr/local/bin/apply-haproxy-routing.py >>"$LOG" 2>&1 || log "apply-haproxy-routing gagal, routing lama dipertahankan"
fi
# Lengkapi SlowDNS + konverter tiap update (idempoten): inbound Xray,
# kunci/config/unit bila belum ada, file+location konverter. Ini yang
# membuat install fresh jadi lengkap sesudah Start Installation tanpa
# pasang manual. Domain/IP dibaca dari slowdns-output.json.
if [ -f /usr/local/bin/setup-slowdns.py ] && [ -f "$CONFIG" ]; then
  read -r SETUP_HOST SETUP_DNS <<EOF
$(python3 - "$CONFIG" <<'PYEOF'
import json, sys
try:
    c = json.load(open(sys.argv[1]))
except Exception:
    c = {}
print(c.get("host", ""), c.get("dns", ""))
PYEOF
)
EOF
  if [ -n "$SETUP_HOST" ]; then
    python3 /usr/local/bin/setup-slowdns.py --domain "$SETUP_HOST" --dns "$SETUP_DNS" >>"$LOG" 2>&1 \
      || log "setup-slowdns gagal, keadaan lama dipertahankan"
  fi
fi

# --- binary SlowDNS gabungan ROODYZAIN dari master ---
# Dikemas gzip+base64 terpotong di slowdns-roodyzain/; hanya diganti bila
# SHA-256 di repo beda dari binary terpasang, dan rakitan lolos verifikasi.
# Service slowdns-roodyzain di-restart hanya bila memang ada; gagal restart
# mengembalikan binary lama.
sync_slowdns_binary() {
  local dst=/usr/local/bin/slowdns-roodyzain want have ok=1 p
  curl -fsSL --max-time 60 -o "$TMP/slowdns.sha256" "$RAW/slowdns-roodyzain/slowdns-roodyzain.sha256" 2>/dev/null \
    || { log "slowdns-roodyzain: tidak ada di master, lewati"; return 0; }
  want="$(awk '{print $1}' "$TMP/slowdns.sha256")"
  have="$(sha256sum "$dst" 2>/dev/null | awk '{print $1}')"
  [ -n "$want" ] || { log "slowdns-roodyzain: SHA repo kosong, lewati"; return 0; }
  [ "$want" = "$have" ] && return 0
  : > "$TMP/slowdns.gz.b64"
  for p in 1 2 3 4; do
    curl -fsSL --max-time 120 -o "$TMP/slowdns.part$p" "$RAW/slowdns-roodyzain/slowdns-roodyzain.gz.b64.part$p" 2>/dev/null || ok=0
    cat "$TMP/slowdns.part$p" >> "$TMP/slowdns.gz.b64" 2>/dev/null || ok=0
  done
  if [ "$ok" != 1 ] || ! base64 -d "$TMP/slowdns.gz.b64" 2>/dev/null | gzip -dc > "$TMP/slowdns-roodyzain" 2>/dev/null; then
    log "slowdns-roodyzain: download/rakit gagal, lewati"; return 0
  fi
  echo "$want  $TMP/slowdns-roodyzain" | sha256sum -c - >/dev/null 2>&1 \
    || { log "slowdns-roodyzain: SHA-256 tidak cocok, batal"; return 0; }
  [ -f "$dst" ] && cp -a "$dst" "$dst.bak-update"
  install -m 755 "$TMP/slowdns-roodyzain" "$dst.new" && mv "$dst.new" "$dst" \
    || { log "slowdns-roodyzain: pasang gagal"; return 0; }
  log "slowdns-roodyzain diperbarui dari master ($want)"
  if [ -f /etc/systemd/system/slowdns-roodyzain.service ]; then
    if systemctl restart slowdns-roodyzain.service 2>/dev/null \
       && systemctl is-active --quiet slowdns-roodyzain.service; then
      log "slowdns-roodyzain.service restart OK"
    else
      log "slowdns-roodyzain.service gagal bangun, rollback binary lama"
      [ -f "$dst.bak-update" ] && install -m 755 "$dst.bak-update" "$dst.new" && mv "$dst.new" "$dst"
      systemctl restart slowdns-roodyzain.service 2>/dev/null || true
    fi
  fi
}
sync_slowdns_binary

# --- core Xray (xray.bin, cocok DeemXray versi update) dari master ---
# Dikemas gzip+base64 terpotong 8 bagian di xray-core/; hanya diganti
# bila SHA-256 di repo beda dari binary terpasang (idempoten, SHA sama =
# tidak download, tidak restart). Rakitan diverifikasi SHA + dites ke
# config Xray yang ada sebelum mengganti; binary lama di-backup dan
# dikembalikan bila xray gagal bangun sesudah restart.
sync_xray_core() {
  local dst=/usr/local/bin/xray cfg="" want have ok=1 p
  curl -fsSL --max-time 60 -o "$TMP/xray.sha256" "$RAW/xray-core/xray.sha256" 2>/dev/null \
    || { log "xray-core: tidak ada di master, lewati"; return 0; }
  want="$(awk '{print $1}' "$TMP/xray.sha256")"
  have="$(sha256sum "$dst" 2>/dev/null | awk '{print $1}')"
  [ -n "$want" ] || { log "xray-core: SHA repo kosong, lewati"; return 0; }
  [ "$want" = "$have" ] && { log "xray-core: sudah sama dengan repo, lewati"; return 0; }
  : > "$TMP/xray.gz.b64"
  for p in 1 2 3 4 5 6 7 8; do
    curl -fsSL --max-time 120 -o "$TMP/xray.part$p" "$RAW/xray-core/xray.gz.b64.part$p" 2>/dev/null || ok=0
    cat "$TMP/xray.part$p" >> "$TMP/xray.gz.b64" 2>/dev/null || ok=0
  done
  if [ "$ok" != 1 ] || ! base64 -d "$TMP/xray.gz.b64" 2>/dev/null | gzip -dc > "$TMP/xray" 2>/dev/null; then
    log "xray-core: download/rakit gagal, lewati"; return 0
  fi
  echo "$want  $TMP/xray" | sha256sum -c - >/dev/null 2>&1 \
    || { log "xray-core: SHA-256 tidak cocok, batal"; return 0; }
  chmod 755 "$TMP/xray"
  for c in /usr/local/etc/xray/config.json /etc/xray/config.json; do
    [ -f "$c" ] && { cfg="$c"; break; }
  done
  if [ -n "$cfg" ] && ! "$TMP/xray" run -test -config "$cfg" >/dev/null 2>&1; then
    log "xray-core: tes config $cfg gagal, batal, binary lama dipertahankan"; return 0
  fi
  [ -f "$dst" ] && cp -a "$dst" "$dst.bak-update"
  install -m 755 "$TMP/xray" "$dst.new" && mv "$dst.new" "$dst" \
    || { log "xray-core: pasang gagal"; return 0; }
  log "xray-core diperbarui dari master ($want)"
  if systemctl cat xray.service >/dev/null 2>&1; then
    if systemctl restart xray.service 2>/dev/null \
       && systemctl is-active --quiet xray.service; then
      log "xray.service restart OK"
    else
      log "xray.service gagal bangun, rollback binary lama"
      [ -f "$dst.bak-update" ] && install -m 755 "$dst.bak-update" "$dst.new" && mv "$dst.new" "$dst"
      systemctl restart xray.service 2>/dev/null || true
    fi
  fi
}
sync_xray_core
# unit systemd ikut disinkron supaya timer/service tidak tertinggal versi lama
unit_changed=0
sync_master roodyzain-panel-update.service /etc/systemd/system/roodyzain-panel-update.service "true" || unit_changed=1
sync_master roodyzain-panel-update.timer /etc/systemd/system/roodyzain-panel-update.timer "true" || unit_changed=1
sync_master slowdns-output.service /etc/systemd/system/slowdns-output.service "true" || unit_changed=1
if [ "$unit_changed" = 1 ]; then
  systemctl daemon-reload
  systemctl enable --now roodyzain-panel-update.timer >/dev/null 2>&1 || true
  log "unit systemd diperbarui + daemon-reload"
fi

# --- binary panel dari release terbaru ---
curl -fsSL --max-time 60 -H "Accept: application/vnd.github+json" \
  -o "$TMP/release.json" "https://api.github.com/repos/$REPO/releases/latest" \
  || { log "gagal cek release GitHub"; exit 0; }
read -r TAG URL DIGEST <<EOF
$(python3 - "$TMP/release.json" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
asset = next((a for a in d.get("assets", []) if a["name"] == "noobzvpns-api.gz"), {})
print(d.get("tag_name", ""), asset.get("browser_download_url", ""),
      (asset.get("digest") or "").removeprefix("sha256:"))
PYEOF
)
EOF
INSTALLED="$(cat "$VERSION_FILE" 2>/dev/null || echo -)"
log "terpasang=$INSTALLED terbaru=${TAG:-?}"
[ -n "$TAG" ] && [ -n "$URL" ] || { log "release/asset tidak ditemukan"; exit 0; }
[ "$TAG" = "$INSTALLED" ] && { log "sudah versi terbaru"; exit 0; }
[ -n "$DIGEST" ] || { log "digest SHA-256 tidak ada di release, batal demi aman"; exit 0; }

log "download $TAG ..."
curl -fsSL --max-time 300 -o "$TMP/noobzvpns-api.gz" "$URL" || { log "download gagal"; exit 0; }
echo "$DIGEST  $TMP/noobzvpns-api.gz" | sha256sum -c - >/dev/null \
  || { log "SHA-256 tidak cocok, batal"; exit 0; }
gzip -dc "$TMP/noobzvpns-api.gz" > "$TMP/noobzvpns-api" || { log "gzip gagal"; exit 0; }
chmod 755 "$TMP/noobzvpns-api"
cp -a "$BIN" "$BIN.bak-update"
install -m 755 "$TMP/noobzvpns-api" "$BIN.new" && mv "$BIN.new" "$BIN"
systemctl restart noobzvpns-api
for i in $(seq 1 15); do
  sleep 2
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1:3000/panel/ || echo 000)"
  [ "$code" = "200" ] && break
done
if [ "${code:-000}" != "200" ]; then
  log "panel tidak bangun (HTTP ${code:-000}), rollback ke binary lama"
  install -m 755 "$BIN.bak-update" "$BIN.new" && mv "$BIN.new" "$BIN"
  systemctl restart noobzvpns-api
  exit 0
fi
echo "$TAG" > "$VERSION_FILE"
log "update ke $TAG sukses, panel HTTP 200"
