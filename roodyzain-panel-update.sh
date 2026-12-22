#!/bin/bash
# ROODYZAIN panel auto-update: cek release terbaru roodyzain7/noobzvpns,
# verifikasi SHA-256 dari digest GitHub, backup, ganti binary, restart,
# verifikasi panel HTTP 200, rollback otomatis bila panel tidak bangun.
# Sekalian sinkron install-panel.sh + slowdns-output.py dari master bila berubah.
# Dipanggil timer systemd tiap 6 jam dan tombol "Update sekarang" di /slowdns/.
set -u
REPO="roodyzain7/noobzvpns"
RAW="https://raw.githubusercontent.com/$REPO/master"
NOOBZ_DIR="${RZ_NOOBZ_DIR:-/etc/noobzvpns}"
BIN="$NOOBZ_DIR/noobzvpns-api"
VERSION_FILE="$NOOBZ_DIR/panel-version"
CONFIG="$NOOBZ_DIR/slowdns-output.json"
NGINX_CONF="${RZ_NGINX_CONF:-/etc/nginx/conf.d/xray.conf}"
LOG="${RZ_UPDATE_LOG:-/var/log/roodyzain-panel-update.log}"
FAIL=0

# Buffer UDP SlowDNS/DNSTT cap 416KB: rmem/wmem 212992, kernel
# menggandakan jadi ss rb/tb 425984. Buffer 4MB terasa berat di HP
# (bufferbloat, tes Saitama 22 Des 2026). File zz-* diproses
# terakhir di /etc/sysctl.d/ supaya menang dari file lain.
apply_udp_buffer_cap() { # restart socket UDP bila cap baru berlaku
  local before
  before="$(sysctl -n net.core.rmem_max 2>/dev/null || echo 0)"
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
  if [ "$before" != "212992" ]; then
    # Socket lama masih buffer besar; restart supaya cap 416KB kena.
    systemctl is-active --quiet slowdns-roodyzain 2>/dev/null && systemctl restart slowdns-roodyzain 2>/dev/null || true
    systemctl is-active --quiet xray 2>/dev/null && systemctl restart xray 2>/dev/null || true
    log "cap buffer UDP 416KB dipasang, SlowDNS/Xray direstart"
  fi
}
# Domain panel dicari berurutan: env RZ_DOMAIN, file panel-domain
# (ditulis installer), slowdns-output.json, panel-access.json hasil
# Start Installation, lalu server_name nginx. Dipakai supaya SlowDNS
# tetap ter-setup otomatis walau installer dijalankan tanpa domain.
detect_domain() {
  python3 - "$NOOBZ_DIR" "$NGINX_CONF" <<'PYEOF'
import json, os, re, sys
noobz, nginx = sys.argv[1], sys.argv[2]
def clean(v):
    v = (v or "").strip().lower().rstrip(".")
    return v if "." in v and v not in ("localhost",) and "_" not in v else ""
d = clean(os.environ.get("RZ_DOMAIN", ""))
if d:
    print(d); raise SystemExit
try:
    d = clean(open(os.path.join(noobz, "panel-domain")).read())
except Exception:
    d = ""
if d:
    print(d); raise SystemExit
for name in ("slowdns-output.json", "panel-access.json"):
    try:
        c = json.load(open(os.path.join(noobz, name)))
    except Exception:
        continue
    def walk(o):
        if isinstance(o, dict):
            for k in ("host", "domain", "panelDomain", "panel_domain"):
                v = clean(o.get(k) if isinstance(o.get(k), str) else "")
                if v:
                    return v
            for v in o.values():
                r = walk(v)
                if r:
                    return r
        elif isinstance(o, list):
            for v in o:
                r = walk(v)
                if r:
                    return r
        return ""
    d = walk(c)
    if d:
        print(d); raise SystemExit
try:
    s = open(nginx).read()
except Exception:
    s = ""
for m in re.finditer(r"server_name\s+([^;]+);", s):
    for tok in m.group(1).split():
        d = clean(tok)
        if d:
            print(d); raise SystemExit
print("")
PYEOF
}
if [ "${1:-}" = "--detect-domain" ]; then
  detect_domain
  exit 0
fi
exec 9>/tmp/roodyzain-panel-update.lock
flock -n 9 || { echo "update lain sedang jalan, lewati"; exit 0; }
log() { echo "[$(date '+%F %T')] $*" | tee -a "$LOG"; }
TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT

# --- sinkron file master (install-panel.sh, halaman pendamping, script ini) ---
# Kode kembali: 0 = sama, 1 = diperbarui, 2 = GAGAL (file wajib).
sync_master() { # $1=nama file di repo $2=tujuan $3=perintah cek sintaks
  curl -fsSL --max-time 60 -o "$TMP/$1" "$RAW/$1" 2>/dev/null \
    || { log "ERROR: $1 gagal diambil dari master"; return 2; }
  cmp -s "$TMP/$1" "$2" && return 0
  $3 "$TMP/$1" >/dev/null 2>&1 \
    || { log "ERROR: $1 cek sintaks gagal, file lama dipertahankan"; return 2; }
  [ -f "$2" ] && cp -a "$2" "$2.bak-update"
  install -m 755 "$TMP/$1" "$2.new" && mv "$2.new" "$2" \
    || { log "ERROR: $1 gagal dipasang ke $2"; return 2; }
  log "$1 diperbarui dari master"
  return 1
}
# sync wajib: kegagalan dicatat ke FAIL (update berakhir error keras +
# ringkasan belum lengkap), bukan peringatan yang tetap dianggap sukses.
must_sync() {
  sync_master "$@"
  rc=$?
  [ "$rc" = 2 ] && FAIL=1
  return $rc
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

must_sync install-panel.sh /usr/local/bin/install-panel.sh "bash -n"
migrate_config
must_sync slowdns-output.py /usr/local/bin/slowdns-output.py "python3 -m py_compile"
[ "$?" = 1 ] && systemctl try-restart slowdns-output.service 2>/dev/null || true
must_sync roodyzain-panel-update.sh /usr/local/bin/roodyzain-panel-update.sh "bash -n"
must_sync roodyzain-panel-watch.sh /usr/local/bin/roodyzain-panel-watch.sh "bash -n"
must_sync apply-haproxy-routing.py /usr/local/bin/apply-haproxy-routing.py "python3 -m py_compile"
must_sync setup-slowdns.py /usr/local/bin/setup-slowdns.py "python3 -m py_compile"
mkdir -p /usr/local/share/roodyzain
must_sync konverter.html /usr/local/share/roodyzain/konverter.html "true"
# Routing SlowDNS+konverter di dalam panel dipasang ulang tiap update,
# supaya tidak hilang kalau panel menulis ulang haproxy.cfg.
if [ -f /usr/local/bin/apply-haproxy-routing.py ]; then
  python3 /usr/local/bin/apply-haproxy-routing.py >>"$LOG" 2>&1 \
    || { log "ERROR: apply-haproxy-routing gagal, routing lama dipertahankan"; FAIL=1; }
else
  log "ERROR: apply-haproxy-routing.py tidak ada, routing belum lengkap"; FAIL=1
fi
# Lengkapi SlowDNS + konverter tiap update (idempoten): inbound Xray,
# kunci/config/unit, file+location konverter. Ini yang membuat install
# fresh jadi lengkap sesudah Start Installation tanpa pasang manual.
# Domain dicari otomatis (installer/panel/nginx), jadi installer tanpa
# domain pun SlowDNS-nya ter-setup begitu Start Installation selesai.
SETUP_HOST="$(detect_domain)"
SETUP_DNS=""
if [ -f "$CONFIG" ]; then
  SETUP_DNS="$(python3 - "$CONFIG" <<'PYEOF'
import json, sys
try:
    print(json.load(open(sys.argv[1])).get("dns", ""))
except Exception:
    print("")
PYEOF
)"
fi
[ -n "$SETUP_DNS" ] || SETUP_DNS="$(curl -fsSL --max-time 10 https://api.ipify.org 2>/dev/null || hostname -I | awk '{print $1}')"
if [ -n "$SETUP_HOST" ] && [ -f /usr/local/bin/setup-slowdns.py ]; then
  echo "$SETUP_HOST" > "$NOOBZ_DIR/panel-domain" 2>/dev/null || true
  python3 /usr/local/bin/setup-slowdns.py --domain "$SETUP_HOST" --dns "$SETUP_DNS" >>"$LOG" 2>&1 \
    || { log "ERROR: setup-slowdns gagal, keadaan lama dipertahankan"; FAIL=1; }
elif [ -z "$SETUP_HOST" ]; then
  log "PERINGATAN: domain panel tidak ditemukan (installer/panel/nginx kosong), SlowDNS otomatis belum disiapkan. Jalankan: python3 /usr/local/bin/setup-slowdns.py --domain DOMAIN_PANEL --dns $SETUP_DNS"
  # Sebelum Start Installation ini belum kegagalan: watcher akan
  # mengambil domain dari panel begitu instalasi selesai. Sesudah
  # Start Installation tapi domain tetap kosong = belum lengkap.
  if [ -f /etc/haproxy/haproxy.cfg ] && [ -f /usr/local/etc/xray/config.json ]; then
    FAIL=1
  fi
else
  log "ERROR: setup-slowdns.py tidak ada, SlowDNS belum lengkap"; FAIL=1
fi

# --- binary SlowDNS gabungan ROODYZAIN dari master ---
# Dikemas gzip+base64 terpotong di slowdns-roodyzain/; hanya diganti bila
# SHA-256 di repo beda dari binary terpasang, dan rakitan lolos verifikasi.
# Service slowdns-roodyzain di-restart hanya bila memang ada; gagal restart
# mengembalikan binary lama.
sync_slowdns_binary() {
  local dst=/usr/local/bin/slowdns-roodyzain want have ok=1 p
  curl -fsSL --max-time 60 -o "$TMP/slowdns.sha256" "$RAW/slowdns-roodyzain/slowdns-roodyzain.sha256" 2>/dev/null \
    || { log "ERROR: slowdns-roodyzain tidak ada di master"; return 2; }
  want="$(awk '{print $1}' "$TMP/slowdns.sha256")"
  have="$(sha256sum "$dst" 2>/dev/null | awk '{print $1}')"
  [ -n "$want" ] || { log "ERROR: slowdns-roodyzain SHA repo kosong"; return 2; }
  [ "$want" = "$have" ] && return 0
  : > "$TMP/slowdns.gz.b64"
  for p in 1 2 3 4; do
    curl -fsSL --max-time 120 -o "$TMP/slowdns.part$p" "$RAW/slowdns-roodyzain/slowdns-roodyzain.gz.b64.part$p" 2>/dev/null || ok=0
    cat "$TMP/slowdns.part$p" >> "$TMP/slowdns.gz.b64" 2>/dev/null || ok=0
  done
  if [ "$ok" != 1 ] || ! base64 -d "$TMP/slowdns.gz.b64" 2>/dev/null | gzip -dc > "$TMP/slowdns-roodyzain" 2>/dev/null; then
    log "ERROR: slowdns-roodyzain download/rakit gagal"; return 2
  fi
  echo "$want  $TMP/slowdns-roodyzain" | sha256sum -c - >/dev/null 2>&1 \
    || { log "ERROR: slowdns-roodyzain SHA-256 tidak cocok, batal"; return 2; }
  [ -f "$dst" ] && cp -a "$dst" "$dst.bak-update"
  install -m 755 "$TMP/slowdns-roodyzain" "$dst.new" && mv "$dst.new" "$dst" \
    || { log "ERROR: slowdns-roodyzain pasang gagal"; return 2; }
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
apply_udp_buffer_cap || FAIL=1
sync_slowdns_binary || FAIL=1

# --- core Xray (xray.bin, cocok DeemXray versi update) dari master ---
# Dikemas gzip+base64 terpotong 8 bagian di xray-core/; hanya diganti
# bila SHA-256 di repo beda dari binary terpasang (idempoten, SHA sama =
# tidak download, tidak restart). Rakitan diverifikasi SHA + dites ke
# config Xray yang ada sebelum mengganti; binary lama di-backup dan
# dikembalikan bila xray gagal bangun sesudah restart.
sync_xray_core() {
  local dst=/usr/local/bin/xray cfg="" want have ok=1 p
  curl -fsSL --max-time 60 -o "$TMP/xray.sha256" "$RAW/xray-core/xray.sha256" 2>/dev/null \
    || { log "ERROR: xray-core tidak ada di master"; return 2; }
  want="$(awk '{print $1}' "$TMP/xray.sha256")"
  have="$(sha256sum "$dst" 2>/dev/null | awk '{print $1}')"
  [ -n "$want" ] || { log "ERROR: xray-core SHA repo kosong"; return 2; }
  [ "$want" = "$have" ] && { log "xray-core: sudah sama dengan repo, lewati"; return 0; }
  : > "$TMP/xray.gz.b64"
  for p in 1 2 3 4 5 6 7 8; do
    curl -fsSL --max-time 120 -o "$TMP/xray.part$p" "$RAW/xray-core/xray.gz.b64.part$p" 2>/dev/null || ok=0
    cat "$TMP/xray.part$p" >> "$TMP/xray.gz.b64" 2>/dev/null || ok=0
  done
  if [ "$ok" != 1 ] || ! base64 -d "$TMP/xray.gz.b64" 2>/dev/null | gzip -dc > "$TMP/xray" 2>/dev/null; then
    log "ERROR: xray-core download/rakit gagal"; return 2
  fi
  echo "$want  $TMP/xray" | sha256sum -c - >/dev/null 2>&1 \
    || { log "ERROR: xray-core SHA-256 tidak cocok, batal"; return 2; }
  chmod 755 "$TMP/xray"
  for c in /usr/local/etc/xray/config.json /etc/xray/config.json; do
    [ -f "$c" ] && { cfg="$c"; break; }
  done
  if [ -n "$cfg" ] && ! "$TMP/xray" run -test -config "$cfg" >/dev/null 2>&1; then
    log "ERROR: xray-core tes config $cfg gagal, batal, binary lama dipertahankan"; return 2
  fi
  [ -f "$dst" ] && cp -a "$dst" "$dst.bak-update"
  install -m 755 "$TMP/xray" "$dst.new" && mv "$dst.new" "$dst" \
    || { log "ERROR: xray-core pasang gagal"; return 2; }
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
sync_xray_core || FAIL=1
# unit systemd ikut disinkron supaya timer/service tidak tertinggal versi lama
unit_changed=0
for unit in roodyzain-panel-update.service roodyzain-panel-update.timer \
            roodyzain-panel-watch.service roodyzain-panel-watch.timer \
            slowdns-output.service; do
  must_sync "$unit" "/etc/systemd/system/$unit" "true"
  [ "$?" = 1 ] && unit_changed=1
done
if [ "$unit_changed" = 1 ]; then
  systemctl daemon-reload
  systemctl enable --now roodyzain-panel-update.timer >/dev/null 2>&1 || true
  # Watcher pasca-Start-Installation hanya dihidupkan bila belum pernah
  # selesai, supaya install fresh berikutnya tidak menunggu 6 jam.
  [ -f "$NOOBZ_DIR/.post-install-done" ] \
    || systemctl enable --now roodyzain-panel-watch.timer >/dev/null 2>&1 || true
  log "unit systemd diperbarui + daemon-reload"
fi

finish() {
  if [ "$FAIL" = 1 ]; then
    log "RINGKASAN: update BELUM LENGKAP, ada file wajib yang gagal (lihat ERROR/PERINGATAN di atas). Panel lama tetap jalan; perbaiki lalu jalankan lagi: bash /usr/local/bin/roodyzain-panel-update.sh"
    exit 1
  fi
  exit 0
}

# --- binary panel dari release terbaru ---
curl -fsSL --max-time 60 -H "Accept: application/vnd.github+json" \
  -o "$TMP/release.json" "https://api.github.com/repos/$REPO/releases/latest" \
  || { log "gagal cek release GitHub"; finish; }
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
[ -n "$TAG" ] && [ -n "$URL" ] || { log "release/asset tidak ditemukan"; finish; }
[ "$TAG" = "$INSTALLED" ] && { log "sudah versi terbaru"; finish; }
[ -n "$DIGEST" ] || { log "digest SHA-256 tidak ada di release, batal demi aman"; finish; }

log "download $TAG ..."
curl -fsSL --max-time 300 -o "$TMP/noobzvpns-api.gz" "$URL" || { log "download gagal"; finish; }
echo "$DIGEST  $TMP/noobzvpns-api.gz" | sha256sum -c - >/dev/null \
  || { log "SHA-256 tidak cocok, batal"; finish; }
gzip -dc "$TMP/noobzvpns-api.gz" > "$TMP/noobzvpns-api" || { log "gzip gagal"; finish; }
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
  FAIL=1; finish
fi
echo "$TAG" > "$VERSION_FILE"
log "update ke $TAG sukses, panel HTTP 200"
finish
