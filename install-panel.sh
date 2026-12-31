#!/bin/bash
# ROODYZAIN Panel NoobzVPN - installer satu perintah
# Pakai: bash install-panel.sh [password-panel] [domain-panel]
# Domain boleh juga lewat env RZ_DOMAIN; bila diisi, SlowDNS + konverter
# disiapkan otomatis (kunci, config, unit, inbound sesudah Start
# Installation lewat update pertama). Record NS Cloudflare tetap manual.
#
# Aturan installer ini (samakan setup-slowdns.py +
# roodyzain-panel-update.sh):
#   1. Semua binary/file diunduh/dirakit ke /tmp dulu, diverifikasi
#      (SHA-256 / bash -n / py_compile / JSON / unit), chmod, backup
#      lama (.bak-update), baru mv atomik ke path live. Tidak ada
#      tulisan langsung ke path live. Langkah sesudahnya gagal
#      (restart/HTTP) = rollback ke backup + restart ulang.
#   2. Tuning jaringan dipasang installer sendiri, tidak hanya
#      mengandalkan update pertama: buffer UDP cap 416KB (sysctl
#      212992) + conntrack 262144 + NOTRACK UDP 53 persisten
#      (unit oneshot), lalu diverifikasi live; gagal = ERROR keras
#      + ringkasan belum lengkap, bukan sukses diam-diam.
#   3. Service yang diubah direstart eksplisit + diverifikasi
#      active, termasuk front SlowDNS custom 109
#      (slowdns-xq-test). Unit custom tidak pernah ditimpa unit
#      generik; file .key/.pub yang sudah ada tidak pernah ditimpa
#      (hash dicek sebelum vs sesudah).
#   4. Banner SELESAI hanya sesudah verifikasi service/port yang
#      diklaim. HC/Surya (binary tertutup loopback 5301/5302, tidak
#      dibundel repo) tidak diklaim aktif bila rantai loopbacknya
#      tidak lengkap; instalasi fresh memang belum punya HC/Surya.
#   5. stdin tertutup/background tidak nyangkut: prompt domain hanya
#      di terminal interaktif dengan timeout, EOF = lanjut tanpa
#      domain dengan pesan jelas. Semua unduhan ber-timeout +
#      retry terbatas (3x), apt/setup/update ber-timeout.
#
# Env RZ_*_DIR hanya untuk mock sandbox; default = path live VPS.
set -uo pipefail
NOOBZ_DIR="${RZ_NOOBZ_DIR:-/etc/noobzvpns}"
BIN_DIR="${RZ_BIN_DIR:-/usr/local/bin}"
SYSTEMD_DIR="${RZ_SYSTEMD_DIR:-/etc/systemd/system}"
SHARE_DIR="${RZ_SHARE_DIR:-/usr/local/share/roodyzain}"
SYSCTL_DIR="${RZ_SYSCTL_DIR:-/etc/sysctl.d}"
SLOWDNS_BIN="${RZ_SLOWDNS_BIN:-$BIN_DIR/slowdns-roodyzain}"
XRAY_BIN="${RZ_XRAY_BIN:-$BIN_DIR/xray}"
FAILURES=""
WORK="$(mktemp -d "${TMPDIR:-/tmp}/rz-install-panel.XXXXXX")" || exit 1
trap 'rm -rf "$WORK"' EXIT

fail_add() { FAILURES="$FAILURES $1"; }
err() { echo "ERROR: $*"; }

if [ "$(id -u)" != "0" ] && [ -z "${RZ_ALLOW_NONROOT:-}" ]; then
  echo "Jalankan sebagai root"; exit 1
fi
# Cek awal: binary panel/SlowDNS/core Xray semuanya x86_64 + systemd.
ARCH="$(uname -m)"
if [ "$ARCH" != "x86_64" ]; then
  echo "ERROR: arsitektur $ARCH tidak didukung, installer ini khusus x86_64"
  exit 1
fi
if [ "$SYSTEMD_DIR" = "/etc/systemd/system" ] \
   && { [ ! -d /run/systemd/system ] || ! command -v systemctl >/dev/null; }; then
  echo "ERROR: systemd tidak jalan di VPS ini, installer butuh systemd"
  exit 1
fi
# Anti-dobel: dua install-panel bersamaan saling menimpa
# binary/.env/unit (sukses palsu). flock dipegang sampai selesai;
# yang kedua gagal keras sebelum mengubah apa pun.
LOCK_FILE="${RZ_INSTALL_PANEL_LOCK:-/var/lock/roodyzain-noobz-install-panel.lock}"
command -v flock >/dev/null 2>&1 \
  || { echo "ERROR: flock tidak ada, anti-dobel installer tidak bisa dijamin"; exit 1; }
mkdir -p "$(dirname "$LOCK_FILE")" 2>/dev/null || true
if [ -L "$LOCK_FILE" ]; then
  echo "ERROR: file lock $LOCK_FILE berupa symlink, ditolak. Hapus symlink itu, lalu ulangi."
  exit 1
fi
exec 9>>"$LOCK_FILE" || { echo "ERROR: tidak bisa membuka lock $LOCK_FILE"; exit 1; }
flock -n 9 || { echo "ERROR: install-panel lain sedang berjalan. Tunggu selesai dulu, jangan jalankan dobel."; exit 1; }
# Gate OS persis yang didukung ROODYZAIN (samakan panel): selain
# ini gagal keras sebelum apt/mutasi, bukan peringatan lanjut.
OS_RELEASE="${RZ_OS_RELEASE:-/etc/os-release}"
OS_ID="$(sed -n 's/^ID=//p' "$OS_RELEASE" 2>/dev/null | head -1 | tr -d "\"'")"
OS_VER="$(sed -n 's/^VERSION_ID=//p' "$OS_RELEASE" 2>/dev/null | head -1 | tr -d "\"'")"
case "${OS_ID}-${OS_VER}" in
  ubuntu-20.04|ubuntu-22.04|debian-12)
    echo "OS: ${OS_ID} ${OS_VER} didukung (x86_64, systemd OK)" ;;
  *)
    echo "ERROR: OS ${OS_ID:-?} ${OS_VER:-?} belum didukung. Pakai Ubuntu 20.04/22.04 atau Debian 12."
    exit 1 ;;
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

# ---------- helper atomik / unduh / verifikasi ----------
# Pasang file atomik: tmp di direktori tujuan, chmod, backup lama,
# mv (rename) atomik. $1=sumber $2=tujuan $3=mode $4=nobak (rollback)
install_atomic() {
  local src="$1" dst="$2" mode="${3:-755}" tmp
  [ -s "$src" ] || return 1
  mkdir -p "$(dirname "$dst")" || return 1
  tmp="$(mktemp "$(dirname "$dst")/.rz-new.XXXXXX")" || return 1
  if ! install -m "$mode" "$src" "$tmp"; then rm -f "$tmp"; return 1; fi
  if [ -f "$dst" ] && [ "${4:-}" != "nobak" ]; then
    cp -a "$dst" "$dst.bak-update" || { rm -f "$tmp"; return 1; }
  fi
  mv "$tmp" "$dst"
}
# Kembalikan backup .bak-update (tanpa menimpa backup itu sendiri).
rollback_file() { # $1=tujuan $2=mode
  [ -f "$1.bak-update" ] || return 1
  install_atomic "$1.bak-update" "$1" "${2:-755}" nobak
}
# Tulis konten stdin ke /tmp, verifikasi tidak kosong, pasang atomik.
write_atomic() { # $1=tujuan $2=mode ; konten dari stdin (heredoc)
  local dst="$1" mode="${2:-644}" tmp="$WORK/generated.$$.$RANDOM"
  cat > "$tmp" || return 1
  install_atomic "$tmp" "$dst" "$mode"
}
# Unduh ber-timeout + retry terbatas ke file /tmp (bukan path live).
fetch_url() { # $1=url $2=tujuan-tmp $3=max-time per percobaan
  local url="$1" dst="$2" max="${3:-60}" try
  for try in 1 2 3; do
    if curl -fsSL --connect-timeout 10 --max-time "$max" \
         -o "$dst.part" "$url" </dev/null 2>/dev/null \
       && [ -s "$dst.part" ]; then
      mv "$dst.part" "$dst"; return 0
    fi
    rm -f "$dst.part"
    [ "$try" = 3 ] || sleep 2
  done
  return 1
}
RAW="https://raw.githubusercontent.com/roodyzain7/noobzvpns/master"
fetch() { fetch_url "$RAW/$1" "$2" "${3:-60}"; }
verify_file() { # $1=jenis $2=path
  [ -s "$2" ] || return 1
  case "$1" in
    py)   python3 -m py_compile "$2" >/dev/null 2>&1 ;;
    sh)   bash -n "$2" >/dev/null 2>&1 ;;
    json) python3 -m json.tool "$2" >/dev/null 2>&1 ;;
    unit) grep -q '^\[Unit\]' "$2" && grep -qE '^\[(Service|Timer)\]' "$2" ;;
    *)    true ;;
  esac
}
# Ambil file master ke /tmp, verifikasi, pasang atomik. Gagal =
# dicatat ke FAILURES (file wajib), file lama tidak disentuh.
fetch_install() { # $1=nama di repo $2=tujuan $3=mode $4=jenis verifikasi
  local tmp="$WORK/fetch-$(echo "$1" | tr '/' '_')"
  if fetch "$1" "$tmp" && verify_file "${4:-any}" "$tmp" \
     && install_atomic "$tmp" "$2" "${3:-755}"; then
    return 0
  fi
  err "$1 gagal diambil/diverifikasi/dipasang, file lama dipertahankan"
  fail_add "$1"; return 1
}
front_units() {
  local u
  for u in slowdns-xq-test.service slowdns-1ftunnel.service \
           slowdns-roodyzain.service; do
    [ -f "$SYSTEMD_DIR/$u" ] && echo "$u"
  done
}
custom_front_unit() {
  local u
  for u in slowdns-xq-test.service slowdns-1ftunnel.service; do
    [ -f "$SYSTEMD_DIR/$u" ] && { echo "$u"; return 0; }
  done
  return 1
}
restart_verify() { # $1=unit
  systemctl restart "$1" </dev/null 2>/dev/null \
    && systemctl is-active --quiet "$1" </dev/null 2>/dev/null
}
restart_fronts() { # 0 = semua front terpasang active sesudah restart
  local u rc=0
  for u in $(front_units); do
    if restart_verify "$u"; then
      echo "$u restart OK (active)"
    else
      err "$u gagal bangun sesudah restart"; rc=1
    fi
  done
  return $rc
}
unit_exec_bin() { # binary pertama ExecStart unit $1
  sed -n 's/^ExecStart=[-+@!]*\([^ ]*\).*/\1/p' "$SYSTEMD_DIR/$1" 2>/dev/null | head -1
}
# HC/Surya hanya "terpasang" bila rantai lengkap: forward di unit
# front + unit loopback ada + binary loopback executable.
loopback_ok() { # $1=unit loopback $2=port
  local bin u found=1
  [ -f "$SYSTEMD_DIR/$1" ] || return 1
  bin="$(unit_exec_bin "$1")"
  [ -n "$bin" ] && [ -x "$bin" ] || return 1
  for u in $(front_units); do
    grep -q "127.0.0.1:$2" "$SYSTEMD_DIR/$u" && found=0
  done
  return $found
}
# Snapshot hash .key/.pub + unit custom yang sudah ada: installer,
# setup, dan update pertama tidak boleh mengubahnya.
snapshot_keys() {
  : > "$WORK/keys.before"
  if [ -d "$NOOBZ_DIR" ]; then
    find "$NOOBZ_DIR" -type f \( -name '*.pub' -o -name '*.key' \) \
      -exec sha256sum {} + >> "$WORK/keys.before" 2>/dev/null || true
  fi
  CUSTOM_UNIT="$(custom_front_unit || true)"
  CUSTOM_UNIT_SHA=""
  [ -n "$CUSTOM_UNIT" ] && CUSTOM_UNIT_SHA="$(sha256sum "$SYSTEMD_DIR/$CUSTOM_UNIT" | awk '{print $1}')"
}
verify_keys_unchanged() {
  local hash path now rc=0
  while read -r hash path; do
    [ -n "${hash:-}" ] || continue
    now="$(sha256sum "$path" 2>/dev/null | awk '{print $1}')"
    if [ "$now" != "$hash" ]; then
      err "file kunci lama berubah/hilang: $path"; rc=1
    fi
  done < "$WORK/keys.before"
  if [ -n "${CUSTOM_UNIT:-}" ]; then
    now="$(sha256sum "$SYSTEMD_DIR/$CUSTOM_UNIT" 2>/dev/null | awk '{print $1}')"
    if [ "$now" != "$CUSTOM_UNIT_SHA" ]; then
      err "unit front custom $CUSTOM_UNIT berubah, seharusnya dipertahankan"
      rc=1
    fi
  fi
  return $rc
}

# ---------- tuning jaringan (installer sendiri) ----------
# Buffer UDP cap 416KB (212992) + conntrack 262144 + NOTRACK UDP 53
# persisten. Pola sama persis setup-slowdns.py/roodyzain-panel-
# update.sh. Gagal pasang/verifikasi = return 1 (ERROR keras).
TUNING_LIVE="belum"
apply_network_tuning() {
  local name f tmp changed=0 key want got spec chain
  mkdir -p "$SYSCTL_DIR" "$SYSTEMD_DIR" || return 1
  for name in zz-roodyzain-udp-buffer.conf zz-roodyzain-conntrack.conf; do
    f="$SYSCTL_DIR/$name"; tmp="$WORK/$name"
    if [ "$name" = zz-roodyzain-udp-buffer.conf ]; then
      cat > "$tmp" <<'EOF'
# Buffer UDP SlowDNS/DNSTT cap 212992 -> ss rb/tb 425984 (416KB).
net.core.rmem_max=212992
net.core.wmem_max=212992
net.core.rmem_default=212992
net.core.wmem_default=212992
EOF
    else
      cat > "$tmp" <<'EOF'
# Conntrack SlowDNS: tabel besar + NOTRACK UDP 53 (unit
# roodyzain-notrack-udp53) supaya tidak penuh oleh query DNS.
net.netfilter.nf_conntrack_max=262144
EOF
    fi
    if [ -f "$f" ] && cmp -s "$tmp" "$f"; then continue; fi
    install_atomic "$tmp" "$f" 644 || return 1
    changed=1
  done
  tmp="$WORK/roodyzain-notrack-udp53.service"
  cat > "$tmp" <<'EOF'
[Unit]
Description=ROODYZAIN NOTRACK UDP 53 (SlowDNS/DNSTT, anti conntrack penuh)
After=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh -c 'iptables -t raw -C PREROUTING -p udp --dport 53 -j NOTRACK 2>/dev/null || iptables -t raw -A PREROUTING -p udp --dport 53 -j NOTRACK; iptables -t raw -C OUTPUT -p udp --sport 53 -j NOTRACK 2>/dev/null || iptables -t raw -A OUTPUT -p udp --sport 53 -j NOTRACK'
ExecStop=/bin/sh -c 'iptables -t raw -D PREROUTING -p udp --dport 53 -j NOTRACK 2>/dev/null; iptables -t raw -D OUTPUT -p udp --sport 53 -j NOTRACK 2>/dev/null; true'

[Install]
WantedBy=multi-user.target
EOF
  f="$SYSTEMD_DIR/roodyzain-notrack-udp53.service"
  if ! { [ -f "$f" ] && cmp -s "$tmp" "$f"; }; then
    install_atomic "$tmp" "$f" 644 || return 1
    changed=1
  fi
  if [ "$SYSCTL_DIR" != "/etc/sysctl.d" ] && [ "${RZ_TUNING_LIVE:-}" != "1" ]; then
    TUNING_LIVE="file persisten ditulis, penerapan live dilewati (mock)"
    echo "Tuning jaringan: $TUNING_LIVE"
    return 0
  fi
  # NOTRACK dulu (memuat modul conntrack), baru sysctl, lalu verifikasi.
  systemctl daemon-reload </dev/null 2>/dev/null || true
  if command -v iptables >/dev/null; then
    systemctl enable --now roodyzain-notrack-udp53.service </dev/null 2>/dev/null || true
    systemctl restart roodyzain-notrack-udp53.service </dev/null 2>/dev/null || true
  fi
  sysctl --system >/dev/null 2>&1 || true
  local rc=0
  for spec in "net.core.rmem_max 212992" "net.core.wmem_max 212992" \
              "net.netfilter.nf_conntrack_max 262144"; do
    key="${spec% *}"; want="${spec#* }"
    got="$(sysctl -n "$key" 2>/dev/null || echo '?')"
    if [ "$got" != "$want" ]; then
      err "tuning: $key=$got bukan $want (sysctl lain menimpa / modul conntrack belum ada)"
      rc=1
    fi
  done
  if command -v iptables >/dev/null; then
    for chain in "PREROUTING --dport" "OUTPUT --sport"; do
      iptables -t raw -C "${chain%% *}" -p udp "${chain##* }" 53 -j NOTRACK 2>/dev/null \
        || { err "tuning: NOTRACK $chain UDP 53 belum terpasang"; rc=1; }
    done
  else
    err "tuning: iptables tidak ada, NOTRACK UDP 53 belum terpasang"; rc=1
  fi
  [ "$rc" = 0 ] && TUNING_LIVE="terverifikasi live (buffer 212992, conntrack 262144, NOTRACK UDP 53)"
  [ "$changed" = 1 ] && [ "$rc" = 0 ] \
    && echo "Cap buffer UDP 416KB + conntrack 262144/NOTRACK dipasang installer"
  return $rc
}

PASS="${1:-}"
PASS_ARG="$PASS"
PASS_DIABAIKAN=0
DOMAIN="${2:-${RZ_DOMAIN:-}}"
if [ -z "$PASS" ]; then
  # 24 hex (96 bit, samakan panel): panel :3000 publik sebelum
  # Start Installation, password generate tidak boleh lemah.
  PASS="zain$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  [ "${#PASS}" -eq 28 ] \
    || { echo "ERROR: gagal membuat password otomatis. Ulangi install."; exit 1; }
fi
# SHA pin binary panel; env hanya untuk mock sandbox.
URL="${RZ_PANEL_URL:-https://github.com/roodyzain7/noobzvpns/releases/download/v1.0.0-panel/noobzvpns-api.gz}"
SHA="${RZ_PANEL_SHA:-831006e3900857e431089ee7fa38c75d6b579a8aae5db7597f8c30fa3b30bc42}"
export DEBIAN_FRONTEND=noninteractive
snapshot_keys
if [ -n "$CUSTOM_UNIT" ]; then
  echo "Front SlowDNS custom $CUSTOM_UNIT terdeteksi: unit + kunci/.pub dipertahankan, unit generik tidak ditulis."
fi
# python3 wajib (halaman pendamping, routing, setup SlowDNS), sslh
# untuk SlowDNS SSH, iptables untuk NOTRACK; jangan diam-diam
# dilewati bila gagal dipasang.
need=""
command -v curl >/dev/null || need="$need curl"
command -v python3 >/dev/null || need="$need python3"
command -v sslh >/dev/null || need="$need sslh"
command -v iptables >/dev/null || need="$need iptables"
if [ -n "$need" ]; then
  echo "Pasang paket:$need ca-certificates ..."
  timeout 600 apt-get update -qq </dev/null \
    || { echo "ERROR: apt-get update gagal"; exit 1; }
  # shellcheck disable=SC2086
  timeout 600 apt-get install -y -qq $need ca-certificates </dev/null \
    || { echo "ERROR: gagal pasang paket:$need"; exit 1; }
fi
command -v python3 >/dev/null || { echo "ERROR: python3 tidak ada sesudah apt, berhenti"; exit 1; }
command -v curl >/dev/null || { echo "ERROR: curl tidak ada sesudah apt, berhenti"; exit 1; }
command -v sslh >/dev/null || { err "sslh tidak ada sesudah apt, SlowDNS SSH/HC belum jalan"; fail_add sslh; }
command -v iptables >/dev/null || { err "iptables tidak ada sesudah apt, NOTRACK belum jalan"; fail_add iptables; }

apply_network_tuning || { err "tuning buffer 416KB/conntrack/NOTRACK belum terpasang penuh"; fail_add network-tuning; }

# ---------- binary panel: /tmp -> SHA -> atomik ----------
mkdir -p "$NOOBZ_DIR" "$BIN_DIR" "$SYSTEMD_DIR" "$SHARE_DIR"
echo "Download panel..."
if ! fetch_url "$URL" "$WORK/noobzvpns-api.gz" 300; then
  err "download panel gagal sesudah retry, binary lama dipertahankan"; exit 1
fi
if ! echo "$SHA  $WORK/noobzvpns-api.gz" | sha256sum -c - >/dev/null 2>&1; then
  err "SHA-256 panel tidak cocok, batal, binary lama dipertahankan"; exit 1
fi
if ! gzip -t "$WORK/noobzvpns-api.gz" 2>/dev/null \
   || ! gzip -dc "$WORK/noobzvpns-api.gz" > "$WORK/noobzvpns-api" 2>/dev/null \
   || [ ! -s "$WORK/noobzvpns-api" ]; then
  err "rakit binary panel gagal, binary lama dipertahankan"; exit 1
fi
chmod 755 "$WORK/noobzvpns-api"
install_atomic "$WORK/noobzvpns-api" "$NOOBZ_DIR/noobzvpns-api" 755 \
  || { err "binary panel gagal dipasang atomik"; exit 1; }
if [ ! -f "$NOOBZ_DIR/.env" ]; then
  SALT="$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  printf 'PORT=3000\nAPI_PASSWORD=%s\nSERVICE_MODE=panel\nKEY_SALT=%s\n' \
    "$PASS" "$SALT" > "$WORK/env"
  install_atomic "$WORK/env" "$NOOBZ_DIR/.env" 600 \
    || { err ".env panel gagal ditulis"; fail_add panel-env; }
else
  PASS="(password lama di $NOOBZ_DIR/.env)"
  if [ -n "$PASS_ARG" ]; then
    PASS_DIABAIKAN=1
    echo "PERINGATAN: password dari argumen DIABAIKAN karena $NOOBZ_DIR/.env lama sudah ada; password panel TIDAK diganti, tetap password lama di .env itu."
  fi
fi
write_atomic "$SYSTEMD_DIR/noobzvpns-api.service" 644 <<EOF \
  || { err "unit noobzvpns-api gagal ditulis"; fail_add noobzvpns-api.service; }
[Unit]
Description=Noobzvpns API
After=network.target
[Service]
Type=simple
User=root
WorkingDirectory=$NOOBZ_DIR
ExecStart=$NOOBZ_DIR/noobzvpns-api
Restart=always
RestartSec=5
Environment=NODE_ENV=production
LimitNOFILE=65535
[Install]
WantedBy=multi-user.target
EOF
if [ ! -f "$NOOBZ_DIR/panel-version" ]; then
  echo "v1.0.0-panel" > "$WORK/panel-version"
  install_atomic "$WORK/panel-version" "$NOOBZ_DIR/panel-version" 644 || true
fi

# ---------- file master wajib ----------
fetch_install slowdns-output.py "$BIN_DIR/slowdns-output.py" 755 py
fetch_install slowdns-output.example.json "$NOOBZ_DIR/slowdns-output.example.json" 644 json
fetch_install slowdns-output.service "$SYSTEMD_DIR/slowdns-output.service" 644 unit
fetch_install apply-haproxy-routing.py "$BIN_DIR/apply-haproxy-routing.py" 755 py
fetch_install setup-slowdns.py "$BIN_DIR/setup-slowdns.py" 755 py
fetch_install konverter.html "$SHARE_DIR/konverter.html" 644 any
fetch_install roodyzain-panel-update.sh "$BIN_DIR/roodyzain-panel-update.sh" 755 sh
for unit in roodyzain-panel-update.service roodyzain-panel-update.timer \
            roodyzain-panel-watch.service roodyzain-panel-watch.timer; do
  fetch_install "$unit" "$SYSTEMD_DIR/$unit" 644 unit
done
fetch_install roodyzain-panel-watch.sh "$BIN_DIR/roodyzain-panel-watch.sh" 755 sh
fetch_install install-panel.sh "$BIN_DIR/install-panel.sh" 755 sh

# ---------- binary SlowDNS gabungan ----------
# Rakit di /tmp + SHA, pasang atomik ke binary generik DAN binary
# yang benar-benar dipakai front terpasang (custom 109), restart
# front eksplisit; gagal bangun = rollback semua tujuan.
if fetch slowdns-roodyzain/slowdns-roodyzain.sha256 "$WORK/slowdns.sha256"; then
  want="$(awk '{print $1}' "$WORK/slowdns.sha256")"
  ok=1
  : > "$WORK/slowdns.gz.b64"
  for p in 1 2 3 4; do
    if fetch "slowdns-roodyzain/slowdns-roodyzain.gz.b64.part$p" "$WORK/slowdns-part$p" 120; then
      cat "$WORK/slowdns-part$p" >> "$WORK/slowdns.gz.b64"
    else
      ok=0
    fi
  done
  if [ "$ok" = 1 ] && [ -n "$want" ] \
     && base64 -d "$WORK/slowdns.gz.b64" 2>/dev/null | gzip -dc > "$WORK/slowdns-roodyzain" 2>/dev/null \
     && [ -s "$WORK/slowdns-roodyzain" ] \
     && echo "$want  $WORK/slowdns-roodyzain" | sha256sum -c - >/dev/null 2>&1; then
    chmod 755 "$WORK/slowdns-roodyzain"
    dests="$SLOWDNS_BIN"
    for u in $(front_units); do
      bin="$(unit_exec_bin "$u")"
      case " $dests " in
        *" $bin "*) ;;
        *) [ -n "$bin" ] && dests="$dests $bin" ;;
      esac
    done
    slow_ok=1
    for bin in $dests; do
      if [ "$(sha256sum "$bin" 2>/dev/null | awk '{print $1}')" = "$want" ]; then
        echo "Binary SlowDNS sudah sama di $bin, dilewati"
        continue
      fi
      install_atomic "$WORK/slowdns-roodyzain" "$bin" 755 || slow_ok=0
      [ "$(sha256sum "$bin" 2>/dev/null | awk '{print $1}')" = "$want" ] || slow_ok=0
    done
    if [ "$slow_ok" != 1 ]; then
      err "binary SlowDNS gagal dipasang atomik ke semua tujuan"
      fail_add slowdns-roodyzain-binary
    else
      echo "Binary SlowDNS ROODYZAIN terpasang atomik: $dests"
      if [ -n "$(front_units)" ] && ! restart_fronts; then
        err "front SlowDNS gagal bangun, rollback binary lama"
        for bin in $dests; do rollback_file "$bin" 755 || true; done
        restart_fronts || true
        fail_add slowdns-front-restart
      fi
    fi
    fetch_install slowdns-roodyzain.service.example \
      "$NOOBZ_DIR/slowdns-roodyzain.service.example" 644 any
  else
    err "binary SlowDNS ROODYZAIN rakit/verifikasi SHA gagal, binary lama dipertahankan"
    fail_add slowdns-roodyzain-binary
  fi
else
  err "slowdns-roodyzain.sha256 gagal diambil dari master"
  fail_add slowdns-roodyzain.sha256
fi

# ---------- core Xray core sendiri 26.12.22 PIN SHA ----------
# Hanya SHA disetujui d88491a1... (core sendiri 26.12.22, custom
# payload connect HP) yang boleh dipasang; master memuat core
# lain = gagal keras + core terpasang dipertahankan, naik core
# hanya atas perintah + tes HP lalu pin diganti manual (samakan
# roodyzain-panel-update.sh). xray.bin 26.11.9 DeemXray + core
# gagal ee0450de jangan dibundel lagi.
# Rakit di /tmp + SHA + tes config, pasang atomik, restart xray
# hanya bila SHA berubah; gagal bangun = rollback binary lama.
XRAY_CORE_PIN_SHA="d88491a13c49aa8a9c661c7232bc90de017775684d0f32ef56822a9a5c02c778"
if fetch xray-core/xray.sha256 "$WORK/xray.sha256"; then
  want="$(awk '{print $1}' "$WORK/xray.sha256")"
  have="$(sha256sum "$XRAY_BIN" 2>/dev/null | awk '{print $1}')"
  if [ "$want" != "$XRAY_CORE_PIN_SHA" ]; then
    err "xray-core master ${want:-kosong} BUKAN pin disetujui $XRAY_CORE_PIN_SHA — core TIDAK diganti (naik core hanya atas perintah + tes HP payload). Core terpasang dipertahankan."
    fail_add xray-core-pin
  elif [ "$want" = "$have" ]; then
    echo "Core Xray sudah sama dengan repo, dilewati"
  else
    ok=1
    : > "$WORK/xray.gz.b64"
    for p in 1 2 3 4 5 6 7 8; do
      if fetch "xray-core/xray.gz.b64.part$p" "$WORK/xray-part$p" 120; then
        cat "$WORK/xray-part$p" >> "$WORK/xray.gz.b64"
      else
        ok=0
      fi
    done
    cfg=""
    for c in "${RZ_XRAY_CONFIG:-}" /usr/local/etc/xray/config.json /etc/xray/config.json; do
      [ -n "$c" ] && [ -f "$c" ] && { cfg="$c"; break; }
    done
    if [ "$ok" = 1 ] && [ -n "$want" ] \
       && base64 -d "$WORK/xray.gz.b64" 2>/dev/null | gzip -dc > "$WORK/xray" 2>/dev/null \
       && [ -s "$WORK/xray" ] \
       && echo "$want  $WORK/xray" | sha256sum -c - >/dev/null 2>&1; then
      chmod 755 "$WORK/xray"
      if [ -n "$cfg" ] && ! timeout 60 "$WORK/xray" run -test -config "$cfg" </dev/null >/dev/null 2>&1; then
        err "core Xray gagal tes config $cfg, binary lama dipertahankan"
        fail_add xray-core-test
      elif ! install_atomic "$WORK/xray" "$XRAY_BIN" 755; then
        err "core Xray gagal dipasang atomik"; fail_add xray-core
      else
        echo "Core Xray terpasang atomik: $XRAY_BIN"
        if [ -f "$SYSTEMD_DIR/xray.service" ] \
           || systemctl cat xray.service </dev/null >/dev/null 2>&1; then
          if restart_verify xray.service; then
            echo "xray.service restart OK (active)"
          else
            err "xray gagal bangun, rollback binary lama"
            rollback_file "$XRAY_BIN" 755 || true
            systemctl restart xray.service </dev/null 2>/dev/null || true
            fail_add xray-restart
          fi
        fi
      fi
    else
      err "core Xray rakit/verifikasi SHA gagal, binary lama dipertahankan"
      fail_add xray-core
    fi
  fi
else
  err "xray-core/xray.sha256 gagal diambil dari master"
  fail_add xray.sha256
fi

# ---------- restart eksplisit service yang diubah ----------
systemctl daemon-reload </dev/null 2>/dev/null \
  || { err "systemctl daemon-reload gagal"; fail_add daemon-reload; }
systemctl enable noobzvpns-api </dev/null >/dev/null 2>&1 || true
PANEL_RESTART_OK=1
if restart_verify noobzvpns-api; then
  echo "noobzvpns-api restart OK (active)"
else
  err "panel gagal bangun sesudah restart, rollback binary+unit lama"
  rollback_file "$NOOBZ_DIR/noobzvpns-api" 755 || true
  rollback_file "$SYSTEMD_DIR/noobzvpns-api.service" 644 || true
  systemctl daemon-reload </dev/null 2>/dev/null || true
  systemctl restart noobzvpns-api </dev/null 2>/dev/null || true
  fail_add panel-restart; PANEL_RESTART_OK=0
fi
if [ -f "$SYSTEMD_DIR/slowdns-output.service" ]; then
  if systemctl enable --now slowdns-output.service </dev/null >/dev/null 2>&1 \
     && systemctl is-active --quiet slowdns-output.service </dev/null 2>/dev/null; then
    echo "slowdns-output.service active"
  else
    err "slowdns-output gagal bangun, rollback file+unit lama"
    rollback_file "$BIN_DIR/slowdns-output.py" 755 || true
    rollback_file "$SYSTEMD_DIR/slowdns-output.service" 644 || true
    systemctl daemon-reload </dev/null 2>/dev/null || true
    systemctl restart slowdns-output.service </dev/null 2>/dev/null || true
    fail_add slowdns-output-restart
  fi
fi
for timer in roodyzain-panel-update.timer roodyzain-panel-watch.timer; do
  [ -f "$SYSTEMD_DIR/$timer" ] || continue
  if systemctl enable --now "$timer" </dev/null >/dev/null 2>&1 \
     && systemctl is-active --quiet "$timer" </dev/null 2>/dev/null; then
    echo "$timer active"
  else
    err "$timer gagal diaktifkan"; fail_add "$timer"
  fi
done

IP=""
if fetch_url https://api.ipify.org "$WORK/ip" 10; then
  IP="$(tr -d ' \n' < "$WORK/ip")"
fi
[ -n "$IP" ] || IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
# Domain belum diisi tapi terminal interaktif: tanya sekali dengan
# timeout (boleh kosong). stdin tertutup/background: tidak nyangkut,
# lanjut tanpa domain dan bilang terus terang.
if [ -z "$DOMAIN" ]; then
  if [ -t 0 ]; then
    printf 'Domain panel (mis. noob.example.com, kosong = lewati SlowDNS otomatis): '
    if ! read -r -t 60 DOMAIN; then
      echo ""
      echo "PERINGATAN: prompt domain EOF/timeout, lanjut tanpa domain."
      DOMAIN=""
    fi
  else
    echo "PERINGATAN: stdin bukan terminal (tertutup/background), prompt domain dilewati, lanjut tanpa domain."
  fi
fi
if [ -n "$DOMAIN" ]; then
  echo "$DOMAIN" > "$WORK/panel-domain"
  install_atomic "$WORK/panel-domain" "$NOOBZ_DIR/panel-domain" 644 \
    || { err "panel-domain gagal ditulis"; fail_add panel-domain; }
fi
if [ -n "$DOMAIN" ] && [ -f "$BIN_DIR/setup-slowdns.py" ]; then
  echo "Siapkan SlowDNS + konverter untuk $DOMAIN ..."
  timeout 600 python3 "$BIN_DIR/setup-slowdns.py" --domain "$DOMAIN" --dns "$IP" </dev/null \
    || { err "setup-slowdns gagal, jalankan manual: python3 $BIN_DIR/setup-slowdns.py --domain $DOMAIN --dns $IP"; fail_add setup-slowdns; }
  # Setup bisa menulis unit generik baru: restart front eksplisit.
  systemctl daemon-reload </dev/null 2>/dev/null || true
  if [ -n "$(front_units)" ] && ! restart_fronts; then
    fail_add slowdns-front-restart-setup
  fi
fi
# Update pertama langsung (bukan tunggu timer 6 jam): sinkron file
# master, pasang routing SlowDNS+konverter, lengkapi inbound
# sesudah Start Installation bila config Xray sudah ada. Installer
# sendiri sudah memasang tuning/binary di atas; update melengkapi.
if [ "$PANEL_RESTART_OK" = 1 ] && [ -f "$BIN_DIR/roodyzain-panel-update.sh" ]; then
  echo "Jalankan update pertama ..."
  timeout 900 bash "$BIN_DIR/roodyzain-panel-update.sh" </dev/null \
    || { err "update pertama belum lengkap (lihat ringkasan update), watcher/timer akan mencoba lagi"; fail_add update-pertama; }
fi

# ---------- verifikasi akhir, baru boleh klaim selesai ----------
code="000"
for i in $(seq 1 15); do
  code="$(curl -s -o /dev/null -w '%{http_code}' --connect-timeout 3 \
            --max-time 5 http://127.0.0.1:3000/panel/ </dev/null 2>/dev/null || echo 000)"
  [ "$code" = "200" ] && break
  sleep 2
done
if [ "$code" != "200" ]; then
  err "panel tidak bangun (HTTP $code di 127.0.0.1:3000/panel/)"
  if rollback_file "$NOOBZ_DIR/noobzvpns-api" 755; then
    echo "Rollback binary panel ke backup .bak-update + restart ..."
    systemctl restart noobzvpns-api </dev/null 2>/dev/null || true
  fi
  fail_add panel-http
fi
systemctl is-active --quiet noobzvpns-api </dev/null 2>/dev/null \
  || { err "noobzvpns-api tidak active"; fail_add noobzvpns-api-inactive; }
FRONTS="$(front_units | tr '\n' ' ')"
if [ -n "$DOMAIN" ] && [ -z "$FRONTS" ]; then
  err "domain diisi tapi tidak ada unit front SlowDNS terpasang"
  fail_add slowdns-front-missing
fi
for u in $FRONTS; do
  systemctl is-active --quiet "$u" </dev/null 2>/dev/null \
    || { err "$u tidak active"; fail_add "$u-inactive"; }
done
if [ -f "$SYSTEMD_DIR/xray.service" ]; then
  systemctl is-active --quiet xray.service </dev/null 2>/dev/null \
    || { err "xray.service tidak active"; fail_add xray-inactive; }
fi
verify_keys_unchanged || fail_add key-or-custom-unit-changed
HC_STATUS="BELUM aktif (loopback 5301 tidak lengkap; binary tertutup tidak dibundel, fresh memang belum ada)"
loopback_ok slowdns-hc-loopback.service 5301 \
  && HC_STATUS="terpasang (forward front + unit loopback 5301 + binary executable)"
SURYA_STATUS="BELUM aktif (loopback 5302 tidak lengkap; binary tertutup tidak dibundel, fresh memang belum ada)"
loopback_ok slowdns-surya-loopback.service 5302 \
  && SURYA_STATUS="terpasang (forward front + unit loopback 5302 + binary executable)"

echo ""
echo "Buka : http://$IP:3000/panel/"
echo "Password: $PASS"
[ "$PASS_DIABAIKAN" = 1 ] \
  && echo "PERINGATAN: password argumen tadi diabaikan (.env lama dipertahankan), login pakai password lama."
echo "Tuning jaringan: $TUNING_LIVE"
if [ -n "$FRONTS" ]; then
  echo "Front SlowDNS terpasang: $FRONTS"
else
  echo "Front SlowDNS: belum terpasang (domain kosong / belum Start Installation, watcher yang menyiapkan)"
fi
echo "HC SlowDNS: $HC_STATUS"
echo "Surya Tunnel: $SURYA_STATUS"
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
  echo "  python3 $BIN_DIR/setup-slowdns.py --domain DOMAIN_PANEL --dns $IP"
fi
echo "Update otomatis: timer roodyzain-panel-update cek release repo tiap 6 jam."
if [ -n "$FAILURES" ] || [ "$code" != "200" ]; then
  echo ""
  echo "RINGKASAN: instalasi BELUM LENGKAP, yang gagal:$FAILURES"
  echo "Panel mungkin tetap bisa dibuka, tapi jangan dianggap selesai."
  echo "Cek: systemctl status noobzvpns-api; journalctl -u noobzvpns-api -n 50"
  echo "Perbaiki jaringan/repo lalu jalankan lagi installer ini atau:"
  echo "  bash $BIN_DIR/roodyzain-panel-update.sh"
  exit 1
fi
echo ""
echo "=== INSTALASI SELESAI (terverifikasi) ==="
echo "Panel HTTP 200 di 127.0.0.1:3000/panel/, noobzvpns-api active."
[ -n "$FRONTS" ] && echo "Front SlowDNS active: $FRONTS"
exit 0
