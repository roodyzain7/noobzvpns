#!/bin/bash
# ROODYZAIN: watcher sekali jalan sesudah Start Installation panel.
# Timer menjalankan script ini tiap menit. Begitu config hasil Start
# Installation terdeteksi (haproxy.cfg panel + config Xray + nginx),
# update dijalankan sekali otomatis: routing SlowDNS+konverter, inbound
# SlowDNS, setup SlowDNS dari domain panel, dan core sendiri 26.12.22 (pin d88491a1) dipasang
# ulang bila Start Installation menimpanya dengan Xray upstream.
# Sukses -> penanda .post-install-done dibuat dan timer dimatikan,
# jadi tidak perlu menunggu timer update 6 jam / menjalankan manual.
set -u
NOOBZ_DIR="${RZ_NOOBZ_DIR:-/etc/noobzvpns}"
MARKER="${RZ_WATCH_MARKER:-$NOOBZ_DIR/.post-install-done}"
HAPROXY_CFG="${RZ_HAPROXY_CFG:-/etc/haproxy/haproxy.cfg}"
XRAY_CONFIG="${RZ_XRAY_CONFIG:-/usr/local/etc/xray/config.json}"
NGINX_CONF="${RZ_NGINX_CONF:-/etc/nginx/conf.d/xray.conf}"
UPDATE_CMD="${RZ_UPDATE_CMD:-/usr/local/bin/roodyzain-panel-update.sh}"
LOG="${RZ_WATCH_LOG:-/var/log/roodyzain-panel-watch.log}"
log() { echo "[$(date '+%F %T')] $*" | tee -a "$LOG" 2>/dev/null || echo "$*"; }

[ -f "$MARKER" ] && exit 0

# Start Installation selesai bila ketiga config ini sudah dibuat panel.
ready=1
[ -f "$HAPROXY_CFG" ] && grep -q "be_node_panel" "$HAPROXY_CFG" 2>/dev/null || ready=0
[ -f "$XRAY_CONFIG" ] || ready=0
[ -f "$NGINX_CONF" ] || ready=0
if [ "$ready" != 1 ]; then
  # Belum Start Installation / belum selesai: timer mencoba lagi semenit lagi.
  exit 0
fi

# Cegah dua watcher jalan bersamaan (update sendiri juga ber-lock).
exec 9>/tmp/roodyzain-panel-watch.lock
flock -n 9 || { log "watcher lain sedang jalan, lewati"; exit 0; }
[ -f "$MARKER" ] && exit 0

log "Start Installation terdeteksi, jalankan update sekali otomatis ..."
if timeout 900 bash "$UPDATE_CMD"; then
  mkdir -p "$NOOBZ_DIR"
  date '+%F %T' > "$MARKER"
  log "update pasca-Start-Installation selesai, watcher dimatikan"
  if [ -z "${RZ_NO_SYSTEMCTL:-}" ]; then
    systemctl disable --now roodyzain-panel-watch.timer >/dev/null 2>&1 || true
  fi
  exit 0
fi
log "ERROR: update pasca-Start-Installation gagal, timer akan mencoba lagi"
exit 1
