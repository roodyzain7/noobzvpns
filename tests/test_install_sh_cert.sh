#!/bin/sh
# Mock test install.sh bagian cert/TLS di direktori temp.
# BUKAN bukti instalasi fresh di VPS beneran: binary/service/systemctl
# semuanya dummy, yang diuji hanya perilaku cert/key installer.
# Jalankan sebagai root: sh tests/test_install_sh_cert.sh
set -eu

if [ "$(id -u)" != "0" ]; then
    echo "SKIP: install.sh mensyaratkan root"
    exit 0
fi

REPO=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT INT TERM

# Resource dummy: sengaja TANPA cert.pem/key.pem (seperti repo sekarang).
RES="$TMP/resources"; mkdir -p "$RES"
cp "$REPO/install.sh" "$REPO/config.toml" "$RES/"
ARCH=$(uname -m)
case $ARCH in
    x86_64|amd64)   BINNAME=noobzvpns.x86-64 ;;
    aarch64|arm64)  BINNAME=noobzvpns.aarch64 ;;
    *) echo "SKIP: arch $ARCH"; exit 0 ;;
esac
printf '#!/bin/sh\nexit 0\n' > "$RES/$BINNAME"
printf '[Unit]\nDescription=dummy\n[Service]\nExecStart=/bin/true\n' > "$RES/noobzvpns.service"
# systemctl dummy: catat panggilan, selalu sukses.
printf '#!/bin/sh\necho "$@" >> "%s/systemctl.log"\nexit 0\n' "$TMP" > "$TMP/systemctl"
chmod +x "$TMP/systemctl"

run_install() {
    RZ_NOOBZ_BIN_DIR="$TMP/bin" \
    RZ_NOOBZ_DIR="$TMP/etc/noobzvpns" \
    RZ_SYSTEMD_DIR="$TMP/systemd" \
    RZ_SYSTEMCTL="$TMP/systemctl" \
    sh "$RES/install.sh" "$@"
}
mkdir -p "$TMP/bin" "$TMP/systemd"
CERT="$TMP/etc/noobzvpns/cert.pem"
KEY="$TMP/etc/noobzvpns/key.pem"
fail() { echo "FAIL: $*" >&2; exit 1; }

# 1. Fresh: cert dibuat per VPS, SAN domain, key 600, pasangan cocok.
run_install panel.example.com > "$TMP/fresh.log" 2>&1 || { cat "$TMP/fresh.log"; fail "fresh install gagal"; }
[ -s "$CERT" ] && [ -s "$KEY" ] || fail "fresh: cert/key tidak dibuat"
[ "$(stat -c %a "$KEY")" = "600" ] || fail "fresh: permission key bukan 600"
openssl x509 -in "$CERT" -noout -ext subjectAltName | grep -q 'DNS:panel.example.com' \
    || fail "fresh: SAN domain tidak ada"
[ "$(openssl x509 -in "$CERT" -pubkey -noout)" = "$(openssl pkey -in "$KEY" -pubout 2>/dev/null)" ] \
    || fail "fresh: cert/key tidak sepasang"
grep -q "cert_pem = \"$CERT\"" "$TMP/etc/noobzvpns/config.toml" \
    || fail "fresh: path cert di config tidak konsisten"
echo "OK 1 fresh generate"

# 2. Reinstall dengan cert custom dummy: tidak ditimpa.
openssl req -x509 -newkey rsa:2048 -sha256 -days 30 -nodes \
    -keyout "$KEY" -out "$CERT" -subj "/CN=custom.example.com" \
    -addext "subjectAltName=DNS:custom.example.com" >/dev/null 2>&1
chmod 644 "$KEY"  # permission longgar harus diketatkan installer
SUM_BEFORE=$(sha256sum "$CERT" "$KEY")
run_install panel.example.com > "$TMP/reinstall.log" 2>&1 || { cat "$TMP/reinstall.log"; fail "reinstall gagal"; }
[ "$SUM_BEFORE" = "$(sha256sum "$CERT" "$KEY")" ] || fail "reinstall: cert custom ditimpa"
[ "$(stat -c %a "$KEY")" = "600" ] || fail "reinstall: permission key tidak diketatkan ke 600"
echo "OK 2 reinstall preserve custom"

# 3. Pasangan yatim (key hilang): cert lama di-backup, pasangan baru dibuat.
rm "$KEY"
run_install panel.example.com > "$TMP/partial.log" 2>&1 || { cat "$TMP/partial.log"; fail "partial repair gagal"; }
ls "$CERT".bak.* >/dev/null 2>&1 || fail "partial: cert yatim tidak di-backup"
[ -s "$CERT" ] && [ -s "$KEY" ] || fail "partial: pasangan baru tidak dibuat"
[ "$(openssl x509 -in "$CERT" -pubkey -noout)" = "$(openssl pkey -in "$KEY" -pubout 2>/dev/null)" ] \
    || fail "partial: pasangan baru tidak cocok"
echo "OK 3 partial backup+regenerate"

# 4. Pasangan tidak cocok: installer gagal jelas, file tidak diubah.
openssl req -x509 -newkey rsa:2048 -sha256 -days 30 -nodes \
    -keyout "$TMP/other.key" -out "$TMP/other.crt" -subj "/CN=other.example.com" >/dev/null 2>&1
cp "$TMP/other.key" "$KEY"
SUM_BEFORE=$(sha256sum "$CERT" "$KEY")
if run_install panel.example.com > "$TMP/mismatch.log" 2>&1; then
    fail "mismatch: installer bilang sukses padahal pasangan tidak cocok"
fi
[ "$SUM_BEFORE" = "$(sha256sum "$CERT" "$KEY")" ] || fail "mismatch: file diubah padahal gagal"
grep -q 'tidak sepasang' "$TMP/mismatch.log" || fail "mismatch: pesan error tidak jelas"
echo "OK 4 mismatch gagal jelas, file utuh"

# 5. Resource hilang: gagal sebelum bilang sukses.
rm "$RES/$BINNAME"
cp "$TMP/other.crt" "$CERT"  # pasangan cocok lagi supaya lolos validasi cert
if run_install panel.example.com > "$TMP/missing.log" 2>&1; then
    fail "missing resource: installer bilang sukses"
fi
grep -q 'tidak ditemukan' "$TMP/missing.log" || fail "missing resource: pesan error tidak jelas"
echo "OK 5 resource hilang gagal jelas"

echo "SEMUA TES MOCK LULUS (bukan bukti fresh VPS)"
