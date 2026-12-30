#!/bin/sh
# NoobzVpn-Server installer.
#
# TLS cert/key TIDAK dibundel di repo (private key bawaan repo bersifat
# publik dan berbahaya untuk server publik). Fresh install membuat
# cert self-signed baru per VPS; reinstall/upgrade TIDAK menimpa
# cert/key yang sudah ada di VPS (custom maupun hasil generate).
# Domain untuk CN/SAN cert baru: argumen pertama, atau env RZ_DOMAIN,
# atau hostname VPS bila keduanya kosong.
set -eu

echo ""
echo "#########################################################"
echo "## -> NoobzVpn-Server by Noobz-ID Software             ##"
echo "## -> Author : Muhammad Nurkholis                      ##"
echo "## -> Email : cholieztzuliz@gmail.com                  ##"
echo "## -> Github : https://github.com/noobz-id             ##"
echo "## -> (c) 2017-2025, Noobz-ID Software                 ##"
echo "#########################################################"
echo ""

BIN="${RZ_NOOBZ_BIN_DIR:-/usr/bin}"
CONFIGS="${RZ_NOOBZ_DIR:-/etc/noobzvpns}"
SYSTEMD="${RZ_SYSTEMD_DIR:-/etc/systemd/system}"
SYSTEMCTL="${RZ_SYSTEMCTL:-$(command -v systemctl || true)}"
RESOURCES=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
MACHINE=$(uname -m)
BINARY_ARCH=""
DOMAIN="${1:-${RZ_DOMAIN:-}}"
DOMAIN_GIVEN=1
[ -n "$DOMAIN" ] || DOMAIN_GIVEN=0

die() {
    echo "Error at installation: $*" >&2
    exit 1
}

if [ "$(id -u)" != "0" ]; then
    die "please run installer as root"
fi

case $MACHINE in
    "x86_64" | "amd64")
        BINARY_ARCH="noobzvpns.x86-64"
    ;;
    "aarch64" | "arm64")
        BINARY_ARCH="noobzvpns.aarch64"
    ;;
    *)
        die "unsuported cpu-arch $MACHINE"
    ;;
esac

echo "CPU-Arch: $MACHINE, Binary: $BINARY_ARCH"

[ -d "$SYSTEMD" ] || die "no systemd directory found. make sure your distro using systemd as default init"
[ -n "$SYSTEMCTL" ] && [ -x "$SYSTEMCTL" ] || die "no systemctl binary found. make sure your distro using systemd as default init"

# Domain/hostname untuk cert baru. Hanya [A-Za-z0-9.-] yang diterima
# supaya aman masuk ke -subj/-addext openssl.
valid_name() {
    case $1 in
        ""|.*|*.|*..*|*[!A-Za-z0-9.-]*) return 1 ;;
        *) return 0 ;;
    esac
}
if [ "$DOMAIN_GIVEN" = "1" ]; then
    valid_name "$DOMAIN" || die "domain tidak valid: $DOMAIN"
else
    DOMAIN=$(hostname -f 2>/dev/null || hostname 2>/dev/null || echo localhost)
    valid_name "$DOMAIN" || DOMAIN="localhost"
fi

# Path cert/key mengikuti config.toml yang sudah ada (custom tidak
# dipindah), atau default $CONFIGS/{cert,key}.pem untuk fresh install.
config_value() {
    sed -n "s/^[[:space:]]*$1[[:space:]]*=[[:space:]]*\"\\([^\"]*\\)\"[[:space:]]*$/\\1/p" \
        "$CONFIGS/config.toml" 2>/dev/null | head -n 1
}
CERT_PEM="$CONFIGS/cert.pem"
KEY_PEM="$CONFIGS/key.pem"
if [ -f "$CONFIGS/config.toml" ]; then
    _v=$(config_value cert_pem); [ -n "$_v" ] && CERT_PEM="$_v"
    _v=$(config_value key_pem);  [ -n "$_v" ] && KEY_PEM="$_v"
fi
case $CERT_PEM in /*) ;; *) die "cert_pem di config.toml harus path absolut: $CERT_PEM" ;; esac
case $KEY_PEM  in /*) ;; *) die "key_pem di config.toml harus path absolut: $KEY_PEM" ;; esac
[ "$CERT_PEM" != "$KEY_PEM" ] || die "cert_pem dan key_pem tidak boleh file yang sama: $CERT_PEM"

# Preflight SEBELUM menyentuh service/binary/cert lama: resource yang
# hilang atau openssl yang tidak ada harus gagal di sini, bukan
# meninggalkan instalasi setengah jadi yang dibilang sukses.
# cert.pem/key.pem dari repo sengaja TIDAK dicari lagi.
for _f in "$BINARY_ARCH" noobzvpns.service config.toml; do
    [ -f "$RESOURCES/$_f" ] || die "file installer tidak ditemukan: $RESOURCES/$_f"
done

HAVE_CERT=0; [ -s "$CERT_PEM" ] && HAVE_CERT=1
HAVE_KEY=0;  [ -s "$KEY_PEM" ] && HAVE_KEY=1
OPENSSL=$(command -v openssl || true)
if [ "$HAVE_CERT" != "1" ] || [ "$HAVE_KEY" != "1" ]; then
    [ -n "$OPENSSL" ] || die "openssl tidak ditemukan, dibutuhkan untuk membuat cert per VPS. Install openssl dulu lalu ulangi."
fi

# Pasangan yang sudah ada tidak ditimpa, tapi divalidasi di muka:
# pasangan rusak/tidak cocok membuat service gagal start, jadi
# installer harus gagal jelas di sini, bukan bilang sukses.
pair_matches() {
    _cert_pub=$("$OPENSSL" x509 -in "$1" -pubkey -noout 2>/dev/null) || return 1
    _key_pub=$("$OPENSSL" pkey -in "$2" -pubout 2>/dev/null) || return 1
    [ -n "$_cert_pub" ] && [ "$_cert_pub" = "$_key_pub" ]
}
CERT_ACTION=""
if [ "$HAVE_CERT" = "1" ] && [ "$HAVE_KEY" = "1" ]; then
    CERT_ACTION="preserve"
    if [ -n "$OPENSSL" ]; then
        pair_matches "$CERT_PEM" "$KEY_PEM" || die "cert/key yang ada tidak valid atau tidak sepasang ($CERT_PEM, $KEY_PEM). File tidak diubah; perbaiki/ganti manual lalu ulangi installer."
        if ! "$OPENSSL" x509 -in "$CERT_PEM" -noout -checkend 0 >/dev/null 2>&1; then
            echo "WARNING: cert yang ada sudah kedaluwarsa ($CERT_PEM), dipertahankan apa adanya. Ganti manual bila perlu."
        fi
    else
        echo "WARNING: openssl tidak ditemukan, cert/key yang ada dipertahankan tanpa validasi."
    fi
elif [ "$HAVE_CERT" = "1" ] || [ "$HAVE_KEY" = "1" ]; then
    CERT_ACTION="repair-partial"
else
    CERT_ACTION="generate"
fi

echo "Preparing upgrade/install..."
if [ -f "$SYSTEMD/noobzvpns.service" ]; then
    "$SYSTEMCTL" daemon-reload || true
    "$SYSTEMCTL" stop noobzvpns.service || true
    "$SYSTEMCTL" disable noobzvpns.service || true
    rm -f "$SYSTEMD/noobzvpns.service"
fi
rm -f "$BIN/noobzvpns"
# cert/key lama TIDAK dihapus di sini (dulu dihapus lalu ditimpa
# pasangan bawaan repo yang private key-nya publik).

echo "Copying binary files..."
mkdir -p "$CONFIGS" "$(dirname -- "$CERT_PEM")" "$(dirname -- "$KEY_PEM")"
cp "$RESOURCES/$BINARY_ARCH" "$BIN/noobzvpns"
cp "$RESOURCES/noobzvpns.service" "$SYSTEMD/noobzvpns.service"
if [ ! -f "$CONFIGS/config.toml" ]; then
    cp "$RESOURCES/config.toml" "$CONFIGS/config.toml"
    # Samakan path cert/key di config baru dengan lokasi sebenarnya.
    _esc_cert=$(printf '%s' "$CERT_PEM" | sed 's/[&|\\]/\\&/g')
    _esc_key=$(printf '%s' "$KEY_PEM" | sed 's/[&|\\]/\\&/g')
    sed -i \
        -e "s|^[[:space:]]*cert_pem[[:space:]]*=.*|cert_pem = \"$_esc_cert\"|" \
        -e "s|^[[:space:]]*key_pem[[:space:]]*=.*|key_pem = \"$_esc_key\"|" \
        "$CONFIGS/config.toml"
fi

generate_cert() {
    _cert_dir=$(dirname -- "$CERT_PEM")
    _key_dir=$(dirname -- "$KEY_PEM")
    case $DOMAIN in
        *[!0-9.]*)
            if [ "$DOMAIN" = "localhost" ]; then
                _san="DNS:localhost,IP:127.0.0.1"
            else
                _san="DNS:$DOMAIN,DNS:localhost,IP:127.0.0.1"
            fi
            ;;
        *)
            _san="IP:$DOMAIN,DNS:localhost,IP:127.0.0.1"
            ;;
    esac
    _tmp_cert=$(mktemp "$_cert_dir/.cert.pem.tmp.XXXXXX")
    _tmp_key=$(mktemp "$_key_dir/.key.pem.tmp.XXXXXX")
    # Generate ke file temp dulu: openssl gagal tidak meninggalkan
    # pasangan setengah jadi di path final.
    if ! "$OPENSSL" req -x509 -newkey rsa:2048 -sha256 -days 3650 -nodes \
            -keyout "$_tmp_key" -out "$_tmp_cert" \
            -subj "/CN=$DOMAIN" \
            -addext "subjectAltName=$_san" \
            -addext "basicConstraints=critical,CA:FALSE" \
            -addext "keyUsage=digitalSignature,keyEncipherment" \
            -addext "extendedKeyUsage=serverAuth" >/dev/null 2>&1; then
        rm -f "$_tmp_cert" "$_tmp_key"
        die "openssl gagal membuat cert untuk $DOMAIN"
    fi
    if ! pair_matches "$_tmp_cert" "$_tmp_key"; then
        rm -f "$_tmp_cert" "$_tmp_key"
        die "cert hasil generate tidak sepasang dengan key-nya"
    fi
    chmod 600 "$_tmp_key"
    chmod 644 "$_tmp_cert"
    mv "$_tmp_key" "$KEY_PEM"
    mv "$_tmp_cert" "$CERT_PEM"
    chmod 600 "$KEY_PEM"
    chmod 644 "$CERT_PEM"
}

case $CERT_ACTION in
    preserve)
        echo "Cert/key yang sudah ada dipertahankan (tidak ditimpa): $CERT_PEM, $KEY_PEM"
        ;;
    repair-partial)
        # Hanya satu dari pasangan yang ada (mis. install terputus):
        # file yatim di-backup, bukan dihapus/ditimpa diam-diam,
        # lalu pasangan baru dibuat supaya service bisa start.
        _stamp=$(date +%Y%m%d%H%M%S)-$$
        if [ "$HAVE_CERT" = "1" ]; then
            mv "$CERT_PEM" "$CERT_PEM.bak.$_stamp"
            echo "WARNING: cert tanpa key di-backup ke $CERT_PEM.bak.$_stamp"
        fi
        if [ "$HAVE_KEY" = "1" ]; then
            mv "$KEY_PEM" "$KEY_PEM.bak.$_stamp"
            echo "WARNING: key tanpa cert di-backup ke $KEY_PEM.bak.$_stamp"
        fi
        echo "Membuat cert self-signed baru per VPS untuk $DOMAIN..."
        generate_cert
        ;;
    generate)
        echo "Membuat cert self-signed baru per VPS untuk $DOMAIN..."
        generate_cert
        ;;
esac

echo "Setting files permission..."
chmod 700 "$BIN/noobzvpns"
chmod 600 "$CONFIGS/config.toml"
chmod 600 "$KEY_PEM"
chmod 644 "$CERT_PEM"
chmod 600 "$SYSTEMD/noobzvpns.service"

# Verifikasi akhir sebelum bilang selesai.
[ -x "$BIN/noobzvpns" ] || die "binary tidak terpasang: $BIN/noobzvpns"
[ -s "$CERT_PEM" ] || die "cert tidak ada sesudah install: $CERT_PEM"
[ -s "$KEY_PEM" ] || die "key tidak ada sesudah install: $KEY_PEM"

echo "Finishing upgrade/install..."
"$SYSTEMCTL" daemon-reload
# enable saja tidak menyalakan service: reinstall berhenti di awal
# (stop+disable+rm unit), jadi tanpa restart panel mati sesudah
# "completed" sampai reboot/manual (audit 30 Des 2026).
"$SYSTEMCTL" enable noobzvpns.service
"$SYSTEMCTL" restart noobzvpns.service
"$SYSTEMCTL" is-active --quiet noobzvpns.service || die "service noobzvpns tidak active sesudah install"

echo "Upgrade/Install completed."

echo ""
echo "[ NOTE ]"
echo "-Config location: $CONFIGS/config.toml"
echo "-SSL cert: $CERT_PEM"
echo "-SSL key : $KEY_PEM (permission 600)"
echo "-Cert dibuat per VPS bila belum ada; reinstall tidak menimpa cert/key yang sudah ada."
echo "-Service Commands :"
echo "   + Start -> systemctl start noobzvpns.service"
echo "   + Restart -> systemctl restart noobzvpns.service"
echo "   + Stop -> systemctl stop noobzvpns.service"
echo "   + Log/Status -> systemctl status noobzvpns.service -l"
echo "   + Enable auto-start (enabled by default) -> systemctl enable noobzvpns.service"
echo "   + Disable auto-start -> systemctl disable noobzvpns.service"
echo "   + Full logs -> journalctl -u noobzvpns.service"
