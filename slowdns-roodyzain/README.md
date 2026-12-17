# slowdns-roodyzain

Satu binary SlowDNS ROODYZAIN: HC + 1FTunnel + DNSTT Xray (DeemXray)
berbagi satu soket UDP 53, dipilah per suffix nameserver. Dibangun dari
source dnstt resmi David Fifield 1.20260501.0 (CC0) di `src/`, tambahan
ROODYZAIN di `src/dnstt-server/rz.go`.

## Build

    cd src && go build -o ../slowdns-roodyzain ./dnstt-server

## Pakai (contoh VPS panel noob, live sejak 17 Des 2026)

    slowdns-roodyzain -udp :53 -mtu 1232 \
      -privkey-file /etc/slowdns/ns1ft.key \
      -hc-domain slow.noob.roodyzain.web.id \
      -hc-privkey-file /etc/slowdns/hc.key \
      -hc-upstream 127.0.0.1:2222 \
      -xray-domain x1ft-noob.roodyzain.web.id \
      -xray-privkey-file /etc/slowdns/x1ft.key \
      -xray-route /vless=127.0.0.1:10090,/vmess=127.0.0.1:10091,/trojan=127.0.0.1:10092 \
      -dnstt-domain dnstt.noob.roodyzain.web.id \
      -dnstt-forward 127.0.0.1:5353 \
      ns1ft-noob.roodyzain.web.id 127.0.0.1:2222

Domain utama (argumen) = 1FTunnel SSH. `-hc-domain` = HTTP Custom,
`-xray-domain` = 1FTunnel Xray (route per path WS), `-dnstt-domain`
diteruskan mentah ke inbound DNSTT Xray (DeemXray). Kunci lama tiap
jalur dipakai lagi supaya public key di output akun tidak berubah.

Mode tunggal pengganti binary lama juga bisa:
`-record-type 1|2|4|5|6 DOMAIN UPSTREAM` (HC saja) atau tanpa
handler tambahan (1FTunnel saja).

## Type yang diterima

- HC: TXT (1), NULL (2), DNSKEY (FT/4), HTTPS (RX/5), SVCB (VX/6) —
  hasil probe binary HC referensi mode auto/1/2/4/5/6.
- 1FTunnel: TXT, NULL, A, AAAA, NS, CNAME, MX, SRV, SVCB, HTTPS —
  hasil probe binary 1FTunnel referensi (DNSKEY tidak dijawabnya).
- DNSTT DeemXray: diteruskan mentah, protokolnya urusan Xray.

Belum terpetakan: mode 3 binary HC (MTU 409, tidak ada QTYPE
1–70/terpilih yang dijawab; kemungkinan type ST di aplikasi HC) dan
type TU. Keduanya tidak termasuk yang terbukti connect dari HP.

## Tes

Sesi nyata di sg1 loopback (port tinggi, live tidak disentuh) dengan
client dnstt varian qtype: HC TXT/NULL/DNSKEY/SVCB/HTTPS dan 1FTunnel
TXT/NULL/NS/CNAME/MX/SRV/SVCB/HTTPS semua handshake + TCP echo lolos;
route Xray per path dan forward DNSTT lolos. A/AAAA belum lolos
sesi penuh (MTU KCP per sesi belum adaptif per qtype; binary
referensi 1FTunnel juga tidak lolos dengan client standar).

Catatan penting: binary HC referensi menolak client dnstt standar
dengan "HC release authentication failed" — aplikasi HTTP Custom
punya autentikasi ekstra yang tidak direplikasi di sini. Apakah
aplikasi HC mau connect ke binary ini hanya bisa dibuktikan tes HP.

## Handshake 1FTunnel (app lock) — terpecahkan 17 Des 2026

Aplikasi 1FTunnel tidak memakai Noise_NK standar: handshake-nya
Noise_KK dengan static keypair aplikasi, server harus tahu public
key aplikasi itu sebagai PeerStatic (mode "app lock" di binary
referensi, `SLOWDNS_APP_LOCK=1` = hanya aplikasi yang diterima).
Binary kita sekarang mencoba KK dulu, lalu NK untuk client standar
(kecuali `SLOWDNS_APP_LOCK=1`). Terbukti dari capture HP: tiga sesi
1F gagal NK, lolos KK payload kosong; replay capture ke binary baru
di loopback VPS noob: sesi mulai tanpa authentication failed.
Live di VPS noob, SHA-256 binary terpasang
c8c3ddb9f0587b754c18b3ce768abe4539c1562e9077d55ac17bd3c12c5712c1
(buffer soket UDP 4 MB seperti dnstt 233 — ss rb/tb4194304, nilai set 2 MB karena kernel Linux menggandakan SO_RCVBUF/SO_SNDBUF — + antrean handler 2048, lalu cache/coalesce
query duplikat juga di jalur forward DNSTT DeemXray — salinan query
dari resolver dijawab respons yang sama, tidak diteruskan berulang
ke Xray, supaya query tidak membanjiri resolver operator dan data
asli tidak tenggelam ("bengong"); 17 Des 2026). Catatan
anti-bengong untuk aplikasi HP (mode single/custom selain MAX, app
selection, mode pesawat) ditampilkan di output akun halaman
pendamping.
Terbukti connect dari HP: 1FTunnel Type 1F dan DeemXray DNSTT
(type DNS DeemXray sendiri, termasuk CAA). Type 1F/HC adalah
ciri khas aplikasi 1FTunnel/HC, bukan pilihan di DeemXray.

## Binary di repo

Binary x86_64 dikemas gzip+base64 terpotong
`slowdns-roodyzain.gz.b64.part1`..`part4` (push-files hanya teks),
SHA-256 binary aslinya di `slowdns-roodyzain.sha256`.
install-panel.sh dan roodyzain-panel-update.sh merakit, verifikasi
SHA, dan memasangnya ke /usr/local/bin/slowdns-roodyzain.
