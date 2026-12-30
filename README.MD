# ROODYZAIN Panel NoobzVPN

Install panel satu perintah di VPS fresh (root, x86_64):

```bash
curl -fsSL https://raw.githubusercontent.com/roodyzain7/noobzvpns/master/install-panel.sh -o /tmp/install-panel.sh && bash /tmp/install-panel.sh "" panel.example.com
```

Argumen kedua = domain panel (boleh juga env `RZ_DOMAIN`; tanpa domain
installer menanyakannya bila terminal interaktif, dan bila tetap kosong
domain diambil otomatis dari Start Installation/panel/nginx oleh
watcher). Installer mengecek arsitektur x86_64 + systemd + port di
awal, memasang python3 + sslh, memverifikasi panel HTTP 200 di akhir,
dan menjalankan update pertama langsung (bukan menunggu timer 6 jam).
File wajib yang gagal diambil membuat installer berakhir ERROR dengan
ringkasan belum lengkap, bukan bilang sukses.

Sesudah selesai, buka `http://IP-VPS:3000/panel/` dengan password yang ditampilkan, lalu tekan **Start Installation** untuk memasang HAProxy + Nginx + Xray + NoobzVPN. Kalau link port 3000 tidak bisa dibuka, buka dulu port **3000** di firewall/security group provider VPS (dan `ufw allow 3000/tcp` bila ufw aktif). Sesudah Start Installation selesai, watcher `roodyzain-panel-watch`
(cek tiap menit, sekali jalan) menjalankan update otomatis supaya
routing menu SlowDNS + konverter `/konverter/` + inbound Xray SlowDNS
+ core Xray terpasang tanpa menunggu timer 6 jam dan tanpa perintah
manual.

Installer sekalian memasang binary **SlowDNS ROODYZAIN** front
(1FTunnel + DNSTT DeemXray dalam satu binary UDP 53) ke
`/usr/local/bin/slowdns-roodyzain`, dan update otomatis 6 jam ikut
memperbaruinya dari repo ini: rakit di `/tmp`, verifikasi SHA-256,
pasang atomik (backup lama + rename), restart eksplisit front yang
benar-benar terpasang (generik maupun custom seperti
`slowdns-xq-test` di 109, unit custom tidak ditimpa) + verifikasi
active, rollback binary lama bila gagal bangun. Source-nya di
`slowdns-roodyzain/` (fork dnstt CC0), binary dikemas
gzip+base64 terpotong dengan SHA-256.

**HC dan Surya tidak dibundel.** Keduanya binary tertutup yang
jalan loopback (`127.0.0.1:5301` HC, `127.0.0.1:5302` Surya) dan
harus dipasang manual; instalasi fresh belum punya HC/Surya.
Forward di unit front, output akun, dan record NS HC/Surya hanya
dipasang/ditampilkan/dicetak bila rantai loopback lengkap:
forward di unit front + unit loopback ada + binary ExecStart
loopback ada dan executable. Tanpa itu tidak ada output/NS
HC/Surya palsu.

Bila domain diisi, `setup-slowdns.py` membuat kunci 1FTunnel
(file `.key`/`.pub` yang sudah ada, termasuk `.pub` yatim, tidak
pernah ditimpa — pubkey/nameserver tetap saat reinstall/update),
config `slowdns-output.json` (ikut domain baru bila domain
diganti, kunci dipertahankan, backup sebelum config/unit/sslh
diubah), unit `slowdns-roodyzain` + sslh 127.0.0.1:2222 (config
sslh lama tanpa `--http 127.0.0.1:80` dibetulkan + restart +
verifikasi, supaya HC VMess/Trojan WS jalan), inbound Xray
SlowDNS (1FTunnel WS 10090-10092, TCP 10086-10088 + mux 10089,
DNSTT 5353-5355), buffer UDP cap **416KB** (sysctl 212992) +
conntrack 262144 + NOTRACK UDP 53 persisten, dan konverter
`/konverter/`, semuanya idempoten dan diulang tiap update. Yang
tetap manual: record NS Cloudflare (hanya NS yang benar-benar
aktif yang dicetak installer), Start Installation di panel, dan
sertifikat domain. Detail:
[slowdns-roodyzain/README.md](slowdns-roodyzain/README.md).

Core Xray yang dipasang installer + update otomatis adalah
**xray.bin 26.11.9 dari pemilik DeemXray** (SHA-256
`d88491a13c49aa8a9c661c7232bc90de017775684d0f32ef56822a9a5c02c778`,
terbukti custom payload + DNSTT connect di HP pemilik di 182).
Core custom 26.12.22 buatan sendiri (ee0450de...) yang sempat
dibundel 30 Des 2026 di-rollback hari yang sama: core itu
merusak custom payload DeemXray (stream payload mentah ditolak
bad MASK), jadi jangan dibundel lagi tanpa perbaikan + tes HP. Di repo dikemas
gzip+base64 terpotong 8 bagian di `xray-core/` + `xray.sha256`.
Installer/update merakitnya, memverifikasi SHA-256, mengetes config
Xray yang ada (`run -test`), mem-backup binary lama ke
`/usr/local/bin/xray.bak-update`, dan me-restart `xray.service`
hanya bila SHA berubah (idempoten); gagal bangun = rollback binary
lama. Bila Start Installation menimpa core ini dengan Xray upstream,
watcher pasca-Start-Installation memasangnya lagi otomatis.

SlowDNS satu panel: sesudah login panel, menu **SlowDNS** muncul di
navigasi bawah panel (status SlowDNS, buat trial 1 hari, output akun
lengkap WS + SlowDNS HC + SlowDNS Surya + 1FTunnel + DNSTT VLESS
type CAA, catatan anti-bengong + MTU, tombol Salin) tanpa login
kedua, dan output SlowDNS/DNSTT sekalian tampil di modal
**Configuration Links**. HC/Surya hanya tampil bila rantai
loopback-nya lengkap (forward di front + unit loopback + binary
executable; binary tertutupnya tidak dibundel, fresh belum ada) (HC Type NULL, Surya Type Automatic +
verifikasi SuryaVPN nyalakan; VLESS TCP 443, VMess/Trojan WS 80 —
HC lewat sslh `--http 127.0.0.1:80`). DNSTT
VMess/Trojan tidak ditampilkan, DeemXray menolak import-nya.
Nameserver, public key, dan path route dibaca dari unit SlowDNS
live, jadi susunan custom seperti 109 (`slowdns-xq-test`,
`slow-sg.*`, `/vless-ws`) tidak tertimpa pola generik. Routing
HAProxy-nya dipasang `apply-haproxy-routing.py` (idempoten,
dijalankan ulang tiap update otomatis 6 jam); halaman lama
`/slowdns/` tetap ada sebagai cadangan.

---

# NoobzVpn-Server

### What is NoobzVpn ?

Independent flexible tunneling protocol with secure & customized transport.

### How is work ?
Like others VPN apps, it just tunneling network for All IPv4/IPv6 TCP, All IPv4/IPv6 UDP (include DNS) connection with secure (encrypted) & customizable transport.

### Transport :
* **Tcp Concurrent** : Bypass all network with single secure tcp tunnel.
* **Tcp Multiplex** : Bypass all network with independent secure tcp tunnel.


# Android Client
[![NoobzVpn](badge/playstore_badge.svg)](https://play.google.com/store/apps/details?id=com.noobz.id.noobzvpn)

# Guide

### Minimum Requirements :
* Most all Linux Distribution with systemd is supported.
* CPU: x86_64(amd64) / arm64(aarch64), 1 Core CPU 512MB(even: 256MB) RAM.
 ### Installation :
* follow this step with **root user / root access** (sudo/doas/etc)
##### Debian / Ubuntu / other Debian Base
```bash
apt update && apt install git
```
##### Fedora / CentOS / RHELL / other RedHat Based
```bash
yum update && yum install git
```
##### Install / Upgrade
```bash
git clone https://github.com/noobz-id/noobzvpns.git && noobzvpns/install.sh
```
##### Full Uninstall
```bash
git clone https://github.com/noobz-id/noobzvpns.git && noobzvpns/uninstall.sh
```


# Manage Service

##### Start Service
* start service, you need to start it after installation to run noobzvpns service to serve the tunnel or to manage users database.

```bash
systemctl start noobzvpns.service
```

##### Restart Service
* restart service, if you change configuration you need to restart the service
```bash
systemctl restart noobzvpns.service
```

##### Stop Service
* stop service, if you want to stop it
```bash
systemctl stop noobzvpns.service
```

##### Auto Start
* enable auto-start service after reboot or at boot. (enabled by default)
```bash
systemctl enable noobzvpns.service
```
* disable auto-start service (you can start it manually)
```bash
systemctl disable noobzvpns.service
```

##### Status
* simple log to see noobzvpns service status and check the error if needed
```bash
systemctl status noobzvpns.service -l
```

##### Logs
* see full logs to see error, warning, debug etc.
```bash
journalctl -u noobzvpns.service
```


# Configuration
* To changed configuration can be done by using text editor like (vim, nano, etc).
* Don't worry, we add documentation on each settings in configuration file.
* **Remember** : after you change some configuration you must restart the service.
```
# Here the config file location
/etc/noobzvpns/config.toml
```

### SSL Certificate
Repo ini **tidak lagi membundel** `cert.pem`/`key.pem`. `install.sh`
membuat cert self-signed baru **per VPS** (openssl, RSA 2048, 3650
hari, SAN dari domain argumen pertama/`RZ_DOMAIN`/hostname, key
permission `600`) bila pasangan cert/key belum ada, dan
**reinstall/upgrade tidak menimpa** cert/key yang sudah ada — custom
maupun hasil generate. Path cert/key mengikuti `cert_pem`/`key_pem`
di `config.toml` yang sudah ada.

**WARNING** : pasangan cert/key bawaan upstream lama yang dulu ikut
di repo bersifat publik (private key-nya diketahui siapa pun) dan
berbahaya untuk server publik. File-nya dihapus dari head repo,
tetapi salinannya tetap ada di histori Git publik, jadi pasangan lama
itu harus dianggap bocor selamanya: server yang masih memakainya
wajib mengganti cert/key-nya (hapus pasangan lama lalu jalankan
ulang `install.sh`, atau pasang cert sendiri seperti di bawah).

##### SSL Certificate
```
# fullchain.pem / certificate.pem
/etc/noobzvpns/cert.pem
```
##### SSL Private Key
```
# privkey.pem / private-key.pem
/etc/noobzvpns/key.pem
```
Fresh install tidak perlu langkah manual: cert dibuat otomatis per
VPS, contoh dengan domain untuk SAN:

```bash
./install.sh panel.example.com
# atau: RZ_DOMAIN=panel.example.com ./install.sh
```

You can also generate self-signed certificate and private-key yourself, make sure **openssl** installed in your vps (server).
```bash
# 1. change dir to /etc/noobzvpns/
cd /etc/noobzvpns
# 2. backup existing cert.pem & key.pem (jangan langsung dihapus)
mv cert.pem cert.pem.bak; mv key.pem key.pem.bak
# 3. generate cert.pem & key.pem using openssl (ganti domainnya)
openssl req -x509 -newkey rsa:2048 -sha256 -days 3650 -nodes \
  -keyout key.pem -out cert.pem -subj "/CN=panel.example.com" \
  -addext "subjectAltName=DNS:panel.example.com,DNS:localhost,IP:127.0.0.1"
chmod 600 key.pem; chmod 644 cert.pem
# 4. restart service
systemctl restart noobzvpns.service
```
Or, you can change it using your own signed certificate or free signed certificate from [Let's Encrypt](https://letsencrypt.org/) using [certbot](https://certbot.eff.org/) or [acme.sh](https://github.com/acmesh-official/acme.sh). then you can set the cert (certificate) and key (private-key) path in noobzvpns config.

# Commandline
You can read the example and documentation in here: [COMMANDLINE.MD](COMMANDLINE.MD)

# Changelogs
If you have been used this program before and then you want to upgrade it, please see: [CHANGELOGS.MD](CHANGELOGS.MD) before you upgrade it.
