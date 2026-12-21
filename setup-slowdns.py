#!/usr/bin/env python3
# ROODYZAIN: siapkan SlowDNS + konverter sesudah Start Installation panel.
# Idempoten: aman dijalankan berulang (installer + timer update 6 jam),
# supaya inbound/routing tidak hilang kalau panel menulis ulang config.
#   setup-slowdns.py --domain panel.example.com --dns 203.0.113.10
# Yang dikerjakan:
#   1. inbound Xray SlowDNS (1FTunnel WS 10090-10092, TCP 10086-10088,
#      mux 10089, DNSTT 5353-5355; vless-dnstt bawaan panel dipindah
#      dari UDP 53 ke 127.0.0.1:5353), client disinkron dari akun ada.
#      Backup + validasi config dulu, restart xray hanya bila berubah.
#   2. kunci HC + 1FTunnel dibuat bila belum ada (tidak pernah ditimpa).
#   3. /etc/noobzvpns/slowdns-output.json dibuat bila belum ada; bila
#      domain diganti, host/NS/DNS di config ikut domain baru (kunci
#      public yang sudah ada dipertahankan).
#   4. unit slowdns-roodyzain + sslh 127.0.0.1:2222, enable + restart;
#      unit ditulis ulang bila domainnya berubah (kunci tidak ditimpa).
#   5. konverter /konverter/ (file + location nginx; routing HAProxy
#      dipasang apply-haproxy-routing.py).
# Record NS Cloudflare tetap manual; daftarnya dicetak di akhir.
import argparse, copy, json, os, shutil, subprocess, sys, time

def env(name, default):
    return os.environ.get(name, default)

XRAY_CONFIG = env("RZ_XRAY_CONFIG", "/usr/local/etc/xray/config.json")
NOOBZ_DIR = env("RZ_NOOBZ_DIR", "/etc/noobzvpns")
SYSTEMD_DIR = env("RZ_SYSTEMD_DIR", "/etc/systemd/system")
SLOWDNS_BIN = env("RZ_SLOWDNS_BIN", "/usr/local/bin/slowdns-roodyzain")
KONVERTER_SRC = env("RZ_KONVERTER_SRC", "/usr/local/share/roodyzain/konverter.html")
KONVERTER_DIR = env("RZ_KONVERTER_DIR", "/var/www/html/konverter")
NGINX_CONF = env("RZ_NGINX_CONF", "/etc/nginx/conf.d/xray.conf")
SSLH_DEFAULT = env("RZ_SSLH_DEFAULT", "/etc/default/sslh")

def log(*a):
    print("[setup-slowdns]", *a, flush=True)

def names(host):
    first, _, rest = host.partition(".")
    return {
        "host": host,
        "hc_ns": "slow." + host,
        "ft_ns": "x1ft-%s.%s" % (first, rest) if rest else "x1ft-" + host,
        "ns1ft": "ns1ft-%s.%s" % (first, rest) if rest else "ns1ft-" + host,
        "dnstt_ns": "dnstt." + host,
        "dnstt_vmess_ns": "dnstt-vmess." + host,
        "dnstt_trojan_ns": "dnstt-trojan." + host,
    }

def systemctl(*args):
    if os.environ.get("RZ_NO_SYSTEMCTL"):
        log("systemctl", " ".join(args), "(dilewati, RZ_NO_SYSTEMCTL)")
        return True
    r = subprocess.run(["systemctl"] + list(args),
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        log("systemctl", " ".join(args), "gagal:", (r.stdout + r.stderr).strip()[-300:])
    return r.returncode == 0

# ---------- 1. inbound Xray ----------
def inbound_templates(n):
    sniff = {"enabled": True, "destOverride": ["http", "tls"]}
    out = []
    for proto, tag, port in (("vless", "vless-slowdns", 10086),
                             ("vmess", "vmess-slowdns", 10087),
                             ("trojan", "trojan-slowdns", 10088)):
        settings = {"clients": []}
        if proto == "vless":
            settings["decryption"] = "none"
        if proto == "trojan":
            settings["udp"] = True
        out.append({"tag": tag, "listen": "127.0.0.1", "port": port,
                    "protocol": proto, "settings": settings,
                    "streamSettings": {"network": "tcp"},
                    "sniffing": copy.deepcopy(sniff)})
    out.append({"tag": "slowdns-mux", "listen": "127.0.0.1", "port": 10089,
                "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1", "port": 10086,
                             "network": "tcp"},
                "sniffing": {"enabled": True,
                             "destOverride": ["http", "tls"],
                             "routeOnly": True}})
    for proto, tag, port, path in (("vless", "vless-1ftunnel", 10090, "/vless"),
                                   ("vmess", "vmess-1ftunnel", 10091, "/vmess"),
                                   ("trojan", "trojan-1ftunnel", 10092, "/trojan")):
        settings = {"clients": []}
        if proto == "vless":
            settings["decryption"] = "none"
        if proto == "trojan":
            settings["udp"] = True
        # network "websocket" (bukan "ws") supaya panel tidak memaksa
        # acceptProxyProtocol pada inbound ini.
        out.append({"tag": tag, "listen": "127.0.0.1", "port": port,
                    "protocol": proto, "settings": settings,
                    "streamSettings": {"network": "websocket",
                                       "wsSettings": {"path": path}},
                    "sniffing": copy.deepcopy(sniff)})
    for proto, tag, port, dom in (
            ("vless", "vless-dnstt", 5353, n["dnstt_ns"]),
            ("vmess", "vmess-dnstt", 5354, n["dnstt_vmess_ns"]),
            ("trojan", "trojan-dnstt", 5355, n["dnstt_trojan_ns"])):
        settings = {"clients": []}
        if proto == "vless":
            settings["decryption"] = "none"
        ib = {"tag": tag, "listen": "127.0.0.1", "port": port,
              "protocol": proto, "settings": settings,
              "streamSettings": {"network": "dnstt",
                                 "dnsttSettings": {"domain": dom,
                                                   "transport": "udp"}}}
        if proto == "vless":
            ib["sniffing"] = copy.deepcopy(sniff)
        out.append(ib)
    return out

def collect_clients(inbounds):
    clients = {"vless": {}, "vmess": {}, "trojan": {}}
    for ib in inbounds:
        proto = ib.get("protocol")
        if proto not in clients:
            continue
        for c in (ib.get("settings") or {}).get("clients") or []:
            key = (c.get("id") or c.get("password") or "", c.get("email") or "")
            if key[0] and key not in clients[proto]:
                clients[proto][key] = copy.deepcopy(c)
    return {p: list(v.values()) for p, v in clients.items()}

def setup_xray(n):
    if not os.path.exists(XRAY_CONFIG):
        log("config Xray belum ada (Start Installation belum jalan), lewati inbound")
        return
    cfg = json.load(open(XRAY_CONFIG))
    inbounds = cfg.get("inbounds") or []
    clients = collect_clients(inbounds)
    templates = {t["tag"]: t for t in inbound_templates(n)}
    changed = False
    seen = set()
    for ib in inbounds:
        tag = ib.get("tag")
        if tag not in templates:
            continue
        seen.add(tag)
        want = templates[tag]
        # vless-dnstt bawaan panel di UDP 53 dipindah ke 127.0.0.1:5353;
        # field kunci inbound SlowDNS disamakan, client disinkron.
        for field in ("listen", "port", "protocol", "streamSettings", "sniffing"):
            if field in want and ib.get(field) != want[field]:
                ib[field] = copy.deepcopy(want[field])
                changed = True
        settings = ib.setdefault("settings", {})
        for k, v in want["settings"].items():
            if k != "clients" and settings.get(k) != v:
                settings[k] = v
                changed = True
        proto = want["protocol"]
        if proto in clients and settings.get("clients") != clients[proto]:
            settings["clients"] = copy.deepcopy(clients[proto])
            changed = True
    for tag, want in templates.items():
        if tag in seen:
            continue
        ib = copy.deepcopy(want)
        proto = want["protocol"]
        if proto in clients:
            ib["settings"]["clients"] = copy.deepcopy(clients[proto])
        inbounds.append(ib)
        changed = True
        log("inbound", tag, "ditambahkan")
    if not changed:
        log("inbound Xray SlowDNS sudah lengkap, tidak berubah")
        return
    cfg["inbounds"] = inbounds
    tmp = XRAY_CONFIG + ".rz-new"
    with open(tmp, "w") as f:
        json.dump(cfg, f, indent=2)
        f.write("\n")
    json.load(open(tmp))  # validasi JSON
    xray = shutil.which("xray") or ("/usr/local/bin/xray"
                                    if os.path.exists("/usr/local/bin/xray") else None)
    if xray and not os.environ.get("RZ_NO_SYSTEMCTL"):
        ok = False
        for cmd in ([xray, "run", "-test", "-c", tmp],
                    [xray, "-test", "-config", tmp]):
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            if r.returncode == 0:
                ok = True
                break
            last = (r.stdout + r.stderr).strip()[-500:]
        if not ok:
            os.unlink(tmp)
            log("validasi xray gagal, config lama dipertahankan:", last)
            return
    bak = XRAY_CONFIG + ".bak-slowdns-" + time.strftime("%Y%m%d-%H%M%S")
    shutil.copy2(XRAY_CONFIG, bak)
    os.replace(tmp, XRAY_CONFIG)
    log("config Xray diperbarui, backup", bak)
    systemctl("restart", "xray.service")

# ---------- 2-4. kunci, config output, unit ----------
def ensure_key(path):
    """Buat pasangan kunci bila belum ada; kembalikan public key (hex)."""
    pub = path[:-4] + ".pub" if path.endswith(".key") else path + ".pub"
    if os.path.exists(path) and os.path.exists(pub):
        return open(pub).read().strip()
    if os.path.exists(path):
        log("kunci", path, "sudah ada tanpa .pub, tidak ditimpa")
        return ""
    if not os.path.exists(SLOWDNS_BIN):
        log("binary slowdns-roodyzain belum ada, kunci", path, "dilewati")
        return ""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    r = subprocess.run([SLOWDNS_BIN, "-gen-key", "-privkey-file", path,
                        "-pubkey-file", pub],
                       capture_output=True, text=True, timeout=60)
    if r.returncode != 0 or not os.path.exists(pub):
        log("buat kunci", path, "gagal:", (r.stdout + r.stderr).strip()[-300:])
        return ""
    os.chmod(path, 0o600)
    log("kunci baru dibuat:", path)
    return open(pub).read().strip()

def setup_slowdns_service(n, dns_ip):
    keydir = os.path.join(NOOBZ_DIR, "slowdns-keys")
    hc_key = ensure_key(os.path.join(keydir, "hc.key"))
    ft_key = ensure_key(os.path.join(keydir, "x1ft.key"))
    os.makedirs(NOOBZ_DIR, exist_ok=True)
    cfg_path = os.path.join(NOOBZ_DIR, "slowdns-output.json")
    old = {}
    if os.path.exists(cfg_path):
        try:
            old = json.load(open(cfg_path))
        except Exception:
            old = {}
    cfg = {"host": n["host"],
           "dns": dns_ip or old.get("dns", ""),
           "hc_ns": n["hc_ns"], "hc_key": hc_key or old.get("hc_key", ""),
           "ft_ns": n["ft_ns"], "ft_key": ft_key or old.get("ft_key", ""),
           "dnstt_ns": n["dnstt_ns"]}
    if cfg != old:
        with open(cfg_path, "w") as f:
            json.dump(cfg, f, indent=2)
            f.write("\n")
        if old and old.get("host") and old.get("host") != n["host"]:
            log("slowdns-output.json diperbarui, domain",
                old.get("host"), "->", n["host"], "(kunci dipertahankan)")
        else:
            log("slowdns-output.json dibuat/dilengkapi")
    else:
        log("slowdns-output.json sudah sesuai domain", n["host"])
    unit_path = os.path.join(SYSTEMD_DIR, "slowdns-roodyzain.service")
    unit_changed = False
    if True:
        unit = """[Unit]
Description=SlowDNS ROODYZAIN (HC + 1FTunnel + DNSTT DeemXray, UDP 53)
After=network-online.target xray.service sslh.service
Wants=network-online.target

[Service]
TimeoutStopSec=15
ExecStart=%s -udp :53 -mtu 1232 -privkey-file %s/x1ft.key -hc-domain %s -hc-privkey-file %s/hc.key -hc-upstream 127.0.0.1:2222 -xray-domain %s -xray-privkey-file %s/x1ft.key -xray-route /vless=127.0.0.1:10090,/vmess=127.0.0.1:10091,/trojan=127.0.0.1:10092 -dnstt-domain %s -dnstt-forward 127.0.0.1:5353 -dnstt-domain %s -dnstt-forward 127.0.0.1:5354 -dnstt-domain %s -dnstt-forward 127.0.0.1:5355 %s 127.0.0.1:2222
Restart=on-failure
RestartSec=5s
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
""" % (SLOWDNS_BIN, keydir, n["hc_ns"], keydir, n["ft_ns"], keydir,
       n["dnstt_ns"], n["dnstt_vmess_ns"], n["dnstt_trojan_ns"], n["ns1ft"])
        cur_unit = open(unit_path).read() if os.path.exists(unit_path) else ""
        if cur_unit != unit:
            os.makedirs(SYSTEMD_DIR, exist_ok=True)
            if cur_unit:
                shutil.copy2(unit_path, unit_path + ".bak-"
                             + time.strftime("%Y%m%d-%H%M%S"))
            with open(unit_path, "w") as f:
                f.write(unit)
            unit_changed = True
            log("unit slowdns-roodyzain.service ditulis untuk domain",
                n["host"], "(kunci tidak ditimpa)")
        else:
            log("unit slowdns-roodyzain.service sudah sesuai domain", n["host"])
    # sslh: SSH -> 22, selain itu -> mux SlowDNS 10089
    if (os.path.exists(SSLH_DEFAULT) or shutil.which("sslh")
            or os.path.isdir(os.path.dirname(SSLH_DEFAULT))):
        cur = open(SSLH_DEFAULT).read() if os.path.exists(SSLH_DEFAULT) else ""
        if "127.0.0.1:2222" not in cur:
            os.makedirs(os.path.dirname(SSLH_DEFAULT), exist_ok=True)
            with open(SSLH_DEFAULT, "w") as f:
                f.write('RUN=yes\nDAEMON_OPTS="--user sslh '
                        '--listen 127.0.0.1:2222 --ssh 127.0.0.1:22 '
                        '--anyprot 127.0.0.1:10089"\n')
            log("/etc/default/sslh ditulis (listen 127.0.0.1:2222)")
        systemctl("enable", "--now", "sslh.service")
        systemctl("restart", "sslh.service")
    else:
        log("sslh belum terpasang, lewati (apt-get install -y sslh)")
    systemctl("daemon-reload")
    systemctl("enable", "--now", "slowdns-roodyzain.service")
    if unit_changed:
        systemctl("restart", "slowdns-roodyzain.service")
    systemctl("restart", "slowdns-output.service")

# ---------- 5. konverter ----------
def setup_konverter():
    if os.path.exists(KONVERTER_SRC):
        dst = os.path.join(KONVERTER_DIR, "index.html")
        same = os.path.exists(dst) and open(dst, "rb").read() == open(KONVERTER_SRC, "rb").read()
        if not same:
            os.makedirs(KONVERTER_DIR, exist_ok=True)
            if os.path.exists(dst):
                shutil.copy2(dst, dst + ".bak-" + time.strftime("%Y%m%d-%H%M%S"))
            shutil.copy2(KONVERTER_SRC, dst)
            log("konverter dipasang ke", dst)
        else:
            log("konverter sudah versi sama")
    else:
        log("file konverter", KONVERTER_SRC, "belum ada, lewati")
    if os.path.exists(NGINX_CONF):
        s = open(NGINX_CONF).read()
        if "location /konverter/" not in s:
            block = ("    location /konverter/ {\n"
                     "        alias %s/;\n"
                     "        index index.html;\n"
                     "    }\n\n" % KONVERTER_DIR)
            if "    location / {" in s:
                s = s.replace("    location / {", block + "    location / {", 1)
            elif "server {" in s:
                s = s.replace("server {", "server {\n" + block, 1)
            else:
                log("struktur nginx tidak dikenal, location konverter dilewati")
                return
            bak = NGINX_CONF + ".bak-konverter-" + time.strftime("%Y%m%d-%H%M%S")
            shutil.copy2(NGINX_CONF, bak)
            tmp = NGINX_CONF + ".rz-new"
            open(tmp, "w").write(s)
            nginx = shutil.which("nginx")
            if nginx and not os.environ.get("RZ_NO_SYSTEMCTL"):
                r = subprocess.run([nginx, "-t"], capture_output=True,
                                   text=True, timeout=60)
                # nginx -t membaca config utama; uji sesudah pasang,
                # rollback bila gagal.
                os.replace(tmp, NGINX_CONF)
                r = subprocess.run([nginx, "-t"], capture_output=True,
                                   text=True, timeout=60)
                if r.returncode != 0:
                    shutil.copy2(bak, NGINX_CONF)
                    log("nginx -t gagal, config lama dikembalikan:",
                        (r.stdout + r.stderr).strip()[-300:])
                    return
            else:
                os.replace(tmp, NGINX_CONF)
            log("location /konverter/ ditambahkan ke nginx, backup", bak)
            systemctl("reload", "nginx.service")
        else:
            log("location /konverter/ nginx sudah ada")
    else:
        log("config nginx belum ada (Start Installation belum jalan), lewati konverter nginx")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--domain", required=True, help="domain panel, mis. noob.example.com")
    ap.add_argument("--dns", default="", help="IP publik VPS (DNS server di output)")
    a = ap.parse_args()
    host = a.domain.strip().lower().rstrip(".")
    if not host or "." not in host:
        print("domain tidak valid:", a.domain)
        return 1
    n = names(host)
    setup_xray(n)
    setup_slowdns_service(n, a.dns.strip())
    setup_konverter()
    print("")
    print("Record NS yang harus dibuat manual di Cloudflare (DNS only/abu-abu):")
    for ns in (n["hc_ns"], n["ft_ns"], n["ns1ft"], n["dnstt_ns"],
               n["dnstt_vmess_ns"], n["dnstt_trojan_ns"]):
        print("  NS  %s  ->  %s" % (ns, host))
    print("A record %s -> IP VPS ini juga harus ada (abu-abu)." % host)
    return 0

if __name__ == "__main__":
    sys.exit(main())
