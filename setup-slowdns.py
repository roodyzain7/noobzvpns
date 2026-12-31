#!/usr/bin/env python3
# ROODYZAIN: siapkan SlowDNS + konverter sesudah Start Installation panel.
# Idempoten: aman dijalankan berulang (installer + timer update 6 jam),
# supaya inbound/routing tidak hilang kalau panel menulis ulang config.
#   setup-slowdns.py --domain panel.example.com --dns 203.0.113.10
# Yang dikerjakan:
#   1. inbound Xray SlowDNS (1FTunnel WS 10090-10092, TCP 10086-10088,
#      mux 10089, DNSTT 5353-5355; vless-dnstt bawaan panel dipindah
#      dari UDP 53 ke 127.0.0.1:5353), client disinkron dari akun ada.
#      Inbound Shadowsocks ss-ws 10004 ditambah hanya bila belum ada
#      inbound SS WS /ss-ws (existing manual tidak ditulis ulang),
#      supaya output MaxDNS Shadowsocks punya jalur SS WS TLS.
#      Backup + validasi config dulu, restart xray hanya bila berubah.
#   2. kunci 1FTunnel dibuat bila belum ada; file .key/.pub yang
#      sudah ada (termasuk .pub yatim) tidak pernah ditimpa, jadi
#      pubkey/nameserver tetap saat reinstall/update.
#   3. /etc/noobzvpns/slowdns-output.json dibuat bila belum ada; bila
#      domain diganti, host/NS/DNS di config ikut domain baru (kunci
#      public yang sudah ada dipertahankan). Backup sebelum ubah
#      config/unit/sslh.
#   4. unit slowdns-roodyzain + sslh 127.0.0.1:2222 (--http
#      127.0.0.1:80 wajib untuk HC VMess/Trojan WS; config sslh lama
#      tanpa --http dibetulkan), enable + restart + verifikasi.
#      HC/Surya adalah binary tertutup loopback (5301/5302) yang
#      TIDAK dibundel repo: forward + output + NS HC/Surya hanya
#      dipasang/dicetak bila rantai loopback lengkap (forward di
#      unit front + unit loopback + binary executable). Instalasi
#      fresh belum punya HC/Surya sampai dipasang manual.
#   5. buffer UDP cap 416KB (sysctl 212992) + conntrack 262144 +
#      NOTRACK UDP 53 persisten, atau peringatan jujur bila gagal.
#   6. konverter /konverter/ (file + location nginx; routing HAProxy
#      dipasang apply-haproxy-routing.py).
# Record NS Cloudflare tetap manual; hanya NS yang benar-benar
# aktif/terpasang yang dicetak di akhir.
# Nameserver/MTU/route/forward DNSTT custom di unit generik yang
# sudah ada (mis. alias DNSTT 182) dipertahankan, tidak ditimpa
# pola generik tiap timer jalan. DNSTT DeemXray hanya VLESS:
# inbound/forward/NS vmess-dnstt+trojan-dnstt tidak dibuat lagi
# (inbound lama yang sudah ada tidak dihapus otomatis).
# Kegagalan keras (validasi Xray, kunci 1FTunnel/MaxDNS, sslh,
# restart front, ss-ws bentrok port, nginx -t) membuat exit 1 —
# dulu selalu exit 0 sehingga timer/installer menganggap lengkap.
# Belum Start Installation (config Xray/nginx belum ada) dan
# HC/Surya loopback belum terpasang BUKAN kegagalan keras.
import argparse, copy, json, os, re, shlex, shutil, stat, subprocess, sys, time

FAILURES = []

def fail(msg):
    if msg not in FAILURES:
        FAILURES.append(msg)
    log("GAGAL:", msg)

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
SYSCTL_DIR = env("RZ_SYSCTL_DIR", "/etc/sysctl.d")

def log(*a):
    print("[setup-slowdns]", *a, flush=True)

def names(host):
    first, _, rest = host.partition(".")
    return {
        "host": host,
        "hc_ns": "slow." + host,
        "ft_ns": "x1ft-%s.%s" % (first, rest) if rest else "x1ft-" + host,
        "ns1ft": "ns1ft-%s.%s" % (first, rest) if rest else "ns1ft-" + host,
        # Alias standar DNSTT fresh samakan panel (keputusan
        # 30 Des 2026): utama dnstt-<domain> :5353 + alias
        # dnstt.<domain> :5354, inbound alias menggantikan
        # vmess-dnstt generik yang mati. Existing (unit/config
        # lama) dipertahankan effective_names, tidak ditukar.
        "dnstt_ns": "dnstt-" + host,
        "dnstt_alias_ns": "dnstt." + host,
        "dnstt_vmess_ns": "dnstt-vmess." + host,
        "dnstt_trojan_ns": "dnstt-trojan." + host,
        "surya_ns": "surya." + host,
        "max_ns": "ns-max." + host,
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

def _read_text(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except Exception:
        return ""

def _exec_tokens(unit_text):
    text = unit_text.replace("\\\n", " ")
    m = re.search(r"(?m)^ExecStart=(.+)$", text)
    if not m:
        return []
    try:
        return shlex.split(m.group(1))
    except Exception:
        return m.group(1).split()

def _flag(tokens, name):
    for i, tok in enumerate(tokens[:-1]):
        if tok == name:
            return tokens[i + 1]
    return ""

def _flag_pairs(tokens, first, second):
    return [(tokens[i + 1], tokens[i + 3])
            for i, tok in enumerate(tokens[:-3])
            if tok == first and tokens[i + 2] == second]

def _pubkey_for_privkey(path):
    if not path:
        return ""
    candidates = []
    if path.endswith(".key"):
        candidates.append(path[:-4] + ".pub")
    candidates.extend([path + ".pub", path + ".pubkey"])
    for candidate in candidates:
        value = _read_text(candidate)
        if value:
            return value
    return ""

def _binary_executable(tokens):
    if not tokens:
        return False
    path = tokens[0].lstrip("-@+!")
    return bool(path) and os.path.isfile(path) and os.access(path, os.X_OK)

def loopback_tokens(unit_name):
    return _exec_tokens(_read_text(os.path.join(SYSTEMD_DIR, unit_name)))

def loopback_installed(unit_name):
    """Unit loopback ada DAN binary ExecStart-nya ada+executable."""
    return _binary_executable(loopback_tokens(unit_name))

def backup_file(path):
    if os.path.exists(path):
        bak = path + ".bak-" + time.strftime("%Y%m%d-%H%M%S")
        shutil.copy2(path, bak)
        return bak
    return ""

def write_if_changed(path, content):
    """Tulis atomik (tmp di direktori sama + os.replace) hanya bila
    berubah; backup file lama dulu. Kembalikan True bila berubah."""
    cur = ""
    if os.path.exists(path):
        with open(path) as f:
            cur = f.read()
    if cur == content:
        return False
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    bak = backup_file(path)
    tmp = path + ".rz-new"
    with open(tmp, "w") as f:
        f.write(content)
        f.flush()
        os.fsync(f.fileno())
    # Pertahankan mode/pemilik file lama (tmp baru default umask
    # 644; config berisi kredensial tidak boleh melonggar diam-diam).
    if bak:
        st = os.stat(bak)
        os.chmod(tmp, stat.S_IMODE(st.st_mode))
        try:
            os.chown(tmp, st.st_uid, st.st_gid)
        except OSError:
            pass
    os.replace(tmp, path)
    if bak:
        log("backup", bak)
    return True

def custom_front():
    """Unit front SlowDNS custom yang sudah memegang UDP 53.

    Di 109 front-nya slowdns-xq-test dengan route/domain/kunci
    sendiri. Setup generik tidak boleh membuat unit
    slowdns-roodyzain kedua atau menulis ulang inbound Xray-nya;
    cukup lengkapi config output dari unit yang ada.
    """
    for name in ("slowdns-xq-test.service", "slowdns-1ftunnel.service"):
        path = os.path.join(SYSTEMD_DIR, name)
        text = _read_text(path)
        if text:
            return name, _exec_tokens(text)
    return "", []

def custom_output_config(n, dns_ip, old):
    _unit, front = custom_front()
    hc = loopback_tokens("slowdns-hc-loopback.service")
    surya = loopback_tokens("slowdns-surya-loopback.service")
    pairs = _flag_pairs(front, "-dnstt-domain", "-dnstt-forward")
    surya_pair = next(((dm, fw) for dm, fw in pairs
                       if fw == "127.0.0.1:5302"), ("", ""))
    dnstt_pair = next(((dm, fw) for dm, fw in pairs
                       if fw.endswith(":5353")), ("", ""))
    # Rantai lengkap saja: forward di front + unit loopback +
    # binary executable. Selain itu HC/Surya dikosongkan supaya
    # output/NS tidak mencetak config palsu.
    hc_ok = (_flag(front, "-hc-forward") == "127.0.0.1:5301"
             and _binary_executable(hc))
    surya_ok = bool(surya_pair[0]) and _binary_executable(surya)
    # MaxDNS hanya bila rantai lengkap: flag -max-domain +
    # max.pub pasangan -max-privkey-file 64 hex + upstream
    # loopback 443 + binary front executable. Config lama saja
    # tidak membuat output/NS MaxDNS tampil.
    max_key = _pubkey_for_privkey(_flag(front, "-max-privkey-file"))
    max_ok = bool(_binary_executable(front)
                  and _flag(front, "-max-domain")
                  and _flag(front, "-max-upstream") in (
                      "127.0.0.1:443", "localhost:443", "[::1]:443")
                  and re.fullmatch(r"[0-9a-fA-F]{64}", max_key or ""))
    return {
        "host": n["host"],
        "dns": dns_ip or old.get("dns", ""),
        "hc_ns": (_flag(front, "-hc-domain") or old.get("hc_ns", "")) if hc_ok else "",
        "hc_key": ((_pubkey_for_privkey(_flag(hc, "-privkey-file"))
                    or _read_text("/root/slowdns/server.pub")
                    or old.get("hc_key", "")) if hc_ok else ""),
        "surya_ns": (surya_pair[0] if surya_ok else ""),
        "surya_key": ((_pubkey_for_privkey(_flag(surya, "-privkey-file"))
                       or _read_text("/root/slowdns-surya/server.pub")
                       or old.get("surya_key", "")) if surya_ok else ""),
        "ft_ns": _flag(front, "-xray-domain") or old.get("ft_ns", ""),
        "ft_key": (_pubkey_for_privkey(_flag(front, "-xray-privkey-file"))
                   or _pubkey_for_privkey(_flag(front, "-privkey-file"))
                   or _read_text("/etc/slowdns-xq-test/key.pub")
                   or old.get("ft_key", "")),
        "dnstt_ns": dnstt_pair[0],
        "dnstt_alias_ns": next(
            (dm for dm, fw in pairs
             if fw.endswith(":5354") and dm != dnstt_pair[0]), ""),
        "max_ns": _flag(front, "-max-domain") if max_ok else "",
        "max_key": max_key if max_ok else "",
    }

def read_output_cfg():
    try:
        return json.load(open(os.path.join(NOOBZ_DIR, "slowdns-output.json")))
    except Exception:
        return {}

def effective_names(n):
    """Nameserver efektif: unit generik yang sudah ada menang dari
    pola generik, lalu config output lama (host sama). Tanpa ini
    timer 6 jam menimpa nameserver custom/alias DNSTT/MTU/route
    kembali ke generik. Domain panel diganti = pola generik baru
    (config lama host beda tidak dipakai; unit lama tetap menang
    karena itu yang benar-benar jalan sampai diganti manual)."""
    eff = dict(n)
    old = read_output_cfg()
    same_host = old.get("host") == n["host"]
    tokens = _exec_tokens(_read_text(
        os.path.join(SYSTEMD_DIR, "slowdns-roodyzain.service")))
    pairs = _flag_pairs(tokens, "-dnstt-domain", "-dnstt-forward")
    def pair_domain(port):
        return next((dm for dm, fw in pairs
                     if fw.endswith(":" + str(port))), "")
    def pick(unit_val, old_key, generic):
        if unit_val:
            return unit_val
        if same_host and old.get(old_key):
            return old[old_key]
        return generic
    eff["hc_ns"] = pick(_flag(tokens, "-hc-domain"), "hc_ns", n["hc_ns"])
    eff["surya_ns"] = pick(pair_domain(5302), "surya_ns", n["surya_ns"])
    eff["ft_ns"] = pick(_flag(tokens, "-xray-domain"), "ft_ns", n["ft_ns"])
    eff["dnstt_ns"] = pick(pair_domain(5353), "dnstt_ns", n["dnstt_ns"])
    eff["dnstt_alias_ns"] = pick(pair_domain(5354), "dnstt_alias_ns",
                                 n["dnstt_alias_ns"])
    if eff["dnstt_alias_ns"] == eff["dnstt_ns"]:
        # Main sudah bentuk alias: aliasnya bentuk satunya.
        eff["dnstt_alias_ns"] = (n["dnstt_ns"]
                                 if eff["dnstt_ns"] != n["dnstt_ns"]
                                 else n["dnstt_alias_ns"])
    eff["max_ns"] = pick(_flag(tokens, "-max-domain"), "max_ns", n["max_ns"])
    if len(tokens) >= 2 and tokens[-1] == "127.0.0.1:2222" \
            and "." in tokens[-2]:
        eff["ns1ft"] = tokens[-2]
    # Forward DNSTT ekstra (alias, mis. 182 :5354 domain custom)
    # dipertahankan; pasangan generik vmess/trojan mati dibuang.
    eff["_extra_dnstt_pairs"] = [
        (dm, fw) for dm, fw in pairs
        if not fw.endswith(":5353") and not fw.endswith(":5302")
        and not (fw.endswith(":5354") and dm == eff["dnstt_alias_ns"])
        and dm not in (n["dnstt_vmess_ns"], n["dnstt_trojan_ns"])]
    mtu = _flag(tokens, "-mtu")
    eff["_mtu"] = mtu if mtu.isdigit() and 100 <= int(mtu) <= 4096 else "1232"
    eff["_xray_route"] = _flag(tokens, "-xray-route") or (
        "/vless=127.0.0.1:10090,/vmess=127.0.0.1:10091,"
        "/trojan=127.0.0.1:10092,/ss-ws=127.0.0.1:10004")
    return eff

def ss_ws_port():
    """Port inbound ss-ws yang benar-benar ada di config Xray
    (existing manual bisa bukan 10004); default 10004."""
    try:
        cfg = json.load(open(XRAY_CONFIG))
    except Exception:
        return 10004
    for ib in cfg.get("inbounds") or []:
        if not isinstance(ib, dict) or ib.get("protocol") != "shadowsocks":
            continue
        ws_path = ((ib.get("streamSettings") or {})
                   .get("wsSettings") or {}).get("path", "")
        if ib.get("tag") == "ss-ws" or ws_path == "/ss-ws":
            port = ib.get("port")
            if isinstance(port, int) and 1 <= port <= 65535:
                return port
    return 10004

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
    # DNSTT DeemXray hanya VLESS. vmess/trojan-dnstt (5354/5355)
    # dulu ikut dibuat + di-forward + NS-nya dicetak padahal mati;
    # inbound lama yang sudah ada tidak dihapus di sini.
    for tag, port, dom in (("vless-dnstt", 5353, n["dnstt_ns"]),
                           ("vless-dnstt-alias", 5354,
                            n.get("dnstt_alias_ns", ""))):
        if not dom:
            continue
        out.append({"tag": tag, "listen": "127.0.0.1", "port": port,
                    "protocol": "vless",
                    "settings": {"clients": [], "decryption": "none"},
                    "streamSettings": {"network": "dnstt",
                                       "dnsttSettings": {"domain": dom,
                                                         "transport": "udp"}},
                    "sniffing": copy.deepcopy(sniff)})
    return out

def collect_clients(inbounds):
    clients = {"vless": {}, "vmess": {}, "trojan": {}, "shadowsocks": {}}
    for ib in inbounds:
        proto = ib.get("protocol")
        if proto not in clients:
            continue
        for c in (ib.get("settings") or {}).get("clients") or []:
            if not isinstance(c, dict):
                continue
            key = (c.get("id") or c.get("password") or "",
                   c.get("email") or "", c.get("method") or "")
            if key[0] and key not in clients[proto]:
                clients[proto][key] = copy.deepcopy(c)
    return {p: list(v.values()) for p, v in clients.items()}

def ss_ws_inbound(clients):
    """Inbound Shadowsocks WS /ss-ws port 10004 (route front
    /ss-ws=127.0.0.1:10004 + tujuan MaxDNS upstream 443 lewat
    HAProxy). Client SS yang sudah ada ikut dibawa."""
    return {"tag": "ss-ws", "listen": "127.0.0.1", "port": 10004,
            "protocol": "shadowsocks",
            "settings": {"clients": copy.deepcopy(clients),
                         "network": "tcp,udp"},
            "streamSettings": {"network": "websocket",
                               "wsSettings": {"path": "/ss-ws"}},
            "sniffing": {"enabled": True,
                         "destOverride": ["http", "tls"]}}

def has_ss_ws(inbounds):
    for ib in inbounds:
        if not isinstance(ib, dict) or ib.get("protocol") != "shadowsocks":
            continue
        ws_path = ((ib.get("streamSettings") or {})
                   .get("wsSettings") or {}).get("path", "")
        if ib.get("tag") == "ss-ws" or ws_path == "/ss-ws":
            return True
    return False

def setup_xray(n, sync_only=False):
    if not os.path.exists(XRAY_CONFIG):
        log("config Xray belum ada (Start Installation belum jalan), lewati inbound")
        return
    cfg = json.load(open(XRAY_CONFIG))
    inbounds = cfg.get("inbounds") or []
    clients = collect_clients(inbounds)
    templates = {} if sync_only else {t["tag"]: t for t in inbound_templates(n)}
    changed = False
    seen = set()
    # Sinkron akun ke SEMUA inbound se-protokol (standar WS/gRPC/
    # HTTPUpgrade/XHTTP + SlowDNS + DNSTT main/alias + ss-ws):
    # akun baru di satu inbound tidak boleh hilang di inbound lain
    # (109 inbound standar, alias DNSTT). Hanya field clients;
    # port/path/domain custom tidak disentuh. Di jalur sync_only
    # (front custom 109) template generik tidak dipasang.
    for ib in inbounds:
        if not isinstance(ib, dict):
            continue
        proto = ib.get("protocol")
        settings = ib.get("settings") or {}
        if proto in clients and isinstance(settings.get("clients"), list) \
                and settings.get("clients") != clients[proto]:
            settings["clients"] = copy.deepcopy(clients[proto])
            ib["settings"] = settings
            changed = True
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
    # Shadowsocks WS: panel lama belum tentu membuat inbound
    # ss-ws, padahal route front /ss-ws + MaxDNS membutuhkannya.
    # Tambah HANYA bila belum ada inbound SS WS /ss-ws sama
    # sekali; ss-ws existing (mis. manual port 10007 di 109)
    # port-nya dipertahankan, client-nya DISINKRON (union akun SS
    # yang ada — dulu akun SS baru tidak pernah masuk ss-ws
    # existing, MaxDNS/WS-nya ditolak padahal output tampil).
    if not has_ss_ws(inbounds):
        if any(isinstance(ib, dict) and ib.get("port") == 10004
               for ib in inbounds):
            fail("port 10004 sudah dipakai inbound lain, ss-ws tidak"
                 " ditambahkan (MaxDNS belum lengkap)")
        else:
            inbounds.append(ss_ws_inbound(clients.get("shadowsocks", [])))
            changed = True
            log("inbound ss-ws ditambahkan")
    else:
        for ib in inbounds:
            if not isinstance(ib, dict) or ib.get("protocol") != "shadowsocks":
                continue
            ws_path = ((ib.get("streamSettings") or {})
                       .get("wsSettings") or {}).get("path", "")
            if ib.get("tag") != "ss-ws" and ws_path != "/ss-ws":
                continue
            settings = ib.setdefault("settings", {})
            if settings.get("clients") != clients.get("shadowsocks", []):
                settings["clients"] = copy.deepcopy(
                    clients.get("shadowsocks", []))
                changed = True
                log("client ss-ws existing disinkron, port",
                    ib.get("port"), "dipertahankan")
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
            fail("validasi xray gagal, config lama dipertahankan: " + last)
            return
    bak = XRAY_CONFIG + ".bak-slowdns-" + time.strftime("%Y%m%d-%H%M%S")
    shutil.copy2(XRAY_CONFIG, bak)
    # Mode/pemilik config lama dipertahankan (tmp default 644;
    # config berisi UUID/password semua akun).
    st = os.stat(bak)
    os.chmod(tmp, stat.S_IMODE(st.st_mode))
    try:
        os.chown(tmp, st.st_uid, st.st_gid)
    except OSError:
        pass
    os.replace(tmp, XRAY_CONFIG)
    log("config Xray diperbarui, backup", bak)
    if not systemctl("restart", "xray.service"):
        fail("restart xray.service gagal sesudah config diperbarui")
    elif not os.environ.get("RZ_NO_SYSTEMCTL") and not systemctl(
            "is-active", "--quiet", "xray.service"):
        fail("xray.service tidak active sesudah restart")

# ---------- 2-4. kunci, config output, unit ----------
def ensure_key(path):
    """Buat pasangan kunci bila belum ada; kembalikan public key (hex).

    File .key ATAU .pub yang sudah ada tidak pernah ditimpa —
    termasuk .pub yatim tanpa .key (dulu tertimpa diam-diam dan
    pubkey berubah). Pasangan tidak lengkap = peringatan jujur +
    kunci kosong, bukan kunci baru.
    """
    pub = path[:-4] + ".pub" if path.endswith(".key") else path + ".pub"
    if os.path.exists(path) and os.path.exists(pub):
        return open(pub).read().strip()
    if os.path.exists(path):
        fail("kunci %s sudah ada tanpa .pub, tidak ditimpa;"
             " pasang .pub pasangannya manual" % path)
        return ""
    if os.path.exists(pub):
        fail("%s sudah ada tanpa kunci privatnya (.pub yatim),"
             " tidak ditimpa; pasang kunci privat pasangannya manual" % pub)
        return ""
    if not os.path.exists(SLOWDNS_BIN):
        fail("binary slowdns-roodyzain belum ada, kunci %s belum dibuat" % path)
        return ""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    # Buat ke file sementara dulu, pindahkan hanya bila tujuan
    # masih kosong (tidak menimpa yang muncul di tengah jalan).
    tmp_key = path + ".rz-new"
    tmp_pub = pub + ".rz-new"
    for tmp in (tmp_key, tmp_pub):
        if os.path.exists(tmp):
            os.unlink(tmp)
    r = subprocess.run([SLOWDNS_BIN, "-gen-key", "-privkey-file", tmp_key,
                        "-pubkey-file", tmp_pub],
                       capture_output=True, text=True, timeout=60)
    if r.returncode != 0 or not os.path.exists(tmp_pub) or not os.path.exists(tmp_key):
        fail("buat kunci %s gagal: %s" % (path, (r.stdout + r.stderr).strip()[-300:]))
        for tmp in (tmp_key, tmp_pub):
            if os.path.exists(tmp):
                os.unlink(tmp)
        return ""
    if os.path.exists(path) or os.path.exists(pub):
        log("kunci", path, "muncul saat dibuat, file lama dipertahankan")
        for tmp in (tmp_key, tmp_pub):
            if os.path.exists(tmp):
                os.unlink(tmp)
        return open(pub).read().strip() if os.path.exists(pub) and os.path.exists(path) else ""
    os.chmod(tmp_key, 0o600)
    os.replace(tmp_key, path)
    os.replace(tmp_pub, pub)
    log("kunci baru dibuat:", path)
    return open(pub).read().strip()

SSLH_OPTS = ("--user sslh --listen 127.0.0.1:2222 --ssh 127.0.0.1:22 "
             "--http 127.0.0.1:80 --anyprot 127.0.0.1:10089")

def fix_sslh():
    """sslh 127.0.0.1:2222: SSH->22, HTTP/WS->80 (HC VMess/Trojan),
    selain itu->mux 10089 (VLESS TCP HC). Config/unit lama tanpa
    --http 127.0.0.1:80 dibetulkan (backup dulu), restart
    eksplisit, verifikasi active. Kembalikan True bila beres."""
    changed = False
    # Unit sslh custom dengan argumen langsung di ExecStart.
    unit_path = os.path.join(SYSTEMD_DIR, "sslh.service")
    unit_text = _read_text(unit_path)
    if unit_text and "sslh" in unit_text:
        tokens = _exec_tokens(unit_text)
        if any(t.startswith("--") for t in tokens) and "--http" not in tokens:
            fixed = re.sub(r"(?m)^(ExecStart=.*)$",
                           lambda m: m.group(1).rstrip() + " --http 127.0.0.1:80",
                           unit_text, count=1)
            if write_if_changed(unit_path, fixed if fixed.endswith("\n") else fixed + "\n"):
                changed = True
                log("unit sslh dibetulkan: --http 127.0.0.1:80 ditambahkan")
    if not (os.path.exists(SSLH_DEFAULT) or shutil.which("sslh")
            or os.path.isdir(os.path.dirname(SSLH_DEFAULT))):
        log("PERINGATAN: sslh belum terpasang, HC SSH/VMess/Trojan belum jalan"
            " (apt-get install -y sslh)")
        return False
    cur = open(SSLH_DEFAULT).read() if os.path.exists(SSLH_DEFAULT) else ""
    required = ("127.0.0.1:2222", "--ssh 127.0.0.1:22",
                "--http 127.0.0.1:80", "--anyprot 127.0.0.1:10089")
    if not all(token in cur for token in required):
        # Config lama (mis. tanpa --http) ditulis ulang kanonis,
        # backup dulu lewat write_if_changed.
        if write_if_changed(SSLH_DEFAULT,
                            'RUN=yes\nDAEMON_OPTS="%s"\n' % SSLH_OPTS):
            changed = True
            log("/etc/default/sslh dibetulkan (listen 127.0.0.1:2222,"
                " --http 127.0.0.1:80)")
    systemctl("daemon-reload")
    systemctl("enable", "--now", "sslh.service")
    if changed:
        systemctl("restart", "sslh.service")
    if os.environ.get("RZ_NO_SYSTEMCTL"):
        return True
    ok = systemctl("is-active", "--quiet", "sslh.service")
    if not ok:
        log("PERINGATAN: sslh tidak active sesudah dibetulkan,"
            " cek: systemctl status sslh")
    return ok

def apply_network_tuning():
    """Buffer UDP cap 416KB (212992) + conntrack 262144 + NOTRACK
    UDP 53, persisten. Gagal pasang = peringatan jujur, bukan
    diam-diam dianggap beres. Kembalikan True bila file berubah
    (socket UDP lama perlu restart supaya cap baru kena)."""
    changed = False
    files = {
        "zz-roodyzain-udp-buffer.conf":
            "# Buffer UDP SlowDNS/DNSTT cap 212992 -> ss rb/tb 425984 (416KB).\n"
            "net.core.rmem_max=212992\nnet.core.wmem_max=212992\n"
            "net.core.rmem_default=212992\nnet.core.wmem_default=212992\n",
        "zz-roodyzain-conntrack.conf":
            "# Conntrack SlowDNS: tabel besar + NOTRACK UDP 53 (unit\n"
            "# roodyzain-notrack-udp53) supaya tidak penuh oleh query DNS.\n"
            "net.netfilter.nf_conntrack_max=262144\n",
    }
    for name, content in files.items():
        try:
            if write_if_changed(os.path.join(SYSCTL_DIR, name), content):
                changed = True
                log("sysctl persisten ditulis:", name)
        except Exception as e:
            log("PERINGATAN: sysctl", name, "gagal ditulis:", e)
    # NOTRACK persisten lewat unit oneshot (iptables raw PREROUTING
    # + OUTPUT UDP 53), idempoten pakai -C sebelum -A.
    notrack_unit = """[Unit]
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
"""
    try:
        if write_if_changed(os.path.join(
                SYSTEMD_DIR, "roodyzain-notrack-udp53.service"), notrack_unit):
            changed = True
            log("unit roodyzain-notrack-udp53 ditulis")
    except Exception as e:
        log("PERINGATAN: unit NOTRACK gagal ditulis:", e)
    if SYSCTL_DIR != "/etc/sysctl.d" or os.environ.get("RZ_NO_SYSTEMCTL"):
        log("tuning jaringan: file persisten ditulis, penerapan live"
            " dilewati (mock/RZ_NO_SYSTEMCTL)")
        return changed
    for name in files:
        r = subprocess.run(["sysctl", "-p", os.path.join(SYSCTL_DIR, name)],
                           capture_output=True, text=True, timeout=60)
        if r.returncode != 0:
            log("PERINGATAN: sysctl -p", name, "gagal:",
                (r.stdout + r.stderr).strip()[-300:])
    for key, want in (("net.core.rmem_max", "212992"),
                      ("net.core.wmem_max", "212992"),
                      ("net.netfilter.nf_conntrack_max", "262144")):
        r = subprocess.run(["sysctl", "-n", key], capture_output=True,
                           text=True, timeout=30)
        got = r.stdout.strip()
        if got != want:
            log("PERINGATAN:", key, "=", got or "?", "bukan", want,
                "(ada sysctl lain yang menimpa / modul conntrack belum ada)")
    systemctl("daemon-reload")
    if shutil.which("iptables"):
        systemctl("enable", "--now", "roodyzain-notrack-udp53.service")
        if changed:
            systemctl("restart", "roodyzain-notrack-udp53.service")
        for chain, spec in (("PREROUTING", "--dport"), ("OUTPUT", "--sport")):
            r = subprocess.run(["iptables", "-t", "raw", "-C", chain,
                                "-p", "udp", spec, "53", "-j", "NOTRACK"],
                               capture_output=True, text=True, timeout=30)
            if r.returncode != 0:
                log("PERINGATAN: NOTRACK", chain, "UDP 53 belum terpasang")
    else:
        log("PERINGATAN: iptables tidak ada, NOTRACK UDP 53 belum terpasang")
    return changed

def restart_fronts():
    """Restart eksplisit front SlowDNS yang benar-benar terpasang
    (generik maupun custom 109), verifikasi active."""
    ok = True
    for name in ("slowdns-xq-test.service", "slowdns-1ftunnel.service",
                 "slowdns-roodyzain.service"):
        if not os.path.exists(os.path.join(SYSTEMD_DIR, name)):
            continue
        if not systemctl("restart", name):
            log("PERINGATAN: restart", name, "gagal")
            ok = False
        elif not os.environ.get("RZ_NO_SYSTEMCTL") and not systemctl(
                "is-active", "--quiet", name):
            log("PERINGATAN:", name, "tidak active sesudah restart")
            ok = False
    return ok

def setup_slowdns_service(n, dns_ip):
    os.makedirs(NOOBZ_DIR, exist_ok=True)
    cfg_path = os.path.join(NOOBZ_DIR, "slowdns-output.json")
    old = {}
    if os.path.exists(cfg_path):
        try:
            old = json.load(open(cfg_path))
        except Exception:
            old = {}
    tuning_changed = apply_network_tuning()
    custom_unit, _front = custom_front()
    if custom_unit:
        cfg = custom_output_config(n, dns_ip, old)
        content = json.dumps(cfg, indent=2) + "\n"
        if write_if_changed(cfg_path, content):
            log("slowdns-output.json dilengkapi dari unit custom",
                custom_unit)
        else:
            log("slowdns-output.json sudah sesuai unit custom", custom_unit)
        log("front SlowDNS custom", custom_unit,
            "dipertahankan; unit/inbound generik tidak ditulis")
        if not fix_sslh():
            fail("sslh belum beres (lihat peringatan di atas)")
        if tuning_changed and not restart_fronts():
            fail("front SlowDNS custom gagal restart/active")
        if not systemctl("restart", "slowdns-output.service"):
            fail("restart slowdns-output.service gagal")
        return
    keydir = os.path.join(NOOBZ_DIR, "slowdns-keys")
    ft_key = ensure_key(os.path.join(keydir, "x1ft.key"))
    max_key = ensure_key(os.path.join(keydir, "max.key"))
    # HC/Surya loopback tertutup tidak dibundel: hanya bila unit
    # loopback + binary executable sudah dipasang manual, forward
    # dan output/NS-nya ikut dipasang. Fresh = belum ada HC/Surya.
    hc_tokens = loopback_tokens("slowdns-hc-loopback.service")
    surya_tokens = loopback_tokens("slowdns-surya-loopback.service")
    hc_key = (_pubkey_for_privkey(_flag(hc_tokens, "-privkey-file"))
              or _read_text("/root/slowdns/server.pub")
              or old.get("hc_key", ""))
    surya_key = (_pubkey_for_privkey(_flag(surya_tokens, "-privkey-file"))
                 or _read_text("/root/slowdns-surya/server.pub")
                 or old.get("surya_key", ""))
    hc_ok = loopback_installed("slowdns-hc-loopback.service") and bool(hc_key)
    surya_ok = (loopback_installed("slowdns-surya-loopback.service")
                and bool(surya_key))
    if not hc_ok:
        hc_key = ""
    if not surya_ok:
        surya_key = ""
    if not hc_ok:
        log("HC loopback belum terpasang (binary tertutup tidak dibundel),"
            " output/NS HC tidak ditampilkan")
    if not surya_ok:
        log("Surya loopback belum terpasang (binary tertutup tidak dibundel),"
            " output/NS Surya tidak ditampilkan")
    # MaxDNS generik hanya bila max.pub benar 64 hex; .pub yatim
    # rusak tidak boleh membuat flag/output MaxDNS palsu.
    max_ok = bool(re.fullmatch(r"[0-9a-fA-F]{64}", max_key or ""))
    if not max_ok:
        fail("kunci MaxDNS belum lengkap/bukan 64 hex,"
             " flag/output/NS MaxDNS tidak dipasang")
        max_key = ""
    cfg = {"host": n["host"],
           "dns": dns_ip or old.get("dns", ""),
           "hc_ns": n["hc_ns"] if hc_ok else "", "hc_key": hc_key,
           "surya_ns": n["surya_ns"] if surya_ok else "",
           "surya_key": surya_key,
           "ft_ns": n["ft_ns"], "ft_key": ft_key or old.get("ft_key", ""),
           "dnstt_ns": n["dnstt_ns"],
           "dnstt_alias_ns": n.get("dnstt_alias_ns", ""),
           "max_ns": n["max_ns"] if max_ok else "",
           "max_key": max_key}
    if write_if_changed(cfg_path, json.dumps(cfg, indent=2) + "\n"):
        if old and old.get("host") and old.get("host") != n["host"]:
            log("slowdns-output.json diperbarui, domain",
                old.get("host"), "->", n["host"], "(kunci dipertahankan)")
        else:
            log("slowdns-output.json dibuat/dilengkapi")
    else:
        log("slowdns-output.json sudah sesuai domain", n["host"])
    if not ft_key:
        fail("kunci 1FTunnel belum lengkap, unit generik tidak"
             " ditulis/direstart (perbaiki pasangan kunci dulu)")
        if not fix_sslh():
            fail("sslh belum beres (lihat peringatan di atas)")
        systemctl("restart", "slowdns-output.service")
        return
    hc_args = ("-hc-domain %s -hc-forward 127.0.0.1:5301 " % n["hc_ns"]
               if hc_ok else "")
    surya_args = ("-dnstt-domain %s -dnstt-forward 127.0.0.1:5302 "
                  % n["surya_ns"] if surya_ok else "")
    max_args = ("-max-domain %s -max-privkey-file %s/max.key "
                "-max-upstream 127.0.0.1:443 " % (n["max_ns"], keydir)
                if max_key else "")
    # Route /ss-ws mengikuti port ss-ws yang benar-benar ada
    # (existing manual bisa 10007, bukan hardcode 10004).
    route_parts = [part for part in n.get("_xray_route", "").split(",")
                   if part and not part.startswith("/ss-ws=")]
    route_parts.append("/ss-ws=127.0.0.1:%d" % ss_ws_port())
    extra_args = "".join("-dnstt-domain %s -dnstt-forward %s " % pair
                         for pair in n.get("_extra_dnstt_pairs", []))
    unit = """[Unit]
Description=SlowDNS ROODYZAIN (1FTunnel + DNSTT DeemXray%s, UDP 53)
After=network-online.target xray.service sslh.service
Wants=network-online.target

[Service]
TimeoutStopSec=15
ExecStart=%s -udp :53 -mtu %s -privkey-file %s/x1ft.key %s-xray-domain %s -xray-privkey-file %s/x1ft.key -xray-route %s -dnstt-domain %s -dnstt-forward 127.0.0.1:5353 -dnstt-domain %s -dnstt-forward 127.0.0.1:5354 %s%s%s%s 127.0.0.1:2222
Restart=on-failure
RestartSec=5s
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
""" % ((" + HC/Surya loopback" if (hc_ok or surya_ok) else ""),
       SLOWDNS_BIN, n.get("_mtu", "1232"), keydir, hc_args, n["ft_ns"],
       keydir, ",".join(route_parts), n["dnstt_ns"],
       n.get("dnstt_alias_ns", ""), extra_args,
       surya_args, max_args, n["ns1ft"])
    unit_path = os.path.join(SYSTEMD_DIR, "slowdns-roodyzain.service")
    unit_changed = write_if_changed(unit_path, unit)
    if unit_changed:
        log("unit slowdns-roodyzain.service ditulis untuk domain",
            n["host"], "(kunci tidak ditimpa)")
    else:
        log("unit slowdns-roodyzain.service sudah sesuai domain", n["host"])
    if not fix_sslh():
        fail("sslh belum beres (lihat peringatan di atas)")
    systemctl("daemon-reload")
    if not systemctl("enable", "--now", "slowdns-roodyzain.service"):
        fail("enable/start slowdns-roodyzain.service gagal")
    if (unit_changed or tuning_changed) and not restart_fronts():
        fail("front SlowDNS gagal restart/active sesudah unit berubah")
    elif not os.environ.get("RZ_NO_SYSTEMCTL") and not systemctl(
            "is-active", "--quiet", "slowdns-roodyzain.service"):
        fail("slowdns-roodyzain.service tidak active")
    if not systemctl("restart", "slowdns-output.service"):
        fail("restart slowdns-output.service gagal")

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
        # Update/installer menyinkron konverter.html sebelum setup;
        # tidak ada = belum lengkap, bukan sukses diam-diam.
        fail("file konverter %s belum ada" % KONVERTER_SRC)
    if os.path.exists(NGINX_CONF):
        s = open(NGINX_CONF).read()
        orig = s
        # /ss-ws: template panel fresh tidak menjamin location ini,
        # padahal MaxDNS upstream 443 + SS WS TLS membutuhkannya.
        # Tambah bila absen; port proxy samakan ss-ws yang ada.
        ss_block = ("    location /ss-ws {\n"
                    "        proxy_pass http://127.0.0.1:%d;\n"
                    "        proxy_http_version 1.1;\n"
                    "        proxy_set_header Upgrade $http_upgrade;\n"
                    "        proxy_set_header Connection \"upgrade\";\n"
                    "        proxy_set_header Host $host;\n"
                    "    }\n\n" % ss_ws_port())
        if "location /ss-ws" in s:
            s = re.sub(r"(location /ss-ws\s*\{[^}]*?proxy_pass\s+"
                       r"http://127\.0\.0\.1:)\d+",
                       r"\g<1>%d" % ss_ws_port(), s, count=1)
        else:
            s = s.replace("    location / {", ss_block + "    location / {", 1) \
                if "    location / {" in s else s
            if "location /ss-ws" not in s and "server {" in s:
                s = s.replace("server {", "server {\n" + ss_block, 1)
        if "location /konverter/" not in s:
            block = ("    location /konverter/ {\n"
                     "        alias %s/;\n"
                     "        index index.html;\n"
                     "    }\n\n" % KONVERTER_DIR)
            if "    location / {" in s:
                s = s.replace("    location / {", block + "    location / {", 1)
            elif "server {" in s:
                s = s.replace("server {", "server {\n" + block, 1)
        if "location /konverter/" not in s or "location /ss-ws" not in s:
            fail("struktur nginx tidak dikenal, location konverter/ss-ws"
                 " tidak ditambahkan")
            return
        if s == orig:
            log("location /konverter/ + /ss-ws nginx sudah ada")
            return
        bak = NGINX_CONF + ".bak-konverter-" + time.strftime("%Y%m%d-%H%M%S")
        shutil.copy2(NGINX_CONF, bak)
        tmp = NGINX_CONF + ".rz-new"
        open(tmp, "w").write(s)
        st = os.stat(bak)
        os.chmod(tmp, stat.S_IMODE(st.st_mode))
        nginx = shutil.which("nginx")
        if nginx and not os.environ.get("RZ_NO_SYSTEMCTL"):
            os.replace(tmp, NGINX_CONF)
            r = subprocess.run([nginx, "-t"], capture_output=True,
                               text=True, timeout=60)
            if r.returncode != 0:
                shutil.copy2(bak, NGINX_CONF)
                fail("nginx -t gagal, config lama dikembalikan: "
                     + (r.stdout + r.stderr).strip()[-300:])
                return
        else:
            os.replace(tmp, NGINX_CONF)
        log("location /konverter/ + /ss-ws nginx dipasang/dibetulkan,"
            " backup", bak)
        if not systemctl("reload", "nginx.service"):
            fail("reload nginx.service gagal sesudah location konverter/ss-ws")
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
    n = effective_names(names(host))
    custom_unit, _front = custom_front()
    if custom_unit:
        log("inbound Xray custom dipertahankan; hanya sinkron client"
            " semua inbound (tanpa template generik/migrasi panel)")
        setup_xray(n, sync_only=True)
    else:
        setup_xray(n)
    setup_slowdns_service(n, a.dns.strip())
    setup_konverter()
    print("")
    print("Record NS yang harus dibuat manual di Cloudflare (DNS only/abu-abu),")
    print("hanya untuk yang benar-benar aktif/terpasang:")
    cfg = {}
    try:
        cfg = json.load(open(os.path.join(NOOBZ_DIR, "slowdns-output.json")))
    except Exception:
        pass
    if custom_unit:
        _unit, front = custom_front()
        ns_list = [cfg.get(k, "") for k in
                   ("hc_ns", "surya_ns", "ft_ns", "dnstt_ns",
                    "dnstt_alias_ns", "max_ns")]
        # Nameserver positional front custom (token sebelum upstream).
        if len(front) >= 2 and "." in front[-2]:
            ns_list.append(front[-2])
    else:
        # DNSTT hanya VLESS: NS vmess/trojan-dnstt mati tidak
        # dicetak lagi. Alias DNSTT ekstra yang dipertahankan ikut.
        ns_list = [cfg.get("hc_ns", ""), cfg.get("surya_ns", ""),
                   n["ft_ns"], n["ns1ft"], n["dnstt_ns"],
                   cfg.get("dnstt_alias_ns", ""), cfg.get("max_ns", "")]
        ns_list += [dm for dm, _fw in n.get("_extra_dnstt_pairs", [])]
        if not cfg.get("ft_key"):
            ns_list = [cfg.get("hc_ns", ""), cfg.get("surya_ns", "")]
    for ns in dict.fromkeys(ns for ns in ns_list if ns):
        print("  NS  %s  ->  %s" % (ns, host))
    print("A record %s -> IP VPS ini juga harus ada (abu-abu)." % host)
    if FAILURES:
        print("")
        print("RINGKASAN: setup-slowdns BELUM LENGKAP (%d gagal):"
              % len(FAILURES))
        for msg in FAILURES:
            print("  -", msg)
        return 1
    return 0

if __name__ == "__main__":
    sys.exit(main())
