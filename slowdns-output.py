#!/usr/bin/env python3
# Halaman pendamping panel ROODYZAIN: output akun Xray + SlowDNS + menu Update Script
# Config per-VPS dibaca dari /etc/noobzvpns/slowdns-output.json
# (contoh: slowdns-output.example.json). Tanpa config, halaman tetap jalan
# tapi nilai SlowDNS kosong — isi config dulu sebelum dipakai.
import json, os, re, shlex, socket, subprocess, urllib.request, http.cookiejar, base64, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

PANEL = "http://127.0.0.1:3000/panel/api"
CONFIG_PATH = os.environ.get("SLOWDNS_OUTPUT_CONFIG", "/etc/noobzvpns/slowdns-output.json")
VERSION_FILE = "/etc/noobzvpns/panel-version"
UPDATE_LOG = "/var/log/roodyzain-panel-update.log"
REPO = "roodyzain7/noobzvpns"

def load_config(path=CONFIG_PATH):
    cfg = {"host": "", "dns": "", "hc_ns": "", "hc_key": "",
           "surya_ns": "", "surya_key": "", "ft_ns": "", "ft_key": "",
           "dnstt_ns": "", "dnstt_alias_ns": "", "max_ns": "", "max_key": ""}
    try:
        with open(path) as f:
            data = json.load(f)
        for k in cfg:
            if isinstance(data.get(k), str):
                cfg[k] = data[k].strip()
    except Exception:
        pass
    return cfg

def _read_text(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except Exception:
        return ""

def _unit_path(name):
    return os.path.join(os.environ.get("RZ_SYSTEMD_DIR", "/etc/systemd/system"), name)

def _exec_tokens(unit_text):
    # Gabung baris lanjutan systemd, lalu ambil token ExecStart pertama.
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
    pairs = []
    for i, tok in enumerate(tokens[:-3]):
        if tok == first and tokens[i + 2] == second:
            pairs.append((tokens[i + 1], tokens[i + 3]))
    return pairs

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
    # ExecStart boleh diawali prefix systemd (-, @, +, !); binary
    # loopback/front hanya dianggap terpasang bila file-nya ada
    # dan executable. Unit yatim tanpa binary tidak boleh membuat
    # output HC/Surya tampil (config palsu, aplikasi tidak connect).
    if not tokens:
        return False
    path = tokens[0].lstrip("-@+!")
    return bool(path) and os.path.isfile(path) and os.access(path, os.X_OK)

def _first_pubkey(env_name, candidates):
    override = os.environ.get(env_name, "")
    if override:
        value = _read_text(override)
        if value:
            return value
    for candidate in candidates:
        value = _read_text(candidate)
        if value:
            return value
    return ""

def discover_config(cfg):
    """Lengkapi config dari unit SlowDNS yang benar-benar terpasang.

    Ini penting di VPS seperti 109: front SlowDNS-nya unit custom
    (slowdns-xq-test), HC/Surya binary resmi loopback, nameserver
    DNSTT-nya slow-sg.*, dan route 1FTunnel /vless-ws. Nilai dari
    unit/pubkey live menang dari tebakan pola domain.
    """
    cfg = dict(cfg)
    if not cfg["host"]:
        panel_access = os.environ.get(
            "RZ_PANEL_ACCESS", "/etc/noobzvpns/panel-access.json")
        try:
            data = json.load(open(panel_access))
            cfg["host"] = str(data.get("domain") or data.get("host") or "").strip()
        except Exception:
            pass
    if not cfg["host"]:
        nginx = _read_text(os.environ.get(
            "RZ_NGINX_CONF", "/etc/nginx/conf.d/xray.conf"))
        m = re.search(r"server_name\s+([A-Za-z0-9.-]+)", nginx)
        if m:
            cfg["host"] = m.group(1)

    front_tokens = []
    front_candidates = []
    if os.environ.get("RZ_SLOWDNS_FRONT_SERVICE"):
        front_candidates.append(os.environ["RZ_SLOWDNS_FRONT_SERVICE"])
    front_candidates.extend(_unit_path(name) for name in (
        "slowdns-xq-test.service", "slowdns-1ftunnel.service",
        "slowdns-roodyzain.service"))
    for path in front_candidates:
        text = _read_text(path)
        if text:
            front_tokens = _exec_tokens(text)
            break

    hc_tokens = _exec_tokens(_read_text(_unit_path("slowdns-hc-loopback.service")))
    surya_tokens = _exec_tokens(_read_text(_unit_path("slowdns-surya-loopback.service")))
    dnstt_pairs = _flag_pairs(front_tokens, "-dnstt-domain", "-dnstt-forward")

    # HC/Surya hanya ditampilkan bila rantai loopback LENGKAP:
    # front meneruskan domainnya ke 127.0.0.1:5301/5302, unit
    # loopback ada, dan binary ExecStart loopback ada+executable.
    # Binary gabungan sendiri ditolak aplikasi HC, dan unit yatim
    # tanpa binary / forward tanpa loopback sama-sama config palsu.
    # Binary HC/Surya tertutup tidak dibundel repo: instalasi fresh
    # belum punya HC/Surya sampai loopback dipasang manual.
    front_ok = _binary_executable(front_tokens)
    hc_forward = _flag(front_tokens, "-hc-forward")
    hc_installed = bool(front_ok and hc_forward == "127.0.0.1:5301"
                        and _binary_executable(hc_tokens))
    if hc_installed:
        cfg["hc_ns"] = (_flag(front_tokens, "-hc-domain")
                        or (hc_tokens[-2] if len(hc_tokens) >= 2 else "")
                        or cfg["hc_ns"])
        cfg["hc_key"] = (_pubkey_for_privkey(_flag(hc_tokens, "-privkey-file"))
                         or _first_pubkey("RZ_SLOWDNS_HC_PUBKEY_FILE", (
                             "/root/slowdns/server.pub",
                             "/etc/noobzvpns/slowdns-hc.pub"))
                         or cfg["hc_key"])
    else:
        cfg["hc_ns"] = cfg["hc_key"] = ""

    surya_pair = next(((dm, fw) for dm, fw in dnstt_pairs
                       if fw.endswith(":5302") or dm.startswith("surya.")), ("", ""))
    surya_installed = bool(front_ok and surya_pair[1] == "127.0.0.1:5302"
                           and _binary_executable(surya_tokens))
    if surya_installed:
        cfg["surya_ns"] = (surya_pair[0]
                           or (surya_tokens[-2] if len(surya_tokens) >= 2 else "")
                           or cfg["surya_ns"])
        cfg["surya_key"] = (_pubkey_for_privkey(_flag(surya_tokens, "-privkey-file"))
                            or _first_pubkey("RZ_SLOWDNS_SURYA_PUBKEY_FILE", (
                                "/root/slowdns-surya/server.pub",
                                "/etc/noobzvpns/slowdns-surya.pub"))
                            or cfg["surya_key"])
    else:
        cfg["surya_ns"] = cfg["surya_key"] = ""

    if front_ok:
        cfg["ft_ns"] = _flag(front_tokens, "-xray-domain") or cfg["ft_ns"]
        cfg["ft_key"] = (_pubkey_for_privkey(_flag(front_tokens, "-xray-privkey-file"))
                         or _pubkey_for_privkey(_flag(front_tokens, "-privkey-file"))
                         or _first_pubkey("RZ_SLOWDNS_1FT_PUBKEY_FILE", (
                             "/etc/slowdns-xq-test/key.pub",
                             "/root/slowdns-1ftunnel/server.pub",
                             "/etc/noobzvpns/slowdns-keys/x1ft.pub"))
                         or cfg["ft_key"])
    else:
        # Front tidak terpasang/binary hilang: jangan tampilkan
        # output 1FTunnel dari config lama yang sudah basi.
        cfg["ft_ns"] = cfg["ft_key"] = ""

    # DNSTT DeemXray adalah pasangan forward selain Surya. Di 109
    # domainnya slow-sg.*, bukan pola dnstt.<host>.
    # Pasangan :5353 yang dipilih, bukan pasangan non-Surya pertama:
    # alias DNSTT :5354 di urutan pertama tidak boleh mengosongkan
    # output DNSTT padahal pasangan :5353 ada sesudahnya.
    dnstt_pair = next(((dm, fw) for dm, fw in dnstt_pairs
                       if fw.endswith(":5353") and not dm.startswith("surya.")),
                      ("", ""))
    # DNSTT hanya bila front benar-benar meneruskannya ke Xray
    # (5353); tebakan pola dnstt.<host> tanpa forward = NS palsu.
    cfg["dnstt_ns"] = dnstt_pair[0] if (front_ok
                                        and dnstt_pair[1].endswith(":5353")) else ""
    # Alias standar DNSTT :5354 (dnstt.<domain> + dnstt-<domain>):
    # hanya bila front benar-benar meneruskannya; output keduanya.
    alias_pair = next(((dm, fw) for dm, fw in dnstt_pairs
                       if fw.endswith(":5354")
                       and dm != cfg["dnstt_ns"]
                       and not dm.startswith("surya.")), ("", ""))
    cfg["dnstt_alias_ns"] = alias_pair[0] if front_ok else ""

    # MaxDNS Shadowsocks: hanya bila rantai lengkap di unit front
    # yang benar-benar terpasang — flag -max-domain, max.pub
    # pasangan -max-privkey-file terbaca 64 hex, dan
    # -max-upstream loopback 443 (tujuan link SS WS TLS).
    # Nilai config lama saja tidak cukup: tanpa flag/upstream 443
    # link maxdns:// adalah jalur mati, jadi dikosongkan.
    # Tanpa -max-privkey-file binary memakai kunci utama, jadi
    # pubkey-nya pasangan -privkey-file.
    max_domain = _flag(front_tokens, "-max-domain")
    max_upstream = _flag(front_tokens, "-max-upstream")
    max_privkey = _flag(front_tokens, "-max-privkey-file")
    max_key = (_pubkey_for_privkey(max_privkey)
               or _first_pubkey("RZ_SLOWDNS_MAX_PUBKEY_FILE", (
                   "/etc/noobzvpns/slowdns-keys/max.pub",
                   "/etc/slowdns-xq-test/max.pub",
                   "/root/slowdns-1ftunnel/max.pub"))
               or ("" if max_privkey else
                   _pubkey_for_privkey(_flag(front_tokens, "-privkey-file"))))
    max_ok = bool(front_ok and max_domain
                  and max_upstream in ("127.0.0.1:443", "localhost:443",
                                       "[::1]:443")
                  and re.fullmatch(r"[0-9a-fA-F]{64}", max_key or ""))
    cfg["max_ns"] = max_domain if max_ok else ""
    cfg["max_key"] = max_key if max_ok else ""
    cfg["max_upstream"] = max_upstream if max_ok else ""

    routes = {}
    for item in _flag(front_tokens, "-xray-route").split(","):
        if "=" in item:
            path, _target = item.split("=", 1)
            for proto in ("vless", "vmess", "trojan"):
                if proto in path:
                    routes[proto] = path
    cfg["routes"] = routes

    if not cfg["dns"] and cfg["host"]:
        try:
            cfg["dns"] = socket.gethostbyname(cfg["host"])
        except Exception:
            cfg["dns"] = cfg["host"]
    return cfg

CFG = discover_config(load_config())
HOST, DNS = CFG["host"], CFG["dns"]
HC_NS, HC_KEY = CFG["hc_ns"], CFG["hc_key"]
SURYA_NS, SURYA_KEY = CFG["surya_ns"], CFG["surya_key"]
FT_NS, FT_KEY = CFG["ft_ns"], CFG["ft_key"]
DNSTT_NS = CFG["dnstt_ns"]
DNSTT_ALIAS_NS = CFG.get("dnstt_alias_ns", "")
MAX_NS, MAX_KEY = CFG["max_ns"], CFG["max_key"]
ROUTES = CFG.get("routes") or {}
# DNSTT hanya VLESS yang ditampilkan: parser DeemXray menolak
# import DNSTT VMess dan Trojan (terbukti di HP 18 Des 2026).

# Auth = (opener|None, token, cookie|None). Dua jalur:
# 1) login password di /slowdns/ -> opener+token (cookie di opener).
# 2) sesi panel yang sudah login -> token dari localStorage panel
#    (header Authorization) + cookie sid panel (path=/, otomatis
#    terkirim browser). Panel API mewajibkan token DAN cookie.
def api_login(password):
    cj = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    req = urllib.request.Request(PANEL + "/login", data=json.dumps({"password": password}).encode(),
                                 headers={"Content-Type": "application/json"})
    d = json.load(op.open(req, timeout=10))
    return (op, d["accessToken"], None)

def _open(auth, req):
    op = auth[0]
    return (op.open if op else urllib.request.urlopen)(req, timeout=15)

def _headers(auth, extra=None):
    h = {"Authorization": "Bearer " + auth[1]}
    if auth[2]:
        h["Cookie"] = auth[2]
    if extra:
        h.update(extra)
    return h

def api_get(auth, path):
    req = urllib.request.Request(PANEL + path, headers=_headers(auth))
    return json.load(_open(auth, req))

def api_post(auth, path, payload):
    req = urllib.request.Request(PANEL + path, data=json.dumps(payload).encode(),
        headers=_headers(auth, {"Content-Type": "application/json"}),
        method="POST")
    return json.load(_open(auth, req))

_AUTH_OK = {}
def auth_valid(auth):
    # Jalur password sudah terverifikasi saat login. Jalur sesi panel
    # diverifikasi ke panel (cache 60 detik per token).
    if auth[0] is not None:
        return True
    import hashlib, time
    key = hashlib.sha256(auth[1].encode()).hexdigest()
    if _AUTH_OK.get(key, 0) > time.time():
        return True
    try:
        api_get(auth, "/services/xray/users")
    except Exception:
        return False
    _AUTH_OK[key] = time.time() + 60
    return True

def slowdns_status():
    # Status SlowDNS: service jalan, query/koneksi terakhir, akun online
    # (akun dengan traffic di access log Xray 15 menit terakhir).
    services = {}
    candidates = ("slowdns-xq-test", "slowdns-1ftunnel", "slowdns-roodyzain",
                  "slowdns-hc-loopback", "slowdns-surya-loopback",
                  "xray", "noobzvpns-api", "slowdns-output")
    for svc in candidates:
        # Jangan tampilkan unit yang memang tidak ada di VPS ini
        # (mis. slowdns-roodyzain di 109 yang front-nya xq-test).
        if svc.startswith("slowdns-") and not os.path.exists(
                _unit_path(svc + ".service")):
            continue
        try:
            services[svc] = subprocess.run(
                ["systemctl", "is-active", svc], capture_output=True,
                text=True, timeout=5).stdout.strip() or "unknown"
        except Exception:
            services[svc] = "unknown"
    last, online = "-", []
    try:
        lines = subprocess.run(["tail", "-n", "5000", "/var/log/xray/access.log"],
                               capture_output=True, text=True, timeout=5).stdout.splitlines()
        import datetime, re
        rows = []
        for ln in lines:
            if "api -> api" in ln or " accepted " not in ln:
                continue
            m = re.match(r"(\d{4}/\d{2}/\d{2} \d{2}:\d{2}:\d{2})", ln)
            e = re.search(r"email: ([^@\s]+)", ln)
            ib = re.search(r"\[([^\]]+)\]", ln)
            if m:
                rows.append((datetime.datetime.strptime(m.group(1), "%Y/%m/%d %H:%M:%S"),
                             e.group(1) if e else "-",
                             ib.group(1) if ib else "-"))
        if rows:
            newest = rows[-1][0]
            last = f"{newest:%Y-%m-%d %H:%M:%S} — {rows[-1][1]} [{rows[-1][2]}]"
            online = sorted({r[1] for r in rows
                             if (newest - r[0]).total_seconds() <= 900 and r[1] != "-"})
    except Exception:
        pass
    return {"services": services, "last_query": last, "online": online}

# ---------- akun Shadowsocks ----------
# Panel lama belum tentu punya konsep akun SS: di 109 akun SS dibuat
# manual di inbound ss-ws Xray. Jadi client SS dibaca juga dari
# config Xray (state yang ada) dan digabung ke daftar/output akun
# panel. Password SS hanya dipakai server-side untuk membuat link
# output (sama seperti uuid akun lain); daftar user tidak
# menampilkannya.
SS_DEFAULT_METHOD = "aes-128-gcm"

def ss_clients():
    """Client Shadowsocks WS /ss-ws dari config Xray.

    [{username, email, password, method}]; kosong bila config
    tidak ada/tidak terbaca. Hanya inbound WS path /ss-ws (atau
    tag ss-ws) — inbound SS lain bukan jalur link WS/MaxDNS ini.
    """
    path = os.environ.get("RZ_XRAY_CONFIG",
                          "/usr/local/etc/xray/config.json")
    try:
        with open(path) as f:
            cfg = json.load(f)
    except Exception:
        return []
    out = []
    for ib in cfg.get("inbounds") or []:
        if not isinstance(ib, dict) or ib.get("protocol") != "shadowsocks":
            continue
        stream = ib.get("streamSettings") or {}
        ws_path = (stream.get("wsSettings") or {}).get("path", "")
        if ib.get("tag") != "ss-ws" and ws_path != "/ss-ws":
            continue
        settings = ib.get("settings") or {}
        for c in settings.get("clients") or []:
            if not isinstance(c, dict):
                continue
            password = str(c.get("password") or "")
            if not password:
                continue
            email = str(c.get("email") or "")
            out.append({
                "username": email.split("@")[0] if email else "",
                "email": email,
                "password": password,
                "method": str(c.get("method")
                              or settings.get("method") or ""),
            })
    return out

def ss_creds(u):
    """(password, method) akun SS user panel/sintetis, atau ("", "").

    Urutan: field eksplisit di data user, client ss-ws config Xray
    yang emailnya cocok username, lalu pola panel lama
    (protocols memuat shadowsocks + uuid sebagai password, method
    bawaan aes-128-gcm seperti inbound ss-ws setup).
    """
    protocols = [str(p).lower() for p in u.get("protocols", [])]
    is_ss = any(p in protocols for p in ("shadowsocks", "ss"))
    nested = u.get("shadowsocks") or u.get("ss") or {}
    if not isinstance(nested, dict):
        nested = {}
    password = str(u.get("_ss_password") or nested.get("password")
                   or u.get("ss_password")
                   or u.get("shadowsocks_password") or "")
    method = str(u.get("_ss_method") or nested.get("method")
                 or u.get("ss_method")
                 or u.get("shadowsocks_method") or "")
    if not password and is_ss:
        password = str(u.get("password") or "")
        method = method or str(u.get("method") or "")
    if is_ss or password:
        name = str(u.get("username") or "")
        for c in ss_clients():
            if name and name in (c["username"], c["email"]):
                password = password or c["password"]
                method = method or c["method"]
                break
    if is_ss and not password:
        password = str(u.get("uuid") or "")
    if not password:
        return "", ""
    return password, method or SS_DEFAULT_METHOD

def merged_users(panel_users):
    """Akun panel + akun SS ss-ws yang tidak ada di panel.

    Akun panel yang namanya sama dengan client SS diperkaya
    protokol/credential SS-nya; akun SS manual (mis. maxdns di
    109) tampil sebagai akun shadowsocks sendiri.
    """
    users = [dict(u) for u in panel_users or []]
    by_name = {str(u.get("username") or ""): u for u in users}
    for c in ss_clients():
        name = c["username"]
        if not name:
            continue
        if name in by_name:
            u = by_name[name]
            protocols = list(u.get("protocols") or [])
            if not any(str(p).lower() in ("shadowsocks", "ss")
                       for p in protocols):
                protocols.append("shadowsocks")
                u["protocols"] = protocols
            u.setdefault("_ss_password", c["password"])
            u.setdefault("_ss_method", c["method"])
        else:
            u = {"username": name, "uuid": "",
                 "protocols": ["shadowsocks"], "expiredText": "-",
                 "_ss_password": c["password"],
                 "_ss_method": c["method"]}
            users.append(u)
            by_name[name] = u
    return users

def public_user(u):
    """User untuk daftar: tanpa credential SS internal."""
    return {k: v for k, v in u.items()
            if not k.startswith("_")
            and k not in ("shadowsocks", "ss", "ss_password",
                          "shadowsocks_password")}

def links(u):
    name, uuid, out = u["username"], u.get("uuid", ""), []
    for p in u.get("protocols", []):
        # WS TLS wajib sni=HOST + alpn=http/1.1 (samakan output
        # panel rzstate): tanpa itu klien bisa nego h2/SNI kosong
        # dan WS gagal di HAProxy/nginx.
        if p == "vless":
            out.append((f"VLESS WS TLS", f"vless://{uuid}@{HOST}:443?encryption=none&security=tls&sni={HOST}&alpn=http/1.1&type=ws&host={HOST}&path=%2Fvless-ws#{name}"))
            out.append((f"VLESS WS non-TLS", f"vless://{uuid}@{HOST}:80?encryption=none&security=none&type=ws&host={HOST}&path=%2Fvless-ws#{name}"))
        elif p == "vmess":
            cfg = {"v":"2","ps":name,"add":HOST,"port":"443","id":uuid,"aid":"0","net":"ws","type":"none","host":HOST,"path":"/vmess-ws","tls":"tls","sni":HOST,"alpn":"http/1.1"}
            out.append(("VMess WS TLS", "vmess://" + base64.b64encode(json.dumps(cfg).encode()).decode()))
        elif p == "trojan":
            out.append(("Trojan WS TLS", f"trojan://{uuid}@{HOST}:443?security=tls&sni={HOST}&alpn=http/1.1&type=ws&host={HOST}&path=%2Ftrojan-ws#{name}"))
    ss_password, ss_method = ss_creds(u)
    if ss_password and HOST:
        raw = f"{ss_method}:{ss_password}@{HOST}:443"
        out.append(("Shadowsocks WS TLS",
                    "ss://" + base64.b64encode(raw.encode()).decode()
                    + f"#{name}\nMethod : {ss_method}\nPath   : /ss-ws"))
    return out

def slowdns(u):
    name, uuid, out = u["username"], u.get("uuid", ""), []
    protocols = u.get("protocols", [])
    # SlowDNS HC: binary HC resmi loopback -> sslh 2222. VLESS
    # type=tcp port 443 lewat mux raw (--anyprot), VMess/Trojan
    # WS non-TLS port 80 lewat sslh --http 127.0.0.1:80 (terbukti
    # live noob 25 Des 2026: WS /vmess dan /trojan balas 101, SSH
    # tetap; path mengikuti route live, 109 /vmess-ws + /trojan-ws).
    # Tampil hanya bila HC terpasang.
    if any(p in protocols for p in ("vless", "vmess", "trojan")) and HC_NS and HC_KEY:
        body = (f"Nameserver : {HC_NS}\n"
                f"DNS Server : {DNS}\n"
                f"Public Key : {HC_KEY}\n"
                "Type       : NULL")
        if "vless" in protocols:
            body += (f"\nLink       : vless://{uuid}@{HOST}:443"
                     f"?encryption=none&security=none&type=tcp#{name}-slowdns")
        if "vmess" in protocols:
            cfg = {"v": "2", "ps": name + "-slowdns", "add": HOST,
                   "port": "80", "id": uuid, "aid": "0", "net": "ws",
                   "type": "none", "host": HOST,
                   "path": ROUTES.get("vmess") or "/vmess", "tls": ""}
            body += "\nLink VMess : vmess://" + base64.b64encode(
                json.dumps(cfg).encode()).decode()
        if "trojan" in protocols:
            encoded_path = urllib.parse.quote(
                ROUTES.get("trojan") or "/trojan", safe="")
            body += (f"\nLink Trojan : trojan://{uuid}@{HOST}:80"
                     f"?security=none&type=ws&host={HOST}"
                     f"&path={encoded_path}#{name}-slowdns")
        out.append(("SlowDNS HC", body))
    # SlowDNS Surya: binary Surya resmi loopback. VLESS TCP 443
    # (mux raw), VMess/Trojan WS non-TLS port 80 lewat -sniff-http
    # binary Surya -> HAProxy (path mengikuti route live,
    # 109 /vmess-ws + /trojan-ws).
    if any(p in protocols for p in ("vless", "vmess", "trojan")) and SURYA_NS and SURYA_KEY:
        body = (f"Nameserver : {SURYA_NS}\n"
                f"DNS Server : {DNS}\n"
                f"Public Key : {SURYA_KEY}\n"
                "Type       : Automatic\n"
                "Verifikasi : Nyalakan (SuryaVPN)")
        if "vless" in protocols:
            body += (f"\nLink       : vless://{uuid}@{HOST}:443"
                     f"?encryption=none&security=none&type=tcp#{name}-surya")
        if "vmess" in protocols:
            cfg = {"v": "2", "ps": name + "-surya", "add": HOST,
                   "port": "80", "id": uuid, "aid": "0", "net": "ws",
                   "type": "none", "host": HOST,
                   "path": ROUTES.get("vmess") or "/vmess", "tls": ""}
            body += "\nLink VMess : vmess://" + base64.b64encode(
                json.dumps(cfg).encode()).decode()
        if "trojan" in protocols:
            encoded_path = urllib.parse.quote(
                ROUTES.get("trojan") or "/trojan", safe="")
            body += (f"\nLink Trojan : trojan://{uuid}@{HOST}:80"
                     f"?security=none&type=ws&host={HOST}"
                     f"&path={encoded_path}#{name}-surya")
        out.append(("SlowDNS Surya", body))
    # SlowDNS 1FTunnel: semua protokol Xray. Path mengikuti route
    # front live (109 /vless-ws, panel generik /vless).
    for p in protocols:
        path = ROUTES.get(p) or {"vless": "/vless", "vmess": "/vmess",
                                 "trojan": "/trojan"}.get(p)
        if not path or not FT_NS or not FT_KEY:
            continue
        encoded_path = urllib.parse.quote(path, safe="")
        if p == "vmess":
            cfg = {"v": "2", "ps": name + "-1ftunnel", "add": HOST,
                   "port": "80", "id": uuid, "aid": "0", "net": "ws",
                   "type": "none", "host": HOST, "path": path, "tls": ""}
            link = "vmess://" + base64.b64encode(
                json.dumps(cfg).encode()).decode()
        elif p == "vless":
            link = (f"vless://{uuid}@{HOST}:80?encryption=none&security=none"
                    f"&type=ws&host={HOST}&path={encoded_path}#{name}-1ftunnel")
        else:
            link = (f"trojan://{uuid}@{HOST}:80?security=none&type=ws"
                    f"&host={HOST}&path={encoded_path}#{name}-1ftunnel")
        out.append((f"SlowDNS 1FTunnel {p.upper()}",
                    f"Nameserver : {FT_NS}\n"
                    f"DNS Server : {DNS}\n"
                    f"Public Key : {FT_KEY}\n"
                    "Type       : 1F\n"
                    f"Link       : {link}"))
    # DNSTT DeemXray: protokolnya sendiri di dalam Xray, tanpa
    # public key; hanya VLESS, type CAA terbukti connect.
    if "vless" in protocols:
        for label, ns in (("DNSTT DeemXray", DNSTT_NS),
                          ("DNSTT DeemXray Alias", DNSTT_ALIAS_NS)):
            if ns:
                out.append((label,
                            f"dnstt://{uuid}@{HOST}:53?protocol=vless&domain={ns}"
                            f"&dns=1.1.1.1%3A53&qtype=CAA&transport=udp"
                            f"&utls=none#{name}-DNSTT\n"
                            f"Nameserver : {ns}\n"
                            "Type       : CAA"))
    # MaxDNS Shadowsocks: hanya bila rantai MaxDNS lengkap
    # (MAX_NS/MAX_KEY dari discover_config: flag -max-domain +
    # max.pub 64 hex + upstream loopback 443) DAN method akun
    # aes-128-gcm. Domain/pubkey dari unit/file live, tidak
    # di-hardcode. Password di-persen-encode supaya karakter
    # khusus tidak merusak query link (password biasa tetap
    # tampil apa adanya, format persis).
    ss_password, ss_method = ss_creds(u)
    if ss_password and ss_method == "aes-128-gcm" \
            and MAX_NS and MAX_KEY and HOST:
        out.append(("MaxDNS Shadowsocks",
                    f"maxdns://{MAX_KEY}@{HOST}:53?domain={MAX_NS}"
                    "&mode=max&resolver=auto&proto=shadowsocks"
                    f"&password={urllib.parse.quote(ss_password, safe='')}"
                    f"&method=aes-128-gcm&addr={HOST}&port=443"
                    f"&sni={HOST}&path=%2Fss-ws&net=ws&tls=1#maxss"))
    return out

def anti_bengong():
    # Query SlowDNS yang membanjiri resolver operator banyak dibuang/
    # ditahan, data asli tenggelam: tunnel terlihat hidup, traffic
    # jalan, tapi internet bengong. Ini setting aplikasi di HP,
    # tidak bisa dipasang dari server — jadi dicatat di output akun.
    return [("Catatan Anti-Bengong (SlowDNS/DNSTT)",
             "Pilih mode single/custom (selain MAX)\n"
             "Aktifkan app selection (pilih aplikasi mana saja yang terhubung ke internet)\n"
             "Mode pesawat jika masih bengong"),
            ("Catatan MTU DeemXray",
             "Tunnel MTU 1200\n"
             "Kalau masih bengong/berat, turunkan ke 1000 atau 800")]

def installed_version():
    try:
        return open(VERSION_FILE).read().strip() or "-"
    except Exception:
        return "-"

def latest_version():
    try:
        req = urllib.request.Request(
            f"https://api.github.com/repos/{REPO}/releases/latest",
            headers={"Accept": "application/vnd.github+json", "User-Agent": "roodyzain-panel"})
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.load(r).get("tag_name", "-")
    except Exception:
        return "-"

def update_log_tail(lines=40):
    try:
        return "\n".join(open(UPDATE_LOG).read().splitlines()[-lines:])
    except Exception:
        return "(belum ada log update)"

PAGE = """<!doctype html><html lang=id><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<title>ROODYZAIN SlowDNS Output</title>
<style>body{font-family:system-ui;background:#0b1220;color:#e8eefc;margin:0;padding:16px}
.card{background:#131e33;border:1px solid #26365a;border-radius:14px;padding:14px;margin:12px 0}
input,button{width:100%;padding:12px;border-radius:10px;border:1px solid #26365a;background:#0b1220;color:#e8eefc;box-sizing:border-box}
button{background:#2563eb;border:0;font-weight:600;cursor:pointer;margin-top:8px}
.val{font-family:monospace;font-size:12px;word-break:break-all;background:#0b1220;padding:10px;border-radius:8px;white-space:pre-wrap}
.lbl{color:#93a7cc;font-size:13px;margin:10px 0 4px}</style>
<h2>ROODYZAIN — Output Akun + SlowDNS</h2><div id=app></div>
<script>
const app=document.getElementById('app');
function esc(s){return String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
function copyBtn(v){return '<button onclick="navigator.clipboard.writeText(this.dataset.v);this.textContent=\\'Tersalin\\'" data-v="'+esc(v)+'">Salin</button>'}
function loginForm(){app.innerHTML='<div class=card><div class=lbl>Password panel</div><input id=p type=password><button onclick=login()>Masuk</button></div>'}
function authH(){const t=localStorage.getItem('accessToken');return t?{'Authorization':'Bearer '+t}:{}}
async function login(){const r=await fetch('/slowdns/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:document.getElementById('p').value})});
 if(!r.ok){alert('Password salah');return} list()}
async function updateCard(){try{const d=await (await fetch('/slowdns/api/update/status',{headers:authH()})).json();
 return '<div class=card><b>◇ Update Script</b><div class=lbl>Terpasang: '+esc(d.installed)+' — Terbaru: '+esc(d.latest)+'</div>'
 +'<button onclick=doUpdate()>Update sekarang</button><div class=val id=ulog>'+esc(d.log)+'</div></div>'}catch(e){return ''}}
async function doUpdate(){const r=await fetch('/slowdns/api/update/run',{method:'POST',headers:authH()});
 alert(r.ok?'Update dimulai, log tampil di bawah.':'Gagal memulai update');setTimeout(list,3000)}
async function statusCard(){try{const d=await (await fetch('/slowdns/api/status',{headers:authH()})).json();
 const svc=Object.entries(d.services).map(([k,v])=>esc(k)+': '+(v==='active'?'jalan':'<b>'+esc(v)+'</b>')).join('<br>');
 return '<div class=card><b>◇ Status SlowDNS</b><div class=lbl>'+svc+'</div>'
 +'<div class=lbl>Query terakhir: '+esc(d.last_query)+'</div>'
 +'<div class=lbl>Akun online (15 menit terakhir): '+(d.online.length?esc(d.online.join(', ')):'tidak ada')+'</div>'
 +'<button onclick=list()>Refresh status</button></div>'}catch(e){return ''}}
function trialCard(){return '<div class=card><b>◇ Akun Trial</b><div class=lbl>Buat akun trial 1 hari (VLESS+VMess+Trojan), output langsung tampil.</div>'
 +'<button onclick=makeTrial()>Buat trial 1 hari</button></div>'}
async function makeTrial(){const r=await fetch('/slowdns/api/trial',{method:'POST',headers:authH()});
 const d=await r.json().catch(()=>({}));
 if(!r.ok){alert(d.error||'Gagal membuat trial');return}
 renderSections(d.username,d.sections)}
function renderSections(n,sections){app.innerHTML='<button onclick=list()>Kembali</button>'
 +'<div class=card><b>'+esc(n)+'</b></div>'
 +sections.map(s=>'<div class=card><b>◇ '+esc(s[0])+'</b><div class=val>'+esc(s[1])+'</div>'+copyBtn(s[1])+'</div>').join('')}
async function list(){const d=await (await fetch('/slowdns/api/users',{headers:authH()})).json();
 app.innerHTML=(await statusCard())+trialCard()+(await updateCard())+(d.users.map(u=>'<div class=card><b>'+esc(u.username)+'</b> — '+esc(u.protocols.join(', '))+'<br>Expired: '+esc(u.expiredText||'-')+'<button onclick="show(\\''+esc(u.username)+'\\')">Lihat output</button></div>').join('')||'Tidak ada akun')}
async function show(n){const d=await (await fetch('/slowdns/api/output?user='+encodeURIComponent(n),{headers:authH()})).json();
 renderSections(n,d.sections)}
list().catch(loginForm);
</script></html>"""

INJECT_JS = '// ROODYZAIN SlowDNS di dalam panel: menu SlowDNS di bottom-nav +\n// output SlowDNS/DNSTT di modal Configuration Links. Memakai sesi\n// panel yang sudah login (token localStorage + cookie sid), jadi\n// tidak ada login kedua. API: /panel/slowdns/api/* (slowdns-output.py).\n(function () {\n"use strict";\nif (window.__rzSlowdns) return;\nwindow.__rzSlowdns = true;\nvar API = "/panel/slowdns/api";\nfunction tok() { return localStorage.getItem("accessToken") || ""; }\nfunction api(path, opts) {\n  opts = opts || {};\n  opts.headers = Object.assign({}, opts.headers, { "Authorization": "Bearer " + tok() });\n  return fetch(API + path, opts);\n}\nfunction esc(s) {\n  return String(s == null ? "" : s).replace(/[&<>"\']/g, function (c) {\n    return { "&": "&amp;", "<": "&lt;", ">": "&gt;", \'"\': "&quot;", "\'": "&#39;" }[c];\n  });\n}\nfunction copyText(v, btn) {\n  function done() { var t = btn.textContent; btn.textContent = "Tersalin"; setTimeout(function () { btn.textContent = t; }, 1500); }\n  if (navigator.clipboard && navigator.clipboard.writeText) {\n    navigator.clipboard.writeText(v).then(done).catch(function () { fb(); });\n  } else fb();\n  function fb() {\n    var ta = document.createElement("textarea"); ta.value = v;\n    document.body.appendChild(ta); ta.select();\n    try { document.execCommand("copy"); } catch (e) {}\n    document.body.removeChild(ta); done();\n  }\n}\nfunction sectionHtml(s) {\n  return \'<div style="border:1px solid var(--border,#334155);border-radius:12px;padding:14px;background:rgba(255,255,255,.02);margin-top:12px;text-align:left">\'\n    + \'<div style="font-weight:700;margin-bottom:8px">◇ \' + esc(s[0]) + \'</div>\'\n    + \'<div style="font-family:monospace;font-size:12px;word-break:break-all;white-space:pre-wrap;background:rgba(0,0,0,.25);padding:10px;border-radius:8px">\' + esc(s[1]) + \'</div>\'\n    + \'<button type="button" class="btn-sm btn-primary rz-copy" data-v="\' + esc(s[1]) + \'" style="margin-top:8px;padding:8px 16px">Salin</button></div>\';\n}\nfunction bindCopy(root) {\n  root.querySelectorAll(".rz-copy").forEach(function (b) {\n    if (b.dataset.rzBound) return; b.dataset.rzBound = "1";\n    b.addEventListener("click", function () { copyText(b.getAttribute("data-v"), b); });\n  });\n}\nfunction card(title, inner) {\n  return \'<div style="border:1px solid var(--border,#334155);border-radius:14px;padding:16px;background:var(--card,rgba(17,25,40,.65));margin-bottom:14px;text-align:left">\'\n    + \'<div style="font-weight:700;margin-bottom:10px">◇ \' + esc(title) + \'</div>\' + inner + \'</div>\';\n}\nvar view = null;\nfunction render(html) { if (view) { view.innerHTML = html; bindCopy(view); } }\nfunction showSections(name, sections) {\n  render(\'<button type="button" class="btn-sm btn-secondary" id="rzBack" style="padding:8px 16px;margin-bottom:12px">Kembali</button>\'\n    + card(name, sections.map(sectionHtml).join("")));\n  document.getElementById("rzBack").addEventListener("click", loadView);\n}\nasync function loadView() {\n  render(card("SlowDNS", "Memuat..."));\n  try {\n    var st = await (await api("/status")).json();\n    var svc = Object.keys(st.services).map(function (k) {\n      return esc(k) + ": " + (st.services[k] === "active" ? "jalan" : "<b>" + esc(st.services[k]) + "</b>");\n    }).join("<br>");\n    var users = (await (await api("/users")).json()).users || [];\n    var html = card("Status SlowDNS",\n        \'<div style="color:var(--muted,#94a3b8);font-size:13px;line-height:1.7">\' + svc\n        + "<br>Query terakhir: " + esc(st.last_query)\n        + "<br>Akun online (15 menit terakhir): " + (st.online.length ? esc(st.online.join(", ")) : "tidak ada") + "</div>"\n        + \'<button type="button" class="btn-sm btn-secondary" id="rzRefresh" style="margin-top:10px;padding:8px 16px">Refresh status</button>\')\n      + card("Akun Trial",\n        \'<div style="color:var(--muted,#94a3b8);font-size:13px;margin-bottom:10px">Buat akun trial 1 hari (VLESS+VMess+Trojan), output langsung tampil.</div>\'\n        + \'<button type="button" class="btn-sm btn-primary" id="rzTrial" style="padding:10px 18px">Buat trial 1 hari</button>\');\n    html += users.length ? users.map(function (u) {\n      return card(u.username,\n        \'<div style="color:var(--muted,#94a3b8);font-size:13px;margin-bottom:10px">\'\n        + esc((u.protocols || []).join(", ")) + "<br>Expired: " + esc(u.expiredText || "-") + "</div>"\n        + \'<button type="button" class="btn-sm btn-primary rz-out" data-u="\' + esc(u.username) + \'" style="padding:10px 18px">Lihat output</button>\');\n    }).join("") : card("Akun", "Tidak ada akun Xray.");\n    render(html);\n    document.getElementById("rzRefresh").addEventListener("click", loadView);\n    document.getElementById("rzTrial").addEventListener("click", async function () {\n      this.disabled = true; this.textContent = "Membuat...";\n      var r = await api("/trial", { method: "POST" });\n      var d = await r.json().catch(function () { return {}; });\n      if (!r.ok) { alert(d.error || "Gagal membuat trial"); loadView(); return; }\n      showSections(d.username, d.sections);\n    });\n    view.querySelectorAll(".rz-out").forEach(function (b) {\n      b.addEventListener("click", async function () {\n        var d = await (await api("/output?user=" + encodeURIComponent(b.dataset.u))).json();\n        showSections(b.dataset.u, d.sections || []);\n      });\n    });\n  } catch (e) {\n    render(card("SlowDNS", "Gagal memuat. Pastikan sudah login panel, lalu refresh."));\n  }\n}\nfunction ensureMenu() {\n  var nav = document.querySelector(".bottom-nav");\n  if (!nav || document.getElementById("navSlowdns")) return;\n  view = document.createElement("div");\n  view.id = "slowdns-view"; view.className = "view-section";\n  var anchor = document.getElementById("settings-view");\n  if (anchor && anchor.parentNode) anchor.parentNode.appendChild(view);\n  else return;\n  var btn = document.createElement("button");\n  btn.type = "button"; btn.className = "bottom-nav-item"; btn.id = "navSlowdns";\n  btn.innerHTML = \'<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"></circle>\'\n    + \'<path d="M3 12h18M12 3c2.5 2.6 3.9 5.7 3.9 9S14.5 18.4 12 21c-2.5-2.6-3.9-5.7-3.9-9S9.5 5.6 12 3z"></path></svg>\'\n    + \'<span class="nav-label">SlowDNS</span>\';\n  btn.addEventListener("click", function () {\n    if (typeof switchTab === "function") switchTab(btn, "slowdns-view");\n    loadView();\n  });\n  nav.appendChild(btn);\n}\n// Output SlowDNS/DNSTT sekalian di modal Configuration Links panel.\nfunction currentUser() {\n  try { return xrayCurrentUser || ""; } catch (e) { return ""; }\n}\nfunction injectModal() {\n  document.querySelectorAll(".swal2-popup").forEach(function (popup) {\n    var title = popup.querySelector(".swal2-title");\n    if (!title || title.textContent.indexOf("Configuration Links") < 0) return;\n    if (popup.querySelector(".rz-slowdns-modal")) return;\n    var user = currentUser();\n    if (!user) return;\n    var box = document.createElement("div");\n    box.className = "rz-slowdns-modal";\n    box.innerHTML = \'<div style="margin-top:12px;color:var(--muted,#94a3b8);font-size:13px">Memuat SlowDNS/DNSTT...</div>\';\n    var container = popup.querySelector("[data-xray-config]") || popup.querySelector(".swal2-html-container");\n    if (!container) return;\n    container.appendChild(box);\n    api("/output?user=" + encodeURIComponent(user)).then(function (r) { return r.json(); })\n      .then(function (d) {\n        // Modal sudah menampilkan link WS; di sini SlowDNS/DNSTT saja.\n        var secs = (d.sections || []).filter(function (s) {\n          return /SlowDNS|HC|Surya|1FTunnel|DNSTT|MaxDNS|Catatan/.test(s[0]);\n        });\n        box.innerHTML = secs.map(sectionHtml).join("");\n        bindCopy(box);\n      })\n      .catch(function () { box.innerHTML = ""; });\n  });\n}\nvar obs = new MutationObserver(function () { ensureMenu(); injectModal(); });\nobs.observe(document.documentElement, { childList: true, subtree: true });\ndocument.addEventListener("DOMContentLoaded", function () { ensureMenu(); });\nensureMenu();\n})();\n'

SESSIONS = {}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_json(self, obj, code=200):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def session(self):
        # Sesi panel (token + cookie sid) didahulukan; kalau tidak ada,
        # sesi login password /slowdns/ sendiri.
        auth = self.headers.get("Authorization", "")
        if auth.startswith("Bearer ") and auth[7:].strip():
            return (None, auth[7:].strip(), self.headers.get("Cookie", ""))
        sid = dict(p.split("=",1) for p in self.headers.get("Cookie","").split("; ") if "=" in p).get("rzslow")
        return SESSIONS.get(sid)
    def norm(self, path):
        # /panel/slowdns/* dan /slowdns/* satu handler yang sama.
        if path.startswith("/panel/slowdns"):
            return "/slowdns" + path[len("/panel/slowdns"):]
        return path
    def send_bytes(self, b, ctype, code=200):
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def panel_html(self):
        # Halaman panel diproxy supaya script menu SlowDNS bisa
        # disisipkan; aset + API panel tetap langsung ke panel.
        req = urllib.request.Request("http://127.0.0.1:3000/panel/",
                                     headers={"Cookie": self.headers.get("Cookie", "")})
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                html = r.read().decode("utf-8", "replace")
        except Exception:
            return self.send_json({"error": "panel tidak terjangkau"}, 502)
        tag = '<script src="/panel/slowdns/inject.js"></script>'
        if "slowdns/inject.js" not in html:
            html = html.replace("</body>", tag + "</body>", 1) if "</body>" in html else html + tag
        self.send_bytes(html.encode(), "text/html; charset=utf-8")
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        if u.path in ("/panel", "/panel/"):
            return self.panel_html()
        if u.path == "/panel/slowdns/inject.js":
            return self.send_bytes(INJECT_JS.encode(), "application/javascript; charset=utf-8")
        path = self.norm(u.path)
        if path in ("/slowdns", "/slowdns/"):
            return self.send_bytes(PAGE.encode(), "text/html; charset=utf-8")
        s = self.session()
        if not s: return self.send_json({"error":"login"}, 401)
        if path == "/slowdns/api/users":
            data = api_get(s, "/services/xray/users")
            data["users"] = [public_user(x)
                             for x in merged_users(data.get("users"))]
            return self.send_json(data)
        if path == "/slowdns/api/output":
            name = urllib.parse.parse_qs(u.query)["user"][0]
            users = merged_users(
                api_get(s, "/services/xray/users")["users"])
            usr = next((x for x in users if x["username"] == name), None)
            if not usr: return self.send_json({"error":"not found"}, 404)
            return self.send_json({"sections": links(usr) + slowdns(usr) + anti_bengong()})
        if path == "/slowdns/api/status":
            if not auth_valid(s): return self.send_json({"error":"login"}, 401)
            return self.send_json(slowdns_status())
        if path == "/slowdns/api/update/status":
            if not auth_valid(s): return self.send_json({"error":"login"}, 401)
            return self.send_json({"installed": installed_version(),
                                   "latest": latest_version(),
                                   "log": update_log_tail()})
        self.send_json({"error":"not found"}, 404)
    def do_POST(self):
        path = self.norm(urllib.parse.urlparse(self.path).path)
        if path == "/slowdns/api/trial":
            s = self.session()
            if not s: return self.send_json({"error":"login"}, 401)
            import secrets
            for _ in range(5):
                name = "trial" + secrets.token_hex(2)
                try:
                    d = api_post(s, "/services/xray/users",
                                 {"username": name,
                                  "protocols": ["vless", "vmess", "trojan"],
                                  "expired": "1", "devicesLimit": "3",
                                  "bandwidth": "10G"})
                except Exception as e:
                    return self.send_json({"error": f"gagal membuat trial: {e}"}, 500)
                if d.get("success"):
                    users = api_get(s, "/services/xray/users")["users"]
                    usr = next((x for x in users if x["username"] == name), None)
                    if usr:
                        return self.send_json({"username": name,
                            "sections": links(usr) + slowdns(usr) + anti_bengong()})
                    return self.send_json({"error": "trial dibuat tapi tidak ditemukan"}, 500)
            return self.send_json({"error": "gagal membuat trial (nama bentrok)"}, 500)
        if path == "/slowdns/api/update/run":
            s = self.session()
            if not s or not auth_valid(s): return self.send_json({"error":"login"}, 401)
            try:
                subprocess.run(["systemctl", "start", "--no-block",
                                "roodyzain-panel-update.service"],
                               check=True, timeout=15)
            except Exception as e:
                return self.send_json({"error": str(e)}, 500)
            return self.send_json({"success": True})
        if path != "/slowdns/api/login":
            return self.send_json({"error":"not found"}, 404)
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
        try: sess = api_login(body.get("password",""))
        except Exception: return self.send_json({"error":"password salah"}, 401)
        import secrets; sid = secrets.token_hex(16); SESSIONS[sid] = sess
        b = b'{"success":true}'; self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Set-Cookie", f"rzslow={sid}; Path=/slowdns; HttpOnly; SameSite=Lax")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)

def bootstrap_update():
    # Timer lama menjalankan file ini dengan --update; arahkan ke
    # roodyzain-panel-update.sh (unduh dari master bila belum ada)
    # supaya update otomatis tetap jalan sesudah file ini terupdate.
    sh = "/usr/local/bin/roodyzain-panel-update.sh"
    if not os.path.exists(sh):
        req = urllib.request.Request(
            f"https://raw.githubusercontent.com/{REPO}/master/roodyzain-panel-update.sh",
            headers={"User-Agent": "roodyzain-panel"})
        data = urllib.request.urlopen(req, timeout=60).read()
        open(sh + ".new", "wb").write(data)
        os.chmod(sh + ".new", 0o755)
        os.replace(sh + ".new", sh)
    os.execv("/bin/bash", ["bash", sh])

if __name__ == "__main__":
    import sys
    if "--update" in sys.argv:
        bootstrap_update()
    else:
        HTTPServer(("127.0.0.1", 3001), H).serve_forever()
