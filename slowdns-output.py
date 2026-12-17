#!/usr/bin/env python3
# Halaman pendamping panel ROODYZAIN: output akun Xray + SlowDNS + menu Update Script
# Config per-VPS dibaca dari /etc/noobzvpns/slowdns-output.json
# (contoh: slowdns-output.example.json). Tanpa config, halaman tetap jalan
# tapi nilai SlowDNS kosong — isi config dulu sebelum dipakai.
import json, os, subprocess, urllib.request, http.cookiejar, base64, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

PANEL = "http://127.0.0.1:3000/panel/api"
CONFIG_PATH = os.environ.get("SLOWDNS_OUTPUT_CONFIG", "/etc/noobzvpns/slowdns-output.json")
VERSION_FILE = "/etc/noobzvpns/panel-version"
UPDATE_LOG = "/var/log/roodyzain-panel-update.log"
REPO = "roodyzain7/noobzvpns"

def load_config(path=CONFIG_PATH):
    cfg = {"host": "", "dns": "", "hc_ns": "", "hc_key": "", "ft_ns": "", "ft_key": "", "dnstt_ns": ""}
    try:
        with open(path) as f:
            data = json.load(f)
        for k in cfg:
            if isinstance(data.get(k), str):
                cfg[k] = data[k].strip()
    except Exception:
        pass
    return cfg

CFG = load_config()
HOST, DNS = CFG["host"], CFG["dns"]
HC_NS, HC_KEY = CFG["hc_ns"], CFG["hc_key"]
FT_NS, FT_KEY = CFG["ft_ns"], CFG["ft_key"]
# Nameserver DNSTT DeemXray; config lama tanpa dnstt_ns diturunkan
# dari host (noob.example.com -> dnstt.noob.example.com).
DNSTT_NS = CFG["dnstt_ns"] or (("dnstt." + HOST) if HOST else "")

def api_login(password):
    cj = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    req = urllib.request.Request(PANEL + "/login", data=json.dumps({"password": password}).encode(),
                                 headers={"Content-Type": "application/json"})
    d = json.load(op.open(req, timeout=10))
    return op, d["accessToken"]

def api_get(op, tok, path):
    req = urllib.request.Request(PANEL + path, headers={"Authorization": "Bearer " + tok})
    return json.load(op.open(req, timeout=10))

def links(u):
    name, uuid, out = u["username"], u["uuid"], []
    for p in u.get("protocols", []):
        if p == "vless":
            out.append((f"VLESS WS TLS", f"vless://{uuid}@{HOST}:443?encryption=none&security=tls&type=ws&host={HOST}&path=%2Fvless-ws#{name}"))
            out.append((f"VLESS WS non-TLS", f"vless://{uuid}@{HOST}:80?encryption=none&security=none&type=ws&host={HOST}&path=%2Fvless-ws#{name}"))
        elif p == "vmess":
            cfg = {"v":"2","ps":name,"add":HOST,"port":"443","id":uuid,"aid":"0","net":"ws","type":"none","host":HOST,"path":"/vmess-ws","tls":"tls"}
            out.append(("VMess WS TLS", "vmess://" + base64.b64encode(json.dumps(cfg).encode()).decode()))
        elif p == "trojan":
            out.append(("Trojan WS TLS", f"trojan://{uuid}@{HOST}:443?security=tls&type=ws&host={HOST}&path=%2Ftrojan-ws#{name}"))
    return out

def slowdns(u):
    name, uuid, out = u["username"], u["uuid"], []
    for p in u.get("protocols", []):
        if p == "vless":
            out.append(("SlowDNS HC (VLESS)", f"vless://{uuid}@{HOST}:443?encryption=none&security=none&type=tcp#{name}-HC"))
            out.append(("HC Nameserver", HC_NS)); out.append(("HC Public Key", HC_KEY))
            out.append(("HC Type", "NULL")); out.append(("DNS Server", DNS))
            # DNSTT DeemXray: protokolnya sendiri di dalam Xray,
            # tanpa public key; type CAA terbukti connect.
            out.append(("DNSTT DeemXray (VLESS)",
                        f"dnstt://{uuid}@{HOST}:53?protocol=vless&domain={DNSTT_NS}"
                        f"&dns=1.1.1.1%3A53&qtype=CAA&transport=udp&utls=none#{name}-DNSTT"))
            out.append(("DNSTT Nameserver", DNSTT_NS))
            out.append(("DNSTT Type", "CAA"))
        path = {"vless":"/vless","vmess":"/vmess","trojan":"/trojan"}.get(p)
        if path:
            if p == "vmess":
                cfg = {"v":"2","ps":name+"-1FT","add":HOST,"port":"80","id":uuid,"aid":"0","net":"ws","type":"none","host":HOST,"path":path,"tls":""}
                out.append(("1FTunnel VMess WS", "vmess://" + base64.b64encode(json.dumps(cfg).encode()).decode()))
            elif p == "vless":
                out.append(("1FTunnel VLESS WS", f"vless://{uuid}@{HOST}:80?encryption=none&security=none&type=ws&host={HOST}&path=%2Fvless#{name}-1FT"))
            else:
                out.append(("1FTunnel Trojan WS", f"trojan://{uuid}@{HOST}:80?security=none&type=ws&host={HOST}&path=%2Ftrojan#{name}-1FT"))
            out.append(("1FTunnel Nameserver", FT_NS)); out.append(("1FTunnel Public Key", FT_KEY))
            out.append(("1FTunnel Type", "1F")); out.append(("DNS Server", DNS))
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
async function login(){const r=await fetch('/slowdns/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:document.getElementById('p').value})});
 if(!r.ok){alert('Password salah');return} list()}
async function updateCard(){try{const d=await (await fetch('/slowdns/api/update/status')).json();
 return '<div class=card><b>◇ Update Script</b><div class=lbl>Terpasang: '+esc(d.installed)+' — Terbaru: '+esc(d.latest)+'</div>'
 +'<button onclick=doUpdate()>Update sekarang</button><div class=val id=ulog>'+esc(d.log)+'</div></div>'}catch(e){return ''}}
async function doUpdate(){const r=await fetch('/slowdns/api/update/run',{method:'POST'});
 alert(r.ok?'Update dimulai, log tampil di bawah.':'Gagal memulai update');setTimeout(list,3000)}
async function list(){const d=await (await fetch('/slowdns/api/users')).json();
 app.innerHTML=(await updateCard())+(d.users.map(u=>'<div class=card><b>'+esc(u.username)+'</b> — '+esc(u.protocols.join(', '))+'<br>Expired: '+esc(u.expiredText||'-')+'<button onclick="show(\\''+esc(u.username)+'\\')">Lihat output</button></div>').join('')||'Tidak ada akun')}
async function show(n){const d=await (await fetch('/slowdns/api/output?user='+encodeURIComponent(n))).json();
 app.innerHTML='<button onclick=list()>Kembali</button>'+d.sections.map(s=>'<div class=card><b>◇ '+esc(s[0])+'</b><div class=val>'+esc(s[1])+'</div>'+copyBtn(s[1])+'</div>').join('')}
list().catch(loginForm);
</script></html>"""

SESSIONS = {}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_json(self, obj, code=200):
        b = json.dumps(obj).encode()
        self.send_response(code); self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def session(self):
        sid = dict(p.split("=",1) for p in self.headers.get("Cookie","").split("; ") if "=" in p).get("rzslow")
        return SESSIONS.get(sid)
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        if u.path in ("/slowdns", "/slowdns/"):
            b = PAGE.encode(); self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b); return
        s = self.session()
        if not s: return self.send_json({"error":"login"}, 401)
        op, tok = s
        if u.path == "/slowdns/api/users":
            return self.send_json(api_get(op, tok, "/services/xray/users"))
        if u.path == "/slowdns/api/output":
            name = urllib.parse.parse_qs(u.query)["user"][0]
            users = api_get(op, tok, "/services/xray/users")["users"]
            usr = next((x for x in users if x["username"] == name), None)
            if not usr: return self.send_json({"error":"not found"}, 404)
            return self.send_json({"sections": links(usr) + slowdns(usr) + anti_bengong()})
        if u.path == "/slowdns/api/update/status":
            return self.send_json({"installed": installed_version(),
                                   "latest": latest_version(),
                                   "log": update_log_tail()})
        self.send_json({"error":"not found"}, 404)
    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/slowdns/api/update/run":
            if not self.session(): return self.send_json({"error":"login"}, 401)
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
        try: op, tok = api_login(body.get("password",""))
        except Exception: return self.send_json({"error":"password salah"}, 401)
        import secrets; sid = secrets.token_hex(16); SESSIONS[sid] = (op, tok)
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
