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
# DNSTT per protokol: tiap inbound Xray satu domain sendiri
# (dnstt-vmess.<host>, dnstt-trojan.<host>), VLESS tetap DNSTT_NS.
DNSTT_VMESS_NS = ("dnstt-vmess." + HOST) if HOST else ""
DNSTT_TROJAN_NS = ("dnstt-trojan." + HOST) if HOST else ""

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
    for svc in ("slowdns-roodyzain", "xray", "noobzvpns-api", "slowdns-output"):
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
        elif p in ("vmess", "trojan"):
            ns = DNSTT_VMESS_NS if p == "vmess" else DNSTT_TROJAN_NS
            # VMess butuh parameter khasnya (aid/security/encryption);
            # tanpa itu parser DeemXray menolak import link DNSTT VMess,
            # sedangkan VLESS/Trojan cukup format dasar.
            extra = "&aid=0&security=auto&encryption=auto" if p == "vmess" else ""
            out.append((f"DNSTT DeemXray ({'VMess' if p == 'vmess' else 'Trojan'})",
                        f"dnstt://{uuid}@{HOST}:53?protocol={p}&domain={ns}"
                        f"&dns=1.1.1.1%3A53&qtype=CAA&transport=udp&utls=none{extra}#{name}-DNSTT-{p}"))
            out.append(("DNSTT Nameserver", ns))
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

INJECT_JS = '// ROODYZAIN SlowDNS di dalam panel: menu SlowDNS di bottom-nav +\n// output SlowDNS/DNSTT di modal Configuration Links. Memakai sesi\n// panel yang sudah login (token localStorage + cookie sid), jadi\n// tidak ada login kedua. API: /panel/slowdns/api/* (slowdns-output.py).\n(function () {\n"use strict";\nif (window.__rzSlowdns) return;\nwindow.__rzSlowdns = true;\nvar API = "/panel/slowdns/api";\nfunction tok() { return localStorage.getItem("accessToken") || ""; }\nfunction api(path, opts) {\n  opts = opts || {};\n  opts.headers = Object.assign({}, opts.headers, { "Authorization": "Bearer " + tok() });\n  return fetch(API + path, opts);\n}\nfunction esc(s) {\n  return String(s == null ? "" : s).replace(/[&<>"\']/g, function (c) {\n    return { "&": "&amp;", "<": "&lt;", ">": "&gt;", \'"\': "&quot;", "\'": "&#39;" }[c];\n  });\n}\nfunction copyText(v, btn) {\n  function done() { var t = btn.textContent; btn.textContent = "Tersalin"; setTimeout(function () { btn.textContent = t; }, 1500); }\n  if (navigator.clipboard && navigator.clipboard.writeText) {\n    navigator.clipboard.writeText(v).then(done).catch(function () { fb(); });\n  } else fb();\n  function fb() {\n    var ta = document.createElement("textarea"); ta.value = v;\n    document.body.appendChild(ta); ta.select();\n    try { document.execCommand("copy"); } catch (e) {}\n    document.body.removeChild(ta); done();\n  }\n}\nfunction sectionHtml(s) {\n  return \'<div style="border:1px solid var(--border,#334155);border-radius:12px;padding:14px;background:rgba(255,255,255,.02);margin-top:12px;text-align:left">\'\n    + \'<div style="font-weight:700;margin-bottom:8px">◇ \' + esc(s[0]) + \'</div>\'\n    + \'<div style="font-family:monospace;font-size:12px;word-break:break-all;white-space:pre-wrap;background:rgba(0,0,0,.25);padding:10px;border-radius:8px">\' + esc(s[1]) + \'</div>\'\n    + \'<button type="button" class="btn-sm btn-primary rz-copy" data-v="\' + esc(s[1]) + \'" style="margin-top:8px;padding:8px 16px">Salin</button></div>\';\n}\nfunction bindCopy(root) {\n  root.querySelectorAll(".rz-copy").forEach(function (b) {\n    if (b.dataset.rzBound) return; b.dataset.rzBound = "1";\n    b.addEventListener("click", function () { copyText(b.getAttribute("data-v"), b); });\n  });\n}\nfunction card(title, inner) {\n  return \'<div style="border:1px solid var(--border,#334155);border-radius:14px;padding:16px;background:var(--card,rgba(17,25,40,.65));margin-bottom:14px;text-align:left">\'\n    + \'<div style="font-weight:700;margin-bottom:10px">◇ \' + esc(title) + \'</div>\' + inner + \'</div>\';\n}\nvar view = null;\nfunction render(html) { if (view) { view.innerHTML = html; bindCopy(view); } }\nfunction showSections(name, sections) {\n  render(\'<button type="button" class="btn-sm btn-secondary" id="rzBack" style="padding:8px 16px;margin-bottom:12px">Kembali</button>\'\n    + card(name, sections.map(sectionHtml).join("")));\n  document.getElementById("rzBack").addEventListener("click", loadView);\n}\nasync function loadView() {\n  render(card("SlowDNS", "Memuat..."));\n  try {\n    var st = await (await api("/status")).json();\n    var svc = Object.keys(st.services).map(function (k) {\n      return esc(k) + ": " + (st.services[k] === "active" ? "jalan" : "<b>" + esc(st.services[k]) + "</b>");\n    }).join("<br>");\n    var users = (await (await api("/users")).json()).users || [];\n    var html = card("Status SlowDNS",\n        \'<div style="color:var(--muted,#94a3b8);font-size:13px;line-height:1.7">\' + svc\n        + "<br>Query terakhir: " + esc(st.last_query)\n        + "<br>Akun online (15 menit terakhir): " + (st.online.length ? esc(st.online.join(", ")) : "tidak ada") + "</div>"\n        + \'<button type="button" class="btn-sm btn-secondary" id="rzRefresh" style="margin-top:10px;padding:8px 16px">Refresh status</button>\')\n      + card("Akun Trial",\n        \'<div style="color:var(--muted,#94a3b8);font-size:13px;margin-bottom:10px">Buat akun trial 1 hari (VLESS+VMess+Trojan), output langsung tampil.</div>\'\n        + \'<button type="button" class="btn-sm btn-primary" id="rzTrial" style="padding:10px 18px">Buat trial 1 hari</button>\');\n    html += users.length ? users.map(function (u) {\n      return card(u.username,\n        \'<div style="color:var(--muted,#94a3b8);font-size:13px;margin-bottom:10px">\'\n        + esc((u.protocols || []).join(", ")) + "<br>Expired: " + esc(u.expiredText || "-") + "</div>"\n        + \'<button type="button" class="btn-sm btn-primary rz-out" data-u="\' + esc(u.username) + \'" style="padding:10px 18px">Lihat output</button>\');\n    }).join("") : card("Akun", "Tidak ada akun Xray.");\n    render(html);\n    document.getElementById("rzRefresh").addEventListener("click", loadView);\n    document.getElementById("rzTrial").addEventListener("click", async function () {\n      this.disabled = true; this.textContent = "Membuat...";\n      var r = await api("/trial", { method: "POST" });\n      var d = await r.json().catch(function () { return {}; });\n      if (!r.ok) { alert(d.error || "Gagal membuat trial"); loadView(); return; }\n      showSections(d.username, d.sections);\n    });\n    view.querySelectorAll(".rz-out").forEach(function (b) {\n      b.addEventListener("click", async function () {\n        var d = await (await api("/output?user=" + encodeURIComponent(b.dataset.u))).json();\n        showSections(b.dataset.u, d.sections || []);\n      });\n    });\n  } catch (e) {\n    render(card("SlowDNS", "Gagal memuat. Pastikan sudah login panel, lalu refresh."));\n  }\n}\nfunction ensureMenu() {\n  var nav = document.querySelector(".bottom-nav");\n  if (!nav || document.getElementById("navSlowdns")) return;\n  view = document.createElement("div");\n  view.id = "slowdns-view"; view.className = "view-section";\n  var anchor = document.getElementById("settings-view");\n  if (anchor && anchor.parentNode) anchor.parentNode.appendChild(view);\n  else return;\n  var btn = document.createElement("button");\n  btn.type = "button"; btn.className = "bottom-nav-item"; btn.id = "navSlowdns";\n  btn.innerHTML = \'<svg viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9"></circle>\'\n    + \'<path d="M3 12h18M12 3c2.5 2.6 3.9 5.7 3.9 9S14.5 18.4 12 21c-2.5-2.6-3.9-5.7-3.9-9S9.5 5.6 12 3z"></path></svg>\'\n    + \'<span class="nav-label">SlowDNS</span>\';\n  btn.addEventListener("click", function () {\n    if (typeof switchTab === "function") switchTab(btn, "slowdns-view");\n    loadView();\n  });\n  nav.appendChild(btn);\n}\n// Output SlowDNS/DNSTT sekalian di modal Configuration Links panel.\nfunction currentUser() {\n  try { return xrayCurrentUser || ""; } catch (e) { return ""; }\n}\nfunction injectModal() {\n  document.querySelectorAll(".swal2-popup").forEach(function (popup) {\n    var title = popup.querySelector(".swal2-title");\n    if (!title || title.textContent.indexOf("Configuration Links") < 0) return;\n    if (popup.querySelector(".rz-slowdns-modal")) return;\n    var user = currentUser();\n    if (!user) return;\n    var box = document.createElement("div");\n    box.className = "rz-slowdns-modal";\n    box.innerHTML = \'<div style="margin-top:12px;color:var(--muted,#94a3b8);font-size:13px">Memuat SlowDNS/DNSTT...</div>\';\n    var container = popup.querySelector("[data-xray-config]") || popup.querySelector(".swal2-html-container");\n    if (!container) return;\n    container.appendChild(box);\n    api("/output?user=" + encodeURIComponent(user)).then(function (r) { return r.json(); })\n      .then(function (d) {\n        // Modal sudah menampilkan link WS; di sini SlowDNS/DNSTT saja.\n        var secs = (d.sections || []).filter(function (s) {\n          return /SlowDNS|HC |1FTunnel|DNSTT|Catatan/.test(s[0]);\n        });\n        box.innerHTML = secs.map(sectionHtml).join("");\n        bindCopy(box);\n      })\n      .catch(function () { box.innerHTML = ""; });\n  });\n}\nvar obs = new MutationObserver(function () { ensureMenu(); injectModal(); });\nobs.observe(document.documentElement, { childList: true, subtree: true });\ndocument.addEventListener("DOMContentLoaded", function () { ensureMenu(); });\nensureMenu();\n})();\n'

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
            return self.send_json(api_get(s, "/services/xray/users"))
        if path == "/slowdns/api/output":
            name = urllib.parse.parse_qs(u.query)["user"][0]
            users = api_get(s, "/services/xray/users")["users"]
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
