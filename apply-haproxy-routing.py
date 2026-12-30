#!/usr/bin/env python3
# Pasang routing SlowDNS-di-dalam-panel ke haproxy.cfg panel NoobzVPN.
# Idempoten: aman dijalankan berulang (timer update 6 jam), supaya
# routing tidak hilang kalau panel menulis ulang haproxy.cfg.
#   /panel dan /panel/          -> slowdns-output (proxy HTML + injeksi
#                                  script menu SlowDNS)
#   /panel/slowdns/*, /slowdns/* -> slowdns-output (API + halaman lama)
#   /konverter, /konverter/      -> nginx 127.0.0.1:8080 (konverter
#                                  Clash Meta/sing-box, file statis)
#   /ss-ws                       -> inbound Shadowsocks WS Xray
#                                  (port dibaca dari config Xray,
#                                  default 10004; MaxDNS upstream
#                                  443 butuh jalur ini, template
#                                  panel fresh tidak menjaminnya)
# Aset + API panel tetap langsung ke panel (127.0.0.1:3000).
import json, os, re, shutil, subprocess, sys, time

CFG = os.environ.get("RZ_HAPROXY_CFG", "/etc/haproxy/haproxy.cfg")
MARK = "is_slow_panel"

def ss_ws_port():
    env_port = os.environ.get("RZ_SS_WS_PORT", "")
    if env_port.isdigit() and 1 <= int(env_port) <= 65535:
        return int(env_port)
    for path in (os.environ.get("RZ_XRAY_CONFIG", ""),
                 "/usr/local/etc/xray/config.json",
                 "/etc/xray/config.json"):
        if not path or not os.path.exists(path):
            continue
        try:
            cfg = json.load(open(path))
        except Exception:
            continue
        for ib in cfg.get("inbounds") or []:
            if not isinstance(ib, dict) \
                    or ib.get("protocol") != "shadowsocks":
                continue
            ws_path = ((ib.get("streamSettings") or {})
                       .get("wsSettings") or {}).get("path", "")
            if ib.get("tag") == "ss-ws" or ws_path == "/ss-ws":
                port = ib.get("port")
                if isinstance(port, int) and 1 <= port <= 65535:
                    return port
    return 10004

def main():
    if not os.path.exists(CFG):
        print("haproxy.cfg tidak ada, lewati")
        return 0
    s = open(CFG).read()
    port = ss_ws_port()
    if (MARK in s
            and re.search(r"(?m)^backend be_slowdns_output\s*$", s)
            and re.search(r"(?m)^backend be_konverter\s*$", s)
            and re.search(r"(?m)^backend be_ss_ws\s*$", s)
            and "acl is_ss_ws path /ss-ws" in s
            and ("127.0.0.1:%d" % port) in s
            and "(panel|slowdns|konverter|ss-ws)" in s):
        print("routing SlowDNS + konverter + ss-ws sudah terpasang")
        return 0
    # fe_80/fe_443 (mode tcp) harus meneruskan /slowdns + /konverter
    # juga ke dispatch http. Pola bawaan panel bisa /panel([...]|$)
    # atau /(panel|slowdns)([...]|$), tangani keduanya.
    s = re.sub(r"/\(panel(?:\|slowdns)?(?:\|konverter)?(?:\|ss-ws)?\)(\(\[[^\]]*\]\|\$\))",
               r"/(panel|slowdns|konverter|ss-ws)\1", s)
    s = re.sub(r"/panel(\(\[[^\]]*\]\|\$\))",
               r"/(panel|slowdns|konverter|ss-ws)\1", s)
    lines = s.splitlines()
    out, inserted = [], False
    for ln in lines:
        if not inserted and "use_backend be_node_panel" in ln:
            indent = ln[:len(ln) - len(ln.lstrip())]
            out.append(indent + "acl is_slow_panel path_beg /panel/slowdns/")
            out.append(indent + "acl is_panel_html path /panel /panel/")
            out.append(indent + "acl is_slow path /slowdns")
            out.append(indent + "acl is_slow_path path_beg /slowdns/")
            out.append(indent + "acl is_konverter path /konverter /konverter/")
            out.append(indent + "acl is_ss_ws path /ss-ws")
            out.append(indent + "use_backend be_slowdns_output if is_slow_panel or is_panel_html or is_slow or is_slow_path")
            out.append(indent + "use_backend be_konverter if is_konverter")
            out.append(indent + "use_backend be_ss_ws if is_ss_ws")
            inserted = True
        # acl/use_backend slowdns+konverter lama dibuang, diganti blok di atas
        if ("acl is_slow " in ln or "acl is_slow_path" in ln
                or "acl is_slow_panel" in ln or "acl is_panel_html" in ln
                or "acl is_konverter" in ln
                or "acl is_ss_ws" in ln
                or "use_backend be_konverter" in ln
                or "use_backend be_ss_ws" in ln
                or "use_backend be_slowdns_output" in ln):
            continue
        out.append(ln)
    if not inserted:
        print("backend panel tidak ditemukan di haproxy.cfg, batal")
        return 1
    new = "\n".join(out) + "\n"
    # Cek definisi backend di awal baris; substring polos akan
    # tertipu baris use_backend yang baru disisipkan di atas.
    if not re.search(r"(?m)^backend be_slowdns_output\s*$", new):
        new += ("\nbackend be_slowdns_output\n    mode http\n"
                "    server slowdns_output 127.0.0.1:3001 check\n")
    if not re.search(r"(?m)^backend be_konverter\s*$", new):
        new += ("\nbackend be_konverter\n    mode http\n"
                "    server nginx_konverter 127.0.0.1:8080 send-proxy-v2\n")
    if re.search(r"(?m)^backend be_ss_ws\s*$", new):
        # Port ss-ws bisa berubah (existing manual): samakan baris
        # server di backend be_ss_ws saja, backend lain utuh.
        new = re.sub(r"(?ms)(^backend be_ss_ws\s*$.*?^\s*server\s+\S+\s+)"
                     r"127\.0\.0\.1:\d+",
                     r"\g<1>127.0.0.1:%d" % port, new, count=1)
    else:
        new += ("\nbackend be_ss_ws\n    mode http\n"
                "    server xray_ss_ws 127.0.0.1:%d check\n" % port)
    # fe_80/fe_443 harus meneruskan /panel + /slowdns ke dispatch;
    # pola bawaan panel sudah mencakup keduanya, periksa saja.
    tmp = CFG + ".rz-new"
    open(tmp, "w").write(new)
    if shutil.which("haproxy"):
        chk = subprocess.run(["haproxy", "-c", "-f", tmp],
                             capture_output=True, text=True)
        if chk.returncode != 0:
            os.unlink(tmp)
            print("haproxy -c gagal, config lama dipertahankan:")
            print((chk.stdout + chk.stderr)[-500:])
            return 1
    else:
        print("binary haproxy tidak ada, validasi dilewati")
    bak = CFG + ".bak-slowdns-" + time.strftime("%Y%m%d-%H%M%S")
    shutil.copy2(CFG, bak)
    os.replace(tmp, CFG)
    if not os.environ.get("RZ_NO_SYSTEMCTL"):
        r = subprocess.run(["systemctl", "reload", "haproxy"],
                           capture_output=True, text=True)
        if r.returncode != 0:
            shutil.copy2(bak, CFG)
            subprocess.run(["systemctl", "reload", "haproxy"])
            print("reload haproxy gagal, rollback ke", bak)
            return 1
    print("routing SlowDNS + konverter + ss-ws terpasang, backup", bak)
    return 0

if __name__ == "__main__":
    sys.exit(main())
