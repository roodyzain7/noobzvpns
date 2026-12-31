import base64
import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def load_module(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class SlowdnsOutput109Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        base = Path(cls.tmp.name)
        systemd = base / "systemd"
        systemd.mkdir()
        # Binary front + loopback harus ada+executable (rantai
        # lengkap), kalau tidak output HC/Surya memang disembunyikan.
        for stub in ("front-bin", "hc-bin", "surya-bin"):
            (base / stub).write_text("#!/bin/sh\n")
            (base / stub).chmod(0o755)
        (systemd / "slowdns-xq-test.service").write_text(
            "[Service]\n"
            "ExecStart=%s -udp :53 " % (base / "front-bin") +
            "-privkey-file /etc/slowdns-xq-test/key "
            "-hc-domain slow.sg.example.id "
            "-hc-privkey-file /root/slowdns/server.key "
            "-hc-forward 127.0.0.1:5301 "
            "-xray-domain x1ft-sg.example.id "
            "-xray-route /vless-ws=127.0.0.1:10010,"
            "/vmess-ws=127.0.0.1:10011,/trojan-ws=127.0.0.1:10012 "
            "-dnstt-domain slow-sg.example.id "
            "-dnstt-forward 127.0.0.1:5353 "
            "-dnstt-domain surya.sg.example.id "
            "-dnstt-forward 127.0.0.1:5302 "
            "ns1ft-sg.example.id 127.0.0.1:2222\n")
        (systemd / "slowdns-hc-loopback.service").write_text(
            "[Service]\nExecStart=%s "
            "-udp 127.0.0.1:5301 -privkey-file %s "
            "slow.sg.example.id 127.0.0.1:2222\n"
            % (base / "hc-bin", base / "hc.key"))
        (systemd / "slowdns-surya-loopback.service").write_text(
            "[Service]\nExecStart=%s "
            "-udp 127.0.0.1:5302 -privkey-file %s "
            "surya.sg.example.id 127.0.0.1:2222\n"
            % (base / "surya-bin", base / "surya.key"))
        (base / "hc.pub").write_text("a" * 64 + "\n")
        (base / "surya.pub").write_text("b" * 64 + "\n")
        (base / "ft.pub").write_text("c" * 64 + "\n")
        config = base / "slowdns-output.json"
        config.write_text(json.dumps({
            "host": "sg.example.id",
            "dns": "203.0.113.109",
            # Nilai config lama yang salah harus kalah dari unit live.
            "dnstt_ns": "dnstt.sg.example.id",
        }))
        os.environ["SLOWDNS_OUTPUT_CONFIG"] = str(config)
        os.environ["RZ_SYSTEMD_DIR"] = str(systemd)
        os.environ["RZ_SLOWDNS_1FT_PUBKEY_FILE"] = str(base / "ft.pub")
        cls.output = load_module("slowdns_output_109", "slowdns-output.py")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_vless_output_lengkap_109(self):
        sections = dict(self.output.slowdns({
            "username": "aku",
            "uuid": "11111111-2222-3333-4444-555555555555",
            "protocols": ["vless", "vmess", "trojan"],
        }))
        self.assertIn("SlowDNS HC", sections)
        self.assertIn("slow.sg.example.id", sections["SlowDNS HC"])
        self.assertIn("Type       : NULL", sections["SlowDNS HC"])
        self.assertIn("type=tcp#aku-slowdns", sections["SlowDNS HC"])
        self.assertIn("Link VMess : vmess://", sections["SlowDNS HC"])
        self.assertIn(
            "Link Trojan : trojan://"
            "11111111-2222-3333-4444-555555555555@sg.example.id:80"
            "?security=none&type=ws&host=sg.example.id"
            "&path=%2Ftrojan-ws#aku-slowdns",
            sections["SlowDNS HC"])

        self.assertIn("SlowDNS Surya", sections)
        self.assertIn("surya.sg.example.id", sections["SlowDNS Surya"])
        self.assertIn("Type       : Automatic", sections["SlowDNS Surya"])
        self.assertIn("Verifikasi : Nyalakan (SuryaVPN)",
                      sections["SlowDNS Surya"])
        self.assertIn("type=tcp#aku-surya", sections["SlowDNS Surya"])
        self.assertIn(
            "Link Trojan : trojan://"
            "11111111-2222-3333-4444-555555555555@sg.example.id:80"
            "?security=none&type=ws&host=sg.example.id"
            "&path=%2Ftrojan-ws#aku-surya",
            sections["SlowDNS Surya"])

        self.assertIn("path=%2Fvless-ws#aku-1ftunnel",
                      sections["SlowDNS 1FTunnel VLESS"])
        self.assertIn("SlowDNS 1FTunnel VMESS", sections)
        self.assertIn("SlowDNS 1FTunnel TROJAN", sections)
        self.assertIn("domain=slow-sg.example.id",
                      sections["DNSTT DeemXray"])

    def test_vmess_hc_surya_ws_tanpa_dnstt(self):
        sections = dict(self.output.slowdns({
            "username": "aku",
            "uuid": "11111111-2222-3333-4444-555555555555",
            "protocols": ["vmess"],
        }))
        self.assertIn("SlowDNS HC", sections)
        hc_link = sections["SlowDNS HC"].split("vmess://")[-1].strip()
        hc_cfg = json.loads(base64.b64decode(hc_link))
        self.assertEqual(hc_cfg["ps"], "aku-slowdns")
        self.assertEqual(hc_cfg["port"], "80")
        self.assertEqual(hc_cfg["net"], "ws")
        self.assertEqual(hc_cfg["path"], "/vmess-ws")
        self.assertEqual(hc_cfg["tls"], "")
        self.assertIn("SlowDNS Surya", sections)
        link = sections["SlowDNS Surya"].split("vmess://")[-1].strip()
        cfg = json.loads(base64.b64decode(link))
        self.assertEqual(cfg["ps"], "aku-surya")
        self.assertEqual(cfg["port"], "80")
        self.assertEqual(cfg["net"], "ws")
        self.assertEqual(cfg["path"], "/vmess-ws")
        self.assertEqual(cfg["tls"], "")
        self.assertNotIn("DNSTT DeemXray", sections)
        self.assertIn("SlowDNS 1FTunnel VMESS", sections)

    def test_modal_filter_memuat_surya(self):
        self.assertIn("HC|Surya|1FTunnel", self.output.INJECT_JS)
        inject = (ROOT / "slowdns-inject.js").read_text()
        self.assertIn("HC|Surya|1FTunnel", inject)


class SlowdnsTanpaLoopbackTest(unittest.TestCase):
    """HC/Surya tidak boleh tampil tanpa rantai loopback lengkap."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.systemd = self.base / "systemd"
        self.systemd.mkdir()
        self.front = self.base / "front-bin"
        self.front.write_text("#!/bin/sh\n")
        self.front.chmod(0o755)
        self.saved = {k: os.environ.get(k) for k in
                      ("RZ_SYSTEMD_DIR", "SLOWDNS_OUTPUT_CONFIG",
                       "RZ_SLOWDNS_1FT_PUBKEY_FILE")}
        os.environ["RZ_SYSTEMD_DIR"] = str(self.systemd)
        cfg = self.base / "slowdns-output.json"
        cfg.write_text(json.dumps({
            "host": "panel.example.id", "dns": "203.0.113.10",
            # Config lama mengklaim HC/Surya; tanpa loopback harus kalah.
            "hc_ns": "slow.panel.example.id", "hc_key": "a" * 64,
            "surya_ns": "surya.panel.example.id", "surya_key": "b" * 64,
            "ft_ns": "x1ft-panel.example.id", "ft_key": "c" * 64,
            "dnstt_ns": "dnstt.panel.example.id"}))
        os.environ["SLOWDNS_OUTPUT_CONFIG"] = str(cfg)
        self.output = load_module("slowdns_output_noloop",
                                  "slowdns-output.py")

    def tearDown(self):
        for k, v in self.saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        self.tmp.cleanup()

    def write_front(self, extra=""):
        (self.systemd / "slowdns-roodyzain.service").write_text(
            "[Service]\nExecStart=%s -udp :53 "
            "-hc-domain slow.panel.example.id %s"
            "-xray-domain x1ft-panel.example.id "
            "-xray-route /vless=127.0.0.1:10090 "
            "-dnstt-domain dnstt.panel.example.id "
            "-dnstt-forward 127.0.0.1:5353 "
            "-dnstt-domain surya.panel.example.id "
            "-dnstt-forward 127.0.0.1:5302 "
            "ns1ft-panel.example.id 127.0.0.1:2222\n"
            % (self.front, extra))

    def test_tanpa_loopback_hc_surya_sembunyi(self):
        self.write_front("-hc-forward 127.0.0.1:5301 ")
        cfg = self.output.discover_config(self.output.load_config())
        self.assertEqual(cfg["hc_ns"], "")
        self.assertEqual(cfg["hc_key"], "")
        self.assertEqual(cfg["surya_ns"], "")
        self.assertEqual(cfg["surya_key"], "")
        self.assertEqual(cfg["dnstt_ns"], "dnstt.panel.example.id")

    def test_unit_loopback_tanpa_binary_tetap_sembunyi(self):
        self.write_front("-hc-forward 127.0.0.1:5301 ")
        for name, port in (("slowdns-hc-loopback", 5301),
                           ("slowdns-surya-loopback", 5302)):
            (self.systemd / (name + ".service")).write_text(
                "[Service]\nExecStart=%s -udp 127.0.0.1:%d "
                "slow.panel.example.id 127.0.0.1:2222\n"
                % (self.base / "binary-hilang", port))
        cfg = self.output.discover_config(self.output.load_config())
        self.assertEqual(cfg["hc_ns"], "")
        self.assertEqual(cfg["surya_ns"], "")

    def test_loopback_tanpa_forward_tetap_sembunyi(self):
        self.write_front()  # tanpa -hc-forward
        hc_bin = self.base / "hc-bin"
        hc_bin.write_text("#!/bin/sh\n")
        hc_bin.chmod(0o755)
        (self.systemd / "slowdns-hc-loopback.service").write_text(
            "[Service]\nExecStart=%s -udp 127.0.0.1:5301 "
            "slow.panel.example.id 127.0.0.1:2222\n" % hc_bin)
        cfg = self.output.discover_config(self.output.load_config())
        self.assertEqual(cfg["hc_ns"], "")


class MaxDnsOutputTest(unittest.TestCase):
    """MaxDNS Shadowsocks: link persis hanya bila rantai lengkap
    (flag -max-domain + max.pub 64 hex + upstream 443) dan method
    akun aes-128-gcm. Akun SS manual di inbound ss-ws Xray (seperti
    maxdns di 109) ikut tampil walau panel tidak punya akun SS."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        self.systemd = self.base / "systemd"
        self.systemd.mkdir()
        self.front = self.base / "front-bin"
        self.front.write_text("#!/bin/sh\n")
        self.front.chmod(0o755)
        (self.base / "max.pub").write_text("d" * 64 + "\n")
        self.xray_cfg = self.base / "xray.json"
        self.xray_cfg.write_text(json.dumps({"inbounds": [{
            "tag": "ss-ws", "listen": "127.0.0.1", "port": 10007,
            "protocol": "shadowsocks",
            "settings": {"clients": [
                {"email": "maxdns@sg.example.id",
                 "password": "fixture-pass", "method": "aes-128-gcm"},
                {"email": "beda@sg.example.id",
                 "password": "fixture-pass2",
                 "method": "chacha20-ietf-poly1305"}],
                "network": "tcp,udp"},
            "streamSettings": {"network": "ws",
                               "wsSettings": {"path": "/ss-ws"}}}]}))
        cfg = self.base / "slowdns-output.json"
        cfg.write_text(json.dumps({
            "host": "sg.example.id", "dns": "203.0.113.109",
            # Config lama mengklaim MaxDNS; tanpa flag unit harus kalah.
            "max_ns": "ns-max.sg.example.id", "max_key": "e" * 64}))
        self.saved = dict(os.environ)
        os.environ.update({
            "RZ_SYSTEMD_DIR": str(self.systemd),
            "SLOWDNS_OUTPUT_CONFIG": str(cfg),
            "RZ_XRAY_CONFIG": str(self.xray_cfg),
        })
        os.environ.pop("RZ_SLOWDNS_MAX_PUBKEY_FILE", None)
        self.write_front()
        self.output = load_module("slowdns_output_maxdns",
                                  "slowdns-output.py")

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.saved)
        self.tmp.cleanup()

    def write_front(self, max_args=None):
        if max_args is None:
            max_args = ("-max-domain ns-max.sg.example.id "
                        "-max-privkey-file %s/max.key "
                        "-max-upstream 127.0.0.1:443 " % self.base)
        (self.systemd / "slowdns-xq-test.service").write_text(
            "[Service]\nExecStart=%s -udp :53 "
            "-privkey-file %s/key %s"
            "ns1ft-sg.example.id 127.0.0.1:2222\n"
            % (self.front, self.base, max_args))

    def test_link_maxdns_persis_akun_ss_manual(self):
        users = self.output.merged_users([])
        names = [u["username"] for u in users]
        self.assertIn("maxdns", names)
        self.assertIn("beda", names)
        # Daftar user tidak membocorkan password SS.
        self.assertNotIn("fixture-pass", json.dumps(
            [self.output.public_user(u) for u in users]))
        usr = next(u for u in users if u["username"] == "maxdns")
        sections = dict(self.output.slowdns(usr))
        self.assertEqual(
            sections["MaxDNS Shadowsocks"],
            "maxdns://" + "d" * 64 + "@sg.example.id:53"
            "?domain=ns-max.sg.example.id&mode=max&resolver=auto"
            "&proto=shadowsocks&password=fixture-pass"
            "&method=aes-128-gcm&addr=sg.example.id&port=443"
            "&sni=sg.example.id&path=%2Fss-ws&net=ws&tls=1#maxss")
        links = dict(self.output.links(usr))
        self.assertIn("Method : aes-128-gcm", links["Shadowsocks WS TLS"])
        self.assertIn("Path   : /ss-ws", links["Shadowsocks WS TLS"])

    def test_method_beda_tanpa_maxdns(self):
        usr = next(u for u in self.output.merged_users([])
                   if u["username"] == "beda")
        self.assertNotIn("MaxDNS Shadowsocks",
                         dict(self.output.slowdns(usr)))
        links = dict(self.output.links(usr))
        self.assertIn("Method : chacha20-ietf-poly1305",
                      links["Shadowsocks WS TLS"])

    def test_panel_ss_uuid_password(self):
        sections = dict(self.output.slowdns({
            "username": "panelss",
            "uuid": "11111111-2222-3333-4444-555555555555",
            "protocols": ["shadowsocks"]}))
        self.assertIn(
            "password=11111111-2222-3333-4444-555555555555"
            "&method=aes-128-gcm", sections["MaxDNS Shadowsocks"])

    def test_rantai_putus_sembunyi(self):
        # Upstream bukan 443.
        self.write_front("-max-domain ns-max.sg.example.id "
                         "-max-privkey-file %s/max.key "
                         "-max-upstream 127.0.0.1:2222 " % self.base)
        cfg = self.output.discover_config(self.output.load_config())
        self.assertEqual(cfg["max_ns"], "")
        self.assertEqual(cfg["max_key"], "")
        # Tanpa flag -max-domain (config lama tidak cukup).
        self.write_front("")
        cfg = self.output.discover_config(self.output.load_config())
        self.assertEqual(cfg["max_ns"], "")
        # max.pub bukan 64 hex.
        (self.base / "max.pub").write_text("bukan-hex\n")
        self.write_front()
        cfg = self.output.discover_config(self.output.load_config())
        self.assertEqual(cfg["max_ns"], "")
        self.assertEqual(cfg["max_key"], "")

    def test_modal_filter_memuat_maxdns(self):
        self.assertIn("DNSTT|MaxDNS|Catatan", self.output.INJECT_JS)
        inject = (ROOT / "slowdns-inject.js").read_text()
        self.assertIn("DNSTT|MaxDNS|Catatan", inject)


class SetupSlowdnsMockTest(unittest.TestCase):
    """Regresi setup: .pub yatim, sslh lama, tuning persisten."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = Path(self.tmp.name)
        for d in ("systemd", "noobz", "sysctl", "default"):
            (self.base / d).mkdir()
        self.saved = dict(os.environ)
        os.environ.update({
            "RZ_SYSTEMD_DIR": str(self.base / "systemd"),
            "RZ_NOOBZ_DIR": str(self.base / "noobz"),
            "RZ_SYSCTL_DIR": str(self.base / "sysctl"),
            "RZ_SSLH_DEFAULT": str(self.base / "default" / "sslh"),
            "RZ_XRAY_CONFIG": str(self.base / "xray.json"),
            "RZ_NGINX_CONF": str(self.base / "nginx.conf"),
            "RZ_KONVERTER_SRC": str(self.base / "konverter.html"),
            "RZ_KONVERTER_DIR": str(self.base / "konverter"),
            "RZ_NO_SYSTEMCTL": "1",
        })
        # Binary stub yang akan menimpa .pub bila dipanggil gen-key.
        stub = self.base / "slowdns-roodyzain"
        stub.write_text(
            "#!/bin/sh\n"
            "while [ $# -gt 0 ]; do case \"$1\" in\n"
            " -privkey-file) echo priv-baru > \"$2\"; shift 2;;\n"
            # max.pub harus 64 hex supaya rantai MaxDNS generik
            # ikut terpasang di mock ini.
            " -pubkey-file) case \"$2\" in *max.pub*) "
            "printf '%064d\\n' 0 > \"$2\";; "
            "*) echo pub-baru > \"$2\";; esac; shift 2;;\n"
            " *) shift;; esac; done\n")
        stub.chmod(0o755)
        os.environ["RZ_SLOWDNS_BIN"] = str(stub)
        self.setup = load_module("setup_slowdns_mock", "setup-slowdns.py")

    def tearDown(self):
        os.environ.clear()
        os.environ.update(self.saved)
        self.tmp.cleanup()

    def test_pub_yatim_tidak_tertimpa(self):
        keydir = self.base / "noobz" / "slowdns-keys"
        keydir.mkdir(parents=True)
        (keydir / "x1ft.pub").write_text("pub-lama\n")
        result = self.setup.ensure_key(str(keydir / "x1ft.key"))
        self.assertEqual(result, "")
        self.assertEqual((keydir / "x1ft.pub").read_text(), "pub-lama\n")
        self.assertFalse((keydir / "x1ft.key").exists())

    def test_keypair_baru_dan_tetap(self):
        keydir = self.base / "noobz" / "slowdns-keys"
        key = str(keydir / "x1ft.key")
        self.assertEqual(self.setup.ensure_key(key), "pub-baru")
        self.assertEqual(self.setup.ensure_key(key), "pub-baru")
        self.assertEqual((keydir / "x1ft.pub").read_text(), "pub-baru\n")

    def test_sslh_tanpa_http_dibetulkan_dengan_backup(self):
        sslh = self.base / "default" / "sslh"
        sslh.write_text('RUN=yes\nDAEMON_OPTS="--user sslh '
                        '--listen 127.0.0.1:2222 --ssh 127.0.0.1:22 '
                        '--anyprot 127.0.0.1:10089"\n')
        self.assertTrue(self.setup.fix_sslh())
        fixed = sslh.read_text()
        self.assertIn("--http 127.0.0.1:80", fixed)
        backups = list((self.base / "default").glob("sslh.bak-*"))
        self.assertEqual(len(backups), 1)
        self.assertNotIn("--http", backups[0].read_text())
        # Idempoten: panggilan kedua tidak mengubah/backup lagi.
        self.assertTrue(self.setup.fix_sslh())
        self.assertEqual(
            len(list((self.base / "default").glob("sslh.bak-*"))), 1)

    def test_sslh_unit_langsung_tanpa_http_dibetulkan(self):
        unit = self.base / "systemd" / "sslh.service"
        unit.write_text("[Service]\nExecStart=/usr/sbin/sslh "
                        "--listen 127.0.0.1:2222 --ssh 127.0.0.1:22 "
                        "--anyprot 127.0.0.1:10089\n")
        self.assertTrue(self.setup.fix_sslh())
        self.assertIn("--http 127.0.0.1:80", unit.read_text())
        self.assertEqual(
            len(list((self.base / "systemd").glob("sslh.service.bak-*"))), 1)

    def test_tuning_buffer_conntrack_notrack_persisten(self):
        self.assertTrue(self.setup.apply_network_tuning())
        buf = (self.base / "sysctl"
               / "zz-roodyzain-udp-buffer.conf").read_text()
        self.assertIn("net.core.rmem_max=212992", buf)
        self.assertIn("net.core.wmem_max=212992", buf)
        con = (self.base / "sysctl"
               / "zz-roodyzain-conntrack.conf").read_text()
        self.assertIn("net.netfilter.nf_conntrack_max=262144", con)
        unit = (self.base / "systemd"
                / "roodyzain-notrack-udp53.service").read_text()
        self.assertIn("NOTRACK", unit)
        self.assertIn("--dport 53", unit)
        self.assertFalse(self.setup.apply_network_tuning())

    def test_ss_ws_ditambah_bila_absen(self):
        xray = self.base / "xray.json"
        xray.write_text(json.dumps({"inbounds": [{
            "tag": "vless-ws", "listen": "127.0.0.1", "port": 10001,
            "protocol": "vless",
            "settings": {"clients": [{
                "id": "11111111-2222-3333-4444-555555555555",
                "email": "aku"}], "decryption": "none"},
            "streamSettings": {"network": "ws",
                               "wsSettings": {"path": "/vless-ws"}}}]}))
        self.setup.setup_xray(self.setup.names("panel.example.id"))
        cfg = json.loads(xray.read_text())
        ss = [ib for ib in cfg["inbounds"] if ib.get("tag") == "ss-ws"]
        self.assertEqual(len(ss), 1)
        self.assertEqual(ss[0]["port"], 10004)
        self.assertEqual(ss[0]["protocol"], "shadowsocks")
        self.assertEqual(
            ss[0]["streamSettings"]["wsSettings"]["path"], "/ss-ws")

    def test_ss_ws_existing_tidak_ditulis_ulang(self):
        xray = self.base / "xray.json"
        existing = {
            "tag": "ss-ws", "listen": "127.0.0.1", "port": 10007,
            "protocol": "shadowsocks",
            "settings": {"clients": [{
                "email": "maxdns", "password": "fixture-pass",
                "method": "aes-128-gcm"}], "network": "tcp,udp"},
            "streamSettings": {"network": "ws",
                               "wsSettings": {"path": "/ss-ws"}}}
        xray.write_text(json.dumps({"inbounds": [existing]}))
        self.setup.setup_xray(self.setup.names("panel.example.id"))
        cfg = json.loads(xray.read_text())
        ss = [ib for ib in cfg["inbounds"] if ib.get("tag") == "ss-ws"]
        self.assertEqual(ss, [existing])

    def test_unit_generik_tanpa_loopback_tanpa_hc_surya(self):
        n = self.setup.names("panel.example.id")
        self.setup.setup_slowdns_service(n, "203.0.113.10")
        unit = (self.base / "systemd"
                / "slowdns-roodyzain.service").read_text()
        self.assertNotIn("-hc-forward", unit)
        self.assertNotIn("5302", unit)
        self.assertIn("-dnstt-forward 127.0.0.1:5353", unit)
        cfg = json.loads((self.base / "noobz"
                          / "slowdns-output.json").read_text())
        self.assertEqual(cfg["hc_ns"], "")
        self.assertEqual(cfg["surya_ns"], "")
        self.assertEqual(cfg["ft_ns"], "x1ft-panel.example.id")
        # MaxDNS generik terpasang: flag lengkap + config max_ns.
        self.assertIn("-max-domain ns-max.panel.example.id", unit)
        self.assertIn("-max-upstream 127.0.0.1:443", unit)
        self.assertEqual(cfg["max_ns"], "ns-max.panel.example.id")
        self.assertEqual(cfg["max_key"], "0" * 64)

    def test_nameserver_custom_alias_mtu_route_dipertahankan(self):
        unit = self.base / "systemd" / "slowdns-roodyzain.service"
        unit.write_text(
            "[Service]\nExecStart=/bin/true -udp :53 -mtu 800 "
            "-hc-domain slow-custom.example.id -hc-forward 127.0.0.1:5301 "
            "-xray-domain x1ft-custom.example.id "
            "-xray-route /vless=127.0.0.1:10090,/ss-ws=127.0.0.1:10007 "
            "-dnstt-domain dnstt-custom.example.id "
            "-dnstt-forward 127.0.0.1:5353 "
            "-dnstt-domain dnstt.panel.example.id "
            "-dnstt-forward 127.0.0.1:5354 "
            "-dnstt-domain alias-ekstra.example.id "
            "-dnstt-forward 127.0.0.1:5356 "
            "-max-domain max-custom.example.id "
            "ns1ft-custom.example.id 127.0.0.1:2222\n")
        n = self.setup.effective_names(
            self.setup.names("panel.example.id"))
        self.assertEqual(n["hc_ns"], "slow-custom.example.id")
        self.assertEqual(n["ft_ns"], "x1ft-custom.example.id")
        self.assertEqual(n["dnstt_ns"], "dnstt-custom.example.id")
        self.assertEqual(n["dnstt_alias_ns"], "dnstt.panel.example.id")
        self.assertEqual(n["max_ns"], "max-custom.example.id")
        self.assertEqual(n["ns1ft"], "ns1ft-custom.example.id")
        self.assertEqual(n["_mtu"], "800")
        self.assertIn(("alias-ekstra.example.id", "127.0.0.1:5356"),
                      n["_extra_dnstt_pairs"])
        tags = [t["tag"] for t in self.setup.inbound_templates(n)]
        self.assertIn("vless-dnstt-alias", tags)
        self.assertNotIn("vmess-dnstt", tags)
        self.assertNotIn("trojan-dnstt", tags)

    def test_alias_standar_dan_sinkron_semua_inbound(self):
        xray = self.base / "xray.json"
        xray.write_text(json.dumps({"inbounds": [
            {"tag": "vless-ws", "listen": "127.0.0.1", "port": 10001,
             "protocol": "vless",
             "settings": {"clients": [{"id": "uuid-baru",
                                       "email": "baru"}],
                          "decryption": "none"},
             "streamSettings": {"network": "ws",
                                "wsSettings": {"path": "/vless-ws"}}},
            {"tag": "ss-ws", "listen": "127.0.0.1", "port": 10007,
             "protocol": "shadowsocks",
             "settings": {"clients": [{"email": "lama",
                                       "password": "fixture-pass",
                                       "method": "aes-128-gcm"}],
                          "network": "tcp,udp"},
             "streamSettings": {"network": "ws",
                                "wsSettings": {"path": "/ss-ws"}}},
            {"tag": "ss-grpc", "listen": "127.0.0.1", "port": 10008,
             "protocol": "shadowsocks",
             "settings": {"clients": [{"email": "baru-ss",
                                       "password": "fixture-pass2",
                                       "method": "aes-128-gcm"}],
                          "network": "tcp,udp"},
             "streamSettings": {"network": "grpc",
                                "grpcSettings": {"serviceName": "ss-grpc"}}},
        ]}))
        xray.chmod(0o600)
        n = self.setup.effective_names(
            self.setup.names("panel.example.id"))
        self.setup.setup_xray(n)
        cfg = json.loads(xray.read_text())
        by_tag = {ib["tag"]: ib for ib in cfg["inbounds"]}
        self.assertEqual(by_tag["vless-dnstt"]["streamSettings"]
                         ["dnsttSettings"]["domain"],
                         "dnstt-panel.example.id")
        self.assertEqual(by_tag["vless-dnstt-alias"]["port"], 5354)
        self.assertEqual(by_tag["vless-dnstt-alias"]["streamSettings"]
                         ["dnsttSettings"]["domain"],
                         "dnstt.panel.example.id")
        self.assertEqual(
            [c["id"] for c in
             by_tag["vless-dnstt-alias"]["settings"]["clients"]],
            ["uuid-baru"])
        # ss-ws existing port dipertahankan, client union tersinkron.
        self.assertEqual(by_tag["ss-ws"]["port"], 10007)
        self.assertEqual(
            sorted(c["email"] for c in
                   by_tag["ss-ws"]["settings"]["clients"]),
            ["baru-ss", "lama"])
        self.assertEqual(xray.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.setup.ss_ws_port(), 10007)

    def test_alias_existing_gaya_lama_tidak_ditukar(self):
        # Unit lama utama dnstt.<domain> + alias dnstt-<domain>
        # dipertahankan persis; pola fresh panel tidak menukar
        # nameserver yang sudah dipakai klien/NS record.
        unit = self.base / "systemd" / "slowdns-roodyzain.service"
        unit.write_text(
            "[Service]\nExecStart=/bin/true -udp :53 "
            "-dnstt-domain dnstt.panel.example.id "
            "-dnstt-forward 127.0.0.1:5353 "
            "-dnstt-domain dnstt-panel.example.id "
            "-dnstt-forward 127.0.0.1:5354 "
            "ns1ft-panel.example.id 127.0.0.1:2222\n")
        n = self.setup.effective_names(
            self.setup.names("panel.example.id"))
        self.assertEqual(n["dnstt_ns"], "dnstt.panel.example.id")
        self.assertEqual(n["dnstt_alias_ns"],
                         "dnstt-panel.example.id")

    def test_kegagalan_keras_tercatat(self):
        self.setup.FAILURES.clear()
        # Paksa jalur .pub yatim.
        keydir = self.base / "noobz" / "slowdns-keys"
        keydir.mkdir(parents=True, exist_ok=True)
        (keydir / "yatim.pub").write_text("pub\n")
        self.setup.ensure_key(str(keydir / "yatim.key"))
        self.assertTrue(self.setup.FAILURES)

    def test_nginx_ss_ws_dan_konverter(self):
        (self.base / "konverter.html").write_text("<html>ok</html>")
        nginx = self.base / "nginx.conf"
        nginx.write_text("server {\n    location / {\n"
                         "        return 404;\n    }\n}\n")
        self.setup.setup_konverter()
        text = nginx.read_text()
        self.assertIn("location /ss-ws", text)
        self.assertIn("proxy_pass http://127.0.0.1:10004", text)
        self.assertIn("location /konverter/", text)
        # Idempoten.
        self.setup.setup_konverter()
        self.assertEqual(nginx.read_text().count("location /ss-ws"), 1)


class AuditInstallerOutputTest(unittest.TestCase):
    """Audit: WS TLS sni/alpn, alias fresh vs existing, gate OS,
    flock, pin core, password generate installer noobzvpns."""

    def test_ws_tls_sni_alpn(self):
        # HOST dari config kelas 109 tidak dipakai di sini: muat
        # ulang modul dengan config sendiri supaya mandiri.
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            cfg = base / "slowdns-output.json"
            cfg.write_text(json.dumps(
                {"host": "panel.example.id", "dns": "203.0.113.10"}))
            saved = {k: os.environ.get(k) for k in
                     ("RZ_SYSTEMD_DIR", "SLOWDNS_OUTPUT_CONFIG")}
            os.environ["RZ_SYSTEMD_DIR"] = str(base)
            os.environ["SLOWDNS_OUTPUT_CONFIG"] = str(cfg)
            try:
                out_mod = load_module("slowdns_output_audit",
                                      "slowdns-output.py")
                links = dict(out_mod.links({
                    "username": "aku", "uuid": "uuid-aku",
                    "protocols": ["vless", "vmess", "trojan"]}))
            finally:
                for k, v in saved.items():
                    if v is None:
                        os.environ.pop(k, None)
                    else:
                        os.environ[k] = v
            self.assertIn("security=tls&sni=panel.example.id"
                          "&alpn=http/1.1&type=ws",
                          links["VLESS WS TLS"])
            self.assertIn("security=tls&sni=panel.example.id"
                          "&alpn=http/1.1&type=ws",
                          links["Trojan WS TLS"])
            vmess_cfg = json.loads(base64.b64decode(
                links["VMess WS TLS"].split("vmess://", 1)[1]))
            self.assertEqual(vmess_cfg["sni"], "panel.example.id")
            self.assertEqual(vmess_cfg["alpn"], "http/1.1")
            self.assertNotIn("sni=", links["VLESS WS non-TLS"])

    def test_alias_fresh_samakan_panel_existing_dipertahankan(self):
        setup = load_module("setup_slowdns_audit", "setup-slowdns.py")
        n = setup.names("panel.example.id")
        self.assertEqual(n["dnstt_ns"], "dnstt-panel.example.id")
        self.assertEqual(n["dnstt_alias_ns"], "dnstt.panel.example.id")

    def test_installer_gate_os_flock_pin_password(self):
        import fcntl
        import subprocess
        sh = (ROOT / "install-panel.sh").read_text()
        upd = (ROOT / "roodyzain-panel-update.sh").read_text()
        pin = ("d88491a13c49aa8a9c661c7232bc90de01777568"
               "4d0f32ef56822a9a5c02c778")
        self.assertIn("ubuntu-20.04|ubuntu-22.04|debian-12", sh)
        self.assertIn('XRAY_CORE_PIN_SHA="' + pin + '"', sh)
        self.assertIn('if [ "$want" != "$XRAY_CORE_PIN_SHA" ]', sh)
        self.assertIn("fail_add xray-core-pin", sh)
        self.assertIn('XRAY_CORE_PIN_SHA="' + pin + '"', upd)
        self.assertIn("head -c 12 /dev/urandom", sh)
        self.assertNotIn("head -c 3 /dev/urandom", sh)
        self.assertIn("password dari argumen DIABAIKAN", sh)
        self.assertIn("flock -n 9", sh)
        # Timer update: tujuan core dari ExecStart xray.service.
        self.assertIn('"$SYSTEMD_DIR/xray.service"', upd)
        self.assertNotIn('local dst="$BIN_DIR/xray"', upd)
        self.assertNotIn("xray.bin 26.11.9 DeemXray (DNSTT", upd)
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            osrel = base / "os-release"
            osrel.write_text('ID=ubuntu\nVERSION_ID="24.04"\n')
            env = dict(os.environ, RZ_ALLOW_NONROOT="1",
                       RZ_SYSTEMD_DIR=str(base),
                       RZ_OS_RELEASE=str(osrel),
                       RZ_INSTALL_PANEL_LOCK=str(base / "lock"))
            r = subprocess.run(
                ["bash", str(ROOT / "install-panel.sh")],
                capture_output=True, text=True, env=env, timeout=60)
            self.assertEqual(r.returncode, 1)
            self.assertIn("belum didukung", r.stdout + r.stderr)
            # Flock dipegang proses lain = ditolak sebelum OS/apt.
            lock_path = base / "lock2"
            with open(lock_path, "w") as fh:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                env["RZ_INSTALL_PANEL_LOCK"] = str(lock_path)
                r = subprocess.run(
                    ["bash", str(ROOT / "install-panel.sh")],
                    capture_output=True, text=True, env=env,
                    timeout=60)
            self.assertEqual(r.returncode, 1)
            self.assertIn("sedang berjalan", r.stdout + r.stderr)


class ApplyHaproxyRoutingMockTest(unittest.TestCase):
    def test_ss_ws_backend_dan_idempoten(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            cfg = base / "haproxy.cfg"
            cfg.write_text(
                "frontend fe_443\n    mode tcp\n"
                "    acl is_panel payload(0,100) -m reg "
                "/(panel|slowdns)([/ ?]|$)\n"
                "frontend dispatch\n    mode http\n"
                "    use_backend be_node_panel if TRUE\n"
                "backend be_node_panel\n    mode http\n"
                "    server panel 127.0.0.1:3000\n")
            xray = base / "xray.json"
            xray.write_text(json.dumps({"inbounds": [{
                "tag": "ss-ws", "port": 10007,
                "protocol": "shadowsocks",
                "streamSettings": {"wsSettings": {"path": "/ss-ws"}}}]}))
            saved = dict(os.environ)
            os.environ.update({
                "RZ_HAPROXY_CFG": str(cfg),
                "RZ_XRAY_CONFIG": str(xray),
                "RZ_NO_SYSTEMCTL": "1",
            })
            try:
                mod = load_module("apply_haproxy_mock",
                                  "apply-haproxy-routing.py")
                self.assertEqual(mod.main(), 0)
                text = cfg.read_text()
                self.assertIn("acl is_ss_ws path /ss-ws", text)
                self.assertIn("backend be_ss_ws", text)
                self.assertIn("127.0.0.1:10007", text)
                self.assertIn("(panel|slowdns|konverter|ss-ws)", text)
                self.assertEqual(mod.main(), 0)
                self.assertEqual(cfg.read_text().count("\nbackend be_ss_ws"), 1)
            finally:
                os.environ.clear()
                os.environ.update(saved)


if __name__ == "__main__":
    unittest.main()
