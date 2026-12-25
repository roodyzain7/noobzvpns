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
        (systemd / "slowdns-xq-test.service").write_text(
            "[Service]\n"
            "ExecStart=/root/slowdns-1ftunnel/slowdns-roodyzain -udp :53 "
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
            "[Service]\nExecStart=/root/slowdns/slowdns "
            "-udp 127.0.0.1:5301 -privkey-file %s "
            "slow.sg.example.id 127.0.0.1:2222\n" % (base / "hc.key"))
        (systemd / "slowdns-surya-loopback.service").write_text(
            "[Service]\nExecStart=/root/slowdns-surya/slowdns "
            "-udp 127.0.0.1:5302 -privkey-file %s "
            "surya.sg.example.id 127.0.0.1:2222\n" % (base / "surya.key"))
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


if __name__ == "__main__":
    unittest.main()
