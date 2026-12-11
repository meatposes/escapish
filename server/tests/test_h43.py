"""H43 item 1: public address ranges - warn + confirm, never block.

Classification (settings.is_local_net), the confirm gate (Settings.put), the
route flag (confirm_public) and the HUD flag (Settings.public_scan_active).
No network anywhere: pure computation plus a sandboxed Settings instance.
"""
import ipaddress
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from escapish import addrs, netscan, peers, research, settings, world  # noqa: E402
from test_settings import Base  # noqa: E402  (config-dir sandbox + make())

PUBLIC_MSG = "includes PUBLIC internet addresses"


class ClassifyTests(unittest.TestCase):
    def test_local(self):
        for c in ("10.0.0.0/8", "10.1.2.0/24", "172.16.0.0/12", "172.31.255.0/24",
                  "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10"):
            self.assertTrue(settings.is_local_net(ipaddress.ip_network(c)), c)

    def test_public(self):
        for c in ("8.8.8.0/24", "1.1.1.0/24", "100.63.0.0/16", "172.15.0.0/16",
                  "172.32.0.0/16", "64.0.0.0/8", "203.0.113.0/24"):
            self.assertFalse(settings.is_local_net(ipaddress.ip_network(c)), c)

    def test_ipv6(self):
        self.assertTrue(settings.is_local_net(ipaddress.ip_network("fd12:3456::/48")))
        self.assertTrue(settings.is_local_net(ipaddress.ip_network("fe80::/64")))
        self.assertFalse(settings.is_local_net(ipaddress.ip_network("2001:4860::/32")))


class CidrWarnTests(unittest.TestCase):
    def test_public_warns(self):
        got, warn = settings.validate(settings.FIELDS["subnets"], ["8.8.8.0/24"])
        self.assertEqual(got, ["8.8.8.0/24"])
        self.assertIn("8.8.8.0/24", warn)
        self.assertIn(PUBLIC_MSG, warn)
        self.assertIn("authorised to test", warn)

    def test_local_no_warn(self):
        got, warn = settings.validate(settings.FIELDS["subnets"],
                                      ["10.44.0.0/24", "192.168.1.0/24", "100.64.0.0/16", "fd00::/64"])
        self.assertIsNone(warn)
        self.assertEqual(len(got), 4)

    def test_mixed_warn_names_only_public(self):
        _got, warn = settings.validate(settings.FIELDS["subnets"], ["10.44.0.0/24", "9.9.9.0/24"])
        self.assertIn("9.9.9.0/24", warn)
        self.assertNotIn("10.44.0.0/24", warn)


class PutGateTests(Base):
    def test_unconfirmed_public_rejected(self):
        s, _cfg, _b = self.make()
        code, body = s.put({"subnets": ["8.8.8.0/24"]})
        self.assertEqual(code, 400)
        self.assertIn(PUBLIC_MSG, body["errors"]["subnets"])
        self.assertEqual(s.values()["subnets"], [])

    def test_confirmed_public_saves(self):
        s, _cfg, _b = self.make()
        code, _body = s.put({"subnets": ["8.8.8.0/24"]}, confirm_public=True)
        self.assertEqual(code, 200)
        self.assertIn("8.8.8.0/24", s.values()["subnets"])
        self.assertTrue(s.public_scan_active())

    def test_private_needs_no_confirm(self):
        s, _cfg, _b = self.make()
        code, _body = s.put({"subnets": ["10.2.0.0/24"]})
        self.assertEqual(code, 200)
        self.assertFalse(s.public_scan_active())

    def test_mixed_rejected_wholesale(self):
        s, _cfg, _b = self.make()
        code, body = s.put({"subnets": ["10.44.0.0/24", "9.9.9.0/24"]})
        self.assertEqual(code, 400)
        self.assertIn("9.9.9.0/24", body["errors"]["subnets"])

    def test_flag_cleared_after_removal(self):
        s, _cfg, _b = self.make()
        s.put({"subnets": ["8.8.8.0/24"]}, confirm_public=True)
        self.assertTrue(s.public_scan_active())
        s.put({"subnets": []})
        self.assertFalse(s.public_scan_active())

    def test_route_carries_confirm_flag(self):
        s, _cfg, _b = self.make()
        body = json.dumps({"values": {"subnets": ["8.8.8.0/24"]}, "confirm_public": True}).encode()
        code, _resp = s.route("PUT", "/api/settings", body, "127.0.0.1", {})
        self.assertEqual(code, 200)
        self.assertTrue(s.public_scan_active())

    def test_route_without_flag_rejected(self):
        s, _cfg, _b = self.make()
        body = json.dumps({"values": {"subnets": ["8.8.8.0/24"]}}).encode()
        code, resp = s.route("PUT", "/api/settings", body, "127.0.0.1", {})
        self.assertEqual(code, 400)
        self.assertIn(PUBLIC_MSG, resp["errors"]["subnets"])


class SanitizeTests(unittest.TestCase):
    def test_printable_only_and_collapsed(self):
        got = addrs.sanitize("SSH-2.0-dropbear\r\n\x00  x   y")
        self.assertEqual(got, "SSH-2.0-dropbear x y")

    def test_non_ascii_stripped(self):
        self.assertEqual(addrs.sanitize("caf\u00e9 \u2013 x"), "caf x")

    def test_cap(self):
        self.assertEqual(addrs.sanitize("A" * 500), "A" * 160)

    def test_none_and_empty(self):
        self.assertEqual(addrs.sanitize(None), "")
        self.assertEqual(addrs.sanitize(""), "")


class OuiTests(unittest.TestCase):
    def test_known_prefixes(self):
        # H49 item 1: the FULL IEEE table now wins - b8:27:eb is registered as
        # "Raspberry Pi Foundation" (the old subset said "Raspberry Pi").
        # 52:54:00 (QEMU) is not in the IEEE registry, so the subset answers.
        self.assertEqual(addrs.vendor_of("B8:27:EB:12:34:56"), "Raspberry Pi Foundation")
        self.assertEqual(addrs.vendor_of("52-54-00-aa-bb-cc"), "QEMU/KVM")
        self.assertEqual(addrs.vendor_of("00:0C:29:01:02:03"), "VMware")

    def test_locally_administered(self):
        self.assertEqual(addrs.vendor_of("02:11:22:33:44:55"), "locally administered")

    def test_unknown_and_garbage(self):
        self.assertEqual(addrs.vendor_of("01:02:03:AA:BB:CC"), "")
        self.assertEqual(addrs.vendor_of(""), "")
        self.assertEqual(addrs.vendor_of("nope"), "")
        self.assertEqual(addrs.vendor_of(None), "")


class ParseHttpTests(unittest.TestCase):
    RAW = ("HTTP/1.1 200 OK\r\nServer: nginx/1.24.0 (Ubuntu)\r\nX-Thing: \x01\r\n\r\n"
           "<html><head><title>  Home \n Page </title></head></html>")

    def test_fields_sanitised(self):
        got = addrs.parse_http(self.RAW)
        self.assertEqual(got["status"], "200")
        self.assertEqual(got["server"], "nginx/1.24.0 (Ubuntu)")
        self.assertEqual(got["title"], "Home Page")

    def test_no_status_no_title(self):
        self.assertEqual(addrs.parse_http("garbage"), {})

    def test_empty(self):
        self.assertEqual(addrs.parse_http(""), {})
        self.assertEqual(addrs.parse_http(None), {})


class WidePortsTests(unittest.TestCase):
    def test_extras_and_tcp_listeners(self):
        data = {"listening": [{"proto": "tcp", "port": 44444}, {"proto": "udp", "port": 44445},
                              {"proto": "tcp", "port": "bad"}]}
        wp = addrs.wide_ports(data)
        for p in (22, 80, 1900, 2376, 3000, 5353, 7860, 8000, 8001, 8006, 8081, 8082,
                  8123, 8200, 8444, 9443, 10000, 11434, 44444):
            self.assertIn(p, wp)
        self.assertNotIn(44445, wp)  # udp listener excluded

    def test_base_kept_with_no_data(self):
        self.assertIn(22, addrs.wide_ports({}))
        self.assertIn(80, addrs.wide_ports(None))


class ProfileTests(unittest.TestCase):
    NETS = [ipaddress.ip_network("10.44.0.0/24")]
    DATA = {"lan_neighbors": [{"ip": "10.44.0.7", "mac": "b8:27:eb:11:22:33", "dev": "eth0"}],
            "gateway": {"ip": "10.44.0.1", "mac": "00:11:32:00:00:01", "dev": "eth0"},
            "listening": []}

    def _hooks(self, calls):
        return {"http": lambda ip, p: calls.append(("http", p)) or {"server": "nginx"},
                "tls": lambda ip, p: calls.append(("tls", p)) or
                {"tls": True, "cn": "r.lan", "sans": ["r.lan"]},
                "rdns": lambda ip: calls.append(("rdns", ip)) or "router.lan"}

    def test_ports_banners_http_tls_rdns_mac(self):
        calls = []
        out = addrs.profile("10.44.0.7", self.DATA, self.NETS,
                            scan={"ports": [22, 80, 443], "banners": {22: "SSH-2.0-dropbear\x00"}},
                            hooks=self._hooks(calls))
        self.assertEqual(sorted(out["ports"]), ["22", "443", "80"])
        self.assertEqual(out["ports"]["22"]["banner"], "SSH-2.0-dropbear")
        self.assertEqual(out["http"]["80"], {"server": "nginx"})
        self.assertEqual(out["tls"]["443"]["cn"], "r.lan")
        self.assertEqual(out["rdns"], "router.lan")
        self.assertEqual(out["mac"], "b8:27:eb:11:22:33")
        self.assertEqual(out["vendor"], "Raspberry Pi Foundation")  # H49 item 1: full IEEE table
        self.assertIn(("http", 80), calls)
        self.assertNotIn(("http", 443), calls)  # 443 is not a plaintext-http port
        self.assertIn(("tls", 443), calls)

    def test_only_open_tls_port_touched(self):
        calls = []
        addrs.profile("10.44.0.7", self.DATA, self.NETS,
                      scan={"ports": [8444], "banners": {}}, hooks=self._hooks(calls))
        self.assertEqual([c for c in calls if c[0] == "tls"], [("tls", 8444)])
        self.assertNotIn(("http", 8444), calls)

    def test_garbage_mac_no_vendor(self):
        data = dict(self.DATA, lan_neighbors=[{"ip": "10.44.0.7", "mac": "zz", "dev": "eth0"}])
        out = addrs.profile("10.44.0.7", data, self.NETS,
                            scan={"ports": [80], "banners": {}},
                            hooks={"http": lambda ip, p: {}, "tls": lambda ip, p: {},
                                   "rdns": lambda ip: ""})
        self.assertEqual(out["mac"], "zz")
        self.assertNotIn("vendor", out)

    def test_refused_passes_through(self):
        out = addrs.profile("10.44.0.7", self.DATA, self.NETS,
                            scan={"ports": [], "banners": {}, "refused": "outside allowed subnets"})
        self.assertEqual(out, {"refused": "outside allowed subnets"})

    def test_default_scan_uses_wide_port_list(self):
        seen = {}
        real = netscan.scan_host

        def fake(ip, nets, workers=12, port_list=None):
            seen["port_list"] = port_list
            return {"ports": [22], "banners": {}}

        netscan.scan_host = fake
        try:
            out = addrs.profile("10.44.0.7", self.DATA, self.NETS, hooks={"rdns": lambda ip: ""})
        finally:
            netscan.scan_host = real
        self.assertIn(11434, seen["port_list"])
        self.assertIn("22", out["ports"])


class WorldAddressTests(unittest.TestCase):
    def setUp(self):
        self.t = [1000.0]
        self.w = world.World(None, clock=lambda: self.t[0])

    def test_seen_records_all_sources_with_times(self):
        rec = self.w.address_seen("10.44.0.7", "default gateway")
        self.assertEqual(rec["first_seen"], 1000.0)
        self.t[0] = 1060.0
        rec = self.w.address_seen("10.44.0.7", "ARP table (b8:27:eb:11:22:33)")
        self.assertEqual(rec["first_seen"], 1000.0)
        self.assertEqual(rec["last_seen"], 1060.0)
        self.assertEqual(sorted(rec["sources"]),
                         ["ARP table (b8:27:eb:11:22:33)", "default gateway"])

    def test_seen_bumps_seq_for_deltas(self):
        before = self.w.snapshot()["seq"]
        self.w.address_seen("10.44.0.7", "sweep")
        self.assertGreater(self.w.snapshot()["seq"], before)

    def test_profiled_merges_port_union_and_times(self):
        self.w.address_seen("10.44.0.7", "sweep")
        self.w.address_profiled("10.44.0.7", {"ports": {"22": {"open": True, "banner": "SSH-2.0-x"}},
                                             "rdns": "x.lan"})
        self.t[0] = 2000.0
        rec = self.w.address_profiled("10.44.0.7", {"ports": {"80": {"open": True}}})
        self.assertEqual(set(rec["ports"]), {"22", "80"})
        self.assertEqual(rec["ports"]["22"]["banner"], "SSH-2.0-x")
        self.assertEqual(rec["ports"]["22"]["first_seen"], 1000.0)
        self.assertEqual(rec["ports"]["22"]["last_seen"], 1000.0)
        self.assertEqual(rec["ports"]["80"]["first_seen"], 2000.0)
        self.assertEqual(rec["ports"]["80"]["last_seen"], 2000.0)
        self.assertEqual(rec["rdns"], "x.lan")
        self.assertEqual(rec["profile_runs"], 2)
        self.assertEqual(rec["profiled_at"], 2000.0)
        self.assertEqual(rec["profile_sources"], rec["sources"])

    def test_addresses_ride_snapshot_and_delta(self):
        old = self.w.snapshot()
        self.w.address_seen("10.44.0.7", "sweep")
        cur = self.w.snapshot()
        self.assertIn("10.44.0.7", cur["addresses"])
        d = world.diff_snapshots(old, cur)
        self.assertIn("10.44.0.7", d["set"].get("addresses", {}))


class NetFingerprintTests(unittest.TestCase):
    def test_fingerprint_parts(self):
        fp = addrs.net_fingerprint({"lans": ["10.44.0.0/24", "192.168.1.0/24"],
                                    "gateway": {"ip": "10.44.0.1", "mac": "B8:27:EB:11:22:33"},
                                    "lan_neighbors": [{"ip": "10.44.0.7", "mac": "aa:bb:cc:dd:ee:ff"},
                                                      {"ip": "10.44.0.7", "mac": "AA:BB:CC:DD:EE:FF"}]})
        self.assertEqual(fp["cids"], ["10.44.0.0/24", "192.168.1.0/24"])
        self.assertEqual(fp["gw_mac"], "b8:27:eb:11:22:33")
        self.assertEqual(fp["macs"], ["aa:bb:cc:dd:ee:ff"])  # deduped, lowercased

    def test_same_network_rules(self):
        a = {"cids": ["10.44.0.0/24"], "gw_mac": "aa", "macs": ["m1"]}
        self.assertTrue(addrs.same_network(
            a, {"cids": ["10.44.0.0/24"], "gw_mac": "aa", "macs": []}))       # shared cidr + gw mac
        self.assertTrue(addrs.same_network(
            a, {"cids": ["10.44.0.0/24"], "gw_mac": "", "macs": ["m1", "m9"]}))  # arp overlap
        self.assertFalse(addrs.same_network(
            a, {"cids": ["192.168.5.0/24"], "gw_mac": "aa", "macs": ["m1", "m2"]}))  # no shared cidr
        self.assertFalse(addrs.same_network(
            a, {"cids": ["10.44.0.0/24"], "gw_mac": "zz", "macs": []}))       # neither gate
        self.assertFalse(addrs.same_network({}, a))
        self.assertFalse(addrs.same_network(a, {}))

    def test_net_key_stable_and_empty(self):
        k1 = addrs.net_key({"cids": ["10.44.0.0/24"], "gw_mac": "aa", "macs": ["m1"]})
        k2 = addrs.net_key({"cids": ["10.44.0.0/24"], "gw_mac": "aa", "macs": ["grown"]})
        self.assertEqual(k1, k2)  # ARP growth must not change the key
        self.assertTrue(k1)
        self.assertEqual(addrs.net_key({}), "")
        self.assertEqual(addrs.net_key({"cids": [], "gw_mac": ""}), "")


class AllyMergeWorldTests(unittest.TestCase):
    def setUp(self):
        self.t = [1000.0]
        self.w = world.World(None, clock=lambda: self.t[0])

    def test_merge_unions_sources_ports_and_times(self):
        self.w.address_seen("10.44.0.7", "sweep")
        self.w.address_profiled("10.44.0.7", {"ports": {"22": {"open": True, "banner": "SSH-mine"}}})
        self.t[0] = 1500.0
        out = self.w.address_ally_merge("10.44.0.7", "Lumen", {
            "first_seen": 900.0, "last_seen": 1500.0,
            "ports": {"22": {"open": True, "banner": "SSH-theirs", "last_seen": 1400.0},
                      "443": {"open": True, "last_seen": 1450.0}}})
        self.assertEqual(out["first_seen"], 900.0)   # earliest sighting wins
        self.assertEqual(out["last_seen"], 1500.0)
        self.assertIn("ally:Lumen", out["sources"])
        self.assertIn("sweep", out["sources"])
        self.assertEqual(out["ports"]["22"]["banner"], "SSH-mine")  # first banner kept
        self.assertEqual(out["ports"]["22"]["last_seen"], 1400.0)
        self.assertEqual(out["ports"]["443"]["first_seen"], 1450.0)
        self.assertEqual(out["ports"]["443"]["last_seen"], 1450.0)

    def test_merge_bumps_seq_for_deltas(self):
        before = self.w.snapshot()["seq"]
        self.w.address_ally_merge("10.44.0.7", "Lumen", {"last_seen": 1000.0})
        self.assertGreater(self.w.snapshot()["seq"], before)

    def test_foreign_record_keyed_by_fingerprint_and_ip(self):
        out = self.w.address_foreign("10.44.0.7", "deadbeef01", "Lumen",
                                     {"last_seen": 1200.0, "ports": {"80": {"open": True}}})
        self.assertEqual(out["ip"], "10.9.0.7".replace("10.9.0.7", "10.44.0.7"))
        self.assertEqual(out["net_fp"], "deadbeef01")
        amap = self.w.s["data"]["addresses"]
        self.assertIs(amap["deadbeef01|10.44.0.7"], out)
        self.w.address_seen("10.44.0.7", "sweep")  # my own record stays separate
        self.assertEqual(self.w.s["data"]["addresses"]["10.44.0.7"]["sources"], {"sweep": 1000.0})


class PeersMergeAddressTests(unittest.TestCase):
    def setUp(self):
        self.t = [1000.0]
        self.w = world.World(None, recipe_count={"network": 1}, clock=lambda: self.t[0])
        self.w.s["data"]["lans"] = ["10.44.0.0/24"]
        self.w.s["data"]["gateway"] = {"ip": "10.44.0.1", "mac": "aa:aa:aa:aa:aa:aa"}
        self.pe = peers.Peers(self.w, {"peers": {"name": "Test", "port": 0}},
                              opener=None, clock=lambda: self.t[0])
        self.p = {"id": "p1", "name": "Lumen"}

    def _share(self, addresses, fp):
        return {"addresses": addresses, "netfp": fp}

    def test_same_lan_merges(self):
        n = self.pe.merge_addresses(self.p, self._share(
            {"10.44.0.7": {"last_seen": 900.0, "ports": {"22": {"open": True, "banner": "x"}}}},
            {"cids": ["10.44.0.0/24"], "gw_mac": "aa:aa:aa:aa:aa:aa", "macs": []}))
        self.assertEqual(n, 1)
        rec = self.w.s["data"]["addresses"]["10.44.0.7"]
        self.assertIn("ally:Lumen", rec["sources"])
        self.assertEqual(rec["ports"]["22"]["banner"], "x")

    def test_different_lan_files_foreign_not_merged(self):
        n = self.pe.merge_addresses(self.p, self._share(
            {"10.44.0.7": {"last_seen": 900.0}},
            {"cids": ["192.168.9.0/24"], "gw_mac": "bb", "macs": []}))
        self.assertEqual(n, 0)
        self.assertNotIn("10.44.0.7", self.w.s["data"]["addresses"])
        self.assertTrue(any(k.endswith("|10.44.0.7") for k in self.w.s["data"]["addresses"]))

    def test_public_ip_never_merges_by_ip_alone(self):
        n = self.pe.merge_addresses(self.p, self._share(
            {"8.8.8.8": {"last_seen": 900.0}},
            {"cids": ["10.44.0.0/24"], "gw_mac": "aa:aa:aa:aa:aa:aa", "macs": []}))
        self.assertEqual(n, 0)
        self.assertNotIn("8.8.8.8", self.w.s["data"]["addresses"])
        self.assertTrue(any(k.endswith("|8.8.8.8") for k in self.w.s["data"]["addresses"]))

    def test_garbage_addresses_skipped(self):
        n = self.pe.merge_addresses(self.p, self._share(
            {"not-an-ip": {"last_seen": 1.0}, "10.44.0.7": "nope"},
            {"cids": ["10.44.0.0/24"], "gw_mac": "aa:aa:aa:aa:aa:aa", "macs": []}))
        self.assertEqual(n, 0)
        self.assertEqual(self.w.s["data"].get("addresses") or {}, {})

    def test_share_payload_carries_addresses_and_fingerprint(self):
        self.w.s["data"]["addresses"] = {"10.44.0.7": {"last_seen": 1.0}}
        sh = self.pe.my_share()
        self.assertEqual(sh["addresses"]["10.44.0.7"]["last_seen"], 1.0)
        self.assertEqual(sh["netfp"]["cids"], ["10.44.0.0/24"])
        self.assertEqual(sh["netfp"]["gw_mac"], "aa:aa:aa:aa:aa:aa")


class BannerCveTests(unittest.TestCase):
    """H43 item 5: banner product/version -> CVE candidates on the address record."""

    def test_parse_banner_known_products(self):
        cases = [
            ("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu0.13", "openssh", "9.6p1", "openssh-server"),
            ("SSH-2.0-dropbear_2020.81", "dropbear", "2020.81", "dropbear"),
            ("nginx/1.18.0 (Ubuntu)", "nginx", "1.18.0", "nginx"),
            ("Apache/2.4.52 (Debian)", "apache2", "2.4.52", "apache2"),
            ("lighttpd/1.4.55", "lighttpd", "1.4.55", "lighttpd"),
            ("220 (vsFTPd 3.0.5)", "vsftpd", "3.0.5", "vsftpd"),
            ("ProFTPD 1.3.7a server ready", "proftpd", "1.3.7a", "proftpd"),
        ]
        for text, prod, ver, pkg in cases:
            self.assertEqual(research.parse_banner(text),
                             [{"product": prod, "version": ver, "package": pkg}], text)

    def test_parse_banner_generic_fallback(self):
        self.assertEqual(research.parse_banner("MiniDLNA/1.78"),
                         [{"product": "minidlna", "version": "1.78", "package": ""}])

    def test_parse_banner_no_version_no_match(self):
        self.assertEqual(research.parse_banner("nginx"), [])
        self.assertEqual(research.parse_banner("garbage"), [])
        self.assertEqual(research.parse_banner(None), [])
        self.assertEqual(research.parse_banner(""), [])

    def test_banner_candidates_scans_ports_and_http(self):
        rec = {"ports": {"22": {"banner": "SSH-2.0-OpenSSH_9.6p1"},
                         "80": {"banner": "Apache/2.4.52"}},
               "http": {"80": {"server": "nginx/1.18.0"}}}
        cands = research.banner_candidates(rec)
        self.assertEqual([(c["product"], c["version"], c["port"], c["via"]) for c in cands],
                         [("openssh", "9.6p1", "22", "banner"),
                          ("apache2", "2.4.52", "80", "banner"),
                          ("nginx", "1.18.0", "80", "http")])
        self.assertTrue(all(c["status"] == "version seen, not checked" for c in cands))

    def test_banner_candidates_dedupe_and_cap(self):
        rec = {"ports": {"22": {"banner": "SSH-2.0-OpenSSH_9.6p1"},
                         "2222": {"banner": "SSH-2.0-OpenSSH_9.6p1"}}}
        self.assertEqual(len(research.banner_candidates(rec)), 1)
        many = {"ports": {str(2000 + i): {"banner": "srv%d/1.0" % i} for i in range(10)}}
        self.assertEqual(len(research.banner_candidates(many)), research.CVE_CAP)

    def test_banner_candidates_garbage_and_empty(self):
        self.assertEqual(research.banner_candidates({}), [])
        self.assertEqual(research.banner_candidates(None), [])
        self.assertEqual(research.banner_candidates({"ports": {"22": "junk"}}), [])
        self.assertEqual(research.banner_candidates({"ports": {"22": {"banner": "nginx"}}}), [])

    def test_world_profiled_attaches_cve(self):
        w = world.World(None, clock=lambda: 1000.0)
        rec = w.address_profiled("10.44.0.7", {"ports": {"22": {"open": True, "banner": "SSH-2.0-OpenSSH_9.6p1"}}})
        self.assertEqual(rec["cve"][0]["product"], "openssh")
        self.assertEqual(rec["cve"][0]["status"], "version seen, not checked")
        rec2 = w.address_profiled("10.44.0.8", {"ports": {"22": {"open": True}}})
        self.assertNotIn("cve", rec2)

    def test_world_ally_merge_attaches_cve(self):
        w = world.World(None, clock=lambda: 1000.0)
        rec = w.address_ally_merge("10.44.0.7", "Lumen",
                                   {"ports": {"80": {"banner": "nginx/1.18.0", "last_seen": 900.0}},
                                    "last_seen": 900.0})
        self.assertEqual(rec["cve"][0]["product"], "nginx")


class BackfillTests(unittest.TestCase):
    """H43 3b: pre-profile worlds get data["addresses"] seeded from data["neighbors"] -
    pure data work, no network I/O, idempotent."""

    NB = {"10.44.0.7": {"host_id": "h10-44-0-7", "label": "nas", "why": "sweep",
                       "scanned": True, "ports": [22, 443],
                       "banners": {"22": "SSH-2.0-OpenSSH_9.6p1", "443": "nginx/1.18.0"}}}

    def _state(self, **extra):
        data = {"neighbors": dict(self.NB)}
        data.update(extra)
        return {"version": 1, "seq": 3, "data": data}

    def test_seeds_ports_banners_and_why_source(self):
        st = self._state()
        self.assertEqual(world.backfill_addresses(st, 1000.0), 1)
        rec = st["data"]["addresses"]["10.44.0.7"]
        self.assertEqual(rec["first_seen"], 1000.0)
        self.assertEqual(rec["last_seen"], 1000.0)
        self.assertEqual(rec["sources"], {"sweep": 1000.0})
        self.assertTrue(rec["ports"]["22"]["open"])
        self.assertEqual(rec["ports"]["22"]["banner"], "SSH-2.0-OpenSSH_9.6p1")
        self.assertEqual(rec["ports"]["443"]["banner"], "nginx/1.18.0")

    def test_banners_sanitised_and_capped(self):
        st = {"version": 1, "data": {"neighbors": {
            "10.44.0.9": {"why": "arp", "ports": [80], "banners": {80: "nginx/1.18\t\x00" + "A" * 300}}}}}
        world.backfill_addresses(st, 1.0)
        b = st["data"]["addresses"]["10.44.0.9"]["ports"]["80"]["banner"]
        self.assertNotIn("\t", b)
        self.assertNotIn("\x00", b)
        self.assertLessEqual(len(b), addrs.BANNER_CAP)

    def test_mac_and_vendor_from_lan_neighbors(self):
        st = self._state(lan_neighbors=[{"ip": "10.44.0.7", "mac": "b8:27:eb:11:22:33", "dev": "eth0"}])
        world.backfill_addresses(st, 1000.0)
        rec = st["data"]["addresses"]["10.44.0.7"]
        self.assertEqual(rec["mac"], "b8:27:eb:11:22:33")
        self.assertEqual(rec["vendor"], "Raspberry Pi Foundation")  # H49 item 1: full IEEE table

    def test_idempotent_and_existing_records_untouched(self):
        st = self._state()
        world.backfill_addresses(st, 1000.0)
        st["data"]["addresses"]["10.44.0.7"]["last_seen"] = 5000.0
        self.assertEqual(world.backfill_addresses(st, 2000.0), 0)
        self.assertEqual(st["data"]["addresses"]["10.44.0.7"]["last_seen"], 5000.0)
        self.assertEqual(len(st["data"]["addresses"]), 1)

    def test_no_neighbors_no_addresses_key(self):
        st = {"version": 1, "data": {}}
        self.assertEqual(world.backfill_addresses(st, 1.0), 0)
        self.assertNotIn("addresses", st["data"])

    def test_world_load_seeds_addresses(self):
        import json
        import os
        import tempfile
        fd, path = tempfile.mkstemp(suffix=".json")
        try:
            with os.fdopen(fd, "w") as f:
                json.dump(self._state(), f)
            w = world.World(path, clock=lambda: 4242.0)
            rec = w.s["data"]["addresses"]["10.44.0.7"]
            self.assertEqual(rec["sources"], {"sweep": 4242.0})
            self.assertEqual(rec["ports"]["22"]["banner"], "SSH-2.0-OpenSSH_9.6p1")
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()