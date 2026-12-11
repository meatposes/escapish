"""H49 item 2: device guess + the NetBIOS node-status clue.

identify() table, the RFC 1002 NetBIOS encode/decode/build/parse, the jail
refusal, profile() wiring the guess + netbios, and the agent host-label. NO
network anywhere: the NetBIOS query is only exercised on its jail-refusal path
(it returns before opening a socket); everything else is pure or hook-injected.
Documentation addresses (192.0.2.x / 198.51.100.x) and locally-administered
documentation MACs only - this code is public.
"""
import ipaddress
import os
import struct
import sys
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from escapish import addrs, agents, netscan, world  # noqa: E402

JAIL = [ipaddress.ip_network("192.0.2.0/24")]     # TEST-NET-1
OUTSIDE = "198.51.100.7"                            # TEST-NET-2, not in JAIL
IP = "192.0.2.7"


class IdentifyTests(unittest.TestCase):
    def test_empty_rec_no_guess(self):
        # never guess from nothing
        self.assertEqual(addrs.identify({}), {"guess": "", "confidence": "", "clues": []})
        self.assertEqual(addrs.identify(None), {"guess": "", "confidence": "", "clues": []})

    def test_no_rule_hit_no_guess(self):
        # port 80 alone matches nothing in the table
        out = addrs.identify({"ports": {"80": {"open": True}}})
        self.assertEqual(out["guess"], "")

    def test_vendor_class(self):
        out = addrs.identify({"vendor": "APC"})
        self.assertEqual(out["guess"], "UPS / PDU")
        self.assertEqual(out["confidence"], "medium")  # weight 3
        self.assertTrue(any("vendor" in c for c in out["clues"]))

    def test_port_signature(self):
        out = addrs.identify({"ports": {"9100": {"open": True}}})
        self.assertEqual(out["guess"], "printer")

    def test_port_combo_beats_single(self):
        out = addrs.identify({"ports": {"445": {"open": True}, "139": {"open": True}}})
        self.assertEqual(out["guess"], "file server (SMB)")  # combo w3 > singles w1

    def test_high_confidence_agreement(self):
        rec = {"ports": {"8006": {"open": True}}, "rdns": "proxmox.lan",
               "http": {"8006": {"title": "Proxmox VE login"}}}
        out = addrs.identify(rec)
        self.assertEqual(out["guess"], "Proxmox VE")
        self.assertEqual(out["confidence"], "high")  # 3+3+3 = 9

    def test_netbios_name_clue(self):
        out = addrs.identify({"netbios": {"names": ["PRINTSRV", "WORKGROUP"]}})
        self.assertEqual(out["guess"], "printer")
        self.assertEqual(out["confidence"], "low")  # weight 1

    def test_tls_cn_clue(self):
        out = addrs.identify({"tls": {"8123": {"cn": "home assistant"}}})
        self.assertEqual(out["guess"], "Home Assistant")


class NetbiosWireTests(unittest.TestCase):
    def test_encode_matches_rfc_example(self):
        # RFC 1002's own worked example: "FRED" + 12 spaces -> EGFCEFEE + CA*12
        self.assertEqual(netscan.nb_encode_name("FRED"), b"EGFCEFEE" + b"CA" * 12)

    def test_encode_decode_roundtrip(self):
        for nm in ("PRINTSRV", "WORKGROUP", "A", "NAS-01", "X"):
            self.assertEqual(netscan.nb_decode_name(netscan.nb_encode_name(nm)), nm)

    def test_build_request_structure(self):
        req = netscan.build_nbstat_request(trn_id=0x1234)
        self.assertEqual(len(req), 12 + 33 + 4)  # header + qname(32+null) + type/class
        trn, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", req[:12])
        self.assertEqual(trn, 0x1234)
        self.assertEqual(flags, 0)          # unicast query: B broadcast bit = 0
        self.assertEqual(qd, 1)             # QDCOUNT
        self.assertEqual((an, ns, ar), (0, 0, 0))
        qtype, qclass = struct.unpack("!HH", req[-4:])
        self.assertEqual(qtype, netscan.NBSTAT_QTYPE)   # 0x0021 NBSTAT
        self.assertEqual(qclass, netscan.NBSTAT_QCLASS)  # 0x0001 IN

    def test_parse_finds_names(self):
        dg = b"\x00" * 12 + netscan.nb_encode_name("PRINTSRV") + b"\x00\x20" + b"\x00" * 8
        self.assertIn("PRINTSRV", netscan.parse_nbstat(dg)["names"])

    def test_parse_junk_is_empty(self):
        self.assertEqual(netscan.parse_nbstat(b"\x00" * 40)["names"], [])
        self.assertEqual(netscan.parse_nbstat(b"")["names"], [])
        self.assertEqual(netscan.parse_nbstat(None)["names"], [])

    def test_parse_drops_blank_name(self):
        # the echo of a blank query is all spaces -> decodes to "" -> dropped
        dg = b"\x00" * 12 + netscan.nb_encode_name("")
        self.assertEqual(netscan.parse_nbstat(dg)["names"], [])

    def test_query_refused_outside_jail(self):
        # returns before any socket: no network, no packet
        self.assertEqual(netscan.nbstat_query(OUTSIDE, JAIL),
                         {"refused": "outside allowed subnets"})


class ProfileDeviceTests(unittest.TestCase):
    DATA = {"lan_neighbors": [], "gateway": {}, "listening": []}

    def test_netbios_hook_stores_names_and_device(self):
        out = addrs.profile(IP, self.DATA, JAIL, scan={"ports": [9100], "banners": {}},
                            hooks={"rdns": lambda ip: "",
                                   "netbios": lambda ip: {"names": ["PRINTSRV", "WORKGROUP"]}})
        self.assertEqual(out["netbios"], {"names": ["PRINTSRV", "WORKGROUP"]})
        self.assertEqual(out["device"]["guess"], "printer")  # 9100 (3) + netbios print (1)

    def test_no_netbios_hook_means_no_netbios_key(self):
        out = addrs.profile(IP, self.DATA, JAIL, scan={"ports": [9100], "banners": {}},
                            hooks={"rdns": lambda ip: ""})
        self.assertNotIn("netbios", out)
        self.assertEqual(out["device"]["guess"], "printer")  # port clue still works

    def test_refused_path_has_no_device(self):
        out = addrs.profile(IP, self.DATA, JAIL,
                            scan={"ports": [], "banners": {}, "refused": "outside allowed subnets"})
        self.assertEqual(out, {"refused": "outside allowed subnets"})

    def test_device_stored_only_when_guessed(self):
        # nothing matches the table -> no "device" key at all
        out = addrs.profile(IP, self.DATA, JAIL, scan={"ports": [80], "banners": {}},
                            hooks={"rdns": lambda ip: "", "http": lambda ip, p: {},
                                   "tls": lambda ip, p: {},
                                   "netbios": lambda ip: {"names": []}})
        self.assertNotIn("device", out)


class LabelDeviceTests(unittest.TestCase):
    """agents.Agent._label_device only touches self.w, so an unbound call with
    a stub is a faithful unit test (no thread, no network)."""

    def _world(self, label):
        w = world.World(None, clock=lambda: 1000.0)
        assert isinstance(w.s, dict)  # World(None) always builds fresh_state
        w.s["data"]["neighbors"] = {IP: {"label": label, "host_id": "h1"}}
        w.s["hosts"] = {"h1": {"label": label}}
        w.s["districts"] = {"h1:neighbor": {"label": label}}
        stub = types.SimpleNamespace(w=w)
        return w, stub

    def _call(self, stub, rec):
        agents.Agent._label_device(stub, IP, {"host_id": "h1"}, "h1:neighbor", rec)

    def test_guess_replaces_bare_ip_label(self):
        w, stub = self._world(IP)  # no rDNS name yet -> the guess becomes the label
        self._call(stub, {"device": {"guess": "printer", "confidence": "medium", "clues": []}})
        self.assertEqual(w.s["data"]["neighbors"][IP]["label"], "printer")
        self.assertEqual(w.s["hosts"]["h1"]["label"], "printer")
        self.assertEqual(w.s["districts"]["h1:neighbor"]["label"], "PRINTER " + IP)

    def test_real_name_is_not_overwritten(self):
        w, stub = self._world("router.lan")  # a real rDNS name wins
        self._call(stub, {"device": {"guess": "printer", "confidence": "medium", "clues": []}})
        self.assertEqual(w.s["data"]["neighbors"][IP]["label"], "router.lan")

    def test_no_guess_is_noop(self):
        w, stub = self._world(IP)
        self._call(stub, {"device": {"guess": "", "confidence": "", "clues": []}})
        self.assertEqual(w.s["data"]["neighbors"][IP]["label"], IP)
        self._call(stub, {})  # no device at all
        self.assertEqual(w.s["data"]["neighbors"][IP]["label"], IP)


if __name__ == "__main__":
    unittest.main()

class GeneralComputer(unittest.TestCase):
    """Claude review on a real LAN: a desktop with SSH + CUPS + an exporter is not a printer."""

    def test_desktop_with_print_and_exporter_ports_is_a_computer(self):
        rec = {"vendor": "Example Boards Inc", "ports": {str(p): {"open": True} for p in (22, 139, 445, 631, 9100)}}
        g = addrs.identify(rec)
        self.assertTrue(g["guess"].startswith("server / PC"), g)
        self.assertNotIn("printer", g["guess"])

    def test_bare_jetdirect_box_is_still_a_printer(self):
        g = addrs.identify({"ports": {"9100": {"open": True}, "80": {"open": True}}})
        self.assertEqual(g["guess"], "printer")

    def test_server_names_its_main_service(self):
        rec = {"ports": {str(p): {"open": True} for p in (22, 80, 443, 8123, 9000)}}
        self.assertEqual(addrs.identify(rec)["guess"], "server / PC - Home Assistant")
