"""Two in-process games talking through a fake network (no sockets)."""
import io
import json
import os
import sys
import unittest
from urllib.parse import urlparse

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from escapish import checks, peers, recipes, world  # noqa: E402


def R(out):
    return {"argv": [], "ok": True, "rc": 0, "out": out, "ms": 1, "error": None}


class Net:
    """Routes urllib requests to the right Peers.handle() by host:port."""

    def __init__(self):
        self.nodes = {}  # "ip:port" -> (Peers, ip)
        self.tamper = None

    def opener_for(self, src_ip):
        def op(req):
            u = urlparse(req.full_url)
            node, _ = self.nodes["%s:%d" % (u.hostname, u.port)]
            body = req.data or b""
            if self.tamper:
                body = self.tamper(u.path, body)
            code, obj = node.handle(req.get_method(), u.path, body, src_ip)
            if code >= 400:
                import urllib.error
                raise urllib.error.HTTPError(req.full_url, code, json.dumps(obj), {}, io.BytesIO(json.dumps(obj).encode()))
            return io.BytesIO(json.dumps(obj).encode())
        return op


def make_game(net, name, ip, port=8098):
    w = world.World(None, recipe_count={"network": 1})
    w.s["data"]["lans"] = ["10.44.0.0/24"]
    w.s["data"]["ifaces"] = [{"name": "eth0", "addrs": [ip + "/24"]}]
    listen = recipes.parse_listen([R("LISTEN 0 1 0.0.0.0:22 0.0.0.0:*\nLISTEN 0 1 0.0.0.0:5432 0.0.0.0:*"), R("")])
    w.apply("listen", listen, None, "network")
    p = peers.Peers(w, {"peers": {"name": name, "port": port}}, opener=net.opener_for(ip))
    net.nodes["%s:%d" % (ip, port)] = (p, ip)
    return w, p


class CryptoTests(unittest.TestCase):
    def test_seal_roundtrip_tamper_replay_stale(self):
        keys = peers.derive(12345678901234567890, "aaa", "bbb", "00" * 16, "11" * 16)
        env = peers.seal(keys, "aaa", "POST", "/peer/share", {"x": [1, 2, "three"]}, now=1000)
        cache = peers.ReplayCache()
        self.assertEqual(peers.unseal(keys, "POST", "/peer/share", env, cache, now=1001), ({"x": [1, 2, "three"]}, None))
        self.assertEqual(peers.unseal(keys, "POST", "/peer/share", env, cache, now=1002)[1], "replay")
        self.assertEqual(peers.unseal(keys, "POST", "/peer/report", env, None, now=1001)[1], "bad tag")
        bad = dict(env, ct=env["ct"][:-4] + ("AAAA" if not env["ct"].endswith("AAAA") else "BBBB"))
        self.assertEqual(peers.unseal(keys, "POST", "/peer/share", bad, None, now=1001)[1], "bad tag")
        self.assertEqual(peers.unseal(keys, "POST", "/peer/share", env, None, now=1000 + 500)[1], "stale timestamp")

    def test_derive_symmetric_and_code_format(self):
        a, A = peers.dh_keypair()
        b, B = peers.dh_keypair()
        k1 = peers.derive(pow(B, a, peers.P), "id1", "id2", "aa" * 16, "bb" * 16)
        k2 = peers.derive(pow(A, b, peers.P), "id2", "id1", "bb" * 16, "aa" * 16)
        self.assertEqual(k1, k2)
        self.assertRegex(k1["code"], r"^\d{3} \d{3}$")
        self.assertFalse(peers.dh_valid(1) or peers.dh_valid(peers.P - 1))


class PairingTests(unittest.TestCase):
    def setUp(self):
        self.net = Net()
        self.wa, self.a = make_game(self.net, "alpha", "10.44.0.20")
        self.wb, self.b = make_game(self.net, "bravo", "10.44.0.42")
        self.a.hello("10.44.0.42", 8098)

    def pair(self):
        self.assertEqual(self.a.pair(self.b.id)[0], 200)
        pa, pb = self.wa.s["peers"][self.b.id], self.wb.s["peers"][self.a.id]
        self.assertEqual((pa["state"], pb["state"]), ("outgoing", "incoming"))
        self.assertEqual(pa["code"], pb["code"])
        self.assertEqual(self.a.approve(self.b.id)[0], 200)
        self.assertNotEqual(pa["state"], "paired")  # one side alone isn't enough
        self.assertEqual(self.b.approve(self.a.id)[0], 200)
        self.assertEqual((pa["state"], pb["state"]), ("paired", "paired"))

    def test_discovery_and_pairing(self):
        self.assertEqual(self.wa.s["peers"][self.b.id]["state"], "seen")
        self.pair()

    def test_restarted_peer_replaces_stale_entry(self):
        self.a._upsert_seen("newid123", "bravo", "10.44.0.42", 8098)
        self.assertNotIn(self.b.id, self.wa.s["peers"])
        self.assertIn("newid123", self.wa.s["peers"])

    def test_reset_paired_peer_clears_old_pairing(self):
        # Peer's world wiped -> new id at the same address:port. The old paired
        # entry must go, or the new game can never be paired.
        self.pair()
        old = self.b.id
        self.wa.s["ally_shares"][old] = {"x": 1}
        self.a._upsert_seen("resetid12", "bravo", "10.44.0.42", 8098)
        self.assertNotIn(old, self.wa.s["peers"])
        self.assertNotIn(old, self.wa.s["ally_shares"])
        self.assertEqual(self.wa.s["peers"]["resetid12"]["state"], "seen")

    def test_seeds_are_live(self):
        # peers.seeds is apply="live" and reconfigure() re-reads it, so changing
        # the seed list takes effect without a server restart.
        self.a.reconfigure({"peers": {"seeds": ["10.9.9.9:8098"]}})
        self.assertEqual(self.a.c["seeds"], ["10.9.9.9:8098"])
        self.a.reconfigure({"peers": {"seeds": ["10.9.9.9:8098", "10.8.8.8:9000"]}})
        self.assertEqual(self.a.c["seeds"], ["10.9.9.9:8098", "10.8.8.8:9000"])
        self.a.reconfigure({"peers": {"seeds": []}})
        self.assertEqual(self.a.c["seeds"], [])

    def test_nothing_shared_before_pairing(self):
        code, _ = self.b.handle("POST", "/peer/share", json.dumps({"from": self.a.id}).encode(), "10.44.0.20")
        self.assertEqual(code, 403)

    def test_outside_jail_refused(self):
        code, _ = self.b.handle("GET", "/peer/hello", b"", "192.168.99.5")
        self.assertEqual(code, 403)

    def test_mitm_gets_different_code(self):
        # Mallory relays start messages but swaps in her own key: codes differ, humans notice.
        m_a, m_A = peers.dh_keypair()
        orig = self.b._in_pair_start

        def swap(d, ip):
            code, r = orig(dict(d, pub=m_A), ip)
            return code, dict(r, pub=m_A)

        self.b._in_pair_start = swap
        self.a.pair(self.b.id)
        self.assertNotEqual(self.wa.s["peers"][self.b.id]["code"], self.wb.s["peers"][self.a.id]["code"])

    def test_share_allied_city_and_neighbors(self):
        self.wb.ensure_neighbor("10.44.0.77", "printer", "ARP table")
        self.pair()
        self.assertTrue(self.a.sync(self.wa.s["peers"][self.b.id]))
        snap = self.wa.snapshot()
        ally = [d for d in snap["districts"] if d.get("ally") == self.b.id]
        self.assertTrue(ally and all(d["id"].startswith("ally:") for d in ally))
        self.assertTrue(any(l["kind"] == "ally" for l in snap["links"]))
        self.assertTrue(any(c.get("ally") == "bravo" for c in snap["chests"]))
        self.assertIn("10.44.0.77", self.wa.s["data"]["neighbors"])  # shared survey
        ac = next(c for c in snap["chests"] if c.get("ally"))
        self.assertEqual(self.wa.chest_action(ac["id"], "fix")[0], 409)  # ally chests are read-only here
        self.assertIsNotNone(self.wa.find_chest(ac["id"]))

    def test_outside_in_report_and_visit(self):
        self.pair()
        p = self.wa.s["peers"][self.b.id]
        self.a.send_visit(p, {"id": "agent-02", "name": "NOODLE", "persona": "noodle"}, 30)
        self.assertTrue(any(a.get("guest") for a in self.wb.snapshot()["agents"]))
        self.a.send_report(p, [{"port": 5432, "proto": "tcp", "reachable": True},
                               {"port": 22, "proto": "tcp", "reachable": False}])
        keys = {c["key"]: c for c in self.wb.s["chests"].values()}
        self.assertEqual(keys["lan-confirmed:" + self.a.id]["severity"], "medium")  # postgres answered
        self.assertIn("lan-blocked:" + self.a.id, keys)

    def test_tampered_traffic_rejected(self):
        self.pair()
        self.net.tamper = lambda path, body: body.replace(b'"ct": "', b'"ct": "AA') if path == "/peer/share" else body
        self.assertFalse(self.a.sync(self.wa.s["peers"][self.b.id]))

    def test_unpair_wipes_keys_and_city(self):
        self.pair()
        self.a.sync(self.wa.s["peers"][self.b.id])
        self.a.reject(self.b.id)
        self.assertIsNone(self.wa.s["peers"][self.b.id]["keys"])
        self.assertFalse([d for d in self.wa.snapshot()["districts"] if d.get("ally")])

    def test_sweep_split(self):
        self.pair()
        self.a.sync(self.wa.s["peers"][self.b.id])
        mine, n = self.a.sweep_share("10.44.0.0/24")
        self.assertEqual(n, 2)
        theirs, _ = self.b.sweep_share("10.44.0.0/24") if self.b.sync(self.wb.s["peers"][self.a.id]) else (None, 0)
        self.assertNotEqual(mine, theirs)


if __name__ == "__main__":
    unittest.main()


class ColdBeaconScope(unittest.TestCase):
    """Review of H21 (2026-12-02): cross-subnet beacons are for routed LANs, not the internet."""

    def test_private_ip(self):
        from escapish.peers import _private_ip
        for ip in ("192.168.77.9", "10.44.0.20", "172.16.3.4", "100.64.1.2", "169.254.1.1", "fd00::1"):
            self.assertTrue(_private_ip(ip), ip)
        for ip in ("8.8.8.8", "1.1.1.1", "0.0.0.0", "224.0.0.1", "not-an-ip", "2001:4860::8888"):
            self.assertFalse(_private_ip(ip), ip)
