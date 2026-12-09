"""H21: "add a game by address" must make it pairable from that side alone.

Two REAL Peers instances on 127.0.0.1 (real UDP + TCP sockets, short
intervals). Beacons are broadcast to each game's OWN peer port, so a game
on a "different subnet" (a port we never broadcast to) never hears the
other's broadcast - the same shape as Linux 10.44.0.20 <-> Windows
192.168.77.9, where broadcast beacons do not cross subnets.

Scenario: ONLY A adds B's address as a seed. B seeds nobody.
"""
import os
import socket
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from escapish import peers, recipes, world  # noqa: E402


def R(out):
    return {"argv": [], "ok": True, "rc": 0, "out": out, "ms": 1, "error": None}


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def make_live(name, subnets, port, seeds):
    w = world.World(None, recipe_count={"network": 1})
    w.s["data"]["lans"] = list(subnets)
    w.s["data"]["ifaces"] = [{"name": "eth0", "addrs": ["127.0.0.1/24"]}]
    listen = recipes.parse_listen([R("LISTEN 0 1 0.0.0.0:22 0.0.0.0:*\n"), R("")])
    w.apply("listen", listen, None, "network")
    p = peers.Peers(w, {"peers": {"name": name, "bind": "127.0.0.1", "port": port, "seeds": seeds},
                        "subnets": list(subnets)})
    p.start()
    return w, p


def wait_for(pred, timeout=12.0):
    t0 = time.monotonic()
    while time.monotonic() - t0 < timeout:
        try:
            if pred():
                return True
        except Exception:
            pass
        time.sleep(0.15)
    return False


class SeedOnlyPairingTests(unittest.TestCase):
    """A seeds B; B seeds nobody. Both must see each other, then pair."""

    def setUp(self):
        # Shorten the module cadences so the test takes seconds, not minutes.
        self._saved = {k: getattr(peers, k) for k in ("BEACON_EVERY", "LOST_AFTER", "PAIR_TTL", "SYNC_EVERY")}
        peers.BEACON_EVERY = 1
        peers.LOST_AFTER = 600
        peers.PAIR_TTL = 600
        peers.SYNC_EVERY = 600
        self.games = []
        self.addCleanup(self._teardown)

    def _teardown(self):
        for k, v in self._saved.items():
            setattr(peers, k, v)
        for _w, p in self.games:
            p.stop.set()
            if p.tcp_srv:
                p.tcp_srv.shutdown()
                p.tcp_srv.server_close()  # release the port promptly for other tests
            if p.udp:
                p.udp.close()

    def _pair_flow(self, wa, a, wb, b):
        self.assertEqual(a.pair(b.id)[0], 200, "pair/start over real sockets")
        pa = wa.s["peers"][b.id]
        pb = wb.s["peers"][a.id]
        self.assertEqual(pa["state"], "outgoing")
        self.assertEqual(pb["state"], "incoming")
        self.assertEqual(pa["code"], pb["code"], "both screens must show the same code")
        self.assertEqual(a.approve(b.id)[0], 200)
        self.assertEqual(b.approve(a.id)[0], 200)
        self.assertEqual((pa["state"], pb["state"]), ("paired", "paired"))

    def test_same_subnet_seed_only(self):
        pa, pb = free_port(), free_port()
        wa, a = make_live("alpha", ["127.0.0.0/24"], pa, ["127.0.0.1:%d" % pb])
        wb, b = make_live("bravo", ["127.0.0.0/24"], pb, [])
        self.games += [(wa, a), (wb, b)]
        self.assertTrue(wait_for(lambda: b.id in wa.s["peers"]), "A (the seeder) sees B")
        self.assertTrue(wait_for(lambda: a.id in wb.s["peers"]), "B sees A even though B seeded nobody")
        self._pair_flow(wa, a, wb, b)

    def test_cross_subnet_seed_only(self):
        # A's ip (127.0.0.1) is OUTSIDE B's allowed subnets: B's jail would
        # 403 A's hello, and A's broadcast beacons never reach B's port.
        pa, pb = free_port(), free_port()
        wa, a = make_live("alpha", ["127.0.0.0/24"], pa, ["127.0.0.1:%d" % pb])
        wb, b = make_live("bravo", ["127.1.0.0/24"], pb, [])
        self.games += [(wa, a), (wb, b)]
        self.assertTrue(wait_for(lambda: b.id in wa.s["peers"]), "A sees B (seed dial + unicast beacon reply)")
        self.assertTrue(wait_for(lambda: a.id in wb.s["peers"]), "B sees A (beacon from outside its subnets)")
        self._pair_flow(wa, a, wb, b)


if __name__ == "__main__":
    unittest.main()
