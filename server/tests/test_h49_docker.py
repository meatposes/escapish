"""H49 item 3: docker networks + container IPs, read-only.

parse_docker_network / parse_docker_inspect from fixture JSON, the world tying
each container IP to an address (source "docker network <name>"), and the /32
jail that scans only the IPs Docker reports - never the bridge range. NO
network: everything is fixture JSON or pure state. Invented container/network
names and documentation addresses (192.0.2.x) only - this code is public.
"""
import ipaddress
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from escapish import jail, netscan, recipes, world  # noqa: E402


def R(out, ok=True, rc=0):
    return {"argv": [], "ok": ok, "rc": rc, "out": out, "ms": 1, "error": None if ok else "refused"}


NETS_JSON = "\n".join([
    '{"Name":"bridge","ID":"228ff18fde37","Driver":"bridge","Scope":"local"}',
    '{"Name":"dbnet","ID":"7c9a1b2c3d4e","Driver":"bridge","Scope":"local"}',
])

# `docker inspect db` fixture: one attached network (192.0.2.2, published 5432)
# and one disconnected slot (empty IPAddress) that must NOT become an address.
INSPECT_JSON = json.dumps([{
    "Name": "/db",
    "HostConfig": {"Privileged": False, "NetworkMode": "dbnet"},
    "Mounts": [], "Config": {"User": ""},
    "NetworkSettings": {
        "Networks": {
            "dbnet": {"IPAddress": "192.0.2.2", "Gateway": "192.0.2.1", "IPPrefixLen": "24"},
            "bridge": {"IPAddress": "", "Gateway": "", "IPPrefixLen": "0"},
        },
        "Ports": {"5432/tcp": [{"HostIP": "0.0.0.0", "HostPort": "32768"}]},
    },
}])


class ParseNetworkTests(unittest.TestCase):
    def test_parses_fixture_json(self):
        u = recipes.parse_docker_network([R(NETS_JSON)])
        nets = u["data"]["docker_networks"]
        self.assertEqual(set(nets), {"bridge", "dbnet"})
        self.assertEqual(nets["dbnet"]["driver"], "bridge")
        self.assertEqual(nets["dbnet"]["id"], "7c9a1b2c3d4e")

    def test_builds_one_switch_per_network_plus_rack(self):
        u = recipes.parse_docker_network([R(NETS_JSON)])
        kinds = [b["kind"] for b in u["buildings"]]
        self.assertEqual(kinds.count("switch"), 2)
        self.assertIn("rack", kinds)
        self.assertTrue(any("NETWORKS 2" in b["label"] for b in u["buildings"] if b["kind"] == "rack"))

    def test_refusal_is_graceful(self):
        u = recipes.parse_docker_network([R("", ok=False, rc=1)])
        u["data"]["docker_networks"]  # key present
        self.assertEqual(u["data"]["docker_networks"], {})
        self.assertIn("refused", u["say"])
        self.assertEqual(u["buildings"], [])

    def test_junk_lines_skipped(self):
        u = recipes.parse_docker_network([R("not json\n" + NETS_JSON.splitlines()[0])])
        self.assertEqual(set(u["data"]["docker_networks"]), {"bridge"})


class ParseInspectTests(unittest.TestCase):
    def setUp(self):
        self.u = recipes.parse_docker_inspect([R(INSPECT_JSON)])

    def test_container_cfg_captures_nets_and_ports(self):
        cfg = self.u["data"]["container_cfg"]["db"]
        self.assertEqual(cfg["nets"], {"dbnet": {"ip": "192.0.2.2", "gw": "192.0.2.1", "prefix": "24"}})
        self.assertEqual(cfg["ports"], [5432])
        self.assertFalse(cfg["privileged"])  # existing fields still parsed

    def test_container_ips_flat_map(self):
        cip = self.u["data"]["container_ips"]
        self.assertEqual(cip["192.0.2.2"],
                         {"container": "db", "network": "dbnet", "ports": [5432], "gateway": "192.0.2.1"})

    def test_disconnected_network_is_not_an_address(self):
        # the empty-IPAddress "bridge" slot must not produce a container_ips entry
        self.assertNotIn("", self.u["data"]["container_ips"])
        self.assertEqual(len(self.u["data"]["container_ips"]), 1)


class DockerAddressTests(unittest.TestCase):
    def _world(self):
        w = world.World(None, clock=lambda: 1000.0)
        assert isinstance(w.s, dict)
        return w

    def test_ip_becomes_address_tied_to_container(self):
        w = self._world()
        n = w.docker_addresses({"192.0.2.2": {"container": "db", "network": "dbnet",
                                              "ports": [5432], "gateway": "192.0.2.1"}})
        self.assertEqual(n, 1)
        rec = w.s["data"]["addresses"]["192.0.2.2"]
        self.assertIn("docker network dbnet", rec["sources"])   # the required source
        self.assertEqual(rec["container"], "db")                 # tied to its container
        self.assertEqual(rec["docker_network"], "dbnet")
        self.assertIn("5432", rec["ports"])                      # ports link to services

    def test_empty_input_is_noop(self):
        w = self._world()
        self.assertEqual(w.docker_addresses({}), 0)
        self.assertEqual(w.docker_addresses(None), 0)
        self.assertEqual(w.s["data"].get("addresses", {}), {})


class JailByNamedIpTests(unittest.TestCase):
    IPS = {"192.0.2.2": {"container": "db", "network": "dbnet", "ports": [], "gateway": "192.0.2.1"},
           "192.0.2.3": {"container": "web", "network": "dbnet", "ports": [], "gateway": "192.0.2.1"}}

    def test_each_reported_ip_is_in_the_jail(self):
        nets = netscan.docker_jail_nets(self.IPS)
        self.assertEqual(len(nets), 2)
        self.assertTrue(netscan.in_jail("192.0.2.2", nets))
        self.assertTrue(netscan.in_jail("192.0.2.3", nets))

    def test_bridge_range_is_never_swept(self):
        nets = netscan.docker_jail_nets(self.IPS)
        # an unreported host on the same bridge is NOT in the jail
        self.assertFalse(netscan.in_jail("192.0.2.99", nets))
        # and sweeping these nets touches only the two reported IPs, not the /24
        swept = netscan.sweep_targets(nets, {"ifaces": [], "virt_ifaces": []})
        self.assertEqual(sorted(swept), ["192.0.2.2", "192.0.2.3"])
        # the /24 bridge itself is not among the jail nets
        self.assertNotIn(ipaddress.ip_network("192.0.2.0/24"), nets)

    def test_garbage_ip_is_skipped(self):
        self.assertEqual(netscan.docker_jail_nets({"not-an-ip": {}}), [])


class RecipeWiringTests(unittest.TestCase):
    def test_docker_network_recipe_is_jail_valid(self):
        self.assertIn("docker_network", recipes.BY_ID)
        r = recipes.BY_ID["docker_network"]
        self.assertEqual(r["argv"], [["docker", "network", "ls", "--format", "{{json .}}"]])
        self.assertEqual(r["requires"], "docker_sock")
        self.assertIsNone(jail.validate(r["argv"][0])[1])  # the fixed read-only form

    def test_recipe_is_in_the_linux_catalog(self):
        self.assertIn("docker_network", {r["id"] for r in recipes.LINUX_RECIPES})


if __name__ == "__main__":
    unittest.main()