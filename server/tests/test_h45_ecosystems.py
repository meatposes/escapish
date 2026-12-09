"""H45 item 4: npm / Go buildinfo / Cargo inventory sources. Offline: parsers get
fixed command output, research.sources() gets fixed world data. No network."""
import json
import unittest

from escapish import recipes, research


def ok(out):
    return {"ok": True, "out": out}


def fail(out="command not found"):
    return {"ok": False, "out": out}


LS_LINE = "-rwxr-xr-x   1 crew crew   4123456 Jan  1 00:00 %s"


class NpmTests(unittest.TestCase):
    def test_parses_global_packages(self):
        doc = json.dumps({"dependencies": {"express": {"version": "4.18.2"},
                                          "left-pad": {"version": "1.3.0"},
                                          "no-ver": {}}})
        r = recipes.parse_npm([ok(doc)])
        self.assertEqual(r["data"]["npm"], {"express": "4.18.2", "left-pad": "1.3.0"})

    def test_missing_npm_is_honest_skip(self):
        r = recipes.parse_npm([fail("npm: command not found")])
        self.assertEqual(r["data"]["npm"], {})
        self.assertIn("No npm", r["say"])

    def test_garbage_json_does_not_crash(self):
        r = recipes.parse_npm([ok("not json")])
        self.assertEqual(r["data"]["npm"], {})


class CargoTests(unittest.TestCase):
    def test_parses_crates2(self):
        doc = json.dumps({"installs": {"ripgrep": {"version": "13.0.0"},
                                       "fd-find": {"version": "8.8.0"}}})
        r = recipes.parse_cargo([ok(doc)])
        self.assertEqual(r["data"]["cargo"], {"ripgrep": "13.0.0", "fd-find": "8.8.0"})

    def test_missing_registry_is_honest_skip(self):
        r = recipes.parse_cargo([fail("cat: ~/.cargo/.crates2.json: No such file")])
        self.assertEqual(r["data"]["cargo"], {})
        self.assertIn("No cargo", r["say"])


class GoTests(unittest.TestCase):
    def test_no_toolchain_skips_whole_source(self):
        r = recipes.parse_go([fail("go: command not found")])
        self.assertEqual(r["data"]["go"], {})
        self.assertIn("No go toolchain", r["say"])

    def test_discovery_pass_lists_bins(self):
        r = recipes.parse_go([ok("go version go1.22.2 linux/amd64"),
                              ok((LS_LINE % "etcd") + "\n" + (LS_LINE % "prometheus"))])
        self.assertEqual(sorted(r["data"]["_go_bins"]), ["~/go/bin/etcd", "~/go/bin/prometheus"])
        self.assertEqual(r["data"]["go"], {})
        self.assertIn("next pass", r["say"])

    def test_buildinfo_pass_parses_mod_and_dep(self):
        bi = ("~/go/bin/etcd:\n"
              "\tmod\tgo.etcd.io/etcd\tv3.5.9\th1:abc=\n"
              "\tdep\tgithub.com/coreos/go-semver\tv0.3.0\th1:def=\n"
              "\tbuild\t-buildmode=pie\n")
        r = recipes.parse_go([ok("go version go1.22.2"), ok(LS_LINE % "etcd"), ok(bi)])
        self.assertEqual(r["data"]["go"], {"go.etcd.io/etcd": "v3.5.9",
                                          "github.com/coreos/go-semver": "v0.3.0"})

    def test_argvs_come_from_previous_discovery(self):
        argvs = recipes._go_argvs({"_go_bins": ["~/go/bin/etcd"]})
        self.assertEqual(argvs[0], ["go", "version"])
        self.assertIn(["go", "version", "-m", "~/go/bin/etcd"], argvs)


class SourcesTests(unittest.TestCase):
    def test_new_ecosystems_reach_osv_batcher(self):
        data = {"npm": {"express": "4.18.2"}, "cargo": {"ripgrep": "13.0.0"},
                "go": {"go.etcd.io/etcd": "v3.5.9"}}
        srcs = dict((s, eco) for s, eco, _ in research.sources(data))
        self.assertEqual(srcs["npm"], "npm")
        self.assertEqual(srcs["cargo"], "crates.io")
        self.assertEqual(srcs["go"], "Go")

    def test_empty_sources_stay_out(self):
        srcs = [s for s, _, _ in research.sources({"npm": {}, "cargo": {}, "go": {}})]
        self.assertEqual(srcs, [])


class RegistryTests(unittest.TestCase):
    def test_recipes_registered_with_unique_ids(self):
        ids = [r["id"] for r in recipes.RECIPES]
        self.assertEqual(len(ids), len(set(ids)))
        for want in ("npm", "cargo", "go"):
            self.assertIn(want, ids)


if __name__ == "__main__":
    unittest.main()