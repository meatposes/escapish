"""H45 item 3: container image base resolution + honest 'not inspectable' marking.

All parsing is offline: fake `docker image inspect` JSON, no network, no exec.
"""
import json
import unittest

from escapish import checks, recipes


def inspect_out(*entries):
    return json.dumps([{"Id": "sha256:" + e[0], "RepoTags": [e[1]], "Config": {"Labels": e[2]}}
                      for e in entries])


def run_parse(world_imgs, out, batched_at=1000):
    world = {"container_images": world_imgs, "research": {"batched_at": batched_at}}
    res = recipes.parse_image_inspect([{"ok": True, "out": out}], world)
    return res["data"]["container_images"]


class BaseResolutionTests(unittest.TestCase):
    LBL = "org.opencontainers.image.base.name"

    def test_ubuntu_label_resolves_ecosystem(self):
        imgs = run_parse({"app:22.04": {"ref": "app:22.04", "tag": "22.04", "digest": "sha256:a",
                                        "base": "", "base_version": "", "eco": ""}},
                         inspect_out(("a", "app:22.04", {self.LBL: "ubuntu:22.04"})))
        i = imgs["app:22.04"]
        self.assertEqual(i["base"], "ubuntu")
        self.assertEqual(i["eco"], "Ubuntu:22.04:LTS")
        self.assertFalse(i.get("eco_missing"))

    def test_unmapped_base_marks_eco_missing_with_reason(self):
        imgs = run_parse({"legacy:7": {"ref": "legacy:7", "tag": "7", "digest": "sha256:b",
                                       "base": "", "base_version": "", "eco": ""}},
                         inspect_out(("b", "legacy:7", {self.LBL: "centos:7"})))
        i = imgs["legacy:7"]
        self.assertEqual(i["base"], "centos")
        self.assertEqual(i["eco"], "")
        self.assertIn("no OSV ecosystem mapping", i["eco_missing"])

    def test_no_base_marks_not_inspectable_with_reason(self):
        imgs = run_parse({"internal/app:latest": {"ref": "internal/app:latest", "tag": "latest",
                                                  "digest": "sha256:c",
                                                  "base": "", "base_version": "", "eco": ""}},
                         inspect_out(("c", "internal/app:latest", {})))
        i = imgs["internal/app:latest"]
        self.assertEqual(i["base"], "")
        self.assertIn("cannot be read without exec", i["eco_missing"])


class OpaqueChestTests(unittest.TestCase):
    def _d(self, imgs):
        d = {"container_images": imgs, "clock": 1000}
        return checks.check_container_eol(d)

    def test_unmapped_base_gets_nosv_info_chest_not_eol(self):
        out = self._d({"legacy:7": {"ref": "legacy:7", "tag": "7", "digest": "x", "base": "centos",
                                    "base_version": "7", "eco": "", "eco_missing": "base centos 7 has no OSV ecosystem mapping"}})
        keys = [c.get("key") for c in out]
        self.assertIn("ct:eol:nosv", keys)
        self.assertNotIn("ct:eol:legacy:7", keys)  # unknown base is not flagged EOL
        chest = [c for c in out if c.get("key") == "ct:eol:nosv"][0]
        self.assertEqual(chest["severity"], "info")
        self.assertIn("centos", chest["evidence"])

    def test_no_base_image_gets_unknown_chest_only(self):
        out = self._d({"internal/app": {"ref": "internal/app", "tag": "", "digest": "y", "base": "",
                                        "base_version": "", "eco": "",
                                        "eco_missing": "no base label - cannot be read without exec"}})
        keys = [c.get("key") for c in out]
        self.assertIn("ct:eol:unknown", keys)
        self.assertNotIn("ct:eol:nosv", keys)  # no base -> unknown chest, not the nosv chest

    def test_supported_base_produces_nothing(self):
        out = self._d({"app:24.04": {"ref": "app:24.04", "tag": "24.04", "digest": "z", "base": "ubuntu",
                                     "base_version": "24.04", "eco": "Ubuntu:24.04:LTS", "eco_missing": ""}})
        self.assertEqual(out, [])


if __name__ == "__main__":
    unittest.main()