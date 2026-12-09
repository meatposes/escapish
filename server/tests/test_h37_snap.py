"""H37 item 3: the snap probe on snapd 2.78.

Clean-machine facts: `snap list --no-pager` -> "error: unknown flag `no-pager'"
(snapd 2.78 has no such flag), and the say line wrongly read "No snapd here
(not installed)". Fix: plain `snap list` in the jail + recipe, "not installed"
only when snap could not be started at all, "snap list failed: <reason>" when
snapd answered with an error - and never a self-check CRITICAL either way.
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from escapish import jail, recipes, selfcheck  # noqa: E402


def R(out="", ok=True, rc=0, error=None):
    return {"argv": ["snap", "list"], "ok": ok, "rc": rc, "out": out, "ms": 0, "error": error}


class SnapSayTests(unittest.TestCase):
    def test_ok_table(self):
        u = recipes.parse_snap([R("Name Version Publisher Notes\nsnapd 2.78 canonical -\ncore24 24 canonical -\n")])
        self.assertEqual(u["data"]["snap"], {"snapd": "2.78", "core24": "24"})
        self.assertEqual(u["say"], "2 snap packages")

    def test_missing_snapd(self):
        r = R(ok=False, rc=127, error="[Errno 2] No such file or directory: 'snap'")
        self.assertEqual(recipes.parse_snap([r])["say"], "No snapd here (not installed)")

    def test_old_snapd_unknown_flag_is_not_not_installed(self):
        r = R(out="error: unknown flag `no-pager'", ok=False, rc=2)
        say = recipes.parse_snap([r])["say"]
        self.assertIn("snap list failed", say)
        self.assertNotIn("No snapd here", say)

    def test_timeout_is_an_error_not_missing(self):
        self.assertIn("snap list failed: timeout", recipes.parse_snap([R(ok=False, rc=124, error="timeout")])["say"])

    def test_jail_only_accepts_plain_form(self):
        self.assertIsNone(jail.validate(["snap", "list"])[1])
        self.assertIsNotNone(jail.validate(["snap", "list", "--no-pager"])[1])

    def test_snap_recipe_never_critical(self):
        self.assertIn("snap", selfcheck.expected_warn_ids([]))


if __name__ == "__main__":
    unittest.main()