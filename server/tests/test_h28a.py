"""H28a review fixes: item 3 (learned-test expiry mutates state under world.lock),
item 4 (recipe-based learned tests survive expiry -> re-approval under the same id),
item 6 (world.json is saved owner-only, never world-readable even briefly).

The item 3 and item 6 tests fail without the corresponding fix. Item 4 is the missing
regression test the review asked for: the flow already worked, this pins it."""
import os
import shutil
import stat
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from escapish import recipes, world  # noqa: E402
from test_agentic import APPROVE, Rig  # noqa: E402

T1 = {"title": "Hostname readable", "argv": ["cat", "/etc/hostname"],
      "rule": {"type": "regex", "pattern": ".+", "flags": "m", "when": "match"},
      "severity": "info", "district": "network", "explain": "e", "fix": "f"}

T_REC = {"title": "OS release readable", "recipe": "os_release",
         "rule": {"type": "regex", "pattern": ".+", "flags": "m", "when": "match"},
         "severity": "info", "district": "network", "explain": "e", "fix": "f"}


class ExpiryHoldsWorldLock(unittest.TestCase):
    """Item 3: _expire_learned deletes tests and adds proposals while HTTP readers
    iterate both. The whole body must run under world.lock (RLock; emit re-enters safely)."""

    def test_expiry_runs_with_world_lock_held(self):
        r = Rig(replies=[APPROVE], learned_expiry_days=2)
        p, why = r.ag.props.submit("a-noodle", "test", T1["title"], "t", test=dict(T1))
        self.assertIsNone(why)
        r.ag.tick()  # referee ruling -> awaiting_you
        self.assertEqual(r.ag.props.get(p["id"])["status"], "awaiting_you")
        self.assertEqual(r.ag.props.decide(p["id"], "once")[0], 200)
        r.ag.tick()  # executed + learned as learned-001
        r.t[0] += 3 * 86400  # the 2-day window is gone

        probe = {}
        real_emit = r.w.emit

        def hooked(*a, **k):
            # called from inside _expire_learned: is world.lock held right now?
            def probe_hold():
                got = r.w.lock.acquire(False)  # False only if another thread holds it
                probe["acq"] = got
                if got:
                    r.w.lock.release()
            th = threading.Thread(target=probe_hold)
            th.start()
            th.join(5)
            return real_emit(*a, **k)

        r.w.emit = hooked
        self.assertFalse(r.ag.run_learned_due())  # expired: not run, re-approval asked
        self.assertIn("acq", probe)  # the probe ran (not vacuous)
        self.assertFalse(probe["acq"])  # world lock WAS held during the expiry mutation
        self.assertTrue(any(q.get("reapprove") == "learned-001"
                            for q in r.w.s["proposals"].values()))  # expiry actually happened


class RecipeTestReapproval(unittest.TestCase):
    """Item 4: a recipe-based learned test (argv=None, nothing to re-vet) expires ->
    re-approval question -> decide('once') -> learned again under the SAME id with a
    fresh expires_at."""

    def test_recipe_test_reapproved_under_same_id(self):
        self.assertIn("os_release", recipes.BY_ID)  # fixture guard: the recipe must exist
        r = Rig(replies=[APPROVE], learned_expiry_days=2)
        p, why = r.ag.props.submit("a-noodle", "test", T_REC["title"], "t", test=dict(T_REC))
        self.assertIsNone(why)
        self.assertIsNone(r.w.s["proposals"][p["id"]]["argv"])  # recipe: no command to re-vet
        r.ag.tick()
        self.assertEqual(r.ag.props.get(p["id"])["status"], "awaiting_you")
        self.assertEqual(r.ag.props.decide(p["id"], "once")[0], 200)
        r.ag.tick()
        t = r.w.s["data"]["learned_tests"]["learned-001"]
        self.assertEqual(t["recipe"], "os_release")
        self.assertEqual(t["expires_at"], 1000 + 2 * 86400)

        r.t[0] += 3 * 86400  # expired
        self.assertFalse(r.ag.run_learned_due())
        q = [x for x in r.w.s["proposals"].values() if x.get("reapprove") == "learned-001"]
        self.assertEqual(len(q), 1)
        self.assertEqual(q[0]["status"], "awaiting_you")
        self.assertEqual(r.ag.props.decide(q[0]["id"], "once")[0], 200)  # decide never re-vets a test
        r.ag.tick()
        t2 = r.w.s["data"]["learned_tests"]["learned-001"]  # SAME id, re-learned
        self.assertEqual(t2["recipe"], "os_release")
        self.assertIsNone(t2.get("argv"))
        self.assertEqual(t2["expires_at"], r.t[0] + 2 * 86400)  # window reset from the re-approval
        self.assertIsNone(t2.get("expiry_state"))


@unittest.skipIf(os.name == "nt", "POSIX file modes")
class WorldJsonOwnerOnly(unittest.TestCase):
    """Item 6: world.json holds agent tokens and keys; save() must chmod the tmp file
    0600 before os.replace so the final file is never world-readable, even briefly."""

    def setUp(self):
        self.d = tempfile.mkdtemp()
        self.path = os.path.join(self.d, "world.json")

    def tearDown(self):
        shutil.rmtree(self.d, ignore_errors=True)

    def test_saved_world_json_is_0600(self):
        w = world.World(self.path)
        w.emit("note", "hello", None)
        w.save(force=True)
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        self.assertFalse(os.path.exists(self.path + ".tmp"))  # atomic replace left no remnant

    def test_preexisting_644_is_tightened_on_save(self):
        # umask-independent: a file left 0644 by an older build is tightened by the next save
        w = world.World(self.path)
        w.emit("note", "hello", None)
        w.save(force=True)
        os.chmod(self.path, 0o644)
        w._dirty = True
        w.save(force=True)
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)


if __name__ == "__main__":
    unittest.main()
