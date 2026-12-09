"""Crew playbooks (docs/GAME_SYSTEMS.md §3). Run: python3 -m unittest discover -s server/tests"""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from escapish import agents, llm, world  # noqa: E402

COMP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "game", "content", "companions")
SAFETY_WORDS = ("autonomy", "tier", "jail", "sandbox", "prescreen", "subnet", "active_scan", "approve", "allow",
                "gate", "vetting", "deny", "safety")


def personas():
    out = {}
    for f in sorted(os.listdir(COMP)):
        if f.endswith(".json"):
            with open(os.path.join(COMP, f)) as fh:
                out[f[:-5]] = json.load(fh)
    return out


def walk_keys(o):
    if isinstance(o, dict):
        for k, v in o.items():
            yield k
            yield from walk_keys(v)
    elif isinstance(o, list):
        for v in o:
            yield from walk_keys(v)


class PlaybookFileTests(unittest.TestCase):
    def test_every_persona_has_a_valid_playbook(self):
        ps = personas()
        want = {a["persona"] for a in agents.AGENTS} | {"ref_hound"}
        self.assertTrue(want <= set(ps), want - set(ps))
        for pid, p in ps.items():
            self.assertEqual(p["id"], pid)
            pb = p.get("playbook")
            self.assertIsInstance(pb, dict, pid)
            self.assertTrue(isinstance(pb["mission"], str) and pb["mission"], pid)
            self.assertTrue(pb["questions"] and all(isinstance(q, str) and q for q in pb["questions"]), pid)
            self.assertTrue(pb["moves"] and all(isinstance(m, str) for m in pb["moves"]), pid)
            for ld in pb["leads"]:
                self.assertIn(ld["to"], ps, "%s hands off to unknown %s" % (pid, ld["to"]))
                self.assertTrue(ld["when"])
            self.assertTrue(pb["perks"], pid)
            for k in pb["perks"]:
                self.assertIsInstance(k["level"], int)
                self.assertGreaterEqual(k["level"], 2)
                self.assertTrue(k["text"])
                self.assertTrue(set(k["effect"]) <= set(llm.PERK_EFFECT_KEYS), (pid, k["effect"]))

    def test_perks_never_touch_safety_gates(self):
        for pid, p in personas().items():
            for k in p["playbook"]["perks"]:
                eff = k["effect"]
                for key in walk_keys(eff):
                    self.assertFalse(any(w in key.lower() for w in SAFETY_WORDS), (pid, key))
                for key, n in (eff.get("budget") or {}).items():
                    self.assertIn(key, llm.PERK_BUDGET_KEYS, (pid, key))
                    self.assertTrue(isinstance(n, int) and 0 < n <= 6, (pid, key, n))

    def test_ref_hound_looks_like_the_referee(self):
        p = personas()["ref_hound"]
        for w in ("bloodhound", "striped referee shirt", "whistle", "magnifying glass"):
            self.assertIn(w, p["persona"])


class PlaybookPromptTests(unittest.TestCase):
    def setUp(self):
        llm.load_personas([COMP])
        self.saved = dict(llm._AMENDMENTS)
        llm._AMENDMENTS.clear()

    def tearDown(self):
        llm._AMENDMENTS.clear()
        llm._AMENDMENTS.update(self.saved)

    def test_prompt_unlocks_perks_by_level(self):
        low = llm.playbook_prompt("cve_gremlin", 1)
        self.assertIn("Turn package inventories", low)
        self.assertNotIn("Perk L2", low)
        mid = llm.playbook_prompt("cve_gremlin", 3)
        self.assertIn("Perk L2", mid)
        self.assertIn("Perk L3", mid)
        self.assertNotIn("Perk L5", mid)
        self.assertIn("Perk L5", llm.playbook_prompt("cve_gremlin", 9))
        self.assertEqual(llm.playbook_prompt("nobody", 3), "")

    def test_level_zero_is_treated_as_one(self):
        self.assertEqual(llm.playbook_prompt("noodle", 0), llm.playbook_prompt("noodle", 1))
        self.assertEqual(llm.playbook_public("noodle", None)["perks"][0]["unlocked"], False)

    def test_budget_bonus_only_when_unlocked(self):
        self.assertEqual(llm.perk_budget("cve_gremlin", 4), {})
        self.assertEqual(llm.perk_budget("cve_gremlin", 5), {"brain_steps_per_hour": 4})
        self.assertEqual(llm.perk_budget("ref_hound", 4), {"referee_calls_per_hour": 5})

    def test_amendments_are_appended(self):
        llm._AMENDMENTS["noodle"] = ["Ask before proposing nmap."]
        self.assertIn("Rulebook: Ask before proposing nmap.", llm.playbook_prompt("noodle", 1))
        self.assertEqual(llm.playbook_public("noodle", 1)["amendments"], ["Ask before proposing nmap."])

    def test_later_persona_dirs_do_not_erase_playbooks(self):
        server_personas = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "personas")
        llm.load_personas([COMP, server_personas])
        self.assertTrue(llm.playbook("ref_hound").get("mission"))


class SnapshotTests(unittest.TestCase):
    def test_agents_carry_playbook_with_unlocked_flags(self):
        w = world.World(None, clock=lambda: 1000.0)
        w.set_agent("agent-01", name="CVE GREMLIN", role="fs", persona="cve_gremlin", x=1, y=1, district="self:filesystem")
        w.s["crew_xp"] = {"agent-01": 90}  # level 3 on the agentic curve
        a = next(a for a in w.snapshot()["agents"] if a["id"] == "agent-01")
        pb = a["playbook"]
        self.assertEqual(pb["mission"], "Turn package inventories into real, prioritized exposure.")
        self.assertEqual([p["unlocked"] for p in pb["perks"]], [True, True, False])
        self.assertIn("stats", a)


if __name__ == "__main__":
    unittest.main()
