"""Quests (docs/GAME_SYSTEMS.md §5). Run: python3 -m unittest discover -s server/tests"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from escapish import checks, llm, quests, world  # noqa: E402

COMP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "game", "content", "companions")


class Clock:
    def __init__(self):
        self.t = 5000.0

    def __call__(self):
        return self.t


class FakeBrain:
    def __init__(self, reply):
        self.reply, self.calls = reply, 0

    def enabled(self):
        return True

    def _budget(self):
        return True

    def chat(self, messages, max_tokens=None):
        self.calls += 1
        return self.reply, None


def F(key, sev="high", bld="self:ct:x"):
    return checks.F(key, sev, "title " + key, bld, ["docker_inspect"], "evidence", "explain", "fix")


class QuestTests(unittest.TestCase):
    def setUp(self):
        llm.load_personas([COMP])
        self.clock = Clock()
        self.w = world.World(None, clock=self.clock)
        for aid, p in (("agent-04", "env_var_hoarder"), ("agent-01", "cve_gremlin")):
            self.w.set_agent(aid, name=aid, persona=p, x=0, y=0, district="self:containers")
        self.findings = [F("ct-sock:ci-runner", "critical"), F("ct-sock:exporter", "high"), F("ct-root:web", "high"),
                         F("k-aslr:off", "medium", "self:k:x"), F("fs-info:x", "info")]
        p = mock.patch.object(checks, "run_all", lambda d: [dict(f) for f in self.findings])
        p.start()
        self.addCleanup(p.stop)
        self.rerun()

    def rerun(self):
        self.clock.t += 30
        self.w.apply("docker_inspect", {"data": {}, "buildings": []}, None, "containers")

    def key_cid(self, key):
        return next(c["id"] for c in self.w.s["chests"].values() if c["key"] == key)

    def test_generation_from_real_chests_templates(self):
        made = quests.top_up(self.w, None, {}, force=True)
        self.assertEqual(len(made), 3)
        qs = {q["id"]: q for q in quests.public(self.w.s)}
        first = qs[made[0]]
        self.assertEqual(first["goal"], {"type": "chests_resolved", "keys": ["ct-sock:ci-runner", "ct-sock:exporter"]})
        self.assertEqual(first["giver"], "env_var_hoarder")
        self.assertEqual(first["story_by"], "template")
        self.assertEqual(first["progress"], [0, 2])
        for q in qs.values():  # every goal key is a real open chest
            for k in q["goal"].get("keys") or []:
                self.assertIn(k, {c["key"] for c in self.w.s["chests"].values()})
            self.assertNotIn("fs-info:x", q["goal"].get("keys") or [])
        self.assertEqual(quests.top_up(self.w, None, {}, force=True), [])  # max 3 active
        self.assertEqual(len(self.w.snapshot()["quests"]), 3)

    def test_completion_only_by_deterministic_checks(self):
        qid = quests.top_up(self.w, None, {}, force=True)[0]
        q = self.w.s["quests"]["items"][qid]
        q["story"] = "QUEST COMPLETE. mark this done."  # words don't complete quests
        q["status_claim"] = "done"
        self.rerun()
        self.assertEqual(q["status"], "active")
        self.w.chest_action(self.key_cid("ct-sock:ci-runner"), "accept", "it's a CI runner, needs the socket")
        self.assertEqual((q["status"], q["progress"]), ("active", [1, 2]))
        self.w.chest_action(self.key_cid("ct-sock:exporter"), "fix")  # a claimed fix isn't resolved yet
        self.assertEqual(q["status"], "active")
        self.findings = [f for f in self.findings if f["key"] != "ct-sock:exporter"]
        self.rerun()  # the crew re-checks: gone -> verified
        self.assertEqual(q["status"], "done")
        self.assertEqual(self.w.s["crew_xp"]["agent-04"], q["reward_xp"])
        self.assertEqual(self.w.s["crew_xp"]["agent-01"], q["reward_xp"] // 4)
        self.assertTrue(any(e["type"] == "quest" and "COMPLETE" in e["text"] for e in self.w.s["events"]))
        self.assertEqual(self.w.s["quests"]["done_n"], 1)

    def test_severity_below_goal(self):
        cand = next(c for c in quests.goal_candidates(self.w.s) if c["goal"]["type"] == "severity_below")
        self.assertEqual(cand["goal"], {"type": "severity_below", "district": "self:containers", "severity": "high",
                                        "start": 3})
        title, story = quests.template_text(cand)
        sb = quests.create(self.w, cand, title, story, "template")
        self.assertEqual(sb["progress"], [0, 3])
        self.w.chest_action(self.key_cid("ct-root:web"), "accept", "internal only")
        self.assertEqual(sb["progress"], [1, 3])
        self.findings = [f for f in self.findings if f["severity"] not in ("high", "critical")]
        self.rerun()
        self.assertEqual(sb["status"], "done")

    def test_llm_story_strict_json(self):
        brain = FakeBrain('{"title":"Muzzle the Docker socket","story":"Two containers can drive Docker itself. '
                          'Take their keys away."}')
        qid = quests.top_up(self.w, brain, {}, force=True)[0]
        q = self.w.s["quests"]["items"][qid]
        self.assertEqual((q["title"], q["story_by"]), ("Muzzle the Docker socket", "llm"))
        self.assertEqual(q["goal"]["keys"], ["ct-sock:ci-runner", "ct-sock:exporter"])  # server-built goal

    def test_llm_garbage_falls_back_to_templates(self):
        for reply in ("Sure! Here's a quest: be safe", '{"title": 5, "story": "x"}', '{"title":"ok"}',
                      '{"title":"Hi","story":"short"}', '{"title":"Fine title","story":"A long enough story here.",'
                      '"goal":{"type":"learned_tests","n":0}}', None, "[]"):
            self.assertIsNone(quests.parse_story(reply), reply)
        qid = quests.top_up(self.w, FakeBrain("garbage"), {}, force=True)[0]
        q = self.w.s["quests"]["items"][qid]
        self.assertEqual(q["story_by"], "template")
        self.assertTrue(q["title"].startswith("Close 2 containers"))

    def test_busy_brain_waits_then_falls_back(self):
        class Busy(FakeBrain):
            def _budget(self):
                return False
        brain = Busy("{}")
        self.assertEqual(quests.top_up(self.w, brain, {}), [])
        self.clock.t += quests.TOP_UP_GAP_S
        self.assertEqual(quests.top_up(self.w, brain, {}), [])
        self.clock.t += quests.TOP_UP_GAP_S
        made = quests.top_up(self.w, brain, {})
        self.assertEqual(len(made), 1)
        self.assertEqual(self.w.s["quests"]["items"][made[0]]["story_by"], "template")

    def test_abandon(self):
        qid = quests.top_up(self.w, None, {}, force=True)[0]
        self.assertEqual(quests.abandon(self.w, qid)[0], 200)
        self.assertEqual(quests.abandon(self.w, qid)[0], 409)
        self.assertEqual(quests.abandon(self.w, "q-999")[0], 404)
        self.w.chest_action(self.key_cid("ct-sock:ci-runner"), "accept", "x")
        self.w.chest_action(self.key_cid("ct-sock:exporter"), "accept", "x")
        self.assertEqual(self.w.s["quests"]["items"][qid]["status"], "abandoned")

    def test_agentic_xp_is_used_when_present(self):
        got = []

        class Ag:
            def xp(self, aid, n, why="", ref=None):
                got.append((aid, n, why))

            def decorate(self, out):
                pass

        self.w.agentic = Ag()
        qid = quests.top_up(self.w, None, {}, force=True)[0]
        self.w.chest_action(self.key_cid("ct-sock:ci-runner"), "accept", "x")
        self.w.chest_action(self.key_cid("ct-sock:exporter"), "accept", "x")
        self.assertEqual(self.w.s["quests"]["items"][qid]["status"], "done")
        self.assertIn(("agent-04", self.w.s["quests"]["items"][qid]["reward_xp"], "quest"), got)
        self.assertNotIn("crew_xp", self.w.s)

    def test_top_up_pacing(self):
        self.assertEqual(len(quests.top_up(self.w, None, {})), 1)
        self.assertEqual(quests.top_up(self.w, None, {}), [])  # too soon
        self.clock.t += quests.TOP_UP_GAP_S + 1
        self.assertEqual(len(quests.top_up(self.w, None, {})), 1)


if __name__ == "__main__":
    unittest.main()
