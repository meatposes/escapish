"""Metrics recorder (docs/GAME_SYSTEMS.md §4). Run: python3 -m unittest discover -s server/tests"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from escapish import checks, metrics, world  # noqa: E402


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def F(key, sev="high", deps=("listen",)):
    return checks.F(key, sev, "title " + key, "self:net:x", list(deps), "evidence " + key, "explain", "fix")


class MetricsTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.w = world.World(None, clock=self.clock)
        self.findings = []
        p = mock.patch.object(checks, "run_all", lambda d: list(self.findings))
        p.start()
        self.addCleanup(p.stop)

    def run_recipe(self, rid="listen", data=None):
        self.clock.t += 60
        return self.w.apply(rid, {"data": data or {}, "buildings": []}, None, "network")

    def test_recipe_runs_and_output_changes(self):
        self.run_recipe(data={"a": 1})
        self.run_recipe(data={"a": 1})
        self.run_recipe(data={"a": 2})
        self.run_recipe(data={"a": 2})
        r = self.w.s["metrics"]["recipes"]["listen"]
        self.assertEqual((r["runs"], r["changed"], r["unchanged_streak"]), (4, 1, 1))

    def test_check_lifecycle_counters(self):
        self.findings = [F("svc-x:a")]
        self.run_recipe()
        cid = next(iter(self.w.s["chests"]))
        k = self.w.s["metrics"]["checks"]["svc-x:a"]
        self.assertEqual(k["fired"], 1)
        self.w.chest_action(cid, "fix")
        self.findings = []
        self.run_recipe()
        self.assertEqual(k["fixed_verified"], 1)
        self.assertEqual(k["fix_claimed"], 1)
        self.findings = [F("svc-x:a")]
        self.run_recipe()
        self.assertEqual((k["reopened"], k["fired"]), (1, 2))
        self.findings = []
        self.run_recipe()
        self.assertEqual(k["auto_resolved"], 1)

    def test_accept_records_justifications(self):
        self.findings = [F("ct-root:cadvisor")]
        self.run_recipe()
        cid = next(iter(self.w.s["chests"]))
        for i in range(3):
            self.assertEqual(self.w.chest_action(cid, "accept", "monitoring exporter needs host access %d" % i)[0], 200)
        k = self.w.s["metrics"]["checks"]["ct-root:cadvisor"]
        self.assertEqual(k["accepted"], 3)
        self.assertEqual(len(k["justifications"]), 3)
        self.assertEqual(k["justifications"][0]["severity"], "high")
        self.assertEqual(self.w.chest_action(cid, "accept", "")[0], 400)
        self.assertEqual(k["accepted"], 3)

    def test_agent_outcomes_from_proposals(self):
        self.w.s["proposals"] = {
            "prop-1": {"id": "prop-1", "by": "agent-02", "kind": "probe", "argv": ["nmap", "-sV"], "status": "denied",
                       "decision": {"by": "you", "choice": "deny"}},
            "prop-2": {"id": "prop-2", "by": "agent-02", "kind": "probe", "argv": ["/usr/bin/nmap"], "status": "rejected"},
            "prop-3": {"id": "prop-3", "by": "agent-02", "kind": "probe", "argv": ["ls"], "status": "done",
                       "decision": {"by": "policy", "choice": "once"}}}
        o = metrics.agent_outcomes(self.w.s)["agent-02"]
        self.assertEqual((o["denied"], o["rejected"], o["approved"]), (1, 1, 1))
        self.assertEqual(o["tools"]["nmap"], {"total": 2, "denied": 1, "rejected": 1, "approved": 0})
        self.assertEqual(metrics.agent_stats(self.w.s, "agent-02")["denied"], 1)

    def test_metrics_persist_with_the_world(self):
        import json
        import tempfile
        d = tempfile.mkdtemp()
        p = os.path.join(d, "w.json")
        w = world.World(p, clock=self.clock)
        w.apply("listen", {"data": {"x": 1}}, None, "network")
        w.save(force=True)
        with open(p) as f:
            self.assertEqual(json.load(f)["metrics"]["recipes"]["listen"]["runs"], 1)


if __name__ == "__main__":
    unittest.main()
