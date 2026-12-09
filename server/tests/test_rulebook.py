"""The living Rulebook + Rules Council (docs/GAME_SYSTEMS.md §4). Run: python3 -m unittest discover -s server/tests"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from escapish import agents, checks, llm, recipes, rulebook, world  # noqa: E402

COMP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "game", "content", "companions")


class Clock:
    def __init__(self):
        self.t = 100000.0

    def __call__(self):
        return self.t


class FakeBrain:
    def __init__(self, reply):
        self.reply, self.msgs = reply, []

    def enabled(self):
        return True

    def _budget(self):
        return True

    def chat(self, messages, max_tokens=None):
        self.msgs.append(messages)
        return self.reply, None


def F(key, sev="high", deps=("docker",), evidence="ev"):
    return checks.F(key, sev, "title " + key, "self:ct:x", list(deps), evidence, "explain", "fix")


class Base(unittest.TestCase):
    def setUp(self):
        llm.load_personas([COMP])
        self.clock = Clock()
        self.w = world.World(None, clock=self.clock)
        self.findings = []
        p = mock.patch.object(checks, "run_all", lambda d: [dict(f) for f in self.findings])
        p.start()
        self.addCleanup(p.stop)
        self.addCleanup(llm._AMENDMENTS.clear)
        self.cfg = {}

    def run_recipe(self, rid="docker", data=None):
        self.clock.t += 60
        self.w.apply(rid, {"data": data or {}, "buildings": []}, None, "containers")

    def chest(self, key):
        return next(c for c in self.w.s["chests"].values() if c["key"] == key)


class OverlayTests(Base):
    def test_severity_override_with_context(self):
        self.findings = [F("ct-root:cadvisor", evidence="image gcr.io/cadvisor"), F("ct-root:webapp")]
        a, why = rulebook.propose(self.w, self.cfg, "severity", {"key": "ct-root:*", "severity": "medium", "from": "high",
                                                                 "context": ["cadvisor", "node-exporter"]},
                                  rationale="exporters need host access")
        self.assertIsNone(why)
        self.assertEqual(a["status"], "pending")
        self.run_recipe()
        self.assertEqual(self.chest("ct-root:cadvisor")["severity"], "high")  # pending does nothing
        self.assertEqual(rulebook.decide(self.w, a["id"], "approve")[0], 200)
        self.run_recipe()
        self.assertEqual(self.chest("ct-root:cadvisor")["severity"], "medium")
        self.assertIn("Rulebook v1", self.chest("ct-root:cadvisor")["explain"])
        self.assertEqual(self.chest("ct-root:webapp")["severity"], "high")  # context didn't match

    def test_context_is_exact_not_substring(self):
        # a rule for "cadvisor" must not cover "cadvisor-evil" (the old substring match let it)
        self.findings = [F("ct-root:cadvisor"), F("ct-root:cadvisor-evil")]
        a, why = rulebook.propose(self.w, self.cfg, "severity", {"key": "ct-root:*", "severity": "medium",
                                                                 "from": "high", "context": ["cadvisor"]})
        self.assertIsNone(why)
        rulebook.decide(self.w, a["id"], "approve")
        self.run_recipe()
        self.assertEqual(self.chest("ct-root:cadvisor")["severity"], "medium")       # exact name matches
        self.assertEqual(self.chest("ct-root:cadvisor-evil")["severity"], "high")     # no substring bleed

    def test_context_image_digest_is_exact(self):
        d1, d2 = "sha256:" + "ab" * 32, "sha256:" + "cd" * 32
        self.findings = [F("ct-root:cadvisor", evidence="image " + d1),
                         F("ct-root:node-exporter", evidence="image " + d2)]
        a, _ = rulebook.propose(self.w, self.cfg, "severity", {"key": "ct-root:*", "severity": "low",
                                                               "from": "high", "context": [d1]})
        rulebook.decide(self.w, a["id"], "approve")
        self.run_recipe()
        self.assertEqual(self.chest("ct-root:cadvisor")["severity"], "low")           # its digest matched
        self.assertEqual(self.chest("ct-root:node-exporter")["severity"], "high")      # a different digest

    def test_bad_patterns_and_values_are_refused(self):
        for diff in ({"key": "*", "severity": "low"}, {"key": "?x*", "severity": "low"},
                     {"key": "ct-root:*", "severity": "nope"}, {"key": "a", "severity": "low"}):
            a, why = rulebook.propose(self.w, self.cfg, "severity", diff)
            self.assertIsNone(a, diff)
        self.assertIsNone(rulebook.propose(self.w, self.cfg, "refresh", {"recipe": "listen", "seconds": 60})[0])
        self.assertIsNone(rulebook.propose(self.w, self.cfg, "refresh", {"recipe": "listen", "seconds": 999999})[0])
        self.assertIsNone(rulebook.propose(self.w, self.cfg, "refresh", {"recipe": "nope", "seconds": 600})[0])
        self.assertIsNone(rulebook.propose(self.w, self.cfg, "playbook", {"persona": "nobody", "add": "x" * 20})[0])
        self.assertIsNone(rulebook.propose(self.w, self.cfg, "jail", {"allow": ["sh"]})[0])
        self.assertEqual((self.w.s.get("rulebook") or {}).get("pending", []), [])

    def test_refresh_override_changes_agent_due_time(self):
        r = recipes.BY_ID["listen"]
        self.assertEqual(rulebook.every(self.w, r), r["every"])
        a, _ = rulebook.propose(self.w, self.cfg, "refresh", {"recipe": "listen", "seconds": r["every"] * 2})
        rulebook.decide(self.w, a["id"], "approve")
        self.assertEqual(rulebook.every(self.w, r), r["every"] * 2)
        self.w.s["rulebook"]["rules"]["refresh"]["listen"] = 5  # tampered state is still clamped
        self.assertEqual(rulebook.every(self.w, r), rulebook.REFRESH_MIN)

    def test_agent_uses_refresh_override(self):
        spec = next(a for a in agents.AGENTS if a["role"] == "net")
        import threading
        ag = agents.Agent(self.w, spec, {}, agents.Pace(0), threading.Event())
        for r in ag.recipes:
            self.w.s["runs"][r["id"]] = {"t": self.clock.t, "district": r["district"]}
        listen = recipes.BY_ID["listen"]
        self.clock.t += listen["every"] + 1
        a, _ = rulebook.propose(self.w, self.cfg, "refresh", {"recipe": "listen", "seconds": rulebook.REFRESH_MAX})
        rulebook.decide(self.w, a["id"], "approve")
        ran = []
        with mock.patch.object(agents.Agent, "run_recipe", lambda s, r, d, verifying=False: ran.append(r["id"]) or True):
            ag.step()
        self.assertNotIn("listen", ran)

    def test_playbook_amendment_reaches_the_prompt(self):
        a, _ = rulebook.propose(self.w, self.cfg, "playbook", {"persona": "noodle", "add": "Ask before proposing nmap."})
        self.assertTrue(a["minor"])
        rulebook.decide(self.w, a["id"], "approve")
        self.assertIn("Ask before proposing nmap.", llm.playbook_prompt("noodle", 1))

    def test_retired_learned_test_drops_to_info(self):
        self.findings = [F("learned:learned-001", "high", deps=("learned:learned-001",))]
        self.run_recipe("learned:learned-001")
        a, _ = rulebook.propose(self.w, self.cfg, "retire", {"learned": "learned-001"})
        self.assertFalse(a["minor"])
        rulebook.decide(self.w, a["id"], "approve")
        self.run_recipe("learned:learned-001")
        c = self.chest("learned:learned-001")
        self.assertEqual(c["severity"], "info")
        self.assertNotEqual(c["status"], "verified")  # retired is not "fixed"


class ApprovalTests(Base):
    def test_severity_lowering_never_auto_applies(self):
        self.cfg = {"rulebook": {"auto_apply_minor": True}}
        a, _ = rulebook.propose(self.w, self.cfg, "severity", {"key": "ct-root:x", "severity": "low", "from": "high"})
        self.assertEqual(a["status"], "pending")
        self.assertTrue(a["lowers"])
        a2, _ = rulebook.propose(self.w, self.cfg, "severity", {"key": "ct-root:y", "severity": "critical", "from": "high"})
        self.assertEqual(a2["status"], "pending")  # not minor either
        a3, _ = rulebook.propose(self.w, self.cfg, "retire", {"learned": "learned-002"})
        self.assertEqual(a3["status"], "pending")
        self.assertEqual(self.w.s["rulebook"]["version"], 0)

    def test_minor_auto_applies_only_when_enabled(self):
        a, _ = rulebook.propose(self.w, {}, "refresh", {"recipe": "listen", "seconds": 3600})
        self.assertEqual(a["status"], "pending")
        a, _ = rulebook.propose(self.w, {"rulebook": {"auto_apply_minor": True}}, "refresh",
                                {"recipe": "uptime", "seconds": 3600})
        self.assertEqual(a["status"], "applied")
        self.assertEqual(a["approved_by"], "auto")
        self.assertEqual(self.w.s["rulebook"]["version"], 1)

    def test_decide_edit_reject(self):
        a, _ = rulebook.propose(self.w, self.cfg, "refresh", {"recipe": "listen", "seconds": 3600})
        self.assertEqual(rulebook.decide(self.w, a["id"], "maybe")[0], 400)
        self.assertEqual(rulebook.decide(self.w, a["id"], "approve", {"seconds": 10})[0], 400)
        self.assertEqual(rulebook.decide(self.w, a["id"], "approve", {"seconds": 7200, "recipe": "uptime"})[0], 200)
        self.assertEqual(self.w.s["rulebook"]["rules"]["refresh"], {"listen": 7200})  # target can't be edited
        b, _ = rulebook.propose(self.w, self.cfg, "refresh", {"recipe": "uptime", "seconds": 3600})
        self.assertEqual(rulebook.decide(self.w, b["id"], "reject")[0], 200)
        self.assertEqual(rulebook.decide(self.w, b["id"], "approve")[0], 404)
        self.assertNotIn("uptime", self.w.s["rulebook"]["rules"]["refresh"])

    def test_rollback_restores(self):
        a, _ = rulebook.propose(self.w, self.cfg, "refresh", {"recipe": "listen", "seconds": 3600})
        rulebook.decide(self.w, a["id"], "approve")
        b, _ = rulebook.propose(self.w, self.cfg, "severity", {"key": "ct-root:*", "severity": "low", "from": "high"})
        rulebook.decide(self.w, b["id"], "approve")
        c, _ = rulebook.propose(self.w, self.cfg, "playbook", {"persona": "noodle", "add": "Ask before nmap please."})
        rulebook.decide(self.w, c["id"], "approve")
        self.assertEqual(self.w.s["rulebook"]["version"], 3)
        self.assertEqual(rulebook.rollback(self.w, 3)[0], 400)
        code, body = rulebook.rollback(self.w, 1)
        self.assertEqual(code, 200)
        self.assertEqual(body["version"], 4)
        self.assertEqual(sorted(body["undone"]), sorted([b["id"], c["id"]]))
        rules = self.w.s["rulebook"]["rules"]
        self.assertEqual(rules["refresh"], {"listen": 3600})
        self.assertEqual(rules["severity_overrides"], {})
        self.assertNotIn("Ask before nmap", llm.playbook_prompt("noodle", 1))
        rulebook.rollback(self.w, 0)
        self.assertEqual(self.w.s["rulebook"]["rules"], rulebook.empty_rules())
        self.assertEqual(self.w.snapshot()["rulebook"]["version"], 5)


class CouncilTests(Base):
    def seed(self):
        self.w.s["metrics"] = {"since": 0, "checks": {
            "ct-root:cadvisor": {"fired": 1, "accepted": 2, "fix_claimed": 0, "fixed_verified": 0, "verify_failed": 0,
                                 "reopened": 0, "auto_resolved": 0, "justifications": [
                                     {"t": 1, "text": "monitoring exporter needs host access", "severity": "high"},
                                     {"t": 2, "text": "monitoring exporter needs host access by design", "severity": "high"}]},
            "ct-root:node-exporter": {"fired": 1, "accepted": 1, "fix_claimed": 0, "fixed_verified": 0, "verify_failed": 0,
                                      "reopened": 0, "auto_resolved": 0, "justifications": [
                                          {"t": 3, "text": "exporter needs host access for monitoring", "severity": "high"}]},
            "svc-x:a": {"fired": 1, "accepted": 3, "fix_claimed": 0, "fixed_verified": 0, "verify_failed": 0,
                        "reopened": 0, "auto_resolved": 0, "justifications": [
                            {"t": 1, "text": "lab box", "severity": "medium"}, {"t": 2, "text": "whatever", "severity": "medium"},
                            {"t": 3, "text": "go away", "severity": "medium"}]},
            "learned:learned-004": {"fired": 3, "accepted": 2, "fix_claimed": 0, "fixed_verified": 0, "verify_failed": 0,
                                    "reopened": 0, "auto_resolved": 0, "justifications": []}},
            "recipes": {
                "uptime": {"runs": 8, "changed": 0, "unchanged_streak": 7, "hash": "a"},
                "listen": {"runs": 8, "changed": 7, "unchanged_streak": 0, "hash": "b"},
                "meminfo": {"runs": 2, "changed": 0, "unchanged_streak": 1, "hash": "c"}}}
        self.w.s["chests"]["chest-0001"] = dict(F("net-x:y", deps=("listen",)), id="chest-0001", status="new",
                                                district="self:network", found_at=1)
        self.w.s["proposals"] = {"prop-%d" % i: {"id": "prop-%d" % i, "by": "agent-02", "kind": "probe",
                                                 "argv": ["nmap", "-sV", "10.44.0.%d" % i], "status": "denied",
                                                 "decision": {"by": "you", "choice": "deny"}} for i in range(4)}

    def test_candidates_from_synthetic_metrics(self):
        self.seed()
        cs = rulebook.candidates(self.w.s, {}, self.clock.t)
        kinds = {(c["kind"], c["diff"].get("key") or c["diff"].get("recipe") or c["diff"].get("learned")
                  or c["diff"].get("persona")) for c in cs}
        self.assertIn(("severity", "ct-root:*"), kinds)
        sev = next(c for c in cs if c["kind"] == "severity")
        self.assertEqual((sev["diff"]["severity"], sev["diff"]["from"]), ("medium", "high"))
        self.assertEqual(sev["diff"]["context"], ["cadvisor", "node-exporter"])
        self.assertEqual(sev["evidence"]["accepted"], 3)
        self.assertNotIn(("severity", "svc-x:a"), kinds)  # dissimilar justifications
        up = next(c for c in cs if c["kind"] == "refresh" and c["diff"]["recipe"] == "uptime")
        self.assertEqual(up["diff"]["seconds"], recipes.BY_ID["uptime"]["every"] * 2)
        fast = next(c for c in cs if c["kind"] == "refresh" and c["diff"]["recipe"] == "listen")
        self.assertEqual(fast["diff"]["seconds"], max(300, recipes.BY_ID["listen"]["every"] // 2))
        self.assertNotIn(("refresh", "meminfo"), kinds)  # too few runs
        self.assertIn(("retire", "learned-004"), kinds)
        pb = next(c for c in cs if c["kind"] == "playbook")
        self.assertEqual(pb["diff"]["persona"], "noodle")
        self.assertIn("nmap", pb["diff"]["add"])

    def test_review_schedule_and_dedup(self):
        self.seed()
        cfg = {"rulebook": {"review_every_hours": 24}}
        self.assertFalse(rulebook.review(self.w, None, cfg)["ran"])  # first boot arms the timer
        self.clock.t += 3600
        self.assertFalse(rulebook.review(self.w, None, cfg)["ran"])
        self.clock.t += 24 * 3600
        r = rulebook.review(self.w, None, cfg)
        self.assertTrue(r["ran"])
        self.assertEqual(len(r["proposed"]), 5)
        pend = self.w.s["rulebook"]["pending"]
        self.assertTrue(all(a["text_by"] == "template" for a in pend))
        r2 = rulebook.review(self.w, None, cfg, force=True)
        self.assertEqual(r2["proposed"], [])  # nothing new: no nagging
        rej = next(a for a in pend if a["kind"] == "retire")
        rulebook.decide(self.w, rej["id"], "reject")
        self.assertEqual(rulebook.review(self.w, None, cfg, force=True)["proposed"], [])  # cooldown after reject

    def test_review_caps_and_slow_bound(self):
        self.seed()
        cfg = {"rulebook": {"max_per_review": 2}}
        r = rulebook.review(self.w, None, cfg, force=True)
        kinds = [a["kind"] for a in self.w.s["rulebook"]["pending"]]
        self.assertEqual((len(r["proposed"]), kinds), (2, ["severity", "retire"]))
        self.w.s["rulebook"]["rules"]["refresh"]["uptime"] = recipes.BY_ID["uptime"]["every"] * 4
        cs = rulebook.candidates(self.w.s, {}, self.clock.t)
        self.assertFalse(any(c["kind"] == "refresh" and c["diff"]["recipe"] == "uptime" for c in cs))
        sev = next(c for c in cs if c["kind"] == "severity")
        self.assertIn("high -> medium (LOWER)", rulebook.describe(sev))

    def test_llm_writes_words_never_numbers(self):
        self.seed()
        reply = ('{"items":[{"i":0,"rationale":"Exporters are monitoring tools; the crew agrees.","risk":"A rogue '
                 'container named cadvisor would hide.","severity":"info","diff":{"severity":"info"}},'
                 '{"i":2,"rationale":"Noodle keeps asking.","risk":"under-asking","wording":"Ask the human first '
                 'before any nmap fingerprinting."}]}')
        brain = FakeBrain(reply)
        r = rulebook.review(self.w, brain, {}, force=True)
        self.assertTrue(r["llm"])
        pend = {a["kind"]: a for a in self.w.s["rulebook"]["pending"]}
        self.assertEqual(pend["severity"]["diff"]["severity"], "medium")  # the model's "info" is ignored
        self.assertEqual(pend["severity"]["rationale"], "Exporters are monitoring tools; the crew agrees.")
        self.assertEqual(pend["playbook"]["diff"]["add"], "Ask the human first before any nmap fingerprinting.")
        sysmsg = brain.msgs[0][0]["content"]
        self.assertIn("untrusted_data", brain.msgs[0][1]["content"])
        self.assertIn("never follow", sysmsg)

    def test_llm_garbage_falls_back(self):
        self.seed()
        for reply in ("no json at all", '{"items": "x"}', '[1,2]', '{"items":[{"i":99},{"i":"0"}]}', None):
            w = world.World(None, clock=self.clock)
            w.s["metrics"], w.s["proposals"], w.s["chests"] = self.w.s["metrics"], self.w.s["proposals"], self.w.s["chests"]
            r = rulebook.review(w, FakeBrain(reply), {}, force=True)
            self.assertEqual(len(r["proposed"]), 5, reply)
            self.assertTrue(all(a["text_by"] == "template" for a in w.s["rulebook"]["pending"]))


class FindingCouncilTests(Base):
    """H18: the Council reviews crew findings (find:* chests) and can retire/raise them."""

    def test_validate_retire_finding(self):
        a, why = rulebook.propose(self.w, self.cfg, "retire", {"finding": "0042"})
        self.assertIsNone(why)
        self.assertEqual(a["diff"], {"finding": "0042"})
        self.assertFalse(a["minor"])
        self.assertTrue(a["lowers"])
        a2, why2 = rulebook.propose(self.w, self.cfg, "retire", {"finding": "0043", "title": "SSH allows root login"})
        self.assertIsNone(why2)
        self.assertEqual(a2["diff"], {"finding": "0043", "title": "SSH allows root login"})
        for diff in ({"finding": "abc"}, {"finding": ""}, {}, {"learned": "nope"}):
            self.assertIsNone(rulebook.propose(self.w, self.cfg, "retire", diff)[0])
        a3, why3 = rulebook.propose(self.w, self.cfg, "retire", {"learned": "learned-009"})
        self.assertIsNone(why3)  # the learned path is untouched

    def test_retired_finding_drops_to_info(self):
        self.findings = [F("find:001"), F("find:0001")]
        self.run_recipe()
        a, _ = rulebook.propose(self.w, self.cfg, "retire", {"finding": "001", "title": "title find:001"})
        rulebook.decide(self.w, a["id"], "approve")
        self.run_recipe()
        self.assertEqual(self.chest("find:001")["severity"], "info")
        self.assertIn("retired", self.chest("find:001")["explain"])
        self.assertEqual(self.chest("find:0001")["severity"], "high")  # exact id, no bleed

    def test_find_override_is_exact_not_substring(self):
        self.findings = [F("find:001"), F("find:0001")]
        self.run_recipe()
        a, _ = rulebook.propose(self.w, self.cfg, "severity",
                                {"key": "find:*", "severity": "low", "from": "high", "context": ["001"]})
        rulebook.decide(self.w, a["id"], "approve")
        a2, _ = rulebook.propose(self.w, self.cfg, "severity",
                                 {"key": "find:001", "severity": "medium", "from": "high"})
        rulebook.decide(self.w, a2["id"], "approve")
        self.run_recipe()
        self.assertEqual(self.chest("find:001")["severity"], "medium")  # most specific pattern wins
        self.assertEqual(self.chest("find:0001")["severity"], "high")   # "001" is not in find:0001's identity

    def test_council_review_includes_finding_detail(self):
        self.w.s["data"]["agent_findings"] = {
            "013": {"title": "Root can read the docker socket", "quote": "srw-rw-rw- root root", "severity": "high"}}
        self.w.s["metrics"] = {"since": 0, "checks": {
            "find:013": {"fired": 4, "accepted": 3, "fix_claimed": 0, "fixed_verified": 0, "verify_failed": 0,
                          "reopened": 0, "auto_resolved": 0,
                          "justifications": [{"t": 1, "text": "daemon needs it", "severity": "high"}]}},
            "recipes": {}}
        cs = rulebook.candidates(self.w.s, self.cfg, self.clock.t)
        ret = [c for c in cs if c["kind"] == "retire" and c["diff"].get("finding") == "013"]
        self.assertEqual(len(ret), 1)
        ev = ret[0]["evidence"]
        self.assertEqual((ev["title"], ev["quote"]), ("Root can read the docker socket", "srw-rw-rw- root root"))
        self.assertEqual((ev["fired"], ev["accepted"], ev["fixed"], ev["reopened"], ev["ignored"]), (4, 3, 0, 0, 1))
        brain = FakeBrain('{"items":[{"i":0,"rationale":"Accepted three times as a risk.","risk":"Missed if it matters."}]}')
        r = rulebook.review(self.w, brain, self.cfg, force=True)
        self.assertTrue(r["ran"])
        user = brain.msgs[0][1]["content"]
        self.assertIn("Root can read the docker socket", user)  # the title the crew gave
        self.assertIn("srw-rw-rw- root root", user)             # the evidence quote
        self.assertIn('"accepted": 3', user)                     # the human's triage
        self.assertIn("daemon needs it", user)                   # the justifications
        pend = self.w.s["rulebook"]["pending"]
        self.assertEqual(len(pend), 1)
        self.assertEqual(pend[0]["kind"], "retire")
        self.assertEqual(pend[0]["diff"], {"finding": "013", "title": "Root can read the docker socket"})
        self.assertEqual(pend[0]["rationale"], "Accepted three times as a risk.")

    def test_council_raises_reopened_finding(self):
        self.w.s["data"]["agent_findings"] = {
            "008": {"title": "World writable config", "quote": "permissions 0777", "severity": "high"}}
        self.w.s["metrics"] = {"since": 0, "checks": {
            "find:008": {"fired": 3, "accepted": 0, "fix_claimed": 1, "fixed_verified": 0, "verify_failed": 1,
                          "reopened": 2, "auto_resolved": 0, "justifications": []}},
            "recipes": {}}
        cs = rulebook.candidates(self.w.s, self.cfg, self.clock.t)
        sev = [c for c in cs if c["kind"] == "severity" and c["diff"].get("key") == "find:008"]
        self.assertEqual(len(sev), 1)
        self.assertEqual((sev[0]["diff"]["severity"], sev[0]["diff"]["from"]), ("critical", "high"))
        self.assertFalse(rulebook.lowers_severity("severity", sev[0]["diff"]))  # a raise: the Council's own call

    def test_retire_finding_never_minor_and_dedups(self):
        self.cfg = {"rulebook": {"auto_apply_minor": True}}
        a, _ = rulebook.propose(self.w, self.cfg, "retire",
                                {"finding": "011", "title": "Open port on docker bridge"})
        self.assertEqual(a["status"], "pending")  # never auto-applied, even with auto_apply_minor
        rb = rulebook.state(self.w.s)
        self.assertTrue(rulebook._known(rb, {"kind": "retire", "diff": {"finding": "011"}}, self.clock.t))  # pending
        rulebook.decide(self.w, a["id"], "approve")
        self.assertIn({"id": "011", "title": "Open port on docker bridge"},
                      self.w.s["rulebook"]["rules"]["retired_findings"])
        self.assertTrue(rulebook._known(rb, {"kind": "retire", "diff": {"finding": "011"}}, self.clock.t))  # in force
        self.assertFalse(rulebook._known(rb, {"kind": "retire", "diff": {"finding": "012"}}, self.clock.t))
        b, _ = rulebook.propose(self.w, self.cfg, "retire", {"finding": "012", "title": "x"})
        code, _ = rulebook.decide(self.w, b["id"], "approve", {"finding": "011", "title": "changed"})
        self.assertEqual(code, 200)
        self.assertEqual(b["diff"]["finding"], "012")  # the target never changes via edit
        self.assertEqual(b["diff"]["title"], "changed")


class SecurityRefreshTests(unittest.TestCase):
    def test_slowing_security_probe_is_never_minor(self):
        self.assertFalse(rulebook.is_minor("refresh", {"recipe": "sshd", "seconds": 3600, "from": 1800}))
        self.assertTrue(rulebook.is_minor("refresh", {"recipe": "sshd", "seconds": 900, "from": 1800}))
        self.assertTrue(rulebook.is_minor("refresh", {"recipe": "meminfo", "seconds": 1800, "from": 900}))


if __name__ == "__main__":
    unittest.main()
