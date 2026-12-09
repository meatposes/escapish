"""H42 server tests: item 1 (Referee retry on backend failure), item 2 (rerule route),
item 3 (clear failure text), item 6 (rulebook old-shape rules file). The LLM is always faked -
nothing here contacts a backend, a search engine or the live game."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from escapish import proposals, referee, rulebook, world  # noqa: E402
from test_h28b import EVIL, ServerFixture  # noqa: E402  (HTTP admin-gate fixture)

PROP = {"id": "prop-1", "title": "read a file", "argv": [], "purpose": "see what is in /etc",
        "by": "crew", "kind": "test", "prescreen": {"tier": "T2", "reasons": []}}


class ScriptBrain:
    """chat() replays a scripted list of (text, err); an empty script keeps failing with a timeout.
    .c mirrors the real Brain's merged config (url/timeout) so failure text can be asserted."""

    def __init__(self, script=(), c=None, default_err="unreachable: timed out"):
        self.script, self.calls, self.default_err = list(script), 0, default_err
        self.c = {"url": "http://localhost:8000/v1", "timeout": 30, "api_key": "SUPERSECRET"} \
            if c is None else c

    def enabled(self):
        return True

    def _budget(self):
        return True

    def chat(self, messages, max_tokens=None):
        self.calls += 1
        if not self.script:
            return None, self.default_err
        return self.script.pop(0)


GOOD = json.dumps({"verdict": "reject", "what_it_does": "reads a file", "risks": ["could read secrets"]})


class RefereeRetryTests(unittest.TestCase):
    def ref(self, brain, per_hour=20):
        sleeps = []
        rf = referee.Referee(brain, {"agentic": {"referee_calls_per_hour": per_hour}},
                             clock=lambda: 1000.0, sleep=sleeps.append,
                             run_jail=lambda argv: {"ok": False, "out": "", "err": ""})
        return rf, sleeps

    def test_retry_classification(self):
        rt = referee._retryable
        self.assertTrue(rt("unreachable: timed out", 1))
        self.assertTrue(rt("unreachable: timed out", 2))
        self.assertFalse(rt("unreachable: timed out", 3))  # max 2 retries
        self.assertTrue(rt("http 500", 1))
        self.assertTrue(rt("http 503", 2))
        self.assertTrue(rt("http 429", 1))
        self.assertFalse(rt("http 401", 1))  # auth: never retried
        self.assertFalse(rt("http 404", 1))
        self.assertFalse(rt("brain disabled", 1))
        self.assertTrue(rt("malformed reply", 1))  # one retry is fine
        self.assertFalse(rt("malformed reply", 2))
        self.assertTrue(rt("empty reply", 1))
        self.assertTrue(referee._backend_fail("unreachable: connection refused"))
        self.assertFalse(referee._backend_fail("http 401"))
        self.assertFalse(referee._backend_fail(None))

    def test_backend_failure_retries_twice_with_backoff(self):
        b = ScriptBrain()  # script empty: every attempt times out
        rf, sleeps = self.ref(b)
        r = rf.rule(PROP)
        self.assertEqual(b.calls, 3)
        self.assertEqual(sleeps, [5, 20])
        self.assertEqual(r["attempts"], 3)
        self.assertEqual(r["fail"], "backend")
        self.assertEqual(r["verdict"], "ask")  # a failure never auto-approves
        self.assertFalse(r["valid"])

    def test_5xx_and_429_retry(self):
        for err in ("http 500", "http 502", "http 429"):
            b = ScriptBrain([(None, err)])
            rf, sleeps = self.ref(b)
            r = rf.rule(PROP)
            self.assertEqual(b.calls, 3, err)
            self.assertEqual(r["fail"], "backend", err)

    def test_retry_then_success(self):
        b = ScriptBrain([(None, "unreachable: timed out"), (GOOD, None)])
        rf, sleeps = self.ref(b)
        r = rf.rule(PROP)
        self.assertEqual(b.calls, 2)
        self.assertEqual(sleeps, [5])
        self.assertEqual(r["attempts"], 2)
        self.assertTrue(r["valid"])
        self.assertEqual(r["verdict"], "reject")

    def test_no_retry_on_4xx_or_disabled(self):
        for err, fail in (("http 401", "auth"), ("brain disabled", "disabled")):
            b = ScriptBrain([(None, err)])
            rf, sleeps = self.ref(b)
            r = rf.rule(PROP)
            self.assertEqual(b.calls, 1, err)
            self.assertEqual(sleeps, [], err)
            self.assertEqual(r["fail"], fail, err)
            self.assertEqual(r["verdict"], "ask")

    def test_malformed_reply_one_retry(self):
        b = ScriptBrain([(None, "malformed reply")], default_err="malformed reply")
        rf, sleeps = self.ref(b)
        r = rf.rule(PROP)
        self.assertEqual(b.calls, 2)
        self.assertEqual(sleeps, [5])
        self.assertEqual(r["fail"], "malformed")
        self.assertEqual(r["what_it_does"], "Ref Hound's answer was garbled.")

    def test_prose_answer_retried_once(self):
        b = ScriptBrain([("sure, sounds great!", None), ("still prose", None)])
        rf, sleeps = self.ref(b)
        r = rf.rule(PROP)
        self.assertEqual(b.calls, 2)
        self.assertEqual(r["fail"], "malformed")
        self.assertEqual(r["attempts"], 2)

    def test_budget_counts_each_attempt(self):
        b = ScriptBrain()
        rf, sleeps = self.ref(b, per_hour=3)
        rf.take_budget()  # what agentic.tick charges for the first attempt
        rf.rule(PROP)
        self.assertEqual(b.calls, 3)
        self.assertEqual(rf.budget_left(), 0)  # 1 by the tick + 2 retries: every attempt counted

    def test_retry_stops_when_budget_spent(self):
        b = ScriptBrain()
        rf, sleeps = self.ref(b, per_hour=1)
        rf.take_budget()  # tick's charge eats the whole hour
        r = rf.rule(PROP)
        self.assertEqual(b.calls, 1)  # no budget for a retry: stop, keep the failure
        self.assertEqual(sleeps, [])
        self.assertEqual(r["fail"], "backend")
        self.assertEqual(r["attempts"], 1)

    def test_success_costs_no_backoff(self):
        b = ScriptBrain([(GOOD, None)])
        rf, sleeps = self.ref(b)
        r = rf.rule(PROP)
        self.assertEqual(b.calls, 1)
        self.assertEqual(sleeps, [])
        self.assertEqual(r["attempts"], 1)
        self.assertTrue(r["valid"])


class FailureTextTests(unittest.TestCase):
    """Item 3: what the card says when the ruling failed."""

    def ref(self, brain):
        return referee.Referee(brain, {"agentic": {}}, clock=lambda: 1000.0, sleep=lambda s: None,
                               run_jail=lambda argv: {"ok": False, "out": "", "err": ""})

    def test_backend_text_names_host_timeout_tries(self):
        b = ScriptBrain()  # always times out
        r = self.ref(b).rule(PROP)
        self.assertIn("localhost:8000", r["what_it_does"])
        self.assertIn("30s", r["what_it_does"])
        self.assertIn("3 tries", r["what_it_does"])
        self.assertNotIn("SUPERSECRET", json.dumps(r))  # never the key, never the raw urllib text

    def test_malformed_text(self):
        b = ScriptBrain([(None, "malformed reply")], default_err="malformed reply")
        r = self.ref(b).rule(PROP)
        self.assertEqual(r["what_it_does"], "Ref Hound's answer was garbled.")

    def test_auth_text(self):
        b = ScriptBrain([(None, "http 401")])
        r = self.ref(b).rule(PROP)
        self.assertIn("rejected the request", r["what_it_does"])
        self.assertIn("[llm]", r["what_it_does"])

    def test_old_call_signature_still_works(self):
        r = referee.Referee.validate_ruling(None, {}, PROP)
        self.assertEqual(r["fail"], "malformed")
        self.assertEqual(r["verdict"], "ask")
        self.assertFalse(r["valid"])


class ReruleTests(unittest.TestCase):
    """Item 2: POST /api/proposals/<id>/rerule - re-ask after a FAILED ruling."""

    FAILED = {"verdict": "ask", "valid": False, "fail": "backend",
              "what_it_does": "Your LLM (localhost:8000) didn't answer within 30s after 3 tries.",
              "risks": [], "sources": [], "question": None, "read_only": False, "network": False,
              "research": [], "attempts": 3}

    def fixture(self):
        self.t = [1000.0]
        w = world.World(None, clock=lambda: self.t[0])
        props = proposals.Proposals(w, {"agentic": {}}, None, clock=lambda: self.t[0])
        p = {"id": "prop-0001", "by": "noodle", "kind": "probe", "title": "cat /etc/hostname",
             "argv": ["cat", "/etc/hostname"], "purpose": "why", "test": None, "cve": None,
             "chest": None, "pkg": None, "status": "awaiting_you",
             "prescreen": {"ok": True, "tier": "T2", "reasons": [], "argv": ["cat", "/etc/hostname"],
                           "lifted": []},
             "referee": dict(self.FAILED), "decision": None, "result": None, "outcome": None,
             "counts": True, "created": 1000.0, "updated": 1000.0}
        with w.lock:
            w.s["proposals"][p["id"]] = p
            w.s["prop_n"] = 1
        return w, props

    def set_ruling(self, w, props, pid, r):
        """apply_ruling() from the researching state, the way the agentic tick would."""
        props._save(props.w.s["proposals"][pid], status="researching")
        return props.apply_ruling(pid, r)

    def test_rerule_requeues_a_failed_ruling(self):
        w, props = self.fixture()
        code, body = props.rerule("prop-0001")
        self.assertEqual(code, 200)
        self.assertTrue(body["ok"])
        self.assertEqual(body["proposal"]["status"], "researching")
        self.assertEqual(props.w.s["proposals"]["prop-0001"]["rerule_at"], 1000.0)
        self.assertEqual(props.next_researching()["id"], "prop-0001")  # the tick will pick it up
        self.assertTrue(any("rule again" in json.dumps(e) for e in w.s.get("events", [])))

    def test_pre_h42_failure_is_requeued_at_start(self):
        # Failed before H42 tagged failures: the same text, no `fail` key. It sat awaiting you forever.
        w, props = self.fixture()
        r = props.w.s["proposals"]["prop-0001"]["referee"]
        r.pop("fail", None)
        r["what_it_does"] = "The Referee couldn't produce a ruling (unreachable: timed out)."
        self.assertEqual(props.requeue_legacy_failures(), 1)
        self.assertEqual(props.w.s["proposals"]["prop-0001"]["status"], "researching")
        self.assertEqual(props.w.s["proposals"]["prop-0001"]["referee"]["fail"], "backend")
        self.assertEqual(props.requeue_legacy_failures(), 0)  # no longer awaiting you

    def test_pre_h42_brain_disabled_is_left_alone(self):
        w, props = self.fixture()
        r = props.w.s["proposals"]["prop-0001"]["referee"]
        r.pop("fail", None)
        r["what_it_does"] = "The Referee couldn't produce a ruling (brain disabled)."
        self.assertEqual(props.requeue_legacy_failures(), 0)

    def test_reruled_proposal_takes_a_new_ruling(self):
        w, props = self.fixture()
        props.rerule("prop-0001")
        self.set_ruling(w, props, "prop-0001",
                        {"verdict": "reject", "valid": True, "network": False, "risks": ["could read secrets"]})
        self.assertEqual(props.w.s["proposals"]["prop-0001"]["status"], "rejected")

    def test_state_gates(self):
        # not awaiting you / ruling did not fail / no ruling at all -> 409
        w, props = self.fixture()
        props._save(props.w.s["proposals"]["prop-0001"], status="approved")
        self.assertEqual(props.rerule("prop-0001")[0], 409)
        w, props = self.fixture()
        props.w.s["proposals"]["prop-0001"]["referee"] = {"verdict": "approve", "valid": True}
        self.assertEqual(props.rerule("prop-0001")[0], 409)
        w, props = self.fixture()
        props.w.s["proposals"]["prop-0001"]["referee"] = None
        self.assertEqual(props.rerule("prop-0001")[0], 409)
        w, props = self.fixture()  # a disabled brain is not a backend failure: re-asking would just fail again
        props.w.s["proposals"]["prop-0001"]["referee"] = {"verdict": "ask", "valid": False, "fail": "disabled"}
        self.assertEqual(props.rerule("prop-0001")[0], 409)

    def test_unknown_id_is_404(self):
        w, props = self.fixture()
        self.assertEqual(props.rerule("prop-9999")[0], 404)

    def test_rate_limited_to_once_per_30s(self):
        w, props = self.fixture()
        self.assertEqual(props.rerule("prop-0001")[0], 200)
        self.set_ruling(w, props, "prop-0001", dict(self.FAILED))  # failed again, still awaiting you
        code, body = props.rerule("prop-0001")
        self.assertEqual(code, 429)
        self.assertIn("30", body["error"])
        self.t[0] += 31  # past the gap: asking again works
        self.assertEqual(props.rerule("prop-0001")[0], 200)


class ReruleHttpTests(ServerFixture):
    """The route itself: same admin gate as /decide (loopback client, foreign Host -> not admin)."""

    def test_rerule_needs_admin(self):
        code, out = self.req("POST", "/api/proposals/prop-1/rerule", {}, EVIL)
        self.assertEqual((code, out.get("code")), (403, "admin_required"))

    def test_rerule_route_is_wired(self):
        # loopback without a foreign Host is admin: the route runs and hits the agentic-off
        # guard (the bare fixture has no agentic layer), proving the route is wired, not a 404 miss.
        code, out = self.req("POST", "/api/proposals/prop-1/rerule", {})
        self.assertEqual(code, 503)
        self.assertIn("agentic", out["error"])


class OldShapeRulesTests(unittest.TestCase):
    """H42 item 6: A playtest world had a rules file written before 'retired_findings'
    existed; the review thread died with KeyError 'retired_findings' (rulebook.py ~515).
    state() must default every rules key the code reads, on load."""

    OLD = {"severity_overrides": {}, "refresh": {}, "playbook_amendments": {}, "retired_learned": []}

    def test_state_defaults_missing_rules_keys(self):
        s = {"rulebook": {"rules": dict(self.OLD), "pending": [], "history": []}}
        rules = rulebook.state(s)["rules"]
        for k in ("severity_overrides", "refresh", "playbook_amendments",
                  "retired_learned", "retired_findings", "quest_templates"):
            self.assertIn(k, rules)
        self.assertEqual(rules["retired_findings"], [])
        self.assertEqual(rules["quest_templates"], [])

    def test_state_keeps_existing_values(self):
        old = dict(self.OLD)
        old["refresh"] = {"stew": 900}
        s = {"rulebook": {"rules": old}}
        rules = rulebook.state(s)["rules"]
        self.assertEqual(rules["refresh"], {"stew": 900})

    def test_retire_finding_on_old_shape_no_keyerror(self):
        # the exact crash path: apply_diff indexes rules["retired_findings"] directly.
        s = {"rulebook": {"rules": dict(self.OLD)}}
        rules = rulebook.state(s)["rules"]
        rulebook.apply_diff(rules, "retire", {"finding": "f-1", "title": "ghost"})
        self.assertEqual(rules["retired_findings"], [{"id": "f-1", "title": "ghost"}])

    def test_minimal_old_shape(self):
        s = {"rulebook": {"rules": {"severity_overrides": {"find:x": {"severity": "low"}}}}}
        rules = rulebook.state(s)["rules"]
        self.assertEqual(rules["severity_overrides"]["find:x"]["severity"], "low")
        rulebook.apply_diff(rules, "quest_template", {"template": {"id": "q1"}})
        self.assertEqual(rules["quest_templates"], [{"id": "q1"}])

    def test_two_old_shape_states_do_not_share_mutable_defaults(self):
        s1 = {"rulebook": {"rules": dict(self.OLD)}}
        s2 = {"rulebook": {"rules": dict(self.OLD)}}
        r1, r2 = rulebook.state(s1)["rules"], rulebook.state(s2)["rules"]
        r1["retired_findings"].append({"id": "x"})
        self.assertEqual(r2["retired_findings"], [])


if __name__ == "__main__":
    unittest.main()