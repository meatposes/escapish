"""H48: approved once means approved for that kind of command (shapes), re-test without
asking when nothing changed (refresh), grouped chests/asks, per-type profiles.
Fakes come from test_agentic (Rig, PS, FakeSandbox); no network, no docker, no LLM."""
import ipaddress
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from escapish import checks, proposals, world  # noqa: E402
from test_agentic import FakeSandbox, PS, Rig  # noqa: E402

NETS = [ipaddress.ip_network("192.0.2.0/24")]
J20 = ["journalctl", "-u", "ssh", "-n", "20"]  # T2 with the fake prescreen
J50 = ["journalctl", "-u", "ssh", "-n", "50"]  # same shape, different number
APPROVE = {"verdict": "approve", "valid": True, "what_it_does": "reads the journal", "risks": [], "sources": []}


def make_props(autonomy="ask", t=None):
    """A Proposals on a fresh world with the fake prescreen + fake sandbox."""
    t = t if t is not None else [1000.0]
    w = world.World(None, clock=lambda: t[0])
    w.s["data"]["lans"] = ["192.0.2.0/24"]
    sb = FakeSandbox()
    pr = proposals.Proposals(w, {"agentic": {"autonomy": autonomy}}, sb,
                             jail_run=lambda argv: {"argv": argv, "ok": True, "rc": 0, "out": "", "ms": 1,
                                                    "error": None},
                             run_host=lambda argv, timeout=20: {"argv": argv, "ok": True, "rc": 0, "out": "",
                                                                "ms": 1, "error": None},
                             prescreen=lambda argv, purpose, nets, **kw: PS(argv, purpose, nets, **kw))
    return w, pr, sb


class ShapeUnit(unittest.TestCase):
    def test_numbers_ports_pid_lists_are_n(self):
        a = proposals.shape(["ss", "-tlnp", "sport", "=", ":8080"])
        self.assertEqual(a, ("ss", ("-tlnp",), ("sport", "=", ":<n>")))
        b = proposals.shape(["ss", "-tlnp", "sport", "=", ":9090"])
        self.assertEqual(a, b)  # the live-world case: same kind, different port
        self.assertEqual(proposals.shape(["kill", "-TERM", "1234", "5678"])[2], ("<n>", "<n>"))

    def test_paths_are_parent_folder(self):
        self.assertEqual(proposals.shape(["cat", "/etc/hosts"])[2][0], ["<dir>", "/etc"])
        self.assertEqual(proposals.shape(["cat", "/srv/app/config/a.conf"])[2][0], ["<dir>", "/srv/app/config"])

    def test_literals_and_flags(self):
        self.assertEqual(proposals.shape(["nginx", "-V"])[1:], (("-V",), ()))
        self.assertEqual(proposals.shape(["grep", "-in", "server_tokens", "x.conf"])[2], ("server_tokens", "x.conf"))
        self.assertIsNone(proposals.shape([]))
        self.assertIsNone(proposals.shape(None))

    def test_subfolder_matches_approved_parent(self):
        old = proposals.shape(["cat", "/srv/app/config/a.conf"])
        deeper = proposals.shape(["cat", "/srv/app/config/deep/b.conf"])
        self.assertTrue(proposals._shape_matches(deeper, old))  # a folder below it
        self.assertTrue(proposals._shape_matches(old, proposals.shape(["cat", "/srv/app/config/c.conf"])))
        other = proposals.shape(["cat", "/etc/hosts"])
        self.assertFalse(proposals._shape_matches(other, old))

    def test_top_level_path_is_its_own_kind(self):
        # Claude review: parent "/" would make `ls -la /home` approve `ls -la` of everything
        home = proposals.shape(["ls", "-la", "/home"])
        self.assertEqual(home[2], ("/home",))
        self.assertEqual(proposals.shape(["ls", "-la", "/srv/"])[2], ("/srv/",))
        self.assertTrue(proposals._shape_matches(proposals.shape(["ls", "-la", "/home"]), home))
        for other in (["ls", "-la", "/root"], ["ls", "-la", "/srv/app/data"], ["ls", "-la", "/home/someone"]):
            self.assertFalse(proposals._shape_matches(proposals.shape(other), home), other)

    def test_matches_need_same_binary_flags_arity(self):
        old = proposals.shape(J20)
        self.assertTrue(proposals._shape_matches(proposals.shape(J50), old))
        self.assertFalse(proposals._shape_matches(proposals.shape(["journalctl", "-u", "sshd", "-n", "50"]), old))
        self.assertFalse(proposals._shape_matches(proposals.shape(["journalctl", "-f", "-n", "50"]), old))
        self.assertFalse(proposals._shape_matches(proposals.shape(["ss", "-tlnp", "-n", "50"]), old))
        # a literal does not match a number and vice versa
        self.assertFalse(proposals._shape_matches(proposals.shape(["journalctl", "-u", "ssh", "-n", "abc"]), old))


class ShapeApproval(unittest.TestCase):
    def test_once_approval_auto_approves_the_same_kind(self):
        rig = Rig()  # autonomy=ask
        p1, why = rig.submit(J20)
        self.assertIsNone(why)
        self.assertEqual(p1["status"], "researching")
        rig.ag.props.apply_ruling(p1["id"], dict(APPROVE))
        self.assertEqual(rig.ag.props.get(p1["id"])["status"], "awaiting_you")  # no shape yet: it asks
        self.assertEqual(rig.ag.props.decide(p1["id"], "once")[0], 200)
        shapes = rig.w.s["agentic"]["shapes"]
        self.assertEqual(len(shapes), 1)
        rec = list(shapes.values())[0]
        self.assertEqual(rec["prop"], p1["id"])
        self.assertEqual(rec["by"], "you")
        # the same kind at a different port: approved without asking, and it runs
        p2, why2 = rig.submit(J50)
        self.assertIsNone(why2)
        rig.ag.props.apply_ruling(p2["id"], dict(APPROVE))
        got = rig.ag.props.get(p2["id"])
        self.assertEqual(got["status"], "approved")
        self.assertEqual(got["decision"]["by"], "shape")
        self.assertEqual(got["decision"]["note"], "same kind as %s you approved" % p1["id"])
        self.assertTrue(got.get("shape_key"))
        rig.ag.props.execute(p2["id"])
        self.assertEqual(rig.ag.props.get(p2["id"])["status"], "done")
        self.assertIn("50", " ".join(rig.sb.ran[-1]))

    def test_referee_approved_run_earns_its_shape(self):
        rig = Rig(autonomy="referee")
        p1, _ = rig.submit(J20)
        rig.ag.props.apply_ruling(p1["id"], dict(APPROVE))
        self.assertEqual(rig.ag.props.get(p1["id"])["decision"]["by"], "referee")
        rig.ag.props.execute(p1["id"])
        self.assertEqual(rig.ag.props.get(p1["id"])["status"], "done")
        shapes = rig.w.s["agentic"]["shapes"]
        self.assertEqual(len(shapes), 1)
        rec = list(shapes.values())[0]
        self.assertEqual((rec["prop"], rec["by"]), (p1["id"], "referee"))

    def test_tier_gate_same_or_lower_only(self):
        w, pr, _sb = make_props()
        pr._record_shape(J20, "T1", "you", "prop-0001")
        p = {"argv": J50, "referee": None}
        self.assertIsNotNone(pr._shape_auto(p, "T1"))  # same tier
        self.assertIsNone(pr._shape_auto(p, "T2"))  # rose: ask again
        w2, pr2, _sb2 = make_props()
        pr2._record_shape(J20, "T2", "you", "prop-0002")
        self.assertIsNotNone(pr2._shape_auto({"argv": J50}, "T1"))  # fell: fine

    def test_never_t3_network_sensitive(self):
        w, pr, _sb = make_props()
        pr._record_shape(["stat", "-c", "%a", "/etc/hosts"], "T2", "you", "prop-0003")
        # T3 never
        self.assertIsNone(pr._shape_auto({"argv": ["stat", "-c", "%a", "/etc/shadow"], "referee": None}, "T3"))
        # network-flagged never
        self.assertIsNone(pr._shape_auto({"argv": ["stat", "-c", "%a", "/etc/hosts"],
                                          "referee": {"network": True}}, "T2"))
        # sensitive files never (vetting's list: shadow, keys, tokens...)
        self.assertIsNone(pr._shape_auto({"argv": ["stat", "-c", "%a", "/etc/shadow"], "referee": None}, "T2"))
        self.assertIsNone(pr._shape_auto({"argv": ["cat", os.path.expanduser("~/.ssh/id_rsa")], "referee": None}, "T2"))
        # the approved folder itself still matches (non-sensitive sibling)
        self.assertIsNotNone(pr._shape_auto({"argv": ["stat", "-c", "%a", "/etc/hosts"], "referee": None}, "T2"))

    def test_autonomy_off_never_auto(self):
        w, pr, _sb = make_props(autonomy="off")
        pr._record_shape(J20, "T2", "you", "prop-0004")
        self.assertIsNone(pr._shape_auto({"argv": J50}, "T2"))


class ShapeSeedForget(unittest.TestCase):
    def _seeded_world(self):
        w = world.World(None, clock=lambda: 1000.0)
        w.s["data"]["lans"] = ["192.0.2.0/24"]
        w.s.setdefault("agentic", {})["always"] = [list(J20)]
        w.s.setdefault("proposals", {})["prop-0001"] = {
            "id": "prop-0001", "by": "a1", "kind": "probe", "title": "caps", "argv": ["getcap", "/usr/bin/ping"],
            "status": "done", "prescreen": {"ok": True, "tier": "T2", "reasons": []},
            "referee": {"verdict": "approve"}, "decision": {"by": "you", "choice": "once", "t": 900.0},
            "created": 900.0, "updated": 950.0}
        return w

    def test_seed_from_always_and_player_approvals(self):
        w = self._seeded_world()
        pr = proposals.Proposals(w, {"agentic": {"autonomy": "ask"}}, FakeSandbox())
        shapes = w.s["agentic"]["shapes"]
        self.assertEqual(len(shapes), 2)  # the always argv + the player-approved proposal
        self.assertTrue(w.s["agentic"]["shapes_seeded"])
        props_by = {rec["prop"] for rec in shapes.values()}
        self.assertIn("prop-0001", props_by)
        self.assertIn("seed:always", props_by)

    def test_forget_by_prop_and_by_key(self):
        w = self._seeded_world()
        pr = proposals.Proposals(w, {"agentic": {"autonomy": "ask"}}, FakeSandbox())
        key = proposals._shape_key(proposals.shape(["getcap", "/usr/bin/ping"]))
        code, body = pr.forget_shape(prop="prop-0001")
        self.assertEqual((code, body["removed"]), (200, 1))
        self.assertNotIn(key, w.s["agentic"]["shapes"])
        code, body = pr.forget_shape(shape_key=key)
        self.assertEqual((code, body["removed"]), (200, 0))  # already gone: idempotent
        code, body = pr.forget_shape()
        self.assertEqual(code, 400)

    def test_restart_does_not_reseed_forgotten(self):
        w = self._seeded_world()
        pr = proposals.Proposals(w, {"agentic": {"autonomy": "ask"}}, FakeSandbox())
        pr.forget_shape(prop="prop-0001")
        proposals.Proposals(w, {"agentic": {"autonomy": "ask"}}, FakeSandbox())  # a restart
        self.assertNotIn("prop-0001", {rec["prop"] for rec in w.s["agentic"]["shapes"].values()})

    def test_t3_and_denied_never_seed(self):
        w = self._seeded_world()
        w.s["proposals"]["prop-0002"] = {
            "id": "prop-0002", "by": "a1", "kind": "probe", "title": "x", "argv": ["nmap", "192.0.2.5"],
            "status": "denied", "prescreen": {"ok": True, "tier": "T3", "reasons": []},
            "referee": None, "decision": {"by": "you", "choice": "deny", "t": 900.0},
            "created": 900.0, "updated": 950.0}
        pr = proposals.Proposals(w, {"agentic": {"autonomy": "ask"}}, FakeSandbox())
        self.assertNotIn("nmap", {rec["binary"] for rec in w.s["agentic"]["shapes"].values()})


class RetestSkipIfNoChange(unittest.TestCase):
    """H48 item 2: an exact command that already ran re-tests without asking."""

    ARGV = ["getcap", "/usr/bin/ping"]  # T2 with the fake prescreen -> a question, not immediate

    def _done_prop(self, w, pid, argv, created=1000.0, **extra):
        p = {"id": pid, "by": "a1", "kind": "probe", "title": "caps", "argv": list(argv), "status": "done",
             "prescreen": {"ok": True, "tier": "T2", "reasons": []}, "referee": None,
             "decision": {"by": "you", "choice": "once", "t": created},
             "result": {"rc": 0, "ok": True, "out_excerpt": "cap_net_raw=ep"}, "outcome": None,
             "created": created, "updated": created}
        p.update(extra)
        w.s["proposals"][pid] = p
        return p

    def test_refused_inside_window_same_message_all_callers(self):
        t = [1000.0]
        w, pr, _sb = make_props(t=t)
        self._done_prop(w, "prop-0001", self.ARGV)
        p, why = pr.submit("a2", "probe", "x", "why", argv=self.ARGV)
        self.assertIsNone(p)
        self.assertEqual(why, "already ran as prop-0001; use its output")
        t[0] = 1000.0 + 6 * 3600 - 1  # one second inside the 6 h default window: still refused
        self.assertIsNone(pr.submit("a2", "probe", "x", "why", argv=self.ARGV)[0])

    def test_after_window_reruns_in_place_no_change_no_event(self):
        t = [1000.0]
        w, pr, sb = make_props(t=t)
        h = proposals._out_hash({"out": sb.out})  # FakeSandbox output is constant -> unchanged
        self._done_prop(w, "prop-0001", self.ARGV, out_hash=h)
        evs = len(w.s["events"])
        t[0] = 1000.0 + 6 * 3600 + 1
        got, why = pr.submit("a2", "probe", "x", "why", argv=self.ARGV)
        self.assertIsNone(why)
        self.assertIsNotNone(got)
        self.assertEqual(got["id"], "prop-0001")  # the OLD card, not a new one
        self.assertEqual(got["status"], "done")
        self.assertEqual(got["seen"], 1)
        self.assertEqual(got["last_checked"], t[0])
        self.assertEqual(len(w.s["events"]), evs)  # no event
        self.assertEqual(len(w.s["buildings"]), 0)  # no new building, no chest
        self.assertEqual(len(w.s["chests"]), 0)

    def test_changed_output_updates_old_card_and_emits(self):
        t = [1000.0]
        w, pr, sb = make_props(t=t)
        self._done_prop(w, "prop-0001", self.ARGV, out_hash="0" * 16)
        evs = len(w.s["events"])
        t[0] = 1000.0 + 6 * 3600 + 1
        got, _ = pr.submit("a2", "probe", "x", "why", argv=self.ARGV)
        self.assertEqual(got["id"], "prop-0001")
        self.assertEqual(got["seen"], 1)
        self.assertIn("output changed", str(got["outcome"]))
        self.assertEqual(len(w.s["events"]), evs + 1)  # one new event, on the old card
        self.assertTrue(any("CHANGED" in str(e.get("text", "")) for e in w.s["events"][evs:]))
        self.assertEqual(len(w.s["buildings"]), 0)

    def test_rulebook_overlay_overrides_the_default(self):
        t = [1000.0]
        w, pr, sb = make_props(t=t)
        self._done_prop(w, "prop-0001", self.ARGV, kind="test",
                        test={"recipe": "rec-demo", "argv": list(self.ARGV)},
                        out_hash=proposals._out_hash({"out": sb.out}))
        w.s["rulebook"] = {"rules": {"refresh": {"rec-demo": 300}}}  # the overlay: 5 minutes
        t[0] = 1000.0 + 400.0
        got, why = pr.submit("a2", "probe", "x", "why", argv=self.ARGV)
        self.assertIsNone(why)  # the overlay window has passed: it re-runs, no question
        self.assertEqual(got["id"], "prop-0001")

    def test_probe_and_test_same_argv_is_one_question(self):
        rig = Rig()
        p1, _ = rig.submit(self.ARGV)
        rig.ag.props.apply_ruling(p1["id"], dict(APPROVE))
        self.assertEqual(rig.ag.props.get(p1["id"])["status"], "awaiting_you")
        t = {"title": "caps ping", "argv": list(self.ARGV),
             "rule": {"type": "regex", "pattern": "cap_net_raw", "when": "match"},
             "severity": "low", "district": "kernel", "explain": "x", "fix": "y"}
        p2, why = rig.submit(self.ARGV, kind="test", test=t)
        self.assertIsNone(p2)
        self.assertIn(p1["id"], why)  # the open probe question already covers it

    def test_collapse_pass_marks_never_deletes_reversible(self):
        w, pr, _sb = make_props()
        base = {"by": "a1", "kind": "probe", "title": "caps", "argv": list(self.ARGV),
                "prescreen": {"ok": True, "tier": "T2", "reasons": []}, "referee": None,
                "decision": None, "result": None, "outcome": None}
        for pid, created in (("prop-0001", 900.0), ("prop-0002", 950.0), ("prop-0003", 990.0)):
            w.s["proposals"][pid] = dict(base, id=pid, status="awaiting_you", created=created, updated=created)
        out = pr.collapse_duplicate_questions()
        self.assertEqual(len(out["marked"]), 2)
        self.assertEqual(w.s["proposals"]["prop-0001"]["status"], "awaiting_you")  # the oldest stays
        self.assertEqual(w.s["proposals"]["prop-0002"]["status"], "collapsed")
        self.assertEqual(w.s["proposals"]["prop-0002"]["dup_of"], "prop-0001")
        self.assertEqual(len(pr.questions()), 1)  # one question, not three
        self.assertEqual(len(w.s["proposals"]), 3)  # marked, never deleted
        self.assertEqual(pr.uncollapse_duplicate_questions(), 2)
        self.assertEqual(w.s["proposals"]["prop-0002"]["status"], "awaiting_you")
        self.assertNotIn("dup_of", w.s["proposals"]["prop-0002"])
        self.assertEqual(len(pr.questions()), 3)

    def test_collapse_pass_is_one_shot_and_wired(self):
        rig = Rig()
        self.assertIn("dup_questions_pass", rig.w.s["data"])  # install() ran it
        self.assertEqual(rig.w.s["data"]["dup_questions_pass"]["marked"], {})


class GroupKeys(unittest.TestCase):
    """H48 item 3: the same check across instances is one group; learned chests fold."""

    def test_group_of_container_and_service_keys(self):
        self.assertEqual(checks.group_of("ct-priv:web"), "container-privileged")
        self.assertEqual(checks.group_of("ct-root:web"), "container-mounts-host-root")
        self.assertEqual(checks.group_of("ct-sock:web"), "container-docker-socket")
        self.assertEqual(checks.group_of("sock-world"), "container-docker-socket")
        self.assertEqual(checks.group_of("db-exposed:3306"), "service-exposed:database")
        self.assertEqual(checks.group_of("risky-port:23"), "service-exposed:risky-service")
        self.assertEqual(checks.group_of("many-exposed"), "")  # stands alone

    def test_container_findings_carry_groups(self):
        d = {"container_cfg": {"web": {"privileged": True, "sock": False, "host_root": False,
                                       "net": "bridge", "cap_add": []},
                               "db": {"privileged": True, "sock": False, "host_root": True,
                                      "net": "bridge", "cap_add": []}}}
        fs = {f["key"]: f for f in checks.check_containers(d)}
        self.assertEqual(fs["ct-priv:web"]["group"], "container-privileged")
        self.assertEqual(fs["ct-priv:db"]["group"], "container-privileged")
        self.assertEqual(fs["ct-root:db"]["group"], "container-mounts-host-root")

    def test_reconcile_gives_chests_their_group(self):
        w = world.World(None, clock=lambda: 1000.0)
        w.s["data"]["container_cfg"] = {"web": {"privileged": True, "sock": False, "host_root": False,
                                                "net": "bridge", "cap_add": []}}
        w.reconcile(set())
        c = next(iter(w.s["chests"].values()))
        self.assertEqual(c["key"], "ct-priv:web")
        self.assertEqual(c.get("group"), "container-privileged")
        pub = w.snapshot()["chests"]  # the REAL snapshot shape: chests is a LIST
        self.assertIsInstance(pub, list)
        self.assertEqual(pub[0].get("group"), "container-privileged")

    def _learned_world(self):
        w = world.World(None, clock=lambda: 1000.0)
        base = {"severity": "high", "district": "containers", "argv": ["docker", "inspect", "webapp"],
                "rule": {"pattern": "Privileged", "when": "match"}, "explain": "e", "fix": "drop --privileged",
                "by": "a1", "by_name": "Test"}
        w.s["data"]["learned_tests"] = {
            "learned-001": dict(base, id="learned-001", title="webapp container privilege and mount check"),
            "learned-002": dict(base, id="learned-002", title="Container webapp inspect for privilege"),
            "learned-003": dict(base, id="learned-003", title="Unrelated: disk usage report",
                                 argv=["df", "-h"]),  # same-ish words? no: different target AND title
        }
        w.s["data"]["learned_results"] = {tid: {"t": 900.0, "fired": True, "excerpt": "Privileged: true"}
                                          for tid in ("learned-001", "learned-002", "learned-003")}
        w.reconcile(set())
        return w

    def test_near_duplicate_learned_chests_fold_as_extra_evidence(self):
        w = self._learned_world()
        chests = {c["key"]: c for c in w.s["chests"].values()}
        keeper = chests["learned:learned-001"]
        folded = chests["learned:learned-002"]
        other = chests["learned:learned-003"]
        self.assertEqual(keeper["group"], folded["group"])  # same learned topic on the same target
        self.assertTrue(keeper["group"].startswith("learned-topic:docker/ct:docker inspect webapp"))
        self.assertNotEqual(other.get("group"), keeper["group"])  # different target -> its own group
        self.assertNotIn("folded_into", other)
        self.assertEqual(folded.get("folded_into", {}).get("keeper"), keeper["id"])
        self.assertEqual(len(keeper.get("extra_evidence", [])), 1)
        self.assertEqual(keeper["extra_evidence"][0]["from"], folded["id"])
        self.assertEqual(len(w.s["chests"]), 3)  # marked, never deleted
        # the snapshot carries the fold (real shape: a LIST of chest dicts)
        pub = {c["id"]: c for c in w.snapshot()["chests"]}
        self.assertEqual(pub[folded["id"]]["folded_into"]["keeper"], keeper["id"])
        self.assertEqual(pub[keeper["id"]]["extra_evidence"][0]["from"], folded["id"])

    def test_title_overlap_is_loose_but_not_loose_enough_to_merge_anything(self):
        self.assertTrue(world._title_overlap("webapp container privilege and mount check",
                                             "Container webapp inspect for privilege"))
        self.assertFalse(world._title_overlap("webapp container privilege and mount check",
                                              "SSH accepts password logins"))

    def test_host_groups_give_the_host_profile_an_entry(self):
        # H48 item 4: the host's own configuration checks group too, so the
        # "host" profile (container / service / file-folder / host) is reachable.
        self.assertEqual(checks.group_of("ssh-password"), "host-ssh")
        self.assertEqual(checks.group_of("ssh-root"), "host-ssh")
        self.assertEqual(checks.group_of("no-firewall"), "host-firewall")
        d = {"sshd": {"present": True, "cfg": {}},
             "listening": [{"port": 22, "proto": "tcp", "binds": ["0.0.0.0"], "exposure": "any"}]}
        fs = {f["key"]: f for f in checks.check_sshd(d)}
        self.assertEqual(fs["ssh-password"]["group"], "host-ssh")
        f2 = checks.check_firewall({"services": [{"unit": "cron"}], "listening": []})[0]
        self.assertEqual((f2["key"], f2["group"]), ("no-firewall", "host-firewall"))


if __name__ == "__main__":
    unittest.main()

class ReviewFixes(unittest.TestCase):
    """Claude review of H48 on a real world: filters stored as ONE argv string, and the old pile."""

    def test_one_string_filter_is_the_same_kind(self):
        one = proposals.shape(["ss", "-tlnp", "sport = :8082"])
        split = proposals.shape(["ss", "-tlnp", "sport", "=", ":9094"])
        self.assertEqual(one, split)
        rec = {"binary": "ss", "flags": ["-tlnp"], "args": ["sport = :8444"]}  # stored before the fix
        self.assertTrue(proposals._shape_matches(split, proposals._shape_parse(rec)))

    def test_waiting_questions_of_an_approved_kind_leave_questions(self):
        rig = Rig()  # autonomy=ask
        p1, _ = rig.submit(J20)
        p2, _ = rig.submit(J50)
        rig.ag.props.apply_ruling(p1["id"], dict(APPROVE))
        rig.ag.props.apply_ruling(p2["id"], dict(APPROVE))
        self.assertEqual(rig.ag.props.get(p2["id"])["status"], "awaiting_you")  # both waiting
        self.assertEqual(rig.ag.props.decide(p1["id"], "once")[0], 200)  # you approve ONE
        self.assertEqual(rig.ag.props.recheck_waiting(), 1)
        got = rig.ag.props.get(p2["id"])
        self.assertEqual(got["status"], "approved")
        self.assertEqual(got["decision"]["by"], "shape")
        # an expired learned test's re-approval stays yours
        with rig.w.lock:
            rig.w.s["proposals"][p2["id"]].update(status="awaiting_you", reapprove="learned-001")
        self.assertEqual(rig.ag.props.recheck_waiting(), 0)
