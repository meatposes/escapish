"""H46: the toolbox inventory - deterministic, read-only, no exec, no network.

Fake dirs for BOTH shapes (POSIX exec bit and Windows .exe/.com), invented names only.
"""
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from escapish import toolbox, world  # noqa: E402


def fake_dir(files, execs=()):
    """A temp dir with the named files; `execs` get the exec bit. Cleaned up per test."""
    d = tempfile.mkdtemp(prefix="h46-test-")
    for name in files:
        p = os.path.join(d, name)
        with open(p, "w") as f:
            f.write("placeholder\n")
        if name in execs:
            os.chmod(p, 0o755)
    return d


class DirTestCase(unittest.TestCase):
    def setUp(self):
        self._dirs = []

    def tearDown(self):
        for d in self._dirs:
            shutil.rmtree(d, ignore_errors=True)

    def mk(self, files, execs=()):
        d = fake_dir(files, execs)
        self._dirs.append(d)
        return d


class ScanTests(DirTestCase):
    def test_posix_scan_uses_the_exec_bit(self):
        d = self.mk(["alpha", "beta", "gamma", "notes.txt"], execs=("alpha", "gamma"))
        os.mkdir(os.path.join(d, "subdir.exe"))  # a dir named like an exe: not a file
        got = toolbox.scan_dirs([d], nt=False)
        self.assertEqual(got, {"alpha", "gamma"})

    def test_windows_scan_uses_extensions(self):
        d = self.mk(["tool.exe", "Shell.COM", "readme.txt", "noext", "batch.bat"])
        got = toolbox.scan_dirs([d], nt=True)
        # .exe/.com count (extension stripped + lowercased); .bat/.txt/noext do not
        self.assertIn("tool", got)
        self.assertIn("shell", got)
        self.assertNotIn("readme", got)
        self.assertNotIn("noext", got)
        self.assertNotIn("batch", got)

    def test_missing_dir_is_skipped_not_fatal(self):
        self.assertEqual(toolbox.scan_dirs(["/nonexistent-h46-dir"], nt=False), set())


class ClassifyTests(unittest.TestCase):
    NT = {"os": "nt", "have": ["zz-unrelated"]}

    def test_builtin_maps_to_a_read_only_cmdlet(self):
        c = toolbox.classify("dir", self.NT, dirs=[])
        self.assertEqual(c["kind"], "builtin")
        self.assertEqual(c["suggest"], "Get-ChildItem")
        self.assertIn("cmd.exe built-in", c["reason"])
        c = toolbox.classify("type", self.NT, dirs=[])
        self.assertEqual(c["suggest"], "Get-Content")

    def test_write_builtin_gets_no_suggestion(self):
        c = toolbox.classify("del", self.NT, dirs=[])
        self.assertEqual(c["kind"], "builtin")
        self.assertEqual(c["suggest"], "")
        self.assertIn("read-only", c["reason"])

    def test_missing_tool_is_not_installed(self):
        c = toolbox.classify("zz-not-a-tool-h46", self.NT, dirs=[])
        self.assertEqual(c["kind"], "not_installed")
        self.assertIn("not installed", c["reason"])

    def test_installed_tool_is_left_to_the_prescreen(self):
        inv = {"os": "nt", "have": ["kubectl"]}
        self.assertIsNone(toolbox.classify("kubectl", inv, dirs=[]))
        # an installed cmd built-in name is still just a name on the inventory: installed wins
        inv2 = {"os": "nt", "have": ["dir"]}
        self.assertIsNone(toolbox.classify("dir", inv2, dirs=[]))

    def test_no_inventory_means_unknown(self):
        # fresh server / empty scan: the prescreen decides as before, never a false fact
        self.assertIsNone(toolbox.classify("dir", {}, dirs=[]))
        self.assertIsNone(toolbox.classify("dir", {"os": "nt", "have": []}, dirs=[]))

    def test_path_shaped_names_are_the_prescreens_business(self):
        for name in ("/usr/bin/dir", "C:\\x\\dir.exe", "..", "../dir", ""):
            self.assertIsNone(toolbox.classify(name, self.NT, dirs=[]), name)

    def test_case_and_extension_normalise(self):
        c = toolbox.classify("DIR.EXE", {"os": "nt", "have": ["zz-unrelated"]}, dirs=[])
        self.assertEqual(c["kind"], "builtin")  # tool_name lowercases + strips .exe


class InventoryTests(DirTestCase):
    def test_refresh_stores_inventory_and_counts(self):
        d = self.mk(["alpha", "beta"], execs=("alpha",))
        w = world.World(None, clock=lambda: 1000.0)
        inv = toolbox.refresh(w, nt=False, dirs=[d], clock=lambda: 1000.0)
        self.assertEqual(inv["os"], "posix")
        self.assertEqual(inv["have"], ["alpha"])
        self.assertIs(w.s["data"]["toolbox"], inv)
        self.assertEqual(toolbox.counts(inv), {"tools": 1, "missing": 0, "os": "posix", "t": 1000.0})

    def test_have_is_capped(self):
        d = self.mk(["t%02d" % i for i in range(6)], execs=("t%02d" % i for i in range(6)))
        w = world.World(None, clock=lambda: 1.0)
        old = toolbox.MAX_HAVE
        try:
            toolbox.MAX_HAVE = 3
            inv = toolbox.refresh(w, nt=False, dirs=[d], clock=lambda: 1.0)
            self.assertEqual(len(inv["have"]), 3)
        finally:
            toolbox.MAX_HAVE = old

    def test_missing_is_recorded_and_capped(self):
        w = world.World(None, clock=lambda: 5.0)
        toolbox.refresh(w, nt=False, dirs=[], clock=lambda: 5.0)
        data = w.s["data"]
        for i in range(toolbox.MAX_MISSING + 50):
            toolbox.record_missing(data, "tool-%03d" % i, 5.0 + i)
        m = data["toolbox"]["missing"]
        self.assertEqual(len(m), toolbox.MAX_MISSING)
        self.assertIn("tool-%03d" % (toolbox.MAX_MISSING + 49), m)  # newest kept
        self.assertNotIn("tool-000", m)  # oldest dropped

    def test_counts_survive_a_missing_inventory(self):
        self.assertEqual(toolbox.counts(None), {"tools": 0, "missing": 0, "os": "", "t": 0})


class LeadTests(DirTestCase):
    def _world(self):
        w = world.World(None, clock=lambda: 1000.0)
        w.s["agents"] = {"agent-01": {"role": "net"}, "agent-02": {"role": "fs"}}
        w.s["agentic"] = {"notebook": {}}
        return w

    def test_first_scan_is_a_baseline_no_leads(self):
        d = self.mk(["nmap"], execs=("nmap",))
        w = self._world()
        inv = toolbox.refresh(w, nt=False, dirs=[d], clock=lambda: 1000.0, survey_leads=True)
        self.assertIn("nmap", inv["have"])
        self.assertEqual(w.s["agentic"]["notebook"], {})  # nothing is "new" on day one

    def test_newly_installed_tool_gets_one_lead_for_its_role(self):
        d = self.mk(["curl"], execs=("curl",))
        w = self._world()
        toolbox.refresh(w, nt=False, dirs=[d], clock=lambda: 1000.0)  # baseline: curl only
        with open(os.path.join(d, "nmap"), "w") as f:
            f.write("placeholder\n")
        os.chmod(os.path.join(d, "nmap"), 0o755)
        inv = toolbox.refresh(w, nt=False, dirs=[d], clock=lambda: 2000.0, survey_leads=True)
        self.assertEqual(inv["led"].get("nmap"), 2000.0)
        notes = [n["text"] for n in w.s["agentic"]["notebook"]["agent-01"]]
        self.assertEqual(len(notes), 1)
        self.assertIn("nmap", notes[0])
        # a second refresh does not repeat the lead
        toolbox.refresh(w, nt=False, dirs=[d], clock=lambda: 3000.0, survey_leads=True)
        self.assertEqual(len(w.s["agentic"]["notebook"]["agent-01"]), 1)

    def test_daily_refresh_gates_on_age(self):
        d = self.mk(["alpha"], execs=("alpha",))
        w = self._world()
        toolbox.refresh(w, nt=False, dirs=[d], clock=lambda: 1000.0)
        self.assertIsNone(toolbox.daily(w, clock=lambda: 1000.0 + toolbox.REFRESH_S - 1))
        inv = toolbox.daily(w, clock=lambda: 1000.0 + toolbox.REFRESH_S + 1)
        self.assertIsNotNone(inv)
        self.assertEqual(inv["t"], 1000.0 + toolbox.REFRESH_S + 1)

    def test_maybe_refresh_gates_on_min_gap(self):
        d = self.mk(["alpha"], execs=("alpha",))
        w = self._world()
        toolbox.refresh(w, nt=False, dirs=[d], clock=lambda: 1000.0)
        self.assertIsNone(toolbox.maybe_refresh(w, clock=lambda: 1000.0 + toolbox.MIN_GAP_S - 1))
        inv = toolbox.maybe_refresh(w, clock=lambda: 1000.0 + toolbox.MIN_GAP_S + 1)
        self.assertIsNotNone(inv)


class ToolsActionTests(unittest.TestCase):
    """H46 item 2: the tools action is instant - no prescreen, no proposal, nothing runs."""

    def _rig(self):
        from test_agentic import Rig  # same fixture idiom as the agentic tests
        return Rig()

    def test_available_and_missing_answers_reach_notebook_and_data(self):
        r = self._rig()
        r.w.s["data"]["toolbox"] = {"t": r.t[0], "os": "posix", "have": ["curl"],
                                    "missing": {}, "led": {}}
        r.step('{"action":"tools","names":["curl","zz-nope-h46"]}')
        self.assertEqual(r.w.s["proposals"], {})  # no proposal was created
        aid = r.spec["id"]
        nb = [n["text"] for n in r.w.s["agentic"]["notebook"].get(aid, [])]
        self.assertTrue(any("Tools check" in t for t in nb), nb)
        ans = r.w.s["data"]["tool_answers"][aid]
        joined = " ".join(ans["lines"])
        self.assertIn("available", joined)                 # curl is in the inventory
        self.assertIn("zz-nope-h46", joined)               # the missing one is named
        self.assertIn("zz-nope-h46", r.w.s["data"]["toolbox"]["missing"])

    def test_cmd_builtin_answer_suggests_the_cmdlet(self):
        r = self._rig()
        r.w.s["data"]["toolbox"] = {"t": r.t[0], "os": "nt", "have": ["powershell"],
                                    "missing": {}, "led": {}}
        r.step('{"action":"tools","names":["dir"]}')
        ans = r.w.s["data"]["tool_answers"][r.spec["id"]]
        self.assertIn("Get-ChildItem", " ".join(ans["lines"]))
        self.assertEqual(r.w.s["proposals"], {})

    def test_malformed_tools_reply_is_dropped_not_proposed(self):
        r = self._rig()
        before = list(r.w.s["agentic"]["notebook"].get(r.spec["id"], []))
        r.step('{"action":"tools"}')  # no names -> parse rejects
        self.assertEqual(list(r.w.s["agentic"]["notebook"].get(r.spec["id"], [])), before)
        self.assertEqual(r.w.s["proposals"], {})

    def test_prompt_carries_the_tools_block(self):
        r = self._rig()
        msgs = r.ag.explorer.prompt(r.spec)
        self.assertIn("Tools on this machine", msgs[1]["content"])
        r.w.s["data"].setdefault("tool_answers", {})[r.spec["id"]] = {
            "t": r.t[0], "names": ["curl"], "lines": ["- curl: available"]}
        msgs = r.ag.explorer.prompt(r.spec)
        self.assertIn("- curl: available", msgs[1]["content"])


class PromptBlockTests(unittest.TestCase):
    """H46 item 3: the bounded 'Tools on this machine' block in every prompt."""

    def _rig(self):
        from test_agentic import Rig
        return Rig()

    def _inv(self, r, **over):
        inv = {"t": r.t[0], "os": "posix", "have": ["nmap", "curl"], "missing": {}, "led": {}}
        inv.update(over)
        r.w.s["data"]["toolbox"] = inv

    def test_installed_domain_tools_are_named(self):
        r = self._rig()
        self._inv(r)
        lines = r.ag.explorer._toolbox_lines(r.spec)
        self.assertIn("nmap", lines)  # Noodle's role is net; nmap is in the inventory
        self.assertNotIn("no shell", lines)  # posix machine: no Windows line

    def test_nt_block_maps_missing_builtins_and_adds_the_shell_line(self):
        r = self._rig()
        self._inv(r, os="nt", missing={"dir": r.t[0], "del": r.t[0] - 1})
        lines = r.ag.explorer._toolbox_lines(r.spec)
        self.assertIn("Get-ChildItem", lines)
        self.assertIn("no shell", lines)
        self.assertLess(lines.index("dir"), lines.index("del"))  # most recent first

    def test_block_is_bounded_and_reaches_the_prompt(self):
        r = self._rig()
        self._inv(r, os="nt", missing={("tool-%03d" % i): r.t[0] - i for i in range(200)})
        lines = r.ag.explorer._toolbox_lines(r.spec)
        self.assertLessEqual(len(lines), 700)
        content = r.ag.explorer.prompt(r.spec)[1]["content"]
        self.assertIn("Tools on this machine (inventory):", content)

    def test_no_inventory_is_honest(self):
        r = self._rig()
        r.w.s["data"].pop("toolbox", None)
        self.assertIn("not scanned yet", r.ag.explorer._toolbox_lines(r.spec))


class NotInstalledTests(unittest.TestCase):
    """H46 item 4: an unresolvable binary is a fact, decided BEFORE the prescreen -
    never T3, never "PRE-BLOCK LIFTED", never a question, never a rejection."""

    def _rig(self):
        from test_agentic import Rig
        r = Rig()
        r.w.s["data"]["toolbox"] = {"t": r.t[0], "os": "posix", "have": ["curl"],
                                    "missing": {}, "led": {}}
        # Rig swaps in a fake prescreen; re-wrap so the fact check runs first (as in production)
        r.ag.props.prescreen = r.ag.props._with_facts(r.ag.props.prescreen)
        return r

    def test_missing_binary_is_not_installed_not_blocked(self):
        r = self._rig()
        p, _why = r.submit(["zz-nope-h46", "-sV"])
        self.assertIsNotNone(p)
        self.assertEqual(p["status"], "not_installed")
        self.assertIn("not installed on this machine", p["outcome"])
        self.assertNotIn("PRE-BLOCK", " ".join(p["prescreen"]["reasons"]))
        self.assertNotIn(p["id"], [q["id"] for q in r.ag.props.questions()])

    def test_cmd_builtin_gets_the_cmdlet_suggestion(self):
        r = self._rig()
        r.w.s["data"]["toolbox"] = {"t": r.t[0], "os": "nt", "have": ["powershell"],
                                    "missing": {}, "led": {}}
        p, _why = r.submit(["dir"])
        self.assertIsNotNone(p)
        self.assertEqual(p["status"], "not_installed")
        self.assertIn("built-in", p["outcome"])
        self.assertIn("Get-ChildItem", p["outcome"])

    def test_agent_notebook_learns_the_fact(self):
        r = self._rig()
        p, _why = r.submit(["zz-nope-h46"])
        self.assertIsNotNone(p)
        r.ag.explorer._after(r.spec["id"], p, None, "")
        notes = [n["text"] for n in r.w.s["agentic"]["notebook"][r.spec["id"]]]
        self.assertTrue(any("Not installed here" in t for t in notes), notes)

    def test_wrapper_leaves_other_cases_to_the_prescreen(self):
        r = self._rig()
        seen = []

        def base(argv, purpose="", nets=None, **kw):
            seen.append(argv)
            return {"ok": True, "tier": "T1", "reasons": [], "argv": list(argv)}

        wrapped = r.ag.props._with_facts(base)
        ps = wrapped(["curl", "-s"], "p", [])  # installed -> the base prescreen ran
        self.assertEqual(seen, [["curl", "-s"]])
        self.assertTrue(ps["ok"])
        ps2 = wrapped(["zz-nope-h46"], "p", [])  # missing -> the fact, base never ran
        self.assertEqual(len(seen), 1)
        self.assertTrue(ps2["not_installed"])
        r.w.s["data"]["toolbox"] = {}  # no inventory yet -> everything goes to the base
        wrapped(["zz-nope-h46"], "p", [])
        self.assertEqual(len(seen), 2)


def _data(r):
    """s["data"] is Optional by type; the assert states the fact and keeps the type-checker quiet."""
    d = r.w.s.get("data")
    assert d is not None
    return d


def _prop(r, pid):
    p = r.w.s["proposals"].get(pid)
    assert p is not None
    return p


class MigrationTests(unittest.TestCase):
    """H46 item 6: the one-shot reversible migration of stuck cards - a "not found in"
    prescreen is marked not_installed, kept in the world, never deleted."""

    def _rig(self):
        from test_agentic import Rig
        r = Rig()
        _data(r).pop("not_installed_pass", None)  # Rig's install() already ran the guarded pass
        return r

    def _old_card(self, r, pid="prop-0001", reasons=("binary 'dir' not found in C:\\WINDOWS\\System32",)):
        r.w.s["proposals"][pid] = {
            "id": pid, "by": r.spec["id"], "title": "scan the corner", "kind": "probe",
            "status": "awaiting_you", "outcome": None, "created": r.t[0],
            "argv": ["dir"], "purpose": "why", "counts": False,
            "prescreen": {"ok": True, "tier": "T3", "reasons": list(reasons), "lifted": list(reasons)},
        }
        return pid

    def test_stuck_cards_leave_questions_once(self):
        r = self._rig()
        pid = self._old_card(r)
        self.assertIn(pid, [q["id"] for q in r.ag.props.questions()])  # the confusing card, as the player saw it
        r.ag._one_shot_passes()
        p = _prop(r, pid)
        self.assertEqual(p["status"], "not_installed")
        self.assertIn("not found in", p["outcome"])
        self.assertTrue(p["prescreen"]["not_installed"])
        self.assertNotIn(pid, [q["id"] for q in r.ag.props.questions()])
        # reversible: the pass record keeps the old status/outcome
        rec = _data(r)["not_installed_pass"]["marked"][pid]
        self.assertEqual(rec["status"], "awaiting_you")
        # a second pass is guarded: nothing is re-marked
        r.ag._one_shot_passes()
        self.assertEqual(sorted(_data(r)["not_installed_pass"]["marked"]), [pid])

    def test_unrelated_cards_untouched(self):
        r = self._rig()
        pid = self._old_card(r, reasons=("network target outside your subnets",))
        r.ag._one_shot_passes()
        p = _prop(r, pid)
        self.assertEqual(p["status"], "awaiting_you")
        self.assertNotIn(pid, _data(r)["not_installed_pass"]["marked"])


if __name__ == "__main__":
    unittest.main()