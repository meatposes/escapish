"""A Linux command on a Windows host (`ls C:\\ProgramData\\Docker`) is a fact - not
installed here - never a T3 "PRE-BLOCK LIFTED" question, even when the toolbox
inventory is empty and the pre-blocks switch is OFF. And a docker exec inner command
runs in the (Linux) container, so a Windows host never calls it "not found".
Fakes only: nothing runs."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from escapish import vetting  # noqa: E402
from test_agentic import Rig  # noqa: E402

WIN = [r"C:\Windows\System32", r"C:\Program Files", r"C:\Program Files (x86)"]


def win_ps(argv, purpose="", nets=None, **kw):
    return vetting.prescreen(argv, purpose, nets, nt=True, which=lambda n, d: None,
                             realpath=lambda p: p, **kw)


class WinRig(Rig):
    def __init__(self, **a):
        super().__init__(**a)
        self.ag.props.prescreen = self.ag.props._with_facts(win_ps)
        self.ag.props.preblocks = False  # the admin switch: pre-blocks OFF


class NotInstalledIsAFact(unittest.TestCase):
    def test_ls_on_windows_empty_inventory_is_not_a_question(self):
        rig = WinRig()
        rig.w.s["data"].pop("toolbox", None)  # inventory never scanned
        p, why = rig.submit(["ls", r"C:\ProgramData\Docker"], kind="probe")
        self.assertIsNotNone(p, why)
        self.assertEqual(p["status"], "not_installed")
        self.assertIn("not installed", p["outcome"])
        self.assertEqual(rig.host, [])
        self.assertNotIn("PRE-BLOCK", " ".join(p["prescreen"]["reasons"]))

    def test_lifted_question_still_asked_for_real_blocks(self):
        rig = WinRig()
        # a real safety block (not a missing binary) still becomes your T3 question
        ps = rig.ag.props.vet(["cmd", "/c", "whoami"], "x")
        self.assertFalse(ps.get("not_installed"))

    def test_waiting_not_found_questions_migrate(self):
        rig = WinRig()
        w = rig.w
        w.s["proposals"]["prop-9001"] = {
            "id": "prop-9001", "by": "noodle", "kind": "probe", "title": "ls", "argv": ["ls", "C:\\x"],
            "status": "awaiting_you", "prescreen": {"ok": True, "tier": "T3", "reasons": [
                "PRE-BLOCK LIFTED: binary 'ls' not found in C:\\Windows\\System32"]}, "outcome": None,
            "created": 1, "updated": 1}
        w.s["proposals"]["prop-9002"] = dict(w.s["proposals"]["prop-9001"], id="prop-9002", status="done")
        w.s["data"].pop("not_installed_pass2", None)
        rig.ag._one_shot_passes()
        self.assertEqual(w.s["proposals"]["prop-9001"]["status"], "not_installed")
        self.assertEqual(w.s["proposals"]["prop-9002"]["status"], "done")  # history untouched


class DockerExecFromWindows(unittest.TestCase):
    def test_inner_ls_is_judged_as_the_container(self):
        ps = win_ps(["docker", "exec", "db", "ls", "-la", "/etc"], "peek", preblocks=True)
        self.assertTrue(ps["ok"], ps)
        self.assertEqual(ps["tier"], "T3")

    def test_inner_writer_still_blocks(self):
        self.assertFalse(win_ps(["docker", "exec", "db", "rm", "-rf", "/"], "peek")["ok"])
        self.assertFalse(win_ps(["docker", "exec", "db", "cat", "/etc/shadow"], "peek")["ok"])


if __name__ == "__main__":
    unittest.main()
