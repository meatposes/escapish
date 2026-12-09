"""H31: the PRE-BLOCKS switch.

Default ON: safety blocks are final, exactly as before. OFF: a safety block is NOT
dropped - it waits for your click as T3 (never auto-run, in every autonomy mode) and
then runs on the host like any approved T3. Malformed input still blocks either way,
learned tests and re-verify stay strict, redaction is untouched, and the setting is
admin-gated like every other settings write.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from escapish import learned, recipes_win, sealing, settings, vetting  # noqa: E402
from test_agentic import APPROVE, NETS, PS, Rig, ran  # noqa: E402


def lift(argv, purpose="read state"):
    """prescreen with the pre-blocks switch OFF (POSIX form, same fakes as test_agentic)."""
    return PS(argv, purpose, NETS, preblocks=False)


def lift_win(script, preblocks=False):
    """Windows: an unvetted PS script (Set-* writer) through the same gate."""
    def wps(name, dirs):
        if name.lower() in ("powershell", "powershell.exe", "pwsh", "pwsh.exe"):
            return dirs[0] + "\\" + name.lower().replace(".exe", "") + ".exe"
        return None
    argv = recipes_win.PS + [script]
    return vetting.prescreen(argv, "read state", NETS, nt=True, which=wps, realpath=lambda p: p,
                             preblocks=preblocks)


# The brief's lift list: sudo, rm, secret paths, out-of-subnet targets, PS Set-*.
LIFTED = (["sudo", "id"], ["rm", "-rf", "/tmp/x"], ["cat", "/etc/shadow"], ["cat", "~/.ssh/id_rsa"],
          ["ping", "-c", "1", "192.168.50.1"], ["ls", "/etc; rm"], ["ls", ".."], ["bash", "-c", "id"])


class DefaultStillBlocks(unittest.TestCase):
    def test_safety_blocks_unchanged_when_on(self):
        for argv in LIFTED:
            ps = PS(argv)
            self.assertFalse(ps["ok"], argv)
            self.assertNotIn("lifted", ps, argv)

    def test_powershell_set_star_still_blocked_when_on(self):
        self.assertFalse(lift_win("Set-Service -Name x", preblocks=True)["ok"])


class LiftedWhenOff(unittest.TestCase):
    def test_safety_blocks_become_t3(self):
        for argv in LIFTED:
            ps = lift(argv)
            self.assertTrue(ps["ok"], argv)
            self.assertEqual(ps["tier"], "T3", argv)
            self.assertEqual(ps["argv"], argv, argv)  # raw argv preserved for review
            self.assertTrue(ps["lifted"], argv)
            self.assertEqual(ps["reasons"], ["PRE-BLOCK LIFTED: %s" % w for w in ps["lifted"]], argv)

    def test_powershell_set_star_lifted_when_off(self):
        ps = lift_win("Set-Service -Name x")
        self.assertTrue(ps["ok"], ps)
        self.assertEqual(ps["tier"], "T3", ps)
        self.assertTrue(ps["lifted"], ps)

    def test_too_many_args_is_a_safety_block_not_malformed(self):
        ps = lift(["ls"] * 17)
        self.assertTrue(ps["ok"])
        self.assertEqual(ps["tier"], "T3")
        self.assertTrue(ps["lifted"])


class MalformedStillBlocks(unittest.TestCase):
    def test_malformed_input_blocks_even_when_off(self):
        bad = (("non-string arg", ["ls", 5]),
               ("empty argv", []),
               ("over-long arg", ["ls", "x" * 300]),
               ("newline in arg", ["ls", "a\nb"]),
               ("NUL in arg", ["ls", "a\x00b"]),
               ("non-ascii lookalike", ["ls", "ls\u0430"]),
               ("command name is a flag", ["-rf", "/"]),
               ("command name with a space", ["ls -l"]))
        for why, argv in bad:
            ps = lift(argv)
            self.assertFalse(ps["ok"], why)
            self.assertNotIn("lifted", ps, why)

    def test_bad_purpose_blocks_even_when_off(self):
        self.assertFalse(PS(["ls"], "", NETS, preblocks=False)["ok"])
        self.assertFalse(PS(["ls"], "x" * 501, NETS, preblocks=False)["ok"])


class StrictStaysStrict(unittest.TestCase):
    """learned.validate and the sealing re-verify bind vetting.prescreen positionally:
    default preblocks=True, so the switch never reaches them."""

    def test_learned_validate_ignores_the_switch(self):
        t = {"title": "ssh banner", "explain": "e", "fix": "f", "severity": "low", "district": "filesystem",
             "rule": {"type": "regex", "pattern": "ssh", "flags": "", "when": "match"},
             "argv": ["sudo", "id"]}
        out, why = learned.validate(t, NETS, True)
        self.assertIsNone(out)
        self.assertIn("argv blocked", why)

    def test_rig_learned_test_proposal_blocked_when_off(self):
        r = Rig(preblocks=False)
        r.ag.props.prescreen = lambda argv, purpose, nets, **kw: PS(argv, purpose, nets, **kw)
        t = {"title": "sudo probe", "explain": "e", "fix": "f", "severity": "low", "district": "filesystem",
             "rule": {"type": "regex", "pattern": "sudo", "flags": "", "when": "match"},
             "argv": ["sudo", "id"]}
        p, why = r.ag.props.submit(r.spec["id"], "test", "sudo probe", "why", test=t)
        self.assertIsNone(why)
        self.assertEqual(p["status"], "blocked")  # strict, even with the switch OFF

    def test_sealing_rerify_ignores_the_switch(self):
        self.assertIn("blocked by prescreen", sealing._prescreen(["sudo", "id"], "find:x") or "")
        self.assertIsNone(sealing._prescreen(["cat", "/etc/hostname"], "find:x"))


class T3NeverAutoRuns(unittest.TestCase):
    """A lifted proposal is T3: it waits for a human click in every autonomy mode,
    then runs on the host exactly like any other approved T3."""

    def _rig(self, autonomy):
        r = Rig(preblocks=False, autonomy=autonomy, replies=[APPROVE])
        # Rig's prescreen fake is 3-arg; re-wrap so vet()'s preblocks kwarg reaches PS.
        r.ag.props.prescreen = lambda argv, purpose, nets, **kw: PS(argv, purpose, nets, **kw)
        return r

    def test_lifted_probe_waits_in_every_mode(self):
        for autonomy in ("ask", "referee", "off"):
            r = self._rig(autonomy)
            p, why = r.submit(["sudo", "id"])
            self.assertIsNone(why, autonomy)
            self.assertEqual(p["prescreen"]["tier"], "T3", autonomy)
            self.assertTrue(p["prescreen"]["lifted"], autonomy)
            r.ag.tick()
            g = r.ag.props.get(p["id"])
            self.assertEqual(g["status"], "awaiting_you", autonomy)
            self.assertNotIn(g["status"], ("done", "running", "approved"), autonomy)
            self.assertEqual(r.host, [], autonomy)   # never auto-run
            self.assertEqual(ran(r), [], autonomy)   # never auto-run in the sandbox either
            # the card carries the lifted reasons
            q = next(q for q in r.ag.props.questions() if q["id"] == p["id"])
            self.assertTrue(q["lifted"], autonomy)
            # the human clicks: it runs, on the host, like any other T3
            code, _ = r.ag.props.decide(p["id"], "once", "ok")
            self.assertEqual(code, 200, autonomy)
            r.ag.tick()
            self.assertEqual(r.host, [["sudo", "id"]], autonomy)
            self.assertFalse(r.ag.props.get(p["id"])["result"]["sandboxed"], autonomy)

    def test_denied_still_denied(self):
        r = self._rig("referee")
        p, _ = r.submit(["sudo", "id"])
        r.ag.tick()
        code, _ = r.ag.props.decide(p["id"], "deny", "no")
        self.assertEqual(code, 200)
        self.assertEqual(r.ag.props.get(p["id"])["status"], "denied")
        self.assertEqual(r.host, [])


class SettingTests(unittest.TestCase):
    def test_field_in_crew_section_default_true_live(self):
        crew = next(s for s in settings.SCHEMA if s["id"] == "crew")
        f = next(f for f in crew["fields"] if f["key"] == "agentic.preblocks")
        self.assertEqual((f["type"], f["apply"], f["_default"], f["_needs"]), ("bool", "live", True, "agentic"))
        self.assertTrue(f["help"].startswith("OFF:"))

    def test_public_schema_exposes_it_without_underscore_keys(self):
        crew = next(s for s in settings.public_schema() if s["id"] == "crew")
        f = next(f for f in crew["fields"] if f["key"] == "agentic.preblocks")
        self.assertFalse([k for k in f if k.startswith("_")], f)
        self.assertEqual(f["type"], "bool")

    def test_validator_is_bool_only(self):
        f = settings.FIELDS["agentic.preblocks"]
        self.assertEqual(settings.validate(f, False), (False, None))
        for bad in ("true", 1, 0, None, "false"):
            with self.assertRaises(ValueError, msg="%r accepted" % (bad,)):
                settings.validate(f, bad)

    def test_writes_are_admin_gated_like_every_other_field(self):
        # The toggle rides the same admin-gated PUT /api/settings path as every other
        # field; settings.is_admin is the single gate (see test_settings.AdminTests).
        tok = "t" * 32
        self.assertFalse(settings.is_admin("10.44.0.5", {}, tok))
        self.assertFalse(settings.is_admin("10.44.0.5", {}, None))

    def test_reconfigure_picks_up_the_switch_live(self):
        r = Rig()
        self.assertTrue(r.ag.props.preblocks)
        r.ag.props.reconfigure({"agentic": {"preblocks": False}})
        self.assertFalse(r.ag.props.preblocks)
        r.ag.props.reconfigure({"agentic": {"preblocks": True}})
        self.assertTrue(r.ag.props.preblocks)


if __name__ == "__main__":
    unittest.main()