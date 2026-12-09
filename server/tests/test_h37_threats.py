"""H37 item 4: the threats probe on a clean machine.

Clean-machine fact: `dpkg -S /usr/sbin/sshd` for a daemon installed outside
the package manager answers rc!=0 with "dpkg-query: no path found matching
pattern ..." - that is a NORMAL answer meaning UNPACKAGED, not a probe
failure. Only an unexpected error (dpkg missing, timeout) is reported as an
error, and even that is never a self-check CRITICAL.
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from escapish import recipes, recipes_ext, selfcheck  # noqa: E402

ORDER = recipes_ext.DAEMON_EXE_ORDER
VULNS = {"openssh-server": {"version": "1:10.2p1-1", "ids": ["CVE-X"], "fixable": [], "severity": "low"}}
LISTENING = [{"port": 22, "proto": "tcp", "binds": ["0.0.0.0"], "exposure": "any", "proc": "sshd"}]


def R(out="", ok=True, rc=0, error=None):
    return {"argv": [], "ok": ok, "rc": rc, "out": out, "ms": 1, "error": error}


def results_for(found, missing_msg=None, missing=None):
    """One canned result per exe in DAEMON_EXE_ORDER."""
    res = []
    for exe in ORDER:
        if exe in found:
            res.append(R("%s: %s" % (found[exe], exe)))
        elif missing is not None and exe in missing:
            res.append(missing[exe])
        else:
            res.append(R(missing_msg or "dpkg-query: no path found matching pattern `%s'." % exe, ok=False, rc=1))
    return res


class UnpackagedTests(unittest.TestCase):
    def test_no_path_found_is_unpackaged_not_error(self):
        res = results_for({ORDER[0]: "openssh-server"})
        upd = recipes_ext.parse_threats(res, {"vulns": VULNS, "listening": LISTENING,
                                              "procs": {"comms": {"sshd": 1}}})
        d = upd["data"]
        self.assertEqual(d["pkg_of_exe"], {ORDER[0]: "openssh-server"})
        self.assertIn(ORDER[1], d["unpackaged"])
        self.assertEqual(d["probe_errors"], [])
        self.assertIn("unpackaged", upd["say"])
        self.assertNotIn("probe error", upd["say"])

    def test_older_dpkg_wording_also_unpackaged(self):
        res = results_for({}, missing_msg="dpkg: warning: no path on commandline.")
        upd = recipes_ext.parse_threats(res, {})
        d = upd["data"]
        self.assertEqual(d["unpackaged"], ORDER)
        self.assertEqual(d["probe_errors"], [])

    def test_missing_dpkg_is_a_probe_error(self):
        miss = {exe: R(ok=False, rc=127, error="[Errno 2] No such file or directory: 'dpkg'") for exe in ORDER}
        res = results_for({}, missing=miss)
        upd = recipes_ext.parse_threats(res, {})
        d = upd["data"]
        self.assertEqual(d["unpackaged"], [])
        self.assertEqual(len(d["probe_errors"]), len(ORDER))
        self.assertIn("probe errors", upd["say"])

    def test_timeout_is_a_probe_error(self):
        miss = {exe: R(ok=False, rc=124, error="timeout") for exe in ORDER}
        upd = recipes_ext.parse_threats(results_for({}, missing=miss), {})
        self.assertEqual(upd["data"]["unpackaged"], [])
        self.assertIn("timeout", upd["data"]["probe_errors"][0])

    def test_grading_still_works_with_unpackaged_daemons(self):
        res = results_for({ORDER[0]: "openssh-server"})
        upd = recipes_ext.parse_threats(res, {"vulns": VULNS, "listening": LISTENING,
                                              "procs": {"comms": {"sshd": 1}}})
        self.assertEqual(upd["data"]["threat"]["openssh-server"]["grade"], "remote")
        self.assertEqual(upd["buildings"][0]["label"], "THREATS 1")


class SelfcheckSeverityTests(unittest.TestCase):
    def test_threats_never_critical(self):
        self.assertIn("threats", selfcheck.expected_warn_ids([]))

    def test_threats_recipe_registered(self):
        self.assertEqual(recipes.BY_ID["threats"]["requires"], "vulns")


if __name__ == "__main__":
    unittest.main()