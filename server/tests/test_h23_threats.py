"""H23 threat-vector tests: jail dpkg -S form, threats recipe parser, check_threats.
Run: python3 -m unittest discover -s server/tests -v"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from escapish import checks, jail, recipes, recipes_ext  # noqa: E402


def R(out, ok=True, rc=0):
    return {"argv": [], "ok": ok, "rc": rc, "out": out, "ms": 1, "error": None}


def fake_dpkg_results():
    """One canned result per exe in DAEMON_EXE_ORDER (same order the recipe runs)."""
    found = {
        "/usr/sbin/sshd": "openssh-server: /usr/sbin/sshd",
        "/usr/sbin/cupsd": "cups: /usr/sbin/cupsd",
        "/usr/bin/python3": "python3: /usr/bin/python3",
    }
    return [R(found.get(exe, "dpkg: warning: no path on commandline."), ok=exe in found)
            for exe in recipes_ext.DAEMON_EXE_ORDER]


VULNS = {
    "openssh-server": {"version": "1:10.2p1-1", "ids": ["CVE-2025-21351"],
                       "fixable": ["CVE-2025-21351"], "severity": "low"},
    "cups": {"version": "2.4.7", "ids": ["CVE-2024-47176", "CVE-2024-56003"],
             "fixable": [], "severity": "medium"},
    "vim": {"version": "2:9.1.0016", "ids": ["CVE-2025-9389"], "fixable": [], "severity": "low"},
}
LISTENING = [
    {"port": 22, "proto": "tcp", "binds": ["0.0.0.0"], "exposure": "any", "proc": "sshd"},
    {"port": 631, "proto": "tcp", "binds": ["127.0.0.1"], "exposure": "local", "proc": "cupsd"},
]


class JailDpkgSTests(unittest.TestCase):
    def test_allows_fixed_S_form(self):
        canon, why = jail.validate(["dpkg", "-S", "/usr/sbin/sshd"])
        self.assertIsNone(why)
        self.assertEqual(canon, ["dpkg", "-S", "/usr/sbin/sshd"])

    def test_allows_S_under_all_roots(self):
        for p in ["/usr/sbin/sshd", "/bin/ls", "/sbin/init", "/lib/x86_64-linux-gnu/libc.so.6",
                  "/lib64/ld-linux-x86-64.so.2", "/opt/foo/bin/foo"]:
            self.assertIsNone(jail.validate(["dpkg", "-S", p])[1], p)

    def test_refuses_other_subcommands(self):
        for a in [["dpkg", "-l"], ["dpkg", "-r", "vim"], ["dpkg", "-i", "x.deb"], ["dpkg", "-s", "vim"]]:
            self.assertIsNotNone(jail.validate(a)[1], a)

    def test_refuses_paths_outside_roots(self):
        self.assertIsNotNone(jail.validate(["dpkg", "-S", "/etc/passwd"])[1])
        self.assertIsNotNone(jail.validate(["dpkg", "-S", "/home/alex/x"])[1])
        self.assertIsNotNone(jail.validate(["dpkg", "-S", "/usr/../etc/passwd"])[1])


class ParserThreatsTests(unittest.TestCase):
    def test_grades_remote_local_and_installed(self):
        data = {"vulns": VULNS, "listening": LISTENING, "procs": {"count": 3, "comms": {"sshd": 1, "cupsd": 1}}}
        upd = recipes_ext.parse_threats(fake_dpkg_results(), data)
        threat = upd["data"]["threat"]
        self.assertEqual(threat["openssh-server"]["grade"], "remote")
        self.assertEqual(threat["openssh-server"]["sockets"], ["0.0.0.0:22/tcp"])
        self.assertEqual(threat["cups"]["grade"], "local-service")
        self.assertEqual(threat["vim"]["grade"], "installed")
        self.assertEqual(upd["buildings"][0]["label"], "THREATS 1")

    def test_running_daemon_without_socket_is_local_service(self):
        data = {"vulns": {"cups": VULNS["cups"]}, "listening": [],
                "procs": {"count": 1, "comms": {"cupsd": 1}}}
        threat = recipes_ext.parse_threats(fake_dpkg_results(), data)["data"]["threat"]
        self.assertEqual(threat["cups"]["grade"], "local-service")

    def test_missing_inputs_yield_no_threat(self):
        self.assertIsNone(recipes_ext.parse_threats(fake_dpkg_results(), {"listening": LISTENING})["data"]["threat"])
        self.assertIsNone(recipes_ext.parse_threats(fake_dpkg_results(), {"vulns": VULNS})["data"]["threat"])


class CheckThreatsTests(unittest.TestCase):
    def test_remote_chest_upgraded_to_medium(self):
        d = {"vulns": VULNS, "threat": {
            "openssh-server": {"grade": "remote", "sockets": ["0.0.0.0:22/tcp"], "ports": [22],
                               "process": "sshd", "ids": ["CVE-2025-21351"], "fixable": ["CVE-2025-21351"]}}}
        f = checks.check_threats(d)
        self.assertEqual([x["key"] for x in f], ["threat:openssh-server"])
        self.assertEqual(f[0]["severity"], "medium")  # low advisory + network exposure -> medium
        self.assertEqual(f[0]["cve"], "CVE-2025-21351")
        self.assertIn("listening on 0.0.0.0:22", f[0]["title"])
        self.assertEqual(f[0]["building"], "self:net:port:tcp:22")
        self.assertIn("threats", f[0]["deps"])

    def test_local_service_chest_keeps_advisory_severity(self):
        d = {"vulns": VULNS, "threat": {
            "cups": {"grade": "local-service", "sockets": ["127.0.0.1:631/tcp"], "ports": [631],
                     "process": "cupsd", "ids": ["CVE-2024-47176", "CVE-2024-56003"], "fixable": []}}}
        f = checks.check_threats(d)
        self.assertEqual([x["key"] for x in f], ["threat:cups"])
        self.assertEqual(f[0]["severity"], "medium")
        self.assertEqual(f[0]["cve"], "CVE-2024-47176")  # no fixable -> first id, as in check_vulns
        self.assertIn("loopback", f[0]["title"])

    def test_installed_produces_no_chest(self):
        d = {"vulns": VULNS, "threat": {
            "vim": {"grade": "installed", "sockets": [], "ports": [], "process": None,
                    "ids": ["CVE-2025-9389"], "fixable": []}}}
        self.assertEqual(checks.check_threats(d), [])

    def test_missing_threat_data_is_quiet(self):
        self.assertEqual(checks.check_threats({"vulns": VULNS}), [])
        self.assertEqual(checks.check_threats({}), [])

    def test_no_double_report_with_check_vulns(self):
        d = {"vulns": VULNS, "threat": {
            "openssh-server": {"grade": "remote", "sockets": ["0.0.0.0:22/tcp"], "ports": [22],
                               "process": "sshd", "ids": VULNS["openssh-server"]["ids"],
                               "fixable": VULNS["openssh-server"]["fixable"]},
            "cups": {"grade": "local-service", "sockets": ["127.0.0.1:631/tcp"], "ports": [631],
                     "process": "cupsd", "ids": VULNS["cups"]["ids"], "fixable": []},
            "vim": {"grade": "installed", "sockets": [], "ports": [], "process": None,
                    "ids": VULNS["vim"]["ids"], "fixable": []}}}
        keys = [x["key"] for x in checks.run_all(d)]
        self.assertIn("threat:openssh-server", keys)
        self.assertIn("threat:cups", keys)
        self.assertNotIn("vuln:openssh-server", keys)
        self.assertNotIn("vuln:cups", keys)
        # installed stays in the quiet bucket
        self.assertIn("vuln-quiet", keys)
        self.assertEqual(keys.count("vuln-quiet"), 1)


class RecipeCatalogTests(unittest.TestCase):
    def test_threats_recipe_registered_and_valid(self):
        r = recipes.BY_ID["threats"]
        self.assertEqual(r["id"], "threats")
        self.assertEqual(r["requires"], "vulns")
        argvs = recipes.argvs_for(r, {"containers": [], "_sshd_dropins": []})
        self.assertIsInstance(argvs, list)
        self.assertTrue(argvs)
        for a in argvs:
            self.assertIsNone(jail.validate(a)[1], a)
            self.assertEqual(len(a), 3)  # dpkg -S <path>


if __name__ == "__main__":
    unittest.main()
