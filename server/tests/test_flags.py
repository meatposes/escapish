"""WS-2b / WS-5: server flag helpers - netsh firewall rules (--allow-firewall)
and the admin link line (--show-admin-link). Pure functions; no network, no
subprocess on the tested paths (run is injected)."""
import os
import sys
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

import world_server as ws


class FirewallArgv(unittest.TestCase):
    def test_two_rules_tcp_and_udp_on_peer_port(self):
        rules = ws.firewall_argv(8098)
        self.assertEqual(len(rules), 2)
        self.assertEqual(rules[0][:5], ["netsh", "advfirewall", "firewall", "add", "rule"])
        self.assertIn("name=Escapish peers", rules[0])
        self.assertIn("dir=in", rules[0])
        self.assertIn("action=allow", rules[0])
        self.assertIn("profile=private", rules[0])
        self.assertIn("protocol=TCP", rules[0])
        self.assertIn("localport=8098", rules[0])
        self.assertIn("protocol=UDP", rules[1])
        self.assertIn("localport=8098", rules[1])

    def test_custom_port(self):
        self.assertIn("localport=9999", ws.firewall_argv(9999)[1])


class FirewallApply(unittest.TestCase):
    def test_non_windows_is_a_noop_note(self):
        def boom(*a, **k):
            self.fail("no netsh on %s" % os.name)
        out = ws.firewall_apply(8098, run=boom)
        self.assertEqual(len(out), 1)
        self.assertIn("Windows", out[0])

    def test_windows_runs_both_rules(self):
        class P:
            returncode = 0
            stdout = "Rule \"Escapish peers\" has been successfully added.\n"
            stderr = ""
        seen = []
        def run(argv, **k):
            seen.append(list(argv))
            return P()
        with mock.patch.object(os, "name", "nt"):
            out = ws.firewall_apply(8123, run=run)
        self.assertEqual(len(out), 2)
        self.assertIn("successfully added", out[0])
        self.assertIn("localport=8123", seen[0])
        self.assertIn("protocol=UDP", seen[1])

    def test_windows_failure_is_reported_not_fatal(self):
        def run(argv, **k):
            raise OSError(13, "access denied")
        with mock.patch.object(os, "name", "nt"):
            out = ws.firewall_apply(8098, run=run)
        self.assertEqual(len(out), 2)
        self.assertTrue(all("Administrator" in line for line in out), out)


class AdminLinkLine(unittest.TestCase):
    class StubSett:
        def admin_url(self, scheme, bind, port):
            return "%s://%s:%d/?admin=SECRET" % (scheme, bind, port)

    def test_first_creation_prints_url(self):
        line = ws.admin_link_line(self.StubSett(), "https", "10.44.0.5", 8099, created=True, show=False)
        self.assertIn("https://10.44.0.5:8099/?admin=SECRET", line)

    def test_repeat_start_without_flag_prints_pointer(self):
        line = ws.admin_link_line(self.StubSett(), "https", "10.44.0.5", 8099, created=False, show=False)
        self.assertNotIn("SECRET", line)
        self.assertIn("--show-admin-link", line)
        self.assertIn("admin.token", line)

    def test_flag_prints_url(self):
        line = ws.admin_link_line(self.StubSett(), "http", "127.0.0.1", 8099, created=False, show=True)
        self.assertIn("http://127.0.0.1:8099/?admin=SECRET", line)


if __name__ == "__main__":
    unittest.main()
