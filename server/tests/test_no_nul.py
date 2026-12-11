"""NUL bytes never reach the client: Godot's JSON parser warns on each one (~300 a minute
from /proc/<pid>/cmdline reads and binary banners)."""
import json
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import world_server  # noqa: E402
from escapish import jail, netscan, proposals  # noqa: E402


class NoNulOnTheWire(unittest.TestCase):
    def roundtrip(self, s):
        return json.loads(world_server._no_nul(json.dumps({"k": s})))["k"]

    def test_stored_nuls_become_spaces(self):
        self.assertEqual(self.roundtrip("/usr/bin/python\x00-m\x00app"), "/usr/bin/python -m app")
        self.assertEqual(self.roundtrip("\x00\x00"), "  ")
        self.assertEqual(self.roundtrip("\\\x00"), "\\ ")

    def test_literal_text_is_left_alone(self):
        for s in ("x\\u0000y", "\\\\u0000", "plain"):
            self.assertEqual(self.roundtrip(s), s)


class NoNulAtTheSource(unittest.TestCase):
    def fake_run(self, *a, **kw):
        return mock.Mock(returncode=0, stdout=b"/opt/app\x00--serve\x00", stderr=b"")

    def test_host_run_output_has_no_nul(self):
        with mock.patch("subprocess.run", self.fake_run):
            out = proposals.host_run(["cat", "/proc/1/cmdline"])["out"]
        self.assertNotIn("\x00", out)
        self.assertIn("/opt/app --serve", out)

    def test_banner_has_no_control_bytes(self):
        sock = mock.MagicMock()
        sock.__enter__.return_value.recv.return_value = b"SSH-2.0-x\x00\x01\r\n"
        with mock.patch("socket.create_connection", return_value=sock):
            ok, banner = netscan.tcp_probe("192.0.2.1", 22, banner=True)
        self.assertTrue(ok)
        self.assertEqual(banner, "SSH-2.0-x")


if __name__ == "__main__":
    unittest.main()
