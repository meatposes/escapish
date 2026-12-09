"""H37 item 1: an unwritable config dir is ONE clear warning, never a crash.

The clean-machine failure: ~/.config owned by root -> write_server_info ->
settings.atomic_write -> _ensure_dir -> PermissionError killed `serve` before
it ever listened. The marker is best-effort; the server runs with the token in
memory (loopback stays admin), warns once on the console, and the Settings
page shows why nothing is saved via load_errors.

The "unwritable" trick here: the config dir's PARENT is a regular file, so
makedirs raises NotADirectoryError for any user (a chmod trick would not fire
for root). Temp dirs only - never ~/.config/escapish, never the live game.
"""
import io
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from escapish import settings  # noqa: E402
import world_server  # noqa: E402


class UnwritableConfigDirTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="escapish-h37-")
        blocker = os.path.join(self.tmp, "blocker")
        with open(blocker, "w") as f:
            f.write("not a dir")
        self.bad = os.path.join(blocker, "escapish")
        os.environ["ESCAPISH_CONFIG_DIR"] = self.bad
        self._warned = settings._storage_warned
        settings._storage_warned = False

    def tearDown(self):
        settings._storage_warned = self._warned
        os.environ.pop("ESCAPISH_CONFIG_DIR", None)

    def test_marker_write_is_best_effort(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            world_server.write_server_info(8099, "https", "127.0.0.1")  # must not raise
        out = buf.getvalue()
        self.assertIn("WARNING", out)
        self.assertIn("not writable", out)
        self.assertIn("server.running", out)

    def test_settings_survive_and_flag_storage(self):
        s = settings.Settings({})  # path/token default into the bad dir
        buf = io.StringIO()
        with redirect_stdout(buf):
            s.ensure_token()
        self.assertIsNone(s.token)
        self.assertIn("storage", s.load_errors)
        self.assertIn("NOT saved", s.load_errors["storage"])
        # the Settings page shows it (get() carries load_errors through)
        self.assertIn("storage", s.get()["load_errors"])

    def test_one_warning_per_process(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            settings.Settings({})
            world_server.write_server_info(1, "http", "127.0.0.1")
            s = settings.Settings({})
            s.ensure_token()
        self.assertEqual(buf.getvalue().count("WARNING"), 1)

    def test_admin_link_without_saved_token(self):
        class NoToken:
            token = None

        line = world_server.admin_link_line(NoToken(), "https", "127.0.0.1", 8099, False, False)
        self.assertIn("no token saved", line)

    def test_writable_dir_unchanged(self):
        good = os.path.join(self.tmp, "cfg")
        os.environ["ESCAPISH_CONFIG_DIR"] = good
        buf = io.StringIO()
        with redirect_stdout(buf):
            s = settings.Settings({})
            tok, created = s.ensure_token()
        self.assertTrue(created)
        self.assertTrue(tok)
        self.assertNotIn("storage", s.load_errors)
        self.assertEqual(buf.getvalue(), "")


if __name__ == "__main__":
    unittest.main()