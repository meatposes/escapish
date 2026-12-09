"""H37 item 2: the config dir follows XDG, with an unwritable fallback.

Clean machine: ~/.config owned by root -> every write raised -> `serve` died.
The server now honours $XDG_CONFIG_HOME before ~/.config and, if the preferred
dir is not usable, falls back to $XDG_DATA_HOME/escapish/config. $ESCAPISH_
CONFIG_DIR still wins outright; Windows is unchanged unless the dir is
unwritable. Temp dirs only - never ~/.config/escapish, never the live game.
"""
import os
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
import sys  # noqa: E402
sys.path.insert(0, os.path.join(HERE, ".."))
from escapish import settings  # noqa: E402

ENV_KEYS = ("ESCAPISH_CONFIG_DIR", "XDG_CONFIG_HOME", "XDG_DATA_HOME")


class ConfigDirXDGTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="escapish-h37-xdg-")
        self.saved = {k: os.environ.get(k) for k in ENV_KEYS}
        for k in ENV_KEYS:
            os.environ.pop(k, None)

    def tearDown(self):
        for k, v in self.saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_env_override_wins(self):
        os.environ["ESCAPISH_CONFIG_DIR"] = os.path.join(self.tmp, "envdir")
        os.environ["XDG_CONFIG_HOME"] = os.path.join(self.tmp, "xdg")
        self.assertEqual(settings.config_dir(), os.path.join(self.tmp, "envdir"))

    def test_xdg_config_home_honored(self):
        xdg = os.path.join(self.tmp, "xdg")
        os.environ["XDG_CONFIG_HOME"] = xdg
        self.assertEqual(settings.config_dir(), os.path.join(xdg, "escapish"))
        self.assertTrue(os.path.isdir(os.path.join(xdg, "escapish")))

    def test_existing_usable_dir_returned(self):
        xdg = os.path.join(self.tmp, "xdg2")
        os.makedirs(os.path.join(xdg, "escapish"))
        os.environ["XDG_CONFIG_HOME"] = xdg
        self.assertEqual(settings.config_dir(), os.path.join(xdg, "escapish"))

    def test_unusable_config_home_falls_back(self):
        blocker = os.path.join(self.tmp, "blocker")
        with open(blocker, "w") as f:
            f.write("not a dir")
        # blocker/escapish cannot be created (the parent is a file)
        os.environ["XDG_CONFIG_HOME"] = blocker
        os.environ["XDG_DATA_HOME"] = os.path.join(self.tmp, "data")
        self.assertEqual(settings.config_dir(),
                         os.path.join(self.tmp, "data", "escapish", "config"))

    def test_settings_page_reports_config_dir(self):
        xdg = os.path.join(self.tmp, "xdg3")
        os.environ["XDG_CONFIG_HOME"] = xdg
        s = settings.Settings({})
        self.assertEqual(s.get()["config_dir"], os.path.join(xdg, "escapish"))


if __name__ == "__main__":
    unittest.main()