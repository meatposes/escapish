"""H37 item 6: the startup brain line is honest.

Clean-machine fact: an unconfigured brain printed
`brain: off model= endpoint= key=NO (set )` - empty fragments with a
dangling "(set )". It now says what is actually true.
"""
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
import world_server  # noqa: E402

OFF = {"enabled": False, "endpoint": "", "model": None, "has_key": False}


class BrainBannerTests(unittest.TestCase):
    def test_not_configured_says_so(self):
        line = world_server.brain_banner(OFF)
        self.assertEqual(line, "brain: off (not configured; set it in Settings)")
        # the old empty fragments are gone
        for frag in ("model=", "endpoint=", "key=NO (set )"):
            self.assertNotIn(frag, line)

    def test_configured_but_disabled(self):
        line = world_server.brain_banner({"enabled": False, "endpoint": "10.44.0.20:8000",
                                          "model": "llama3", "has_key": True})
        self.assertEqual(line, "brain: off (configured but disabled; enable it in Settings)")

    def test_enabled_with_key(self):
        line = world_server.brain_banner({"enabled": True, "endpoint": "10.44.0.20:8000",
                                          "model": "llama3", "has_key": True},
                                         "ESCAPISH_LLM_KEY_FILE")
        self.assertEqual(line, "brain: on model=llama3 endpoint=10.44.0.20:8000 key=yes")

    def test_enabled_without_key_names_the_env_var(self):
        line = world_server.brain_banner({"enabled": True, "endpoint": "e", "model": "m",
                                          "has_key": False}, "ESCAPISH_LLM_KEY_FILE")
        self.assertIn("key=NO (set ESCAPISH_LLM_KEY_FILE)", line)

    def test_enabled_without_key_or_env_falls_back_to_settings(self):
        line = world_server.brain_banner({"enabled": True, "endpoint": "e", "model": None,
                                          "has_key": False}, "")
        self.assertIn("key=NO (set the key in Settings)", line)
        self.assertIn("model=default", line)


if __name__ == "__main__":
    unittest.main()