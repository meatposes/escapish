import io
import json
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from escapish import llm  # noqa: E402


class Fake:
    def __init__(self, reply=None, exc=None):
        self.reply, self.exc, self.reqs = reply, exc, []

    def __call__(self, req):
        self.reqs.append(req)
        if self.exc:
            raise self.exc
        return io.BytesIO(json.dumps(self.reply).encode())


CHEST = {"title": "SSH accepts password logins", "severity": "high", "evidence": "PasswordAuthentication yes",
         "explain": "x", "fix": "y"}


class BrainTests(unittest.TestCase):
    def test_config_and_key_from_env(self):
        os.environ["TEST_LLM_KEY"] = "sekrit"
        b = llm.Brain({"llm": {"url": "http://h:1/v1", "model": "m", "api_key_env": "TEST_LLM_KEY"}},
                      opener=Fake({"choices": [{"message": {"content": "<think>hmm</think>Use keys."}}]}))
        text, err = b.ask("noodle", CHEST, "")
        self.assertEqual((text, err), ("Use keys.", None))
        req = b.opener.reqs[0]
        self.assertEqual(req.full_url, "http://h:1/v1/chat/completions")
        self.assertEqual(req.get_header("Authorization"), "Bearer sekrit")
        self.assertNotIn("sekrit", json.dumps(b.status()))
        self.assertTrue(b.status()["has_key"])

    def test_key_file(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("filekey\n")
        b = llm.Brain({"llm": {"api_key_env": "NOPE_NOT_SET", "api_key_file": f.name}})
        self.assertEqual(b.key(), "filekey")
        os.unlink(f.name)

    def test_dead_endpoint_is_soft(self):
        import urllib.error
        b = llm.Brain({"llm": {"url": "http://h:1/v1"}}, opener=Fake(exc=urllib.error.URLError("refused")))
        text, err = b.ask("noodle", CHEST, "why?")
        self.assertIsNone(text)
        self.assertIn("unreachable", err)
        self.assertFalse(b.status()["ok"])

    def test_disabled(self):
        b = llm.Brain({"llm": {"enabled": False}})
        self.assertEqual(b.ask("x", CHEST, "")[1], "brain disabled - set [llm] in escapish.toml")
        self.assertFalse(b.narrate("x", "a", "b", lambda t: None))

    def test_rate_limit(self):
        t = [0.0]
        b = llm.Brain({"llm": {"url": "http://h:1/v1", "max_calls_per_min": 2}},
                      opener=Fake({"choices": [{"message": {"content": "hi"}}]}),
                      clock=lambda: t[0])
        got = []
        self.assertTrue(b.narrate("x", "a", "b", got.append))
        self.assertTrue(b.narrate("x", "a", "b", got.append))
        self.assertFalse(b.narrate("x", "a", "b", got.append))
        t[0] = 61
        self.assertTrue(b.narrate("x", "a", "b", got.append))
        time.sleep(0.2)
        self.assertEqual(got, ["hi"] * 3)


if __name__ == "__main__":
    unittest.main()


class ThinkingOverrun(unittest.TestCase):
    """Live game 2026-12-02: a thinking model used the whole max_tokens on reasoning -> empty content."""

    def test_retry_once_with_more_room(self):
        replies = [{"choices": [{"finish_reason": "length", "message": {"content": "", "reasoning_content": "hmm" * 99}}]},
                   {"choices": [{"finish_reason": "stop", "message": {"content": '{"action":"rest"}'}}]}]

        class Seq(Fake):
            def __call__(self, req):
                self.reqs.append(req)
                return io.BytesIO(json.dumps(replies[len(self.reqs) - 1]).encode())
        b = llm.Brain({"llm": {"url": "http://h:1/v1", "model": "m"}}, opener=Seq())
        text, err = b.chat([{"role": "user", "content": "x"}], max_tokens=500)
        self.assertEqual((text, err), ('{"action":"rest"}', None))
        bodies = [json.loads(r.data) for r in b.opener.reqs]
        self.assertEqual([x["max_tokens"] for x in bodies], [500, 2000])

    def test_only_one_retry(self):
        b = llm.Brain({"llm": {"url": "http://h:1/v1", "model": "m"}},
                      opener=Fake({"choices": [{"finish_reason": "length", "message": {"content": ""}}]}))
        self.assertEqual(b.chat([{"role": "user", "content": "x"}], max_tokens=500), (None, "empty reply"))
        self.assertEqual(len(b.opener.reqs), 2)
