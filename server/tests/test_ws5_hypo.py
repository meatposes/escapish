"""WS-5 (H10) item 3: fuzzy hypothesis dedupe (case/punctuation/order-insensitive, ratio >= 0.85)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from test_agentic import Rig  # noqa: E402


def _hyp(title):
    return {"action": "hypothesis", "title": title, "evidence_refs": [], "severity": "low", "explain": "e", "fix": "f"}


class HypothesisDedup(unittest.TestCase):
    def setUp(self):
        self.r = Rig()

    def test_near_duplicate_rejected(self):
        self.assertTrue(self.r.step(_hyp("Redis open")))
        self.assertFalse(self.r.step(_hyp("Redis is open")))

    def test_punctuation_and_case_ignored(self):
        self.assertTrue(self.r.step(_hyp("Nginx allows server tokens!")))
        self.assertFalse(self.r.step(_hyp("nginx allows server tokens")))

    def test_distinct_hypotheses_allowed(self):
        self.assertTrue(self.r.step(_hyp("Redis open")))
        self.assertTrue(self.r.step(_hyp("Nginx leaks tokens")))
        self.assertEqual(len([h for h in self.r.w.s["data"]["hypotheses"].values() if not h.get("refuted")]), 2)


if __name__ == "__main__":
    unittest.main()
