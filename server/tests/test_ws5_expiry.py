"""WS-5 (H10) item 2: learned tests expire; expiry raises a re-approval question;
an unanswered one retires the test. Back-compat: tests stored without expires_at keep running."""
import json
import os
import sys
import threading
import unittest
from http.server import ThreadingHTTPServer
from urllib import error, request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

import world_server  # noqa: E402
from test_agentic import APPROVE, FakeBrain, Rig  # noqa: E402

T1 = {"title": "Hostname readable", "argv": ["cat", "/etc/hostname"],
      "rule": {"type": "regex", "pattern": ".+", "flags": "m", "when": "match"},
      "severity": "info", "district": "network", "explain": "e", "fix": "f"}


class LearnedExpiry(unittest.TestCase):
    def setUp(self):
        self.r = Rig(replies=[APPROVE], learned_expiry_days=2)
        self.r.w.httpd = ThreadingHTTPServer(("127.0.0.1", 0), world_server.make_handler(self.r.w, ".", FakeBrain()))
        threading.Thread(target=self.r.w.httpd.serve_forever, daemon=True).start()

    def tearDown(self):
        self.r.w.httpd.shutdown()

    def post(self, path, body):
        req = request.Request("http://127.0.0.1:%d%s" % (self.r.w.httpd.server_address[1], path),
                              data=json.dumps(body).encode(), method="POST",
                              headers={"Content-Type": "application/json"})
        try:
            with request.urlopen(req) as f:
                return f.status, json.loads(f.read())
        except error.HTTPError as e:
            return e.code, json.loads(e.read())

    def _approve_a_t1_test(self):
        r = self.r
        p, reason = r.ag.props.submit("a-noodle", "test", T1["title"], "t", test=dict(T1))
        self.assertIsNotNone(p, reason)
        pid = p["id"]
        r.ag.tick()
        self.assertEqual(r.ag.props.get(pid)["status"], "awaiting_you")
        code, _ = self.post("/api/proposals/%s/decide" % pid, {"choice": "once"})
        self.assertEqual(code, 200)
        self.assertEqual(r.ag.props.get(pid)["status"], "approved")
        r.ag.tick()
        self.assertEqual(r.w.s["data"]["learned_results"]["learned-001"]["rc"], 0)
        return pid

    def test_new_learned_tests_get_expiry(self):
        self._approve_a_t1_test()
        t = self.r.w.s["data"]["learned_tests"]["learned-001"]
        self.assertEqual(t["expires_at"], 1000 + 2 * 86400)
        self.r.t[0] += 3600
        self.assertTrue(self.r.ag.run_learned_due())  # not expired: still runs when due

    def test_expired_test_stops_and_asks(self):
        self._approve_a_t1_test()
        self.r.t[0] += 3 * 86400
        self.assertFalse(self.r.ag.run_learned_due())  # expired: not run
        self.r.ag.tick()
        snap = self.r.w.snapshot()
        self.assertTrue(any("Re-approve test:" in str(q.get("title")) for q in snap.get("questions", [])))
        p = [q for q in self.r.w.s["proposals"].values() if q.get("reapprove") == "learned-001"][0]
        code, _ = self.post("/api/proposals/%s/decide" % p["id"], {"choice": "once"})
        self.assertEqual(code, 200)
        self.assertEqual(self.r.ag.props.get(p["id"])["status"], "approved")
        self.r.ag.tick()
        t = self.r.w.s["data"]["learned_tests"]["learned-001"]
        self.assertEqual(t["expires_at"], self.r.t[0] + 2 * 86400)  # window reset from the re-approval
        self.assertIsNone(t.get("expiry_state"))

    def test_unanswered_expiry_retires(self):
        self._approve_a_t1_test()
        self.r.t[0] += 3 * 86400
        self.r.ag.tick()
        self.assertEqual(self.r.w.s["data"]["learned_tests"]["learned-001"].get("expiry_state"), "reasked")
        self.r.t[0] += 25 * 3600  # the 24 h question window closes
        self.r.ag.tick()
        self.assertNotIn("learned-001", self.r.w.s["data"]["learned_tests"])
        self.assertFalse(any(q.get("reapprove") == "learned-001" and q["status"] == "awaiting_you"
                              for q in self.r.w.s["proposals"].values()))

    def test_legacy_tests_without_expiry_keep_running(self):
        r = self.r
        r.w.s["data"].setdefault("learned_tests", {})["learned-900"] = {**T1, "id": "learned-900", "by": "a-noodle", "by_name": "Noodle"}
        r.t[0] += 3600
        self.assertTrue(r.ag.run_learned_due())
        self.assertIn("learned-900", r.w.s["data"]["learned_results"])


if __name__ == "__main__":
    unittest.main()
