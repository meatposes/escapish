"""WS-5 (H10) item 1: the CSRF guard on the remaining unauthenticated POST routes."""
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
from test_agentic import FakeBrain, Rig  # noqa: E402


class CsrfRoutes(unittest.TestCase):
    def setUp(self):
        self.r = Rig()
        self.r.w.httpd = ThreadingHTTPServer(("127.0.0.1", 0), world_server.make_handler(self.r.w, ".", FakeBrain()))
        threading.Thread(target=self.r.w.httpd.serve_forever, daemon=True).start()

    def tearDown(self):
        self.r.w.httpd.shutdown()

    def post(self, path, body, origin=None):
        req = request.Request("http://127.0.0.1:%d%s" % (self.r.w.httpd.server_address[1], path),
                              data=json.dumps(body).encode(), method="POST",
                              headers={"Content-Type": "application/json"})
        if origin:
            req.add_header("Origin", origin)
        try:
            with request.urlopen(req) as f:
                return f.status, json.loads(f.read())
        except error.HTTPError as e:
            return e.code, json.loads(e.read())

    def test_cross_origin_away_seen_refused(self):
        w = self.r.w
        w.s["away"] = {"since": 1, "facts": 1, "chests": 0, "buildings": 0, "hosts": 0}
        code, _ = self.post("/api/away/seen", {}, origin="http://evil.example")
        self.assertEqual(code, 403)
        self.assertIsNotNone(w.s["away"])  # not seen: the world kept its away state

    def test_same_origin_away_seen_ok(self):
        w = self.r.w
        w.s["away"] = {"since": 1, "facts": 1, "chests": 0, "buildings": 0, "hosts": 0}
        code, _ = self.post("/api/away/seen", {}, origin="http://127.0.0.1:%d" % w.httpd.server_address[1])
        self.assertEqual(code, 200)
        self.assertIsNone(w.s["away"])

    def test_no_origin_away_seen_ok(self):
        w = self.r.w
        w.s["away"] = {"since": 1, "facts": 1, "chests": 0, "buildings": 0, "hosts": 0}
        code, _ = self.post("/api/away/seen", {})
        self.assertEqual(code, 200)
        self.assertIsNone(w.s["away"])

    def test_cross_origin_chest_ask_refused(self):
        code, _ = self.post("/api/chests/chest-0001/ask", {"question": "hi"}, origin="http://evil.example")
        self.assertEqual(code, 403)


if __name__ == "__main__":
    unittest.main()
