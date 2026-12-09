"""Web perf (2026-12-02): gzip the world snapshot and serve precompressed static files."""
import gzip
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
import urllib.request
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import world_server  # noqa: E402
from escapish import world  # noqa: E402


class Brain:
    def status(self):
        return {}


class GzipTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="escapish-gz-")
        self.wasm = os.path.join(self.dir, "index.wasm")
        with open(self.wasm, "wb") as f:
            f.write(b"\0asm" + b"x" * 50000)
        with open(self.wasm + ".gz", "wb") as f:
            f.write(gzip.compress(open(self.wasm, "rb").read()))
        self.w = world.World(None)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), world_server.make_handler(self.w, self.dir, Brain()))
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.base = "http://127.0.0.1:%d" % self.httpd.server_address[1]

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def get(self, path, **headers):
        req = urllib.request.Request(self.base + path, headers=headers)
        try:
            with urllib.request.urlopen(req) as r:
                return r.status, dict(r.headers), r.read()
        except urllib.error.HTTPError as e:
            return e.code, dict(e.headers), e.read()

    def test_world_gzipped_only_when_accepted(self):
        code, h, body = self.get("/api/world", **{"Accept-Encoding": "gzip"})
        self.assertEqual((code, h.get("Content-Encoding")), (200, "gzip"))
        self.assertIn("districts", json.loads(gzip.decompress(body)))
        code, h, body = self.get("/api/world")
        self.assertIsNone(h.get("Content-Encoding"))
        self.assertIn("districts", json.loads(body))

    def test_static_precompressed_and_304(self):
        code, h, body = self.get("/index.wasm", **{"Accept-Encoding": "gzip, br"})
        self.assertEqual((code, h.get("Content-Encoding"), h.get("Content-Type")), (200, "gzip", "application/wasm"))
        self.assertEqual(gzip.decompress(body), open(self.wasm, "rb").read())
        code, _, _ = self.get("/index.wasm", **{"Accept-Encoding": "gzip", "If-Modified-Since": h["Last-Modified"]})
        self.assertEqual(code, 304)
        code, h, body = self.get("/index.wasm")  # no gzip support -> plain file
        self.assertIsNone(h.get("Content-Encoding"))
        self.assertEqual(body, open(self.wasm, "rb").read())

    def test_stale_gz_ignored(self):
        os.utime(self.wasm + ".gz", (time.time() - 3600,) * 2)
        _, h, _ = self.get("/index.wasm", **{"Accept-Encoding": "gzip"})
        self.assertIsNone(h.get("Content-Encoding"))


if __name__ == "__main__":
    unittest.main()
