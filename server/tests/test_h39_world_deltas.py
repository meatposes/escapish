"""H39: /api/world?since= deltas, ETag conditional GET, snapshot ring (WORLD_CONTRACT "World deltas")."""
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import world_server  # noqa: E402
from escapish import world  # noqa: E402


class Brain:
    def status(self):
        return {}


def snap_diff_client(base_snap, delta):
    """Client-side apply, mirrored here so a server delta can be checked against a full fetch:
    set -> replace, changed -> upsert by id, removed -> drop ids."""
    out = {}
    for k, v in base_snap.items():
        out[k] = dict(v) if isinstance(v, dict) else (list(v) if isinstance(v, list) else v)
    out["seq"] = delta["seq"]  # the client moves its model seq with the delta
    for key, objs in delta.get("set", {}).items():
        out[key] = objs
    for key, by_id in delta.get("changed", {}).items():
        lst = [o for o in out.get(key, []) if isinstance(o, dict) and "id" in o]
        keep = {o["id"]: o for o in lst}
        keep.update(by_id)
        out[key] = list(keep.values())
    for key, ids in delta.get("removed", {}).items():
        out[key] = [o for o in out.get(key, []) if not (isinstance(o, dict) and o.get("id") in ids)]
    return out


class DeltaTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="escapish-h39-")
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

    def test_diff_snapshots_pure_function(self):
        old = {"seq": 5, "version": 1, "agents": [{"id": "a1", "state": "idle"}, {"id": "a2", "state": "walk"}],
               "stats": {"x": 1}}
        cur = {"seq": 9, "version": 1, "agents": [{"id": "a1", "state": "walk"}, {"id": "a3", "state": "idle"}],
               "stats": {"x": 2}}
        d = world.diff_snapshots(old, cur)
        self.assertNotIn("seq", json.dumps(d))  # seq is never diffed into the body
        self.assertEqual(d["changed"]["agents"], {"a1": cur["agents"][0], "a3": cur["agents"][1]})
        self.assertEqual(d["removed"]["agents"], ["a2"])
        self.assertEqual(d["set"], {"stats": {"x": 2}})
        self.assertEqual(d["version"] if "version" in d else None, None)  # unchanged keys stay out

    def test_no_arg_response_unchanged_for_old_clients(self):
        # H39 keeps /api/world (no args) byte-for-byte compatible for old clients and peers:
        # same body as world.snapshot() (minus the volatile "now"), plus the ETag header.
        code, h, body = self.get("/api/world")
        self.assertEqual(code, 200)
        got = json.loads(body)
        want = dict(self.w.snapshot())
        self.assertIn("now", got)  # still served, as today
        got.pop("now", None)
        want.pop("now", None)
        self.assertEqual(got, want)
        self.assertTrue(h.get("ETag", "").startswith('"'))

    def test_delta_applies_to_same_model_as_full_fetch(self):
        code, _, body = self.get("/api/world")
        self.assertEqual(code, 200)
        full0 = json.loads(body)
        seq0 = full0["seq"]
        # drive a real change: an event + a chest state flip
        self.w.emit("chest", "chest-0001 was opened by a1", agent="a1", ref="chest-0001")
        assert self.w.s is not None
        self.w.s["chests"]["chest-0001"] = {
            "id": "chest-0001", "key": "k1", "building": "b:1", "district": "self:kernel",
            "status": "opened", "severity": "high", "title": "test chest", "evidence": "", "explain": "",
            "fix": "", "cve": None, "found_at": 0.0, "justification": None, "resolved_at": None,
        }
        code, _, body = self.get("/api/world?since=%d" % seq0)
        self.assertEqual(code, 200)
        delta = json.loads(body)
        self.assertEqual((delta["full"], delta["base"], delta["seq"]), (False, seq0, delta["seq"]))
        # the client applying the delta to its last full snapshot must land on the same model
        # as a fresh full fetch
        code, _, body2 = self.get("/api/world")
        full1 = json.loads(body2)
        # "now" is a live clock stamp in every snapshot (volatile by design): compare around it
        a = snap_diff_client(full0, delta)
        a.pop("now", None)
        b = dict(full1)
        b.pop("now", None)
        self.assertEqual(a, b)
        # and the delta itself must be smaller than the full snapshot
        self.assertLess(len(body), len(body2))

    def test_etag_304_when_unchanged(self):
        code, h, _ = self.get("/api/world")
        etag = h.get("ETag")
        self.assertTrue(etag and etag.startswith('"') and etag.endswith('"'))
        code, h2, body = self.get("/api/world", **{"If-None-Match": etag})
        self.assertEqual(code, 304)
        self.assertEqual(body, b"")
        self.assertEqual(h2.get("ETag"), etag)
        # world changed -> the old etag no longer matches
        self.w.emit("chest", "x", agent="a1")
        code, h3, body = self.get("/api/world", **{"If-None-Match": etag})
        self.assertEqual(code, 200)
        self.assertNotEqual(h3.get("ETag"), etag)

    def test_stale_base_falls_back_to_full(self):
        # serve SNAP_RING+1 snapshots so the first one is evicted from the ring
        seqs = []
        for _ in range(world.SNAP_RING + 1):
            code, h, body = self.get("/api/world")
            snap = json.loads(body)
            seqs.append(snap["seq"])
            self.w.emit("chest", "tick", agent="a1")  # bump seq between serves
        code, _, body = self.get("/api/world?since=%d" % seqs[0])
        d = json.loads(body)
        self.assertNotIn("full", d)  # a full snapshot has no "full" flag; only deltas do
        self.assertIn("districts", d)
        # a base still in the ring gets a delta
        code, _, body = self.get("/api/world?since=%d" % seqs[-1])
        d = json.loads(body)
        self.assertEqual(d.get("full"), False)
        self.assertEqual(d.get("base"), seqs[-1])

    def test_delta_carries_no_events(self):
        # the delta endpoint is for world state; events stay on /api/events
        code, _, body = self.get("/api/world")
        seq0 = json.loads(body)["seq"]
        self.w.emit("chest", "hello", agent="a1")
        code, _, body = self.get("/api/world?since=%d" % seq0)
        d = json.loads(body)
        self.assertNotIn("events", d)
        self.assertEqual(d.get("changed"), {})  # nothing id-keyed changed: only seq moved


if __name__ == "__main__":
    unittest.main()