"""H30 sealing tests: chest -> probe mapping, T1-only re-verify, outcomes.

Nothing here touches the host: the jail, the prescreen, the recipe catalog and
the checks are patched per test. Run:
    python3 -m unittest discover -s server/tests
"""
import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from escapish import agentic as agentic_mod, checks, city_growth, jail, recipes, rulebook, sealing, vetting, world  # noqa: E402


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def make_world(data=None, chest=None):
    w = world.World(None, clock=Clock(), recipe_count={})
    w.s["data"] = data or {}
    if chest:
        w.s["chests"][chest["id"]] = chest
    return w


def chest(cid="chest-0001", key="find:f1", deps=None, status="opened", **extra):
    c = {"id": cid, "key": key, "severity": "high", "title": "Postgres exposed to 0.0.0.0",
         "evidence": "quote", "explain": "why", "fix": "bind to localhost", "cve": None,
         "deps": deps or [], "status": status, "building": "self:net:port:tcp:5432",
         "district": "network", "found_at": 900.0, "justification": None, "resolved_at": None}
    c.update(extra)
    return c


T1 = {"ok": True, "tier": "T1", "argv": None, "reasons": []}


def prescreen_t1(argv, label=None):
    return dict(T1, argv=list(argv))


class SourceMapping(unittest.TestCase):
    def test_maps_every_namespace(self):
        w = make_world(data={"agent_findings": {"f1": {"argv": ["ls"]}},
                             "learned_tests": {"t9": {"argv": ["ls"]}}})
        self.assertEqual(sealing.source_of(w, chest(key="find:f1")), ("find", "f1"))
        self.assertEqual(sealing.source_of(w, chest(key="learned:t9")), ("learned", "t9"))
        self.assertEqual(sealing.source_of(w, chest(key="hyp:h1")), ("hyp", "h1"))
        self.assertEqual(sealing.source_of(w, chest(key="db-exposed:5432", deps=["ports"])),
                         ("catalog", ["ports"]))
        kind, why = sealing.source_of(w, chest(key="find:gone"))
        self.assertEqual(kind, "unknown")
        self.assertIn("gone", why)


class FindChests(unittest.TestCase):
    def test_seals_when_quote_is_gone(self):
        w = make_world(
            data={"agent_findings": {"f1": {"argv": ["ss", "-tlnp"], "quote": "0.0.0.0:5432",
                                            "title": "Postgres exposed", "by": "crew1"}}},
            chest=chest())
        with mock.patch.object(vetting, "prescreen", prescreen_t1), \
                mock.patch.object(jail, "run",
                                  lambda a: {"ok": True, "rc": 0, "out": "127.0.0.1:5432", "ms": 1,
                                             "error": None}):
            code, out = sealing.reverify(w, "chest-0001")
        self.assertEqual(code, 200)
        self.assertEqual(out["outcome"], "sealed")
        c = w.s["chests"]["chest-0001"]
        self.assertEqual(c["status"], "sealed")
        self.assertEqual(c["sealed_at"], 1000.0)
        self.assertEqual(c["found_by"], "crew1")
        self.assertEqual(w.s["data"]["agent_findings"]["f1"]["resolved"], 1000.0)

    def test_still_open_records_last_checked(self):
        w = make_world(
            data={"agent_findings": {"f1": {"argv": ["ss", "-tlnp"], "quote": "0.0.0.0:5432",
                                            "title": "t", "by": "crew1"}}},
            chest=chest())
        with mock.patch.object(vetting, "prescreen", prescreen_t1), \
                mock.patch.object(jail, "run",
                                  lambda a: {"ok": True, "rc": 0, "out": "LISTEN 0.0.0.0:5432", "ms": 1,
                                             "error": None}):
            code, out = sealing.reverify(w, "chest-0001")
        self.assertEqual((code, out["outcome"]), (200, "still_open"))
        self.assertEqual(w.s["chests"]["chest-0001"]["last_checked"], 1000.0)


class T1Only(unittest.TestCase):
    def test_t2_is_refused_and_the_jail_never_runs(self):
        w = make_world(data={"agent_findings": {"f1": {"argv": ["docker", "ps"], "quote": "q",
                                                       "title": "t"}}},
                       chest=chest())

        def boom(argv):
            raise AssertionError("jail.run must not be called for T2")

        def prescreen_t2(argv, label=None):
            return {"ok": True, "tier": "T2", "argv": list(argv), "reasons": []}

        with mock.patch.object(vetting, "prescreen", prescreen_t2), \
                mock.patch.object(jail, "run", boom):
            code, out = sealing.reverify(w, "chest-0001")
        self.assertEqual(code, 200)
        self.assertEqual(out["outcome"], "unknown")
        self.assertIn("T2", out["error"])
        self.assertEqual(w.s["chests"]["chest-0001"]["status"], "opened")

    def test_prescreen_block_is_unknown(self):
        w = make_world(data={"agent_findings": {"f1": {"argv": ["rm", "-rf", "/"], "quote": "q",
                                                       "title": "t"}}},
                       chest=chest())
        with mock.patch.object(vetting, "prescreen",
                               lambda a, l=None: {"ok": False, "tier": "T3", "argv": a,
                                                  "reasons": ["destructive"]}), \
                mock.patch.object(jail, "run",
                                  lambda a: {"ok": True, "rc": 0, "out": "", "ms": 1, "error": None}):
            code, out = sealing.reverify(w, "chest-0001")
        self.assertEqual(out["outcome"], "unknown")
        self.assertIn("prescreen", out["error"])


class Guardrails(unittest.TestCase):
    def test_unknown_chest_404_then_rate_limit_429(self):
        w = make_world(data={"agent_findings": {"f1": {"argv": ["ls"], "quote": "q", "title": "t"}}},
                       chest=chest())
        code, out = sealing.reverify(w, "chest-9999")
        self.assertEqual(code, 404)
        with mock.patch.object(vetting, "prescreen", prescreen_t1), \
                mock.patch.object(jail, "run",
                                  lambda a: {"ok": True, "rc": 0, "out": "q is still here", "ms": 1,
                                             "error": None}):
            self.assertEqual(sealing.reverify(w, "chest-0001")[0], 200)
            code, out = sealing.reverify(w, "chest-0001")
        self.assertEqual(code, 429)
        self.assertEqual(out["code"], "rate_limited")

    def test_sealed_chest_is_never_reverified(self):
        w = make_world(chest=chest(status="sealed"))
        code, out = sealing.reverify(w, "chest-0001")
        self.assertEqual(code, 409)
        self.assertEqual(out["error"], "already sealed")


class CatalogChests(unittest.TestCase):
    def _fake_recipe(self):
        r = {"id": "ports", "district": "network", "why": "who listens",
             "parse": lambda results, data: {"data": {"ports": {"repatched": True}}}}
        return r

    def test_seals_via_the_recipe_run_path(self):
        w = make_world(chest=chest(key="db-exposed:5432", deps=["ports"]))
        with mock.patch.object(recipes, "BY_ID", {"ports": self._fake_recipe()}), \
                mock.patch.object(recipes, "argvs_for", lambda r, d: [["ss", "-tlnp"]]), \
                mock.patch.object(vetting, "prescreen", prescreen_t1), \
                mock.patch.object(jail, "run",
                                  lambda a: {"ok": True, "rc": 0, "out": "127.0.0.1:5432", "ms": 1,
                                             "error": None}), \
                mock.patch.object(checks, "run_all", lambda d: []):
            code, out = sealing.reverify(w, "chest-0001")
        self.assertEqual((code, out["outcome"]), (200, "sealed"))
        self.assertEqual(w.s["chests"]["chest-0001"]["status"], "sealed")
        self.assertTrue(w.s["data"]["ports"]["repatched"])  # the recipe's parse output was applied

    def test_probe_failure_is_unknown(self):
        w = make_world(chest=chest(key="db-exposed:5432", deps=["ports"]))
        with mock.patch.object(recipes, "BY_ID", {"ports": self._fake_recipe()}), \
                mock.patch.object(recipes, "argvs_for", lambda r, d: [["ss", "-tlnp"]]), \
                mock.patch.object(vetting, "prescreen", prescreen_t1), \
                mock.patch.object(jail, "run",
                                  lambda a: {"ok": False, "rc": 1, "out": "", "ms": 1,
                                             "error": "boom"}), \
                mock.patch.object(checks, "run_all", lambda d: []):
            code, out = sealing.reverify(w, "chest-0001")
        self.assertEqual((code, out["outcome"]), (200, "unknown"))
        self.assertIn("failed", out["error"])


class Growth(unittest.TestCase):
    """Item 3: sealed structure per district + Wall of Sealed + XP for the finder."""

    def _sealed(self, severity="high"):
        w = world.World(None, clock=Clock(), recipe_count={})
        did = next(iter(w.s["districts"]))
        w.s["chests"]["chest-0001"] = chest(district=did, severity=severity)
        w.s["data"] = {"agent_findings": {"f1": {"argv": ["ss", "-tlnp"], "quote": "q",
                                                 "title": "Postgres exposed", "by": "crew1"}}}
        return w, did

    def _seal_it(self, w):
        with mock.patch.object(vetting, "prescreen", prescreen_t1), \
                mock.patch.object(jail, "run",
                                  lambda a: {"ok": True, "rc": 0, "out": "nothing", "ms": 1,
                                             "error": None}):
            code, out = sealing.reverify(w, "chest-0001")
        self.assertEqual((code, out["outcome"]), (200, "sealed"))

    def test_seal_raises_structure_and_wall_entry(self):
        w, did = self._sealed()
        self._seal_it(w)
        g = city_growth.state(w)
        self.assertIn("chest-0001", g["wall"]["seals"])
        rec = g["wall"]["seals"]["chest-0001"]
        self.assertEqual(rec["district"], did)
        self.assertEqual(rec["by"], "crew1")
        b = w.s["buildings"][rec["building"]]
        self.assertEqual((b["kind"], b["district"], b["z"]), ("seal", did, 3))  # high -> taller

    def test_low_severity_structure_is_shorter(self):
        w, _ = self._sealed(severity="medium")
        self._seal_it(w)
        g = city_growth.state(w)
        b = w.s["buildings"][g["wall"]["seals"]["chest-0001"]["building"]]
        self.assertEqual(b["z"], 1)

    def test_seal_mark_is_idempotent(self):
        w, _ = self._sealed()
        self._seal_it(w)
        city_growth.seal_mark(w, w.s["chests"]["chest-0001"])
        self.assertEqual(len(city_growth.state(w)["wall"]["seals"]), 1)

    def test_xp_goes_to_the_finder(self):
        class Recorder:
            def __init__(self):
                self.calls = []

            def xp(self, aid, n, why="", ref=None):
                self.calls.append((aid, n, why, ref))

        w, _ = self._sealed()
        w.agentic = Recorder()
        self._seal_it(w)
        self.assertEqual(w.agentic.calls,
                         [("crew1", agentic_mod.XP["sealed"], "sealed a breach", "chest-0001")])

    def test_wall_monument_one_per_city_create_update_idempotent(self):
        w, _ = self._sealed()
        self._seal_it(w)
        b = w.s["buildings"]["growth:wall"]
        kernel = "self:kernel" if "self:kernel" in w.s["districts"] else min(w.s["districts"])
        self.assertEqual((b["kind"], b["district"], b["label"]),
                         ("wall", kernel, "Wall of Sealed (1)"))
        self.assertEqual(b["detail"]["count"], 1)
        self.assertEqual(len(b["detail"]["seals"]), 1)
        # a second seal updates the SAME monument (create-once, update-always)
        g = city_growth.state(w)
        g["wall"]["seals"]["chest-0002"] = {"chest": "chest-0002", "title": "second breach",
                                            "sealed_at": 1001.0, "t": 1001.0}
        city_growth.wall_mark(w)
        b = w.s["buildings"]["growth:wall"]
        self.assertEqual(b["label"], "Wall of Sealed (2)")
        self.assertEqual(b["detail"]["count"], 2)
        # idempotent: re-sealing chest-0001 changes nothing
        city_growth.seal_mark(w, w.s["chests"]["chest-0001"])
        self.assertEqual(w.s["buildings"]["growth:wall"]["label"], "Wall of Sealed (2)")
        # z grows with the count, capped; detail keeps the 5 newest
        for i in range(10):
            g["wall"]["seals"]["x%d" % i] = {"chest": "x%d" % i,
                                             "sealed_at": 2000.0 + i, "t": 2000.0 + i}
        city_growth.wall_mark(w)
        b = w.s["buildings"]["growth:wall"]
        self.assertEqual(b["z"], city_growth.WALL_Z_CAP)
        self.assertEqual(len(b["detail"]["seals"]), 5)
        self.assertEqual(b["detail"]["seals"][0]["chest"], "x9")  # newest first


class Reopen(unittest.TestCase):
    """Item 2: sealed is permanent; a returning finding becomes a NEW reopened chest."""

    FINDING = {"key": "db-exposed:5432", "building": "self:net:port:tcp:5432", "severity": "high",
               "title": "Postgres exposed", "evidence": "e", "explain": "x", "fix": "f",
               "cve": None, "deps": ["ports"]}

    def _world(self, **chest_kwargs):
        w = world.World(None, clock=Clock(), recipe_count={})
        w.s["chests"]["chest-0001"] = chest(**chest_kwargs)
        w.s["chest_n"] = 1  # the injected chest owns id chest-0001; new ones start at 0002
        return w

    def test_returning_finding_gets_new_reopened_chest(self):
        w = self._world(key="db-exposed:5432", deps=["ports"], status="sealed",
                        found_by="crew1", sealed_at=950.0)
        with mock.patch.object(checks, "run_all", lambda d: [dict(self.FINDING)]), \
                mock.patch.object(rulebook, "overlay", lambda s, f: f):
            w.reconcile({"ports"})
        seals = [c for c in w.s["chests"].values() if c["status"] == "sealed"]
        reopened = [c for c in w.s["chests"].values() if c["status"] == "reopened"]
        self.assertEqual(len(seals), 1)
        self.assertEqual(seals[0]["sealed_at"], 950.0)  # the seal is untouched
        self.assertEqual(len(reopened), 1)
        self.assertEqual(reopened[0]["reopened_from"], "chest-0001")
        self.assertEqual(reopened[0]["found_at"], 1000.0)

    def test_sealed_chest_not_swept_to_verified(self):
        w = self._world(key="db-exposed:5432", deps=["ports"], status="sealed", sealed_at=950.0)
        with mock.patch.object(checks, "run_all", lambda d: []), \
                mock.patch.object(rulebook, "overlay", lambda s, f: f):
            w.reconcile({"ports"})
        c = w.s["chests"]["chest-0001"]
        self.assertEqual(c["status"], "sealed")
        self.assertIsNone(c["resolved_at"])

    def test_actions_refused_on_sealed(self):
        w = self._world(status="sealed", sealed_at=950.0)
        self.assertEqual(w.chest_action("chest-0001", "fix")[0], 409)
        self.assertEqual(w.chest_action("chest-0001", "accept", "because")[0], 409)
        self.assertEqual(w.s["chests"]["chest-0001"]["status"], "sealed")


class Route(unittest.TestCase):
    """POST /api/chests/<id>/reverify through the real handler (admin gate, CSRF)."""

    def _serve(self, w):
        import json as _json
        import threading
        import urllib.error
        import urllib.request
        from http.server import ThreadingHTTPServer
        import world_server
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), world_server.make_handler(w, ".", None))
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        port = httpd.server_address[1]

        def post(path, origin=None):
            req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path),
                                         data=b"{}", method="POST")
            if origin:
                req.add_header("Origin", origin)
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    return r.status, _json.loads(r.read())
            except urllib.error.HTTPError as e:
                return e.code, _json.loads(e.read())

        return httpd, post

    def test_seals_over_http_then_gates(self):
        w = make_world(
            data={"agent_findings": {"f1": {"argv": ["ss", "-tlnp"], "quote": "q", "title": "t"}}},
            chest=chest())
        httpd, post = self._serve(w)
        try:
            with mock.patch.object(vetting, "prescreen", prescreen_t1), \
                    mock.patch.object(jail, "run",
                                      lambda a: {"ok": True, "rc": 0, "out": "nothing", "ms": 1,
                                                 "error": None}):
                code, out = post("/api/chests/chest-0001/reverify")
            self.assertEqual((code, out["outcome"]), (200, "sealed"))
            # cross-site Origin is refused before anything else runs
            code, out = post("/api/chests/chest-0001/reverify", origin="http://evil.example")
            self.assertEqual(code, 403)
            # non-admin is refused
            class Deny:
                def is_admin(self, ip, headers):
                    return False

                def route(self, *a):
                    return None

            w.settings = Deny()
            code, out = post("/api/chests/chest-0002/reverify")
            self.assertEqual((code, out["code"]), (403, "admin_required"))
            # unknown chest still 404s for the admin path
            w.settings = None
            code, out = post("/api/chests/nope/reverify")
            self.assertEqual(code, 404)
        finally:
            httpd.shutdown()


if __name__ == "__main__":
    unittest.main()