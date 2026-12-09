"""H28b (review fixes, items 1, 2, 5-server, 9): the agentic
autonomy default is "referee" and the shipped toml never drifts from the schema;
POST/PUT bodies are capped and Content-Length is parsed defensively; every admin
403 carries "code": "admin_required"; POST /api/chests/<id>/ask is admin-gated;
the built-in default port matches the launcher (8099)."""
import copy
import http.client
import json
import os
import shutil
import sys
import tempfile
import threading
import tomllib
import unittest
from http.server import ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from escapish import agentic as agentic_mod, llm, referee as referee_mod, settings, world  # noqa: E402
import world_server  # noqa: E402

ENV_KEYS = ("ESCAPISH_CONFIG_DIR", "ESCAPISH_LLM_URL", "ESCAPISH_LLM_MODEL",
            "ESCAPISH_LLM_KEY_ENV", "ESCAPISH_LLM_KEY_FILE")
LOOP = {"Host": "127.0.0.1:8099"}
EVIL = {"Host": "evil.example"}  # loopback client, non-loopback Host -> not admin
_MISSING = object()

# The shipped toml ships the brain OFF (no endpoint, no model): these keys must
# equal the schema defaults so a stranger never inherits someone else's setup.
TOML_EXEMPT = ("llm.api_key_env", "llm.extra")
# agentic.search_url "" means search is off; the built-in default is "" too
# (agentic.py: `a.get("search_url") or SEARCH_URL`, referee.SEARCH_URL = "").
EFFECTIVE = {"agentic.search_url": referee_mod.SEARCH_URL}


def base_cfg():
    return {"pace": 1.0, "roles": [], "subnets": [], "research": True,
            "llm": {"enabled": True, "url": "http://h:1/v1", "model": "m"},
            "peers": {"enabled": False}, "agentic": {"autonomy": "referee"}}


def shipped_toml():
    with open(world_server.DEFAULT_CONFIG, "rb") as f:
        return tomllib.load(f)


def toml_drift(toml_data, schema=None, exempt=TOML_EXEMPT, effective=EFFECTIVE):
    """-> ["key: toml=... schema_default=...", ...] for every schema key the toml
    sets whose value differs from the schema _default (item 1's drift guard)."""
    bad = []
    for section in schema if schema is not None else settings.SCHEMA:
        for field in section["fields"]:
            key = field["key"]
            if key in exempt or "_default" not in field:
                continue
            if "." in key:
                sec, sub = key.split(".", 1)
                sec_val = toml_data.get(sec)
                val = sec_val.get(sub, _MISSING) if isinstance(sec_val, dict) else _MISSING
            else:
                val = toml_data.get(key, _MISSING)
            if val is _MISSING:
                continue
            want = effective.get(key, field["_default"])
            if val != want:
                bad.append("%s: toml=%r schema_default=%r" % (key, val, field["_default"]))
    return bad


class AutonomyDefaultTests(unittest.TestCase):
    """Item 1: the default IS "referee" - schema, agentic.py DEFAULTS and docs agree."""

    def test_schema_default_is_referee(self):
        self.assertEqual(settings.FIELDS["agentic.autonomy"]["_default"], "referee")
        self.assertIn("referee", [o["value"] for o in settings.AUTONOMY])

    def test_agentic_defaults_agree(self):
        # agentic.py is H28a's file; the brief only asks that the two agree.
        self.assertEqual(agentic_mod.DEFAULTS["autonomy"],
                         settings.FIELDS["agentic.autonomy"]["_default"])

    def test_shipped_toml_matches_schema_defaults(self):
        self.assertEqual(toml_drift(shipped_toml()), [])

    def test_drift_guard_has_teeth(self):
        """The pre-fix state (schema said "ask", the shipped toml said "referee")
        must be reported - that silent override is exactly what item 1 caught."""
        broken = copy.deepcopy(settings.SCHEMA)
        hit = False
        for section in broken:
            for field in section["fields"]:
                if field["key"] == "agentic.autonomy":
                    field["_default"] = "ask"
                    hit = True
        self.assertTrue(hit)
        bad = toml_drift(shipped_toml(), schema=broken)
        self.assertTrue(any(b.startswith("agentic.autonomy") for b in bad), bad)


class ContentLengthTests(unittest.TestCase):
    """Item 2: parse_content_length is defensive; both verbs cap at MAX_BODY."""

    class H:
        def __init__(self, d):
            self.d = d

        def get(self, k):
            return self.d.get(k)

    def test_parse_content_length(self):
        P = world_server.parse_content_length
        self.assertEqual(P(self.H({})), (0, None))  # no header -> empty body
        self.assertEqual(P(self.H({"Content-Length": "123"})), (123, None))
        self.assertEqual(P(self.H({"Content-Length": " 123 " })), (123, None))
        self.assertEqual(P(self.H({"Content-Length": "0"})), (0, None))
        for garbage in ("abc", "-1", "", "1.5", "0x10", "1e3", "12,345"):
            self.assertEqual(P(self.H({"Content-Length": garbage})), (0, 400), garbage)

    def test_shipped_cap_is_64k(self):
        self.assertEqual(settings.MAX_BODY, 64 * 1024)


class ServerFixture(unittest.TestCase):
    """A real world_server handler on an ephemeral port (test_settings.HttpTests pattern)."""

    def setUp(self):
        self.saved_env = {k: os.environ.get(k) for k in ENV_KEYS}
        for k in ENV_KEYS:
            os.environ.pop(k, None)
        self.dir = tempfile.mkdtemp()
        os.environ["ESCAPISH_CONFIG_DIR"] = os.path.join(self.dir, "conf")
        cfg = base_cfg()
        self.w = world.World(None, recipe_count={"network": 1})
        self.s = settings.Settings(cfg)
        self.brain = llm.Brain(cfg)
        self.s.attach(world=self.w, brain=self.brain)
        self.s.ensure_token()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0),
                                         world_server.make_handler(self.w, self.dir, self.brain))
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        for k, v in self.saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(self.dir, ignore_errors=True)

    def req(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.httpd.server_address[1], timeout=5)
        c.request(method, path, body=json.dumps(body) if body is not None else None,
                  headers=headers or {})
        r = c.getresponse()
        data = json.loads(r.read().decode() or "null")
        c.close()
        return r.status, data

    def req_raw_cl(self, method, path, content_length):
        """Send an explicit (possibly bogus) Content-Length and NO body; the server
        must answer without trying to read the missing bytes."""
        c = http.client.HTTPConnection("127.0.0.1", self.httpd.server_address[1], timeout=5)
        c.putrequest(method, path)
        c.putheader("Content-Length", content_length)
        c.endheaders()
        r = c.getresponse()
        data = json.loads(r.read().decode() or "null")
        c.close()
        return r.status, data


class BodyCapHttpTests(ServerFixture):
    def test_post_oversized_is_413(self):
        code, out = self.req_raw_cl("POST", "/api/away/seen", str(settings.MAX_BODY + 1))
        self.assertEqual((code, out), (413, {"error": "body too large"}))

    def test_put_oversized_is_413(self):
        code, out = self.req_raw_cl("PUT", "/api/settings", str(settings.MAX_BODY + 1))
        self.assertEqual((code, out), (413, {"error": "body too large"}))

    def test_huge_content_length_is_413(self):
        code, _ = self.req_raw_cl("POST", "/api/away/seen", "9" * 19)  # parses as an int
        self.assertEqual(code, 413)

    def test_garbage_content_length_is_400(self):
        for verb, path in (("POST", "/api/away/seen"), ("PUT", "/api/settings")):
            for bad in ("abc", "-5", "1.5"):
                code, out = self.req_raw_cl(verb, path, bad)
                self.assertEqual((code, out), (400, {"error": "bad Content-Length"}), (verb, bad))

    def test_body_exactly_at_the_cap_is_read(self):
        # Not off-by-one: a MAX_BODY-sized body reaches the route (403 = admin gate,
        # i.e. the body was read and parsed, not rejected as too large).
        body = b'{"values": {}}' + b" " * (settings.MAX_BODY - len(b'{"values": {}}'))
        c = http.client.HTTPConnection("127.0.0.1", self.httpd.server_address[1], timeout=5)
        c.request("PUT", "/api/settings", body=body, headers=EVIL)
        r = c.getresponse()
        out = json.loads(r.read().decode())
        c.close()
        self.assertEqual((r.status, out.get("code")), (403, "admin_required"))


class AdminCodeHttpTests(ServerFixture):
    """Item 5 (server half): every admin 403 also returns "code": "admin_required"."""

    def test_peer_routes(self):
        for act in ("pair", "approve", "reject", "unpair"):
            code, out = self.req("POST", "/api/peers/abc/%s" % act, {}, EVIL)
            self.assertEqual((code, out.get("code")), (403, "admin_required"), act)

    def test_proposals_decide(self):
        code, out = self.req("POST", "/api/proposals/prop-1/decide", {}, EVIL)
        self.assertEqual((code, out.get("code")), (403, "admin_required"))

    def test_rulebook_decide(self):
        code, out = self.req("POST", "/api/rulebook/amd-1/decide", {"choice": "approve"}, EVIL)
        self.assertEqual((code, out.get("code")), (403, "admin_required"))

    def test_settings_routes(self):
        for method, path, body in (("PUT", "/api/settings", b'{"values": {}}'),
                                   ("POST", "/api/llm/test", b""),
                                   ("POST", "/api/server/restart", b"")):
            res = self.s.route(method, path, body, "10.44.0.5", {})
            if res is None:  # route() -> None only for foreign paths
                self.fail("route() did not handle %s %s" % (method, path))
            code, out = res
            self.assertEqual((code, out.get("code")), (403, "admin_required"), path)

    def test_csrf_403s_carry_no_admin_code(self):
        # The CSRF guards fire before the admin gate and are a different failure.
        code, out = self.req("POST", "/api/chests/chest-1/open", {},
                             {"Origin": "https://evil.example"})
        self.assertEqual((code, out), (403, {"error": "cross-site request refused"}))
        code, out = self.req("POST", "/api/away/seen", {}, {"Origin": "https://evil.example"})
        self.assertEqual((code, out), (403, {"error": "cross-origin POST"}))


class ChestAskGateTests(ServerFixture):
    """Item 9: POST /api/chests/<id>/ask spends LLM budget -> admin only."""

    def test_non_admin_is_403(self):
        code, out = self.req("POST", "/api/chests/chest-1/ask", {"question": "hi"}, EVIL)
        self.assertEqual((code, out.get("code")), (403, "admin_required"))

    def test_admin_passes_the_gate(self):
        # Loopback is admin: the gate lets the request through to the chest lookup
        # (no such chest -> 404, not 403).
        code, out = self.req("POST", "/api/chests/chest-1/ask", {"question": "hi"})
        self.assertEqual((code, out), (404, {"error": "no such chest"}))


class PortDefaultTests(unittest.TestCase):
    """Item 9: the built-in default port matches the ./escapish launcher (8099)."""

    def test_default_port_is_8099(self):
        self.assertEqual(world_server.DEFAULT_PORT, 8099)

    def test_launcher_agrees(self):
        with open(os.path.join(HERE, "..", "..", "escapish"), encoding="utf-8",
                  errors="replace") as f:
            launcher = f.read()
        self.assertIn("8099", launcher)


if __name__ == "__main__":
    unittest.main()