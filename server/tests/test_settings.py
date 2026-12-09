"""Settings framework (docs/GAME_SYSTEMS.md §2): schema, validators, atomic PUT,
secrets, precedence, live apply, admin gating, restart_required."""
import http.client
import io
import json
import os
import shutil
import stat
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from escapish import agents, llm, peers, settings, world  # noqa: E402
import world_server  # noqa: E402

# The §2 "Sections and fields (v1)" table, verbatim.
SPEC = {
    "general": ["name", "pace", "data_path"],
    "crew": ["roles", "agentic.autonomy", "agentic.brain_steps_per_hour", "agentic.proposals_per_hour",
             "agentic.max_open_proposals", "agentic.learned_expiry_days", "agentic.preblocks"],
    "brain": ["llm.enabled", "llm.url", "llm.model", "llm.api_key", "llm.api_key_env", "llm.timeout",
              "llm.max_calls_per_min", "llm.temperature", "llm.extra"],
    "explore": ["research", "research_every", "neighbors", "active_scan", "sweep_every", "subnets"],
    "referee": ["agentic.search_url", "agentic.sandbox_image", "agentic.referee_calls_per_hour"],
    "multiplayer": ["peers.enabled", "peers.name", "peers.port", "peers.seeds", "ally_check_every"],
    "rulebook": ["rulebook.auto_apply_minor", "rulebook.review_every_hours"],
}
TYPES = {"bool", "int", "float", "enum", "string", "url", "cidr_list", "host_port_list", "secret", "role_toggles",
         "json"}
LOOP = {"Host": "127.0.0.1:8099"}
ENV_KEYS = ("ESCAPISH_LLM_URL", "ESCAPISH_LLM_MODEL", "ESCAPISH_LLM_KEY_ENV", "ESCAPISH_LLM_KEY_FILE",
            "ESCAPISH_CONFIG_DIR", "TEST_SETTINGS_KEY")


def base_cfg():
    return {"pace": 1.0, "roles": ["fs", "net"], "subnets": [], "research": True,
            "llm": {"enabled": True, "url": "http://h:1/v1", "model": "m", "api_key_env": "",
                    "api_key_file": "~/.config/escapish/llm.key", "extra": {"a": 1}},
            "peers": {"enabled": False}, "agentic": {"autonomy": "ask"}}


class Base(unittest.TestCase):
    def setUp(self):
        self.saved_env = {k: os.environ.get(k) for k in ENV_KEYS}
        for k in ENV_KEYS:
            os.environ.pop(k, None)
        self.dir = tempfile.mkdtemp()
        os.environ["ESCAPISH_CONFIG_DIR"] = os.path.join(self.dir, "conf")

    def tearDown(self):
        for k, v in self.saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(self.dir, ignore_errors=True)

    def make(self, cfg=None, brain=True, **kw):
        cfg = cfg if cfg is not None else base_cfg()
        s = settings.Settings(cfg, **kw)
        b = llm.Brain(cfg) if brain else None
        s.attach(world=None, brain=b, data_path=os.path.join(self.dir, "world.json"))
        s.ensure_token()
        return s, cfg, b


class SchemaTests(Base):
    def test_matches_spec_table(self):
        got = {s["id"]: [f["key"] for f in s["fields"]] for s in settings.SCHEMA}
        self.assertEqual(got, SPEC)

    def test_field_shape(self):
        for s in settings.public_schema():
            self.assertTrue(s["title"] and "help" in s)
            for f in s["fields"]:
                self.assertTrue({"key", "label", "type", "help", "apply", "advanced"} <= set(f), f["key"])
                self.assertIn(f["type"], TYPES)
                self.assertIn(f["apply"], ("live", "restart"))
                self.assertFalse([k for k in f if k.startswith("_")], f["key"])
                if f["type"] in ("int", "float"):
                    self.assertLess(f["min"], f["max"])
                if f["type"] in ("enum", "role_toggles"):
                    self.assertTrue(f["options"])
        roles = next(f for s in settings.public_schema() for f in s["fields"] if f["key"] == "roles")
        self.assertEqual([o["value"] for o in roles["options"]], [a["role"] for a in agents.AGENTS])
        f = settings.FIELDS
        self.assertTrue(f["active_scan"]["warning"])
        self.assertEqual(f["peers.enabled"]["apply"], "restart")
        self.assertEqual(f["peers.port"]["apply"], "restart")
        self.assertTrue(f["llm.extra"]["advanced"] and f["llm.api_key_env"]["advanced"])
        self.assertEqual(f["rulebook.auto_apply_minor"]["_default"], False)
        self.assertEqual(f["rulebook.review_every_hours"]["_default"], 24)
        self.assertEqual((f["pace"]["min"], f["pace"]["max"]), (0.2, 3.0))


class ValidatorTests(unittest.TestCase):
    def ok(self, key, v, want=None):
        got, _ = settings.validate(settings.FIELDS[key], v)
        if want is not None:
            self.assertEqual(got, want)
        return got

    def bad(self, key, *vals):
        for v in vals:
            with self.assertRaises(ValueError, msg="%s accepted %r" % (key, v)):
                settings.validate(settings.FIELDS[key], v)

    def test_bool(self):
        self.ok("research", False, False)
        self.bad("research", "true", 1, 0, None, [], "false")

    def test_int_float(self):
        self.ok("llm.timeout", 30, 30)
        self.ok("llm.timeout", 30.0, 30)
        self.bad("llm.timeout", True, "30", 30.5, 4, 601, None, float("nan"), 10 ** 30)
        self.ok("pace", 0.2)
        self.ok("pace", 3, 3.0)
        self.bad("pace", 0.1, 3.01, float("nan"), float("inf"), "1", False)

    def test_enum(self):
        self.ok("agentic.autonomy", "referee")
        self.bad("agentic.autonomy", "yolo", "", None, ["ask"], "ASK")

    def test_string(self):
        self.ok("name", "  Kestrel  ", "Kestrel")
        self.bad("name", "x" * 25, "a\nb", "a\x00b", 5, None)
        self.ok("llm.model", "qwen3:8b")
        self.bad("llm.model", "a b", "m;rm -rf /", "x" * 201)
        self.ok("llm.api_key_env", "", "")
        self.bad("llm.api_key_env", "1ABC", "A-B", "A B", "$HOME")
        self.ok("agentic.sandbox_image", "python:3.13-slim")
        self.bad("agentic.sandbox_image", "--privileged", "img; rm", "Python")
        self.bad("data_path", "/tmp/x")  # read-only

    def test_url(self):
        self.ok("llm.url", "https://api.openai.com/v1")
        self.ok("llm.url", "http://127.0.0.1:11434/v1")
        self.ok("llm.url", "", "")  # empty endpoint = brain off (shipped default)
        self.bad("llm.url", "javascript:alert(1)", "file:///etc/passwd", "ftp://h/", "http://", "http:///x",
                 "http://user:pw@h/", "http://h/a b", "http://h/\n", "http://h:99999/", None, 5,
                 "gopher://h", "//h/v1", "http://" + "a" * 2050)
        self.ok("agentic.search_url", "", "")  # optional

    def test_cidr_list(self):
        got, warn = settings.validate(settings.FIELDS["subnets"], ["10.44.0.5/24", "10.44.0.0/24", "192.168.1.0/24"])
        self.assertEqual(got, ["10.44.0.0/24", "192.168.1.0/24"])
        self.assertIsNone(warn)
        got, warn = settings.validate(settings.FIELDS["subnets"], ["8.8.8.0/24"])
        self.assertIn("8.8.8.0/24", warn)
        self.ok("subnets", [], [])
        self.bad("subnets", "10.44.0.0/24", ["0.0.0.0/0"], ["1.0.0.0/7"], ["10.44.0.0/33"], ["nope"], [5],
                 ["10.44.0.0/24;rm"], ["10.%d.0.0/16" % i for i in range(33)], None)

    def test_host_port_list(self):
        self.ok("peers.seeds", ["10.44.0.42:8098", "game.lan:9000"], ["10.44.0.42:8098", "game.lan:9000"])
        self.bad("peers.seeds", ["10.44.0.42"], ["h:0"], ["h:65536"], ["h:x"], ["[::1]:8098"], ["a;b:1"],
                 ["a b:1"], ["-h:1"], [":1"], "h:1", [None], ["h:1"] * 33)

    def test_role_toggles(self):
        self.ok("roles", ["net", "fs"], ["fs", "net"])
        self.bad("roles", [], ["root"], "fs", [1], None)

    def test_secret(self):
        self.ok("llm.api_key", None)
        self.ok("llm.api_key", " sk-abc ", "sk-abc")
        self.bad("llm.api_key", "", "   ", "a\nb", 5, {"k": 1}, "x" * 5000)

    def test_json(self):
        self.ok("llm.extra", {"chat_template_kwargs": {"enable_thinking": False}})
        deep = {}
        cur = deep
        for _ in range(12):
            cur["a"] = {}
            cur = cur["a"]
        self.bad("llm.extra", [], "x", None, 5, {"a": "x" * 5000}, {"a": float("nan")}, deep,
                 {"messages": []})


class PutTests(Base):
    def test_atomic_all_or_nothing(self):
        s, cfg, _ = self.make()
        code, out = s.put({"llm.model": "other", "llm.timeout": 9999})
        self.assertEqual(code, 400)
        self.assertEqual(set(out["errors"]), {"llm.timeout"})
        self.assertEqual(cfg["llm"]["model"], "m")
        # H34: a fresh config dir carries the bare version stamp; a failed PUT
        # must still not leak any value into it (all-or-nothing holds)
        with open(s.path) as f:
            self.assertEqual(json.load(f)["values"], {})
        code, out = s.put({"llm.model": "other", "no.such.key": 1})
        self.assertEqual((code, list(out["errors"])), (400, ["no.such.key"]))
        self.assertEqual(cfg["llm"]["model"], "m")
        code, out = s.put({"data_path": "/tmp/evil"})
        self.assertEqual(code, 400)
        code, out = s.put({"llm.model": "other", "research": False})
        self.assertEqual((code, out["ok"], out["errors"]), (200, True, {}))
        self.assertEqual(out["values"]["llm.model"], "other")
        self.assertIs(cfg["research"], False)

    def test_persisted_file(self):
        s, cfg, _ = self.make()
        self.assertTrue(s.setup_needed())
        s.put({"subnets": ["10.1.0.0/24"]})
        self.assertFalse(s.setup_needed())
        self.assertEqual(stat.S_IMODE(os.stat(s.path).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(s.path)).st_mode), 0o700)
        with open(s.path) as f:
            d = json.load(f)
        self.assertEqual(d["values"], {"subnets": ["10.1.0.0/24"]})
        self.assertTrue(d["setup_done"])

    def test_save_never_puts_back_old_values_after_the_file_changed(self):
        # A player's subnet fix kept "coming back": saves write the whole file from memory,
        # so a hand edit (or a second server process writing the file) must be re-read first.
        s, cfg, _ = self.make()
        s.put({"subnets": ["10.0.0.0/8", "192.0.0.0/8"]}, confirm_public=True)
        other = settings.Settings(base_cfg())      # e.g. a second server process / the Windows app
        other.put({"subnets": ["10.0.0.0/8", "192.168.0.0/16"]})
        s.put({"pace": 0.5})                       # an unrelated save in the first process
        with open(s.path) as f:
            d = json.load(f)
        self.assertEqual(d["values"]["subnets"], ["10.0.0.0/8", "192.168.0.0/16"])
        self.assertEqual(d["values"]["pace"], 0.5)
        self.assertEqual(s.value("subnets"), ["10.0.0.0/8", "192.168.0.0/16"])
        self.assertEqual(cfg["subnets"], ["10.0.0.0/8", "192.168.0.0/16"])  # the running game follows too

    def test_hand_edit_survives_the_next_save(self):
        s, _, _ = self.make()
        s.put({"subnets": ["10.1.0.0/24"]})
        with open(s.path) as f:
            d = json.load(f)
        d["values"]["subnets"] = ["10.2.0.0/24"]
        with open(s.path, "w") as f:
            json.dump(d, f)
        os.utime(s.path, ns=(1, 1))  # a different mtime even on coarse filesystems
        s.put({"pace": 0.7})
        with open(s.path) as f:
            self.assertEqual(json.load(f)["values"]["subnets"], ["10.2.0.0/24"])

    def test_every_save_is_logged_without_secrets(self):
        import io, contextlib
        s, _, _ = self.make()
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            s.put({"subnets": ["10.1.0.0/24"], "llm.api_key": "sk-secret-value"})
        out = buf.getvalue()
        self.assertIn('subnets: null -> ["10.1.0.0/24"]', out)
        self.assertIn("llm.api_key: (changed)", out)
        self.assertNotIn("sk-secret-value", out)

    def test_empty_put_finishes_setup(self):
        s, _, _ = self.make()
        self.assertEqual(s.put({"setup_done": True})[0], 200)
        self.assertFalse(s.setup_needed())
        s2 = settings.Settings(base_cfg())
        self.assertFalse(s2.setup_needed())

    def test_secret_write_only(self):
        s, cfg, b = self.make()
        kp = s.key_path()
        self.assertTrue(kp.startswith(os.environ["ESCAPISH_CONFIG_DIR"]))  # config dir moves the key file
        self.assertEqual(s.values()["llm.api_key"], {"set": False, "source": ""})
        code, out = s.put({"llm.api_key": "sk-TOPSECRET-123"})
        self.assertEqual(code, 200)
        self.assertEqual(out["values"]["llm.api_key"], {"set": True, "source": "file"})
        self.assertEqual(stat.S_IMODE(os.stat(kp).st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.dirname(kp)).st_mode), 0o700)
        with open(kp) as f:
            self.assertEqual(f.read().strip(), "sk-TOPSECRET-123")
        self.assertEqual(b.key(), "sk-TOPSECRET-123")  # live
        with open(s.path) as f:
            stored = f.read()
        for blob in (json.dumps(out), json.dumps(s.get("127.0.0.1", LOOP)), stored):
            self.assertNotIn("TOPSECRET", blob)
        code, out = s.put({"llm.api_key": None})
        self.assertEqual(out["values"]["llm.api_key"]["set"], False)
        self.assertFalse(os.path.exists(kp))
        self.assertEqual(b.key(), "")

    def test_secret_env_wins_warning(self):
        os.environ["TEST_SETTINGS_KEY"] = "envkey"
        cfg = base_cfg()
        cfg["llm"]["api_key_env"] = "TEST_SETTINGS_KEY"
        s, _, _ = self.make(cfg)
        code, out = s.put({"llm.api_key": "filekey"})
        self.assertEqual(code, 200)
        self.assertIn("llm.api_key", out["warnings"])
        self.assertEqual(out["values"]["llm.api_key"]["source"], "env")

    def test_env_lock(self):
        os.environ["ESCAPISH_LLM_URL"] = "http://forced:1/v1"
        s, _, _ = self.make()
        code, out = s.put({"llm.url": "http://other:1/v1"})
        self.assertEqual(code, 400)
        self.assertIn("ESCAPISH_LLM_URL", out["errors"]["llm.url"])


class PrecedenceTests(Base):
    def test_h34_minimal_config_loads_brain_and_search_off(self):
        """Brief H34: a user toml with no [llm] and no search_url still loads;
        the shipped off-by-defaults win and the brain reports itself off as a
        normal state (no error, status enabled=False)."""
        minimal = os.path.join(self.dir, "minimal.toml")
        with open(minimal, "w") as f:
            f.write("[peers]\nenabled = false\n")
        cfg = world_server.load_config(minimal)
        brain = llm.Brain(cfg)
        self.assertFalse(brain.enabled())
        self.assertFalse(brain.status()["enabled"])
        self.assertEqual((cfg.get("agentic") or {}).get("search_url", ""), "")

    def test_cli_over_settings_over_config_over_shipped(self):
        user_toml = os.path.join(self.dir, "user.toml")
        with open(user_toml, "w") as f:
            f.write('pace = 0.5\nresearch_every = 1000\ndata_path = "/from/config.json"\n[llm]\nmodel = "cfgmodel"\n')
        os.makedirs(settings.config_dir(), exist_ok=True)
        with open(settings.settings_path(), "w") as f:
            # current format version: no H34 upgrade pin (pinned separately in
            # UpgradePinTests); this fixture tests precedence only
            json.dump({"version": settings.SETTINGS_VERSION,
                       "values": {"pace": 0.7, "llm.model": "usermodel", "bogus": 1, "llm.timeout": -5}}, f)
        cfg = world_server.load_config(user_toml)
        self.assertEqual(cfg["pace"], 0.5)
        s = settings.Settings(cfg, cli={"data_path": "/from/cli.json"})
        self.assertEqual(cfg["pace"], 0.7)                         # settings.json > --config
        self.assertEqual(cfg["research_every"], 1000)              # --config > shipped
        self.assertEqual(cfg["sweep_every"], 21600)                # shipped
        self.assertEqual(cfg["llm"]["model"], "usermodel")
        self.assertEqual(cfg["llm"]["url"], "")  # nested shipped keys survive (shipped default: brain off)
        self.assertEqual(cfg["data_path"], "/from/cli.json")       # CLI > everything
        self.assertEqual(s.locked()["data_path"], "command line")
        self.assertEqual(set(s.load_errors), {"bogus", "llm.timeout"})  # invalid stored values are ignored


class LiveApplyTests(Base):
    def test_mutates_same_dict_objects(self):
        cfg = base_cfg()
        llm_ref, peers_ref = cfg["llm"], cfg["peers"]
        s, cfg2, b = self.make(cfg)
        self.assertIs(cfg2, cfg)
        code, _ = s.put({"llm.model": "new-model", "subnets": ["10.9.0.0/24"], "peers.seeds": ["10.9.0.2:8098"],
                         "llm.extra": {"x": 2}})
        self.assertEqual(code, 200)
        self.assertIs(cfg["llm"], llm_ref)
        self.assertIs(cfg["peers"], peers_ref)
        self.assertEqual(cfg["llm"]["model"], "new-model")
        self.assertEqual(cfg["subnets"], ["10.9.0.0/24"])
        self.assertEqual(b.c["model"], "new-model")  # Brain.reconfigure
        self.assertEqual(b.c["extra"], {"x": 2})

    def test_peers_reconfigure(self):
        cfg = base_cfg()
        cfg["peers"]["enabled"] = True
        w = world.World(None, recipe_count={"network": 1})
        p = peers.Peers(w, cfg)
        s = settings.Settings(cfg)
        s.attach(world=w, brain=None)
        self.assertIs(w.settings, s)
        s.put({"peers.seeds": ["10.44.0.42:8098"], "peers.name": "Kestrel"})
        self.assertEqual(p.c["seeds"], ["10.44.0.42:8098"])
        self.assertEqual((p.name, w.s["identity"]["name"]), ("Kestrel", "Kestrel"))
        self.assertTrue(p._is_seed("10.44.0.42"))

    def test_restart_required(self):
        s, cfg, _ = self.make()
        self.assertEqual(s.restart_required(), [])
        code, out = s.put({"pace": 2.0, "peers.port": 9000, "llm.model": "x"})
        self.assertEqual(sorted(out["restart_required"]), ["peers.port"])  # pace is live now, not restart
        self.assertEqual(cfg["pace"], 2.0)  # stored in cfg and applied live to the crew
        code, out = s.put({"pace": 1.0})
        self.assertEqual(out["restart_required"], ["peers.port"])
        # agentic fields are live only if the agentic layer can reconfigure()
        code, out = s.put({"agentic.autonomy": "referee"})
        self.assertIn("agentic.autonomy", out["restart_required"])
        schema = {f["key"]: f for sec in s.get()["schema"] for f in sec["fields"]}
        self.assertEqual(schema["agentic.autonomy"]["apply"], "restart")

        class FakeAg:
            seen = None

            def reconfigure(self, c):
                FakeAg.seen = c["agentic"]["autonomy"]

        class W:
            peers = None
            agentic = FakeAg()

        s2, cfg2, _ = self.make()
        s2.attach(world=W(), brain=None)
        code, out = s2.put({"agentic.autonomy": "off"})
        self.assertNotIn("agentic.autonomy", out["restart_required"])
        self.assertEqual(FakeAg.seen, "off")

    def test_crew_reconfigure(self):
        class FakeCrew:
            seen_pace = None
            seen_roles = None

            def reconfigure(self, c):
                FakeCrew.seen_pace = c["pace"]
                FakeCrew.seen_roles = list(c["roles"])

        class W:
            crew = FakeCrew()

        s, cfg, _ = self.make()
        s.attach(world=W(), brain=None)
        code, out = s.put({"pace": 2.5, "roles": ["fs", "net", "tls"]})
        self.assertEqual(code, 200)
        self.assertNotIn("pace", out["restart_required"])
        self.assertNotIn("roles", out["restart_required"])
        self.assertEqual(FakeCrew.seen_pace, 2.5)
        self.assertEqual(FakeCrew.seen_roles, ["fs", "net", "tls"])
        schema = {f["key"]: f for sec in s.get()["schema"] for f in sec["fields"]}
        self.assertEqual(schema["pace"]["apply"], "live")
        self.assertEqual(schema["roles"]["apply"], "live")


class AdminTests(Base):
    def test_is_admin(self):
        tok = "t" * 32
        A = settings.is_admin
        self.assertTrue(A("127.0.0.1", {}, tok))
        self.assertTrue(A("127.0.0.1", LOOP, tok))
        self.assertTrue(A("::1", {"Host": "[::1]:8099"}, tok))
        self.assertTrue(A("::ffff:127.0.0.1", {"Host": "localhost:8099"}, tok))
        self.assertTrue(A("127.0.0.1", dict(LOOP, Origin="https://127.0.0.1:8099"), tok))
        self.assertFalse(A("127.0.0.1", dict(LOOP, Origin="https://evil.example"), tok))  # CSRF
        self.assertFalse(A("127.0.0.1", {"Host": "evil.example:8099"}, tok))  # DNS rebinding
        self.assertFalse(A("127.0.0.1", dict(LOOP, Origin="null"), tok))
        self.assertFalse(A("10.44.0.5", {}, tok))
        self.assertFalse(A("10.44.0.5", {"X-Escapish-Admin": "wrong"}, tok))
        self.assertFalse(A("10.44.0.5", {"X-Escapish-Admin": "t" * 31}, tok))
        self.assertFalse(A("10.44.0.5", {"X-Escapish-Admin": "é" * 32}, tok))
        self.assertFalse(A("10.44.0.5", {"X-Escapish-Admin": ""}, ""))
        self.assertFalse(A("10.44.0.5", {"X-Escapish-Admin": "x"}, None))
        self.assertTrue(A("10.44.0.5", {"X-Escapish-Admin": tok}, tok))
        self.assertTrue(A("127.0.0.1", {"Host": "evil.example", "X-Escapish-Admin": tok}, tok))

    def test_token_file(self):
        p = settings.admin_token_path()
        t1, created = settings.load_admin_token()
        self.assertTrue(created and len(t1) >= 32)
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)
        os.chmod(p, 0o644)
        t2, created = settings.load_admin_token()
        self.assertEqual((t2, created), (t1, False))
        self.assertEqual(stat.S_IMODE(os.stat(p).st_mode), 0o600)

    def test_routes_gated(self):
        fired = threading.Event()
        s, cfg, _ = self.make()
        s.restart_fn = fired.set
        tok = s.token
        body = json.dumps({"values": {"llm.model": "x"}}).encode()
        code, out = s.route("GET", "/api/settings", b"", "10.44.0.5", {})
        self.assertEqual((code, out["can_edit"]), (200, False))
        self.assertIn("schema", out)
        for method, path, b in (("PUT", "/api/settings", body), ("POST", "/api/llm/test", b""),
                                ("POST", "/api/server/restart", b"")):
            self.assertEqual(s.route(method, path, b, "10.44.0.5", {})[0], 403, path)
            self.assertEqual(s.route(method, path, b, "10.44.0.5", {"X-Escapish-Admin": "nope"})[0], 403, path)
        self.assertEqual(cfg["llm"]["model"], "m")
        code, out = s.route("PUT", "/api/settings", body, "10.44.0.5", {"X-Escapish-Admin": tok})
        self.assertEqual(code, 200)
        self.assertEqual(s.route("GET", "/api/settings", b"", "10.44.0.5", {"X-Escapish-Admin": tok})[1]["can_edit"],
                         True)
        self.assertEqual(s.route("PUT", "/api/settings", b"[1]", "127.0.0.1", LOOP)[0], 400)
        self.assertEqual(s.route("PUT", "/api/settings", b"{", "127.0.0.1", LOOP)[0], 400)
        self.assertEqual(s.route("PUT", "/api/settings", b"[" * 60000, "127.0.0.1", LOOP)[0], 400)
        self.assertEqual(s.route("PUT", "/api/settings", b"x" * (settings.MAX_BODY + 1), "127.0.0.1", LOOP)[0],
                         413)
        self.assertIsNone(s.route("GET", "/api/world", b"", "127.0.0.1", LOOP))
        code, out = s.route("POST", "/api/server/restart", b"", "127.0.0.1", LOOP)
        self.assertEqual(code, 202)
        self.assertTrue(fired.wait(3))

    def test_llm_test(self):
        reply = {"choices": [{"message": {"content": "pong"}}]}
        cfg = base_cfg()
        s = settings.Settings(cfg)
        b = llm.Brain(cfg, opener=lambda r: io.BytesIO(json.dumps(reply).encode()))
        s.attach(brain=b)
        out = s.llm_test()
        self.assertEqual((out["ok"], out["model"], out["error"]), (True, "m", None))
        self.assertGreaterEqual(out["latency_ms"], 0)

        def boom(r):
            raise OSError("refused")

        b.opener = boom
        out = s.llm_test()
        self.assertFalse(out["ok"])
        self.assertIn("unreachable", out["error"])


class HttpTests(Base):
    """The real world_server handler: settings routes, snapshot fields, peer route gating."""

    def setUp(self):
        super().setUp()
        cfg = base_cfg()
        self.w = world.World(None, recipe_count={"network": 1})
        self.s = settings.Settings(cfg)
        self.brain = llm.Brain(cfg)
        self.s.attach(world=self.w, brain=self.brain)
        self.s.ensure_token()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), world_server.make_handler(self.w, self.dir, self.brain))
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        super().tearDown()

    def req(self, method, path, body=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.httpd.server_address[1], timeout=5)
        c.request(method, path, body=json.dumps(body) if body is not None else None, headers=headers or {})
        r = c.getresponse()
        data = json.loads(r.read().decode() or "null")
        c.close()
        return r.status, data

    def test_flow(self):
        code, snap = self.req("GET", "/api/world")
        self.assertEqual(code, 200)
        self.assertEqual(snap["settings_meta"]["can_edit"], True)
        self.assertEqual(snap["settings_meta"]["restart_required"], [])
        self.assertTrue(snap["setup_needed"])
        code, out = self.req("PUT", "/api/settings", {"values": {"pace": 0.5}})
        self.assertEqual((code, out["restart_required"]), (200, []))  # pace is live: no restart needed
        code, snap = self.req("GET", "/api/world")
        self.assertFalse(snap["setup_needed"])
        self.assertEqual(snap["settings_meta"]["restart_required"], [])
        evil = {"Host": "evil.example"}
        self.assertEqual(self.req("PUT", "/api/settings", {"values": {"pace": 1.0}}, evil)[0], 403)
        code, out = self.req("GET", "/api/settings", headers=evil)
        self.assertEqual((code, out["can_edit"]), (200, False))
        self.assertEqual(self.req("GET", "/api/world", headers=evil)[1]["settings_meta"]["can_edit"], False)
        # pairing decisions: non-admin -> 403; admin falls through (multiplayer off -> 503)
        self.assertEqual(self.req("POST", "/api/peers/abc/approve", {}, evil)[0], 403)
        self.assertEqual(self.req("POST", "/api/peers/abc/approve", {}, dict(evil, **{
            "X-Escapish-Admin": self.s.token}))[0], 503)
        self.assertEqual(self.req("POST", "/api/peers/abc/approve", {})[0], 503)
        self.assertEqual(self.req("PUT", "/api/nope", {})[0], 404)


class UpdateSurvivalTests(Base):
    """H33: a settings.json written by an older build must survive an update.

    Every way an update can lose user data (brief H33 item 3): the next save
    erasing entries the new build could not load, a corrupted file being
    silently dropped, and renamed keys.
    """

    def write_file(self, values):
        p = settings.settings_path()
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as f:
            json.dump({"version": 1, "setup_done": True, "values": values}, f)
        return p

    def read_values(self):
        with open(settings.settings_path()) as f:
            return json.load(f)["values"]

    def test_old_file_survives_an_unrelated_save(self):
        # an old build's file: valid llm.url/model, an inline key, an unknown
        # key, and a value this build rejects (llm.timeout below its minimum).
        self.write_file({"llm.url": "http://old:1/v1", "llm.model": "old-model",
                         "llm.api_key": "***", "future.widget": {"a": 1},
                         "llm.timeout": -5})
        # the key file a previous build wrote lives next to settings.json
        kp = os.path.join(settings.config_dir(), "llm.key")
        os.makedirs(settings.config_dir(), exist_ok=True)
        with open(kp, "w") as f:
            f.write("OLDKEY\n")
        s = self.make()[0]
        self.assertEqual(s.value("llm.url"), "http://old:1/v1")
        self.assertEqual(s.value("llm.model"), "old-model")
        self.assertEqual(set(s.load_errors), {"llm.timeout", "llm.api_key", "future.widget"})
        code, _ = s.put({"pace": 2.0})  # one unrelated field
        self.assertEqual(code, 200)
        vals = self.read_values()
        self.assertEqual(vals["llm.url"], "http://old:1/v1")
        self.assertEqual(vals["llm.model"], "old-model")
        self.assertEqual(vals["future.widget"], {"a": 1})
        self.assertEqual(vals["llm.api_key"], "***")  # kept verbatim, never applied
        self.assertEqual(vals["llm.timeout"], -5)
        self.assertEqual(vals["pace"], 2.0)
        # the secret never surfaces through GET, and the key file is untouched
        self.assertNotIn("TOPSECRET", json.dumps(s.get("127.0.0.1", LOOP)))
        with open(kp) as f:
            self.assertEqual(f.read(), "OLDKEY\n")

    def test_replaced_value_drops_the_kept_copy(self):
        self.write_file({"llm.timeout": -5, "future.widget": 1})
        s = self.make()[0]
        self.assertIn("llm.timeout", s.load_errors)
        code, _ = s.put({"llm.timeout": 45})
        self.assertEqual(code, 200)
        vals = self.read_values()
        self.assertEqual(vals["llm.timeout"], 45)
        self.assertNotIn("llm.timeout", s.load_errors)
        self.assertEqual(vals["future.widget"], 1)  # untouched entry still kept

    def test_corrupt_file_is_quarantined_not_lost(self):
        p = self.write_file({"llm.url": "http://old:1/v1"})
        with open(p, "w") as f:
            f.write("{ not json")
        s = self.make()[0]
        self.assertIn("_file", s.load_errors)
        self.assertFalse(os.path.exists(p))
        d = os.path.dirname(p)
        moved = [n for n in os.listdir(d) if n.startswith("settings.json.corrupt-")]
        self.assertEqual(len(moved), 1)
        with open(os.path.join(d, moved[0])) as f:
            self.assertEqual(f.read(), "{ not json")
        self.assertTrue(s.setup_needed())  # first-run wizard may run again

    def test_migration_map_moves_renamed_keys(self):
        settings.MIGRATIONS["llm.model_legacy"] = "llm.model"
        try:
            self.write_file({"llm.model_legacy": "old-model"})
            s = self.make()[0]
            self.assertEqual(s.value("llm.model"), "old-model")
            self.assertEqual(s.migrated, {"llm.model_legacy": "llm.model"})
            code, _ = s.put({"pace": 2.0})
            self.assertEqual(code, 200)
            vals = self.read_values()
            self.assertEqual(vals["llm.model"], "old-model")
            self.assertNotIn("llm.model_legacy", vals)
        finally:
            settings.MIGRATIONS.pop("llm.model_legacy", None)

    def test_get_exposes_load_errors_without_values(self):
        self.write_file({"future.widget": 1})
        s = self.make()[0]
        got = s.get("127.0.0.1", LOOP)
        self.assertEqual(got["load_errors"], {"future.widget": "unknown or not storable"})


class UpgradePinTests(Base):
    """H34 item 4: the upgrade pin. The four defaults H34 changed
    (llm.enabled, llm.url, llm.model, agentic.search_url) must never silently
    alter an existing install; a fresh config dir gets the new off defaults."""

    PIN4 = (("llm.enabled", True), ("llm.url", "http://localhost:8000/v1"),
            ("llm.model", "local-model"), ("agentic.search_url", ""))

    def seed(self, values=None, version=None, key=False, token=False, file=True):
        """Put the config dir in a given state: a pre-H34 settings.json
        (version None or 1) and/or the marker files a previous build wrote."""
        d = settings.config_dir()
        os.makedirs(d, exist_ok=True)
        if file:
            doc = {"values": values if values is not None else {}}
            if version is not None:
                doc["version"] = version
            with open(os.path.join(d, "settings.json"), "w") as f:
                json.dump(doc, f)
        for name, want in (("llm.key", key), ("admin.token", token)):
            if want:
                with open(os.path.join(d, name), "w") as f:
                    f.write("seed\n")
        return d

    def stored(self):
        with open(settings.settings_path()) as f:
            return json.load(f)

    def test_pre_h34_file_gets_old_defaults_stored_and_effective(self):
        # steering case 1: a pre-H34 file storing only subnets/peers, plus the
        # llm.key a previous build wrote; no version key at all
        self.seed({"subnets": ["10.9.0.0/24"], "peers.enabled": True}, key=True)
        cfg = base_cfg()
        s = settings.Settings(cfg)
        for k, v in self.PIN4:
            self.assertEqual(s.value(k), v, k)                    # effective
            self.assertEqual(settings.get_dotted(cfg, k), v, k)   # applied to cfg
            self.assertIn(k, self.stored()["values"], k)           # stored once
        vals = self.stored()["values"]
        self.assertEqual(vals["subnets"], ["10.9.0.0/24"])         # untouched
        self.assertEqual(vals["peers.enabled"], True)
        self.assertEqual(self.stored()["version"], settings.SETTINGS_VERSION)

    def test_version_one_file_is_pinned_too(self):
        # files written WS-0.5..H33 carry "version": 1: the pin applies to them
        self.seed({"subnets": []}, version=1, key=True)
        s = settings.Settings(base_cfg())
        self.assertEqual(s.value("llm.enabled"), True)
        self.assertEqual(s.value("llm.url"), "http://localhost:8000/v1")
        self.assertEqual(s.value("llm.model"), "local-model")
        self.assertEqual(s.value("agentic.search_url"), "")
        self.assertTrue(self.stored()["setup_done"])  # existing install
        self.assertFalse(s.setup_needed())

    def test_missing_file_token_only_is_pinned(self):
        # settings.json never written but admin.token exists (the server ran a
        # pre-H34 build once): still an existing install, pinned once
        self.seed(file=False, token=True)
        s = settings.Settings(base_cfg())
        self.assertEqual(s.value("llm.url"), "http://localhost:8000/v1")
        self.assertEqual(s.value("llm.model"), "local-model")
        self.assertTrue(self.stored()["setup_done"])
        self.assertFalse(s.setup_needed())

    def test_fresh_dir_gets_new_off_defaults_nothing_pinned(self):
        # steering case 2: no settings.json, no admin.token, no llm.key
        cfg = world_server.load_config(None)
        s = settings.Settings(cfg)
        self.assertFalse(s.value("llm.enabled"))
        self.assertEqual(s.value("llm.url"), "")
        self.assertEqual(s.value("llm.model"), "")
        self.assertEqual(s.value("agentic.search_url"), "")
        doc = self.stored()  # version stamp only
        self.assertEqual(doc["version"], settings.SETTINGS_VERSION)
        self.assertEqual(doc["values"], {})
        self.assertNotIn("setup_done", doc)
        self.assertTrue(s.setup_needed())  # first-run wizard still runs

    def test_stored_values_are_never_overwritten(self):
        # steering case 3: the user stored llm.url and llm.enabled; the pin
        # adds only the keys they never stored
        self.seed({"llm.url": "http://myserver:9090/v1", "llm.enabled": False}, version=1)
        s = settings.Settings(base_cfg())
        self.assertEqual(s.value("llm.url"), "http://myserver:9090/v1")
        self.assertEqual(s.value("llm.enabled"), False)
        self.assertEqual(s.value("llm.model"), "local-model")  # never stored: pinned
        vals = self.stored()["values"]
        self.assertEqual(vals["llm.url"], "http://myserver:9090/v1")
        self.assertEqual(vals["llm.enabled"], False)

    def test_cleared_value_is_not_re_pinned(self):
        # steering case 4: after the pin the user clears llm.url; a second load
        # must not restore the pre-H34 default (the stamp ends pinning)
        self.seed({"subnets": []}, key=True)
        s = settings.Settings(base_cfg())
        self.assertEqual(s.value("llm.url"), "http://localhost:8000/v1")
        code, _ = s.put({"llm.url": ""})
        self.assertEqual(code, 200)
        s2 = settings.Settings(base_cfg())
        self.assertEqual(s2.value("llm.url"), "")
        self.assertEqual(s2.value("llm.model"), "local-model")  # untouched pin stays
        self.assertEqual(self.stored()["values"]["llm.url"], "")


if __name__ == "__main__":
    unittest.main()
