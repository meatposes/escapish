"""--self-check (WS-2a): redacted table + JSON report, exit codes, env checks.

The LLM key and the admin token value must never appear in the printed table
or in selfcheck.json; raw probe output is only shown (truncated) when the
jail itself produced no short error, so the fake jail returns that path.
"""
import json
import os
import shutil
import socket
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from escapish import jail, recipes  # noqa: E402
from escapish import selfcheck  # noqa: E402

KEY = "***"
TOK = "admintok-SECRET-TOKEN-456"
ENV_KEYS = ("ESCAPISH_CONFIG_DIR", "ESCAPISH_LLM_URL", "ESCAPISH_LLM_MODEL",
            "ESCAPISH_LLM_KEY_ENV", "ESCAPISH_LLM_KEY_FILE")


def base_cfg(cdir, port):
    return {"pace": 1.0, "roles": ["fs", "net"],
            "llm": {"enabled": True, "url": "http://127.0.0.1:1/v1", "model": "m",
                    "api_key_env": "", "api_key_file": os.path.join(cdir, "llm.key")},
            "peers": {"enabled": False, "port": port},
            "agentic": {"search_url": ""}}


def free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _id_for(argv):
    for r in recipes.RECIPES:
        if list(argv) in [list(x) for x in recipes.argvs_for(r, {})]:
            return r["id"]
    return None


def cat_recipe_ids():
    return [r["id"] for r in recipes.RECIPES
            if any(a and a[0] == "cat" for a in recipes.argvs_for(r, {}))]


class Base(unittest.TestCase):
    def setUp(self):
        self.saved = {k: os.environ.get(k) for k in ENV_KEYS}
        for k in ENV_KEYS:
            os.environ.pop(k, None)
        self.dir = tempfile.mkdtemp(prefix="escapish-selfcheck-")
        os.environ["ESCAPISH_CONFIG_DIR"] = self.dir
        with open(os.path.join(self.dir, "llm.key"), "w") as f:
            f.write(KEY + "\n")
        with open(os.path.join(self.dir, "admin.token"), "w") as f:
            f.write(TOK + "\n")
        self.port = free_port()

    def tearDown(self):
        for k, v in self.saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(self.dir, ignore_errors=True)

    def fake_run(self, fail_ids):
        """Jail double: failing probes have NO short error, so the table falls
        back to the first output line -- the path where secrets can leak."""
        def run(argv):
            fail = bool(fail_ids) and _id_for(argv) in fail_ids
            # Clean probes return empty output (parsers must tolerate ""; "RAW clean"
            # would crash parse_uptime's float() and read as a critical failure).
            out = ("RAW %s and %s and some probe noise" % (KEY, TOK)) if fail else ""
            return {"argv": list(argv), "ok": not fail, "rc": 0 if not fail else 1,
                    "out": out, "ms": 3, "error": None}
        return run


class SelfCheckReport(Base):
    def test_no_secrets_in_table_or_json(self):
        fid = cat_recipe_ids()[-1]
        rep = selfcheck.build_report(base_cfg(self.dir, self.port), self.dir,
                                     run=self.fake_run({fid}), warn_ids={fid})
        txt = selfcheck.render(rep)
        self.assertIn("RAW", txt)  # first output line of the failing probe is shown
        self.assertNotIn(KEY, txt)
        self.assertNotIn(TOK, txt)
        self.assertIn("[redacted]", txt)

        rc = selfcheck.run(base_cfg(self.dir, self.port), self.dir,
                           run_fn=self.fake_run({fid}), warn_ids={fid})
        self.assertEqual(rc, 0)  # the only failure is an expected warning
        with open(os.path.join(self.dir, "selfcheck.json")) as f:
            raw = f.read()
        data = json.loads(raw)
        self.assertNotIn(KEY, raw)
        self.assertNotIn(TOK, raw)
        self.assertTrue(data["summary"]["ok"])
        self.assertEqual(len(data["recipes"]), len(recipes.RECIPES))
        self.assertIn("sandbox", {c["id"] for c in data["env"]})

    def test_critical_failure_exit_1(self):
        cid = cat_recipe_ids()[0]
        rc = selfcheck.run(base_cfg(self.dir, self.port), self.dir,
                           run_fn=self.fake_run({cid}), warn_ids=set())
        self.assertEqual(rc, 1)
        with open(os.path.join(self.dir, "selfcheck.json")) as f:
            data = json.load(f)
        self.assertFalse(data["summary"]["ok"])
        self.assertIn(cid, data["summary"]["critical_fail"])

    def test_expected_warning_exit_0(self):
        fid = "auth_log" if "auth_log" in {r["id"] for r in recipes.RECIPES} \
            else cat_recipe_ids()[-1]
        rc = selfcheck.run(base_cfg(self.dir, self.port), self.dir,
                           run_fn=self.fake_run({fid}), warn_ids={fid})
        self.assertEqual(rc, 0)
        with open(os.path.join(self.dir, "selfcheck.json")) as f:
            data = json.load(f)
        self.assertIn(fid, data["summary"]["warnings"])

    def test_env_checks(self):
        # peer port occupied -> flagged "in use", and NOT a critical failure
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", self.port))
        rep = selfcheck.build_report(base_cfg(self.dir, self.port), self.dir,
                                     run=self.fake_run(set()), warn_ids=set())
        s.close()
        env = {c["id"]: c for c in rep["env"]}
        self.assertTrue(env["config_dir"]["ok"])
        self.assertFalse(env["peer_port"]["ok"])
        self.assertIn("in use", env["peer_port"]["detail"])
        self.assertEqual(env["peer_port"]["severity"], "warning")
        self.assertFalse(env["llm"]["ok"])  # 127.0.0.1:1 is closed
        self.assertIn("unreachable", env["llm"]["detail"])
        self.assertTrue(env["search"]["ok"])  # "not configured" is fine
        self.assertNotIn(KEY, json.dumps(rep))
        self.assertNotIn(TOK, json.dumps(rep))

    def test_llm_disabled_is_fine(self):
        cfg = base_cfg(self.dir, self.port)
        cfg["llm"]["enabled"] = False
        rep = selfcheck.build_report(cfg, self.dir, run=self.fake_run(set()), warn_ids=set())
        env = {c["id"]: c for c in rep["env"]}
        self.assertTrue(env["llm"]["ok"])
        self.assertIn("not configured", env["llm"]["detail"])

    def test_h34_no_llm_no_search_off_not_critical(self):
        """Brief H34: a config with NO [llm] and NO search_url loads, and the
        selfcheck marks the brain and search OPTIONAL + not-configured, never
        critical."""
        cfg = base_cfg(self.dir, self.port)
        cfg.pop("llm")
        cfg.pop("agentic")
        rep = selfcheck.build_report(cfg, self.dir, run=self.fake_run(set()), warn_ids=set())
        env = {c["id"]: c for c in rep["env"]}
        for name in ("llm", "search"):
            self.assertEqual(env[name]["severity"], "optional", name)
            self.assertTrue(env[name]["ok"], name)
            self.assertIn("not configured", env[name]["detail"], name)


class SelfCheckRealJail(unittest.TestCase):
    """End-to-end through the real jail on two recipes (no secrets, no LLM)."""

    def test_run_recipes_through_jail(self):
        if os.name == "nt" and not shutil.which("powershell.exe"):
            self.skipTest("no powershell")
        saved = {k: os.environ.get(k) for k in ENV_KEYS}
        d = tempfile.mkdtemp(prefix="escapish-selfcheck-real-")
        os.environ["ESCAPISH_CONFIG_DIR"] = d
        import escapish.recipes as rmod
        orig = rmod.RECIPES
        rmod.RECIPES = orig[:2]
        try:
            rec = selfcheck.run_recipes(jail.run)
            self.assertEqual(len(rec), 2)
            for e in rec:
                self.assertIn(e["id"], {r["id"] for r in orig[:2]})
                self.assertIsInstance(e["ok"], bool)
        finally:
            rmod.RECIPES = orig
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v
            shutil.rmtree(d, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
