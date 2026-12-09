"""H14: Windows ACL restrictions for secret files.

os.name / subprocess.run are doubled so the EXACT icacls argv can be asserted on any
host: `icacls <path> /inheritance:r /grant:r USERDOM\\USER:F`, no shell, windowless,
15 s timeout, and every secret writer (admin.token, settings.json, llm.key,
world.json, the config dir) must call restrict_to_owner. The Linux path stays
unchanged (no icacls, chmod 600).
"""
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import types
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from escapish import selfcheck, settings, world  # noqa: E402

DOM = "TESTDOM"
USER = "testuser"
PRINCIPAL = DOM + "\\" + USER


class WinBase(unittest.TestCase):
    """os.name='nt' plus a recording icacls double (fake 127.0.0.1-free, no real icacls)."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="escapish-h14-")
        self.env_saved = {k: os.environ.get(k) for k in ("ESCAPISH_CONFIG_DIR", "USERDOMAIN", "USERNAME")}
        os.environ["ESCAPISH_CONFIG_DIR"] = self.dir
        os.environ["USERDOMAIN"] = DOM
        os.environ["USERNAME"] = USER
        self.name_saved = os.name
        os.name = "nt"
        self.runs = []
        self.raise_exc = None
        self.rc = 0
        self.orig_run = subprocess.run
        subprocess.run = self.fake_run

    def fake_run(self, argv, *a, **kw):
        argv = list(argv)
        self.runs.append((argv, dict(kw)))
        if self.raise_exc is not None:
            raise self.raise_exc
        if len(argv) >= 4:  # restrict call
            return types.SimpleNamespace(returncode=self.rc, stdout=b"processed dirs: 1")
        # read call: icacls <file>; llm.key gets a second full-control entry (not owner-only)
        p = argv[1]
        if os.path.basename(p) == "llm.key":
            out = "%s %s:(F)\n%s Everyone:(F)\n\nSuccessfully processed 1 files; Failed processing 0 files\n" % (
                p, PRINCIPAL, " " * len(p))
        else:
            out = "%s %s:(F)\n\nSuccessfully processed 1 files; Failed processing 0 files\n" % (p, PRINCIPAL)
        return types.SimpleNamespace(returncode=0, stdout=out.encode())

    def tearDown(self):
        os.name = self.name_saved
        subprocess.run = self.orig_run
        for k, v in self.env_saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        shutil.rmtree(self.dir, ignore_errors=True)

    def restricted_paths(self):
        return {a[1] for a, k in self.runs if len(a) >= 4 and a[2] == "/inheritance:r"}


class RestrictToOwner(WinBase):
    def test_exact_argv(self):
        ok, detail = settings.restrict_to_owner("/x/secret.txt")
        self.assertTrue(ok)
        self.assertEqual(detail, "owner-only")
        argv, kw = self.runs[0]
        self.assertEqual(argv, ["icacls", "/x/secret.txt", "/inheritance:r", "/grant:r", PRINCIPAL + ":F"])
        self.assertEqual(kw.get("creationflags"), getattr(subprocess, "CREATE_NO_WINDOW", 0))
        self.assertNotIn("shell", kw)

    def test_never_raises_on_failure(self):
        self.raise_exc = OSError("boom")
        ok, detail = settings.restrict_to_owner("/x")
        self.assertFalse(ok)
        self.assertEqual(detail, "OSError")
        self.raise_exc = subprocess.TimeoutExpired("icacls", 15)
        ok, detail = settings.restrict_to_owner("/x")
        self.assertFalse(ok)
        self.assertEqual(detail, "TimeoutExpired")
        self.raise_exc = None
        self.rc = 2
        ok, detail = settings.restrict_to_owner("/x")
        self.assertFalse(ok)
        self.assertEqual(detail, "rc=2")


class WritersCallRestrict(WinBase):
    def test_all_secret_writers(self):
        admin = os.path.join(self.dir, "admin.token")
        tok, created = settings.load_admin_token(admin)
        self.assertTrue(created)
        s = settings.Settings({"name": "acme"})
        s.put({"name": "acme"})
        s.put({"llm.api_key": "sk-test"})
        wpath = os.path.join(self.dir, "world.json")
        w = world.World(wpath)
        w.emit("event", "hello")
        w.save(force=True)
        expected = {admin, s.path, os.path.join(self.dir, "llm.key"), wpath, self.dir}
        self.assertEqual(self.restricted_paths(), expected)
        self.assertTrue(os.path.isfile(wpath))


class LinuxUnchanged(unittest.TestCase):
    def test_no_icacls_and_chmod600(self):
        self.assertNotEqual(os.name, "nt")  # this suite must run on the non-nt host
        d = tempfile.mkdtemp(prefix="escapish-h14l-")
        try:
            def boom(*a, **kw):
                self.fail("subprocess.run called on non-Windows")
            orig = subprocess.run
            subprocess.run = boom
            try:
                ok, detail = settings.restrict_to_owner(os.path.join(d, "x"))
            finally:
                subprocess.run = orig
            self.assertEqual((ok, detail), (True, "no-op on %s" % os.name))
            p = os.path.join(d, "secret")
            settings.atomic_write(p, b"data", 0o600)
            self.assertEqual(os.stat(p).st_mode & 0o777, 0o600)
        finally:
            shutil.rmtree(d, ignore_errors=True)


class SelfCheckDetail(WinBase):
    def _make_secrets(self):
        for n in ("admin.token", "settings.json", "llm.key"):
            with open(os.path.join(self.dir, n), "w") as f:
                f.write("x\n")

    def test_per_file_detail_and_flag(self):
        self._make_secrets()
        ok, detail = selfcheck._win_secret_file_acls(self.dir)
        self.assertFalse(ok)
        self.assertIn("2/3 secret files owner-only", detail)
        self.assertIn("llm.key: 2 entries, 1 owner full-control", detail)

    def test_env_checks_detail(self):
        self._make_secrets()
        sk = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sk.bind(("127.0.0.1", 0))
        port = sk.getsockname()[1]
        sk.close()
        cfg = {"peers": {"enabled": False, "port": port},
               "llm": {"enabled": False, "url": "", "model": "", "api_key_env": "",
                        "api_key_file": os.path.join(self.dir, "llm.key")},
               "agentic": {"search_url": ""}}
        checks = selfcheck.env_checks(cfg, self.dir)
        cr = [c for c in checks if c["id"] == "config_restrictions"][0]
        self.assertIn("secret files owner-only", cr["detail"])
        self.assertFalse(cr["ok"])  # llm.key is not owner-only
        self.assertEqual(cr["severity"], "warning")


if __name__ == "__main__":
    unittest.main()


class LockDownExisting(WinBase):
    """Real Windows self-check (2026-12-02): files written before owner-only ACLs existed stayed
    inherited. The server now restricts them at start, not only on their next write."""

    def test_existing_secrets_restricted_at_start(self):
        for n in ("admin.token", "settings.json"):
            with open(os.path.join(self.dir, n), "w") as f:
                f.write("x\n")
        os.makedirs(os.path.join(self.dir, "certs"))
        with open(os.path.join(self.dir, "certs", "escapish.pem"), "w") as f:
            f.write("k\n")
        settings.lock_down_existing(self.dir)
        targets = [a[1] for a, _ in self.runs if "/inheritance:r" in a]
        self.assertEqual(targets[0], self.dir)
        for n in ("admin.token", "settings.json", os.path.join("certs", "escapish.pem")):
            self.assertIn(os.path.join(self.dir, n), targets)
        self.assertNotIn(os.path.join(self.dir, "llm.key"), targets)  # absent files are skipped
        dir_call = [a for a, _ in self.runs if a[1] == self.dir][0]
        self.assertTrue(dir_call[-1].endswith(":(OI)(CI)F"))  # inheritable, so new files are owner-only
