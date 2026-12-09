"""H20 (WS-2): --log-file + Windows restart logs to <config dir>/server.log.

On Windows a restart spawns a detached copy with no console, so everything the
server prints afterwards is lost unless it goes to a file. --log-file PATH
redirects stdout/stderr there (line-buffered, rotated at 1 MB keeping 3 old
files, owner-only), and the Windows restart path adds --log-file <config
dir>/server.log to the detached child (and drops --show-admin-link, so the admin
token never lands in the log).

The Windows branch is exercised by monkeypatching os.name / subprocess.Popen,
so these run on any platform.
"""
import os
import shutil
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
import world_server  # noqa: E402
from escapish import settings as settings_mod  # noqa: E402

# Same pinned flag set / argv as test_win_restart (defined locally so this file
# is self-contained when discovered).
NT_FLAGS = 0x00000200 | 0x00000008  # CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS
ARGV = ["/usr/bin/python3", "server/world_server.py", "8123", "--no-agents"]
TOKEN = "a-very-secret-admin-token-value"


class FakeSock:
    def close(self):
        pass


class RestartDriverMixin(unittest.TestCase):
    """Drives restart_process() with a mocked platform + Popen against a
    per-test temp config dir (H37 item 7: never a fixed /tmp path).
    Has no tests of its own; subclasses inherit the driver."""

    def run_restart(self, argv, name="nt"):
        """-> (the argv the child was spawned with, the expected --log-file path)."""
        cfg = tempfile.mkdtemp(prefix="escapish-h37-cfg-")
        self.addCleanup(shutil.rmtree, cfg, True)
        log = []
        with mock.patch("os.name", name), \
             mock.patch.object(settings_mod, "config_dir", return_value=cfg), \
             mock.patch("os.execv", side_effect=lambda *a: log.append(("execv", a))), \
             mock.patch("os._exit", side_effect=lambda *a: log.append(("exit", a))), \
             mock.patch("subprocess.Popen", side_effect=lambda *a, **k: log.append(("popen", a, k))):
            world_server.restart_process(list(argv), [FakeSock()])
        children = [e[1][0] for e in log if e[0] == "popen"]
        return children, os.path.join(cfg, "server.log")


class RestartLogArgvTests(RestartDriverMixin, unittest.TestCase):
    """Item 2 + 5a: the detached child gets --log-file <config dir>/server.log,
    exactly once, and reuses an existing --log-file instead of adding a second."""

    def test_child_argv_gets_log_file_once(self):
        (child,), expected_log = self.run_restart(ARGV)
        self.assertEqual(child[:len(ARGV)], ARGV)  # original command line preserved
        self.assertEqual(child.count("--log-file"), 1)
        self.assertEqual(child[child.index("--log-file") + 1], expected_log)

    def test_existing_log_file_is_not_duplicated(self):
        argv = ARGV + ["--log-file", "/somewhere/else.log"]
        (child,), _expected = self.run_restart(argv)
        self.assertEqual(child.count("--log-file"), 1)
        self.assertEqual(child[child.index("--log-file") + 1], "/somewhere/else.log")

    def test_linux_execv_leaves_argv_untouched(self):
        # On Linux the server re-execs in place against the console: no log file
        # is added and no Popen happens (execv keeps the same command line).
        cfg = tempfile.mkdtemp(prefix="escapish-h37-cfg-")
        self.addCleanup(shutil.rmtree, cfg, True)
        log = []
        with mock.patch("os.name", "posix"), \
             mock.patch.object(settings_mod, "config_dir", return_value=cfg), \
             mock.patch("os.execv", side_effect=lambda *a: log.append(("execv", a))), \
             mock.patch("os._exit"), \
             mock.patch("subprocess.Popen", side_effect=lambda *a, **k: log.append(("popen", a, k))):
            world_server.restart_process(list(ARGV), [FakeSock()])
        self.assertEqual([t for t, _ in log if t == "execv"], ["execv"])
        self.assertEqual(log[0][1], (ARGV[0], ARGV))
        self.assertNotIn("popen", [t for t, _ in log])


class RestartTokenNotLoggedTests(RestartDriverMixin, unittest.TestCase):
    """Item 4: the admin token never reaches the log on a restart. The token is
    printed only by admin_link_line when the token is created OR --show-admin-link
    is passed; a restart re-execs the same command line, so --show-admin-link must
    be stripped, leaving the child to print the (token-free) pointer line."""

    def test_restart_strips_show_admin_link(self):
        argv = ARGV + ["--show-admin-link"]
        (child,), _expected = self.run_restart(argv)
        self.assertNotIn("--show-admin-link", child)
        self.assertNotIn(TOKEN, child)  # the flag (not the token) is what we drop

    def test_stripped_flag_means_child_log_has_no_token(self):
        argv = ARGV + ["--show-admin-link"]
        (child,), _expected = self.run_restart(argv)
        show = "--show-admin-link" in child
        created = False  # on a restart the token file already exists

        class StubSett:
            def admin_url(self, scheme, bind, port):
                return "%s://%s:%d/#admin=%s" % (scheme, bind, port, TOKEN)

        line = world_server.admin_link_line(StubSett(), "http", "127.0.0.1", 8099,
                                            created=created, show=show)
        self.assertNotIn(TOKEN, line)  # what the child prints (-> the log) has no token

    def test_counterfactual_flag_would_print_the_token(self):
        # Proves the stripping is what protects the log: with the flag present the
        # child WOULD print the token.
        class StubSett:
            def admin_url(self, scheme, bind, port):
                return "%s://%s:%d/#admin=%s" % (scheme, bind, port, TOKEN)

        self.assertIn(TOKEN, world_server.admin_link_line(StubSett(), "http", "127.0.0.1",
                                                           8099, created=False, show=True))
        self.assertIn(TOKEN, world_server.admin_link_line(StubSett(), "http", "127.0.0.1",
                                                           8099, created=True, show=False))


class RotationTests(unittest.TestCase):
    """Item 5b: the active log rotates at 1 MB, keeping 3 old files."""

    def test_rotation_keeps_three_old_files(self):
        d = tempfile.mkdtemp(prefix="escapish-logrot-")
        path = os.path.join(d, "server.log")
        lg = world_server.RotatingLog(path)
        # one write well over the 1 MB threshold each time
        big = ("x" * 100 + "\n") * (world_server.LOG_MAX_BYTES // 100 + 2)
        try:
            for _ in range(world_server.LOG_KEEP + 2):
                lg.write(big)
                lg.flush()
        finally:
            lg.close()
        files = sorted(os.listdir(d))
        for name in ("server.log", "server.log.1", "server.log.2", "server.log.3"):
            self.assertIn(name, files)
        self.assertNotIn("server.log.4", files)  # the oldest fell off


class PermissionTests(unittest.TestCase):
    """Item 5c: the log file is created owner-only (0600 on POSIX; icacls on
    Windows)."""

    @unittest.skipIf(os.name == "nt", "0600 is a no-op on Windows")
    def test_log_file_is_0600_on_posix(self):
        d = tempfile.mkdtemp(prefix="escapish-logperm-")
        path = os.path.join(d, "server.log")
        lg = world_server.RotatingLog(path)
        try:
            lg.write("hi\n")
            lg.flush()
            mode = stat.S_IMODE(os.stat(path).st_mode)
            self.assertEqual(mode, 0o600)
        finally:
            lg.close()

    def test_log_file_uses_icacls_on_windows(self):
        d = tempfile.mkdtemp(prefix="escapish-logperm-nt-")
        path = os.path.join(d, "server.log")
        with mock.patch("os.name", "nt"), \
             mock.patch.object(settings_mod, "restrict_to_owner") as ro:
            lg = world_server.RotatingLog(path)
            lg.close()
        ro.assert_called()
        self.assertEqual(ro.call_args[0][0], path)


class MainLogFileTests(unittest.TestCase):
    """Item 1 end-to-end: --log-file is parsed and stdout is redirected to it.
    --self-check runs the server's print path and returns (no server is started)."""

    def test_main_log_file_captures_stdout(self):
        d = tempfile.mkdtemp(prefix="escapish-mainlog-")
        logp = os.path.join(d, "server.log")
        with mock.patch.dict(os.environ, {"ESCAPISH_CONFIG_DIR": d}):
            rc = world_server.main(["--self-check", "--log-file", logp])
        # 0 = all critical checks passed, 1 = a critical item failed on THIS
        # machine; both mean the self-check ran and printed its table. 2 (report
        # not written) is the only outcome that says the redirect misfired.
        self.assertIn(rc, (0, 1))
        self.assertTrue(os.path.exists(logp))
        with open(logp, encoding="utf-8") as f:
            content = f.read()
        self.assertIn("summary", content)  # the self-check table went to the log file
        mode = stat.S_IMODE(os.stat(logp).st_mode)
        if os.name != "nt":
            self.assertEqual(mode, 0o600)


if __name__ == "__main__":
    unittest.main()
