"""H15 (WS-2 item 6): restart that works on Windows + bind retry after restart.

os.execv on Windows is not a clean re-exec (new PID, console detaches, the
listening socket can stay held), so restart_process() spawns a detached copy
and exits there, and keeps os.execv on Linux. Both platforms close the
listening sockets first (exec would keep the file descriptors open), and the
new process retries binding its ports for up to ~10 s.
"""
import os
import shutil
import socket
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from escapish import peers, world  # noqa: E402
import world_server  # noqa: E402

# The exact flag combination restart_process() asks for on Windows:
# CREATE_NEW_PROCESS_GROUP (0x200) | DETACHED_PROCESS (0x8), per winbase.h.
# CPython's subprocess module defines those constants only on Windows, so the
# test pins the hex values to assert the same thing on any platform.
NT_FLAGS = 0x00000200 | 0x00000008
ARGV = ["/usr/bin/python3", "server/world_server.py", "8123", "--no-agents"]
# H37 item 7: the config dir behind the --log-file is a per-test temp dir -
# no fixed /tmp path is ever printed or touched by the suite.


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class FakeSock:
    def __init__(self, log, tag):
        self.log, self.tag = log, tag

    def close(self):
        self.log.append(self.tag)


class RestartProcessTests(unittest.TestCase):
    def _run(self, name):
        log = []
        socks = [FakeSock(log, "close:1"), FakeSock(log, "close:2")]
        cfg = tempfile.mkdtemp(prefix="escapish-h37-cfg-")
        self.addCleanup(shutil.rmtree, cfg, True)
        expected_log = os.path.join(cfg, "server.log")
        with mock.patch("os.name", name), \
             mock.patch.object(world_server.settings_mod, "config_dir", return_value=cfg), \
             mock.patch("os.execv", side_effect=lambda *a: log.append("execv")) as execv, \
             mock.patch("os._exit", side_effect=lambda *a: log.append("exit")) as exit_, \
             mock.patch("subprocess.Popen", side_effect=lambda *a, **k: log.append("popen")) as popen:
            world_server.restart_process(ARGV, socks)
        return log, execv, exit_, popen, expected_log

    def test_windows_spawns_detached_copy_and_exits(self):
        log, execv, exit_, popen, expected_log = self._run("nt")
        self.assertEqual(popen.call_count, 1)
        args, kwargs = popen.call_args
        child = args[0]
        self.assertEqual(child[:len(ARGV)], ARGV)  # the original command line, preserved
        # H20: the detached child is pointed at a log file (added exactly once)
        self.assertEqual(child.count("--log-file"), 1)
        self.assertEqual(child[child.index("--log-file") + 1], expected_log)
        self.assertTrue(kwargs.get("close_fds"))
        self.assertEqual(kwargs.get("creationflags"), NT_FLAGS)
        exit_.assert_called_once_with(0)
        execv.assert_not_called()
        # sockets closed, and closed BEFORE the transition
        self.assertLess(log.index("close:1"), log.index("popen"))
        self.assertLess(log.index("close:2"), log.index("popen"))

    def test_linux_keeps_execv(self):
        log, execv, exit_, popen, _expected = self._run("posix")
        execv.assert_called_once_with(ARGV[0], ARGV)
        popen.assert_not_called()
        exit_.assert_not_called()
        self.assertLess(log.index("close:1"), log.index("execv"))
        self.assertLess(log.index("close:2"), log.index("execv"))

    def test_socket_close_failure_does_not_block_restart(self):
        class Boom:
            def close(self):
                raise OSError("already closed")
        log = []
        with mock.patch("os.name", "posix"), \
             mock.patch("os.execv", side_effect=lambda *a: log.append("execv")), \
             mock.patch("os._exit"), \
             mock.patch("subprocess.Popen"):
            world_server.restart_process(ARGV, [Boom()])
        self.assertEqual(log, ["execv"])


class BindRetryTests(unittest.TestCase):
    def test_waits_for_held_port_then_binds(self):
        port = free_port()
        holder = socket.socket()
        holder.bind(("127.0.0.1", port))
        holder.listen()  # an active listener: the bind must fail while it holds
        attempts = []

        def factory():
            attempts.append(time.monotonic())
            return ThreadingHTTPServer(("127.0.0.1", port), world_server.make_handler(None, ".", None))

        def release():
            time.sleep(0.6)
            holder.close()

        threading.Thread(target=release, daemon=True).start()
        t0 = time.monotonic()
        srv = peers.bind_with_retry(factory, timeout=8.0, pause=0.2)
        self.assertGreater(len(attempts), 1)  # first attempts failed, a later one bound
        self.assertGreaterEqual(time.monotonic() - t0, 0.5)
        srv.server_close()

    def test_gives_up_after_deadline(self):
        port = free_port()
        holder = socket.socket()
        holder.bind(("127.0.0.1", port))
        holder.listen()
        try:
            with self.assertRaises(OSError):
                peers.bind_with_retry(
                    lambda: ThreadingHTTPServer(("127.0.0.1", port), world_server.make_handler(None, ".", None)),
                    timeout=0.6, pause=0.2)
        finally:
            holder.close()


class PeerListenerHandlesTests(unittest.TestCase):
    """restart() closes world.peers' listeners: they must be reachable attributes."""

    def test_start_exposes_listener_sockets(self):
        port = free_port()
        w = world.World(None, recipe_count={"network": 1})
        w.s["data"]["ifaces"] = [{"name": "eth0", "addrs": ["127.0.0.1/24"]}]
        w.s["data"]["gateway"] = {"dev": "eth0"}
        p = peers.Peers(w, {"peers": {"name": "h15", "port": port}}, opener=lambda req: None)
        self.assertIs(getattr(w, "peers", None), p)  # world.peers is the reference restart() uses
        p.start()
        # 12 s: covers the full 10 s bind_with_retry deadline, so a port that
        # is briefly held by another process (container test load) does not
        # surface as an AttributeError before the retry window is over.
        for _ in range(120):
            if getattr(p, "tcp_srv", None) is not None and getattr(p, "udp", None) is not None:
                break
            time.sleep(0.1)
        self.assertIsNotNone(getattr(p, "tcp_srv", None),
                             "TCP peer listener did not bind within 12 s (port contention?): %s" % p.status)
        self.assertIsNotNone(getattr(p, "udp", None),
                             "UDP peer listener did not bind within 12 s: %s" % p.status)
        p.stop.set()
        p.tcp_srv.shutdown()
        p.tcp_srv.server_close()
        p.udp.close()


if __name__ == "__main__":
    unittest.main()
