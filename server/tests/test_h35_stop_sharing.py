"""H35: STOP SHARING must not lock the Windows app out of its own server.

Three root causes, each pinned here before the fix (the RED side of the
work order):

1. The client wakes the bundled server by connecting to it and reading
   HTTP - but a server that auto-minted a LAN certificate (H16) serves
   HTTPS on that port while the client's plain HTTP request never comes
   back, so WAKING THE CREW spins to exhaustion. The wake ladder must
   try both schemes and report a distinct message when the port is
   listening but answers neither.
2. Nothing on disk ever says where the bundled server actually listens,
   so a restart that moved ports (or the OS keeping a port in TIME_WAIT)
   silently breaks STOP SHARING. A `server.running` marker file (pid,
   port, scheme, bind) is the client's source of truth; it must be
   removed when the server exits - but NEVER when a different server
   (a manual ./start.sh on the same config dir) still runs.
3. The auto-TLS decision (H16) keys on the cert files existing, so the
   server the native client spawns for LOOPBACK play flips to HTTPS too
   and the client can never reach it. A loopback bind must always stay
   plain HTTP.

Plus steered item f: the server exposes its default-route address
(UDP-connect trick) at GET /api/lan-address so the client can advertise
a LAN address other PCs can actually reach.

Tests use a throwaway ESCAPISH_CONFIG_DIR and throwaway data files -
never ~/.config/escapish, never the live game (https://10.44.0.20:8099).
"""

import datetime
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from urllib.request import urlopen

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

import world_server  # noqa: E402


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _mint(dirpath, cn="127.0.0.1"):
    """A real self-signed cert at <dirpath>/escapish.crt + escapish.pem,
    exactly the pair settings.lan_tls_paths() picks up (H16 layout)."""
    try:
        from cryptography import x509
    except ImportError:
        raise unittest.SkipTest("cryptography not installed")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    os.makedirs(dirpath, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=730))
        .sign(key, hashes.SHA256())
    )
    crt = os.path.join(dirpath, "escapish.crt")
    pem = os.path.join(dirpath, "escapish.pem")
    with open(crt, "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(pem, "wb") as f:
        f.write(key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        ))


class TempConfigMixin:
    """Every test runs against a throwaway config dir; restored on teardown."""

    def setUp(self):
        self._saved_cfg = os.environ.get("ESCAPISH_CONFIG_DIR")
        self.tmp = tempfile.mkdtemp(prefix="escapish-h35-")
        os.environ["ESCAPISH_CONFIG_DIR"] = self.tmp

    def tearDown(self):
        if self._saved_cfg is None:
            os.environ.pop("ESCAPISH_CONFIG_DIR", None)
        else:
            os.environ["ESCAPISH_CONFIG_DIR"] = self._saved_cfg
        shutil.rmtree(self.tmp, ignore_errors=True)


class LoopbackBindTests(unittest.TestCase):
    """may_auto_tls: which binds may auto-TLS at all (item b)."""

    def test_loopback_binds_never_tls(self):
        for addr in ("127.0.0.1", "127.0.1.1", "localhost"):
            self.assertFalse(world_server.may_auto_tls(addr), addr)

    def test_lan_and_wildcard_binds_may_tls(self):
        for addr in ("10.44.0.20", "192.168.77.9", "0.0.0.0", ""):
            self.assertTrue(world_server.may_auto_tls(addr), addr)


class ServerRunningFileTests(TempConfigMixin, unittest.TestCase):
    """The server.running marker: the client's source of truth (item c)."""

    def test_write_read_roundtrip(self):
        world_server.write_server_info(12345, "https", "10.44.0.20")
        info = world_server.read_server_info()
        self.assertEqual(info["port"], 12345)
        self.assertEqual(info["scheme"], "https")
        self.assertEqual(info["bind"], "10.44.0.20")
        self.assertEqual(info["pid"], os.getpid())

    def test_missing_file_is_none(self):
        self.assertIsNone(world_server.read_server_info())

    def test_garbage_file_is_none_not_a_crash(self):
        with open(world_server.server_info_path(), "w", encoding="utf-8") as f:
            f.write("pid=42; port=8099 NOT JSON")
        self.assertIsNone(world_server.read_server_info())

    def test_overwrite_replaces_stale_record(self):
        world_server.write_server_info(1, "http", "127.0.0.1")
        world_server.write_server_info(2, "https", "192.168.77.9")
        self.assertEqual(world_server.read_server_info()["port"], 2)

    def test_remove_without_pid_never_removes_another_servers_record(self):
        """A manual ./start.sh shares the config dir: removing the marker
        must only ever remove the file WE wrote (item c, the H31 lesson)."""
        world_server.write_server_info(8099, "http", "127.0.0.1")
        # pretend the file was written by "another server": rewrite with its pid
        path = world_server.server_info_path()
        with open(path, "w", encoding="utf-8") as f:
            json.dump({"pid": 999999, "port": 8099, "scheme": "http", "bind": "0.0.0.0"}, f)
        self.assertFalse(world_server.remove_server_info())  # our pid != 999999
        self.assertTrue(os.path.exists(path))
        self.assertTrue(world_server.remove_server_info(pid=999999))
        self.assertFalse(os.path.exists(path))
        self.assertFalse(world_server.remove_server_info(pid=999999))  # already gone


class LanAddressTests(TempConfigMixin, unittest.TestCase):
    """default_route_ip: the UDP-connect trick (steered item f)."""

    def test_returns_ipv4_or_empty_never_raises(self):
        addr = world_server.default_route_ip()
        if addr:
            socket.inet_aton(addr)  # valid dotted-quad, no exception
        else:
            self.assertEqual(addr, "")


class ServerRunningFileE2E(TempConfigMixin, unittest.TestCase):
    """Boot a REAL bundled-style server on loopback and verify the marker
    file tracks it, /api/lan-address answers, and SIGINT removes the file
    - and that loopback stays plain HTTP even with a minted LAN cert."""

    def _spawn(self, port, mint=False):
        if mint:
            _mint(os.path.join(self.tmp, "certs"))
        data = os.path.join(self.tmp, "world.json")
        argv = [sys.executable, os.path.join(os.path.dirname(__file__), "..", "world_server.py"),
                str(port), "--bind", "127.0.0.1", "--no-agents", "--data", data]
        env = dict(os.environ, ESCAPISH_CONFIG_DIR=self.tmp)
        # output to a file: a PIPE nobody drains can fill and block the server
        log = open(os.path.join(self.tmp, "server_out.log"), "wb")
        self._spawn_log = log
        return subprocess.Popen(argv, env=env, stdout=log, stderr=subprocess.STDOUT)

    def _wait_port(self, port, timeout=20.0):
        end = time.time() + timeout
        while time.time() < end:
            with socket.socket() as s:
                s.settimeout(0.5)
                if s.connect_ex(("127.0.0.1", port)) == 0:
                    return True
            time.sleep(0.2)
        return False

    def test_loopback_stays_http_despite_minted_cert_and_marker_tracks_server(self):
        """The playtest bug in one test: certs present + --bind 127.0.0.1 ->
        plain HTTP, marker file says so, /api/lan-address answers, and the
        marker is gone after the server exits."""
        port = _free_port()
        proc = self._spawn(port, mint=True)
        try:
            # NOTE: no proc.stdout.read() here - stdout is a file, and an eager
            # message would race the child. server_out.log has the details.
            self.assertTrue(self._wait_port(port),
                            "server never came up (see %s/server_out.log)" % self.tmp)
            info_path = world_server.server_info_path()
            end = time.time() + 10
            info = None
            while time.time() < end and info is None:
                info = world_server.read_server_info()
                time.sleep(0.1)
            self.assertIsNotNone(info, "server.running marker never appeared")
            self.assertEqual(info["port"], port)
            self.assertEqual(info["scheme"], "http")  # loopback: NEVER https
            self.assertEqual(info["bind"], "127.0.0.1")
            self.assertEqual(info["pid"], proc.pid)

            # plain HTTP really answers on that port (no TLS handshake needed)
            with urlopen("http://127.0.0.1:%d/api/world" % port, timeout=5) as r:
                self.assertEqual(r.status, 200)
                json.loads(r.read().decode())

            # steered item f: the server tells the client its default-route address
            with urlopen("http://127.0.0.1:%d/api/lan-address" % port, timeout=5) as r:
                body = json.loads(r.read().decode())
            self.assertIn("address", body)
            if body["address"]:
                socket.inet_aton(body["address"])
        finally:
            if proc.poll() is None:
                os.kill(proc.pid, signal.SIGINT)
            try:
                proc.wait(timeout=20)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=10)
            # the marker must be gone when our server exited
            self.assertIsNone(world_server.read_server_info(),
                              "server.running left behind after exit")


if __name__ == "__main__":
    unittest.main()