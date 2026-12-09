"""H16: the server auto-uses the client-minted LAN certificate
(<config_dir>/certs/escapish.crt|.pem) when no --tls-* flag is given.

Unit tests for the settings.lan_tls_paths() helper, plus a live end-to-end
test: world_server.main() started with no --tls-* flags serves HTTPS when
the files are present, and stays plain HTTP when they are not.
"""
import ipaddress
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
from escapish import settings  # noqa: E402

try:
    import cryptography  # noqa: F401
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _mint_real_cert(d, cn):
    """A real self-signed cert + key (the way the Godot client mints them)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    os.makedirs(d, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.now(timezone.utc)
    cert = (x509.CertificateBuilder()
            .subject_name(name).issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(seconds=5))
            .not_valid_after(now + timedelta(days=730))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(cn))]),
                           critical=False)
            .sign(key, hashes.SHA256()))
    with open(os.path.join(d, "escapish.crt"), "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    with open(os.path.join(d, "escapish.pem"), "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.TraditionalOpenSSL,
                                  serialization.NoEncryption()))


class LanTlsPaths(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="escapish-h16-")
        self._old = os.environ.get("ESCAPISH_CONFIG_DIR")
        os.environ["ESCAPISH_CONFIG_DIR"] = self.dir

    def tearDown(self):
        if self._old is None:
            os.environ.pop("ESCAPISH_CONFIG_DIR", None)
        else:
            os.environ["ESCAPISH_CONFIG_DIR"] = self._old
        shutil.rmtree(self.dir, ignore_errors=True)

    def _mint(self, *names):
        d = os.path.join(self.dir, "certs")
        os.makedirs(d, exist_ok=True)
        for n in names:
            with open(os.path.join(d, n), "wb") as f:
                f.write(b"x")

    def test_both_present_returns_paths(self):
        self._mint("escapish.crt", "escapish.pem")
        c, k = settings.lan_tls_paths()
        self.assertEqual(c, os.path.join(self.dir, "certs", "escapish.crt"))
        self.assertEqual(k, os.path.join(self.dir, "certs", "escapish.pem"))

    def test_missing_both_is_none(self):
        self.assertEqual(settings.lan_tls_paths(), (None, None))

    def test_only_one_present_is_none(self):
        self._mint("escapish.crt")
        self.assertEqual(settings.lan_tls_paths(), (None, None))
        self._mint("escapish.pem")
        self.assertEqual(settings.lan_tls_paths(),
                         (os.path.join(self.dir, "certs", "escapish.crt"),
                          os.path.join(self.dir, "certs", "escapish.pem")))

    def test_other_files_ignored(self):
        self._mint("other.crt", "other.pem")
        self.assertEqual(settings.lan_tls_paths(), (None, None))


@unittest.skipUnless(HAVE_CRYPTO, "cryptography not installed")
class AutoTlsEndToEnd(unittest.TestCase):
    """world_server.main() with NO --tls-* flags: HTTPS when the client-minted
    files are in the config dir, plain HTTP when they are not."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="escapish-h16-e2e-")
        self._old = os.environ.get("ESCAPISH_CONFIG_DIR")
        os.environ["ESCAPISH_CONFIG_DIR"] = self.dir
        self.port = free_port()
        self.proc = None

    def _start(self):
        # started AFTER the test mints (or doesn't mint) the cert: the server reads the
        # config dir once at startup, so starting first raced the mint on fast hosts
        # H35 item b override: a loopback bind never auto-TLSes any more (that
        # was the playtest bug), so the auto-TLS end-to-end below uses a wildcard
        # bind; the probes still connect over 127.0.0.1. The H35 E2E test pins
        # the loopback side (certs present + 127.0.0.1 bind -> stays HTTP).
        argv = [sys.executable, os.path.join(HERE, "..", "world_server.py"),
                str(self.port), "--bind", "0.0.0.0", "--no-agents"]
        self.proc = subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def tearDown(self):
        if self.proc is not None:
            self.proc.kill()
            self.proc.wait(timeout=10)
        if self._old is None:
            os.environ.pop("ESCAPISH_CONFIG_DIR", None)
        else:
            os.environ["ESCAPISH_CONFIG_DIR"] = self._old
        shutil.rmtree(self.dir, ignore_errors=True)

    def _up(self, timeout=15.0):
        if self.proc is None:
            self._start()
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.proc.poll() is not None:
                self.fail("server process exited early (rc=%r)" % self.proc.returncode)
            try:
                with socket.create_connection(("127.0.0.1", self.port), timeout=1):
                    return
            except OSError:
                time.sleep(0.2)
        self.fail("server never came up on port %d" % self.port)

    def test_minted_files_make_the_server_serve_https(self):
        from escapish import tlsprobe
        _mint_real_cert(os.path.join(self.dir, "certs"), "127.0.0.1")
        self._up()
        facts = tlsprobe.handshake("127.0.0.1", self.port)
        self.assertTrue(facts.get("tls"), "no --tls-* flags but the server is not TLS: %r" % facts)
        self.assertTrue(facts.get("self_signed"))
        self.assertEqual(facts.get("cn"), "127.0.0.1")
        # 2-year validity, as the brief requires (+-2 months for rounding).
        self.assertIsNotNone(facts.get("days_left"))
        self.assertGreater(facts["days_left"], 580)
        self.assertLess(facts["days_left"], 740)

    def test_without_files_the_server_stays_plain_http(self):
        from escapish import tlsprobe
        self._up()
        facts = tlsprobe.handshake("127.0.0.1", self.port)
        self.assertFalse(facts.get("tls"), "no cert files present but the server is TLS: %r" % facts)


if __name__ == "__main__":
    unittest.main()
