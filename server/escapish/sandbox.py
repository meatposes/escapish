"""The read-only sandbox for T2 probes (docs/AGENTIC.md §3).

    docker run --rm [--pid=host] --network=none --read-only --cap-drop=ALL
      --cap-add=SYS_CHROOT --cap-add=SETUID --cap-add=SETGID
      --security-opt no-new-privileges  -v /:/host:ro  <image>
      chroot --userspec=<uid>:<gid> --groups=<gid> /host <argv>

Guarantees: host filesystem read-only, the probe runs as `nobody` (so
/etc/shadow and docker.sock stay denied), no network, no Docker access.
--pid=host is added ONLY for probes whose tool reads process state
(ps, pgrep, top, lsof, ss, netstat); every other probe runs in its own
pid namespace, where host processes are invisible - the tighter choice,
decided from the vetted argv, unknown tool -> no --pid=host.
Extra hardening on top of the verified command: the user's home, /tmp,
/run/user, /run/dbus, /dev/shm and a fixed set of data dirs (Escapish
config, ~/.ssh, ~/.gnupg, ~/.aws, ~/.config/gcloud, ~/.kube, ~/.docker,
/root, /var/lib/docker, browser profiles) are hidden behind empty
read-only tmpfs mounts (secrets and session sockets out of reach); the
user's config may ADD masks, never remove these. Memory/pid limits, an
in-container `timeout`, and a host-side kill if the container overstays.
No Docker / Windows / already inside a container -> unavailable (T2 => T3).
"""
import os
import shutil
import subprocess
import threading
import time
import uuid

IMAGE = "python:3.13-slim"
TIMEOUT_S = 20
MAX_OUTPUT = 64000
STATUS_TTL = 600
HIDE = ["/tmp", "/var/tmp", "/run/user", "/run/dbus", "/run/screen", "/dev/shm", "/dev/pts", "/dev/mqueue"]
# Tools that read process state: the only ones that get --pid=host.
# Small explicit set; anything not listed runs without it (tighter).
PROCESS_TOOLS = {"ps", "pgrep", "top", "lsof", "ss", "netstat"}


NOBODY = (65534, 65534)


def ids():
    """Sandbox identity: `nobody`, so a probe can neither signal your processes nor read files
    only your user can read. (Set ESCAPISH_SANDBOX_AS_SELF=1 to run as the server's own user.)"""
    if os.environ.get("ESCAPISH_SANDBOX_AS_SELF") and hasattr(os, "getuid"):
        return os.getuid(), os.getgid()
    return NOBODY


def default_masks(home=None):
    """Data dirs ALWAYS masked (read-only tmpfs over them), in addition to HIDE.
    The user's config may add masks, never remove these."""
    home = home if home is not None else os.path.expanduser("~")
    return [
        os.path.join(home, ".config", "escapish"),  # Escapish config (llm.key, admin.token)
        os.path.join(home, ".ssh"),
        os.path.join(home, ".gnupg"),
        os.path.join(home, ".aws"),
        os.path.join(home, ".kube"),
        os.path.join(home, ".docker"),
        os.path.join(home, ".config", "gcloud"),
        "/root",
        "/var/lib/docker",
        # Browser profile dirs (same set the prescreen treats as secrets)
        os.path.join(home, ".mozilla"),
        os.path.join(home, ".thunderbird"),
        os.path.join(home, ".config", "google-chrome"),
        os.path.join(home, ".config", "chromium"),
        os.path.join(home, ".config", "BraveSoftware"),
        os.path.join(home, ".config", "microsoft-edge"),
        os.path.join(home, ".config", "vivaldi"),
        os.path.join(home, ".config", "opera"),
    ]


def masks(home=None, extra=None, exists=os.path.isdir):
    """Host directories to hide inside the sandbox (only ones that exist can be mounted over).
    Defaults (home, data dirs) are always present; `extra` (the user's config) adds, never removes."""
    home = home if home is not None else os.path.expanduser("~")
    out = []
    for p in ([home] if home and home != "/" else []) + default_masks(home) + HIDE + list(extra or []):
        p = os.path.normpath(p)
        if p != "/" and p.startswith("/") and p not in out and exists(p):
            out.append(p)
    # A mask under another mask adds nothing and would LEAK its name: docker creates the mountpoint
    # (e.g. ~/.ssh) inside the parent's empty tmpfs, so `ls ~` would show which secret dirs exist.
    return [p for p in out if not any(q != p and p.startswith(q + "/") for q in out)]


def needs_pid_host(probe):
    """True only when the probe's tool reads process state (ps, pgrep, top, lsof, ss, netstat).
    Decided from the vetted argv; unknown tool -> False (own pid namespace: tighter)."""
    if not probe:
        return False
    return os.path.basename(str(probe[0])).lower() in PROCESS_TOOLS


def argv_for(probe, image=IMAGE, uid=None, gid=None, hide=(), name=None, timeout=TIMEOUT_S):
    """The exact docker argv for one probe. Pure."""
    if uid is None or gid is None:
        uid, gid = ids()
    if uid is None or int(uid) == 0:
        raise ValueError("the sandbox needs a non-root uid")
    cmd = ["docker", "run", "--rm"]
    if needs_pid_host(probe):  # only process-state probes; everything else stays in its own pid ns
        cmd.append("--pid=host")
    cmd += ["--network=none", "--read-only", "--cap-drop=ALL",
           "--cap-add=SYS_CHROOT", "--cap-add=SETUID", "--cap-add=SETGID", "--security-opt", "no-new-privileges",
           "--memory", "256m", "--pids-limit", "64", "--log-driver", "none"]
    if name:
        cmd += ["--name", name]
    cmd += ["-v", "/:/host:ro"]
    for h in hide:
        cmd += ["--mount", "type=tmpfs,dst=/host%s,tmpfs-mode=0555,tmpfs-size=4k" % h]
    cmd += [image, "timeout", "-k", "2", str(int(timeout)), "chroot", "--userspec=%d:%d" % (int(uid), int(gid)),
            "--groups=%d" % int(gid), "/host"] + list(probe)
    return cmd


class Sandbox:
    def __init__(self, cfg=None, runner=subprocess.run, which=shutil.which, clock=time.time):
        a = (cfg or {}).get("agentic", {}) if "agentic" in (cfg or {}) else (cfg or {})
        self.image = a.get("sandbox_image") or IMAGE
        self.extra_masks = list(a.get("sandbox_mask") or [])
        self.runner, self.which, self.clock = runner, which, clock
        self._status = None
        self._at = 0.0
        self.lock = threading.Lock()

    def reconfigure(self, cfg):
        a = (cfg or {}).get("agentic", {}) if "agentic" in (cfg or {}) else (cfg or {})
        self.image = a.get("sandbox_image") or IMAGE
        self.extra_masks = list(a.get("sandbox_mask") or [])

    # ------------------------------------------------------------ availability
    def status(self, refresh=False):
        """-> {"ok", "kind": "docker"|"none", "error", "image"} (cached STATUS_TTL)."""
        with self.lock:
            if self._status is not None and not refresh and self.clock() - self._at < STATUS_TTL:
                return dict(self._status)
            st = self._probe()
            self._status, self._at = st, self.clock()
            return dict(st)

    def _probe(self):
        def no(err):
            return {"ok": False, "kind": "none", "error": err, "image": self.image}
        if os.name == "nt":
            return no("no sandbox on Windows: novel probes need your approval (T3)")
        if os.path.exists("/.dockerenv"):
            return no("running inside a container: no nested sandbox")
        if hasattr(os, "getuid") and os.getuid() == 0:
            return no("server runs as root: the sandbox needs an unprivileged uid")
        if not self.which("docker"):
            return no("docker not installed")
        try:
            p = self.runner(["docker", "image", "inspect", "--format", "{{.Id}}", self.image], capture_output=True,
                            timeout=10, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired) as e:
            return no("docker unavailable: %s" % e)
        if p.returncode != 0:
            err = (p.stderr or b"").decode("utf-8", "replace").strip().splitlines()
            if any("permission denied" in l.lower() for l in err):
                return no("no permission to use docker")
            return no("image %s missing (run: docker pull %s)" % (self.image, self.image))
        return {"ok": True, "kind": "docker", "error": "", "image": self.image}

    # ------------------------------------------------------------ run
    def run(self, probe, timeout=TIMEOUT_S):
        """Run one prescreened argv in the sandbox -> jail-style result dict with sandboxed=True."""
        st = self.status()
        base = {"argv": list(probe), "sandboxed": True}
        if not st["ok"]:
            return dict(base, ok=False, rc=-1, out="", ms=0, error="sandbox unavailable: " + st["error"])
        name = "escapish-sbx-" + uuid.uuid4().hex[:12]
        cmd = argv_for(probe, self.image, hide=masks(extra=self.extra_masks), name=name, timeout=timeout)
        t0 = time.monotonic()
        try:
            p = self.runner(cmd, capture_output=True, timeout=timeout + 10, stdin=subprocess.DEVNULL,
                            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": os.path.expanduser("~")})
        except subprocess.TimeoutExpired:
            self._kill(name)
            return dict(base, ok=False, rc=124, out="", ms=int((time.monotonic() - t0) * 1000), error="timeout")
        except OSError as e:
            return dict(base, ok=False, rc=127, out="", ms=0, error=str(e))
        out = ((p.stdout or b"") + (b"\n" + p.stderr if p.stderr else b""))[:MAX_OUTPUT].decode("utf-8", "replace")
        rc = p.returncode
        err = None
        if rc == 124:
            err = "timeout"
        elif rc == 125:
            err = "docker refused to start the sandbox"
        return dict(base, ok=rc == 0, rc=rc, out=out, ms=int((time.monotonic() - t0) * 1000), error=err)

    def _kill(self, name):
        try:
            self.runner(["docker", "kill", name], capture_output=True, timeout=10, stdin=subprocess.DEVNULL)
        except (OSError, subprocess.TimeoutExpired):
            pass
