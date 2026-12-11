"""The probe jail: what an agent may execute, and how.

Read-only by construction:
  - FREE_COMMANDS run with any plain arguments (they only print state);
  - `cat` paths are canonicalized and must land under the jail prefixes;
  - FORMS commands (tools that CAN mutate: docker, systemctl, ip, dpkg-query)
    only run in an exact, read-only argv shape (each element a full-match
    regex) - never a free argument list.
No shell anywhere: argv is executed directly, 5s timeout, output capped.
"""
import os
import re
import subprocess
import time

MAX_OUTPUT = 64000
TIMEOUT_S = 5

FREE_COMMANDS = ["ps", "ls", "ss", "df", "uname", "id", "uptime", "hostnamectl", "crontab", "cat"]
_HOME = os.environ.get("HOME", "")
PATH_PREFIXES = [p for p in ["/etc", "/proc", "/sys", "/var/run", "/run", _HOME] if p and p != "/"]
CANON_PREFIXES = ["/usr"]

_NAME = r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}"
# Image references: name (optional /path segments), optional :tag, optional @digest.
IMG_REF = (r"[A-Za-z0-9][A-Za-z0-9_.-]*"
           r"(/[A-Za-z0-9][A-Za-z0-9_.-]*)*"
           r"(:[A-Za-z0-9][A-Za-z0-9_.-]{0,127})?"
           r"(@sha256:[A-Fa-f0-9]{12,64})?$")
FORMS = {
    "dpkg-query": [["dpkg-query", "-W", r"-f=\$\{source:Package\}\\t\$\{source:Version\}\\n"]],
    # `dpkg -S <path>`: which package owns a file. Read-only query, no database
    # mutation. This is the fixed form the threat-vector recipe (H23) uses to
    # map listening daemons back to their packages; every other dpkg
    # subcommand stays on the prescreen deny list.
    "dpkg": [["dpkg", "-S", r"/[A-Za-z0-9_./-]+"]],
    "docker": [
        ["docker", "ps", "-a", "--no-trunc", "--format", r"\{\{json \.\}\}"],
        ["docker", "inspect", _NAME],
        ["docker", "image", "ls", "--format", r"\{\{json \.\}\}"],
        ["docker", "image", "inspect", IMG_REF],
        ["docker", "network", "ls", "--format", r"\{\{json \.\}\}"],
    ],
    "systemctl": [["systemctl", "list-units", "--type=service", "--state=running",
                   "--no-pager", "--plain", "--no-legend"],
                  ["systemctl", "list-units", "--state=failed", "--no-pager", "--plain", "--no-legend"],
                  ["systemctl", "list-timers", "--all", "--no-pager", "--no-legend"]],
    # Recent log lines only, and only under /var/log.
    "tail": [["tail", "-n", r"[1-9][0-9]{0,3}", r"/var/log/[A-Za-z0-9_./-]+"]],
    # Modification time of apt/update stamps.
    "stat": [["stat", "-c", "%Y", r"/(var/lib/apt|var/lib/apt/periodic|var/log/apt|var/cache/apt)(/[A-Za-z0-9_.-]+)*"]],
    "ip": [["ip", "-j", "addr", "show"], ["ip", "-j", "route", "show"], ["ip", "-j", "neigh", "show"]],
    "lsmod": [["lsmod"]],
    # Snap inventory only; installing/updating snaps is not a probe.
    # H37 item 3: plain `snap list` - snapd 2.78 rejects --no-pager
    # ("error: unknown flag"), and snap list does not page anyway.
    "snap": [["snap", "list"]],
    # H45 item 4: npm global inventory + Go buildinfo. Both read-only; `go`
    # only ever runs `version`/`version -m`, never build/install.
    "npm": [["npm", "ls", "-g", "--depth=0", "--json"]],
    "go": [["go", "version"], ["go", "version", "-m", r"[/~][A-Za-z0-9_./-]+"]],
    # Local documentation for the Referee: a man page by plain name, pager forced to cat.
    "man": [["man", "-P", "cat", r"[a-z0-9][a-z0-9._+-]{0,40}"]],
}
FORM_PATH_ROOTS = {"tail": ["/var/log"], "stat": ["/var/lib/apt", "/var/log/apt", "/var/cache/apt"],
                   "dpkg": ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/opt"]}
# `crontab` only in list mode; `ls`/`ps`/`ss`/`df` flags must look like flags or paths.
_FLAG = re.compile(r"^-{1,2}[A-Za-z0-9=,_-]*$")
_PATHISH = re.compile(r"^[A-Za-z0-9_./~+@:,=-]+$")


def _match_form(argv, form):
    if len(argv) != len(form):
        return False
    return all(a == f or re.fullmatch(f, a) for a, f in zip(argv, form))


_WIN = None


def _win_forms():
    """Windows: each allowed PowerShell invocation is a fixed script from recipes_win.SCRIPTS."""
    global _WIN
    if _WIN is None:
        from .recipes_win import PS, SCRIPTS
        _WIN = [PS + [s] for s in SCRIPTS.values()]
    return _WIN


_HELP_RX = re.compile(r"Get-Help ([A-Za-z]+-[A-Za-z]+) -Full")


def _win_help_form(argv):
    """REF HOUND docs on Windows: ``Get-Help <Verb-Noun> -Full`` (a fixed shape)."""
    from .recipes_win import PS
    if len(argv) != len(PS) + 1 or argv[:len(PS)] != PS:
        return None
    return list(argv) if _HELP_RX.fullmatch(argv[len(PS)]) else None


def _win_tool_form(argv):
    """A structured read-only tool from win_tools (fixed template, validated params)."""
    from . import win_tools
    from .recipes_win import PS
    if len(argv) != len(PS) + 1 or argv[:len(PS)] != PS:
        return None
    return list(argv) if win_tools.match(argv[len(PS)]) is not None else None


def validate(argv):
    """-> (argv_to_run, None) or (None, reason). Pure (except realpath)."""
    if not isinstance(argv, list) or not argv:
        return None, "argv must be a non-empty array"
    if any(not isinstance(a, str) or "\x00" in a for a in argv):
        return None, "argv elements must be strings"
    cmd = argv[0]
    if cmd == "powershell":
        if argv in _win_forms():
            return list(argv), None
        gh = _win_help_form(argv)
        if gh is not None:
            return gh, None
        tf = _win_tool_form(argv)
        if tf is not None:
            return tf, None
        return None, "powershell only runs the fixed read-only scripts"
    if os.name == "nt" and cmd != "docker":
        return None, "command '%s' is not available on Windows" % cmd
    if cmd in FORMS:
        if any(_match_form(argv, f) for f in FORMS[cmd]):
            roots = FORM_PATH_ROOTS.get(cmd)
            if roots:  # canonicalize the path arg: no '..' or symlink escapes
                rp = os.path.realpath(argv[-1])
                if ".." in argv[-1].split("/") or not any(rp == r or rp.startswith(r + "/") for r in roots):
                    return None, "path '%s' outside the jail" % argv[-1]
                return argv[:-1] + [rp], None
            return list(argv), None
        return None, "'%s' only runs in its fixed read-only forms" % cmd
    if cmd not in FREE_COMMANDS:
        return None, "command '%s' not in allowlist" % cmd
    if cmd == "crontab":
        return (list(argv), None) if argv[1:] == ["-l"] else (None, "crontab: only -l")
    if cmd == "cat":
        if len(argv) < 2:
            return None, "cat needs a file argument"
        out = ["cat"]
        for p in argv[1:]:
            rp = os.path.realpath(os.path.expanduser(p))
            if rp == "/":
                return None, "the filesystem root is not a legal path"
            if not any(rp == x or rp.startswith(x + "/") for x in PATH_PREFIXES + CANON_PREFIXES):
                return None, "path '%s' outside the jail" % p
            out.append(rp)
        return out, None
    for a in argv[1:]:
        if not (_FLAG.match(a) or _PATHISH.match(a)):
            return None, "argument %r is not a plain flag or path" % a
    return [os.path.expanduser(a) if a.startswith("~") else a for a in argv], None


def run(argv, cwd=None):
    """Validate + exec. -> {"argv", "ok", "rc", "out", "ms", "error"}."""
    canon, reason = validate(argv)
    if reason:
        return {"argv": argv, "ok": False, "rc": -1, "out": "", "ms": 0, "error": reason}
    t0 = time.monotonic()
    try:
        if os.name == "nt":
            env = dict(os.environ)
            kw = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)}
        else:
            env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": _HOME, "LC_ALL": "C"}
            kw = {}
        p = subprocess.run(canon, capture_output=True, timeout=TIMEOUT_S * (4 if os.name == "nt" else 1),
                           cwd=cwd or ("C:\\" if os.name == "nt" else "/"), env=env, **kw)
        # NUL separates /proc/<pid>/cmdline args: show it as a space (a raw NUL breaks the client JSON)
        out = (p.stdout + (b"\n" + p.stderr if p.stderr else b""))[:MAX_OUTPUT].replace(b"\x00", b" ").decode("utf-8", "replace")
        return {"argv": canon, "ok": p.returncode == 0, "rc": p.returncode, "out": out,
                "ms": int((time.monotonic() - t0) * 1000), "error": None}
    except subprocess.TimeoutExpired:
        return {"argv": canon, "ok": False, "rc": 124, "out": "", "ms": TIMEOUT_S * 1000, "error": "timeout"}
    except OSError as e:
        return {"argv": canon, "ok": False, "rc": 127, "out": "", "ms": 0, "error": str(e)}
