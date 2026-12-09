"""--self-check: a preflight report for a machine that will run the game.

Runs every probe recipe for this OS once through the jail (no agents, no
network scan, no LLM calls except one endpoint-reachability request), checks
the environment (config dir + its restrictions, Docker sandbox, SearXNG, LLM
endpoint, peer port), prints a redacted table and writes a redacted JSON
report to <config dir>/selfcheck.json.

Exit code: 0 = all critical items pass, 1 = a critical item failed,
2 = the report could not be produced/written.

Redaction: the LLM key and the admin token value (when present) are replaced
everywhere in the report. Raw probe output is never printed: the table shows
the jail's own short `error` string, and only when the jail produced no error
the first line of the output (truncated).
"""
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

from . import jail, llm, recipes, sandbox, settings

TIMEOUT_S = 5
EADDRINUSE = {98, 10048, 10049}  # POSIX EADDRINUSE, Windows WSAEADDRINUSE/WSAEADDRNOTAVAIL
DOCKER_IDS = {"docker_ps", "docker_inspect"}


# ---------------------------------------------------------------- redaction

def _redact(o, secrets):
    if isinstance(o, str):
        for s in secrets:
            if s:
                o = o.replace(s, "[redacted]")
        return o
    if isinstance(o, dict):
        return {k: _redact(v, secrets) for k, v in o.items()}
    if isinstance(o, list):
        return [_redact(x, secrets) for x in o]
    return o


def secrets_for(cfg, cdir):
    """Values that must never appear in the report: LLM key, admin token."""
    out = []
    try:
        k = llm.Brain(cfg).key()
        if k:
            out.append(k)
    except Exception:
        pass
    try:
        with open(os.path.join(cdir, "admin.token")) as f:
            t = f.readline().strip()
        if t:
            out.append(t)
    except OSError:
        pass
    return out


# ---------------------------------------------------------------- env checks

def _check(cid, severity, ok, detail):
    return {"id": cid, "severity": severity, "ok": bool(ok), "detail": str(detail)[:200]}


def _http_check(url, key, want_json=False):
    try:
        req = urllib.request.Request(url)
        if key:
            req.add_header("Authorization", "Bearer " + key)
        if want_json:
            req.add_header("Accept", "application/json")
        with urllib.request.urlopen(req, timeout=TIMEOUT_S) as r:
            # read the whole reply (capped like the referee): a 4 KB read cut real SearXNG
            # replies (~18 KB) mid-document and reported them as "not JSON"
            body = r.read(2_000_000 if want_json else 4096)
            code = r.code
            ctype = r.headers.get("Content-Type", "")
        if want_json:
            try:
                json.loads(body.decode("utf-8", "replace"))
            except ValueError:
                head = re.search(r"<title>(.*?)</title>", body.decode("utf-8", "replace"), re.I | re.S)
                return False, "http %d but not JSON (%s%s)" % (
                    code, ctype or "no content-type", (", title: " + head.group(1).strip()[:60]) if head else "")
        return True, "reachable (http %d)" % code
    except urllib.error.HTTPError as e:
        return False, "unreachable (http %d)" % e.code
    except (urllib.error.URLError, OSError, ValueError) as e:
        return False, "unreachable (%s)" % (getattr(e, "reason", None) or type(e).__name__)


def _win_acl_summary(cdir):
    try:
        kw = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)} if os.name == "nt" else {}
        p = subprocess.run(["icacls", cdir], capture_output=True, timeout=15, **kw)
    except (OSError, subprocess.TimeoutExpired) as e:
        return "icacls failed: %s" % type(e).__name__
    lines = [l for l in (p.stdout or b"").decode("utf-8", "replace").splitlines() if l.strip()]
    # icacls prints "PRINCIPAL:(I)(OI)(CI)(F)" (no space after the colon)
    entries = [l for l in lines if re.search(r":\((?:[A-Z]+\)\()*[A-Z,]+\)", l)]
    if p.returncode != 0 and not entries:
        return "icacls rc=%d" % p.returncode
    full = sum(1 for l in entries if "(F)" in l)
    return "%d access entries, %d full-control" % (len(entries), full)


def _win_secret_file_acls(cdir):
    """Per secret file in the config dir: exactly one full-control entry, for the current user?
    -> (ok, detail); detail empty when no secret file is present."""
    user = settings.current_user_principal()
    if not user:
        return True, ""
    parts, ok, total = [], True, 0
    for name in ("admin.token", "settings.json", "llm.key"):
        p = os.path.join(cdir, name)
        if not os.path.isfile(p):
            continue
        total += 1
        try:
            kw = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)}
            r = subprocess.run(["icacls", p], capture_output=True, timeout=15, **kw)
        except (OSError, subprocess.TimeoutExpired):
            parts.append("%s: icacls failed" % name)
            ok = False
            continue
        lines = [l for l in (r.stdout or b"").decode("utf-8", "replace").splitlines() if l.strip()]
        entries = [l for l in lines if re.search(r":\((?:[A-Z]+\))*[A-Z,]+\)", l)]
        # icacls prints the path before the FIRST entry ("C:\\..\\admin.token DESKTOP\\alice:(F)") and
        # indents the rest, so match the principal as a whole token anywhere on the line
        who = re.compile(r"(^|\s)" + re.escape(user) + r":", re.I)
        mine = [l for l in entries if who.search(l) and "(F)" in l]
        if len(entries) == 1 and len(mine) == 1:
            parts.append("%s: owner-only" % name)
        else:
            parts.append("%s: %d entries, %d owner full-control" % (name, len(entries), len(mine)))
            ok = False
    if not total:
        return True, ""
    good = sum(1 for x in parts if "owner-only" in x)
    return ok, "%d/%d secret files owner-only (%s)" % (good, total, "; ".join(parts))


def env_checks(cfg, cdir):
    out = []
    v = sys.version_info
    out.append(_check("python", "critical", v >= (3, 9),
                      "python %d.%d.%d" % (v.major, v.minor, v.micro)))
    out.append(_check("os", "critical", True, "windows" if os.name == "nt" else "linux"))
    if not os.path.isdir(cdir):
        try:
            os.makedirs(cdir, mode=0o700, exist_ok=True)
            if os.name != "nt":
                os.chmod(cdir, 0o700)
        except OSError as e:
            out.append(_check("config_dir", "critical", False,
                              "cannot create %s: %s (set ESCAPISH_CONFIG_DIR to override)" % (cdir, e)))
    if not os.path.isdir(cdir):
        out.append(_check("config_dir", "critical", False,
                          "%s missing and not creatable (set ESCAPISH_CONFIG_DIR to override)" % cdir))
    elif os.name == "nt":
        out.append(_check("config_dir", "critical", True, cdir))
        acl = _win_acl_summary(cdir) or "icacls: no output"
        f_ok, f_detail = _win_secret_file_acls(cdir)
        if f_detail:
            acl = "%s; %s" % (acl, f_detail)
        out.append(_check("config_restrictions", "warning",
                           not acl.startswith(("0 access", "icacls")) and f_ok, acl))
    else:
        out.append(_check("config_dir", "critical", True, cdir))
        try:
            mode = os.stat(cdir).st_mode & 0o777
            out.append(_check("config_restrictions", "critical", not (mode & 0o077), "mode %03o" % mode))
        except OSError as e:
            out.append(_check("config_restrictions", "critical", False, "stat failed: %s" % e))
    st = sandbox.Sandbox(cfg).status(refresh=True)
    out.append(_check("sandbox", "warning", st["ok"],
                      ("docker sandbox ready (%s)" % st["image"]) if st["ok"] else st["error"]))
    pc = cfg.get("peers") or {}
    try:
        port = int(pc.get("port") or 8098)
    except (TypeError, ValueError):
        port = 8098
    bind = pc.get("bind") or ""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind((bind or "0.0.0.0", port))
        out.append(_check("peer_port", "critical", True, "port %d is free" % port))
    except OSError as e:
        if e.errno in EADDRINUSE:
            out.append(_check("peer_port", "warning", False,
                               "port %d in use (a game may already be running here)" % port))
        else:
            out.append(_check("peer_port", "critical", False, "port %d: %s" % (port, e)))
    finally:
        s.close()
    b = llm.Brain(cfg)
    if not b.enabled():
        out.append(_check("llm", "optional", True, "not configured (disabled)"))
    else:
        ok, detail = _http_check(b.c.get("url", "") + "/models", b.key())
        out.append(_check("llm", "optional", ok, "%s (key %s)" % (detail, "set" if b.key() else "not set")))
    su = (cfg.get("agentic") or {}).get("search_url") or ""
    if not su:
        out.append(_check("search", "optional", True, "not configured"))
    else:
        ok, detail = _http_check(su + "/search?q=test&format=json", None, want_json=True)
        out.append(_check("search", "optional", ok, detail))
    return out


# ---------------------------------------------------------------- recipes

def _first_error(res):
    for x in res:
        if x.get("error"):
            return str(x["error"])[:120]
    for x in res:
        if not x.get("ok"):
            for line in str(x.get("out") or "").splitlines():
                if line.strip():
                    return line.strip()[:120]
    return ""


def run_recipes(run=None):
    """Run every recipe for this OS once through the jail (no agents, no LLM)."""
    run = run or jail.run
    out = []
    for r in recipes.RECIPES:
        argvs = recipes.argvs_for(r, {})
        res = [run(a) for a in argvs] if argvs else \
              [{"argv": [], "ok": True, "rc": 0, "out": "", "ms": 0, "error": None,
                "note": "no target (nothing to run)"}]
        ok = all(x.get("ok") for x in res)
        rc = next((x.get("rc", -1) for x in res if not x.get("ok")), 0)
        ms = sum(x.get("ms", 0) for x in res)
        err = _first_error(res)
        say = ""
        try:
            say = str(r["parse"](res).get("say") or "")[:120]
        except Exception as e:
            ok = False
            err = err or "parser: %s" % type(e).__name__
        out.append({"id": r["id"], "role": r["role"], "district": r["district"],
                    "ok": bool(ok), "rc": rc, "ms": ms, "err": err, "say": say})
    return out


def expected_warn_ids(env):
    """Recipe failures that are EXPECTED on this machine -> warnings, not failures.

    Windows: the Security log (auth_log) needs the game to run as Administrator.
    Linux: probes of files that simply do not exist (reboot markers, sshd config,
    sensitive files), systemd units when there is no systemd (containers), and the
    Docker probes when Docker itself is unavailable.
    """
    if os.name == "nt":
        # Security log needs admin; Docker Desktop may be installed but not running.
        return {"auth_log"} | DOCKER_IDS
    warn = set()
    no_systemd = not os.path.isdir("/run/systemd/system")
    for r in recipes.RECIPES:
        for a in recipes.argvs_for(r, {}):
            if a and a[0] in ("cat", "ls", "stat", "tail"):
                for p in a[1:]:
                    if p.startswith(("/", "~")) and not os.path.exists(os.path.expanduser(p)):
                        warn.add(r["id"])
        if no_systemd and r["id"] in ("services", "failed_units", "timers"):
            warn.add(r["id"])
    warn.add("user_crontab")  # "no crontab for <user>" is normal, not a failure
    # H37 item 3: a missing snapd, or a snapd that answers with an error
    # (e.g. an old snapd rejecting a flag), is a state to report - never a
    # self-check CRITICAL. parse_snap's say carries the distinction.
    warn.add("snap")
    # H37 item 4: threats needs vulns + dpkg; a daemon outside the package
    # manager or a missing dpkg is reported in say, never a CRITICAL.
    warn.add("threats")
    if shutil.which("crontab") is None:
        warn |= {"crontab_sys", "user_crontab"}
    env_ids = {e["id"]: e for e in env}
    if not env_ids.get("sandbox", {}).get("ok"):
        warn |= DOCKER_IDS
    return warn


# ---------------------------------------------------------------- report

def build_report(cfg, cdir, run=None, warn_ids=None):
    env = env_checks(cfg, cdir)
    rec = run_recipes(run)
    if warn_ids is None:
        warn_ids = expected_warn_ids(env)
    for e in rec:
        e["severity"] = "warning" if e["id"] in warn_ids else "critical"
    crit_fail = [c["id"] for c in env if c["severity"] == "critical" and not c["ok"]]
    crit_fail += [e["id"] for e in rec if e["severity"] == "critical" and not e["ok"]]
    warnings = [c["id"] for c in env if c["severity"] == "warning" and not c["ok"]]
    warnings += [e["id"] for e in rec if e["severity"] == "warning" and not e["ok"]]
    return _redact({
        "tool": "escapish --self-check",
        "time": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "os": "windows" if os.name == "nt" else "linux",
        "python": sys.version.split()[0],
        "config_dir": cdir,
        "env": env,
        "recipes": rec,
        "summary": {"critical_fail": sorted(crit_fail), "warnings": sorted(warnings),
                    "ok": not crit_fail},
    }, secrets_for(cfg, cdir))


def render(rep):
    lines = ["escapish self-check: %s  (%s, python %s)" % (rep["os"], rep["time"], rep["python"]),
             "", "ENVIRONMENT"]
    for c in rep["env"]:
        mark = "ok  " if c["ok"] else ("FAIL" if c["severity"] == "critical" else "warn")
        lines.append("  [%s] %-18s %s" % (mark, c["id"], c["detail"]))
    lines += ["", "RECIPES (each probe run once through the jail)",
              "%-14s %-5s %5s %7s  %-32s  %s" % ("recipe", "state", "rc", "ms", "first error line", "say")]
    for e in rep["recipes"]:
        state = "ok" if e["ok"] else ("warn" if e["severity"] == "warning" else "FAIL")
        lines.append("%-14s %-5s %5d %7d  %-32.32s  %s" % (e["id"], state, e["rc"], e["ms"], e["err"], e["say"]))
    s = rep["summary"]
    lines += ["", "summary: %d critical failure(s), %d warning(s) -> exit %d" %
              (len(s["critical_fail"]), len(s["warnings"]), 0 if s["ok"] else 1)]
    if s["critical_fail"]:
        lines.append("  critical: " + ", ".join(s["critical_fail"]))
    if s["warnings"]:
        lines.append("  warnings: " + ", ".join(s["warnings"]))
    return "\n".join(lines)


def run(cfg, cdir=None, run_fn=None, warn_ids=None):
    """Full self-check: build the report, print the table, write selfcheck.json.
    -> exit code (0 ok, 1 critical failure, 2 report not written)."""
    cdir = cdir or settings.config_dir()
    try:
        rep = build_report(cfg, cdir, run=run_fn, warn_ids=warn_ids)
    except Exception as e:
        print("self-check: report failed: %s: %s" % (type(e).__name__, e))
        return 2
    print(render(rep), flush=True)
    path = os.path.join(cdir, "selfcheck.json")
    try:
        settings.atomic_write(path, (json.dumps(rep, indent=2, sort_keys=True) + "\n").encode(), 0o600)
    except OSError as e:
        print("self-check: could not write report %s: %s" % (path, e))
        return 2
    print("report: " + path, flush=True)
    return 0 if rep["summary"]["ok"] else 1
