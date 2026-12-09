"""Specialist recipes for the recruitable crew (Zombie Process, Cron Cuckoo,
Log Moth, Patch Owl). TLS Tortoise uses tlsprobe.py (Python handshakes, no exec).
Same contract as recipes.py: argv lists + pure parsers -> Update."""
import re
import time

from .recipes import _bld, parse_ls_l

# ---------------------------------------------------------------- Zombie Process: hygiene

def parse_defunct(res, world=None):
    zs = []
    for line in res[0]["out"].splitlines():
        f = line.split(None, 3)
        if len(f) >= 4 and f[0].startswith("Z"):
            zs.append({"pid": f[1], "ppid": f[2], "comm": f[3].strip()})
    blds = [_bld("services", "process", "ZOMBIES %d" % len(zs), "svc", "zombies",
                 detail={"defunct": str(len(zs)), "parents": " ".join(sorted({z["ppid"] for z in zs}))[:40] or "-"})]
    return {"data": {"zombies": zs}, "buildings": blds,
            "say": "%d zombie processes shambling about" % len(zs) if zs else "No zombie processes (I'm the only one)"}


def parse_failed_units(res, world=None):
    units = [l.split()[0] for l in res[0]["out"].splitlines() if l.strip() and not l.startswith("0 loaded")]
    units = [u for u in units if "." in u]
    blds = [_bld("services", "tower", "FAILED UNITS %d" % len(units), "svc", "failed", z=1,
                 detail={"units": " ".join(units)[:40] or "-"})] if units else []
    return {"data": {"failed_units": units}, "buildings": blds,
            "say": "%d systemd units have failed" % len(units) if units else "No failed systemd units"}


# ---------------------------------------------------------------- Cron Cuckoo: scheduled work

CRON_DIRS = ["/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly"]


def _cron_lines(text):
    out = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or re.match(r"^[A-Z_]+=", line):
            continue
        out.append(line)
    return out


def parse_crontab_sys(res, world=None):
    jobs = _cron_lines(res[0]["out"]) if res[0]["ok"] else []
    return {"data": {"crontab_sys": jobs},
            "buildings": [_bld("schedule", "clock", "/etc/crontab %d" % len(jobs), "sch", "crontab", z=3,
                               detail={"jobs": str(len(jobs))})],
            "say": "System crontab: %d jobs" % len(jobs)}


def parse_cron_dirs(res, world=None):
    dirs, blds, ww = {}, [], []
    for path, r in zip(CRON_DIRS, res):
        rows = [x for x in parse_ls_l(r["out"]) if x["type"] == "-" and x["name"] != ".placeholder"] if r["ok"] else []
        dirs[path] = [x["name"] for x in rows]
        ww += ["%s/%s" % (path, x["name"]) for x in rows if x["mode"][7] == "w"]
        if rows:
            blds.append(_bld("schedule", "clock", "%s %d" % (path.rsplit("/", 1)[-1], len(rows)), "sch", "dir",
                             path.rsplit("/", 1)[-1], z=2, detail={"scripts": " ".join(dirs[path])[:40]}))
    return {"data": {"cron_dirs": dirs, "cron_ww": ww}, "buildings": blds,
            "say": "%d scheduled scripts across cron directories" % sum(len(v) for v in dirs.values())}


def parse_user_crontab(res, world=None):
    jobs = _cron_lines(res[0]["out"]) if res[0]["ok"] else []
    return {"data": {"crontab_user": jobs},
            "buildings": [_bld("schedule", "clock", "YOUR CRONTAB %d" % len(jobs), "sch", "user", z=2,
                               detail={"first": (jobs[0] if jobs else "-")[:40]})],
            "say": "Your crontab: %d jobs" % len(jobs)}


def parse_timers(res, world=None):
    timers = []
    for line in res[0]["out"].splitlines():
        m = re.search(r"(\S+\.timer)\s+(\S+\.service)\s*$", line)
        if m:
            timers.append({"timer": m.group(1), "unit": m.group(2)})
    return {"data": {"timers": timers},
            "buildings": [_bld("schedule", "clock", "TIMERS %d" % len(timers), "sch", "timers", w=2, z=2,
                               detail={"next": timers[0]["timer"][:40] if timers else "-"})],
            "say": "%d systemd timers tick on schedule" % len(timers)}


# ---------------------------------------------------------------- Log Moth: what the logs saw

FAILED = re.compile(r"Failed password for (invalid user )?(\S+) from (\S+)")
ACCEPTED = re.compile(r"Accepted (\w+) for (\S+) from (\S+)")
INVALID = re.compile(r"Invalid user (\S+) from (\S+)")
OOM = re.compile(r"Out of memory: Killed process \d+ \(([^)]+)\)|oom-kill:.*task=([^,\s]+)")
SEGV = re.compile(r"(\S+)\[\d+\]: segfault at")


def parse_auth(res, world=None):
    if not res[0]["ok"]:
        return {"data": {"auth": None}, "buildings": [], "say": "Can't read the auth log (need the adm group)"}
    fails, accepted, invalid, sudo = {}, [], {}, 0
    for line in res[0]["out"].splitlines():
        m = FAILED.search(line)
        if m:
            fails[m.group(3)] = fails.get(m.group(3), 0) + 1
            continue
        m = ACCEPTED.search(line)
        if m:
            accepted.append({"method": m.group(1), "user": m.group(2), "ip": m.group(3)})
            continue
        m = INVALID.search(line)
        if m:
            invalid[m.group(2)] = invalid.get(m.group(2), 0) + 1
        if "sudo:" in line and "COMMAND=" in line:
            sudo += 1
    nfail = sum(fails.values())
    return {"data": {"auth": {"fails": fails, "accepted": accepted[-50:], "invalid": invalid, "sudo": sudo}},
            "buildings": [_bld("logs", "log", "AUTH LOG", "log", "auth", w=2, z=3,
                               detail={"failed logins": str(nfail), "logins": str(len(accepted)), "sudo": str(sudo)})],
            "say": "Auth log: %d failed logins, %d successful, %d sudo commands" % (nfail, len(accepted), sudo)}


def parse_kern(res, world=None):
    if not res[0]["ok"]:
        return {"data": {"kern": None}, "buildings": [], "say": "Can't read the kernel log"}
    oom, segv = {}, {}
    for line in res[0]["out"].splitlines():
        m = OOM.search(line)
        if m:
            k = m.group(1) or m.group(2)
            oom[k] = oom.get(k, 0) + 1
        m = SEGV.search(line)
        if m:
            segv[m.group(1)] = segv.get(m.group(1), 0) + 1
    return {"data": {"kern": {"oom": oom, "segv": segv}},
            "buildings": [_bld("logs", "log", "KERNEL LOG", "log", "kern", w=2, z=2,
                               detail={"oom kills": str(sum(oom.values())), "segfaults": str(sum(segv.values()))})],
            "say": "Kernel log: %d OOM kills, %d segfaults" % (sum(oom.values()), sum(segv.values()))}


# ---------------------------------------------------------------- Patch Owl: update hygiene

APT_STAMPS = ["/var/lib/apt/periodic/update-success-stamp", "/var/lib/apt/periodic/upgrade-stamp",
              "/var/log/apt/history.log", "/var/cache/apt/pkgcache.bin"]


def parse_autoupgrades(res, world=None):
    cfg = {}
    for line in res[0]["out"].splitlines():
        m = re.match(r'\s*APT::Periodic::([\w-]+)\s+"([^"]*)"', line)
        if m:
            cfg[m.group(1)] = m.group(2)
    on = cfg.get("Unattended-Upgrade", "0") not in ("0", "")
    return {"data": {"autoupgrade": {"present": res[0]["ok"], "on": on, "cfg": cfg}},
            "buildings": [_bld("filesystem", "tower", "AUTO-UPDATES " + ("ON" if on else "OFF"), "fs", "autoupd", z=3,
                               detail={k: v for k, v in list(cfg.items())[:4]})],
            "say": "Unattended upgrades are %s" % ("on" if on else "OFF")}


def parse_apt_stamps(res, world=None):
    st = {}
    for path, r in zip(APT_STAMPS, res):
        s = r["out"].strip()
        if r["ok"] and s.isdigit():
            st[path] = int(s)
    upd = max([st.get(APT_STAMPS[0], 0), st.get(APT_STAMPS[3], 0)])
    return {"data": {"apt_stamps": st, "apt_last_update": upd or None},
            "buildings": [], "say": "Package lists last refreshed %s" %
                                   ("%.0f days ago" % ((time.time() - upd) / 86400) if upd else "at an unknown time")}


def parse_apt_history(res, world=None):
    last_upgrade = None
    cur = None
    for line in res[0]["out"].splitlines() if res[0]["ok"] else []:
        if line.startswith("Start-Date:"):
            cur = line.split(":", 1)[1].strip()
        elif line.startswith(("Upgrade:", "Install:")) and cur:
            last_upgrade = cur
    days = None
    if last_upgrade:
        try:
            days = (time.time() - time.mktime(time.strptime(last_upgrade, "%Y-%m-%d  %H:%M:%S"))) / 86400
        except ValueError:
            days = None
    return {"data": {"apt_last_upgrade": last_upgrade, "apt_upgrade_days": None if days is None else round(days, 1)},
            "buildings": [_bld("filesystem", "rack", "LAST UPGRADE %s" % ("%dd" % days if days is not None else "?"),
                               "fs", "lastupg", detail={"when": last_upgrade or "unknown"})],
            "say": "Last package upgrade: %s" % (last_upgrade or "unknown")}


# H23: threat vectors. A fixed comm->exe table for common network daemons;
# the jail can only run `dpkg -S <exact path>`, so the table is static.
# Anything not listed stays ungraded and its package keeps the quiet bucket.
DAEMON_EXES = {
    "sshd": "/usr/sbin/sshd",
    "cupsd": "/usr/sbin/cupsd",
    "nginx": "/usr/sbin/nginx",
    "apache2": "/usr/sbin/apache2",
    "httpd": "/usr/sbin/httpd",
    "mysqld": "/usr/sbin/mysqld",
    "mariadbd": "/usr/sbin/mariadbd",
    "redis-server": "/usr/bin/redis-server",
    "dockerd": "/usr/bin/dockerd",
    "containerd": "/usr/bin/containerd",
    "smbd": "/usr/sbin/smbd",
    "nmbd": "/usr/sbin/nmbd",
    "rpcbind": "/usr/sbin/rpcbind",
    "avahi-daemon": "/usr/sbin/avahi-daemon",
    "systemd-resolved": "/usr/lib/systemd/systemd-resolved",
    "python3": "/usr/bin/python3",
}
DAEMON_EXE_ORDER = list(DAEMON_EXES.values())
_DPKG_S = re.compile(r"^([A-Za-z0-9][A-Za-z0-9.+-]*)(?::[A-Za-z0-9_]+)?\s*:\s*/")


def _dpkg_suffix(unpackaged, probe_errors):
    """H37 item 4: the say tail - unpackaged is a normal state, probe errors
    are reported but never fatal."""
    tail = ""
    if unpackaged:
        tail += "; %d unpackaged" % len(unpackaged)
    if probe_errors:
        tail += "; %d probe error%s" % (len(probe_errors), "" if len(probe_errors) == 1 else "s")
    return tail


def parse_threats(res, world=None):
    """dpkg -S results + listening/process/vuln data -> data["threat"].

    Per vulnerable package:
      remote         listens on a non-loopback address
      local-service  running daemon, loopback only (or no socket at all)
      installed      vulnerable package, daemon not running
    check_threats turns the first two into chests; the third stays in the
    quiet bucket (check_vulns skips packages covered here).
    """
    data = world if isinstance(world, dict) else {}
    pkg_of_exe = {}
    unpackaged = []
    probe_errors = []
    for exe, r in zip(DAEMON_EXE_ORDER, res):
        out = (r.get("out") or "").strip()
        low = out.lower()
        if r.get("ok") and out:
            m = _DPKG_S.match(out.splitlines()[0])
            if m:
                pkg_of_exe[exe] = m.group(1)
            continue
        # H37 item 4: a daemon installed outside the package manager makes
        # `dpkg -S` answer rc!=0 with "no path found matching" (or the older
        # "no path on commandline" wording) - a NORMAL answer meaning
        # UNPACKAGED, not a probe failure. Anything else (dpkg missing,
        # timeout) is a real error: reported in say, never fatal, never a
        # selfcheck CRITICAL (selfcheck.expected_warn_ids carries "threats").
        if ("no path found matching" in low or "no path on commandline" in low
                or "no matches found" in low):
            unpackaged.append(exe)
            continue
        reason = ((r.get("error") or "").strip()
                  or (out.splitlines()[0].strip() if out else "rc %s" % r.get("rc")))
        probe_errors.append("%s: %s" % (exe, reason))
    vulns = data.get("vulns")
    listening = data.get("listening")
    if vulns is None or listening is None:
        return {"data": {"threat": None, "pkg_of_exe": pkg_of_exe,
                         "unpackaged": unpackaged, "probe_errors": probe_errors},
                "buildings": [],
                "say": "Mapped %d daemons to packages%s; waiting for the vuln list and socket census"
                       % (len(pkg_of_exe), _dpkg_suffix(unpackaged, probe_errors))}
    pkg_of_comm = {c: p for c, e in DAEMON_EXES.items() for p in [pkg_of_exe.get(e)] if p}
    running = set((data.get("procs") or {}).get("comms") or {})
    threat = {}
    remote = 0
    for pkg, v in sorted(vulns.items()):
        procs = [c for c, p in pkg_of_comm.items() if p == pkg]
        sockets, ports = [], []
        for p in listening:
            if p.get("proc") in procs:
                sockets.append("%s:%d/%s" % ("/".join(p.get("binds") or ["?"]), p.get("port", 0),
                                              p.get("proto", "tcp")))
                ports.append(p.get("port"))
        if any(p.get("exposure") in ("any", "specific") for p in listening if p.get("proc") in procs):
            grade = "remote"
        elif sockets or (set(procs) & running):
            grade = "local-service"
        else:
            grade = "installed"
        if grade == "remote":
            remote += 1
        threat[pkg] = {"grade": grade, "sockets": sockets, "ports": ports,
                       "process": procs[0] if procs else None,
                       "ids": v.get("ids", []), "fixable": v.get("fixable", [])}
    blds = [_bld("services", "tower", "THREATS %d" % remote, "svc", "threats", z=3,
                 detail={"graded": str(len(threat)), "remote": str(remote)})] if remote else []
    return {"data": {"threat": threat, "pkg_of_exe": pkg_of_exe,
                     "unpackaged": unpackaged, "probe_errors": probe_errors},
            "buildings": blds,
            "say": "Graded %d vulnerable packages; %d reachable from the network%s"
                   % (len(threat), remote, _dpkg_suffix(unpackaged, probe_errors))}


R = lambda **kw: kw  # noqa: E731

RECIPES = [
    R(id="defunct", role="reaper", district="services", argv=[["ps", "-eo", "stat=,pid=,ppid=,comm="]],
      parse=parse_defunct, why="Processes that died but were never reaped. I know the feeling.", every=900),
    R(id="failed_units", role="reaper", district="services",
      argv=[["systemctl", "list-units", "--state=failed", "--no-pager", "--plain", "--no-legend"]],
      parse=parse_failed_units, why="Services that crashed and stayed down.", every=900),
    R(id="crontab_sys", role="sched", district="schedule", argv=[["cat", "/etc/crontab"]], parse=parse_crontab_sys,
      why="CUCKOO! What does this machine do on a schedule? Attackers love to hide here.", every=1800),
    R(id="cron_dirs", role="sched", district="schedule", argv=[["ls", "-la", d] for d in CRON_DIRS],
      parse=parse_cron_dirs, why="Scripts dropped into cron directories run as root.", every=1800),
    R(id="user_crontab", role="sched", district="schedule", argv=[["crontab", "-l"]], parse=parse_user_crontab,
      why="Your own scheduled jobs.", every=1800),
    R(id="timers", role="sched", district="schedule",
      argv=[["systemctl", "list-timers", "--all", "--no-pager", "--no-legend"]], parse=parse_timers,
      why="Systemd timers: the modern cron.", every=1800),
    R(id="auth_log", role="logs", district="logs", argv=[["tail", "-n", "4000", "/var/log/auth.log"]],
      parse=parse_auth, why="The auth log remembers every knock on the door.", every=600),
    R(id="kern_log", role="logs", district="logs", argv=[["tail", "-n", "4000", "/var/log/kern.log"]],
      parse=parse_kern, why="The kernel log: OOM kills and crashes.", every=900),
    R(id="autoupgrades", role="patch", district="filesystem", argv=[["cat", "/etc/apt/apt.conf.d/20auto-upgrades"]],
      parse=parse_autoupgrades, why="Hoo! Are security updates installing themselves?", every=3600),
    R(id="apt_stamps", role="patch", district="filesystem", argv=[["stat", "-c", "%Y", p] for p in APT_STAMPS],
      parse=parse_apt_stamps, why="When did this machine last check for updates?", every=3600),
    R(id="apt_history", role="patch", district="filesystem", argv=[["tail", "-n", "600", "/var/log/apt/history.log"]],
      parse=parse_apt_history, why="When were packages last actually upgraded?", every=3600),
    R(id="threats", role="patch", district="services",
      argv=[["dpkg", "-S", exe] for exe in DAEMON_EXE_ORDER],
      parse=parse_threats, requires="vulns",
      why="A vulnerability is only a threat where it runs. I pin each daemon to its package, "
          "then to its exposure.", every=900),
]
