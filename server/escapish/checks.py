"""Checks: world data -> findings (the loot).

Each check is pure: check(data) -> [Finding]. A Finding is a dict:
  key        stable identity (same problem -> same key across rescans)
  severity   info|low|medium|high|critical
  title, evidence, explain, fix   plain-language text for the chest card
  building   building id the chest hangs on (district derived from it)
  deps       recipe ids whose re-run re-verifies this finding
  cve        optional CVE/advisory id
A check returns nothing when its inputs are not collected yet. The world
reconciles: a key that disappears after its deps re-ran is RESOLVED.
Severity "info" findings are good news / context - still loot.
"""

SEV_ORDER = ["info", "low", "medium", "high", "critical"]


def F(key, severity, title, building, deps, evidence, explain, fix, cve=None, group=""):
    f = {"key": key, "severity": severity, "title": title, "building": building, "deps": deps,
         "evidence": evidence, "explain": explain, "fix": fix, "cve": cve}
    if group:
        f["group"] = group  # H48 item 3: the same check across instances is one rail group
    return f


# H48 item 3: group keys. The same check across instances (every privileged container,
# every exposed database port, every learned test on the same topic + target) is ONE
# group on the rail: worst severity, one fix, expandable to members.
CONTAINER_GROUPS = {
    "ct-priv:": "container-privileged",
    "ct-root:": "container-mounts-host-root",
    "ct-sock:": "container-docker-socket",
    "sock-world": "container-docker-socket",
    "ct-hostnet:": "container-host-network",
    "ct-caps:": "container-dangerous-caps",
}
SERVICE_GROUPS = {"db-exposed:": "service-exposed:database", "risky-port:": "service-exposed:risky-service"}
# H48 item 3/4: the host's own configuration checks group too - the "host" profile
# (container / service / file-folder / host) needs a reachable entry.
HOST_GROUPS = {"ssh-": "host-ssh", "no-firewall": "host-firewall", "firewall-on": "host-firewall"}


def group_of(key):
    """The group key of a finding/chest key, or "" when the chest stands alone
    (H48 item 3). Learned keys are grouped in check_learned: the topic and the target
    live on the test record, not in the key."""
    k = str(key or "")
    for pre, g in CONTAINER_GROUPS.items():
        if k.startswith(pre):
            return g
    for pre, g in SERVICE_GROUPS.items():
        if k.startswith(pre):
            return g
    for pre, g in HOST_GROUPS.items():
        if k.startswith(pre):
            return g
    return ""


# ------------------------------------------------------------------ network

def _uplink(d):
    gw = d.get("gateway") or {}
    return "self:net:if:" + (gw.get("dev") or "eth0")


DB_PORTS = {3306: "MySQL", 5432: "Postgres", 6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch",
            11211: "memcached", 5984: "CouchDB", 2379: "etcd"}
RISKY_PORTS = {23: ("telnet", "high"), 21: ("ftp", "medium"), 2375: ("Docker API (no TLS)", "critical"),
               5900: ("VNC", "high"), 3389: ("RDP", "medium"), 445: ("SMB", "medium"), 111: ("rpcbind", "low")}


def check_ports(d):
    out = []
    lst = d.get("listening")
    if lst is None:
        return out
    exposed = [p for p in lst if p.get("exposure") == "any" and p["proto"] == "tcp"]
    for p in exposed:
        port = p["port"]
        bid = "self:net:port:%s:%d" % (p["proto"], port)
        if port in DB_PORTS:
            out.append(F("db-exposed:%d" % port, "high", "%s listens on every interface" % DB_PORTS[port], bid,
                         ["listen"], "LISTEN %s:%d  (%s)" % ("/".join(p["binds"]), port, p.get("proc") or DB_PORTS[port]),
                         "Your %s database is reachable from the network, not just this machine. "
                         "Databases are a top target; weak or default credentials mean the data is gone." % DB_PORTS[port],
                         "Bind it to 127.0.0.1 in its config (or the container's port mapping, e.g. "
                         "`-p 127.0.0.1:%d:%d`), or firewall the port." % (port, port),
                         group="service-exposed:database"))
        elif port in RISKY_PORTS:
            name, sev = RISKY_PORTS[port]
            out.append(F("risky-port:%d" % port, sev, "%s is exposed on port %d" % (name, port), bid, ["listen"],
                         "LISTEN %s:%d" % ("/".join(p["binds"]), port),
                         "%s is a frequently attacked service. Exposing it to the network invites brute force and exploits." % name,
                         "Disable it if unused, bind it to localhost, or restrict it with a firewall.",
                         group="service-exposed:risky-service"))
    n = len(exposed)
    if n >= 10:
        out.append(F("many-exposed", "medium", "%d services listen on all interfaces" % n, _uplink(d), ["listen"],
                     "ports: " + " ".join(str(p["port"]) for p in exposed[:30]),
                     "Every port bound to 0.0.0.0 is reachable by anything on your network. Most dev services "
                     "only need localhost. A big attack surface is the #1 thing to shrink.",
                     "Re-bind dev services to 127.0.0.1 and publish container ports as 127.0.0.1:PORT:PORT. "
                     "Add a host firewall (ufw default deny incoming)."))
    return out


def check_sshd(d):
    s = d.get("sshd")
    if not s or not s.get("present"):
        return []
    lst = d.get("listening") or []
    listening = any(p["port"] == 22 for p in lst)
    cfg = s["cfg"]
    bid = "self:net:port:tcp:22"
    out = []
    pa = cfg.get("passwordauthentication", "yes (default)")
    if listening and pa.lower().startswith("yes"):
        out.append(F("ssh-password", "high", "SSH accepts password logins", bid, ["sshd", "listen"],
                     "PasswordAuthentication %s" % pa,
                     "Anyone who can reach port 22 can try to guess passwords. Bots do this all day.",
                     "Set `PasswordAuthentication no` in /etc/ssh/sshd_config (keys only), then `sudo systemctl reload ssh`.",
                     group="host-ssh"))
    prl = cfg.get("permitrootlogin", "prohibit-password (default)")
    if prl.lower() == "yes":
        out.append(F("ssh-root", "high", "SSH allows direct root login", bid, ["sshd"], "PermitRootLogin yes",
                     "Root is the one account every attacker knows exists.",
                     "Set `PermitRootLogin no` and log in as a normal user, then sudo.",
                     group="host-ssh"))
    if listening and not out:
        out.append(F("ssh-ok", "info", "SSH is key-only", bid, ["sshd", "listen"],
                     "PasswordAuthentication %s, PermitRootLogin %s" % (pa, prl),
                     "Good: password guessing won't work against SSH.", "Nothing to do.",
                     group="host-ssh"))
    return out


def check_firewall(d):
    if d.get("platform") == "windows":
        return []
    svcs = d.get("services")
    lst = d.get("listening")
    if svcs is None or lst is None:
        return []
    units = {s["unit"] for s in svcs}
    if units & {"ufw", "firewalld", "nftables"}:
        return [F("firewall-on", "info", "A host firewall service is running", "self:svc:" + sorted(units & {"ufw", "firewalld", "nftables"})[0],
                  ["services"], "running: " + ", ".join(sorted(units & {"ufw", "firewalld", "nftables"})),
                  "A firewall unit is active. (Rules themselves need root to read.)", "Review its rules occasionally.",
                  group="host-firewall")]
    return [F("no-firewall", "medium", "No host firewall service is running", _uplink(d), ["services", "listen"],
              "no ufw / firewalld / nftables unit among %d running services" % len(svcs),
              "Without a firewall, every listening port is reachable by whatever can route to you.",
              "`sudo ufw default deny incoming && sudo ufw allow ssh && sudo ufw enable` (Ubuntu).",
              group="host-firewall")]


# ------------------------------------------------------------------ kernel / OS

def check_kernel(d):
    out = []
    sc = d.get("sysctl")
    if sc is not None:
        hb = "self:k:harden"
        if sc.get("aslr", 2) != 2:
            out.append(F("aslr", "high", "Address space randomization is weakened", hb, ["sysctl"],
                         "kernel.randomize_va_space = %d" % sc["aslr"],
                         "ASLR makes memory-corruption exploits unreliable. It is turned down here.",
                         "`sudo sysctl -w kernel.randomize_va_space=2` and persist it in /etc/sysctl.d/."))
        if sc.get("kptr_restrict", 1) == 0:
            out.append(F("kptr", "low", "Kernel pointers are visible to users", hb, ["sysctl"], "kernel.kptr_restrict = 0",
                         "Leaked kernel addresses help an attacker defeat KASLR.", "Set kernel.kptr_restrict=1."))
        if sc.get("ptrace_scope", 1) == 0:
            out.append(F("ptrace", "low", "Any process can debug your other processes", hb, ["sysctl"],
                         "kernel.yama.ptrace_scope = 0",
                         "Malware running as you could read secrets out of your browser or ssh-agent memory.",
                         "Set kernel.yama.ptrace_scope=1."))
        if sc.get("unpriv_bpf", 1) == 0:
            out.append(F("bpf", "medium", "Unprivileged eBPF is allowed", hb, ["sysctl"],
                         "kernel.unprivileged_bpf_disabled = 0",
                         "Unprivileged eBPF has been the entry point for several kernel privilege escalations.",
                         "Set kernel.unprivileged_bpf_disabled=1."))
        if sc.get("ip_forward") == 1:
            out.append(F("ipfwd", "info", "This machine routes packets (ip_forward=1)", hb, ["sysctl"],
                         "net.ipv4.ip_forward = 1",
                         "Normal on Docker hosts. It means this box can act as a router between networks.",
                         "Nothing to do if you run containers."))
    rb = d.get("reboot_required")
    up = d.get("uptime_days")
    if rb and rb.get("needed"):
        out.append(F("reboot", "medium", "Security updates are waiting for a reboot", "self:k:uptime", ["reboot"],
                     "/var/run/reboot-required present; packages: %s" % (" ".join(rb["pkgs"]) or "?"),
                     "Updated packages (often the kernel or libc) are installed, but the old vulnerable code "
                     "is still the one running.", "Reboot when convenient."))
    elif up is not None and up > 60:
        out.append(F("long-uptime", "low", "Up %d days without a reboot" % up, "self:k:uptime", ["uptime"],
                     "uptime %.1f days" % up, "Kernel fixes only apply after a reboot.", "Plan a reboot window."))
    m = d.get("modules")
    if m and m["out_of_tree"]:
        out.append(F("oot-modules", "low", "%d out-of-tree kernel modules loaded" % len(m["out_of_tree"]), "self:k:mods",
                     ["modules"], ", ".join(m["out_of_tree"][:8]) + "  (taint=%d)" % m["taint"],
                     "These modules run with full kernel power and are not reviewed upstream.",
                     "Keep their vendor packages updated; remove ones you no longer use."))
    mem = d.get("mem")
    if mem and mem["used_pct"] >= 90:
        out.append(F("mem-pressure", "low", "Memory is %d%% used" % mem["used_pct"], "self:k:mem", ["meminfo"],
                     "MemAvailable leaves %d%% free" % (100 - mem["used_pct"]),
                     "Under pressure the kernel kills processes (OOM) - sometimes the ones you care about.",
                     "Find the hog (`ps aux --sort=-rss | head`)."))
    return out


# ------------------------------------------------------------------ users

def check_users(d):
    users, groups = d.get("users"), d.get("groups")
    if users is None:
        return []
    out = []
    root0 = [u["name"] for u in users if u["uid"] == 0 and u["name"] != "root"]
    if root0:
        out.append(F("uid0", "critical", "Extra account with root powers: " + ", ".join(root0), "self:u:" + root0[0],
                     ["passwd"], "UID 0: " + ", ".join(root0),
                     "Any account with UID 0 IS root. Attackers add these as hidden backdoors.",
                     "Unless you created it on purpose, lock and remove it (`sudo usermod -L`, then `userdel`)."))
    empty = [u["name"] for u in users if u["pw"] == ""]
    if empty:
        out.append(F("emptypw", "critical", "Account with an empty password field", "self:u:" + empty[0], ["passwd"],
                     "/etc/passwd: " + ", ".join(empty), "These accounts may log in with no password at all.",
                     "`sudo passwd -l <user>`."))
    if groups:
        for g, sev in (("docker", "high"), ("lxd", "high"), ("disk", "high"), ("sudo", "info")):
            members = groups.get(g, [])
            if not members:
                continue
            if g == "sudo":
                out.append(F("grp-sudo", "info", "Admins (sudo): " + ", ".join(members), "self:u:" + members[0], ["passwd"],
                             "group sudo: " + ", ".join(members), "These accounts can become root with their password.",
                             "Keep this list short."))
            else:
                out.append(F("grp-" + g, sev, "'%s' group membership is root-equivalent" % g, "self:u:" + members[0],
                             ["passwd"], "group %s: %s" % (g, ", ".join(members)),
                             "Members of '%s' can become root without a password (e.g. by mounting the host's disk "
                             "into a container). If one of these accounts is compromised, so is the machine." % g,
                             "Only keep trusted admins in '%s'; consider rootless Docker / sudo-gated access." % g))
    return out


# ------------------------------------------------------------------ filesystem

def check_files(d):
    out = []
    sens = d.get("sensitive")
    if sens is not None:
        sh = sens.get("/etc/shadow")
        if sh:
            if sh["mode"][6] == "r":
                out.append(F("shadow-readable", "critical", "/etc/shadow is world-readable", "self:fs:file:_etc_shadow",
                             ["sensitive"], "%s %s:%s /etc/shadow" % (sh["mode"], sh["owner"], sh["group"]),
                             "Every user's password hash can be read and cracked offline.",
                             "`sudo chmod 640 /etc/shadow && sudo chown root:shadow /etc/shadow`."))
            else:
                out.append(F("shadow-ok", "info", "Password hashes are protected", "self:fs:file:_etc_shadow", ["sensitive"],
                             "%s %s:%s /etc/shadow" % (sh["mode"], sh["owner"], sh["group"]),
                             "Only root (and the shadow group) can read the password hashes. Good.", "Nothing to do."))
        pw = sens.get("/etc/passwd")
        if pw and pw["mode"][7] == "w":
            out.append(F("passwd-writable", "critical", "/etc/passwd is world-writable", "self:fs:etcrack", ["sensitive"],
                         "%s /etc/passwd" % pw["mode"], "Anyone can add a root account.", "`sudo chmod 644 /etc/passwd`."))
    etc = d.get("etc")
    if etc and etc["world_writable"]:
        out.append(F("etc-ww", "high", "%d world-writable entries in /etc" % len(etc["world_writable"]), "self:fs:etcrack",
                     ["etc"], ", ".join(etc["world_writable"][:10]),
                     "Any user or compromised process can rewrite system configuration here.",
                     "`sudo chmod o-w` each entry (check why it was changed first)."))
    disks = d.get("disks")
    for dk in disks or []:
        if dk["used_pct"] >= 90:
            out.append(F("disk:" + dk["mount"], "medium" if dk["used_pct"] < 97 else "high",
                         "%s is %d%% full" % (dk["mount"], dk["used_pct"]), "self:fs:disk:" + dk["mount"].replace("/", "_"),
                         ["df"], "%s %s used %d%%" % (dk["dev"], dk["mount"], dk["used_pct"]),
                         "Full disks break logging, updates and databases - and hide attacks.",
                         "Clean up (`docker system prune`, old logs) or grow the volume."))
    home = d.get("home")
    if home is not None:
        for c in home["creds"]:
            mode = home["modes"].get(c, "")
            sev = "high" if mode and mode[6] == "r" else "low"
            out.append(F("cred:" + c, sev, "Plain-text credential store ~/%s%s" % (c, " (world-readable)" if sev == "high" else ""),
                         "self:fs:cred:" + c.replace("/", "_"), ["home"], "%s ~/%s" % (mode, c),
                         "Credentials sitting in a plain file are what infostealers grab first.",
                         "Prefer a credential helper / keyring; at minimum `chmod 600 ~/%s`." % c))
        hm = home.get("home_mode", "")
        if hm and hm[6] == "r":
            out.append(F("home-readable", "low", "Your home directory is readable by other users", "self:fs:home", ["home"],
                         "%s ~" % hm, "Other local accounts (including service users) can browse your files.",
                         "`chmod 750 ~`."))
    ssh = d.get("ssh_dir")
    if ssh and ssh.get("exists"):
        for k in ssh["keys"]:
            if k["mode"][3:] != "------":
                out.append(F("sshkey:" + k["name"], "high", "Private key ~/.ssh/%s is readable by others" % k["name"],
                             "self:fs:sshdir", ["ssh_dir"], "%s ~/.ssh/%s" % (k["mode"], k["name"]),
                             "Anyone who reads this key can log in wherever it is trusted.",
                             "`chmod 600 ~/.ssh/%s`." % k["name"]))
    return out


# ------------------------------------------------------------------ containers

def check_containers(d):
    out = []
    sock = d.get("docker_sock")
    if sock and sock["mode"][6] in "rw":
        out.append(F("sock-world", "critical", "The Docker socket is world-accessible", "self:ct:sock", ["docker_sock"],
                     "%s %s:%s /var/run/docker.sock" % (sock["mode"], sock["owner"], sock["group"]),
                     "Any local user or process can control Docker - i.e. become root.",
                     "`sudo chmod 660 /var/run/docker.sock` and fix whatever changed it.",
                     group="container-docker-socket"))
    cfg = d.get("container_cfg") or {}
    for name, c in sorted(cfg.items()):
        bid = "self:ct:" + name
        if c["sock"]:
            out.append(F("ct-sock:" + name, "critical", "Container '%s' controls Docker" % name, bid, ["docker_inspect"],
                         "/var/run/docker.sock is mounted into %s" % name,
                         "Whoever takes over this container controls Docker, and therefore the whole host.",
                         "Remove the docker.sock mount, or put a read-only socket proxy in between.",
                         group="container-docker-socket"))
        if c["privileged"]:
            out.append(F("ct-priv:" + name, "critical", "Container '%s' runs privileged" % name, bid, ["docker_inspect"],
                         "HostConfig.Privileged = true",
                         "A privileged container has nearly every host capability: escaping it is trivial.",
                         "Drop --privileged; grant only the specific --cap-add / --device it needs.",
                         group="container-privileged"))
        if c["host_root"]:
            out.append(F("ct-root:" + name, "critical", "Container '%s' mounts the host's /" % name, bid, ["docker_inspect"],
                         "bind mount / -> container", "The container can read and write the entire host filesystem.",
                         "Mount only the directories it needs, read-only where possible.",
                         group="container-mounts-host-root"))
        if c["net"] == "host" and not (c["sock"] or c["privileged"]):
            out.append(F("ct-hostnet:" + name, "low", "Container '%s' shares the host network" % name, bid, ["docker_inspect"],
                         "NetworkMode = host",
                         "It can bind any host port and see all host traffic; its ports skip Docker's isolation.",
                         "Use a bridge network and publish only the ports it needs.",
                         group="container-host-network"))
        if c["cap_add"] and any(x in ("SYS_ADMIN", "ALL", "NET_ADMIN", "SYS_PTRACE", "DAC_READ_SEARCH") for x in c["cap_add"]):
            out.append(F("ct-caps:" + name, "high", "Container '%s' holds dangerous capabilities" % name, bid,
                         ["docker_inspect"], "CapAdd = " + ", ".join(c["cap_add"]),
                         "Capabilities like SYS_ADMIN are a well-known container escape path.",
                         "Remove the capability unless it is strictly required.",
                         group="container-dangerous-caps"))
    return out


# ------------------------------------------------------------------ CVEs (filled by research.py)

def check_vulns(d):
    out = []
    quiet = []
    vendor = []
    # H45 item 1: exploit-signal cache (CISA KEV + FIRST EPSS), fetched and
    # cached daily by the research agent in research state rs["exploit"].
    # No cache = no badges; scores are never invented.
    from . import exploitfeed
    ex = (d.get("research") or {}).get("exploit") or {}
    # H23: packages graded remote/local-service by the threats recipe get their
    # own, sharper chests from check_threats - don't double-report them here.
    covered = {p for p, t in (d.get("threat") or {}).items() if t.get("grade") in ("remote", "local-service")}
    for pkg, v in sorted((d.get("vulns") or {}).items()):
        if pkg in covered:
            continue
        ids = v.get("ids", [])
        if not ids:
            continue
        fixable = v.get("fixable", [])
        sev = v.get("severity") or ("medium" if fixable else "low")
        cves = [c for i in ids for c in (exploitfeed.cve_of(i),) if c]
        rk = exploitfeed.rank(cves, ex)
        patch_now = bool(fixable) and bool(rk["kev"] or rk["max"] >= exploitfeed.EPSS_HIGH)
        exploited = not fixable and bool(rk["kev"])
        if fixable and rk["kev"]:
            sev = max(sev, "high", key=SEV_ORDER.index)
        if fixable and rk["max"] >= 0.9:
            sev = max(sev, "critical", key=SEV_ORDER.index)
        if exploited:
            sev = max(sev, "high", key=SEV_ORDER.index)
        # H45 item 2: Ubuntu's own tracker says deferred/needs-triage/ignored and
        # nothing is fixable -> one low "accepted by vendor" chest, not per-package
        # noise. A KEV hit is never grouped away: exploited outranks vendor stance.
        if not fixable and not rk["kev"] and v.get("detailed") and v.get("wontfix", 0) >= v["detailed"]:
            vendor.append("%s (%d)" % (pkg, len(ids)))
            continue
        if not fixable and sev == "low" and not exploited:
            quiet.append("%s (%d)" % (pkg, len(ids)))
            continue
        # H45 item 1: KEV hits and EPSS scores rank the id list for display.
        order = sorted(ids, key=lambda i: (0 if exploitfeed.cve_of(i) in rk["kev"] else 1,
                                           -rk["epss"].get(exploitfeed.cve_of(i), 0.0), i))
        title = ("%s: %d advisories, %d fixed by updating" % (pkg, len(ids), len(fixable)) if fixable
                 else "%s: %d advisories, no fix released yet" % (pkg, len(ids)))
        if exploited:
            title = "%s: exploited in the wild, no fix released" % pkg
        c = F("vuln:" + pkg, sev, title, "self:fs:pkgs", ["packages", "research"],
              "%s %s\n%s" % (pkg, v.get("version", "?"), "  ".join(order[:8]) + (" ..." if len(order) > 8 else "")),
              "Published vulnerabilities affect the installed version of %s. %s%s" %
              (pkg, "An update with the fix is available." if fixable else
               "Your distribution hasn't shipped a fix yet - watch for one.",
               " Listed by CISA as exploited in the wild." if rk["kev"] else ""),
              "`sudo apt update && sudo apt install --only-upgrade %s`" % pkg if fixable else
              "Nothing to install yet; this chest will update when a fix lands.",
              cve=(fixable or ids)[0])
        c["kev"], c["epss"], c["patch_now"] = rk["kev"][:3], rk["max"], patch_now
        out.append(c)
    # H45 item 1: Patch-now chests first, then KEV hits, then EPSS score;
    # without a cache every key ties and the pkg order is kept (stable sort).
    out.sort(key=lambda c: (-int(bool(c.get("patch_now"))), -int(bool(c.get("kev"))),
                            -float(c.get("epss") or 0.0)))
    if vendor:
        out.append(F("vuln-vendor", "low", "%d packages: advisories the vendor accepted, no fix planned" % len(vendor),
                     "self:fs:pkgs", ["packages", "research"],
                     ", ".join(vendor[:20]) + (" ..." if len(vendor) > 20 else ""),
                     "The distro tracker marks these deferred / needs-triage / ignored and no fix exists for "
                     "the installed version, so there is nothing to install. Grouped here so vendor-accepted "
                     "kernel-CVE noise does not bury real findings.",
                     "No action; revisit if a fix ships or CISA lists one as exploited in the wild."))
    if quiet:
        out.append(F("vuln-quiet", "info", "%d packages carry low-priority advisories with no fix yet" % len(quiet),
                     "self:fs:pkgs", ["packages", "research"], ", ".join(quiet[:20]) + (" ..." if len(quiet) > 20 else ""),
                     "Normal background noise for any Linux system: known, minor, unfixed upstream.",
                     "Nothing to do; keep `unattended-upgrades` on so fixes land automatically."))
    return out


def check_threats(d):
    """Threat vectors (H23): vulnerable packages graded by exposure (data["threat"],
    from the threats recipe). `remote` gets its own chest, at least medium;
    `local-service` gets its own at advisory severity; `installed` stays in the
    quiet bucket (check_vulns skips the covered ones)."""
    out = []
    threat = d.get("threat")
    if not threat:
        return out
    vulns = d.get("vulns") or {}
    for pkg, t in sorted(threat.items()):
        grade = t.get("grade")
        if grade not in ("remote", "local-service"):
            continue
        v = vulns.get(pkg) or {}
        ids = t.get("ids") or v.get("ids") or []
        fixable = t.get("fixable") or v.get("fixable") or []
        version = v.get("version", "?")
        n = len(ids)
        cve = (fixable or ids)[0] if (fixable or ids) else None
        ids_s = "  ".join(ids[:8]) + (" ..." if len(ids) > 8 else "")
        if grade == "remote":
            sev = v.get("severity") or "low"
            if SEV_ORDER.index(sev) < SEV_ORDER.index("medium"):
                sev = "medium"
            sockets = t.get("sockets") or []
            where = " ".join(sockets[:3]) + (" ..." if len(sockets) > 3 else "")
            port = (t.get("ports") or [None])[0]
            bid = "self:net:port:tcp:%s" % port if port else "self:fs:pkgs"
            out.append(F("threat:" + pkg, sev,
                         "%s %s (%d advisory%s) is listening on %s"
                         % (pkg, version, n, "ies" if n != 1 else "y", sockets[0] if sockets else "?"),
                         bid, ["threats", "listen", "packages", "research"],
                         "LISTEN %s\n%s %s\n%s" % (where, pkg, version, ids_s),
                         "%s has published vulnerabilities and its daemon listens beyond this machine - "
                         "a local bug becomes a remote door." % pkg,
                         "`sudo apt update && sudo apt install --only-upgrade %s`" % pkg if fixable else
                         "No fix is out yet: bind %s to 127.0.0.1 (or firewall the port) until one lands, "
                         "and keep watching." % (t.get("process") or pkg),
                         cve=cve))
        else:
            sev = v.get("severity") or "low"
            out.append(F("threat:" + pkg, sev,
                         "%s %s: %d advisory%s (loopback %s)"
                         % (pkg, version, n, "ies" if n != 1 else "y", t.get("process") or "service"),
                         "self:fs:pkgs", ["threats", "listen", "packages", "research"],
                         "%s %s\n%s" % (pkg, version, ids_s),
                         "Vulnerable, but the daemon listens on loopback only: it hurts a local attacker, "
                         "not the network.",
                         "`sudo apt update && sudo apt install --only-upgrade %s`" % pkg if fixable else
                         "Nothing to install yet; this chest will update when a fix lands.",
                         cve=cve))
    return out


# ------------------------------------------------------------------ neighbors

NEIGHBOR_RISK = {23: ("telnet", "high"), 21: ("FTP", "medium"), 2375: ("an unauthenticated Docker API", "critical"),
                 5900: ("VNC", "high"), 3389: ("RDP", "medium"), 445: ("SMB file sharing", "medium"),
                 6379: ("Redis", "high"), 27017: ("MongoDB", "high"), 9200: ("Elasticsearch", "high"),
                 11211: ("memcached", "medium"), 1883: ("MQTT (IoT messaging)", "low"), 3306: ("MySQL", "medium"),
                 5432: ("Postgres", "medium")}


def check_neighbors(d):
    out = []
    for ip, h in sorted((d.get("neighbors") or {}).items()):
        if not h.get("scanned"):
            continue
        hid = h["host_id"]
        for p in h.get("ports", []):
            if p in NEIGHBOR_RISK:
                name, sev = NEIGHBOR_RISK[p]
                out.append(F("nb:%s:%d" % (ip, p), sev, "%s exposes %s (port %d)" % (h.get("label") or ip, name, p),
                             "%s:port:%d" % (hid, p), ["nb:" + ip],
                             "TCP %s:%d accepted a connection%s" % (ip, p, ("  banner: " + h["banners"][str(p)])
                                                                    if str(p) in h.get("banners", {}) else ""),
                             "A device on your network offers %s. If it's reachable from here, it's reachable from "
                             "anything else that lands on this network." % name,
                             "Check what device %s is; disable the service or restrict it to the hosts that need it." % ip))
        ssh = (h.get("banners") or {}).get("22", "")
        if ssh:
            out.append(F("nb-ssh:%s" % ip, "info", "%s runs %s" % (h.get("label") or ip, ssh.split("\r")[0][:40]),
                         "%s:port:22" % hid, ["nb:" + ip], "banner: " + ssh,
                         "The SSH banner reveals the server software and often its exact version.",
                         "Nothing urgent; keep it patched."))
    return out


# ------------------------------------------------------------------ crew specialists

def check_hygiene(d):
    out = []
    zs = d.get("zombies")
    if zs:
        parents = sorted({z["ppid"] for z in zs})
        out.append(F("zombies", "low", "%d zombie processes" % len(zs), "self:svc:zombies", ["defunct"],
                     "defunct: " + ", ".join("%s(pid %s)" % (z["comm"], z["pid"]) for z in zs[:6]) +
                     "  parents: " + " ".join(parents[:6]),
                     "Dead processes whose parent never collected them. Harmless alone, but a growing pile means "
                     "a buggy parent and can exhaust process slots.",
                     "Restart the parent process (pid %s) - its zombies vanish with it." % parents[0]))
    fu = d.get("failed_units")
    if fu:
        out.append(F("failed-units", "low", "%d systemd services have failed" % len(fu), "self:svc:failed",
                     ["failed_units"], " ".join(fu[:8]),
                     "Something meant to run isn't. If it's a security service (firewall, backup, updates), you're "
                     "less protected than you think.", "`systemctl status <unit>` to see why; fix or disable it."))
    sa = d.get("stopped_auto")
    if sa:
        out.append(F("win-stopped-auto", "low", "%d auto-start services are stopped" % len(sa), "self:svc:autostop",
                     ["stopped_auto"], ", ".join(s["unit"] for s in sa[:8]),
                     "These are set to start automatically but aren't running. If one is something you depend on "
                     "(backup, sync, security), it's down; if you don't recognise it, check what it is first.",
                     "You, as Administrator: `Start-Service <name>`, or set it to Manual if you don't need it: "
                     "`Set-Service <name> -StartupType Manual`. Escapish only reports; you run the fix."))
    multi = (d.get("pkg_multi") or {}).get("linux") or []
    if len(multi) > 3:
        out.append(F("old-kernels", "info", "%d kernels installed" % len(multi), "self:fs:pkgs", ["packages"],
                     " ".join(multi[:8]), "Old kernels pile up in /boot. Only the running one (plus a fallback) matters.",
                     "`sudo apt autoremove --purge`."))
    cts = d.get("containers") or []
    dead = [c["name"] for c in cts if c.get("state") in ("exited", "dead", "created")]
    if len(dead) >= 3:
        out.append(F("dead-containers", "info", "%d stopped containers lying around" % len(dead), "self:ct:sock",
                     ["docker_ps"], ", ".join(dead[:10]),
                     "Stopped containers keep their filesystem, logs and sometimes secrets on disk.",
                     "`docker container prune` once you're sure you don't need them."))
    return out


def check_schedule(d):
    out = []
    for f in d.get("cron_ww") or []:
        out.append(F("cron-ww:" + f, "critical", "Anyone can edit scheduled job %s" % f, "self:sch:crontab",
                     ["cron_dirs"], f + " is world-writable",
                     "Cron runs this as root on a schedule. Anyone who edits it gets root.", "`sudo chmod o-w %s`." % f))
    jobs = (d.get("crontab_sys") or []) + (d.get("crontab_user") or [])
    boot = [j for j in jobs if j.startswith("@reboot")]
    if boot:
        out.append(F("cron-reboot", "low", "%d jobs run at every boot" % len(boot), "self:sch:crontab",
                     ["crontab_sys", "user_crontab"], "\n".join(boot[:5]),
                     "@reboot is a favourite persistence trick. Make sure you recognise every one of these.",
                     "Remove any you didn't add."))
    uj = d.get("crontab_user")
    if uj:
        out.append(F("cron-user", "info", "Your crontab has %d jobs" % len(uj), "self:sch:user", ["user_crontab"],
                     "\n".join(uj[:6]), "These run as you, on schedule. Worth a glance now and then.", "Nothing to do."))
    return out


def _public(ip):
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
        return not (a.is_private or a.is_loopback or a.is_link_local)
    except ValueError:
        return False


def check_logs(d):
    out = []
    a = d.get("auth")
    if a:
        for ip, n in sorted(a["fails"].items(), key=lambda kv: -kv[1])[:5]:
            if n >= 10:
                pub = _public(ip)
                out.append(F("bruteforce:" + ip, "high" if pub else "medium",
                             "%d failed SSH logins from %s%s" % (n, ip, " (internet)" if pub else ""), "self:log:auth",
                             ["auth_log"], "auth.log: %d x 'Failed password' from %s" % (n, ip),
                             "Someone is guessing passwords. With password logins enabled, they only need to be lucky once.",
                             "Disable SSH password auth; consider fail2ban; firewall %s." % ip))
        pw = [x for x in a["accepted"] if x["method"] == "password"]
        if pw:
            out.append(F("pw-logins", "low", "%d recent logins used a password" % len(pw), "self:log:auth", ["auth_log"],
                         ", ".join("%s from %s" % (x["user"], x["ip"]) for x in pw[-5:]),
                         "Passwords can be guessed or phished; keys can't.", "Switch these logins to SSH keys."))
        pub = [x for x in a["accepted"] if _public(x["ip"])]
        if pub:
            out.append(F("public-logins", "medium", "Logins from the internet", "self:log:auth", ["auth_log"],
                         ", ".join("%s from %s (%s)" % (x["user"], x["ip"], x["method"]) for x in pub[-5:]),
                         "This machine accepts logins straight from the internet. Make sure every one of these was you.",
                         "If unexpected: rotate credentials, check ~/.ssh/authorized_keys, restrict SSH."))
    k = d.get("kern")
    if k and k["oom"]:
        out.append(F("oom", "low", "The kernel killed %d processes for memory" % sum(k["oom"].values()), "self:log:kern",
                     ["kern_log"], ", ".join("%s x%d" % kv for kv in sorted(k["oom"].items(), key=lambda kv: -kv[1])[:6]),
                     "When memory runs out, the kernel kills something - maybe something you care about.",
                     "Give the hog a memory limit, or add RAM/swap."))
    if k:
        crashy = [(p, n) for p, n in k["segv"].items() if n >= 5]
        if crashy:
            out.append(F("segv", "low", "%s keeps crashing" % crashy[0][0], "self:log:kern", ["kern_log"],
                         ", ".join("%s x%d" % c for c in crashy[:6]),
                         "Repeated segfaults can mean a bug - or someone poking at it with bad input.",
                         "Update it; check what's feeding it input."))
    return out


def check_updates(d):
    import time as _t
    out = []
    wd = d.get("win_patch_days")
    if wd is not None and wd > 35:
        out.append(F("win-patch-stale", "high" if wd > 90 else "medium", "No Windows updates installed for %d days" % wd,
                     "self:fs:lastupg", ["apt_history"], "newest hotfix: %s" % ((d.get("win_hotfix") or [{}])[0].get("id")),
                     "Microsoft ships security fixes monthly. Missing them leaves known holes open.",
                     "Settings > Windows Update > Check for updates."))
    au = d.get("autoupgrade")
    if au is not None:
        if not au["on"]:
            out.append(F("autoupd-off", "medium", "Security updates don't install automatically", "self:fs:autoupd",
                         ["autoupgrades"], "APT::Periodic::Unattended-Upgrade \"%s\"" %
                         au["cfg"].get("Unattended-Upgrade", "missing"),
                         "Patches only help once installed. Without automatic updates, fixes wait for you to remember.",
                         "`sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades`."))
        else:
            out.append(F("autoupd-on", "info", "Security updates install automatically", "self:fs:autoupd",
                         ["autoupgrades"], "APT::Periodic::Unattended-Upgrade \"%s\"" % au["cfg"].get("Unattended-Upgrade"),
                         "Good: patches land without you lifting a feather.", "Nothing to do."))
    lu = d.get("apt_last_update")
    if lu:
        days = (_t.time() - lu) / 86400
        if days > 7:
            out.append(F("apt-stale", "medium", "Package lists are %d days old" % days, "self:fs:autoupd", ["apt_stamps"],
                         "last refresh %d days ago" % days, "The machine can't install fixes it doesn't know about.",
                         "`sudo apt update`."))
    ud = d.get("apt_upgrade_days")
    if ud is not None and ud > 30:
        out.append(F("upgrade-stale", "high" if ud > 90 else "medium", "No package upgrades for %d days" % ud,
                     "self:fs:lastupg", ["apt_history"], "last upgrade: %s" % d.get("apt_last_upgrade"),
                     "A month without upgrades means a month of published fixes not installed.",
                     "`sudo apt update && sudo apt upgrade`."))
    return out


def check_tls(d):
    out = []
    for key, t in sorted((d.get("tls") or {}).items()):
        if not t.get("tls") or "days_left" not in t:
            continue
        b = t["building"]
        where = t.get("where", key)
        ev = "%s  CN=%s  issuer=%s  expires %s  %s" % (where, t.get("cn") or "-", t.get("issuer") or "-",
                                                       t.get("not_after") or "?", t.get("version") or "")
        dl = t.get("days_left")
        if dl is not None and dl < 0:
            out.append(F("tls-expired:" + key, "high", "Expired certificate on %s" % where, b, ["tls:" + key], ev,
                         "Browsers and clients will reject it - or worse, people learn to click through warnings.",
                         "Renew the certificate (e.g. `certbot renew`) and reload the service."))
        elif dl is not None and dl < 14:
            out.append(F("tls-expiring:" + key, "medium", "Certificate on %s expires in %d days" % (where, dl), b,
                         ["tls:" + key], ev, "Soon this service starts failing for every client.", "Renew it now."))
        if t.get("version") in ("TLSv1", "TLSv1.1"):
            out.append(F("tls-old:" + key, "medium", "%s speaks outdated %s" % (where, t["version"]), b, ["tls:" + key],
                         ev, "TLS 1.0/1.1 have known weaknesses and are retired.", "Require TLS 1.2+ in its config."))
        if t.get("self_signed") and t.get("exposed"):
            out.append(F("tls-selfsigned:" + key, "low", "Self-signed certificate on %s" % where, b, ["tls:" + key], ev,
                         "Clients can't tell this cert from an attacker's, so they're trained to ignore warnings.",
                         "Use a real CA (Let's Encrypt, or your own internal CA trusted by your devices)."))
    return out


# ------------------------------------------------------------------ Windows

def check_windows(d):
    if d.get("platform") != "windows":
        return []
    out = []
    df = d.get("defender", "missing")
    if df is None or (isinstance(df, dict) and not df["rtp"]):
        out.append(F("defender-off", "high", "Defender real-time protection is off", "self:svc:defender", ["defender"],
                     "RealTimeProtectionEnabled = %s" % (df and df.get("rtp")),
                     "Nothing is scanning files as they arrive. (Fine only if another antivirus is running.)",
                     "Windows Security > Virus & threat protection > turn Real-time protection on."))
    elif isinstance(df, dict) and (df.get("sig_age") or 0) > 7:
        out.append(F("defender-stale", "medium", "Antivirus signatures are %s days old" % df["sig_age"], "self:svc:defender",
                     ["defender"], "AntivirusSignatureAge = %s" % df["sig_age"], "Old signatures miss new malware.",
                     "Windows Security > Check for updates."))
    fw = d.get("win_firewall")
    if fw:
        off = [n for n, p in fw.items() if not p["enabled"]]
        if off:
            out.append(F("winfw-off", "high", "Windows Firewall is off for: " + ", ".join(off), "self:net:fw", ["firewall"],
                         ", ".join("%s=%s" % (n, "on" if p["enabled"] else "OFF") for n, p in fw.items()),
                         "With the firewall off, every listening port is open to that network.",
                         "Windows Security > Firewall & network protection > turn it on for each profile."))
    smb = d.get("smb_cfg")
    if smb and smb.get("known") and smb["smb1"]:
        out.append(F("smb1", "high", "SMBv1 is enabled", "self:net:if:" + ((d.get("gateway") or {}).get("dev") or "eth0"),
                     ["smb"], "EnableSMB1Protocol = True", "SMBv1 is the protocol behind WannaCry and NotPetya.",
                     "`Set-SmbServerConfiguration -EnableSMB1Protocol $false` (admin PowerShell)."))
    rdp = d.get("rdp")
    if rdp and rdp["enabled"]:
        if not rdp["nla"]:
            out.append(F("rdp-nla", "high", "Remote Desktop is on without Network Level Authentication", "self:net:rdp",
                         ["rdp"], "fDenyTSConnections=0, UserAuthentication=0",
                         "Attackers reach the Windows login screen (and pre-auth bugs) without credentials.",
                         "System > Remote Desktop > require Network Level Authentication."))
        else:
            out.append(F("rdp-on", "low", "Remote Desktop is enabled", "self:net:rdp", ["rdp"],
                         "RDP on port %s with NLA" % rdp.get("port"), "Fine if you use it; a favourite target if exposed.",
                         "Turn it off if unused; never forward it to the internet."))
    uac = d.get("uac")
    if uac and not uac["on"]:
        out.append(F("uac-off", "high", "User Account Control is disabled", "self:k:harden", ["sysctl"], "EnableLUA = 0",
                     "Every program you run as an admin user silently gets full admin rights.",
                     "Set EnableLUA=1 (Control Panel > User Accounts > UAC settings) and reboot."))
    for u in d.get("users") or []:
        if not u.get("enabled"):
            continue
        if u.get("rid") == 501:
            out.append(F("guest-on", "high", "The Guest account is enabled", "self:u:" + u["name"], ["passwd"],
                         "Guest Enabled=True", "Anyone can log in as Guest.", "`Disable-LocalUser -Name Guest`."))
        if u.get("rid") == 500:
            out.append(F("builtin-admin", "medium", "The built-in Administrator account is enabled", "self:u:" + u["name"],
                         ["passwd"], "RID 500 Enabled=True",
                         "It can't be locked out by failed logins, so it's the classic brute-force target.",
                         "Use a named admin account and disable this one."))
        if not u.get("pw_required"):
            out.append(F("nopw:" + u["name"], "critical", "Account '%s' doesn't require a password" % u["name"],
                         "self:u:" + u["name"], ["passwd"], "PasswordRequired=False, Enabled=True",
                         "This account may have an empty password.", "Set a password or disable the account."))
    admins = (d.get("groups") or {}).get("Administrators") or []
    if admins:
        out.append(F("win-admins", "info", "Administrators: " + ", ".join(admins[:6]), "self:u:" + admins[0], ["passwd"],
                     "Administrators group: " + ", ".join(admins), "These accounts can do anything on this PC.",
                     "Daily work is safer from a standard account."))
    starts = d.get("win_startup") or []
    if starts:
        out.append(F("win-startup", "info", "%d programs start automatically" % len(starts), "self:sch:crontab", ["timers"],
                     "\n".join("%s: %s" % (s["name"], s["cmd"][:60]) for s in starts[:6]),
                     "Startup items are a favourite persistence spot. Recognise all of them?", "Task Manager > Startup apps."))
    return out


# ------------------------------------------------------------------ allies (outside-in)

def check_outside_in(d):
    out = []
    lst = {str(p["port"]): p for p in (d.get("listening") or []) if p.get("proto") == "tcp"}
    for pid, oi in sorted((d.get("outside_in") or {}).items()):
        res = oi.get("results") or {}
        open_ = sorted((int(p) for p, ok in res.items() if ok))
        shut = sorted((int(p) for p, ok in res.items() if not ok and (lst.get(p) or {}).get("exposure") != "local"))
        who = "%s (%s)" % (oi.get("name", "ally"), oi.get("addr", "?"))
        if open_:
            risky = [p for p in open_ if p in DB_PORTS or p in RISKY_PORTS]
            surprise = [p for p in open_ if (lst.get(str(p)) or {}).get("exposure") == "local"]
            sev = "high" if surprise else ("medium" if risky else "low")
            out.append(F("lan-confirmed:" + pid, sev, "%d of your ports are reachable from %s" % (len(open_), oi.get("name", "an ally")),
                         _uplink(d), ["peer:" + pid],
                         "TCP connect from %s succeeded on: %s%s" % (who, " ".join(map(str, open_[:30])),
                         ("\nThese look localhost-only here but answered anyway: " + " ".join(map(str, surprise))) if surprise else ""),
                         "Your ally's crew knocked from another machine on the LAN, and these doors opened. "
                         "That's proof, not a guess: anything else on this network can reach them too." +
                         (" Databases/risky services among them: %s." % " ".join(map(str, risky)) if risky else ""),
                         "Bind services that don't need the LAN to 127.0.0.1, or add a firewall rule allowing only the hosts "
                         "that need them. Your ally re-checks on its next visit."))
        if shut:
            out.append(F("lan-blocked:" + pid, "info", "%d listening ports are blocked from %s" % (len(shut), oi.get("name", "an ally")),
                         _uplink(d), ["peer:" + pid], "TCP connect from %s failed on: %s" % (who, " ".join(map(str, shut[:30]))),
                         "These listen on the network here, but something (a firewall, Docker's iptables) stops them being reached from your ally. Good.",
                         "Nothing to do."))
    return out


# ------------------------------------------------------------------ agentic (learned tests, hypotheses)

def check_learned(d):
    """Learned tests (server/escapish/learned.py) whose rule fired on the last run."""
    from .explorer import topic_of  # H48 item 3: the learned group key is topic + target
    out = []
    res = d.get("learned_results") or {}
    retired = set(d.get("retired_learned") or ())  # H44 item 5: rulebook-retired tests stop producing chests
    for tid, t in sorted((d.get("learned_tests") or {}).items()):
        if tid in retired or t.get("retire_flag") or t.get("merged_into"):  # H44 items 4+5+6
            continue
        r = res.get(tid)
        if not r or not r.get("fired"):
            continue
        what = t.get("recipe") or " ".join(t.get("argv") or [])
        ev = r.get("excerpt") or "/%s/ %s in `%s`" % (t["rule"]["pattern"][:60], "matched" if t["rule"]["when"] == "match"
                                                       else "not found", what[:80])
        # H48 item 3: the same learned topic on the same target is ONE group on the rail.
        grp = "learned-topic:%s:%s" % (topic_of(t), str(what))
        out.append(F("learned:" + tid, t["severity"], t["title"], "self:" + t["district"], ["learned:" + tid],
                     ev, t["explain"] + " (Learned test by %s.)" % t.get("by_name", t.get("by", "the crew")), t["fix"],
                     group=grp))
    return out


def check_hypotheses(d):
    """Agent hypotheses: shown as chests, marked unconfirmed until a learned test confirms them."""
    out = []
    for hid, h in sorted((d.get("hypotheses") or {}).items()):
        if h.get("refuted"):
            continue
        title = h["title"] if h.get("confirmed") else "Hypothesis: " + h["title"]
        out.append(F("hyp:" + hid, h["severity"], title, "self:" + h["district"], ["hyp:" + hid],
                     h.get("evidence") or "-", h["explain"], h["fix"]))
    return out


def check_agent_findings(d):
    """Findings the crew reported with a verbatim quote from a probe's output (explorer._finding)."""
    out = []
    for fid, f in sorted((d.get("agent_findings") or {}).items()):
        if f.get("refuted") or f.get("resolved") or f.get("merged_into"):  # H44 item 6: merged dup stops the chest
            continue
        out.append(F("find:" + fid, f["severity"], f["title"], "self:" + f["district"], ["find:" + fid],
                     f.get("evidence") or "-", f["explain"] + " (Found by the crew; evidence quoted from its probe.)", f["fix"]))
    return out


def check_container_eol(d):
    """Container images whose base OS is past its end-of-life (H24).

    Base OSes come from the image labels (docker image inspect), never from an
    exec into a running container. Images with no readable base are counted in
    one info finding and never flagged - unknown is not EOL.
    """
    from . import research
    imgs = d.get("container_images") or {}
    out = []
    for ref, info in sorted(imgs.items()):
        base, ver = info.get("base") or "", info.get("base_version") or ""
        if not base or not ver:
            continue
        reason = research.base_eol(base, ver, d.get("clock", 0))
        if reason:
            sev = "high" if (base == "ubuntu" and ver in research.UBUNTU_LTS) else "medium"
            out.append(F("ct:eol:" + ref, sev, "Container base OS is end-of-life: " + base + " " + ver,
                         "ct", ["docker_images", "docker_image_inspect"],
                         "docker image inspect %s -> base %s %s" % (ref, base, ver),
                         reason + " - advisories for the base stop landing and no fix is coming.",
                         "Rebuild on a supported base image and redeploy the container."))
    no_base = [r for r, i in imgs.items() if not (i.get("base") and i.get("base_version"))]
    if no_base:
        out.append(F("ct:eol:unknown", "info", "%d container images have no readable base OS" % len(no_base),
                     "ct", ["docker_images", "docker_image_inspect"],
                     "docker image inspect %s" % no_base[0],
                     "No org.opencontainers.image.base.name label and no distro image name - the base is "
                     "counted, but not flagged: unknown is not end-of-life.",
                     "Ask the image builders to label their base (org.opencontainers.image.base.name)."))
    # H45 item 3: base OS is known but OSV cannot map it -> inventoried, never queried.
    no_eco = [(r, i) for r, i in sorted(imgs.items()) if i.get("base") and i.get("eco_missing")]
    if no_eco:
        out.append(F("ct:eol:nosv", "info", "%d container images have a base OS that OSV cannot map" % len(no_eco),
                     "ct", ["docker_images", "docker_image_inspect"],
                     "; ".join("%s: %s" % (r, i.get("eco_missing")) for r, i in no_eco[:3]),
                     "These images are counted, but their packages are never queried: OSV has no ecosystem "
                     "for the base OS, so an empty CVE list here means 'not looked up', not 'clean'.",
                     "Rebuild on a Debian/Alpine/Ubuntu base, or track the base vendor's own advisories."))
    return out


def check_cvex(d):
    """Confirmed CVE exposures (the crew's cve_check judged 'likely'): one chest per package+CVE.
    Stays open while the advisory is in data["vulns"][pkg] (the package is still vulnerable);
    when the package updates, research re-runs, the id leaves, the finding disappears and the
    chest resolves (deps ["packages","research"])."""
    out = []
    for key, e in (d.get("cvex") or {}).items():
        if not isinstance(e, dict) or not key.startswith("cvex:") or key.count(":") < 2:
            continue
        pkg = key.split(":")[1]
        cve = e.get("cve") or ":".join(key.split(":")[2:])
        v = (d.get("vulns") or {}).get(pkg)
        if not (v and v.get("ids") and cve in v["ids"]):
            continue  # advisory no longer applies to the installed version: resolved
        out.append(F(key, e.get("severity") or (v.get("severity") or "medium"),
                     e.get("title") or ("%s on %s" % (cve, pkg)), "self:fs:pkgs", ["packages", "research"],
                     e.get("evidence") or "-",
                     e.get("explain") or "The crew's Referee judged this CVE applies to this machine.",
                     e.get("fix") or "Update %s (e.g. `apt update && apt upgrade %s`)." % (pkg, pkg), cve=cve))
    return out


ALL = [check_ports, check_sshd, check_firewall, check_kernel, check_users, check_files, check_containers, check_vulns,
       check_threats, check_neighbors, check_hygiene, check_schedule, check_logs, check_updates, check_tls,
       check_container_eol,
       check_windows, check_outside_in, check_learned, check_hypotheses, check_agent_findings, check_cvex]


def run_all(data):
    out = []
    for c in ALL:
        out.extend(c(data))
    return out
