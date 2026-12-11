"""Probe recipes: what each agent runs, and how raw output becomes facts.

A recipe = argv list (static, or computed from world data) + a pure parser.
A parser receives the list of jail results and returns an Update:
    {"buildings": [Building-without-position], "data": {key: value},
     "say": "one-line human summary for the feed"}
Buildings carry `id`, `district`, `kind`, `label`, optional `w/h/z`, `detail`.
Layout (layout.py) assigns positions; checks (checks.py) read `data`.
Every parser is pure and unit-tested against captured real output.
"""
import json
import os
import re

from . import research

SELF = "self"


def _bid(*parts):
    return ":".join([SELF] + [re.sub(r"[^A-Za-z0-9_.-]", "_", str(p))[:64] for p in parts])


def _bld(district, kind, label, *idparts, w=1, h=1, z=1, detail=None):
    return {"id": _bid(*idparts), "district": "self:" + district, "kind": kind, "label": label[:40],
            "w": w, "h": h, "z": z, "detail": detail or {}}


def _human_kib(kib):
    v = float(kib)
    for unit in ["K", "M", "G", "T", "P"]:
        if v < 1024:
            return "%.0f%s" % (v, unit) if v >= 10 else "%.1f%s" % (v, unit)
        v /= 1024
    return "%.0fE" % v


# ---------------------------------------------------------------- OS / kernel

def parse_os_release(res, world=None):
    kv = {}
    for line in res[0]["out"].splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            kv[k.strip()] = v.strip().strip('"')
    pretty = kv.get("PRETTY_NAME", kv.get("NAME", "unknown OS"))
    return {"data": {"os": {"pretty": pretty, "id": kv.get("ID", ""), "version_id": kv.get("VERSION_ID", ""),
                            "version": kv.get("VERSION", ""), "codename": kv.get("VERSION_CODENAME", "")}},
            "buildings": [_bld("kernel", "terminal", pretty, "k", "os", detail={"os": pretty})],
            "say": "Identified the OS: %s" % pretty}


def parse_uname(res, world=None):
    parts = res[0]["out"].split()
    rel = parts[1] if len(parts) > 1 else "?"
    arch = parts[2] if len(parts) > 2 else "?"
    return {"data": {"kernel": {"release": rel, "arch": arch}},
            "buildings": [_bld("kernel", "ring_segment", "KERNEL " + rel, "k", "core", w=2,
                               detail={"release": rel, "arch": arch})],
            "say": "Kernel %s on %s" % (rel, arch)}


def parse_meminfo(res, world=None):
    kv = {}
    for line in res[0]["out"].splitlines():
        m = re.match(r"(\w+):\s+(\d+)", line)
        if m:
            kv[m.group(1)] = int(m.group(2))
    total, avail = kv.get("MemTotal", 0), kv.get("MemAvailable", 0)
    used = 0 if total == 0 else round(100 * (total - avail) / total)
    swap = kv.get("SwapTotal", 0)
    return {"data": {"mem": {"total_kib": total, "used_pct": used, "swap_kib": swap}},
            "buildings": [_bld("kernel", "ring_segment", "MEMORY " + _human_kib(total), "k", "mem", w=2,
                               detail={"total": _human_kib(total), "used": "%d%%" % used, "swap": _human_kib(swap)})],
            "say": "Memory: %s, %d%% in use" % (_human_kib(total), used)}


def parse_cpuinfo(res, world=None):
    out = res[0]["out"]
    cores = len(re.findall(r"^processor\s*:", out, re.M))
    m = re.search(r"^model name\s*:\s*(.+)$", out, re.M)
    model = " ".join(m.group(1).split()) if m else "cpu"
    flags = re.search(r"^flags\s*:\s*(.+)$", out, re.M)
    return {"data": {"cpu": {"cores": cores, "model": model,
                             "flags": sorted(set(flags.group(1).split() if flags else [])
                                            & {"nx", "smep", "smap", "pti", "ibrs", "ibpb", "stibp", "md_clear"})}},
            "buildings": [_bld("kernel", "ring_segment", "CPU x%d" % cores, "k", "cpu", w=2,
                               detail={"model": model[:40], "cores": str(cores)})],
            "say": "%d CPU threads: %s" % (cores, model)}


def parse_uptime(res, world=None):
    secs = float(res[0]["out"].split()[0]) if res[0]["out"].strip() else 0.0
    days = secs / 86400
    return {"data": {"uptime_days": round(days, 1)},
            "buildings": [_bld("kernel", "ring_segment", "UPTIME %dd" % days, "k", "uptime", detail={"days": "%.1f" % days})],
            "say": "Up for %.1f days" % days}


def parse_modules(res, world=None):
    mods, oot = [], []
    for line in res[0]["out"].splitlines():
        parts = line.split()
        if not parts:
            continue
        mods.append(parts[0])
        if re.search(r"\((?=[^)]*[OE])[A-Z]+\)", line):
            oot.append(parts[0])
    taint = 0
    if len(res) > 1 and res[1]["out"].strip().isdigit():
        taint = int(res[1]["out"].strip())
    return {"data": {"modules": {"count": len(mods), "out_of_tree": oot, "taint": taint}},
            "buildings": [_bld("kernel", "ring_segment", "MODULES %d" % len(mods), "k", "mods", w=2,
                               detail={"loaded": str(len(mods)), "out-of-tree": str(len(oot)), "taint": str(taint)})],
            "say": "%d kernel modules loaded (%d out-of-tree)" % (len(mods), len(oot))}


SYSCTLS = [
    ("aslr", "/proc/sys/kernel/randomize_va_space"),
    ("kptr_restrict", "/proc/sys/kernel/kptr_restrict"),
    ("dmesg_restrict", "/proc/sys/kernel/dmesg_restrict"),
    ("ptrace_scope", "/proc/sys/kernel/yama/ptrace_scope"),
    ("unpriv_bpf", "/proc/sys/kernel/unprivileged_bpf_disabled"),
    ("ip_forward", "/proc/sys/net/ipv4/ip_forward"),
    ("suid_dumpable", "/proc/sys/fs/suid_dumpable"),
    ("protected_symlinks", "/proc/sys/fs/protected_symlinks"),
]


def parse_sysctls(res, world=None):
    vals = {}
    for (key, _), r in zip(SYSCTLS, res):
        s = r["out"].strip()
        if r["ok"] and re.fullmatch(r"-?\d+", s):
            vals[key] = int(s)
    good = sum(1 for k, v in vals.items() if (k, v) in {("aslr", 2), ("kptr_restrict", 1), ("kptr_restrict", 2),
               ("dmesg_restrict", 1), ("ptrace_scope", 1), ("ptrace_scope", 2), ("ptrace_scope", 3),
               ("unpriv_bpf", 1), ("unpriv_bpf", 2), ("suid_dumpable", 0), ("protected_symlinks", 1)})
    return {"data": {"sysctl": vals},
            "buildings": [_bld("kernel", "ring_segment", "HARDENING %d/%d" % (good, len(vals) - ("ip_forward" in vals)),
                               "k", "harden", w=2, detail={k: str(v) for k, v in vals.items()})],
            "say": "Read %d kernel hardening switches" % len(vals)}


def parse_reboot(res, world=None):
    needed = res[0]["ok"]
    pkgs = res[1]["out"].split() if len(res) > 1 and res[1]["ok"] else []
    return {"data": {"reboot_required": {"needed": needed, "pkgs": pkgs}}, "buildings": [],
            "say": "Reboot pending (%d packages)" % len(pkgs) if needed else "No reboot pending"}


# ---------------------------------------------------------------- users

def parse_passwd(res, world=None):
    users = []
    for line in res[0]["out"].splitlines():
        f = line.split(":")
        if len(f) < 7:
            continue
        users.append({"name": f[0], "uid": int(f[2]) if f[2].isdigit() else -1, "gid": f[3], "home": f[5],
                      "shell": f[6], "pw": f[1]})
    login = [u for u in users if not re.search(r"(nologin|false|sync|halt|shutdown)$", u["shell"])]
    groups = {}
    if len(res) > 1:
        for line in res[1]["out"].splitlines():
            f = line.split(":")
            if len(f) >= 4:
                groups[f[0]] = [m for m in f[3].split(",") if m]
    blds = []
    for u in login:
        role = "root" if u["uid"] == 0 else ("human" if u["uid"] >= 1000 else "system")
        blds.append(_bld("users", "user", u["name"], "u", u["name"],
                         detail={"uid": str(u["uid"]), "shell": u["shell"].rsplit("/", 1)[-1], "role": role,
                                 "groups": ",".join(g for g, m in groups.items() if u["name"] in m)[:40]}))
    return {"data": {"users": users, "groups": groups},
            "buildings": blds,
            "say": "%d accounts, %d can log in" % (len(users), len(login))}


# ---------------------------------------------------------------- filesystem

SKIP_FS = {"tmpfs", "devtmpfs", "efivarfs", "squashfs", "overlay", "proc", "sysfs", "cgroup2", "devpts",
           "fuse.snapfuse", "nsfs", "ramfs", "autofs"}


def parse_df(res, world=None):
    disks, blds = [], []
    for line in res[0]["out"].splitlines()[1:]:
        p = line.split()
        if len(p) < 7 or p[1] in SKIP_FS or p[0] == "none":
            continue
        mnt = " ".join(p[6:])
        if mnt.startswith(("/snap", "/var/lib/docker", "/boot/efi")):
            continue
        pct = int(p[5].rstrip("%")) if p[5].rstrip("%").isdigit() else 0
        disks.append({"dev": p[0], "type": p[1], "size_kib": int(p[2]), "used_pct": pct, "mount": mnt})
        blds.append(_bld("filesystem", "disk", "%s %s" % (mnt, _human_kib(int(p[2]))), "fs", "disk", mnt,
                         w=2, h=2, z=2, detail={"device": p[0][-24:], "type": p[1], "used": "%d%%" % pct}))
    return {"data": {"disks": disks}, "buildings": blds,
            "say": "%d real filesystems mounted" % len(disks)}


LS_RE = re.compile(r"^([dlcbsp-])([rwxsStT-]{9})[.+@]?\s+\d+\s+(\S+)\s+(\S+)\s+[\d,]+\s+\w+\s+\d+\s+[\d:]+\s+(.+)$")


def parse_ls_l(out):
    """`ls -la` -> [{"type","mode","owner","group","name","target"}]."""
    rows = []
    for line in out.splitlines():
        m = LS_RE.match(line)
        if not m:
            continue
        name, target = m.group(5), ""
        if m.group(1) == "l" and " -> " in name:
            name, target = name.split(" -> ", 1)
        if name in (".", ".."):
            continue
        rows.append({"type": m.group(1), "mode": m.group(2), "owner": m.group(3), "group": m.group(4),
                     "name": name, "target": target})
    return rows


TOP_DIRS = ["etc", "home", "var", "opt", "srv", "root", "tmp", "usr", "boot", "mnt"]


def parse_root_ls(res, world=None):
    rows = parse_ls_l(res[0]["out"])
    blds = []
    for r in rows:
        if r["type"] == "d" and r["name"] in TOP_DIRS:
            blds.append(_bld("filesystem", "folder", "/" + r["name"], "fs", "dir", r["name"],
                             detail={"mode": r["mode"], "owner": r["owner"]}))
    return {"data": {"root_dirs": {r["name"]: r for r in rows}}, "buildings": blds,
            "say": "Walked / : %d top-level entries" % len(rows)}


SENSITIVE = ["/etc/shadow", "/etc/gshadow", "/etc/passwd", "/etc/sudoers", "/etc/ssh/sshd_config"]


def parse_sensitive(res, world=None):
    rows = {}
    blds = []
    for r in res:
        for row in parse_ls_l(r["out"]):
            rows[row["name"]] = row
            if row["name"] in ("/etc/shadow", "/etc/sudoers"):
                blds.append(_bld("filesystem", "file", row["name"], "fs", "file", row["name"],
                                 detail={"mode": row["mode"], "owner": "%s:%s" % (row["owner"], row["group"])}))
    return {"data": {"sensitive": rows}, "buildings": blds,
            "say": "Checked permissions on %d sensitive files" % len(rows)}


def parse_etc(res, world=None):
    rows = parse_ls_l(res[0]["out"])
    ww = [r["name"] for r in rows if r["type"] in "-d" and r["mode"][7] == "w" and r["mode"][8] not in "tT"]
    return {"data": {"etc": {"count": len(rows), "world_writable": ww}},
            "buildings": [_bld("filesystem", "rack", "/etc %d files" % len(rows), "fs", "etcrack", w=2, z=2,
                               detail={"entries": str(len(rows)), "world-writable": str(len(ww))})],
            "say": "/etc holds %d entries" % len(rows)}


CRED_FILES = {".netrc": "netrc", ".git-credentials": "git", ".pgpass": "postgres", ".my.cnf": "mysql",
              ".env": "dotenv", ".docker": "docker", ".aws": "aws", ".kube": "kube", ".npmrc": "npm",
              ".pypirc": "pypi", ".vault-token": "vault"}


def parse_home(res, world=None):
    rows = parse_ls_l(res[0]["out"])
    names = {r["name"]: r for r in rows}
    creds = sorted(n for n in names if n in CRED_FILES)
    home_mode = next((ln[1:10] for ln in res[0]["out"].splitlines()
                      if ln[:1] == "d" and ln.rstrip().endswith(" .")), "")
    dot = [n for n in names if n.startswith(".")]
    blds = [_bld("filesystem", "folder", "~ %d dotfiles" % len(dot), "fs", "home",
                 detail={"entries": str(len(rows)), "credential stores": str(len(creds))})]
    for c in creds:
        blds.append(_bld("filesystem", "file", "~/" + c, "fs", "cred", c, detail={"mode": names[c]["mode"]}))
    return {"data": {"home": {"entries": len(rows), "dotfiles": len(dot), "creds": creds,
                              "modes": {n: names[n]["mode"] for n in creds}, "home_mode": home_mode}},
            "buildings": blds, "say": "Home dir: %d dotfiles, %d credential stores" % (len(dot), len(creds))}


def parse_ssh_dir(res, world=None):
    if not res[0]["ok"]:
        return {"data": {"ssh_dir": {"exists": False, "keys": []}}, "buildings": [], "say": "No ~/.ssh"}
    rows = parse_ls_l(res[0]["out"])
    keys = [{"name": r["name"], "mode": r["mode"]} for r in rows
            if r["type"] == "-" and r["name"].startswith("id_") and not r["name"].endswith(".pub")]
    ak = any(r["name"] == "authorized_keys" for r in rows)
    return {"data": {"ssh_dir": {"exists": True, "keys": keys, "authorized_keys": ak}},
            "buildings": [_bld("filesystem", "file", "~/.ssh %d keys" % len(keys), "fs", "sshdir",
                               detail={"private keys": str(len(keys)), "authorized_keys": "yes" if ak else "no"})],
            "say": "~/.ssh: %d private keys" % len(keys)}


def parse_packages(res, world=None):
    pk, multi = {}, {}
    for line in res[0]["out"].splitlines():
        if "\t" in line:
            n, v = line.split("\t", 1)
            if n and v:
                multi.setdefault(n, [])
                if v not in multi[n]:
                    multi[n].append(v)
                pk[n] = v
    # Several kernels are usually installed; only the RUNNING one matters.
    rel = ((world or {}).get("kernel") or {}).get("release", "")
    base = re.sub(r"-[a-z][a-z0-9-]*$", "", rel)  # 7.0.0-43-generic -> 7.0.0-43
    for n in ("linux", "linux-signed", "linux-hwe"):
        for v in multi.get(n, []):
            if base and v.startswith(base + "."):
                pk[n] = v
    return {"data": {"packages": pk, "pkg_multi": {n: v for n, v in multi.items() if len(v) > 1}},
            "buildings": [_bld("filesystem", "rack", "PACKAGES %d" % len(pk), "fs", "pkgs", w=2, z=3,
                               detail={"source packages": str(len(pk))})],
            "say": "Inventoried %d source packages" % len(pk)}


# ---------------------------------------------------------------- network

VIRT_IF = re.compile(r"^(lo|docker\d*|br-|veth|virbr|vnet|cni|flannel|cali|tun|tap|wg|tailscale|zt)")


def parse_addr(res, world=None):
    try:
        ifs = json.loads(res[0]["out"] or "[]")
    except ValueError:
        ifs = []
    phys, virt = [], []
    for i in ifs:
        addrs = [a["local"] + "/" + str(a["prefixlen"]) for a in i.get("addr_info", []) if a.get("family") == "inet"]
        rec = {"name": i.get("ifname", "?"), "addrs": addrs, "up": "UP" in i.get("flags", [])}
        (virt if VIRT_IF.match(rec["name"]) else phys).append(rec)
    blds = [_bld("network", "switch", "%s %s" % (r["name"], (r["addrs"] or ["-"])[0].split("/")[0]), "net", "if", r["name"],
                 w=2, detail={"addrs": " ".join(r["addrs"])[:40], "state": "up" if r["up"] else "down"}) for r in phys]
    if virt:
        blds.append(_bld("network", "rack", "VIRTUAL IFACES %d" % len(virt), "net", "virt", w=2, z=2,
                         detail={"bridges": str(sum(1 for v in virt if v["name"].startswith(("br-", "docker"))))}))
    return {"data": {"ifaces": phys, "virt_ifaces": virt}, "buildings": blds,
            "say": "%d physical interfaces, %d virtual" % (len(phys), len(virt))}


def parse_routes(res, world=None):
    try:
        routes = json.loads(res[0]["out"] or "[]")
    except ValueError:
        routes = []
    gw = next((r for r in routes if r.get("dst") == "default"), None)
    lans = [r["dst"] for r in routes if "/" in r.get("dst", "") and not VIRT_IF.match(r.get("dev", ""))]
    blds = []
    if gw:
        blds.append(_bld("network", "gateway", "GATEWAY " + gw.get("gateway", "?"), "net", "gw", z=3,
                         detail={"via": gw.get("dev", "?")}))
    return {"data": {"gateway": gw and {"ip": gw.get("gateway"), "dev": gw.get("dev")}, "lans": lans,
                     "routes": len(routes)},
            "buildings": blds, "say": "Default route via %s; LANs %s" % (gw and gw.get("gateway"), ", ".join(lans) or "-")}


def _split_hostport(s):
    if s.startswith("["):
        h, _, p = s[1:].rpartition("]:")
        return h, p
    h, _, p = s.rpartition(":")
    return h, p


def parse_listen(res, world=None):
    ports = {}
    for proto, r in zip(["tcp", "udp"], res):
        for line in r["out"].splitlines():
            f = line.split()
            if len(f) < 5:
                continue
            host, port = _split_hostport(f[3])
            if not port.isdigit():
                continue
            proc = ""
            m = re.search(r'users:\(\("([^"]+)"', line)
            if m:
                proc = m.group(1)
            host = host.split("%")[0]
            key = "%s/%s" % (proto, port)
            p = ports.setdefault(key, {"proto": proto, "port": int(port), "binds": [], "proc": proc})
            if host not in p["binds"]:
                p["binds"].append(host)
            p["proc"] = p["proc"] or proc
    blds = []
    local = []
    for key, p in sorted(ports.items(), key=lambda kv: kv[1]["port"]):
        exposed = any(b in ("0.0.0.0", "*", "::", "") for b in p["binds"])
        local_only = all(b.startswith("127.") or b == "::1" for b in p["binds"])
        p["exposure"] = "any" if exposed else ("local" if local_only else "specific")
        if local_only:
            local.append(str(p["port"]))
            continue
        name = p["proc"] or WELL_KNOWN.get(p["port"], "")
        blds.append(_bld("network", "port", ("%s :%d" % (name, p["port"])).strip(), "net", "port", p["proto"], p["port"],
                         z=2, detail={"proto": p["proto"], "bind": " ".join(p["binds"])[:40], "exposure": p["exposure"]}))
    if local:
        blds.append(_bld("network", "rack", "LOCAL-ONLY PORTS %d" % len(local), "net", "localports", w=2,
                         detail={"ports": " ".join(local)[:40]}))
    return {"data": {"listening": list(ports.values())}, "buildings": blds,
            "say": "%d listening sockets (%d reachable from outside)" %
                   (len(ports), sum(1 for p in ports.values() if p["exposure"] != "local"))}


WELL_KNOWN = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 111: "rpcbind", 139: "netbios",
              443: "https", 445: "smb", 631: "cups", 1883: "mqtt", 2375: "docker-api", 2376: "docker-tls",
              3306: "mysql", 3389: "rdp", 5000: "upnp/dev", 5353: "mdns", 5432: "postgres", 5900: "vnc", 6379: "redis",
              8080: "http-alt", 8443: "https-alt", 9090: "prometheus", 9100: "node-exporter", 9200: "elasticsearch",
              11211: "memcached", 27017: "mongodb"}


def parse_established(res, world=None):
    peers = {}
    for line in res[0]["out"].splitlines():
        f = line.split()
        if len(f) < 5:
            continue
        host, port = _split_hostport(f[4])
        host = host.replace("::ffff:", "")
        if host.startswith("127.") or host in ("::1", ""):
            continue
        peers.setdefault(host, set()).add(port)
    return {"data": {"peers": {h: sorted(p) for h, p in peers.items()}}, "buildings": [],
            "say": "%d remote peers with live connections" % len(peers)}


def parse_arp(res, world=None):
    neigh = []
    for line in res[0]["out"].splitlines()[1:]:
        f = line.split()
        if len(f) >= 6 and f[3] != "00:00:00:00:00:00" and f[2] != "0x0":
            neigh.append({"ip": f[0], "mac": f[3], "dev": f[5]})
    lan = [n for n in neigh if not VIRT_IF.match(n["dev"])]
    return {"data": {"arp": neigh, "lan_neighbors": lan}, "buildings": [],
            "say": "ARP table: %d LAN neighbors (+%d container peers)" % (len(lan), len(neigh) - len(lan))}


def parse_sshd(res, world=None):
    cfg = {}
    files = 0
    for r in res:
        if not r["ok"]:
            continue
        files += 1
        for line in r["out"].splitlines():
            line = line.split("#", 1)[0].strip()
            if not line or line.lower().startswith("match "):
                continue
            parts = line.split(None, 1)
            if len(parts) == 2 and parts[0].lower() not in cfg:  # sshd: first value wins
                cfg[parts[0].lower()] = parts[1].strip()
    return {"data": {"sshd": {"present": files > 0, "cfg": cfg}}, "buildings": [],
            "say": "Read sshd config (%d files)" % files if files else "No sshd config"}


# ---------------------------------------------------------------- services / containers

def parse_services(res, world=None):
    svcs = []
    for line in res[0]["out"].splitlines():
        f = line.split(None, 4)
        if f and f[0].endswith(".service"):
            svcs.append({"unit": f[0][:-8], "desc": f[4] if len(f) > 4 else ""})
    notable = [s for s in svcs if s["unit"] in NOTABLE_SVC or any(k in s["unit"] for k in NOTABLE_PARTS)]
    blds = [_bld("services", "tower", s["unit"], "svc", s["unit"], z=2 + (s["unit"] in ("docker", "sshd", "ssh")),
                 detail={"what": s["desc"][:40]}) for s in notable[:14]]
    rest = len(svcs) - len(blds)
    if rest > 0:
        blds.append(_bld("services", "rack", "+%d SERVICES" % rest, "svc", "rest", w=2, z=2,
                         detail={"running": str(len(svcs))}))
    return {"data": {"services": svcs}, "buildings": blds, "say": "%d services running" % len(svcs)}


NOTABLE_SVC = {"ssh", "sshd", "docker", "containerd", "cron", "nginx", "apache2", "httpd", "postgresql", "mysql",
               "mariadb", "redis-server", "redis", "smbd", "nmbd", "cups", "avahi-daemon", "rpcbind", "nfs-server",
               "ufw", "fail2ban", "unattended-upgrades", "tailscaled", "snapd", "libvirtd", "ollama", "systemd-resolved"}
NOTABLE_PARTS = ["postgres", "mongo", "elastic", "jenkins", "grafana", "prometheus", "vnc", "rdp", "minio"]


def parse_processes(res, world=None):
    procs = []
    for line in res[0]["out"].splitlines():
        f = line.split(None, 2)
        if len(f) >= 3 and f[1].isdigit():
            procs.append({"user": f[0], "pid": int(f[1]), "comm": f[2].strip()})
    by_user = {}
    for p in procs:
        by_user[p["user"]] = by_user.get(p["user"], 0) + 1
    comms = {}
    for p in procs:
        comms[p["comm"]] = comms.get(p["comm"], 0) + 1
    top = sorted(comms.items(), key=lambda kv: -kv[1])[:4]
    blds = [_bld("services", "process", "%s x%d" % (c, n), "svc", "proc", c, detail={"instances": str(n)})
            for c, n in top]
    return {"data": {"procs": {"count": len(procs), "by_user": by_user, "comms": comms}}, "buildings": blds,
            "say": "%d processes (%d as root)" % (len(procs), by_user.get("root", 0))}


def parse_docker_sock(res, world=None):
    rows = parse_ls_l(res[0]["out"]) if res[0]["ok"] else []
    sock = rows[0] if rows else None
    blds = []
    if sock:
        blds.append(_bld("containers", "tower", "docker.sock", "ct", "sock", z=3,
                         detail={"mode": sock["mode"], "group": sock["group"]}))
    return {"data": {"docker_sock": sock}, "buildings": blds,
            "say": "Docker socket present (%s:%s)" % (sock["owner"], sock["group"]) if sock else "No Docker socket"}


def parse_docker_ps(res, world=None):
    cts = []
    for line in res[0]["out"].splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            d = json.loads(line)
        except ValueError:
            continue
        cts.append({"id": d.get("ID", "")[:12], "name": d.get("Names", "?").split(",")[0], "image": d.get("Image", "?"),
                    "state": d.get("State", ""), "status": d.get("Status", ""), "ports": d.get("Ports", ""),
                    "networks": d.get("Networks", "")})
    blds = [_bld("containers", "container", c["name"], "ct", c["name"], w=2,
                 detail={"image": c["image"][:40], "state": c["state"], "ports": c["ports"][:40] or "-"})
            for c in cts]
    running = sum(1 for c in cts if c["state"] == "running")
    return {"data": {"containers": cts}, "buildings": blds,
            "say": "%d containers (%d running)" % (len(cts), running) if res[0]["ok"] else
                   "Docker refused the listing (%s)" % (res[0]["error"] or res[0]["out"][:60].strip())}


def parse_docker_network(res, world=None):
    """H49 item 3: `docker network ls --format {{json .}}` json lines ->
    data["docker_networks"] {name: {id, driver, scope}} + one switch building
    per network and a rack overview. Read-only network enumeration; the
    containers' IPs/ports come from `docker inspect` (NetworkSettings), not
    from this listing - the jail allows neither `docker network inspect`."""
    nets = {}
    if res[0]["ok"]:
        for line in res[0]["out"].splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                d = json.loads(line)
            except ValueError:
                continue
            nets[d.get("Name", "?")] = {"id": (d.get("ID") or "")[:12],
                                        "driver": d.get("Driver", "") or "",
                                        "scope": d.get("Scope", "") or ""}
    blds = [_bld("containers", "switch", n, "ct", "net", n,
                 detail={"driver": v["driver"] or "-", "scope": v["scope"] or "-"})
            for n, v in sorted(nets.items())]
    if nets:
        drivers = ", ".join(sorted({v["driver"] for v in nets.values() if v["driver"]})) or "-"
        blds.append(_bld("containers", "rack", "NETWORKS %d" % len(nets), "ct", "nets",
                         detail={"drivers": drivers}))
    say = ("%d docker networks; containers sharing a bridge reach each other" % len(nets)) if res[0]["ok"] \
        else "Docker refused the network listing (%s)" % ((res[0]["error"] or res[0]["out"][:60]).strip() or "n/a")
    return {"data": {"docker_networks": nets}, "buildings": blds, "say": say}


def parse_docker_inspect(res, world=None):
    out = {}
    container_ips = {}
    for r in res:
        try:
            arr = json.loads(r["out"] or "[]")
        except ValueError:
            continue
        for d in arr:
            name = d.get("Name", "?").lstrip("/")
            hc = d.get("HostConfig", {}) or {}
            mounts = [m.get("Source", "") for m in d.get("Mounts", []) or []]
            # H49 item 3: NetworkSettings -> this container's IP per network + published ports
            ns = d.get("NetworkSettings") or {}
            nets = {}
            for netname, cfg in (ns.get("Networks") or {}).items():
                cfg = cfg or {}
                ip = str(cfg.get("IPAddress", "") or "")
                if ip and ip != "0.0.0.0":  # skip a disconnected network slot
                    nets[netname] = {"ip": ip, "gw": str(cfg.get("Gateway", "") or ""),
                                     "prefix": cfg.get("IPPrefixLen", "")}
            ports = []
            for pk in (ns.get("Ports") or {}):
                num = str(pk).split("/")[0]
                if num.isdigit():
                    ports.append(int(num))
            out[name] = {"privileged": bool(hc.get("Privileged")), "net": hc.get("NetworkMode", ""),
                         "pid": hc.get("PidMode", ""), "cap_add": hc.get("CapAdd") or [],
                         "sock": any(m.endswith("docker.sock") for m in mounts),
                         "host_root": any(m == "/" for m in mounts), "user": (d.get("Config") or {}).get("User", ""),
                         "restart": (hc.get("RestartPolicy") or {}).get("Name", ""),
                         "nets": nets, "ports": ports}
            # H49 item 3: flat container-IP -> {container, network, ports, gateway}
            # built here while nets/ports are still concrete. Only IPs Docker
            # reports are ever touched; the bridge range is not swept.
            for netname, nc in nets.items():
                container_ips[nc["ip"]] = {"container": name, "network": netname,
                                           "ports": list(ports), "gateway": nc.get("gw") or ""}
    return {"data": {"container_cfg": out, "container_ips": container_ips}, "buildings": [],
            "say": "Inspected %d containers' privileges, mounts and network IPs" % len(out)}


# ---------------------------------------------------------------- containers: images

def _normalize_base_version(distro, ver):
    """'bookworm-slim' -> '12', '3.18.3' -> '3.18', '20.04' -> '20.04'; '' if unresolvable."""
    v = str(ver or "").strip().lower()
    if not v or v in ("latest", "stable", "current", "edge"):
        return ""
    if distro == "debian":
        v = v.split("-")[0]
        return research.DEBIAN_CODENAMES.get(v, v if re.fullmatch(r"\d+", v) else "")
    if distro == "alpine":
        m = re.match(r"(\d+)\.(\d+)", v)
        return "%s.%s" % (m.group(1), m.group(2)) if m else ""
    if distro == "ubuntu":
        m = re.fullmatch(r"\d{2}\.\d{2}", v)
        return v if m else ""
    return ""


IMG_BLD_CAP = 16  # brief item 4: images become buildings in the containers district; the rack counts the rest


def _image_blds(imgs):
    """One building per image, deterministic: sorted by ref, capped at IMG_BLD_CAP.

    The detail carries the base OS and, when the inspect recipe found one, the
    end-of-life reason -- that flag is what makes an EOL image visible on the map.
    """
    out = []
    for ref in sorted(imgs)[:IMG_BLD_CAP]:
        i = imgs[ref]
        base = i.get("base") or ""
        if base and i.get("base_version"):
            base += ":" + i["base_version"]
        out.append(_bld("containers", "container", ref[:40], "ct", "img", ref,
                        detail={"tag": i.get("tag") or "",
                                "running": "yes" if i.get("running") else "no",
                                "base": base, "eol": i.get("eol") or ""}))
    return out


def parse_docker_images(res, world=None):
    """`docker image ls` json lines -> data["container_images"] {ref: {tag, digest, ...}}."""
    imgs = {}
    prev = (world or {}).get("container_images") or {}
    if res[0]["ok"]:
        for line in res[0]["out"].splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                d = json.loads(line)
            except ValueError:
                continue
            tags = [t for t in (d.get("RepoTags") or []) if not t.startswith("<")]
            ref = tags[0] if tags else (d.get("ID") or "")
            if not ref:
                continue
            last = ref.split("/")[-1]
            old = prev.get(ref) or {}
            imgs[ref] = {"ref": ref,
                         "tag": last.rsplit(":", 1)[1] if ":" in last else "",
                         "digest": d.get("ID") or "",
                         "repo_digest": (d.get("RepoDigests") or [""])[0],
                         "base": old.get("base", ""), "base_version": old.get("base_version", ""),
                         "eco": old.get("eco", ""), "eol": old.get("eol", "")}
    running = {c.get("image") for c in (world or {}).get("containers") or [] if c.get("image")}
    for info in imgs.values():
        info["running"] = info["ref"] in running
    n_run = sum(1 for i in imgs.values() if i["running"])
    say = ("Inventoried %d images (%d in running containers)" % (len(imgs), n_run)) if res[0]["ok"] \
        else "Docker refused the image listing (%s)" % ((res[0]["error"] or res[0]["out"][:60]).strip() or "n/a")
    blds = []
    if res[0]["ok"]:
        blds = _image_blds(imgs)
        blds.append(_bld("containers", "rack", "IMAGES %d" % len(imgs), "ct", "imgs", w=2,
                         detail={"running": str(n_run), "built": str(min(len(imgs), IMG_BLD_CAP))}))
    return {"data": {"container_images": imgs}, "buildings": blds, "say": say}


def parse_image_inspect(res, world=None):
    """`docker image inspect` per image -> base OS from labels/config. No exec into containers.

    Base OS comes from the org.opencontainers.image.base.name label; for images
    that ARE a distro (debian/alpine/ubuntu) the image tag is the version.
    Images whose config says nothing keep base "" (counted, never flagged EOL). A
    base past its support window carries info["eol"] with the reason from
    research.base_eol.
    """
    world = world or {}
    imgs = dict(world.get("container_images") or {})
    scanned_at = (world.get("research") or {}).get("batched_at", 0)
    updated = 0
    for r in res:
        if not r["ok"]:
            continue
        try:
            arr = json.loads(r["out"] or "[]")
        except ValueError:
            continue
        for d in arr:
            digest = d.get("Id") or ""
            tags = [t for t in (d.get("RepoTags") or []) if not t.startswith("<")]
            ref = tags[0] if tags else next(
                (k for k, i in imgs.items() if digest and i.get("digest") == digest), "")
            if not ref:
                continue
            info = imgs.get(ref)
            if info is None:
                last = ref.split("/")[-1]
                info = imgs[ref] = {"ref": ref,
                                     "tag": last.rsplit(":", 1)[1] if ":" in last else "",
                                     "digest": digest, "base": "", "base_version": "", "eco": ""}
            labels = (d.get("Config") or {}).get("Labels") or {}
            base = labels.get("org.opencontainers.image.base.name") or ""
            distro, ver = "", ""
            if ":" in base:
                distro = base.split(":", 1)[0].split("/")[-1]
                ver = base.split(":", 1)[1]
            elif base:
                distro = base.split("/")[-1]
            if not distro:
                repo = ref.split("@")[0].split("/")[-1]
                if ":" in repo:
                    repo = repo.rsplit(":", 1)[0]
                if repo in ("debian", "alpine", "ubuntu"):
                    distro, ver = repo, info.get("tag") or ""
            if distro:
                ver = _normalize_base_version(distro, ver)
                info["base"], info["base_version"] = distro.lower(), ver
                info["eco"] = research.image_ecosystem(distro, ver)
                info["eol"] = research.base_eol(distro, ver, scanned_at)
                # H45 item 3: base is known but OSV has no ecosystem for it -> the image
                # is inventoried, yet its packages can never be queried.
                info["eco_missing"] = ("" if info["eco"] else
                                       "base %s %s has no OSV ecosystem mapping" % (info["base"], ver))
                updated += 1
            else:
                info["eco_missing"] = ("no base label and not a distro-named image - the base OS "
                                       "cannot be read without exec into the container")
    for info in imgs.values():
        info["scanned_at"] = scanned_at
    return {"data": {"container_images": imgs}, "buildings": _image_blds(imgs),
            "say": "Read the base OS of %d images from labels (no exec into containers)" % updated}


# ---------------------------------------------------------------- packages: PyPI + snap

PYPI_ROOT = "/usr/lib/python3/dist-packages"


def _pypi_argvs(world):
    argvs = [["ls", "-la", PYPI_ROOT]]
    for d in (world or {}).get("_pypi_distinfos", [])[:500]:
        argvs.append(["cat", "%s/%s/METADATA" % (PYPI_ROOT, d)])
    return argvs


# H45 item 4: Go binaries carry their module versions in buildinfo. Two-stage
# like pypi: check the toolchain + discover ~/go/bin, then `go version -m`
# each binary found on the previous pass.
GO_BINS_DIR = "~/go/bin"


def _go_argvs(world):
    argvs = [["go", "version"], ["ls", "-la", GO_BINS_DIR]]
    for b in (world or {}).get("_go_bins", [])[:20]:
        argvs.append(["go", "version", "-m", b])
    return argvs


def parse_pypi(res, world=None):
    """`ls` of dist-info dirs + `cat` of each METADATA -> data["pypi"] {name: version}.

    Two-stage like the sshd drop-ins: the first pass discovers the dirs, the
    next pass cats their METADATA.
    """
    rows = parse_ls_l(res[0]["out"]) if res[0]["ok"] else []
    dirs = [r["name"] for r in rows if r["type"] == "d" and r["name"].endswith(".dist-info")]
    pk = {}
    for r in res[1:]:
        if not r["ok"]:
            continue
        name = ver = ""
        for line in (r["out"] or "").splitlines()[:6]:
            if line.startswith("Name: "):
                name = line[6:].strip()
            elif line.startswith("Version: "):
                ver = line[8:].strip()
        if name and ver:
            pk[name] = ver
    blds = [_bld("filesystem", "rack", "PYPI %d" % len(pk), "fs", "pypi", w=2,
                 detail={"dist-info dirs": str(len(dirs))})] if dirs else []
    say = "Found %d Python dist-info dirs" % len(dirs) if not res[1:] \
        else "Inventoried %d system Python packages" % len(pk)
    return {"data": {"pypi": pk, "_pypi_distinfos": dirs[:500]}, "buildings": blds, "say": say}


# ------------------------------------------------- H45 item 4: npm / Go / Cargo
def parse_npm(res, world=None):
    """`npm ls -g --json` -> data["npm"] {name: version}. No npm -> honest skip."""
    if not res or not res[0]["ok"]:
        return {"data": {"npm": {}},
                "say": "No npm here; skipped the global JavaScript inventory"}
    pk = {}
    try:
        doc = json.loads(res[0]["out"] or "{}")
    except ValueError:
        doc = {}
    for name, info in (doc.get("dependencies") or {}).items():
        ver = (info or {}).get("version") or ""
        if name and ver:
            pk[name] = ver
    return {"data": {"npm": pk},
            "say": "Inventoried %d global npm packages" % len(pk)}


def parse_cargo(res, world=None):
    """`cat ~/.cargo/.crates2.json` -> data["cargo"] {name: version}."""
    if not res or not res[0]["ok"]:
        return {"data": {"cargo": {}},
                "say": "No cargo registry here; skipped the Rust inventory"}
    pk = {}
    try:
        doc = json.loads(res[0]["out"] or "{}")
    except ValueError:
        doc = {}
    for name, info in (doc.get("installs") or {}).items():
        ver = (info or {}).get("version") or ""
        if name and ver:
            pk[name] = ver
    return {"data": {"cargo": pk},
            "say": "Inventoried %d cargo-installed Rust crates" % len(pk)}


def parse_go(res, world=None):
    """`go version -m` buildinfo -> data["go"] {module: version}.

    res[0] is the toolchain check: without go installed the whole source is
    skipped, per the brief. res[1] discovers ~/go/bin; res[2:] read buildinfo.
    """
    if not res or not res[0]["ok"]:
        return {"data": {"go": {}},
                "say": "No go toolchain here; skipped the Go buildinfo inventory"}
    bins = [r["name"] for r in (parse_ls_l(res[1]["out"]) if res[1]["ok"] else [])
            if r["type"] in ("-", "l")]
    mods = {}
    for r in res[2:]:
        if not r["ok"]:
            continue
        for line in (r["out"] or "").splitlines():
            fields = [p.strip() for p in line.split("\t") if p.strip()]
            if len(fields) >= 3 and fields[0] in ("mod", "dep"):
                name, ver = fields[1], fields[2]
                if name and ver.startswith("v") and len(mods) < 200:
                    mods[name] = ver
    say = ("Found %d Go binaries in %s; buildinfo on the next pass" % (len(bins), GO_BINS_DIR)
           if len(res) <= 2 else "Inventoried %d Go modules from buildinfo" % len(mods))
    return {"data": {"go": mods, "_go_bins": ["%s/%s" % (GO_BINS_DIR, b) for b in bins[:20]]},
            "say": say}


def _snap_say(r0):
    """H37 item 3: 'snapd not installed' and 'snapd answered with an error' are
    DIFFERENT answers. The jail's error field is set when snap could not be
    started at all (rc 127 / timeout); anything else is snap's own words.
    """
    reason = (r0.get("error") or "").strip() or next(
        (l.strip() for l in (r0.get("out") or "").splitlines() if l.strip()), "")
    low = reason.lower()
    if r0.get("rc") == 127 or "no such file" in low or "not found" in low:
        return "No snapd here (not installed)"
    return "snap list failed: %s" % (reason or "rc %s" % r0.get("rc"))


def parse_snap(res, world=None):
    """`snap list` table -> data["snap"] {name: version}."""
    snaps = {}
    if res[0]["ok"]:
        for line in (res[0]["out"] or "").splitlines()[1:]:
            f = line.split()
            if len(f) >= 3 and f[1] and not f[1].startswith("-"):
                snaps[f[0]] = f[1]
    blds = [_bld("filesystem", "rack", "SNAPS %d" % len(snaps), "fs", "snaps",
                 detail={"names": " ".join(sorted(snaps))[:40]})] if res[0]["ok"] else []
    return {"data": {"snap": snaps}, "buildings": blds,
            "say": ("%d snap packages" % len(snaps)) if res[0]["ok"] else _snap_say(res[0])}


# ---------------------------------------------------------------- the catalog

def _docker_inspect_argvs(world):
    cts = world.get("containers") or []
    return [["docker", "inspect", c["name"]] for c in cts if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,127}", c["name"])][:24]


def _image_inspect_argvs(world):
    argvs, seen = [], set()
    for ref, info in ((world or {}).get("container_images") or {}).items():
        if not info.get("running") or ref in seen:
            continue
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]*(/[A-Za-z0-9][A-Za-z0-9_.-]*)*(:[A-Za-z0-9][A-Za-z0-9_.-]*)?(@sha256:[A-Fa-f0-9]{12,64})?", ref):
            seen.add(ref)
            argvs.append(["docker", "image", "inspect", ref])
        if len(argvs) >= 24:
            break
    return argvs


def _sshd_argvs(world):
    return [["cat", "/etc/ssh/sshd_config"]] + [["cat", p] for p in world.get("_sshd_dropins", [])]


R = lambda **kw: kw  # noqa: E731 - readability of the table below

RECIPES = [
    # ---- OS agent: kernel + users
    R(id="os_release", role="os", district="kernel", argv=[["cat", "/etc/os-release"]], parse=parse_os_release,
      why="Who am I running on? The OS identity anchors every CVE lookup.", every=6 * 3600),
    R(id="uname", role="os", district="kernel", argv=[["uname", "-srm"]], parse=parse_uname,
      why="The running kernel release tells me which kernel bugs apply.", every=3600),
    R(id="meminfo", role="os", district="kernel", argv=[["cat", "/proc/meminfo"]], parse=parse_meminfo,
      why="Sizing memory: pressure here explains slowdowns and OOM kills.", every=900),
    R(id="cpuinfo", role="os", district="kernel", argv=[["cat", "/proc/cpuinfo"]], parse=parse_cpuinfo,
      why="CPU model and mitigation flags.", every=6 * 3600),
    R(id="uptime", role="os", district="kernel", argv=[["cat", "/proc/uptime"]], parse=parse_uptime,
      why="Long uptime means kernel patches may be installed but not running.", every=1800),
    R(id="modules", role="os", district="kernel",
      argv=[["cat", "/proc/modules"], ["cat", "/proc/sys/kernel/tainted"]], parse=parse_modules,
      why="Loaded modules run with full kernel power; out-of-tree ones deserve a look.", every=3600),
    R(id="sysctl", role="os", district="kernel", argv=[["cat", p] for _, p in SYSCTLS], parse=parse_sysctls,
      why="Kernel hardening switches: ASLR, pointer hiding, ptrace limits.", every=3600),
    R(id="reboot", role="os", district="kernel",
      argv=[["ls", "/var/run/reboot-required"], ["cat", "/var/run/reboot-required.pkgs"]], parse=parse_reboot,
      why="Are patched packages waiting for a reboot to take effect?", every=1800),
    R(id="passwd", role="os", district="users", argv=[["cat", "/etc/passwd"], ["cat", "/etc/group"]],
      parse=parse_passwd, why="Who can log in, and who holds admin-equivalent groups?", every=1800),
    # ---- FS agent
    R(id="df", role="fs", district="filesystem", argv=[["df", "-PT"]], parse=parse_df,
      why="Which disks exist and how full are they?", every=900),
    R(id="root_ls", role="fs", district="filesystem", argv=[["ls", "-la", "/"]], parse=parse_root_ls,
      why="Walking the top of the tree.", every=3600),
    R(id="sensitive", role="fs", district="filesystem", argv=[["ls", "-la", p] for p in SENSITIVE],
      parse=parse_sensitive, why="Permissions on the files attackers want most.", every=1800),
    R(id="etc", role="fs", district="filesystem", argv=[["ls", "-la", "/etc"]], parse=parse_etc,
      why="Config lives in /etc; anything world-writable there is a backdoor.", every=3600),
    R(id="home", role="fs", district="filesystem", argv=[["ls", "-la", "~"]], parse=parse_home,
      why="Home directories collect credentials in plain files.", every=1800),
    R(id="ssh_dir", role="fs", district="filesystem", argv=[["ls", "-la", "~/.ssh"]], parse=parse_ssh_dir,
      why="Private keys: are they locked down?", every=1800),
    R(id="packages", role="fs", district="filesystem",
      argv=[["dpkg-query", "-W", "-f=${source:Package}\\t${source:Version}\\n"]], parse=parse_packages,
      why="The package inventory is what gets matched against published CVEs.", every=3600),
    R(id="pypi", role="fs", district="filesystem", argv=_pypi_argvs, parse=parse_pypi,
      why="System Python packages are a CVE source the dpkg list misses.", every=6 * 3600),
    R(id="snap", role="fs", district="filesystem", argv=[["snap", "list"]], parse=parse_snap,
      why="Snaps bypass the distro package manager and age on their own track.", every=6 * 3600),
    R(id="npm", role="fs", district="filesystem", argv=[["npm", "ls", "-g", "--depth=0", "--json"]],
      parse=parse_npm, why="Global npm packages are a CVE source dpkg and pip both miss.",
      every=6 * 3600),
    R(id="cargo", role="fs", district="filesystem", argv=[["cat", "~/.cargo/.crates2.json"]],
      parse=parse_cargo, why="Cargo-installed Rust binaries live outside the distro package manager.",
      every=6 * 3600),
    R(id="go", role="fs", district="filesystem", argv=_go_argvs, parse=parse_go,
      why="Go binaries carry their module versions in buildinfo; dpkg cannot see them.",
      every=6 * 3600),
    # ---- NET agent
    R(id="addr", role="net", district="network", argv=[["ip", "-j", "addr", "show"]], parse=parse_addr,
      why="Which networks am I plugged into?", every=1800),
    R(id="routes", role="net", district="network", argv=[["ip", "-j", "route", "show"]], parse=parse_routes,
      why="Routes show the gateway and the LANs I can reach.", every=1800),
    R(id="listen", role="net", district="network", argv=[["ss", "-tlnpH"], ["ss", "-ulnpH"]], parse=parse_listen,
      why="Every listening socket is a door. Which ones face the network?", every=600),
    R(id="established", role="net", district="network", argv=[["ss", "-tnpH", "state", "established"]],
      parse=parse_established, why="Who is this machine talking to right now?", every=600),
    R(id="arp", role="net", district="network", argv=[["cat", "/proc/net/arp"]], parse=parse_arp,
      why="The ARP table lists machines on my LAN without sending a packet.", every=600),
    R(id="sshd", role="net", district="network", argv=_sshd_argvs, parse=parse_sshd,
      why="If SSH is listening, how is it configured?", every=1800),
    # ---- SVC agent: services + containers
    R(id="services", role="svc", district="services",
      argv=[["systemctl", "list-units", "--type=service", "--state=running", "--no-pager", "--plain", "--no-legend"]],
      parse=parse_services, why="What is this machine for? Running services tell me.", every=1800),
    R(id="processes", role="svc", district="services", argv=[["ps", "-eo", "user=,pid=,comm="]],
      parse=parse_processes, why="Process census: who runs what, and how much as root.", every=600),
    R(id="docker_sock", role="svc", district="containers", argv=[["ls", "-la", "/var/run/docker.sock"]],
      parse=parse_docker_sock, why="The Docker socket is root-equivalent. Who can touch it?", every=1800),
    R(id="docker_ps", role="svc", district="containers",
      argv=[["docker", "ps", "-a", "--no-trunc", "--format", "{{json .}}"]], parse=parse_docker_ps,
      why="Mapping the container yard.", every=900, requires="docker_sock"),
    R(id="docker_network", role="svc", district="containers",
      argv=[["docker", "network", "ls", "--format", "{{json .}}"]], parse=parse_docker_network,
      why="Which bridges do the containers share? Containers on one bridge reach each other.", every=1800,
      requires="docker_sock"),
    R(id="docker_inspect", role="svc", district="containers", argv=_docker_inspect_argvs, parse=parse_docker_inspect,
      why="Privileged containers and socket mounts are escape hatches to the host.", every=1800,
      requires="containers"),
    R(id="docker_images", role="svc", district="containers",
      argv=[["docker", "image", "ls", "--format", "{{json .}}"]], parse=parse_docker_images,
      why="Images carry base OSes; end-of-life bases are CVE magnets.", every=1800, requires="docker_sock"),
    R(id="docker_image_inspect", role="svc", district="containers", argv=_image_inspect_argvs, parse=parse_image_inspect,
      why="Each running image's base OS, read from labels - never exec into a container.", every=1800,
      requires="container_images"),
]

from .recipes_ext import RECIPES as _EXT  # noqa: E402  (specialist crew)

RECIPES = RECIPES + _EXT
LINUX_RECIPES = RECIPES
if os.name == "nt":  # Windows host: a different, PowerShell-based catalog with the same data keys
    from .recipes_win import RECIPES as _WIN  # noqa: E402
    RECIPES = _WIN
BY_ID = {r["id"]: r for r in RECIPES}


def argvs_for(recipe, data):
    a = recipe["argv"]
    return a(data) if callable(a) else a
