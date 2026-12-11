"""Windows recipe catalog (loaded instead of the Linux one when os.name == 'nt').

Every probe is ONE fixed, read-only PowerShell script (Get-* cmdlets and
registry reads piped to ConvertTo-Json). The jail only runs scripts listed in
SCRIPTS, byte-for-byte; nothing is composed from data. Parsers emit the SAME
data keys as the Linux catalog wherever the concept matches (os, kernel, mem,
listening, peers, lan_neighbors, ifaces, gateway, lans, users, groups,
services, procs, disks, containers) so layout/checks/client are shared.
"""
import json
import re
import time

from .recipes import WELL_KNOWN, _bld, _human_kib, parse_docker_ps, parse_docker_network, parse_docker_inspect, _docker_inspect_argvs

PS = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command"]

SCRIPTS = {
    "os": "Get-CimInstance Win32_OperatingSystem | Select-Object Caption,Version,BuildNumber,"
          "@{n='Boot';e={$_.LastBootUpTime.ToString('o')}},TotalVisibleMemorySize,FreePhysicalMemory | ConvertTo-Json -Compress",
    "cpu": "Get-CimInstance Win32_Processor | Select-Object Name,NumberOfLogicalProcessors | ConvertTo-Json -Compress",
    "uac": "Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' | "
           "Select-Object EnableLUA,ConsentPromptBehaviorAdmin,PromptOnSecureDesktop | ConvertTo-Json -Compress",
    "users": "Get-LocalUser | Select-Object Name,Enabled,PasswordRequired,@{n='SID';e={$_.SID.Value}},"
             "@{n='LastLogon';e={if($_.LastLogon){$_.LastLogon.ToString('o')}}} | ConvertTo-Json -Compress",
    "admins": "Get-LocalGroupMember -SID S-1-5-32-544 | Select-Object Name,ObjectClass | ConvertTo-Json -Compress",
    "whoami": "[Security.Principal.WindowsIdentity]::GetCurrent().Name; "
              "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent())"
              ".IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)",
    "disks": "Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object DeviceID,FileSystem,Size,"
             "FreeSpace | ConvertTo-Json -Compress",
    "shares": "Get-SmbShare | Select-Object Name,Path,Description,Special | ConvertTo-Json -Compress",
    "addr": "Get-NetIPAddress -AddressFamily IPv4 | Select-Object InterfaceAlias,IPAddress,PrefixLength | "
            "ConvertTo-Json -Compress",
    "routes": "Get-NetRoute -AddressFamily IPv4 | Select-Object DestinationPrefix,NextHop,InterfaceAlias | "
              "ConvertTo-Json -Compress",
    "listen": "$p=@{}; Get-Process | ForEach-Object { $p[$_.Id]=$_.ProcessName }; "
              "Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,"
              "@{n='Proc';e={$p[[int]$_.OwningProcess]}} | ConvertTo-Json -Compress",
    "listen_udp": "Get-NetUDPEndpoint | Select-Object LocalAddress,LocalPort | ConvertTo-Json -Compress",
    "established": "Get-NetTCPConnection -State Established | Select-Object RemoteAddress,RemotePort | "
                   "ConvertTo-Json -Compress",
    "arp": "Get-NetNeighbor -AddressFamily IPv4 | Where-Object { $_.State -in 'Reachable','Stale','Permanent','Delay' } | "
           "Select-Object IPAddress,LinkLayerAddress,InterfaceAlias,State | ConvertTo-Json -Compress",
    "firewall": "Get-NetFirewallProfile | Select-Object Name,Enabled,@{n='DefaultInboundAction';"
                "e={$_.DefaultInboundAction.ToString()}} | ConvertTo-Json -Compress",
    "rdp": "$t=Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server'; "
           "$n=Get-ItemProperty 'HKLM:\\System\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp'; "
           "[pscustomobject]@{Deny=$t.fDenyTSConnections;NLA=$n.UserAuthentication;Port=$n.PortNumber} | ConvertTo-Json -Compress",
    "smb": "Get-SmbServerConfiguration | Select-Object EnableSMB1Protocol,EnableSMB2Protocol,RequireSecuritySignature,"
           "EncryptData | ConvertTo-Json -Compress",
    "services": "Get-Service | Where-Object Status -eq 'Running' | Select-Object Name,DisplayName | ConvertTo-Json -Compress",
    "processes": "Get-Process | Group-Object ProcessName | Sort-Object Count -Descending | Select-Object Name,Count | "
                 "ConvertTo-Json -Compress",
    "defender": "Get-MpComputerStatus | Select-Object AntivirusEnabled,RealTimeProtectionEnabled,AntivirusSignatureAge,"
                "IsTamperProtected,AMServiceEnabled | ConvertTo-Json -Compress",
    "hotfix": "Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 25 "
              "HotFixID,Description,@{n='On';e={$_.InstalledOn.ToString('yyyy-MM-dd')}} | ConvertTo-Json -Compress",
    "tasks": "Get-ScheduledTask | Where-Object { $_.State -ne 'Disabled' -and $_.TaskPath -notlike '\\Microsoft\\*' } | "
             "Select-Object TaskName,TaskPath,Author,@{n='RunAs';e={$_.Principal.UserId}} | ConvertTo-Json -Compress",
    "startup": "Get-CimInstance Win32_StartupCommand | Select-Object Name,Command,Location,User | ConvertTo-Json -Compress",
    "failed_logons": "try { Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625} -MaxEvents 400 -ErrorAction Stop | "
                     "ForEach-Object { $_.Properties[19].Value } | Group-Object | Select-Object Name,Count | ConvertTo-Json -Compress } "
                     "catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { '[]' } else { throw } }",
    "stopped_auto": "Get-CimInstance Win32_Service -Filter \"StartMode='Auto' AND State<>'Running'\" | "
                    "Select Name,DisplayName,State,ExitCode,DelayedAutoStart | ConvertTo-Json -Compress",
}


def ps(name):
    return PS + [SCRIPTS[name]]


def jarr(res):
    """ConvertTo-Json output -> list (a single object comes back unwrapped)."""
    out = (res.get("out") or "").strip()
    if not res.get("ok") or not out:
        return []
    try:
        v = json.loads(out)
    except ValueError:
        return []
    return v if isinstance(v, list) else [v]


def _exposure(binds):
    if any(b in ("0.0.0.0", "::", "*", "") for b in binds):
        return "any"
    if all(b.startswith("127.") or b == "::1" for b in binds):
        return "local"
    return "specific"


# ---------------------------------------------------------------- kernel / OS

def parse_os(res, world=None):
    o = (jarr(res[0]) or [{}])[0]
    cap = (o.get("Caption") or "Windows").replace("Microsoft ", "")
    ver, build = o.get("Version", "?"), str(o.get("BuildNumber", ""))
    total = int(o.get("TotalVisibleMemorySize") or 0)
    free = int(o.get("FreePhysicalMemory") or 0)
    used = round(100 * (total - free) / total) if total else 0
    days = 0.0
    try:
        boot = time.mktime(time.strptime(o.get("Boot", "")[:19], "%Y-%m-%dT%H:%M:%S"))
        days = max(0.0, (time.time() - boot) / 86400)
    except ValueError:
        pass
    return {"data": {"platform": "windows",
                     "os": {"pretty": "%s (build %s)" % (cap, build), "id": "windows", "version_id": build,
                            "version": ver, "codename": ""},
                     "kernel": {"release": "NT " + ver, "arch": "x64"},
                     "mem": {"total_kib": total, "used_pct": used, "swap_kib": 0}, "uptime_days": round(days, 1)},
            "buildings": [_bld("kernel", "terminal", cap, "k", "os", detail={"os": cap, "build": build}),
                          _bld("kernel", "ring_segment", "KERNEL NT " + ver, "k", "core", w=2, detail={"version": ver}),
                          _bld("kernel", "ring_segment", "MEMORY " + _human_kib(total), "k", "mem", w=2,
                               detail={"used": "%d%%" % used}),
                          _bld("kernel", "ring_segment", "UPTIME %dd" % days, "k", "uptime", detail={"days": "%.1f" % days})],
            "say": "Identified %s, build %s; up %.1f days" % (cap, build, days)}


def parse_cpu(res, world=None):
    c = (jarr(res[0]) or [{}])[0]
    n = int(c.get("NumberOfLogicalProcessors") or 0)
    return {"data": {"cpu": {"cores": n, "model": c.get("Name", "cpu"), "flags": []}},
            "buildings": [_bld("kernel", "ring_segment", "CPU x%d" % n, "k", "cpu", w=2,
                               detail={"model": (c.get("Name") or "")[:40]})],
            "say": "%d CPU threads" % n}


def parse_uac(res, world=None):
    u = (jarr(res[0]) or [{}])[0]
    on = u.get("EnableLUA", 1) == 1
    return {"data": {"uac": {"on": on, "consent": u.get("ConsentPromptBehaviorAdmin"),
                             "secure_desktop": u.get("PromptOnSecureDesktop")}},
            "buildings": [_bld("kernel", "ring_segment", "UAC " + ("ON" if on else "OFF"), "k", "harden", w=2,
                               detail={"consent": str(u.get("ConsentPromptBehaviorAdmin"))})],
            "say": "User Account Control is %s" % ("on" if on else "OFF")}


def parse_users(res, world=None):
    users = []
    for u in jarr(res[0]):
        sid = u.get("SID") or ""
        rid = int(sid.rsplit("-", 1)[-1]) if sid.rsplit("-", 1)[-1].isdigit() else -1
        users.append({"name": u.get("Name"), "enabled": bool(u.get("Enabled")), "pw_required": bool(u.get("PasswordRequired")),
                      "rid": rid, "uid": rid, "pw": "x", "shell": "", "home": ""})
    admins = [str(m.get("Name", "")).split("\\")[-1] for m in jarr(res[1])] if len(res) > 1 else []
    me, is_admin = "", False
    if len(res) > 2 and res[2]["ok"]:
        lines = [l.strip() for l in res[2]["out"].splitlines() if l.strip()]
        me = lines[0].split("\\")[-1] if lines else ""
        is_admin = len(lines) > 1 and lines[1].lower() == "true"
    blds = [_bld("users", "user", u["name"], "u", u["name"],
                 detail={"enabled": "yes" if u["enabled"] else "no", "admin": "yes" if u["name"] in admins else "no"})
            for u in users if u["enabled"]]
    return {"data": {"users": users, "groups": {"Administrators": admins}, "me": me, "me_admin": is_admin},
            "buildings": blds, "say": "%d local accounts (%d enabled), %d administrators" %
                                      (len(users), sum(u["enabled"] for u in users), len(admins))}


# ---------------------------------------------------------------- filesystem

def parse_disks(res, world=None):
    disks, blds = [], []
    for d in jarr(res[0]):
        size, free = int(d.get("Size") or 0), int(d.get("FreeSpace") or 0)
        pct = round(100 * (size - free) / size) if size else 0
        mnt = d.get("DeviceID", "?")
        disks.append({"dev": mnt, "type": d.get("FileSystem", ""), "size_kib": size // 1024, "used_pct": pct, "mount": mnt})
        blds.append(_bld("filesystem", "disk", "%s %s" % (mnt, _human_kib(size // 1024)), "fs", "disk", mnt, w=2, h=2,
                         z=2, detail={"fs": d.get("FileSystem", ""), "used": "%d%%" % pct}))
    return {"data": {"disks": disks}, "buildings": blds, "say": "%d local drives" % len(disks)}


def parse_shares(res, world=None):
    shares = [{"name": s.get("Name"), "path": s.get("Path") or "", "special": bool(s.get("Special"))} for s in jarr(res[0])]
    custom = [s for s in shares if not s["special"] and not s["name"].endswith("$")]
    blds = [_bld("filesystem", "folder", "\\\\" + s["name"], "fs", "share", s["name"], detail={"path": s["path"][:40]})
            for s in custom[:8]]
    return {"data": {"shares": shares}, "buildings": blds, "say": "%d file shares (%d custom)" % (len(shares), len(custom))}


# ---------------------------------------------------------------- network

VIRT_WIN = re.compile(r"^(Loopback|vEthernet|VirtualBox|VMware|Bluetooth|isatap|Teredo|Hyper-V|WSL|Tailscale|ZeroTier|"
                      r"OpenVPN|TAP-|Local Area Connection\*)", re.I)


def parse_addr(res, world=None):
    by = {}
    for a in jarr(res[0]):
        by.setdefault(a.get("InterfaceAlias", "?"), []).append("%s/%s" % (a.get("IPAddress"), a.get("PrefixLength")))
    phys, virt = [], []
    for name, addrs in by.items():
        rec = {"name": name, "addrs": addrs, "up": True}
        (virt if VIRT_WIN.match(name) or all(x.startswith(("127.", "169.254.")) for x in addrs) else phys).append(rec)
    blds = [_bld("network", "switch", "%s %s" % (r["name"][:16], r["addrs"][0].split("/")[0]), "net", "if", r["name"], w=2,
                 detail={"addrs": " ".join(r["addrs"])[:40]}) for r in phys]
    if virt:
        blds.append(_bld("network", "rack", "VIRTUAL IFACES %d" % len(virt), "net", "virt", w=2, z=2))
    return {"data": {"ifaces": phys, "virt_ifaces": virt}, "buildings": blds,
            "say": "%d physical interfaces, %d virtual" % (len(phys), len(virt))}


def parse_routes(res, world=None):
    import ipaddress
    gw, lans = None, []
    for r in jarr(res[0]):
        dst, hop, dev = r.get("DestinationPrefix", ""), r.get("NextHop", ""), r.get("InterfaceAlias", "")
        if dst == "0.0.0.0/0" and hop and hop != "0.0.0.0" and gw is None:
            gw = {"ip": hop, "dev": dev}
        elif hop in ("0.0.0.0", "") and "/" in dst and not VIRT_WIN.match(dev):
            try:
                n = ipaddress.ip_network(dst)
                if 8 <= n.prefixlen <= 30 and not n.is_multicast and not n.is_loopback:
                    lans.append(dst)
            except ValueError:
                pass
    blds = [_bld("network", "gateway", "GATEWAY " + gw["ip"], "net", "gw", z=3, detail={"via": gw["dev"][:40]})] if gw else []
    return {"data": {"gateway": gw, "lans": sorted(set(lans)), "routes": len(jarr(res[0]))}, "buildings": blds,
            "say": "Default route via %s" % (gw["ip"] if gw else "?")}


def parse_listen(res, world=None):
    ports = {}
    for proto, r in zip(["tcp", "udp"], res):
        for c in jarr(r):
            port = int(c.get("LocalPort") or 0)
            if not port or (proto == "udp" and port > 49151):
                continue
            key = "%s/%d" % (proto, port)
            p = ports.setdefault(key, {"proto": proto, "port": port, "binds": [], "proc": c.get("Proc") or ""})
            b = c.get("LocalAddress", "")
            if b not in p["binds"]:
                p["binds"].append(b)
    blds, local = [], []
    for key, p in sorted(ports.items(), key=lambda kv: kv[1]["port"]):
        p["exposure"] = _exposure(p["binds"])
        if p["exposure"] == "local" or (p["proto"] == "tcp" and p["port"] >= 49152):
            local.append(str(p["port"]))
            continue
        name = p["proc"] or WELL_KNOWN.get(p["port"], "")
        blds.append(_bld("network", "port", ("%s :%d" % (name, p["port"])).strip(), "net", "port", p["proto"], p["port"],
                         z=2, detail={"bind": " ".join(p["binds"])[:40], "exposure": p["exposure"]}))
    if local:
        blds.append(_bld("network", "rack", "LOCAL/EPHEMERAL PORTS %d" % len(local), "net", "localports", w=2))
    return {"data": {"listening": list(ports.values())}, "buildings": blds,
            "say": "%d listening sockets (%d reachable from outside)" %
                   (len(ports), sum(1 for p in ports.values() if p["exposure"] != "local"))}


def parse_established(res, world=None):
    peers = {}
    for c in jarr(res[0]):
        ip = str(c.get("RemoteAddress", "")).replace("::ffff:", "")
        if ip and not ip.startswith("127.") and ip not in ("::1", "0.0.0.0"):
            peers.setdefault(ip, set()).add(str(c.get("RemotePort")))
    return {"data": {"peers": {h: sorted(p) for h, p in peers.items()}}, "buildings": [],
            "say": "%d remote peers with live connections" % len(peers)}


def parse_arp(res, world=None):
    neigh = []
    for n in jarr(res[0]):
        ip, mac = n.get("IPAddress", ""), (n.get("LinkLayerAddress") or "").replace("-", ":").lower()
        if not ip or ip.startswith(("224.", "239.", "255.")) or ip.endswith(".255") or mac in ("", "00:00:00:00:00:00",
                                                                                                "ff:ff:ff:ff:ff:ff"):
            continue
        neigh.append({"ip": ip, "mac": mac, "dev": n.get("InterfaceAlias", "")})
    lan = [n for n in neigh if not VIRT_WIN.match(n["dev"])]
    return {"data": {"arp": neigh, "lan_neighbors": lan}, "buildings": [],
            "say": "Neighbor table: %d LAN neighbors" % len(lan)}


def parse_firewall(res, world=None):
    prof = {p.get("Name"): {"enabled": p.get("Enabled") in (True, 1, "True"), "inbound": p.get("DefaultInboundAction")}
            for p in jarr(res[0])}
    on = sum(1 for p in prof.values() if p["enabled"])
    return {"data": {"win_firewall": prof},
            "buildings": [_bld("network", "tower", "FIREWALL %d/%d" % (on, len(prof)), "net", "fw", z=3,
                               detail={k: "on" if v["enabled"] else "OFF" for k, v in prof.items()})],
            "say": "Windows Firewall: %d of %d profiles on" % (on, len(prof))}


def parse_rdp(res, world=None):
    r = (jarr(res[0]) or [{}])[0]
    enabled = r.get("Deny") == 0
    return {"data": {"rdp": {"enabled": enabled, "nla": r.get("NLA") == 1, "port": r.get("Port")}},
            "buildings": [_bld("network", "terminal", "RDP " + ("ON" if enabled else "OFF"), "net", "rdp", z=2,
                               detail={"NLA": "yes" if r.get("NLA") == 1 else "no", "port": str(r.get("Port"))})],
            "say": "Remote Desktop is %s" % ("enabled" if enabled else "off")}


def parse_smb(res, world=None):
    s = (jarr(res[0]) or [{}])[0]
    return {"data": {"smb_cfg": {"smb1": bool(s.get("EnableSMB1Protocol")), "signing": bool(s.get("RequireSecuritySignature")),
                                 "encrypt": bool(s.get("EncryptData")), "known": bool(s)}},
            "buildings": [], "say": "SMB server: SMBv1 %s" % ("ENABLED" if s.get("EnableSMB1Protocol") else "off")}


# ---------------------------------------------------------------- services

def parse_services(res, world=None):
    svcs = [{"unit": s.get("Name", ""), "desc": s.get("DisplayName", "")} for s in jarr(res[0])]
    notable_k = ["sshd", "TermService", "LanmanServer", "W3SVC", "MSSQL", "postgresql", "MySQL", "docker", "com.docker",
                 "WinRM", "RemoteRegistry", "Spooler", "TeamViewer", "AnyDesk", "tailscale", "OpenSSH", "vnc", "Apache",
                 "nginx", "WinDefend", "MpsSvc"]
    notable = [s for s in svcs if any(k.lower() in s["unit"].lower() for k in notable_k)]
    blds = [_bld("services", "tower", s["unit"][:20], "svc", s["unit"], z=2, detail={"what": s["desc"][:40]})
            for s in notable[:14]]
    if len(svcs) > len(blds):
        blds.append(_bld("services", "rack", "+%d SERVICES" % (len(svcs) - len(blds)), "svc", "rest", w=2, z=2))
    return {"data": {"services": svcs}, "buildings": blds, "say": "%d services running" % len(svcs)}


# Auto-start services that are normally off until something triggers them (delayed
# start / on-demand): the Windows equivalent of 'auto but stopped' is not a fault
# for these. Keep the list short; extend only when a real Windows box cries wolf.
BENIGN_AUTO_STOPPED = [
    "gupdate",            # Google Update (delayed start)
    "mapsbroker",         # Maps Broker (trigger start)
    "sppsvc",             # Software Protection Platform (trigger start)
    "remoteregistry",     # Remote Registry (off by default)
    "edgeupdate",         # Microsoft Edge Update (delayed start)
    "GoogleUpdater*",     # any GoogleUpdater service (delayed start)
    "wbiosrvc",           # Windows Biometric Service (trigger start)
]


def _benign_auto(name):
    n = str(name or "").lower()
    for b in BENIGN_AUTO_STOPPED:
        b = b.lower()
        if b.endswith("*"):
            if n.startswith(b[:-1]):
                return True
        elif n == b:
            return True
    return False


def parse_stopped_auto(res, world=None):
    """Auto-start services that are not running: the Windows failed-units recipe."""
    bad = []
    for s in jarr(res[0]):  # $null comes back as "[]"; a single object is wrapped by jarr
        name = s.get("Name") or ""
        if not name or _benign_auto(name):
            continue
        bad.append({"unit": name, "desc": s.get("DisplayName") or "",
                    "state": s.get("State") or "Stopped", "exit": s.get("ExitCode")})
    blds = [_bld("services", "tower", "AUTO-STOPPED %d" % len(bad), "svc", "autostop", z=1,
                 detail={"services": ", ".join(s["unit"] for s in bad[:6])[:40]})] if bad else []
    return {"data": {"stopped_auto": bad}, "buildings": blds,
            "say": "%d auto-start services stopped" % len(bad) if bad else "No auto-start services stopped"}


def parse_processes(res, world=None):
    groups = [(g.get("Name", "?"), int(g.get("Count") or 0)) for g in jarr(res[0])]
    total = sum(n for _, n in groups)
    blds = [_bld("services", "process", "%s x%d" % (n, c), "svc", "proc", n) for n, c in groups[:4]]
    return {"data": {"procs": {"count": total, "by_user": {}, "comms": dict(groups)}}, "buildings": blds,
            "say": "%d processes" % total}


def parse_defender(res, world=None):
    d = (jarr(res[0]) or [None])[0]
    if not d:
        return {"data": {"defender": None}, "buildings": [], "say": "Microsoft Defender status unavailable"}
    v = {"av": bool(d.get("AntivirusEnabled")), "rtp": bool(d.get("RealTimeProtectionEnabled")),
         "sig_age": d.get("AntivirusSignatureAge"), "tamper": bool(d.get("IsTamperProtected"))}
    return {"data": {"defender": v},
            "buildings": [_bld("services", "tower", "DEFENDER " + ("ON" if v["rtp"] else "OFF"), "svc", "defender", z=3,
                               detail={"realtime": str(v["rtp"]), "signatures": "%s days old" % v["sig_age"]})],
            "say": "Defender real-time protection is %s" % ("on" if v["rtp"] else "OFF")}


# ---------------------------------------------------------------- specialists

def parse_hotfix(res, world=None):
    fixes = [{"id": h.get("HotFixID"), "on": h.get("On")} for h in jarr(res[0])]
    days = None
    if fixes and fixes[0]["on"]:
        try:
            days = round((time.time() - time.mktime(time.strptime(fixes[0]["on"], "%Y-%m-%d"))) / 86400, 1)
        except ValueError:
            pass
    return {"data": {"win_hotfix": fixes, "win_patch_days": days},
            "buildings": [_bld("filesystem", "rack", "LAST PATCH %s" % ("%dd" % days if days is not None else "?"), "fs",
                               "lastupg", detail={"latest": (fixes[0]["id"] if fixes else "-") or "-"})],
            "say": "Last Windows update installed %s" % ("%d days ago" % days if days is not None else "at an unknown time")}


def parse_tasks(res, world=None):
    tasks = [{"name": t.get("TaskName"), "path": t.get("TaskPath"), "author": t.get("Author") or "",
              "runas": t.get("RunAs") or ""} for t in jarr(res[0])]
    starts = [{"name": s.get("Name"), "cmd": s.get("Command") or "", "where": s.get("Location") or ""}
              for s in (jarr(res[1]) if len(res) > 1 else [])]
    return {"data": {"win_tasks": tasks, "win_startup": starts},
            "buildings": [_bld("schedule", "clock", "TASKS %d" % len(tasks), "sch", "timers", w=2, z=2),
                          _bld("schedule", "clock", "STARTUP %d" % len(starts), "sch", "crontab", z=3)],
            "say": "%d non-Microsoft scheduled tasks, %d startup items" % (len(tasks), len(starts))}


def parse_failed_logons(res, world=None):
    if not res[0]["ok"]:
        return {"data": {"auth": None}, "buildings": [], "say": "Can't read the Security log (needs admin)"}
    fails = {g.get("Name") or "?": int(g.get("Count") or 0) for g in jarr(res[0])}  # "[]" = no failed logons (good)
    return {"data": {"auth": {"fails": {k: v for k, v in fails.items() if k not in ("-", "?", "")},
                              "accepted": [], "invalid": {}, "sudo": 0}},
            "buildings": [_bld("logs", "log", "SECURITY LOG", "log", "auth", w=2, z=3,
                               detail={"failed logons": str(sum(fails.values()))})],
            "say": "Security log: %d failed logons" % sum(fails.values())}


def _no_docker(res, world=None):
    if not res[0]["ok"] and res[0]["rc"] in (127, -1):
        return {"data": {"containers": []}, "buildings": [], "say": "Docker isn't installed here"}
    return parse_docker_ps(res, world)


R = lambda **kw: kw  # noqa: E731

RECIPES = [
    R(id="os_release", role="os", district="kernel", argv=[ps("os")], parse=parse_os,
      why="Who am I running on? Windows edition, build and uptime.", every=1800),
    R(id="cpuinfo", role="os", district="kernel", argv=[ps("cpu")], parse=parse_cpu, why="CPU census.", every=6 * 3600),
    R(id="sysctl", role="os", district="kernel", argv=[ps("uac")], parse=parse_uac,
      why="User Account Control is the wall between 'admin' and 'actually admin'.", every=3600),
    R(id="passwd", role="os", district="users", argv=[ps("users"), ps("admins"), ps("whoami")], parse=parse_users,
      why="Who can log in, and who is an Administrator?", every=1800),
    R(id="df", role="fs", district="filesystem", argv=[ps("disks")], parse=parse_disks, why="Drives and free space.",
      every=900),
    R(id="shares", role="fs", district="filesystem", argv=[ps("shares")], parse=parse_shares,
      why="Folders this machine shares with the network.", every=1800),
    R(id="addr", role="net", district="network", argv=[ps("addr")], parse=parse_addr, why="Which networks am I on?",
      every=1800),
    R(id="routes", role="net", district="network", argv=[ps("routes")], parse=parse_routes,
      why="Routes show the gateway and the LANs I can reach.", every=1800),
    R(id="listen", role="net", district="network", argv=[ps("listen"), ps("listen_udp")], parse=parse_listen,
      why="Every listening socket is a door.", every=600),
    R(id="established", role="net", district="network", argv=[ps("established")], parse=parse_established,
      why="Who is this machine talking to right now?", every=600),
    R(id="arp", role="net", district="network", argv=[ps("arp")], parse=parse_arp,
      why="The neighbor table lists machines on my LAN without sending a packet.", every=600),
    R(id="firewall", role="net", district="network", argv=[ps("firewall")], parse=parse_firewall,
      why="Is Windows Firewall actually on for every network profile?", every=1800),
    R(id="rdp", role="net", district="network", argv=[ps("rdp")], parse=parse_rdp,
      why="Remote Desktop: on? protected by Network Level Authentication?", every=1800),
    R(id="smb", role="net", district="network", argv=[ps("smb")], parse=parse_smb,
      why="SMBv1 is the protocol WannaCry rode in on.", every=3600),
    R(id="services", role="svc", district="services", argv=[ps("services")], parse=parse_services,
      why="Running services tell me what this machine is for.", every=1800),
    R(id="processes", role="svc", district="services", argv=[ps("processes")], parse=parse_processes,
      why="Process census.", every=600),
    R(id="defender", role="svc", district="services", argv=[ps("defender")], parse=parse_defender,
      why="Is the antivirus awake?", every=1800),
    R(id="stopped_auto", role="reaper", district="services", argv=[ps("stopped_auto")], parse=parse_stopped_auto,
      why="Auto-start services that are stopped: something that should be awake isn't.", every=900),
    R(id="docker_ps", role="svc", district="containers",
      argv=[["docker", "ps", "-a", "--no-trunc", "--format", "{{json .}}"]], parse=_no_docker,
      why="Mapping the container yard (if Docker is here).", every=900),
    R(id="docker_network", role="svc", district="containers",
      argv=[["docker", "network", "ls", "--format", "{{json .}}"]], parse=parse_docker_network,
      why="Which bridges do the containers share? (docker.exe)", every=1800),
    R(id="docker_inspect", role="svc", district="containers", argv=_docker_inspect_argvs, parse=parse_docker_inspect,
      why="Privileged containers are escape hatches.", every=1800, requires="containers"),
    R(id="apt_history", role="patch", district="filesystem", argv=[ps("hotfix")], parse=parse_hotfix,
      why="Hoo! When did Windows Update last install something?", every=3600),
    R(id="timers", role="sched", district="schedule", argv=[ps("tasks"), ps("startup")], parse=parse_tasks,
      why="CUCKOO! Scheduled tasks and startup items are where persistence hides.", every=1800),
    R(id="auth_log", role="logs", district="logs", argv=[ps("failed_logons")], parse=parse_failed_logons,
      why="The Security log remembers every failed logon.", every=900),
]
