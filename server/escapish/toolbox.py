"""H46: what is installed on this machine - a fact, not a guess.

Deterministic and read-only (os.scandir + stat only: no exec, no network):
  - scan_dirs(): executable names in the SAME dirs vetting.resolve_binary() trusts
    (POSIX: the exec bit; Windows: .exe/.com).
  - CMD_BUILTINS: cmd.exe built-ins (dir, type, ...) are NOT programs and the game
    never runs a shell; each read-only one maps to the PowerShell cmdlet that does
    the job (the existing PS prescreen already allows those cmdlets). Write built-ins
    map to "" - there is no honest read-only suggestion.
  - classify(): the fact-check that runs BEFORE the prescreen, so an unresolvable
    binary becomes outcome "not_installed" instead of a T3 question ("PRE-BLOCK
    LIFTED: binary 'dir' not found in ...").
  - survey/daily(): refresh at start and daily; a tool that is NEWLY installed since
    the last scan gets ONE notebook lead in the matching crew member's notebook
    (leads only - nothing ever runs by itself).

State lives in world.s["data"]["toolbox"]:
    {"t": clock, "os": "nt"|"posix", "have": [sorted names, capped at MAX_HAVE],
     "missing": {name: t}, "led": {tool: t}}
The world snapshot carries COUNTS ONLY (agentic.decorate -> toolbox.counts) so the
/api/world?since= deltas stay small.
"""
import os

from . import vetting

MAX_HAVE = 5000      # a full /usr/bin scan is a few thousand names; the cap bounds the payload
MAX_MISSING = 200    # remembered "not installed here" facts, newest first
REFRESH_S = 24 * 3600  # daily refresh
MIN_GAP_S = 60       # resolve-failure refresh: a scan is cheap but not free

# cmd.exe built-ins -> read-only equivalents (PowerShell cmdlets the PS prescreen allows).
# None = a write built-in: the game is read-only, there is nothing honest to suggest.
CMD_BUILTINS = {
    "dir": "Get-ChildItem",
    "type": "Get-Content",
    "more": "Get-Content",
    "echo": "Write-Output",
    "set": "Get-ChildItem Env:",
    "cd": "Set-Location",
    "chdir": "Set-Location",
    "cls": "Clear-Host",
    "ver": "Get-ComputerInfo",
    "vol": "Get-Volume",
    "date": "Get-Date",
    "time": "Get-Date",
    "findstr": "Select-String",
    "sort": "Sort-Object",
    "where": "Get-Command",
    "tasklist": "Get-Process",
    "systeminfo": "Get-ComputerInfo",
    # write built-ins: never runnable here, no read-only equivalent
    "copy": None, "move": None, "del": None, "erase": None, "rd": None,
    "rmdir": None, "md": None, "mkdir": None, "ren": None, "rename": None,
}

# Security-relevant tools the daily refresh watches for (H46 item 5). A tool that is
# newly installed since the previous scan queues ONE lead for the matching crew role.
SECURITY_TOOLS = ("docker", "podman", "kubectl", "helm", "psql", "mysql", "redis-cli",
                  "sqlite3", "nmap", "tailscale", "wg", "openssl", "curl")
LEADS = {
    "docker": "is there a daemon or containers here to look at?",
    "podman": "is there a rootless container runtime here to look at?",
    "kubectl": "is there a cluster to look at?",
    "helm": "are there helm releases here to look at?",
    "psql": "is there a postgres database to read (read-only)?",
    "mysql": "is there a mysql database to read (read-only)?",
    "redis-cli": "is there a redis instance to look at?",
    "sqlite3": "are there sqlite databases worth reading?",
    "nmap": "what local subnet should the crew map?",
    "tailscale": "is there a tailnet here?",
    "wg": "is there a wireguard interface here?",
    "openssl": "is there a TLS config or certificate worth reading?",
    "curl": "which local http endpoint should be checked?",
}
# crew role -> the tools of its domain (for leads, and the per-agent prompt block)
ROLE_TOOLS = {
    "fs": ("sqlite3", "psql", "mysql", "redis-cli"),
    "net": ("nmap", "tailscale", "wg", "curl"),
    "os": ("docker", "podman", "openssl"),
    "svc": ("kubectl", "helm", "docker", "podman"),
    "tls": ("openssl", "curl"),
}


def bin_dirs(nt=None):
    """The exact dirs the prescreen resolves binaries in (single source of truth)."""
    if nt is None:
        nt = os.name == "nt"
    return list(vetting.win_bin_dirs()) if nt else list(vetting.POSIX_BIN_DIRS)


def scan_dirs(dirs, nt=None):
    """Executable names in dirs. Read-only: scandir + stat/access, never exec.
    POSIX: the exec bit. Windows (nt=True): the .exe/.com extension (no exec bit there)."""
    if nt is None:
        nt = os.name == "nt"
    out = set()
    for d in dirs or ():
        try:
            it = os.scandir(d)
        except OSError:
            continue
        with it:
            for e in it:
                try:
                    if not e.is_file():
                        continue
                    name = e.name
                    if nt:
                        if name.lower().endswith((".exe", ".com")):
                            out.add(vetting.tool_name(name))
                    elif os.access(e.path, os.X_OK):
                        out.add(name.lower())
                except OSError:
                    continue
    out.discard("")
    return out


def _cap_recent(d, now, cap):
    """Keep the newest `cap` entries of a {name: t} dict."""
    if len(d) <= cap:
        return dict(d)
    return dict(sorted(d.items(), key=lambda kv: (-(float(kv[1]) if kv[1] else 0), str(kv[0])))[:cap])


def refresh(world, nt=None, dirs=None, clock=None, survey_leads=False):
    """Scan and store data["toolbox"]. Returns the inventory dict."""
    now = (clock or world.clock)()
    if nt is None:
        nt = os.name == "nt"
    data = world.s["data"]
    prev = data.get("toolbox") if isinstance(data.get("toolbox"), dict) else {}
    inv = {"t": now, "os": "nt" if nt else "posix",
           "missing": dict(prev.get("missing") or {}), "led": dict(prev.get("led") or {})}
    inv["have"] = sorted(scan_dirs(dirs if dirs is not None else bin_dirs(nt), nt))[:MAX_HAVE]
    inv["missing"] = _cap_recent(inv["missing"], now, MAX_MISSING)
    data["toolbox"] = inv
    world._dirty = True
    if survey_leads:
        leads(world, prev, inv, now)
    return inv


def counts(inv):
    """Snapshot payload: counts only, never the name list (keeps ?since= deltas small)."""
    if not isinstance(inv, dict):
        inv = {}
    return {"tools": len(inv.get("have") or []), "missing": len(inv.get("missing") or {}),
            "os": str(inv.get("os") or ""), "t": inv.get("t") or 0}


def record_missing(data, name, now):
    """Remember 'name is not installed here' (capped, newest first). The crew has a memory."""
    if not isinstance(name, str) or not name.strip():
        return
    inv = data.get("toolbox")
    if not isinstance(inv, dict):
        return
    m = dict(inv.get("missing") or {})
    m[vetting.tool_name(name)] = now
    inv["missing"] = _cap_recent(m, now, MAX_MISSING)


def lookup(name, inv, dirs=None):
    """-> (state, detail):
         "unknown"        no inventory yet - the prescreen decides as before
         "installed"      the binary exists (inventory hit, or a live stat-only check)
         "builtin"        cmd.exe built-in; detail = the read-only equivalent ("" = a write)
         "not_installed"  nowhere the prescreen looks
    A path-shaped name ("../x", "/usr/bin/x", "..") is never judged here: the prescreen
    owns those facts ("..", "outside the system binary directories", ...)."""
    a = str(name or "")
    if not a or "/" in a or "\\" in a or ".." in a:
        return "unknown", ""
    if not isinstance(inv, dict) or not inv.get("have"):
        return "unknown", ""
    n = vetting.tool_name(a)
    if not n:
        return "unknown", ""
    nt = inv.get("os") == "nt"
    if n in set(inv.get("have") or ()):
        return "installed", ""
    # the inventory can be stale: a cheap live check (stat only, never exec) settles it
    if vetting.default_which(n, dirs if dirs is not None else bin_dirs(nt)):
        return "installed", ""
    if nt and n in CMD_BUILTINS:
        return "builtin", (CMD_BUILTINS[n] or "")
    return "not_installed", ""


def classify(name, inv, dirs=None):
    """The pre-prescreen fact-check. -> None (leave it to the prescreen: installed, no
    inventory, or a path-shaped argv) or {"kind", "reason", "suggest"} - the honest
    not_installed / cmd-built-in fact. kind is "builtin" or "not_installed"."""
    state, detail = lookup(name, inv, dirs)
    if state in ("unknown", "installed"):
        return None
    n = vetting.tool_name(str(name or ""))
    if state == "builtin":
        if detail:
            return {"kind": "builtin", "suggest": detail,
                    "reason": "'%s' is a cmd.exe built-in, not a program - the game never runs a "
                              "shell; use %s" % (n, detail)}
        return {"kind": "builtin", "suggest": "",
                "reason": "'%s' is a cmd.exe built-in (a write command) - the game is read-only; "
                          "it will never run here" % n}
    return {"kind": "not_installed", "suggest": "",
            "reason": "'%s' is not installed on this machine (searched: %s)"
                      % (n, " ".join(bin_dirs(inv.get("os") == "nt")))}


def _match_agent(agents, tool):
    """The crew member whose domain owns this tool (deterministic: lowest agent id)."""
    for aid in sorted(agents or {}):
        role = str(((agents or {}).get(aid) or {}).get("role") or "")
        if tool in ROLE_TOOLS.get(role, ()):
            return aid
    return None


def leads(world, prev, inv, now):
    """H46 item 5: security-relevant tools NEWLY installed since the previous scan get ONE
    notebook lead each in the matching crew member's notebook. Leads only - nothing runs.
    The first scan is a baseline: nothing is 'new' yet, so no leads (no first-day spam)."""
    old = set(prev.get("have") or ())
    if not isinstance(prev, dict) or not prev.get("have"):
        return 0
    agents = world.s.get("agents") or {}
    led = dict(inv.get("led") or {})
    noted = 0
    for tool in inv.get("have") or ():
        if tool not in SECURITY_TOOLS or tool in old or tool in led:
            continue
        aid = _match_agent(agents, tool)
        if aid is None:
            continue
        nb = world.s.setdefault("agentic", {}).setdefault("notebook", {}).setdefault(aid, [])
        nb.append({"t": now, "text": "New ground: %s is installed here - %s"
                                     % (tool, LEADS.get(tool, "worth a look."))})
        del nb[:-50]
        led[tool] = now
        noted += 1
    inv["led"] = _cap_recent(led, now, MAX_MISSING)
    world._dirty = True
    return noted


def daily(world, clock=None):
    """Agentic tick hook: refresh at most once a REFRESH_S, then queue the new-ground leads."""
    now = (clock or world.clock)()
    inv = world.s["data"].get("toolbox")
    if not isinstance(inv, dict) or not inv.get("have"):
        return None
    if now - float(inv.get("t") or 0) < REFRESH_S:
        return None
    return refresh(world, clock=clock, survey_leads=True)


def maybe_refresh(world, clock=None):
    """Resolve-failure hook (H46 item 1): refresh at most once a MIN_GAP_S so a stale
    inventory cannot make the crew retry a tool that was installed a moment ago."""
    now = (clock or world.clock)()
    inv = world.s["data"].get("toolbox")
    if isinstance(inv, dict) and now - float(inv.get("t") or 0) < MIN_GAP_S:
        return None
    return refresh(world, clock=clock)