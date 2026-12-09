"""City growth: the skyline reacts to the crew's real discoveries (H26).

Deterministic growth signals, one module:
  - a successful probe that reads an object (file, dir, unit, socket, binary,
    package) raises a building for THAT OBJECT in the character's district
    (brief item 1): kind from the argv, label = the object, detail = what the
    crew learned (redacted, short), src = "crew:<prop id>". Re-reading the
    same object updates it (seen counter), never duplicates. Past CAP the
    oldest UNREFERENCED blocks fold into the district's "+N more" annex;
  - real findings raise a district's SIGNAL level; past SIGNAL_THRESHOLD a
    signal mast appears (later findings only upgrade its detail);
  - a learned test that fires raises a SENSOR building in its district
    (re-fires re-light the same sensor);
  - a confirmed hypothesis UPGRADES a building in its district (a confirmed
    flag + counter in the building's detail).

Growth state lives in data["growth"] (objects/signals/beacons/confirmed/annex/
log) so it survives the save/load round trip. Every structure maps 1:1 to a
discovery that really happened: nothing here invents a building, and buildings
are placed through World._upsert_building, which skips unknown districts (no
phantoms).
"""
import re

SIGNAL_THRESHOLD = 3  # real findings before a district's signal mast appears
CAP = 40              # crew object buildings per district (brief item 1: "e.g. 40")
DETAIL_LEN = 140      # "redacted, short": learned-excerpt cap on a crew block
MAX_LOG = 200


def state(world):
    """Growth state dict. Caller must hold world.lock."""
    g = world.s["data"].setdefault("growth", {})
    for key in ("objects", "towers", "signals", "beacons", "confirmed", "annex", "wall"):
        g.setdefault(key, {})
    g.setdefault("log", [])
    return g


def _log(world, g, what):
    g["log"].append({"t": world.clock(), "what": what[:140]})
    del g["log"][:-MAX_LOG]


def _slug(s):
    return "".join(ch if ch.isalnum() else "-" for ch in str(s).lower()).strip("-") or "x"


def _name(world, aid):
    ag = world.agentic
    try:
        return ag.explorer.name(aid)
    except Exception:
        return aid


# ------------------------------------------------------- crew objects (item 1)
UNIT_SUFFIXES = (".service", ".timer", ".socket", ".mount", ".target", ".path", ".slice", ".swap",
                 ".device", ".automount")
UNIT_TOOLS = ("systemctl", "journalctl", "service")
LIST_TOOLS = ("ss", "netstat", "lsof")
PKG_TOOLS = ("dpkg", "dpkg-query", "rpm", "rpmquery", "apt", "apt-get", "apt-cache", "snap",
             "pip", "pip3", "dnf", "yum", "pacman", "zypper")
BIN_TOOLS = ("file", "readelf", "objdump", "ldd", "nm", "strings", "getcap", "setcap", "capsh",
             "sha256sum")
DIR_TOOLS = ("ls", "find", "tree", "du", "df", "fd", "exa")
LOG_HINTS = ("/var/log/", ".log")
NET_PATHS = ("/proc/net/", "/sys/class/net/", "/sys/devices/virtual/net/")
BIN_DIRS = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/local/bin/", "/usr/local/sbin/",
            "/usr/lib/", "/lib/")
CFG_HINTS = (".conf", ".cfg", ".ini", ".yaml", ".yml", ".json", ".toml", ".list", ".rules",
             ".policy", ".cnf", ".env", ".profile", ".sh", "/etc/", "/.d/", "/default/", "/boot/")


def _looks_like_path(t):
    return t.startswith("/") or t.startswith("./") or t.endswith(UNIT_SUFFIXES)


def _targets(argv):
    """(tool, object) from a probe argv: the first path/unit-looking target,
    else the last non-flag target, else None."""
    tool = str(argv[0]) if argv else ""
    tg = [str(a) for a in argv[1:] if a and not str(a).startswith("-")]
    for t in tg:
        if _looks_like_path(t):
            return tool, t
    return tool, (tg[-1] if tg else None)


def kind_of(argv):
    """Brief item 1: the building kind comes from the argv, not the tool name
    alone. Order matters: unit -> port -> package -> binary -> dir -> log ->
    config -> file."""
    tool, obj = _targets(argv)
    joined = " ".join(str(a) for a in argv)
    if tool in UNIT_TOOLS or (obj or "").endswith(UNIT_SUFFIXES) or "/systemd/" in joined:
        return "daemon"
    if tool in LIST_TOOLS or (obj or "").startswith(NET_PATHS):
        return "port"
    if tool in PKG_TOOLS:
        return "package"
    if tool in BIN_TOOLS or (obj or "").startswith(BIN_DIRS):
        return "binary"
    if tool in DIR_TOOLS:
        return "vault"
    o = obj or ""
    if o.startswith("/var/log/") or o.endswith(LOG_HINTS):
        return "log"
    if o.startswith("/etc/") or o.endswith(CFG_HINTS) or "/.d/" in joined:
        return "config"
    return "file"


_RE_PEM = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----", re.S)
_RE_KV = re.compile(r"\b(pass(word)?|pwd|secret|token|api[_-]?key|authorization|credential)\b(\s*[=:]\s*)(\S+)",
                    re.I)
_RE_SSHKEY = re.compile(r"\bssh-(?:rsa|dss|ed25519)\s+[A-Za-z0-9+/=]{20,}")
_RE_AWS = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
_RE_BEARER = re.compile(r"\bbearer\s+[A-Za-z0-9._~+/-]+=*", re.I)
_RE_CRYPT = re.compile(r"\$(?:2[aby]|5|6|y|1)\$[^\s:]{12,}")


def _redact(text):
    """'Redacted, short': strip anything credential-shaped, collapse, cap."""
    t = _RE_PEM.sub("[redacted key]", text or "")
    t = _RE_KV.sub(lambda m: "%s%s[redacted]" % (m.group(1), m.group(3)), t)
    t = _RE_SSHKEY.sub("[redacted key]", t)
    t = _RE_AWS.sub("[redacted id]", t)
    t = _RE_BEARER.sub("bearer [redacted]", t)
    t = _RE_CRYPT.sub("[redacted hash]", t)
    return " ".join(t.split())[:DETAIL_LEN]


def crew_object(world, aid, prop_id, argv, home, res):
    """Brief item 1: a successful probe that read an object raises a building
    for THAT OBJECT in the character's district. Same object again -> update
    (seen counter, fresher learned excerpt), never a second building. Past CAP
    the oldest UNREFERENCED block folds into the district's '+N more' annex.
    Returns the building id, or None for a failed probe / unknown district."""
    argv = [str(a) for a in (argv or [])]
    if not argv or not (res or {}).get("ok"):
        return None
    district = "self:" + home
    if district not in world.s["districts"]:
        return None  # unknown district: record nothing, place nothing
    with world.lock:
        g = state(world)
        tool, obj = _targets(argv)
        obj = obj or " ".join(argv[:4]) or tool
        kind = kind_of(argv)
        now = world.clock()
        key = district + ":" + _slug(obj)
        rec = g["objects"].get(key)
        annex_bid = "growth:annex:" + _slug(district)
        if rec is not None and rec.get("folded"):
            rec["seen"] = rec.get("seen", 1) + 1  # folded: the annex holds it
            world._dirty = True
            return annex_bid
        if rec is None:
            n = sum(1 for r in g["objects"].values() if r.get("district") == district and not r.get("folded"))
            if n >= CAP:
                _fold(world, g, district)
            rec = {"by": aid, "district": district, "kind": kind, "label": obj, "seen": 0, "first": now}
            g["objects"][key] = rec
        rec["seen"] += 1
        rec["last"] = now
        bid = "growth:blk:" + _slug(district) + ":" + _slug(obj)
        rec["bid"] = bid
        world._upsert_building({"id": bid, "district": district, "kind": kind, "label": obj[:40], "z": 1,
                                "detail": {"by": _name(world, aid), "tool": tool, "argv": " ".join(argv)[:80],
                                           "tier": (res.get("tier") or "?"), "seen": rec["seen"],
                                           "learned": _redact(res.get("out") or "")}},
                               "crew:%s" % prop_id, now, aid)
        if rec["seen"] == 1:
            _log(world, g, "%s mapped %s in %s" % (_name(world, aid), obj, district))
            world.emit("note", "%s mapped %s" % (_name(world, aid), obj), aid, bid)
        world._dirty = True
        return bid


def _fold(world, g, district):
    """Brief item 1: past the cap, the oldest UNREFERENCED crew block folds
    into the district's '+N more' annex. Referenced = a chest still sits on
    it, so folding never orphans a chest."""
    referenced = {c.get("building") for c in world.s.get("chests", {}).values() if isinstance(c, dict)}
    cands = sorted((r for r in g["objects"].values()
                    if r.get("district") == district and not r.get("folded")),
                   key=lambda r: (r.get("first", 0), r.get("bid", "")))
    victim = next((r for r in cands if r.get("bid") not in referenced), None)
    if victim is None:
        return  # all referenced: let the plate overflow rather than orphan a chest
    victim["folded"] = True
    world.s["buildings"].pop(victim.get("bid"), None)
    annex = g["annex"].setdefault(district, {"folded": []})
    annex["folded"].append(victim.get("label") or "?")
    n = len(annex["folded"])
    _log(world, g, "%s folded %s into the annex" % (district, victim.get("label")))
    world._upsert_building({"id": "growth:annex:" + _slug(district), "district": district, "kind": "tower",
                            "label": ("+%d more" % n)[:40], "z": 2,
                            "detail": {"folded": n, "names": ", ".join(annex["folded"][:8])[:120]}},
                           "growth", world.clock(), None)


# ------------------------------------------------------------------ district signals
def findings(world, chests):
    """Real new chests raise their district's signal level; past the threshold a
    signal mast appears. Called from World.apply with the world lock held."""
    with world.lock:
        g = state(world)
        changed = False
        for c in chests or []:
            if not isinstance(c, dict):
                continue
            key = c.get("key") or ""
            if key.startswith("hyp:") or not (c.get("title") or "").strip():
                continue  # hypotheses are suspicions, not findings
            did = c.get("district")
            if not did or did not in world.s["districts"]:
                continue
            g["signals"][did] = g["signals"].get(did, 0) + 1
            changed = True
            if g["signals"][did] == SIGNAL_THRESHOLD:
                _log(world, g, "%s passed the signal threshold (%d findings)" % (did, g["signals"][did]))
                world.emit("note", "The signal in %s is strong: %d real findings" % (did, g["signals"][did]),
                           None, "growth:sig:" + _slug(did))
            if g["signals"][did] >= SIGNAL_THRESHOLD:
                bid = "growth:sig:" + _slug(did)
                detail = {"n": g["signals"][did], "district": did}
                world._upsert_building({"id": bid, "district": did, "kind": "signal",
                                        "label": ("Signal: %s" % did.split(":", 1)[-1])[:40], "z": 2,
                                        "detail": detail}, "growth", world.clock(), None)
        if changed:
            world._dirty = True


# ------------------------------------------------------------------ beacons
def beacon(world, tid, title, district):
    """A learned test that fired raises (or re-lights) a permanent sensor
    building in `self:<district>` (brief item 2: kind `sensor`, runs hourly
    via the agentic learned runner)."""
    with world.lock:
        g = state(world)
        did = "self:" + (district or "kernel")
        if did not in world.s["districts"]:
            return None
        rec = g["beacons"].get(tid)
        bid = "growth:sensor:" + _slug(tid)
        if rec:
            rec["lit"] = rec.get("lit", 1) + 1
        else:
            rec = {"title": (title or tid)[:80], "lit": 1, "t": world.clock()}
            g["beacons"][tid] = rec
        detail = {"title": rec["title"], "lit": rec["lit"], "tid": tid}
        world._upsert_building({"id": bid, "district": did, "kind": "sensor",
                                "label": ("Sensor: %s" % rec["title"])[:40], "z": 1, "detail": detail},
                               "growth", world.clock(), None)
        if rec["lit"] == 1:
            _log(world, g, "A sensor now watches %s: %s" % (did, rec["title"]))
            world.emit("note", "A sensor is watching %s: the test holds" % did, None, bid)
        world._dirty = True
        return bid


# ------------------------------------------------------------------ confirmed hypotheses
def confirm(world, hid):
    """A confirmed hypothesis upgrades a building in the hypothesis's district:
    the district's signal mast if there is one, else its newest building."""
    with world.lock:
        g = state(world)
        if hid in g["confirmed"]:
            return g["confirmed"][hid].get("building")  # idempotent
        h = (world.s["data"].get("hypotheses") or {}).get(hid) or {}
        did = "self:" + (h.get("district") or "kernel")
        if did not in world.s["districts"]:
            return None
        target = None
        # Brief item 1: a confirmed hypothesis upgrades the building the
        # discovery produced -- the crew block for that object -- first.
        cands = [b for b in world.s["buildings"].values()
                 if b["district"] == did and not b.get("gone") and b["id"].startswith("growth:")]
        if cands:
            target = max(cands, key=lambda b: (b.get("born", 0), b["id"]))
        for kind in ("signal", "sensor", "watchtower", "beacon"):
            cands = [b for b in world.s["buildings"].values()
                     if b["district"] == did and b.get("kind") == kind and not b.get("gone")]
            if cands:
                target = min(cands, key=lambda b: b["id"])
                break
        if target is None:
            cands = [b for b in world.s["buildings"].values() if b["district"] == did and not b.get("gone")]
            if not cands:
                return None
            target = max(cands, key=lambda b: (b.get("born", 0), b["id"]))
        old = dict(target.get("detail") or {})
        old["confirmed"] = True
        old["confirmed_by"] = hid
        old["confirmed_n"] = old.get("confirmed_n", 0) + 1
        world._upsert_building({"id": target["id"], "district": did, "label": target.get("label", ""),
                                "detail": old}, "growth", world.clock(), h.get("by"))
        g["confirmed"][hid] = {"district": did, "building": target["id"], "t": world.clock()}
        _log(world, g, "Hypothesis %s confirmed: %s upgraded" % (hid, target["id"]))
        world._dirty = True
        return target["id"]


def cve_mark(world, pkg, cve, sev):
    """Brief item 3: a CVE `likely` verdict marks the package building (the
    PACKAGES rack the inventory recipe raised in self:filesystem). No rack,
    no mark -- we never invent a building."""
    with world.lock:
        b = world.s["buildings"].get("self:fs:pkgs")
        if b is None or b.get("gone"):
            return None
        det = b.setdefault("detail", {})
        marks = det.setdefault("cve_likely", {})
        marks[pkg] = {"cve": cve, "sev": sev}
        g = state(world)
        _log(world, g, "CVE %s marked on the packages rack: %s" % (cve, pkg))
        world._dirty = True
        return b["id"]


def seal_mark(world, chest):
    """H30 item 3: a sealed chest raises a permanent monument structure in its
    district (kind `seal`; critical/high are taller: z=3, else z=1) and records
    the seal on the Wall of Sealed -- the documented snapshot key
    g["wall"]["seals"][chest_id] = {chest, title, sev, district, t, by,
    sealed_at, building}. Idempotent per chest."""
    with world.lock:
        g = state(world)
        cid = chest["id"]
        seals = g["wall"].setdefault("seals", {})
        if cid in seals:
            return seals[cid].get("building")
        did = chest.get("district")
        if did not in world.s["districts"]:
            did = "self:kernel" if "self:kernel" in world.s["districts"] else min(world.s["districts"])
        sev = (chest.get("severity") or "medium").lower()
        rec = {"chest": cid, "title": (chest.get("title") or cid)[:80], "sev": sev,
               "district": did, "t": world.clock(), "by": chest.get("found_by"),
               "sealed_at": chest.get("sealed_at")}
        rec["building"] = "growth:seal:" + _slug(cid)
        seals[cid] = rec
        world._upsert_building({"id": rec["building"], "district": did, "kind": "seal",
                                "label": ("Sealed: %s" % rec["title"])[:40],
                                "z": 3 if sev in ("critical", "high") else 1,
                                "detail": dict(rec)}, "growth", world.clock(), chest.get("found_by"))
        _log(world, g, "Breach sealed in %s: %s -- the Wall of Sealed grows" % (did, rec["title"]))
        world.emit("note", "The Wall of Sealed grows: %s is sealed." % rec["title"],
                   chest.get("found_by"), rec["building"])
        wall_mark(world)
        world._dirty = True
        return rec["building"]


WALL_ID = "growth:wall"
WALL_Z_CAP = 6


def wall_mark(world):
    """H30 review gap 1: ONE permanent Wall of Sealed monument per city, in
    the kernel district. Created on the first seal, recomputed on every
    seal, idempotent: label 'Wall of Sealed (N)', z grows with the seal
    count (capped at WALL_Z_CAP), detail = {count, seals: 5 newest}."""
    with world.lock:
        g = state(world)
        seals = g["wall"].setdefault("seals", {})
        did = "self:kernel" if "self:kernel" in world.s["districts"] else min(world.s["districts"])
        n = len(seals)
        newest = sorted(seals.values(),
                        key=lambda r: float(r.get("sealed_at") or r.get("t") or 0),
                        reverse=True)[:5]
        rec = {"id": WALL_ID, "district": did, "kind": "wall",
               "label": "Wall of Sealed (%d)" % n,
               "z": max(1, min(n, WALL_Z_CAP)),
               "detail": {"count": n, "seals": newest}}
        world._upsert_building(rec, "growth", world.clock(), None)
        b = world.s["buildings"].get(WALL_ID)
        if b is not None:
            # _upsert_building refreshes only label/detail on updates; z must follow the count.
            b["z"] = rec["z"]
        world._dirty = True
        return WALL_ID