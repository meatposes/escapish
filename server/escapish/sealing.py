"""H30: Sealed Breaches - the remediation loop (server side).

A finding chest can be RE-VERIFIED after the player fixed the real problem on
the host themselves (the game never writes). The server re-runs exactly the
probes that raised the finding - through the EXISTING run paths only (the jail
for T1 argvs; the same argvs_for/jail.run/parse/apply composition the crew
agents use for catalog recipes; learned.run_test for learned tests) - and then
asks whether the finding is still live. Finding gone -> the chest becomes
SEALED forever: a permanent structure in its district, XP for the finder, and
an entry on the Wall of Sealed (items 2-3 build on the "sealed" status set here).

Safety: only argvs that still pass the prescreen as T1 may re-run. Anything
blocked or T2/T3 is refused with outcome "unknown". No new execution path, no
prescreen bypass, no shell.
"""
from escapish import agentic as agentic_mod, checks, city_growth, jail, learned, recipes, vetting

REVERIFY_GAP_S = 300  # once per 5 min per chest, like the other admin routes
BIG = ("high", "critical")


def _norm(t):
    return " ".join(str(t or "").split())


def _finder(world, key):
    """The crew member who found this chest, if one is attributable."""
    with world.lock:
        d = world.s.get("data") or {}
        if key.startswith("find:"):
            f = (d.get("agent_findings") or {}).get(key[5:]) or {}
            return f.get("by")
        if key.startswith("learned:"):
            t = (d.get("learned_tests") or {}).get(key[8:]) or {}
            return t.get("by")
    return None


def source_of(world, chest):
    """Map a chest back to the source that raised it (brief item 1).

    Returns (kind, id): "find" (crew finding in agent_findings), "learned"
    (learned test), "hyp" (hypothesis - never a probe, so never re-runnable),
    "catalog" (a checks.py finding raised by the recipes in chest["deps"]), or
    ("unknown", reason) when the source is gone.
    """
    key = chest.get("key") or ""
    d = world.data()
    if key.startswith("find:"):
        if (d.get("agent_findings") or {}).get(key[5:]):
            return "find", key[5:]
        return "unknown", "finding source is gone"
    if key.startswith("learned:"):
        if (d.get("learned_tests") or {}).get(key[8:]):
            return "learned", key[8:]
        return "unknown", "learned test source is gone"
    if key.startswith("hyp:"):
        return "hyp", key[4:]
    if chest.get("deps"):
        return "catalog", list(chest["deps"])
    return "unknown", "no recipe deps recorded"


def _prescreen(argv, key):
    """The T1 gate: only argvs that still pass the prescreen as T1 may re-run.
    None when allowed, else the refusal reason."""
    ps = vetting.prescreen(argv, "re-verify: " + (key or "")[:60])
    if not ps["ok"]:
        return "blocked by prescreen: " + "; ".join(ps["reasons"])
    if ps["tier"] != "T1":
        return "tier %s: only T1 probes can be re-verified" % ps["tier"]
    return None


def _recheck(world, chest, key):
    """Re-run the source probes and re-run the check. Never raises.
    -> {"ok": probes ran, "sealed": finding is gone, "error": reason}"""
    d = world.data()
    if key.startswith("find:"):
        fid = key[5:]
        f = (d.get("agent_findings") or {}).get(fid)
        if not f or not f.get("argv"):
            return {"ok": False, "sealed": False, "error": "finding source is gone"}
        why = _prescreen(f["argv"], key)
        if why:
            return {"ok": False, "sealed": False, "error": why}
        x = jail.run(vetting.prescreen(f["argv"], "re-verify: " + key[:60])["argv"])
        if not x["ok"]:
            return {"ok": False, "sealed": False, "error": "probe failed (rc %s)" % x["rc"]}
        gone = _norm(f.get("quote")) not in _norm(x["out"])
        if gone:
            with world.lock:
                finds = dict(world.s["data"].get("agent_findings") or {})
                if fid in finds:
                    finds[fid] = dict(finds[fid], resolved=world.clock())
                world.apply("find:" + fid, {"data": {"agent_findings": finds}}, None, None)
        return {"ok": True, "sealed": gone, "error": None}
    if key.startswith("learned:"):
        tid = key[8:]
        t = (d.get("learned_tests") or {}).get(tid)
        if not t:
            return {"ok": False, "sealed": False, "error": "learned test source is gone"}
        if not t.get("recipe"):
            why = _prescreen(t["argv"], key)
            if why:
                return {"ok": False, "sealed": False, "error": why}
        # sandbox=None: a T2 learned test can never run here; the T1 gate above
        # already refused anything riskier. Recipe-based tests run through the jail.
        r = learned.run_test(t, None, d, vetting.prescreen)
        if not r.get("ok"):
            return {"ok": False, "sealed": False, "error": r.get("error") or "test failed"}
        return {"ok": True, "sealed": not r.get("fired"), "error": None}
    if key.startswith("hyp:"):
        return {"ok": False, "sealed": False, "error": "hypotheses are not probes; they are adjudicated"}
    # catalog chest: re-run every dep recipe through the existing run path
    # (argvs_for -> jail.run per argv -> parse -> apply), exactly like the crew.
    for rid in chest.get("deps") or []:
        r = recipes.BY_ID.get(rid)
        if r is None:
            return {"ok": False, "sealed": False, "error": "recipe %s is gone" % rid}
        results = []
        for argv in recipes.argvs_for(r, d):
            why = _prescreen(argv, key)
            if why:
                return {"ok": False, "sealed": False, "error": why}
            x = jail.run(vetting.prescreen(argv, "re-verify: " + key[:60])["argv"])
            if not x["ok"]:
                return {"ok": False, "sealed": False,
                        "error": "probe %s failed (rc %s)" % (rid, x["rc"])}
            results.append(x)
        world.apply(rid, r["parse"](results, d), None, r["district"])
    live = {f["key"] for f in checks.run_all(world.data())}
    return {"ok": True, "sealed": key not in live, "error": None}


def _seal(world, cid):
    """The finding is gone: seal the chest forever (items 2-3 extend this)."""
    with world.lock:
        c = world.s["chests"].get(cid)
        if c is None:
            return 404, {"error": "no such chest"}
        if c["status"] == "sealed":
            return 409, {"error": "already sealed"}
        c["status"] = "sealed"
        now = world.clock()
        c["sealed_at"] = now
        c["last_checked"] = now
        c["verify_failed"] = None
        if not c.get("found_by"):
            c["found_by"] = _finder(world, c["key"])
        world.emit("chest", "SEALED: %s" % (c.get("title") or cid), c.get("found_by"), cid)
        # H30 item 3: permanent structure in the district, Wall of Sealed entry,
        # XP for the finder (RLock makes the nested city_growth/agentic calls safe).
        city_growth.seal_mark(world, c)
        ag = getattr(world, "agentic", None)
        if ag is not None and c.get("found_by"):
            ag.xp(c["found_by"], agentic_mod.XP["sealed"], "sealed a breach", cid)
        world._dirty = True
        return 200, {"ok": True, "outcome": "sealed", "chest": world._public_chest(c)}


def reverify(world, cid):
    """Admin-driven RE-VERIFY (brief item 1). -> (http_code, payload).

    Outcomes: "sealed" (finding absent), "still_open" (present; last_checked
    recorded), "unknown" (probe failed or the source cannot be re-run: why is
    given). Rate limited per chest. T1 only, existing run paths only.
    """
    with world.lock:
        c = world.s["chests"].get(cid)
        if c is None:
            return 404, {"error": "no such chest"}
        if c["status"] == "sealed":
            return 409, {"error": "already sealed", "chest": world._public_chest(c)}
        now = world.clock()
        last = c.get("reverify_at") or 0
        if now - last < REVERIFY_GAP_S:
            return 429, {"error": "rate limited: re-verified recently", "code": "rate_limited",
                         "retry_in": int(REVERIFY_GAP_S - (now - last)) + 1}
        c["reverify_at"] = now
        world._dirty = True
        key = c.get("key") or ""
    out = _recheck(world, c, key)
    with world.lock:
        c = world.s["chests"].get(cid)
        if c is None:
            return 404, {"error": "no such chest"}
        c["last_checked"] = world.clock()
        world._dirty = True
        if out["sealed"]:
            return _seal(world, cid)
        payload = {"ok": True, "outcome": "still_open" if out["ok"] else "unknown",
                   "chest": world._public_chest(c)}
        if out.get("error"):
            payload["error"] = out["error"]
            world.emit("note", "Re-verify of %s: unknown (%s)"
                       % ((c.get("title") or cid)[:60], out["error"][:80]), None, cid)
        return 200, payload