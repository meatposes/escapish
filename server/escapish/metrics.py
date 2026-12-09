"""Metrics: what the Rules Council reads (docs/GAME_SYSTEMS.md §4).

Counters live in world.s["metrics"] (persisted with the world):
  checks[key]   fired / accepted (+ the human's justifications) / fix_claimed /
                fixed_verified / verify_failed / reopened / auto_resolved
  recipes[id]   runs / changed (output hash differs from the previous run) /
                unchanged_streak / last_change
Per-agent proposal outcomes are derived from world.s["proposals"] on demand.
Pure functions over the state dict; World calls the small recorder hooks
under its lock (apply / reconcile / chest_action).
"""
import hashlib
import json

OPEN = ("new", "opened", "reopened", "fix_pending")
MAX_JUSTIFICATIONS = 10
CHECK_FIELDS = ("fired", "accepted", "fix_claimed", "fixed_verified", "verify_failed", "reopened", "auto_resolved")


def state(s):
    m = s.setdefault("metrics", {})
    m.setdefault("since", None)
    m.setdefault("checks", {})
    m.setdefault("recipes", {})
    return m


def _check(s, key):
    c = state(s)["checks"].setdefault(key, {})
    for f in CHECK_FIELDS:
        c.setdefault(f, 0)
    c.setdefault("justifications", [])
    return c


def output_hash(update):
    """Stable hash of a recipe's parsed output (data + buildings; the chatty `say` line is ignored)."""
    body = {"data": update.get("data") or {}, "buildings": update.get("buildings") or []}
    return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()[:16]


# ------------------------------------------------------------------ recorder hooks (called by World)
def recipe_run(s, recipe_id, update, now):
    m = state(s)
    if m["since"] is None:
        m["since"] = now
    r = m["recipes"].setdefault(recipe_id, {"runs": 0, "changed": 0, "unchanged_streak": 0, "hash": None,
                                            "last_change": None, "last_run": None})
    h = output_hash(update)
    r["runs"] += 1
    if r["hash"] is not None and h != r["hash"]:
        r["changed"] += 1
        r["unchanged_streak"] = 0
        r["last_change"] = now
    elif r["hash"] is not None:
        r["unchanged_streak"] += 1
    else:
        r["last_change"] = now
    r["hash"] = h
    r["last_run"] = now


def statuses(s):
    """Chest statuses before a reconcile (cid -> status)."""
    return {cid: c["status"] for cid, c in s["chests"].items()}


def after_reconcile(s, before, now):
    """Diff chest statuses across a reconcile into per-key counters."""
    m = state(s)
    if m["since"] is None:
        m["since"] = now
    for cid, c in s["chests"].items():
        was, st = before.get(cid), c["status"]
        if was == st:
            continue
        k = _check(s, c["key"])
        if was is None:
            k["fired"] += 1
            k["last_fired"] = now
        elif st == "reopened":
            k["reopened"] += 1
            k["fired"] += 1
            k["last_fired"] = now
        elif st == "verified":
            k["fixed_verified" if was == "fix_pending" else "auto_resolved"] += 1
        elif was == "fix_pending" and st == "opened":
            k["verify_failed"] += 1


def on_action(s, c, action, now):
    """The human triaged a chest: accept (with its justification) or claim a fix."""
    k = _check(s, c["key"])
    if action == "accept":
        k["accepted"] += 1
        k["justifications"].append({"t": now, "text": (c.get("justification") or "")[:300], "chest": c["id"],
                                    "severity": c.get("severity")})
        del k["justifications"][:-MAX_JUSTIFICATIONS]
    elif action == "fix":
        k["fix_claimed"] += 1


# ------------------------------------------------------------------ derived views
def tool_of(p):
    argv = p.get("argv") or []
    if argv:
        return str(argv[0]).rsplit("/", 1)[-1][:40]
    return p.get("kind") or "?"


def agent_outcomes(s):
    """Per agent: proposal outcomes, plus per-tool tallies (what the Council reads for playbook amendments)."""
    out = {}
    for p in (s.get("proposals") or {}).values():
        a = out.setdefault(p.get("by") or "?", {"total": 0, "approved": 0, "rejected": 0, "denied": 0, "blocked": 0,
                                                "expired": 0, "done": 0, "tools": {}})
        st = p.get("status")
        a["total"] += 1
        dec = p.get("decision") or {}
        if dec.get("choice") in ("once", "always"):
            a["approved"] += 1
        if st in ("rejected", "denied", "blocked", "expired", "done"):
            a[st] += 1
        t = a["tools"].setdefault(tool_of(p), {"total": 0, "denied": 0, "rejected": 0, "approved": 0})
        t["total"] += 1
        if st in ("denied", "rejected"):
            t[st] += 1
        elif dec.get("choice") in ("once", "always"):
            t["approved"] += 1
    return out


def agent_stats(s, aid):
    """agents[].stats {approved, rejected, denied, learned, confirmed, refuted, novel} (GAME_SYSTEMS §3)."""
    o = agent_outcomes(s).get(aid) or {}
    data = s.get("data") or {}
    hyps = [h for h in (data.get("hypotheses") or {}).values() if h.get("by") == aid]
    novel = 0
    for c in s["chests"].values():
        if c["key"].startswith("learned:"):
            t = (data.get("learned_tests") or {}).get(c["key"][8:]) or {}
            novel += 1 if t.get("by") == aid else 0
    return {"approved": o.get("approved", 0), "rejected": o.get("rejected", 0), "denied": o.get("denied", 0),
            "learned": sum(1 for t in (data.get("learned_tests") or {}).values() if t.get("by") == aid),
            "confirmed": sum(1 for h in hyps if h.get("confirmed")), "refuted": sum(1 for h in hyps if h.get("refuted")),
            "novel": novel}


def summary(s):
    """Small public summary for the snapshot."""
    m = state(s)
    ch = m["checks"].values()
    return {"since": m["since"], "checks": len(m["checks"]), "recipes": len(m["recipes"]),
            "fired": sum(c.get("fired", 0) for c in ch), "accepted": sum(c.get("accepted", 0) for c in ch),
            "fixed_verified": sum(c.get("fixed_verified", 0) for c in ch),
            "reopened": sum(c.get("reopened", 0) for c in ch),
            "recipe_runs": sum(r["runs"] for r in m["recipes"].values()),
            "recipe_changes": sum(r["changed"] for r in m["recipes"].values())}
