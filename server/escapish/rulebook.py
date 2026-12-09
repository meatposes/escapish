"""The living Rulebook and the Rules Council (docs/GAME_SYSTEMS.md §4).

world.s["rulebook"] = {version, rules, pending: [Amendment], history: [entry], amend_n, last_review, reviews}
rules = {severity_overrides: {key_pattern: {severity, context?, reason, from?}},
         refresh: {recipe_id: seconds (300..86400)},
         playbook_amendments: {persona: [text]},
         retired_learned: [test id],
         retired_findings: [{id, title}],
         quest_templates: [{goal_type, title, story}]}
Amendment = {id, kind: severity|refresh|playbook|retire|quest_template, diff, rationale, evidence{numbers},
             risk, minor, by, status: pending|applied|rejected|rolled_back, created, decided?, version?}

The rules are always RE-DERIVED from the applied amendments in history order,
so a rollback is exact. Overlays: severity overrides + retirements change
finding severity in World.reconcile; refresh overrides change when agents
re-run a recipe; playbook amendments are appended to explorer prompts.
Safety gates (jail, prescreen, tiers, sandbox, subnets, autonomy) are NOT in
the Rulebook and nothing here can reach them.

Rules of the Rulebook itself:
  - severity changes NEVER auto-apply; lowering one needs the human;
  - only minor amendments (refresh within bounds, playbook wording) may
    auto-apply, and only when cfg [rulebook] auto_apply_minor = true;
  - the Council's numbers are computed here, deterministically; the LLM
    (as REF HOUND) only writes rationale/risk text and playbook wording.
"""
import copy
import fnmatch
import json
import math
import re
import threading
import time

from . import checks, llm, metrics

KINDS = ("severity", "refresh", "playbook", "retire", "quest_template")
REFRESH_MIN, REFRESH_MAX = 300, 86400
DEFAULTS = {"auto_apply_minor": False, "review_every_hours": 24, "min_runs": 6, "max_per_review": 6, "slow_factor_max": 4, "accept_threshold": 3,
            "deny_threshold": 3, "quests": True}
PATTERN_RE = re.compile(r"^[A-Za-z0-9_.:/@+\-]{2,}[A-Za-z0-9_.:/@+\-*?\[\]]*$")  # >= 2 literal chars before any wildcard
TEXT_RE = re.compile(r"[\x00-\x1f<>`{}]")
GOAL_TYPES = ("chests_resolved", "severity_below", "learned_tests", "ally_confirmed")
REJECT_COOLDOWN_S = 7 * 86400
MAX_HISTORY = 200
BUDGET_WAIT_TRIES, BUDGET_WAIT_S = 15, 2.0


def settings(cfg):
    r = dict(DEFAULTS)
    r.update((cfg or {}).get("rulebook") or {})
    return r


def empty_rules():
    return {"severity_overrides": {}, "refresh": {}, "playbook_amendments": {}, "retired_learned": [],
            "retired_findings": [], "quest_templates": []}


def state(s):
    rb = s.setdefault("rulebook", {})
    rb.setdefault("version", 0)
    rb.setdefault("rules", empty_rules())
    # H42 item 6: a rules file written before a key existed crashed on direct
    # indexing (KeyError 'retired_findings' in the review thread, ~515); default
    # every rules key the code reads, on load. empty_rules() is fresh per call,
    # so two loaded states never share a mutable default.
    rules = rb["rules"]
    if isinstance(rules, dict):
        for k, v in empty_rules().items():
            rules.setdefault(k, v)
    rb.setdefault("pending", [])
    rb.setdefault("history", [])
    rb.setdefault("amend_n", 0)
    rb.setdefault("last_review", None)
    rb.setdefault("reviews", [])
    return rb


def clean_text(t, n=240):
    return " ".join(TEXT_RE.sub(" ", str(t or "")).split())[:n]


# ------------------------------------------------------------------ validation
def validate(kind, diff):
    """-> (clean diff, None) or (None, reason). The ONLY gate an amendment's diff passes through."""
    from . import recipes
    if kind not in KINDS or not isinstance(diff, dict):
        return None, "unknown amendment kind"
    if kind == "severity":
        pat = str(diff.get("key") or "")
        if not PATTERN_RE.match(pat) or len(pat) > 120:
            return None, "key pattern must start with >= 2 literal characters (no bare wildcards)"
        sev = diff.get("severity")
        if sev is not None and sev not in checks.SEV_ORDER:
            return None, "severity must be one of %s" % "|".join(checks.SEV_ORDER)
        ctx = diff.get("context")
        if ctx is not None:
            if not isinstance(ctx, list) or not ctx or len(ctx) > 12:
                return None, "context must be a list of 1-12 exact names (or image digests)"
            ctx = [clean_text(c, 80).lower() for c in ctx if clean_text(c, 80)]
            if not ctx:
                return None, "context must be a list of 1-12 exact names (or image digests)"
        frm = diff.get("from") if diff.get("from") in checks.SEV_ORDER else None
        return {"key": pat, "severity": sev, "context": ctx, "from": frm}, None
    if kind == "refresh":
        rid = str(diff.get("recipe") or "")
        if rid not in recipes.BY_ID:
            return None, "unknown recipe"
        sec = diff.get("seconds")
        if sec is not None:
            if not isinstance(sec, (int, float)) or isinstance(sec, bool):
                return None, "seconds must be a number"
            sec = int(sec)
            if not REFRESH_MIN <= sec <= REFRESH_MAX:
                return None, "refresh must stay within %d..%d seconds" % (REFRESH_MIN, REFRESH_MAX)
        return {"recipe": rid, "seconds": sec, "from": int(diff.get("from") or recipes.BY_ID[rid]["every"])}, None
    if kind == "playbook":
        pid = str(diff.get("persona") or "")
        if not llm.playbook(pid):
            return None, "unknown persona"
        text = clean_text(diff.get("add"))
        if len(text) < 8:
            return None, "playbook text too short"
        return {"persona": pid, "add": text}, None
    if kind == "retire":
        tid = str(diff.get("learned") or "")
        if tid:
            if not re.match(r"^learned-\d{1,6}$", tid):
                return None, "retire needs a learned test id"
            return {"learned": tid}, None
        fid = str(diff.get("finding") or "")
        if not re.match(r"^\d{1,6}$", fid):
            return None, "retire needs a learned test id or a crew finding id (digits)"
        clean = {"finding": fid}
        t = clean_text(diff.get("title"), 90)
        if t:
            clean["title"] = t
        return clean, None
    t = diff.get("template") if isinstance(diff.get("template"), dict) else {}
    if t.get("goal_type") not in GOAL_TYPES:
        return None, "quest template needs a known goal_type"
    title, story = clean_text(t.get("title"), 60), clean_text(t.get("story"), 240)
    if not title or not story:
        return None, "quest template needs a title and a story"
    return {"template": {"goal_type": t["goal_type"], "title": title, "story": story}}, None


# Probes whose freshness IS the security signal: slowing them is never "minor" (always needs the human).
SECURITY_RECIPES = {"listen", "sshd", "passwd", "sensitive", "etc", "ssh_dir", "home", "docker_sock", "docker_ps",
                    "docker_inspect", "auth_log", "crontab_sys", "cron_dirs", "user_crontab", "timers", "firewall",
                    "rdp", "smb", "defender", "sysctl", "established", "arp"}


def is_minor(kind, diff):
    if kind == "refresh":
        sec = diff.get("seconds")
        if sec is None or not REFRESH_MIN <= sec <= REFRESH_MAX:
            return False
        slows = sec > int(diff.get("from") or 0)
        return not (slows and diff.get("recipe") in SECURITY_RECIPES)
    return kind == "playbook"


def lowers_severity(kind, diff):
    if kind == "retire":
        return True
    if kind != "severity":
        return False
    if diff.get("severity") is None:  # removing an override can lower too: treat as lowering
        return True
    frm = diff.get("from")
    return frm is None or checks.SEV_ORDER.index(diff["severity"]) < checks.SEV_ORDER.index(frm)


# ------------------------------------------------------------------ derive / apply / rollback
def apply_diff(rules, kind, diff, reason=""):
    if kind == "severity":
        if diff["severity"] is None:
            rules["severity_overrides"].pop(diff["key"], None)
        else:
            o = {"severity": diff["severity"], "reason": reason[:240]}
            if diff.get("context"):
                o["context"] = list(diff["context"])
            if diff.get("from"):
                o["from"] = diff["from"]
            rules["severity_overrides"][diff["key"]] = o
    elif kind == "refresh":
        if diff["seconds"] is None:
            rules["refresh"].pop(diff["recipe"], None)
        else:
            rules["refresh"][diff["recipe"]] = diff["seconds"]
    elif kind == "playbook":
        lst = rules["playbook_amendments"].setdefault(diff["persona"], [])
        if diff["add"] not in lst:
            lst.append(diff["add"])
    elif kind == "retire":
        if "finding" in diff:
            rec = {"id": diff["finding"], "title": diff.get("title") or ""}
            if not any(r.get("id") == rec["id"] for r in rules["retired_findings"]):
                rules["retired_findings"].append(rec)
        elif diff["learned"] not in rules["retired_learned"]:
            rules["retired_learned"].append(diff["learned"])
    elif kind == "quest_template":
        rules["quest_templates"].append(dict(diff["template"]))
    return rules


def derive(rb):
    """Rules = every amendment still 'applied', folded in the order it was applied."""
    rules = empty_rules()
    by_id = {a["id"]: a for a in rb.get("applied", [])}
    for h in rb["history"]:
        if h.get("action") != "apply":
            continue
        a = by_id.get(h["amendment"])
        if a and a["status"] == "applied":
            apply_diff(rules, a["kind"], a["diff"], a.get("rationale", ""))
    return rules


def sync(world):
    """Push the derived rules to where they're read."""
    rb = state(world.s)
    llm._AMENDMENTS.clear()
    llm._AMENDMENTS.update(copy.deepcopy(rb["rules"]["playbook_amendments"]))
    # H44 item 5: the check pipeline only sees data - push the retired-learned list there so a
    # retired test stops running and stops producing chests; a rollback removes it again.
    with world.lock:  # agents deepcopy data under this lock; adding a key mid-copy crashes them
        d = world.s.get("data")
        if isinstance(d, dict):
            d["retired_learned"] = list(rb["rules"].get("retired_learned") or [])


def _commit(world, a, by, now):
    rb = state(world.s)
    rb["version"] += 1
    a.update(status="applied", version=rb["version"], decided=now, approved_by=by)
    rb.setdefault("applied", []).append(a)
    rb["history"].append({"version": rb["version"], "action": "apply", "amendment": a["id"], "kind": a["kind"],
                          "diff": copy.deepcopy(a["diff"]), "by": by, "t": now})
    del rb["history"][:-MAX_HISTORY]
    rb["rules"] = derive(rb)
    sync(world)
    world.emit("rulebook", "Rulebook v%d: %s (%s)" % (rb["version"], describe(a), "approved by you" if by == "you"
                                                       else "auto-applied minor"), "referee", a["id"])
    world._dirty = True


def describe(a):
    d, k = a["diff"], a["kind"]
    if k == "severity":
        way = ""
        if d.get("from") and d["severity"]:
            delta = checks.SEV_ORDER.index(d["severity"]) - checks.SEV_ORDER.index(d["from"])
            way = " (LOWER)" if delta < 0 else " (RAISE)" if delta > 0 else ""
        return "%s %s -> %s%s%s" % (d["key"], d.get("from") or "default", d["severity"] or "(default)", way,
                                    (" when " + "/".join(d["context"])) if d.get("context") else "")
    if k == "refresh":
        return "refresh %s %s -> %s" % (d["recipe"], _dur(d.get("from")), _dur(d["seconds"]) if d["seconds"] else "default")
    if k == "playbook":
        return "%s playbook += %s" % (d["persona"], d["add"][:60])
    if k == "retire":
        if "finding" in d:
            return "retire crew finding find:%s (false alarm)" % d["finding"]
        return "retire learned test %s" % d["learned"]
    return "quest template %s" % d["template"]["title"]


def _dur(s):
    if not s:
        return "?"
    return "%dh" % (s // 3600) if s >= 3600 and s % 3600 == 0 else "%dm" % (s // 60)


def propose(world, cfg, kind, diff, rationale="", evidence=None, risk="", by="referee", policy=False):
    """Add a pending amendment (validated). Minor ones auto-apply when cfg allows. -> (amendment, None) | (None, why)"""
    clean, why = validate(kind, diff)
    if clean is None:
        return None, why
    with world.lock:
        rb = state(world.s)
        rb["amend_n"] += 1
        now = world.clock()
        a = {"id": "amd-%04d" % rb["amend_n"], "kind": kind, "diff": clean, "rationale": clean_text(rationale, 600),
             "evidence": {k: v for k, v in (evidence or {}).items() if isinstance(v, (int, float, str))},
             "risk": clean_text(risk, 400), "minor": is_minor(kind, clean), "by": by, "status": "pending",
             "created": now, "lowers": lowers_severity(kind, clean)}
        a["summary"] = describe(a)
        if a["minor"] and not a["lowers"] and settings(cfg).get("auto_apply_minor"):
            _commit(world, a, "auto", now)
            return a, None
        if policy:  # H44 item 5: crew policy retirements - committed through the same ledger
            # (quiet, no question), reversible via rollback like any amendment.
            _commit(world, a, "policy", now)
            return a, None
        rb["pending"].append(a)
        world.emit("rulebook", "Rules Council proposes: %s" % a["summary"], "referee", a["id"])
        world._dirty = True
        return a, None


def decide(world, aid, choice, edit=None):
    """The human approves (optionally with an edited diff) or rejects a pending amendment. -> (code, body)"""
    if choice not in ("approve", "reject"):
        return 400, {"error": "choice must be approve or reject"}
    with world.lock:
        rb = state(world.s)
        a = next((x for x in rb["pending"] if x["id"] == aid), None)
        if a is None:
            return 404, {"error": "no such pending amendment"}
        now = world.clock()
        if choice == "reject":
            rb["pending"].remove(a)
            a.update(status="rejected", decided=now)
            rb.setdefault("rejected", []).append(a)
            del rb["rejected"][:-100]
            world.emit("rulebook", "Rulebook: you rejected %s" % a["summary"], None, a["id"])
            world._dirty = True
            return 200, {"ok": True, "amendment": a, "version": rb["version"]}
        if edit is not None:
            if not isinstance(edit, dict):
                return 400, {"error": "edit must be an object (fields of the diff)"}
            merged = dict(a["diff"], **{k: v for k, v in edit.items() if k in a["diff"] or k in ("context", "add")})
            for fixed in ("key", "recipe", "persona", "learned", "finding", "from"):  # the target never changes by edit
                if fixed in a["diff"]:
                    merged[fixed] = a["diff"][fixed]
            clean, why = validate(a["kind"], merged)
            if clean is None:
                return 400, {"error": why}
            a["diff"], a["edited"] = clean, True
            a["minor"], a["lowers"] = is_minor(a["kind"], clean), lowers_severity(a["kind"], clean)
            a["summary"] = describe(a)
        rb["pending"].remove(a)
        _commit(world, a, "you", now)
        return 200, {"ok": True, "amendment": a, "version": rb["version"], "rules": rb["rules"]}


def rollback(world, version):
    """Return the rules to how they were at `version`: later amendments become rolled_back. Bumps the version."""
    with world.lock:
        rb = state(world.s)
        if not isinstance(version, int) or isinstance(version, bool) or not 0 <= version < rb["version"]:
            return 400, {"error": "version must be an int below the current version %d" % rb["version"]}
        undone = []
        for a in rb.get("applied", []):
            if a["status"] == "applied" and a.get("version", 0) > version:
                a["status"] = "rolled_back"
                undone.append(a["id"])
        now = world.clock()
        rb["version"] += 1
        rb["history"].append({"version": rb["version"], "action": "rollback", "to": version, "undone": undone,
                              "by": "you", "t": now})
        del rb["history"][:-MAX_HISTORY]
        rb["rules"] = derive(rb)
        sync(world)
        world.emit("rulebook", "Rulebook rolled back to v%d (now v%d; undid %d)" % (version, rb["version"], len(undone)),
                   None, "rulebook")
        world._dirty = True
        return 200, {"ok": True, "version": rb["version"], "undone": undone, "rules": rb["rules"]}


# ------------------------------------------------------------------ overlays
_DIGEST_RE = re.compile(r"sha256:[0-9a-fA-F]{64}")


def _matches(o, f):
    """Does a finding fall under a severity override's context?

    Context entries are matched EXACTLY against the finding's identity - its key, the
    key's target after "family:", and any image digest in the evidence - never as
    substrings, so a rule for "cadvisor" can't cover "cadvisor-evil". Existing entries
    already hold exact key targets, so this tightens matching without a data change."""
    ctx = o.get("context")
    if not ctx:
        return True
    key = str(f["key"])
    identity = {key.lower()}
    if ":" in key:
        identity.add(key.split(":", 1)[1].lower())
    identity.update(m.lower() for m in _DIGEST_RE.findall(str(f.get("evidence", ""))))
    return any(c in identity for c in ctx)


def overlay(s, findings):
    """Apply severity overrides and learned-test retirements to fresh findings (World.reconcile)."""
    rules = (s.get("rulebook") or {}).get("rules")
    if not rules:
        return findings
    ov = rules.get("severity_overrides") or {}
    retired = set(rules.get("retired_learned") or [])
    retired_findings = {r["id"] for r in (rules.get("retired_findings") or []) if isinstance(r, dict)}
    pats = sorted(ov, key=lambda p: (-len(p.split("*")[0]), p))  # most specific literal prefix wins
    ver = (s.get("rulebook") or {}).get("version", 0)
    out = []
    for f in findings:
        key = f["key"]
        if key.startswith("learned:") and key[8:] in retired:
            f = dict(f, severity="info", explain="%s [Rulebook v%d: this learned test is retired as noisy.]" %
                                                    (f.get("explain", ""), ver))
        elif key.startswith("find:") and key[5:] in retired_findings:
            f = dict(f, severity="info",
                     explain="%s [Rulebook v%d: this crew finding is retired as a false alarm; the crew won't "
                             "re-report it.]" % (f.get("explain", ""), ver))
        else:
            for p in pats:
                o = ov[p]
                if fnmatch.fnmatchcase(key, p) and _matches(o, f) and o["severity"] != f["severity"]:
                    f = dict(f, severity=o["severity"],
                             explain="%s [Rulebook v%d: %s -> %s. %s]" % (f.get("explain", ""), ver, f["severity"],
                                                                         o["severity"], o.get("reason", "")[:200]))
                    break
        out.append(f)
    return out


def every(world, recipe):
    """A recipe's refresh interval with the Rulebook's override (bounded)."""
    r = ((world.s.get("rulebook") or {}).get("rules") or {}).get("refresh") or {}
    sec = r.get(recipe["id"])
    if not isinstance(sec, int):
        return recipe["every"]
    return max(REFRESH_MIN, min(REFRESH_MAX, sec))


# ------------------------------------------------------------------ the Rules Council (AAR)
def _tokens(t):
    return {w for w in re.findall(r"[a-z0-9]{3,}", str(t).lower())}


def similar(texts, threshold=0.3):
    """Are these justifications saying the same thing? Jaccard of each vs the first >= threshold."""
    if len(texts) < 2:
        return bool(texts)
    base = _tokens(texts[0])
    if not base:
        return False
    for t in texts[1:]:
        o = _tokens(t)
        if not o or len(base & o) / float(len(base | o)) < threshold:
            return False
    return True


def candidates(s, cfg, now):
    """Deterministic amendment candidates from metrics. -> [{kind, diff, evidence, rationale, risk}]"""
    from . import recipes
    st = settings(cfg)
    m = metrics.state(s)
    rules = state(s)["rules"]
    out = []
    # 1. severity calibration: accepted >= N times with similar justifications
    fams = {}
    for key, c in m["checks"].items():
        if c.get("accepted", 0) and not key.startswith(("hyp:", "learned:", "find:")):
            fams.setdefault(key.split(":", 1)[0], []).append((key, c))
    for fam, items in sorted(fams.items()):
        js = [j for _, c in items for j in c.get("justifications", [])]
        n_acc = sum(c["accepted"] for _, c in items)
        if n_acc < st["accept_threshold"] or not similar([j["text"] for j in js]):
            continue
        keys = sorted(k for k, _ in items)
        sevs = [checks.SEV_ORDER.index(j["severity"]) for j in js if j.get("severity") in checks.SEV_ORDER]
        cur = max(sevs) if sevs else None
        if cur is None or cur <= 1:
            continue
        target = checks.SEV_ORDER[cur - 1]
        if len(keys) == 1:
            diff = {"key": keys[0], "severity": target, "from": checks.SEV_ORDER[cur]}
        else:
            suffixes = sorted({k.split(":", 1)[1] for k in keys if ":" in k})[:12]
            diff = {"key": fam + ":*", "severity": target, "from": checks.SEV_ORDER[cur], "context": suffixes}
        out.append({"kind": "severity", "diff": diff,
                    "evidence": {"accepted": n_acc, "keys": len(keys), "fixed_verified": sum(c["fixed_verified"] for _, c in items),
                                 "reopened": sum(c["reopened"] for _, c in items)},
                    "rationale": "You accepted %s %d time(s) with the same reason; the Council suggests grading it %s "
                                 "here instead of %s." % (diff["key"], n_acc, target, checks.SEV_ORDER[cur]),
                    "risk": "If the reason stops being true (a new %s case appears), it would show at %s, not %s."
                            % (fam, target, checks.SEV_ORDER[cur]),
                    "justifications": [j["text"] for j in js][-5:]})
    # 2. refresh tuning
    deps = {d for c in s["chests"].values() for d in c.get("deps", [])}
    for rid, r in sorted(m["recipes"].items()):
        rec = recipes.BY_ID.get(rid)
        if not rec or r["runs"] < st["min_runs"]:
            continue
        cur = rules["refresh"].get(rid, rec["every"])
        slow_cap = min(REFRESH_MAX, rec["every"] * int(st["slow_factor_max"]))  # never far from the design
        if r["unchanged_streak"] >= st["min_runs"] and cur < slow_cap:
            new = min(slow_cap, cur * 2)
            out.append({"kind": "refresh", "diff": {"recipe": rid, "seconds": new, "from": cur},
                        "evidence": {"runs": r["runs"], "changed": r["changed"], "unchanged_streak": r["unchanged_streak"]},
                        "rationale": "%s's output hasn't changed in its last %d runs; slow it from %s to %s."
                                     % (rid, r["unchanged_streak"], _dur(cur), _dur(new)),
                        "risk": "A change would be noticed up to %s later." % _dur(new)})
        elif r["changed"] >= 0.8 * (r["runs"] - 1) and cur > REFRESH_MIN and rid in deps:
            new = max(REFRESH_MIN, cur // 2)
            out.append({"kind": "refresh", "diff": {"recipe": rid, "seconds": new, "from": cur},
                        "evidence": {"runs": r["runs"], "changed": r["changed"]},
                        "rationale": "%s changed on %d of %d runs and feeds findings; check it every %s instead of %s."
                                     % (rid, r["changed"], r["runs"], _dur(new), _dur(cur)),
                        "risk": "More probe runs (still read-only, still jailed)."})
    # 3. retire learned tests that are always accepted, never fixed
    for key, c in sorted(m["checks"].items()):
        tid = key[8:] if key.startswith("learned:") else None
        if tid and tid not in rules["retired_learned"] and c.get("accepted", 0) >= 2 and not c.get("fixed_verified"):
            out.append({"kind": "retire", "diff": {"learned": tid},
                        "evidence": {"fired": c["fired"], "accepted": c["accepted"], "fixed_verified": 0},
                        "rationale": "Learned test %s fired %d time(s) and was accepted %d time(s), never fixed: it "
                                     "looks like noise here." % (tid, c["fired"], c["accepted"]),
                        "risk": "If the condition becomes a real problem, it would show only as info."})
    # 4. playbook amendments from repeated denials
    from .agents import AGENTS
    persona = {a["id"]: a["persona"] for a in AGENTS}
    for aid, o in sorted(metrics.agent_outcomes(s).items()):
        for tool, t in sorted(o["tools"].items()):
            bad = t["denied"] + t["rejected"]
            if aid in persona and bad >= st["deny_threshold"] and not t["approved"]:
                text = "Ask the human before proposing %s: it was turned down %d of %d times." % (tool, bad, t["total"])
                out.append({"kind": "playbook", "diff": {"persona": persona[aid], "add": text},
                            "evidence": {"proposals": t["total"], "denied": t["denied"], "rejected": t["rejected"]},
                            "rationale": "%s's %s proposals were turned down %d/%d." % (aid, tool, bad, t["total"]),
                            "risk": "The character may under-propose %s when it would be welcome." % tool})
    # 5. crew findings (find:*): the Council reviews what the crew reported (title, severity, the evidence
    #    quote) and how the human triaged it (accepted / fixed / reopened / ignored). Repeatedly accepted as a
    #    risk -> retire it as a false alarm; keeps coming back -> raise its grade. Matching is on the exact
    #    finding key / title, never substrings (same exactness as the H11 context match).
    finds = (s.get("data") or {}).get("agent_findings") or {}
    for key, c in sorted(m["checks"].items()):
        if not key.startswith("find:"):
            continue
        fid = key[5:]
        if any(r.get("id") == fid for r in rules["retired_findings"]):
            continue
        f = finds.get(fid) or {}
        ignored = max(0, c.get("fired", 0) - c.get("accepted", 0) - c.get("fix_claimed", 0))
        ev = {"fired": c.get("fired", 0), "accepted": c.get("accepted", 0), "fixed": c.get("fix_claimed", 0),
              "fixed_verified": c.get("fixed_verified", 0), "reopened": c.get("reopened", 0), "ignored": ignored,
              "title": f.get("title") or "", "quote": str(f.get("quote") or "")[:200]}
        just = [j["text"] for j in c.get("justifications", [])][-5:]
        if c.get("accepted", 0) >= st["accept_threshold"] and not c.get("fixed_verified"):
            diff = {"finding": fid}
            if f.get("title"):
                diff["title"] = clean_text(f["title"], 90)
            out.append({"kind": "retire", "diff": diff, "evidence": ev,
                        "rationale": "The crew reported '%s' and you accepted it as a risk %d time(s) without a "
                                      "verified fix; the Council suggests retiring it as a false alarm." % (
                              f.get("title") or "?", c["accepted"]),
                        "risk": "If it becomes a real problem, the crew will be stopped from re-reporting it.",
                        "justifications": just})
        elif c.get("reopened", 0) >= 2 and not c.get("accepted", 0):
            cur = f.get("severity")
            if cur in checks.SEV_ORDER and checks.SEV_ORDER.index(cur) < len(checks.SEV_ORDER) - 1:
                target = checks.SEV_ORDER[checks.SEV_ORDER.index(cur) + 1]
                out.append({"kind": "severity", "diff": {"key": key, "severity": target, "from": cur},
                            "evidence": ev,
                            "rationale": "The crew reported '%s' and it came back %d time(s); the Council suggests "
                                          "grading it %s instead of %s." % (f.get("title") or "?", c["reopened"],
                                                                             target, cur),
                            "risk": "More alerts for a problem you may consider noise.",
                            "justifications": just})
    return out


def _known(rb, c, now):
    """Already pending, already in force, or rejected recently -> don't nag."""
    def same(a):
        if a["kind"] != c["kind"]:
            return False
        d, e = a["diff"], c["diff"]
        if c["kind"] == "retire":
            tgt = "finding" if "finding" in e else "learned"
        else:
            tgt = {"severity": "key", "refresh": "recipe", "playbook": "add"}.get(c["kind"])
        return tgt is not None and d.get(tgt) == e.get(tgt)
    if any(same(a) for a in rb["pending"]):
        return True
    if any(same(a) and now - a.get("decided", 0) < REJECT_COOLDOWN_S for a in rb.get("rejected", [])):
        return True
    rules = rb["rules"]
    d = c["diff"]
    if c["kind"] == "severity":
        o = rules["severity_overrides"].get(d["key"])
        return bool(o and o["severity"] == d["severity"])
    if c["kind"] == "refresh":
        return rules["refresh"].get(d["recipe"]) == d["seconds"]
    if c["kind"] == "playbook":
        return d["add"] in rules["playbook_amendments"].get(d["persona"], [])
    if c["kind"] == "retire" and "finding" in d:
        return any(r.get("id") == d["finding"] for r in rules["retired_findings"])
    return False


def _llm_text(brain, cands):
    """REF HOUND writes rationale/risk (and playbook wording) - never the numbers. -> {index: {...}}"""
    if brain is None or not brain.enabled() or not cands:
        return {}
    for _ in range(BUDGET_WAIT_TRIES):  # the per-minute limiter is shared with the crew: wait a little for a slot
        if brain._budget():
            break
        time.sleep(BUDGET_WAIT_S)
    else:
        return {}
    from . import referee
    items = []
    for i, c in enumerate(cands[:6]):
        items.append({"i": i, "kind": c["kind"], "change": describe({"kind": c["kind"], "diff": c["diff"]}),
                      "numbers": c["evidence"]})
    just = "\n".join("- " + j for c in cands[:6] for j in c.get("justifications", []))
    msgs = [{"role": "system", "content": llm.persona_prompt("ref_hound") +
             " You chair the Rules Council: an after-action review of the crew's metrics. For each proposed rule "
             "change, write a one-sentence rationale and a one-sentence risk (what could be missed). The changes and "
             "numbers are FIXED; do not invent numbers or propose other changes. For kind=playbook you may also "
             "suggest clearer wording (<= 160 chars). " + referee.UNTRUSTED_RULE +
             ' Reply with ONLY JSON: {"items":[{"i":0,"rationale":"...","risk":"...","wording":"optional"}]}'},
            {"role": "user", "content": "Proposed changes:\n%s\n\nThe human's justifications when accepting risks:\n%s" %
             (referee.untrusted("council items", json.dumps(items), 3000),
              referee.untrusted("human justifications", just or "(none)", 1500))}]
    text, _ = brain.chat(msgs, max_tokens=700)
    obj = referee.parse_json_obj(text)
    got = obj.get("items") if isinstance(obj, dict) else None
    out = {}
    for it in got if isinstance(got, list) else []:
        if not isinstance(it, dict) or not isinstance(it.get("i"), int) or not 0 <= it["i"] < len(cands):
            continue
        r = {k: clean_text(it.get(k), 400) for k in ("rationale", "risk") if isinstance(it.get(k), str) and
             clean_text(it.get(k), 400)}
        if cands[it["i"]]["kind"] == "playbook" and isinstance(it.get("wording"), str):
            w = clean_text(it["wording"], 160)
            if len(w) >= 8:
                r["wording"] = w
        out[it["i"]] = r
    return out


def review(world, brain, cfg, force=False):
    """The Rules Council's after-action review. -> {ran, proposed: [ids], candidates: n, llm: bool}"""
    st = settings(cfg)
    with world.lock:
        rb = state(world.s)
        now = world.clock()
        if rb["last_review"] is None and not force:
            rb["last_review"] = now  # first boot: the first review comes one period later
            return {"ran": False, "proposed": [], "candidates": 0}
        if not force and now - rb["last_review"] < float(st["review_every_hours"]) * 3600:
            return {"ran": False, "proposed": [], "candidates": 0}
        rb["last_review"] = now
        cands = [c for c in candidates(world.s, cfg, now) if not _known(rb, c, now)]
        # one Council sitting drafts a handful: judgement calls first, then the strongest refresh evidence
        order = {"severity": 0, "retire": 1, "playbook": 2, "quest_template": 3, "refresh": 4}
        cands.sort(key=lambda c: (order[c["kind"]], -c["evidence"].get("unchanged_streak", 0),
                                  -c["evidence"].get("changed", 0)))
        cands = cands[:max(1, int(st["max_per_review"]))]
    words = _llm_text(brain, cands)  # outside the lock: may take a while
    ids = []
    for i, c in enumerate(cands):
        w = words.get(i, {})
        diff = dict(c["diff"])
        if c["kind"] == "playbook" and w.get("wording"):
            diff["add"] = w["wording"]
        a, _ = propose(world, cfg, c["kind"], diff, rationale=w.get("rationale") or c["rationale"],
                       evidence=c["evidence"], risk=w.get("risk") or c["risk"])
        if a:
            a["text_by"] = "ref_hound" if w else "template"
            ids.append(a["id"])
    with world.lock:
        rb = state(world.s)
        rb["reviews"].append({"t": now, "candidates": len(cands), "proposed": ids, "llm": bool(words)})
        del rb["reviews"][:-20]
    world.emit("rulebook", "Rules Council met: %d amendment(s) drafted" % len(ids), "referee", "rulebook")
    return {"ran": True, "proposed": ids, "candidates": len(cands), "llm": bool(words)}


# ------------------------------------------------------------------ snapshot + background
def public(s):
    rb = state(s)
    return {"version": rb["version"], "rules": copy.deepcopy(rb["rules"]), "pending": copy.deepcopy(rb["pending"]),
            "history": copy.deepcopy(rb["history"][-20:]), "last_review": rb["last_review"]}


def decorate(world, out):
    """Snapshot additions (under the world lock): rulebook, quests, crew_xp, agents[].playbook/stats, metrics."""
    from . import quests
    s = world.s
    out["rulebook"] = public(s)
    out["quests"] = quests.public(s)
    out["metrics"] = metrics.summary(s)
    if world.agentic is None:
        out["crew_xp"] = dict(s.get("crew_xp") or {})
    if isinstance(out.get("score"), dict):
        out["score"]["quests_done"] = (s.get("quests") or {}).get("done_n", 0)
    for a in out.get("agents", []):
        if a.get("guest"):
            continue
        lv = a.get("level")
        if lv is None:  # no agentic layer: quest XP only (same curve as agentic.level)
            lv = int(math.floor(math.sqrt(max(0, (s.get("crew_xp") or {}).get(a["id"], 0)) / 10.0)))
        a["playbook"] = llm.playbook_public(a.get("persona"), max(1, lv or 1))
        a.setdefault("stats", metrics.agent_stats(s, a["id"]))


def start(world, cfg, brain, stop, period=30.0):
    """Background: the Rules Council on its schedule, and quest top-ups."""
    from . import quests
    sync(world)

    def loop():
        while not stop.wait(period):
            try:
                review(world, brain, cfg)
                if settings(cfg).get("quests", True):
                    quests.top_up(world, brain, cfg)
            except Exception:  # the council never takes the server down
                import traceback
                traceback.print_exc()

    threading.Thread(target=loop, daemon=True, name="rules-council").start()
