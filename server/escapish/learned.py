"""Learned tests: declarative checks the crew invented and you (or the Referee) approved.

Never code. A test is: what to read (a jail-valid argv, a sandboxable argv, or
a catalog recipe id) + one regex rule + the chest text. Validation is strict:
the regex compiles, is <= 300 chars, has no nested/alternating repeats and no
backreferences (ReDoS guard); output is capped before matching.

Storage (in world data, so checks stay pure):
  data["learned_tests"][id]   the test (docs/AGENTIC.md §7)
  data["learned_results"][id] {"t", "fired", "excerpt", "rc", "ok"}
checks.check_learned turns fired results into chests keyed `learned:<id>`.
"""
import re
import re._parser as sre_parse

from . import checks, jail, layout, recipes, vetting

SEVERITIES = list(checks.SEV_ORDER)
MAX_PATTERN = 300
MATCH_CAP = 64000
EVERY_S = 3600
_FIELDS = {"title": 80, "explain": 500, "fix": 400}

# H44 item 4: a learned test describes what the BAD result looks like and fires on it. A title
# that asserts a GOOD state inverts the test - it fires on good news and mints a chest celebrating
# a setting that is fine ("ASLR fully enabled", "User alex existence check"). The bad-marker
# guard keeps bad-state titles that contain a good word ("root login enabled") out of the flag.
_GOOD_STATE = re.compile(  # phrases that are good news whatever the setting
    r"\b(?:(?:fully|completely|properly|successfully)\s+(?:enabled|configured|applied)|secured|hardened|"
    r"up\s+to\s+date|existence\s+check|no\s+(?:vulnerabilit\w+|issues?|problems?|errors?|weakness\w*))\b", re.I)
# "enabled" alone is NOT good news: io_uring, ip_forward, ICMP redirects and source routing are
# insecure when enabled. It only means good when the thing enabled is a hardening control.
_HARDENING = re.compile(
    r"\b(?:aslr|randomize_va_space|protected[\s_-]*(?:symlinks?|hardlinks?|fifos|regular)|"
    r"(?:symlinks?|hardlinks?)\s+protect\w*|dmesg_restrict|kptr_restrict|ptrace_scope|"
    r"reverse\s+path\s+filter\w*|rp_filter|tcp_syncookies|syncookies|core_uses_pid|"
    r"icmp\s+echo\s+ignore|icmp_echo_ignore\w*|apparmor|selinux|secure\s*boot|firewall|ufw|nftables|"
    r"auditd|unattended[\s-]upgrades)\b[^.;]*?\b(?:is\s+|are\s+)?(?:enabled|active|on|enforcing|running)\b", re.I)
_BAD_MARKER = re.compile(
    r"\b(?:root|uid[\s-]0|world[\s-]?writable|weak|insecure|unhashed|plaintext|missing|exposed|"
    r"anonymous|no\s+auth|backdoor|cleartext|not|without|despite|no\s+firewall|disabled)\b", re.I)


def good_state_reason(title):
    """-> the good-state span in the title, or None when the title says what BAD looks like."""
    t = title or ""
    if _BAD_MARKER.search(t):
        return None
    m = _GOOD_STATE.search(t) or _HARDENING.search(t)
    return m.group(0) if m else None


def _repeat_ops():
    return {sre_parse.MAX_REPEAT, sre_parse.MIN_REPEAT, getattr(sre_parse, "POSSESSIVE_REPEAT", None)} - {None}


def _walk(tree, inside_repeat=False):
    """-> reason or None. Rejects repeats inside repeats, alternation inside repeats, backrefs, lookarounds."""
    reps = _repeat_ops()
    for op, av in tree:
        if op in reps:
            lo, hi, sub = av
            if inside_repeat and (hi is sre_parse.MAXREPEAT or hi > 1):
                return "nested quantifiers (ReDoS risk)"
            r = _walk(sub, inside_repeat or hi is sre_parse.MAXREPEAT or hi > 1)
            if r:
                return r
        elif op is sre_parse.SUBPATTERN:
            r = _walk(av[-1], inside_repeat)
            if r:
                return r
        elif op is sre_parse.BRANCH:
            if inside_repeat:
                return "alternation inside a repeat (ReDoS risk)"
            for b in av[1]:
                r = _walk(b, inside_repeat)
                if r:
                    return r
        elif op in (sre_parse.GROUPREF, getattr(sre_parse, "GROUPREF_EXISTS", None)):
            return "backreferences are not allowed"
        elif op in (sre_parse.ASSERT, sre_parse.ASSERT_NOT):
            r = _walk(av[1], True)
            if r:
                return r
    return None


def check_regex(pattern, flags=""):
    """-> (compiled, None) or (None, reason)."""
    if not isinstance(pattern, str) or not pattern:
        return None, "pattern must be a non-empty string"
    if len(pattern) > MAX_PATTERN:
        return None, "pattern longer than %d chars" % MAX_PATTERN
    if not isinstance(flags, str) or set(flags) - set("ims"):
        return None, "flags may only use i, m, s"
    f = 0
    for ch, v in (("i", re.I), ("m", re.M), ("s", re.S)):
        if ch in flags:
            f |= v
    try:
        tree = sre_parse.parse(pattern, f)
        rx = re.compile(pattern, f)
    except (re.error, OverflowError, RecursionError) as e:
        return None, "regex does not compile: %s" % e
    r = _walk(list(tree))
    if r:
        return None, r
    return rx, None


def validate(t, nets=None, sandbox_ok=False, prescreen=vetting.prescreen):
    """Agent-proposed test -> (clean test, None) or (None, reason). Never trusts a field it didn't check."""
    if not isinstance(t, dict):
        return None, "test must be an object"
    out = {}
    for k, n in _FIELDS.items():
        v = t.get(k)
        if not isinstance(v, str) or not v.strip():
            return None, "%s is required" % k
        out[k] = v.strip()[:n]
    sev = t.get("severity")
    if sev not in SEVERITIES:
        return None, "severity must be one of %s" % "|".join(SEVERITIES)
    out["severity"] = sev
    good = good_state_reason(out["title"])
    if good:
        return None, ("title asserts a good state ('%s') - a learned test fires when the result is "
                      "BAD: say what insecure looks like (e.g. 'ASLR off', 'world-writable dir')" % good)
    dist = t.get("district") or "filesystem"
    if dist.startswith("self:"):
        dist = dist[5:]
    if dist not in layout.DISTRICT_ORDER:
        return None, "district must be one of %s" % "|".join(layout.DISTRICT_ORDER)
    out["district"] = dist
    rule = t.get("rule")
    if not isinstance(rule, dict) or rule.get("type", "regex") != "regex":
        return None, "rule must be {type: regex, pattern, flags, when}"
    when = rule.get("when", "match")
    if when not in ("match", "no_match"):
        return None, "rule.when must be match|no_match"
    _, why = check_regex(rule.get("pattern"), rule.get("flags", ""))
    if why:
        return None, why
    out["rule"] = {"type": "regex", "pattern": rule["pattern"], "flags": rule.get("flags", ""), "when": when}
    if t.get("recipe"):
        if t["recipe"] not in recipes.BY_ID or callable(recipes.BY_ID[t["recipe"]]["argv"]):
            return None, "unknown (or computed) recipe '%s'" % t["recipe"]
        out["recipe"] = t["recipe"]
        out["tier"] = "T0"
    else:
        argv = t.get("argv")
        ps = prescreen(argv, "learned test: " + out["title"], nets)
        if not ps["ok"]:
            return None, "argv blocked: " + "; ".join(ps["reasons"])
        if ps["tier"] == "T3":
            return None, "learned tests can't touch the network (T3 needs your approval every run)"
        if ps["tier"] == "T2" and not sandbox_ok:
            return None, "this test needs the sandbox, which isn't available here"
        out["argv"] = list(argv)
        out["tier"] = ps["tier"]
    if t.get("hypothesis"):
        out["hypothesis"] = re.sub(r"^(hyp)?[-:_ ]*", "", str(t["hypothesis"]).strip().lower())[:40]  # "hyp-002" -> "002"
    return out, None


def evaluate(test, out):
    """Pure: one test + captured output -> {"fired": bool, "excerpt": str}."""
    rx, why = check_regex(test["rule"]["pattern"], test["rule"].get("flags", ""))
    if rx is None:
        return {"fired": False, "excerpt": "", "error": why}
    text = (out or "")[:MATCH_CAP]
    m = rx.search(text)
    fired = bool(m) if test["rule"]["when"] == "match" else not m
    ex = ""
    if m:
        a = text.rfind("\n", 0, m.start()) + 1
        b = text.find("\n", m.end())
        ex = text[a:b if b >= 0 else len(text)][:300]
    return {"fired": fired, "excerpt": vetting.redact(ex)}


def run_test(test, sandbox=None, data=None, prescreen=None):
    """Execute one learned test's read -> result dict (never raises)."""
    if test.get("recipe"):
        r = recipes.BY_ID.get(test["recipe"])
        argvs = recipes.argvs_for(r, data or {}) if r else []
        res = [jail.run(a) for a in argvs]
        out = "\n".join(x["out"] for x in res)
        ok = any(x["ok"] for x in res)
        rc = res[0]["rc"] if res else -1
    else:
        ps = (prescreen or vetting.prescreen)(test["argv"], "learned test", None)  # re-vetted every run: rules may have tightened
        if not ps["ok"] or ps["tier"] not in ("T1", "T2"):
            return {"ok": False, "rc": -1, "fired": False, "excerpt": "", "error": "no longer passes the prescreen"}
        if ps["tier"] == "T1":
            x = jail.run(ps["argv"])
        elif sandbox is None or not sandbox.status()["ok"]:
            return {"ok": False, "rc": -1, "fired": False, "excerpt": "", "error": "sandbox unavailable"}
        else:
            x = sandbox.run(ps["argv"])
        out, ok, rc = x["out"], x["ok"], x["rc"]
    if not ok and not (out or "").strip():  # couldn't read anything: no verdict either way
        return {"ok": False, "rc": rc, "fired": False, "excerpt": "", "error": "read failed (rc %s)" % rc}
    ev = evaluate(test, out)
    return dict(ev, ok=ok, rc=rc)


# ------------------------------------------------- H44 item 4: bad-state migration (marks, never deletes)
def flag_good_state(data, now):
    """One-shot migration: mark learned tests whose TITLE asserts a good state (they fire on good
    results) for retirement. Marks only - never deletes, never unmarks; the check pipeline and the
    runner skip flagged tests, and unflag_good_state reverses it. -> [tid]"""
    marked = []
    tests = (data or {}).get("learned_tests") or {}
    for tid in sorted(tests):
        t = tests[tid]
        if not isinstance(t, dict) or t.get("retire_flag"):
            continue
        why = good_state_reason(t.get("title"))
        if why:
            t["retire_flag"] = {"t": now, "why": why, "src": "h44-item4"}
            marked.append(tid)
    return marked


def unflag_good_state(data):
    """H44 item 4 reversal: remove the retire_flag marks and the pass flag. -> marks removed."""
    if not isinstance(data, dict):
        return 0
    n = 0
    for t in ((data.get("learned_tests") or {}).values()):
        if isinstance(t, dict) and t.pop("retire_flag", None) is not None:
            n += 1
    data.pop("good_state_pass", None)
    return n


# ------------------------------------------------- H44 item 6: dedupe existing data (marks, never deletes)
def _age(coll, key):
    rec = coll.get(key)
    return rec.get("t", 0) if isinstance(rec, dict) else 0


def _finding_dup(a, b):
    """Two crew findings are the same issue: the same verbatim quote, or near-identical titles."""
    qa = (a.get("evidence") or a.get("quote") or "").strip()
    qb = (b.get("evidence") or b.get("quote") or "").strip()
    if qa and qa == qb:
        return True
    from .explorer import _similar, _title_key
    return _similar(_title_key(a.get("title", "")), _title_key(b.get("title", "")))


def dedupe(data, now):
    """H44 item 6: one-shot, reversible grouping of duplicate learned tests and crew findings - the
    live catalog carried the same problem five to ten times. The keeper is the OLDEST record (lowest
    t, then id); the rest get merged_into marks - never deleted. The rail, the map, the check
    pipeline and the coverage prompt skip merged records, so the same issue stops showing up 5-10
    times and the crew sees the ground as it is. -> {"tests": {dup: keeper}, "findings": {...}}"""
    from .proposals import _same_test
    out = {"tests": {}, "findings": {}}
    if not isinstance(data, dict):
        return out
    tests = data.get("learned_tests") or {}
    keepers = []
    for tid in sorted(tests, key=lambda k: (_age(tests, k), k)):
        t = tests[tid]
        if not isinstance(t, dict) or t.get("merged_into") or t.get("retire_flag"):
            continue  # already merged, or item-4 flagged (it has its own retirement path)
        keeper = next((o for o in keepers if _same_test({"test": t}, {"test": tests[o]})), None)
        if keeper:
            t["merged_into"] = {"keeper": keeper, "t": now}
            out["tests"][tid] = keeper
        else:
            keepers.append(tid)
    finds = data.get("agent_findings") or {}
    fkeepers = []
    for fid in sorted(finds, key=lambda k: (_age(finds, k), k)):
        f = finds[fid]
        if not isinstance(f, dict) or f.get("merged_into"):
            continue
        keeper = next((o for o in fkeepers if _finding_dup(f, finds[o])), None)
        if keeper:
            f["merged_into"] = {"keeper": keeper, "t": now}
            out["findings"][fid] = keeper
        else:
            fkeepers.append(fid)
    return out


def undupe(data):
    """H44 item 6 reversal: remove the merged_into marks and the pass flag. -> marks removed."""
    if not isinstance(data, dict):
        return 0
    n = 0
    for coll in ("learned_tests", "agent_findings"):
        for t in ((data.get(coll) or {}).values()):
            if isinstance(t, dict) and t.pop("merged_into", None) is not None:
                n += 1
    data.pop("dedupe_pass", None)
    return n
