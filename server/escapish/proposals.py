"""Proposals: every agent idea that isn't a plain catalog probe (docs/AGENTIC.md §5-6).

Lifecycle:  prescreen -> blocked
                      -> (T1 probe) running -> done                  automatic: the jail is the proof
                      -> researching -> Referee -> rejected
                                                -> approved          (autonomy allows it)
                                                -> awaiting_you -> approved | denied | expired (24 h)
            approved -> running -> done
Execution by tier: T1 jail.run, T2 sandbox.run (read-only container), T3 on
the host with the jail's limits - T3 ONLY with a decision by you, and the
argv is re-vetted (prescreen + subnet jail) right before every run.
State lives in world.s["proposals"] (persisted with the world).
"""
import hashlib
import json
import math
import os
import re
import subprocess
import time

from . import jail, learned, netscan, toolbox, vetting

OPTIONS = ["once", "always", "deny"]
OPEN_STATES = ("prescreen", "researching", "awaiting_you", "approved", "running")
EXPIRE_S = 24 * 3600
HOST_TIMEOUT_S = 20
KINDS = ("probe", "test", "cve_check", "hypothesis", "docker_exec")
TIERS = ("T0", "T1", "T2", "T3")
REFRESH_S = 6 * 3600  # H48 item 2: default re-test interval when the Rulebook has no overlay

# ------------------------------------------------------- H48 item 1: command shapes
# "Approved once means approved for that kind of command": the shape of an argv is what
# "the same kind" means - same binary, same flags, args matching class for class. The
# prescreen/jail still run on every proposal: the shape only replaces the ask-the-player
# step.

_NUM_RE = re.compile(r"^\d+$")


def _shape_arg_out(a):
    return list(a) if isinstance(a, list) else a


def _shape_token(tok):
    """One argv token -> its shape class: numbers/ports/pid lists -> "<n>" (a leading ':'
    is kept so ':8080' reads as a port), paths -> their parent folder, anything else the
    token itself (H48 item 1)."""
    t = str(tok)
    core = t[1:] if t.startswith(":") else t
    if core and _NUM_RE.match(core):
        return ":<n>" if t.startswith(":") else "<n>"
    if t.startswith(("/", "./", "../", "~")) or "/" in t:
        parent = os.path.dirname(t.rstrip("/")) or "/"
        if parent in ("/", ".", "..", "~"):
            # a top-level path (/home, /etc, /mnt/) is its own kind: approving `ls /home` must not
            # approve `ls` of everything under / (Claude review of H48)
            return t
        return ["<dir>", parent]
    return t


def _split_ws(toks):
    """A filter passed as ONE argv string ("sport = :8082", the real stored shape) is the same
    command as the split form: classify its words one by one (Claude review of H48)."""
    out = []
    for tok in toks:
        if isinstance(tok, str) and len(tok.split()) > 1:
            out.extend(tok.split())
        else:
            out.append(tok)
    return out


def shape(argv):
    """(binary, sorted flags, arg classes) of an argv, or None for an empty argv
    (H48 item 1)."""
    if not argv:
        return None
    flags, args = [], []
    for tok in _split_ws(list(argv)[1:]):
        t = str(tok)
        if t.startswith("-") and len(t) > 1:
            flags.append(t)
        else:
            args.append(_shape_token(t))
    return (vetting.tool_name(str(argv[0])), tuple(sorted(flags)), tuple(args))


def _shape_key(sh):
    return json.dumps([sh[0], list(sh[1]), [_shape_arg_out(a) for a in sh[2]]])


def _shape_parse(rec):
    """A stored shape record -> the shape() tuple it was earned from."""
    args = []
    for a in rec.get("args") or ():
        if isinstance(a, list):
            args.append(tuple(a))
        elif isinstance(a, str) and len(a.split()) > 1:  # stored before _split_ws: re-class its words
            args.extend(_shape_token(w) for w in a.split())
        else:
            args.append(a)
    return (str(rec.get("binary", "")), tuple(rec.get("flags") or ()), tuple(args))


def _shape_matches(new, old):
    """The new shape is "the same kind" as the approved old one: same binary, same flags,
    args class-for-class - numbers match numbers, a path matches the approved parent
    folder or a folder below it, literals match themselves (H48 item 1)."""
    if new[0] != old[0] or list(new[1]) != list(old[1]) or len(new[2]) != len(old[2]):
        return False
    for a, b in zip(new[2], old[2]):
        a_dir = isinstance(a, (list, tuple)) and len(a) == 2 and a[0] == "<dir>"
        b_dir = isinstance(b, (list, tuple)) and len(b) == 2 and b[0] == "<dir>"
        if a_dir or b_dir:
            if not (a_dir and b_dir):
                return False
            p = str(a[1]).rstrip("/") or "/"
            q = str(b[1]).rstrip("/") or "/"
            if p != q and not p.startswith(q + "/"):
                return False
        elif _shape_arg_out(a) != _shape_arg_out(b):
            return False
    return True


def _out_hash(res):
    """H48 item 2: the output hash a re-run compares against (None when there is no result)."""
    out = (res or {}).get("out")
    if out is None:
        return None
    return hashlib.sha256(str(out).encode("utf-8", "replace")).hexdigest()[:16]


def _rule_pattern(t):
    """The regex a learned test matches on: nested rule.pattern (the real stored shape)
    or a top-level pattern (older / hand-built shapes). Never None."""
    if not isinstance(t, dict):
        return ""
    r = t.get("rule")
    if isinstance(r, dict) and isinstance(r.get("pattern"), str):
        return r["pattern"]
    return t.get("pattern") if isinstance(t.get("pattern"), str) else ""


def _same_test(q, p):
    """Two learned tests ask the same question: same read (argv/recipe) AND a similar rule,
    or near-identical titles (the crew re-words: "io_uring is enabled..." vs "io_uring enabled...")."""
    from .explorer import _similar, _title_key
    a, b = q.get("test") or {}, p.get("test") or {}
    read_a, read_b = a.get("recipe") or q.get("argv") or a.get("argv"), b.get("recipe") or p.get("argv") or b.get("argv")
    if read_a and read_a == read_b:
        pa, pb = _rule_pattern(a), _rule_pattern(b)
        if pa and pb and (pa == pb or _similar(pa, pb)):
            return True
    return _similar(_title_key(a.get("title", "")), _title_key(b.get("title", "")))


def host_run(argv, timeout=HOST_TIMEOUT_S):
    """T3: run a prescreened argv on the host. No shell, minimal env, stdin closed, output capped."""
    t0 = time.monotonic()
    env = dict(os.environ) if os.name == "nt" else {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "HOME": jail._HOME,
                                                     "LC_ALL": "C"}
    try:
        p = subprocess.run(argv, capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL, env=env,
                           cwd="C:\\" if os.name == "nt" else "/")
    except subprocess.TimeoutExpired:
        return {"argv": argv, "ok": False, "rc": 124, "out": "", "ms": timeout * 1000, "error": "timeout"}
    except OSError as e:
        return {"argv": argv, "ok": False, "rc": 127, "out": "", "ms": 0, "error": str(e)}
    out = (p.stdout + (b"\n" + p.stderr if p.stderr else b""))[:jail.MAX_OUTPUT].replace(b"\x00", b" ").decode("utf-8", "replace")
    return {"argv": argv, "ok": p.returncode == 0, "rc": p.returncode, "out": out,
            "ms": int((time.monotonic() - t0) * 1000), "error": None}


class Proposals:
    def __init__(self, world, cfg, sandbox, clock=None, jail_run=jail.run, run_host=host_run,
                 prescreen=vetting.prescreen, on_event=None):
        a = cfg.get("agentic", {}) if isinstance(cfg.get("agentic"), dict) else {}
        self.w, self.cfg, self.sandbox = world, cfg, sandbox
        self.clock = clock or world.clock
        self.autonomy = a.get("autonomy", "ask") if a.get("autonomy", "ask") in ("ask", "referee", "off") else "ask"
        self.preblocks = bool(a.get("preblocks", True))  # H31: admin-only safety pre-blocks switch
        self.per_hour = int(a.get("proposals_per_hour", 6))
        self.max_open = int(a.get("max_open_proposals", 3))
        self.jail_run, self.run_host, self.prescreen = jail_run, run_host, self._with_facts(prescreen)
        self.on_event = on_event or (lambda *a, **k: None)  # (kind, proposal) -> XP etc (set by Agentic)
        with world.lock:
            world.s.setdefault("proposals", {})
            world.s.setdefault("prop_n", 0)
            ag = world.s.setdefault("agentic", {})
            ag.setdefault("always", [])
            ag.setdefault("prop_times", {})
            ag.setdefault("answered", 0)
            ag.setdefault("shapes", {})
        self._seed_shapes()  # H48 item 1: existing approvals seed the shape store (one-shot)

    def reconfigure(self, cfg):
        self.cfg = cfg
        a = cfg.get("agentic", {}) if isinstance(cfg.get("agentic"), dict) else {}
        self.autonomy = a.get("autonomy", "ask") if a.get("autonomy", "ask") in ("ask", "referee", "off") else "ask"
        self.preblocks = bool(a.get("preblocks", True))  # H31
        self.per_hour = int(a.get("proposals_per_hour", 6))
        self.max_open = int(a.get("max_open_proposals", 3))

    # ------------------------------------------------------------ helpers
    def nets(self):
        return netscan.allowed_subnets(self.w.s["data"], self.cfg.get("subnets"))

    def sandbox_ok(self):
        return bool(self.sandbox is not None and self.sandbox.status()["ok"])

    def vet(self, argv, purpose):
        """Prescreen + the no-sandbox rule (T2 becomes T3: you approve every run).

        H31: with the pre-blocks switch OFF, safety blocks arrive as T3 lifted-for-approval
        (ok=True, tier=T3, lifted=[why]) instead of ok=False; malformed input still blocks.
        """
        if self.preblocks:
            ps = self.prescreen(argv, purpose, self.nets())
        else:
            ps = self.prescreen(argv, purpose, self.nets(), preblocks=False)
        ps = {"ok": ps["ok"], "tier": ps["tier"], "reasons": list(ps["reasons"]), "argv": ps.get("argv"),
              "lifted": list(ps.get("lifted") or []), "not_installed": bool(ps.get("not_installed"))}
        # A bare command that is not on this machine (`ls` on Windows) is a fact even when the
        # inventory is empty or stale and the pre-blocks switch is OFF: never a T3 question.
        nf = [r for r in (ps["lifted"] or ps["reasons"]) if vetting.is_not_found(r)]
        if nf and not ps["not_installed"]:
            name = argv[0] if argv and isinstance(argv[0], str) else ""
            with self.w.lock:
                toolbox.record_missing(self.w.s["data"], name, self.clock())
            fact = toolbox.classify(name, (self.w.s.get("data") or {}).get("toolbox") or {})
            ps = {"ok": False, "tier": None, "argv": None, "lifted": [], "not_installed": True,
                  "reasons": [fact["reason"] if fact else "'%s' is not installed on this machine (%s)" % (name, nf[0])]}
            return ps
        if ps["ok"] and ps["tier"] == "T2" and not self.sandbox_ok():
            ps["tier"] = "T3"
            ps["reasons"].append("no sandbox here: runs on the host only with your approval")
        return ps

    def _with_facts(self, base):
        """H46 item 4: fact before block. The inventory is consulted BEFORE the prescreen, so an
        unresolvable binary comes back as {"ok": False, "not_installed": True, ...} - never a T3
        "PRE-BLOCK LIFTED" question. Empty inventory or path-shaped argv -> base unchanged."""
        w = self.w

        def prescreen(argv, purpose="", nets=None, **kw):
            inv = (w.s.get("data") or {}).get("toolbox") or {}
            name = argv[0] if argv and isinstance(argv[0], str) else ""
            fact = toolbox.classify(name, inv)
            if fact:
                return {"ok": False, "tier": None, "reasons": [fact["reason"]],
                        "argv": None, "lifted": [], "not_installed": True}
            return base(argv, purpose, nets, **kw)
        return prescreen

    def _new_id(self):
        self.w.s["prop_n"] += 1
        return "prop-%04d" % self.w.s["prop_n"]

    def get(self, pid):
        with self.w.lock:
            p = self.w.s["proposals"].get(pid)
            return dict(p) if p else None

    def _save(self, p, **fields):
        with self.w.lock:
            p.update(fields)
            p["updated"] = self.clock()
            self.w.s["proposals"][p["id"]] = p
            self.w._dirty = True

    def _emit(self, p, text):
        self.w.emit("proposal", text, p.get("by"), p["id"])

    def open_count(self, by):
        with self.w.lock:
            return sum(1 for p in self.w.s["proposals"].values() if p["by"] == by and p["status"] in OPEN_STATES
                       and p.get("counts", True))

    def _budget(self, by):
        """Per-character proposals/hour + max open. -> reason or None (and records the use)."""
        now = self.clock()
        with self.w.lock:
            ts = [t for t in self.w.s["agentic"]["prop_times"].get(by, []) if now - t < 3600]
            if len(ts) >= self.per_hour:
                return "proposal budget spent (%d/hour)" % self.per_hour
            if self.open_count(by) >= self.max_open:
                return "already %d open proposals" % self.max_open
            ts.append(now)
            self.w.s["agentic"]["prop_times"][by] = ts
        return None

    # ------------------------------------------------------------ intake
    def submit(self, by, kind, title, purpose, argv=None, test=None, cve=None, chest=None, pkg=None):
        """-> (proposal dict, None) or (None, reason). Never runs anything above T1."""
        if kind not in KINDS:
            return None, "unknown kind"
        if kind == "docker_exec":
            # H49 item 4: one container per ask, and a real docker exec argv.
            # The prescreen (vetting) is what makes it always-T3 + prescreened
            # inner; this only rejects a malformed ask at the door.
            if not (isinstance(argv, list) and len(argv) >= 4
                    and argv[0] == "docker" and argv[1] == "exec"):
                return None, "docker_exec needs [docker, exec, <container>, <read-only cmd>]"
        title = str(title or "")[:100] or (" ".join(argv or [])[:60] if argv else kind)
        purpose = str(purpose or "").strip()[:500]
        now = self.clock()
        p = {"id": None, "by": by, "kind": kind, "title": title, "argv": list(argv) if argv else None,
             "purpose": purpose, "test": None, "cve": cve, "chest": chest, "pkg": pkg, "status": "prescreen", "prescreen": None,
             "referee": None, "decision": None, "result": None, "outcome": None, "created": now, "updated": now}
        if kind == "test":
            clean, why = learned.validate(test, self.nets(), self.sandbox_ok(), self.prescreen)
            tier = (clean or {}).get("tier")
            p["test"] = clean or (test if isinstance(test, dict) else None)
            p["argv"] = clean.get("argv") if clean else (test or {}).get("argv") if isinstance(test, dict) else None
            p["prescreen"] = {"ok": clean is not None, "tier": tier, "reasons": [why] if why else
                              ["declarative test, %s read" % tier]}
            if clean is None and isinstance(p["argv"], list) and p["argv"]:  # H46 item 4
                inv = (self.w.s.get("data") or {}).get("toolbox") or {}
                if toolbox.classify(str(p["argv"][0] or ""), inv):
                    p["prescreen"]["not_installed"] = True
        elif argv is not None:
            ps = self.vet(argv, purpose or title)
            p["prescreen"] = {k: ps[k] for k in ("ok", "tier", "reasons")}
            p["prescreen"]["lifted"] = ps.get("lifted") or []  # H31: what the pre-blocks would have dropped
            if ps.get("not_installed"):  # H46 item 4: a fact, never a block to lift
                p["prescreen"]["not_installed"] = True
            p["run_argv"] = ps["argv"]
            if kind == "docker_exec":  # H49 item 4: which container this ask is about
                p["container"] = argv[2]
        else:
            p["prescreen"] = {"ok": True, "tier": "T0", "reasons": ["no command: research only"]}
        immediate = p["prescreen"]["ok"] and kind == "probe" and p["prescreen"]["tier"] == "T1"
        dup = self._duplicate(p)
        if dup and not immediate:
            if dup.get("status") == "learned":
                return None, "already covered by %s" % dup["id"]
            return None, "already proposed as %s (%s)" % (dup["id"], dup["status"])
        # H48 item 2: the exact command already ran - re-test without asking. Inside the
        # refresh window the repeat is refused; once the window comes the OLD card re-runs
        # in place (no new question, no new card, no event unless the output changed).
        if kind in ("probe", "test") and p.get("argv") and p["prescreen"]["ok"] and not immediate:
            prev = self._ran_same(p["argv"])
            if prev is not None:
                if now - (prev.get("last_checked") or prev["created"]) < self._refresh_every(prev):
                    return None, "already ran as %s; use its output" % prev["id"]
                return self._rerun(prev), None
        if kind == "cve_check":
            with self.w.lock:
                open_cves = sum(1 for q in self.w.s["proposals"].values()
                                 if q["kind"] == "cve_check" and q["by"] == by and q["status"] in OPEN_STATES)
            if open_cves >= 2:
                return None, "already %d cve_checks in flight; let Ref Hound finish them" % open_cves
        if immediate:  # the same character re-reading the same thing within the hour learns nothing new
            again = self._recent_run(by, p["argv"], now)
            if again:
                return None, "%s already ran as %s; use its output" % (
                    "you" if again["by"] == by else self._name(again["by"]), again["id"])
        if p["prescreen"]["ok"] and not immediate:
            why = self._budget(by)
            if why:
                return None, why
        p["counts"] = not immediate
        with self.w.lock:
            p["id"] = self._new_id()
        if not p["prescreen"]["ok"]:
            if p["prescreen"].get("not_installed"):  # H46 item 4: a fact - never T3, never a question
                self._save(p, status="not_installed", outcome=p["prescreen"]["reasons"][0])
                self._emit(p, "Not installed here: %s" % p["prescreen"]["reasons"][0][:120])
                return p, None
            self._save(p, status="blocked", outcome="blocked by the prescreen")
            self._emit(p, "Blocked: %s (%s)" % (title, p["prescreen"]["reasons"][0][:80]))
            return p, None
        if immediate:
            self._save(p, status="running", decision={"by": "policy", "choice": "once", "t": now,
                                                        "note": "T1: passes the probe jail"})
            self.execute(p["id"])
            return self.get(p["id"]), None
        if kind == "cve_check" and p["prescreen"]["tier"] in ("T0", "T1"):
            if p["prescreen"]["tier"] == "T1":  # read now (jail), then the Referee judges exposure
                self._save(p, status="running", decision={"by": "policy", "choice": "once", "t": now,
                                                            "note": "T1: passes the probe jail"})
                res = self._run(p)
                self._save(p, result=res)
            self._save(p, status="researching", phase="exposure")
            self._emit(p, "%s asks Ref Hound: does %s really apply?" % (self._name(by), cve))
            return self.get(p["id"]), None
        self._save(p, status="researching")
        self._emit(p, "%s proposes: %s [%s]" % (self._name(by), title, p["prescreen"]["tier"]))
        return self.get(p["id"]), None

    def _recent_run(self, by, argv, now, window=3600):
        with self.w.lock:
            for q in self.w.s["proposals"].values():
                # anyone's run counts: the crew shares notes, so a second character re-reading
                # the same thing within the hour learns nothing new either
                if q.get("argv") == argv and q["kind"] == "probe" and now - q["created"] < window \
                        and q["status"] == "done":
                    return q
        return None

    # ------------------------------------------------- H48 item 2: re-test, skip if no change
    def _ran_same(self, argv):
        """The newest DONE probe/test proposal with this exact argv (H48 item 2)."""
        best = None
        with self.w.lock:
            for q in self.w.s["proposals"].values():
                if q.get("argv") == argv and q["kind"] in ("probe", "test") and q["status"] == "done":
                    if best is None or q["created"] > best["created"]:
                        best = q
        return best

    def _refresh_every(self, p):
        """When a done command re-runs (H48 item 2): the Rulebook's refresh overlay for the
        recipe behind it when it names one, else the 6 h default (bounded like rulebook.every)."""
        from . import rulebook
        rid = str(((p.get("test") or {}).get("recipe")) or p.get("recipe") or "")
        if rid:
            r = ((self.w.s.get("rulebook") or {}).get("rules") or {}).get("refresh") or {}
            v = r.get(rid)
            if isinstance(v, int):
                return max(rulebook.REFRESH_MIN, min(rulebook.REFRESH_MAX, v))
        return REFRESH_S

    def _rerun(self, prev):
        """H48 item 2: re-run a done command at its refresh time - in place on the OLD card.
        Same output -> only last_checked/seen++ (no event, no card, no building, no chest);
        changed output -> the old card updates and says so. The prescreen runs again like
        every run; a run that would now be blocked or rise a tier goes back to you."""
        pid = prev["id"]
        now = self.clock()
        with self.w.lock:
            p = self.w.s["proposals"].get(pid)
            if p is None or p["status"] != "done":
                return None
            res = self._run(p) if p.get("argv") else None
        if res is None:
            return self.get(pid)
        if res.get("blocked"):
            self._save(p, status="blocked", result=res, outcome="blocked by the prescreen at run time")
            self._emit(p, "Re-run blocked: %s" % p["title"])
            return self.get(pid)
        if res.get("escalate"):
            p["prescreen"]["tier"] = res["escalate"]
            self._save(p, status="awaiting_you", result=None, decision=None)
            self._emit(p, "Needs you: %s (now %s)" % (p["title"], res["escalate"]))
            return self.get(pid)
        h = _out_hash(res)
        changed = p.get("out_hash") is not None and p.get("out_hash") != h
        stored = dict(res)
        stored.pop("out", None)
        seen = int(p.get("seen", 0)) + 1
        if changed:
            self._save(p, result=stored or None, out_hash=h, last_checked=now, seen=seen,
                       outcome="output changed on re-run (rc %s)" % res.get("rc"))
            self._emit(p, "Re-ran %s: output CHANGED (rc %s)" % (p["title"], res.get("rc")))
        else:
            # unchanged: no new card, no event, no building, no chest - just the old card's clock
            self._save(p, out_hash=h, last_checked=now, seen=seen)
        return self.get(pid)

    def collapse_duplicate_questions(self):
        """H48 item 2: one-shot, reversible. The live world asked the same question up to
        three times; the duplicate OPEN questions (same argv, probe or test) fold into the
        oldest one still awaiting you. Marks only - never deleted; uncollapse() restores."""
        now = self.clock()
        marked = {}
        with self.w.lock:
            keepers = []
            for p in sorted((q for q in self.w.s["proposals"].values() if q["status"] == "awaiting_you"),
                            key=lambda q: (q["created"], q["id"])):
                dup = None
                for q in keepers:
                    if p["kind"] == "test" and q["kind"] == "test" and _same_test(q, p):
                        dup = q
                        break
                    if p.get("argv") and p["kind"] in ("probe", "test") and q.get("argv") == p.get("argv") \
                            and q["kind"] in ("probe", "test"):
                        dup = q
                        break
                if dup is not None:
                    p["collapse_from"] = p["status"]
                    p["dup_of"] = dup["id"]
                    p["status"] = "collapsed"
                    p["updated"] = now
                    marked[p["id"]] = {"dup_of": dup["id"]}
                else:
                    keepers.append(p)
        return {"t": now, "marked": marked}

    def uncollapse_duplicate_questions(self):
        """H48 item 2 reversal: every proposal the collapse pass marked goes back to its
        old status. -> number restored."""
        n = 0
        with self.w.lock:
            for p in self.w.s["proposals"].values():
                if p["status"] == "collapsed" and p.get("dup_of"):
                    p["status"] = p.pop("collapse_from", "awaiting_you")
                    p.pop("dup_of", None)
                    p["updated"] = self.clock()
                    n += 1
        return n

    def _duplicate(self, p):
        """An open proposal for the same thing (same argv / test / CVE+chest), by anyone."""
        with self.w.lock:
            for q in self.w.s["proposals"].values():
                if q["status"] not in OPEN_STATES:
                    continue
                if q["kind"] != p["kind"]:
                    # H48 item 2: the same argv open as a probe AND as a test is one question
                    if p.get("argv") and q.get("argv") == p.get("argv") and p["kind"] in ("probe", "test") \
                            and q["kind"] in ("probe", "test"):
                        return q
                    continue
                if p["kind"] == "test" and _same_test(q, p):
                    return q
                if p["kind"] == "cve_check" and (q.get("cve"), q.get("chest") or q.get("pkg")) == (p.get("cve"), p.get("chest") or p.get("pkg")):
                    return q
                if p.get("argv") and q.get("argv") == p.get("argv") and p["kind"] in ("probe", "test"):
                    return q
            if p["kind"] == "test":  # already in the learned catalog: nothing to ask
                for tid, t in (self.w.s["data"].get("learned_tests") or {}).items():
                    if _same_test({"test": t, "argv": t.get("argv")}, p):
                        return {"id": tid, "status": "learned"}
        return None

    def _name(self, aid):
        a = self.w.s["agents"].get(aid) or {}
        return a.get("name", aid or "?")

    # ------------------------------------------------------------ the Referee's queue
    def next_researching(self):
        with self.w.lock:
            ps = sorted((p for p in self.w.s["proposals"].values() if p["status"] == "researching"),
                        key=lambda p: p["created"])
            return dict(ps[0]) if ps else None

    def apply_ruling(self, pid, r):
        """The Referee's ruling -> next state. Can only make things stricter."""
        with self.w.lock:
            p = self.w.s["proposals"].get(pid)
            if p is None or p["status"] != "researching":
                return None
            tier = p["prescreen"]["tier"]
            if r.get("network") and tier in ("T1", "T2") and p["kind"] != "test":
                tier = "T3"
                p["prescreen"]["tier"] = "T3"
                p["prescreen"]["reasons"].append("the Referee says it touches the network")
            if r.get("network") and p["kind"] == "test":
                r = dict(r, verdict="reject", risks=list(r.get("risks", [])) + ["learned tests must stay local"])
            v = r["verdict"]
            p["referee"] = r
            if v == "reject":
                self._save(p, status="rejected", outcome="rejected by the Referee")
                self._emit(p, "Ref Hound REJECTS %s: %s" % (p["title"], "; ".join(r.get("risks", []))[:100]))
            elif v == "approve" and tier in ("T0", "T1", "T2") and self._auto_ok(p, tier):
                self._save(p, status="approved", decision={"by": "referee" if self.autonomy == "referee" else "policy",
                                                           "choice": "once", "t": self.clock(), "note": self._why_auto(p)})
                self._emit(p, "Ref Hound APPROVES %s" % p["title"])
            elif v in ("approve", "ask") and tier in ("T0", "T1", "T2"):
                # H48 item 1: the same kind was approved before - skip the ask, never the vet.
                hit = self._shape_auto(p, tier)
                if hit is not None:
                    ps = self.vet(p["argv"], p.get("purpose") or p["title"])
                    if not ps["ok"] or TIERS.index(ps["tier"]) > TIERS.index(tier):
                        hit = None  # the world changed under it: ask as usual
                if hit is not None:
                    p["shape_key"] = hit.get("key")
                    self._save(p, status="approved",
                               decision={"by": "shape", "choice": "once", "t": self.clock(),
                                         "note": "same kind as %s you approved" % hit.get("prop")})
                    self._emit(p, "Same kind as %s you approved: %s" % (hit.get("prop"), p["title"]))
                else:
                    self._save(p, status="awaiting_you")
                    self._emit(p, "Needs you: %s (Ref Hound says %s)" % (p["title"], v.upper()))
            else:
                self._save(p, status="awaiting_you")
                self._emit(p, "Needs you: %s (Ref Hound says %s)" % (p["title"], v.upper()))
            self.on_event("ruling", p)
            return dict(p)

    def _auto_ok(self, p, tier):
        if self.autonomy == "off":
            return False
        if p["kind"] == "probe" and tier == "T2" and p.get("argv") in self.w.s["agentic"]["always"]:
            return True
        return self.autonomy == "referee" and tier in ("T0", "T1", "T2")

    def _why_auto(self, p):
        if p.get("argv") in self.w.s["agentic"]["always"]:
            return "you said ALWAYS for this exact command"
        return "autonomy=referee: the Referee approved a read-only %s" % p["prescreen"]["tier"]

    # ------------------------------------------------- H48 item 1: approved command shapes
    def _seed_shapes(self):
        """Existing approvals seed data["agentic"]["shapes"] once (H48 item 1): every
        "always" argv and every proposal you approved (once or always). Reversible - the
        forget API deletes entries - and the flag stops a restart re-seeding what you
        forgot."""
        ag = self.w.s["agentic"]
        if ag.get("shapes_seeded"):
            return
        now = self.clock()
        for argv in list(ag.get("always") or []):
            self._record_shape(argv, "T2", "you", "seed:always", now)
        with self.w.lock:
            for p in self.w.s["proposals"].values():
                dec = p.get("decision") or {}
                tier = (p.get("prescreen") or {}).get("tier")
                if dec.get("by") == "you" and dec.get("choice") in ("once", "always") and p.get("argv") \
                        and tier in ("T0", "T1", "T2") and not (p.get("referee") or {}).get("network"):
                    self._record_shape(p["argv"], tier, "you", p["id"], now)
        ag["shapes_seeded"] = True
        self.w._dirty = True

    def _record_shape(self, argv, tier, by, pid, now=None):
        """Store the shape of an approved command with the prop id that earned it
        (H48 item 1). T3 is never stored; the caller skips network-flagged rulings."""
        if not argv or tier not in ("T0", "T1", "T2"):
            return None
        sh = shape(argv)
        if not sh:
            return None
        key = _shape_key(sh)
        with self.w.lock:
            shapes = self.w.s["agentic"].setdefault("shapes", {})
            if key not in shapes:
                shapes[key] = {"prop": pid, "tier": tier, "by": by,
                               "t": now if now is not None else self.clock(),
                               "binary": sh[0], "flags": list(sh[1]),
                               "args": [_shape_arg_out(a) for a in sh[2]]}
                self.w._dirty = True
        return key

    def _shape_auto(self, p, tier):
        """The ask-you step is skipped when the PLAYER approved this shape (once or always)
        or the Referee approved that shape and it ran, at the same or a lower tier
        (H48 item 1). Never T3, never network-flagged, never a sensitive file - the
        prescreen runs again before the approval lands. -> the stored record or None."""
        if self.autonomy == "off" or not p.get("argv") or tier == "T3":
            return None
        if (p.get("referee") or {}).get("network"):
            return None
        sh = shape(p["argv"])
        if not sh:
            return None
        for tok in p["argv"][1:]:
            if vetting.is_secret_path(str(tok)):
                return None
        rank = TIERS.index(tier)
        with self.w.lock:
            shapes = self.w.s["agentic"].get("shapes") or {}
            recs = sorted(((k, r) for k, r in shapes.items() if isinstance(r, dict)),
                          key=lambda kr: kr[1].get("t", 0))
            for k, rec in recs:
                if rec.get("tier") not in ("T0", "T1", "T2"):
                    continue
                if rank > TIERS.index(rec["tier"]):
                    continue  # approved for a lower tier than this one: ask again
                if _shape_matches(sh, _shape_parse(rec)):
                    return dict(rec, key=k)
        return None

    def recheck_waiting(self):
        """Open questions of a kind you have since approved leave QUESTIONS and run (Claude review
        of H48: the shape rule only touched NEW rulings, so the old pile stayed). Same gates as
        apply_ruling: T0-T2 only, never network, never a Referee reject, a fresh vet first.
        -> number approved."""
        n = 0
        with self.w.lock:
            waiting = [p for p in self.w.s["proposals"].values()
                       if p["status"] == "awaiting_you" and p.get("argv") and p["kind"] in ("probe", "test")
                       and not p.get("reapprove")]  # an expired learned test is re-approved by you on purpose
        for p in waiting:
            with self.w.lock:
                if p["status"] != "awaiting_you":
                    continue
                tier = (p.get("prescreen") or {}).get("tier")
                r = p.get("referee") or {}
                if tier not in ("T0", "T1", "T2") or r.get("network") or r.get("verdict") not in ("approve", "ask"):
                    continue
                hit = self._shape_auto(p, tier)
                if hit is None:
                    continue
                ps = self.vet(p["argv"], p.get("purpose") or p["title"])
                if not ps["ok"] or TIERS.index(ps["tier"]) > TIERS.index(tier):
                    continue
                p["shape_key"] = hit.get("key")
                self._save(p, status="approved",
                           decision={"by": "shape", "choice": "once", "t": self.clock(),
                                     "note": "same kind as %s you approved" % hit.get("prop")})
                self._emit(p, "Same kind as %s you approved: %s" % (hit.get("prop"), p["title"]))
                n += 1
        return n

    def forget_shape(self, prop=None, shape_key=None):
        """H48 item 1: POST /api/agentic/shapes/forget - the player forgets an approved
        shape, by the prop id that earned it or by its stored key. -> (http code, body)."""
        if not prop and not shape_key:
            return 400, {"error": "prop or shape is required"}
        removed = 0
        with self.w.lock:
            shapes = self.w.s["agentic"].get("shapes") or {}
            for k in list(shapes):
                rec = shapes[k] if isinstance(shapes[k], dict) else {}
                if (prop and rec.get("prop") == prop) or (shape_key and k == shape_key):
                    del shapes[k]
                    removed += 1
            if removed:
                self.w._dirty = True
        return 200, {"ok": True, "removed": removed}

    LEGACY_FAIL = "The Referee couldn't produce a ruling ("

    @classmethod
    def legacy_failed(cls, r):
        """A ruling that failed before H42 tagged failures with `fail`: same text, no tag."""
        txt = str((r or {}).get("what_it_does") or "")
        return (not (r or {}).get("valid") and not (r or {}).get("fail") and txt.startswith(cls.LEGACY_FAIL)
                and "brain disabled" not in txt)

    def requeue_legacy_failures(self):
        """At start: questions whose ruling failed before H42 (backend timeout, no `fail` tag) never got
        the automatic retries or the ASK REF AGAIN button. Tag them and hand them back to the Referee.
        -> count requeued."""
        n = 0
        with self.w.lock:
            for p in self.w.s["proposals"].values():
                if p["status"] == "awaiting_you" and self.legacy_failed(p.get("referee")):
                    p["referee"]["fail"] = "backend"
                    self._save(p, status="researching", rerule_at=self.clock())
                    self._emit(p, "Ref Hound will rule again on %s (its earlier ruling timed out)" % p["title"])
                    n += 1
        return n

    def settle_stale(self):
        """autonomy is `referee` now: re-apply the policy to questions that were filed
        while it was `ask` and never left `awaiting_you`. Only REF HOUND's `approve`
        rulings on a stored T0-T2 pass, and only if a FRESH prescreen gives the same
        or a lower tier (T2 also needs the sandbox - vet() turns a sandboxless T2 into
        T3, which is a rise and stays with you). T3 is never settled automatically.
        A fresh prescreen that blocks is marked blocked, like decide(). -> count settled."""
        if self.autonomy != "referee":
            return 0
        n = 0
        with self.w.lock:
            for p in self.w.s["proposals"].values():
                if p["status"] != "awaiting_you":
                    continue
                if (p.get("referee") or {}).get("verdict") != "approve":
                    continue  # the Referee asked for a human / rejected: not ours to settle
                tier = (p.get("prescreen") or {}).get("tier")
                if tier not in ("T0", "T1", "T2"):
                    continue  # T3 (or no tier) is never settled automatically
                if p.get("argv") and p["kind"] != "test":
                    ps = self.vet(p["argv"], p.get("purpose") or p["title"])
                    if not ps["ok"]:  # never auto-approve a command the prescreen now blocks
                        self._save(p, status="blocked", outcome="blocked by the prescreen")
                        self._emit(p, "Blocked: %s (%s)" % (p["title"], ps["reasons"][0][:80]))
                        continue
                    p["prescreen"]["tier"] = ps["tier"]
                    if TIERS.index(ps["tier"]) > TIERS.index(tier):
                        continue  # rose since it was filed (incl. T2 -> T3, sandbox gone): stays with you
                    p["run_argv"] = ps["argv"]
                self._save(p, status="approved",
                           decision={"by": "referee", "choice": "once", "t": self.clock(),
                                     "note": "autonomy is referee now"})
                self._emit(p, "Settled by REF HOUND: %s (autonomy is referee now)" % p["title"])
                self.w.s["agentic"]["answered"] = self.w.s["agentic"].get("answered", 0) + 1
                self.on_event("answered", p)
                n += 1
        if n:
            self.w.emit("proposal", "%d old question%s settled by REF HOUND under autonomy=referee"
                        % (n, "" if n == 1 else "s"))
        return n

    # ------------------------------------------------------------ the human
    def questions(self):
        with self.w.lock:
            qs = sorted((p for p in self.w.s["proposals"].values() if p["status"] == "awaiting_you"),
                        key=lambda p: p["created"])
            return [{"id": p["id"], "by": p["by"], "title": p["title"], "kind": p["kind"], "argv": p.get("argv"),
                     "tier": p["prescreen"]["tier"], "purpose": p.get("purpose"), "test": p.get("test"),
                     "cve": p.get("cve"), "referee": p.get("referee") or {},
                     "lifted": (p["prescreen"] or {}).get("lifted") or [],  # H31: what pre-blocks would have dropped
                     "options": list(OPTIONS)} for p in qs]

    def decide(self, pid, choice, note=None):
        """POST /api/proposals/<id>/decide -> (http code, body)."""
        if choice not in OPTIONS:
            return 400, {"error": "choice must be once|always|deny"}
        with self.w.lock:
            p = self.w.s["proposals"].get(pid)
            if p is None:
                return 404, {"error": "no such proposal"}
            if p["status"] != "awaiting_you":
                return 409, {"error": "proposal is %s, not awaiting you" % p["status"]}
            note = str(note or "")[:300] or None
            if choice != "deny" and p.get("argv") and p["kind"] != "test":  # re-vet: a blocked command is never yours to approve
                ps = self.vet(p["argv"], p.get("purpose") or p["title"])
                if not ps["ok"]:
                    self._save(p, status="blocked", outcome="blocked by the prescreen")
                    return 409, {"error": "the prescreen now blocks it: " + "; ".join(ps["reasons"]), "proposal": self.public(p)}
                if ps["tier"] == "T3":
                    p["prescreen"]["tier"] = "T3"
                p["run_argv"] = ps["argv"]
            self.w.s["agentic"]["answered"] = self.w.s["agentic"].get("answered", 0) + 1
            dec = {"by": "you", "choice": choice, "note": note, "t": self.clock()}
            if choice == "deny":
                self._save(p, status="denied", decision=dec, outcome="denied by you")
                self._emit(p, "You denied: %s" % p["title"])
            else:
                if choice == "always" and p["kind"] == "probe" and p["prescreen"]["tier"] == "T2":
                    if p["argv"] not in self.w.s["agentic"]["always"]:
                        self.w.s["agentic"]["always"].append(list(p["argv"]))
                elif choice == "always" and p["prescreen"]["tier"] == "T3":
                    dec["note"] = ((note or "") + " (T3 always asks: treated as once)").strip()
                # H48 item 1: approved once means approved for that KIND of command - store
                # the shape so the next same-kind proposal skips the ask (never T3, never
                # network-flagged).
                tier = p["prescreen"]["tier"]
                if p.get("argv") and tier in ("T0", "T1", "T2") and not (p.get("referee") or {}).get("network"):
                    p["shape_key"] = self._record_shape(p["argv"], tier, "you", p["id"])
                self._save(p, status="approved", decision=dec)
                self._emit(p, "You approved (%s): %s" % (choice, p["title"]))
            self.on_event("answered", p)
            return 200, {"ok": True, "proposal": self.public(p)}

    # H42 item 2: after a FAILED ruling a human can ask the Referee again. "disabled" is not
    # in RERULE_FAILS: re-asking a disabled brain just fails again until the config changes.
    RERULE_FAILS = ("backend", "auth", "malformed")
    RERULE_GAP_S = 30

    def rerule(self, pid):
        """POST /api/proposals/<id>/rerule -> (http code, body). Re-queues a proposal whose
        ruling failed (backend error or a garbled reply) for the Referee. Only while it is
        still awaiting you, only if the ruling actually failed, and at most once per 30 s
        per proposal. The phase is kept, so an exposure check re-runs as an exposure check."""
        now = self.clock()
        with self.w.lock:
            p = self.w.s["proposals"].get(pid)
            if p is None:
                return 404, {"error": "no such proposal"}
            if p["status"] != "awaiting_you":
                return 409, {"error": "proposal is %s, not awaiting you" % p["status"]}
            r = p.get("referee") or {}
            if r.get("valid") or (r.get("fail") not in self.RERULE_FAILS and not self.legacy_failed(r)):
                return 409, {"error": "the Referee's ruling on this one did not fail"}
            last = float(p.get("rerule_at") or 0)
            if now - last < self.RERULE_GAP_S:
                return 429, {"error": "you just asked Ref Hound: try again in %d s"
                            % max(1, math.ceil(self.RERULE_GAP_S - (now - last)))}
            self._save(p, status="researching", rerule_at=now)
            self._emit(p, "You asked Ref Hound to rule again on %s" % p["title"])
            return 200, {"ok": True, "proposal": self.public(p)}

    def batch_candidates(self):
        """Questions the Referee already approved and that are read-only T0-T2: safe to approve together.
        T3 (network / unsandboxed) is never batched - each one gets its own look."""
        with self.w.lock:
            return [p["id"] for p in sorted(self.w.s["proposals"].values(), key=lambda p: p["created"])
                    if p["status"] == "awaiting_you" and (p.get("referee") or {}).get("verdict") == "approve"
                    and (p.get("prescreen") or {}).get("tier") in ("T0", "T1", "T2")]

    def decide_batch(self, choice, ids=None, note=None):
        """POST /api/proposals/decide-batch -> (http code, body). choice once|always|deny.
        Only batch candidates are touched (an id that is not one is skipped, not decided)."""
        if choice not in OPTIONS:
            return 400, {"error": "choice must be once|always|deny"}
        ok_ids = self.batch_candidates()
        want = ok_ids if ids is None else [i for i in ids if i in ok_ids]
        done, failed = [], []
        for pid in want:
            code, body = self.decide(pid, choice, note or "batch: REF HOUND approved")
            (done if code == 200 else failed).append({"id": pid, "error": body.get("error")} if code != 200 else pid)
        skipped = [] if ids is None else [i for i in ids if i not in ok_ids]
        return 200, {"ok": True, "decided": done, "failed": failed, "skipped": skipped}

    # ------------------------------------------------------------ execution
    def next_approved(self):
        with self.w.lock:
            ps = sorted((p for p in self.w.s["proposals"].values() if p["status"] == "approved"),
                        key=lambda p: p["updated"])
            return dict(ps[0]) if ps else None

    def _run(self, p):
        """Dispatch by tier, after a fresh prescreen. -> result dict."""
        ps = self.vet(p["argv"], p.get("purpose") or p["title"])
        if not ps["ok"]:
            return {"rc": -1, "ok": False, "out_excerpt": "", "sandboxed": False, "error": "blocked at run time: " +
                    "; ".join(ps["reasons"]), "blocked": True}
        tier = ps["tier"]
        rank = TIERS.index
        if rank(tier) > rank(p["prescreen"]["tier"]):  # got riskier since approval -> back to you
            return {"rc": -1, "ok": False, "out_excerpt": "", "sandboxed": False, "error": "tier rose to " + tier,
                    "escalate": tier}
        if tier == "T1":
            res = self.jail_run(ps["argv"])
            sandboxed = False
        elif tier == "T2":
            res = self.sandbox.run(ps["argv"])
            sandboxed = True
        else:
            if (p.get("decision") or {}).get("by") != "you":  # T3 only ever runs on YOUR decision
                return {"rc": -1, "ok": False, "out_excerpt": "", "sandboxed": False, "error": "T3 needs your approval",
                        "escalate": "T3"}
            res = self.run_host(ps["argv"])
            sandboxed = False
        out = vetting.redact(res.get("out") or "")
        return {"rc": res.get("rc"), "ok": bool(res.get("ok")), "out_excerpt": out[:1500], "out": out[:6000],
                "sandboxed": sandboxed, "tier": tier, "ms": res.get("ms", 0), "error": res.get("error"),
                "argv": ps["argv"]}

    def execute(self, pid):
        """Run an approved (or T1) proposal. Returns the updated proposal."""
        with self.w.lock:
            p = self.w.s["proposals"].get(pid)
            if p is None or p["status"] not in ("approved", "running"):
                return None
            self._save(p, status="running")
        if p["kind"] == "test":
            self.on_event("learn", p)
            return self.get(pid)
        res = self._run(p) if p.get("argv") else None
        if res and res.get("blocked"):
            self._save(p, status="blocked", result=res, outcome="blocked by the prescreen at run time")
            self._emit(p, "Blocked at run time: %s" % p["title"])
            return self.get(pid)
        if res and res.get("escalate"):
            p["prescreen"]["tier"] = res["escalate"]
            self._save(p, status="awaiting_you", result=None, decision=None)
            self._emit(p, "Needs you: %s (now %s)" % (p["title"], res["escalate"]))
            return self.get(pid)
        stored = dict(res or {})
        h = _out_hash(res)  # H48 item 2: a re-run compares against this hash
        stored.pop("out", None)
        self._save(p, result=stored or None, **({"out_hash": h} if h is not None else {}))
        if p["kind"] == "cve_check":
            self._save(p, status="researching", phase="exposure")
            self.on_event("ran", p, res)
            return self.get(pid)
        # H48 item 1: a Referee-approved command that ran earns its shape for the same kind.
        dec = p.get("decision") or {}
        if res and res.get("ok") and p.get("argv") and (p.get("referee") or {}).get("verdict") == "approve" \
                and dec.get("by") in ("referee", "policy") and not (p.get("referee") or {}).get("network"):
            self._record_shape(p["argv"], (p.get("prescreen") or {}).get("tier"), "referee", p["id"])
        self._save(p, status="done")
        self._emit(p, "Ran %s: rc %s%s" % (p["title"], res["rc"] if res else "-", " (sandboxed)" if res and
                                            res.get("sandboxed") else ""))
        self.on_event("ran", p, res)
        return self.get(pid)

    def finish(self, pid, outcome, **fields):
        with self.w.lock:
            p = self.w.s["proposals"].get(pid)
            if p is not None:
                fields.setdefault("status", "done")
                self._save(p, outcome=outcome, **fields)

    # ------------------------------------------------------------ housekeeping
    def expire(self):
        now = self.clock()
        n = 0
        with self.w.lock:
            for p in self.w.s["proposals"].values():
                if p["status"] in ("awaiting_you", "researching", "prescreen") and now - p["created"] > EXPIRE_S:
                    self._save(p, status="expired", outcome="no answer within 24 h")
                    n += 1
            # keep the file small: drop the oldest finished proposals beyond 400
            done = sorted((p for p in self.w.s["proposals"].values() if p["status"] not in OPEN_STATES),
                          key=lambda p: p["updated"])
            for p in done[:max(0, len(self.w.s["proposals"]) - 400)]:
                del self.w.s["proposals"][p["id"]]
        return n

    @staticmethod
    def public(p):
        out = {k: p.get(k) for k in ("id", "by", "kind", "title", "argv", "purpose", "test", "cve", "chest", "status",
                                     "prescreen", "referee", "decision", "result", "outcome", "created", "updated",
                                     "shape_key", "seen", "last_checked")}
        if out["result"]:
            out["result"] = {k: v for k, v in out["result"].items() if k != "out"}
        return out

    def recent(self, n=50):
        with self.w.lock:
            ps = sorted(self.w.s["proposals"].values(), key=lambda p: (p["created"], p["id"]), reverse=True)[:n]
            return [self.public(p) for p in ps]
