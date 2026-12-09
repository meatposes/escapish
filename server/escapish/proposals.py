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
import math
import os
import subprocess
import time

from . import jail, learned, netscan, toolbox, vetting

OPTIONS = ["once", "always", "deny"]
OPEN_STATES = ("prescreen", "researching", "awaiting_you", "approved", "running")
EXPIRE_S = 24 * 3600
HOST_TIMEOUT_S = 20
KINDS = ("probe", "test", "cve_check", "hypothesis")
TIERS = ("T0", "T1", "T2", "T3")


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
    out = (p.stdout + (b"\n" + p.stderr if p.stderr else b""))[:jail.MAX_OUTPUT].decode("utf-8", "replace")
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
        else:
            p["prescreen"] = {"ok": True, "tier": "T0", "reasons": ["no command: research only"]}
        immediate = p["prescreen"]["ok"] and kind == "probe" and p["prescreen"]["tier"] == "T1"
        dup = self._duplicate(p)
        if dup and not immediate:
            if dup.get("status") == "learned":
                return None, "already covered by %s" % dup["id"]
            return None, "already proposed as %s (%s)" % (dup["id"], dup["status"])
        if kind == "cve_check":
            with self.w.lock:
                open_cves = sum(1 for q in self.w.s["proposals"].values()
                                 if q["kind"] == "cve_check" and q["by"] == by and q["status"] in OPEN_STATES)
            if open_cves >= 2:
                return None, "already %d cve_checks in flight; let Ref Hound finish them" % open_cves
        if immediate:  # the same character re-reading the same thing within the hour learns nothing new
            again = self._recent_run(by, p["argv"], now)
            if again:
                return None, "%s already ran this within the hour (%s); use its output" % (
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

    def _duplicate(self, p):
        """An open proposal for the same thing (same argv / test / CVE+chest), by anyone."""
        with self.w.lock:
            for q in self.w.s["proposals"].values():
                if q["status"] not in OPEN_STATES or q["kind"] != p["kind"]:
                    continue
                if p["kind"] == "test" and _same_test(q, p):
                    return q
                if p["kind"] == "cve_check" and (q.get("cve"), q.get("chest") or q.get("pkg")) == (p.get("cve"), p.get("chest") or p.get("pkg")):
                    return q
                if p["kind"] == "probe" and p.get("argv") and q.get("argv") == p.get("argv"):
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
        stored.pop("out", None)
        self._save(p, result=stored or None)
        if p["kind"] == "cve_check":
            self._save(p, status="researching", phase="exposure")
            self.on_event("ran", p, res)
            return self.get(pid)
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
                                     "prescreen", "referee", "decision", "result", "outcome", "created", "updated")}
        if out["result"]:
            out["result"] = {k: v for k, v in out["result"].items() if k != "out"}
        return out

    def recent(self, n=50):
        with self.w.lock:
            ps = sorted(self.w.s["proposals"].values(), key=lambda p: (p["created"], p["id"]), reverse=True)[:n]
            return [self.public(p) for p in ps]
