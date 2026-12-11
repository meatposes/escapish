"""The agentic layer's coordinator (docs/AGENTIC.md).

Wires explorer brains, the Referee, proposals, learned tests and the
gamification (XP, levels, novel vectors, score panel) into the world:
  - one background loop: expire proposals, run due learned tests, let the
    Referee research + rule on one proposal, execute one approved proposal;
  - Agent threads call brain_step() between their deterministic tasks;
  - World.snapshot() calls decorate() to add proposals/questions/learned/
    agentic/score and the per-agent xp/level/notebook (contract §10).
Off (config, autonomy=off, or no LLM key) => nothing here runs and the
deterministic crew is unchanged.
"""
import math
import threading
import time

from . import checks, city_growth, learned, llm, netscan, referee as referee_mod, rulebook, toolbox, vetting
from .proposals import OPEN_STATES, Proposals
from .sandbox import Sandbox

REFEREE_ID = "referee"
BOOTH_ID = "self:k:referee_booth"
BOOTH_XY = (5, 5)  # beside the kernel ring, clear of every district plate
DEFAULTS = {"enabled": True, "autonomy": "referee", "search_url": referee_mod.SEARCH_URL,
            "sandbox_image": "python:3.13-slim", "brain_steps_per_hour": 12, "proposals_per_hour": 6,
            "max_open_proposals": 3, "referee_calls_per_hour": 20, "learned_every": 3600,
            # H44: a learned test that has run this many times without ever firing is a dud - the
            # scorecard flags it and a notebook lesson tells its owner (item 5 retires it)
            "idle_runs": 5,
            "preblocks": True}  # H31: safety pre-blocks active by default (admin-only switch)
XP = {"building": 1, "chest": 3, "hypothesis_confirmed": 10, "learned": 15, "exposure": 20, "novel": 25, "ruling": 5,
      "sealed": 30}
# H44 item 5: novelty pressure - a topic with at most NOVEL_THIN learned tests pays NOVEL_BONUS,
# a topic with at least NOVEL_DENSE pays NOVEL_DIM; in between pays flat.
NOVEL_THIN, NOVEL_DENSE = 2, 8
NOVEL_BONUS, NOVEL_DIM = 1.5, 0.5
STAT_KEYS = ("approved", "rejected", "denied", "learned", "confirmed", "refuted", "novel")
PREFIX = {"kernel": "k", "users": "u", "filesystem": "fs", "network": "net", "services": "svc", "containers": "ct",
          "schedule": "sch", "logs": "log"}


def queue_followup(data, p, key, v, t):
    """H45 item 5: an unknown exposure verdict is not a dead end. Record WHICH evidence
    was missing and queue ONE follow-up probe idea for the agent that asked, deduped per
    key and capped at 20, so the crew can re-probe instead of forgetting."""
    ideas = data.setdefault("probe_ideas", [])
    if any(i.get("key") == key for i in ideas):
        return
    ideas.append({"key": key, "agent": p.get("by"), "cve": p.get("cve"),
                  "needs": v.get("needs") or "more evidence", "t": t})
    del ideas[:-20]


def settings(cfg):
    a = dict(DEFAULTS)
    a.update((cfg or {}).get("agentic") or {})
    if a.get("autonomy") not in ("ask", "referee", "off"):
        a["autonomy"] = "ask"
    return a


def wanted(cfg, brain):
    """Is the agentic layer on? Needs config on, autonomy != off, and an LLM brain with a key."""
    a = settings(cfg)
    return bool(a.get("enabled")) and a["autonomy"] != "off" and brain is not None and brain.enabled() and \
        bool(brain.key())


def level(xp):
    return int(math.floor(math.sqrt(max(0, xp) / 10.0)))


def retire(world):
    """Agentic layer off: take the Referee off the map (its booth stays, greyed)."""
    with world.lock:
        world.s["agents"].pop(REFEREE_ID, None)
        b = world.s["buildings"].get(BOOTH_ID)
        if b:
            b["gone"] = True


class Agentic:
    def __init__(self, world, cfg, brain, sandbox=None, ref=None, clock=None, search_opener=None, osv_opener=None):
        self.w, self.cfg, self.brain = world, cfg, brain
        self.a = settings(cfg)
        full = dict(cfg or {}, agentic=self.a)
        self.clock = clock or world.clock
        self.sandbox = sandbox if sandbox is not None else Sandbox(full)
        self.referee = ref or referee_mod.Referee(brain, full, sandbox=self.sandbox, opener=search_opener,
                                                  osv_opener=osv_opener, clock=self.clock,
                                                  inv_fn=lambda: (world.s.get("data") or {}).get("toolbox") or {})
        self.props = Proposals(world, full, self.sandbox, clock=self.clock, on_event=self._on_proposal)
        from .explorer import Explorer
        self.explorer = Explorer(self)
        self.lock = threading.RLock()
        llm._PERSONAS.setdefault("ref_hound", referee_mod.PERSONA)
        with world.lock:
            ag = world.s.setdefault("agentic", {})
            for k, v in (("xp", {}), ("notebook", {}), ("steps", {}), ("outputs", {}), ("novel", []),
                         ("learned_n", 0), ("hyp_n", 0), ("stats", {}), ("lessons_noted", {})):
                ag.setdefault(k, v)
        world.agentic = self
        world.on_apply = self.on_apply

    def reconfigure(self, cfg):
        """Live apply (settings §2): settings update cfg in place, so re-read [agentic] and
        propagate to the sub-components. Each is guarded so one live-apply bug can't stop the rest."""
        self.cfg = cfg
        self.a = settings(cfg)
        for comp in (self.sandbox, self.referee, self.props, self.explorer):
            fn = getattr(comp, "reconfigure", None)
            if callable(fn):
                try:
                    fn(cfg)
                except Exception as e:
                    print("agentic: %s.reconfigure failed: %s" % (type(comp).__name__, type(e).__name__))
        try:  # autonomy switched to referee live: settle the questions REF HOUND already approved
            self.props.settle_stale()
        except Exception as e:
            print("agentic: props.settle_stale failed: %s" % type(e).__name__)

    # ------------------------------------------------------------ setup
    def install(self):
        """The Referee booth beside the kernel ring, and REF HOUND standing by it."""
        with self.w.lock:
            s = self.w.s
            if BOOTH_ID not in s["buildings"]:
                x, y = BOOTH_XY
                s["buildings"][BOOTH_ID] = {"id": BOOTH_ID, "district": "self:kernel", "kind": "booth",
                                            "label": "REFEREE BOOTH", "x": x, "y": y, "w": 1, "h": 1, "z": 2,
                                            "detail": {"who": "Ref Hound", "rules on": "every new probe and test"},
                                            "born": self.clock(), "src": "referee", "gone": False}
                self.w.emit("building", "Built REFEREE BOOTH", REFEREE_ID, BOOTH_ID)
            s["buildings"][BOOTH_ID]["gone"] = False
            st = s["agents"].get(REFEREE_ID, {})
        self.w.set_agent(REFEREE_ID, name="REF HOUND", role="referee", persona="ref_hound", x=BOOTH_XY[0] + 0.5,
                         y=BOOTH_XY[1] + 1.35, facing="sw", state="idle", bubble=None, district="self:kernel",
                         thought=st.get("thought") or "Standing by the booth. Every new idea gets sniffed before it runs.",
                         said=st.get("said"))
        self._one_shot_passes()

    def _one_shot_passes(self):
        """H44 items 4+6: one-shot data passes over learned tests and findings, each guarded by a
        flag in data so it runs at most once per world. Marks only - never deletes - and reversible
        (learned.unflag_good_state / learned.undupe). H46 item 6: the not_installed migration.
        H48 item 2: duplicate open questions fold into one (proposals.uncollapse_duplicate_questions
        reverses it)."""
        with self.w.lock:
            data = self.w.s["data"]
            if not data.get("good_state_pass"):
                marked = learned.flag_good_state(data, self.clock())
                data["good_state_pass"] = {"t": self.clock(), "marked": marked}
                self.w._dirty = True
            if not data.get("dedupe_pass"):
                data["dedupe_pass"] = learned.dedupe(data, self.clock())
                self.w._dirty = True
            if not data.get("not_installed_pass"):  # H46 item 6
                data["not_installed_pass"] = self._migrate_not_installed()
                self.w._dirty = True
            if not data.get("not_installed_pass2"):  # questions asked while the inventory was empty
                data["not_installed_pass2"] = self._migrate_not_installed(open_only=True)
                self.w._dirty = True
            if not data.get("dup_questions_pass"):  # H48 item 2
                data["dup_questions_pass"] = self.props.collapse_duplicate_questions()
                self.w._dirty = True

    def _migrate_not_installed(self, open_only=False):
        """H46 item 6: one-shot, reversible. The old prescreen phrased an unresolvable binary as a
        T3 question ("binary 'x' not found in ..."); a missing tool is a fact, not a question. Mark
        the stuck cards not_installed, keeping the old status/outcome in the pass record so the
        migration can be undone. Never deletes a proposal."""
        marked = {}
        with self.w.lock:
            for pid, p in list(self.w.s["proposals"].items()):
                ps = p.get("prescreen") or {}
                hits = [r for r in (ps.get("reasons") or []) if "not found in" in str(r)]
                if not hits or p.get("status") == "not_installed" or p.get("kind") == "docker_exec":
                    continue
                if open_only and p.get("status") not in OPEN_STATES:
                    continue
                marked[pid] = {"status": p.get("status"), "outcome": p.get("outcome")}
                p["status"] = "not_installed"
                p["outcome"] = str(hits[0])
                ps["not_installed"] = True
        return {"t": self.clock(), "marked": marked}

    def start(self, stop, period=2.0):
        self.install()
        sb = self.sandbox.status(refresh=True)
        print("agentic: on autonomy=%s sandbox=%s search=%s" % (self.a["autonomy"], "ok" if sb["ok"] else
                                                                  "OFF (" + sb["error"] + ")", self.referee.search_url or "off"),
              flush=True)
        try:  # questions whose ruling failed before H42: back to the Referee
            self.props.requeue_legacy_failures()
        except Exception as e:
            print("agentic: props.requeue_legacy_failures failed: %s" % type(e).__name__)
        try:  # starting under referee: settle questions REF HOUND approved while autonomy was ask
            self.props.settle_stale()
        except Exception as e:
            print("agentic: props.settle_stale failed: %s" % type(e).__name__)
        try:  # H46 item 5: inventory scan at start; tools newly installed since the last scan queue one lead each (deduped by led{})
            toolbox.refresh(self.w, clock=self.clock, survey_leads=True)
        except Exception as e:
            print("agentic: toolbox.refresh failed: %s" % type(e).__name__)

        def loop():
            while not stop.is_set():
                try:
                    self.tick()
                except Exception as e:  # the coordinator never dies
                    import traceback
                    traceback.print_exc()
                    self.w.emit("agent", "Ref Hound tripped: %s" % e, REFEREE_ID)
                stop.wait(period)

        threading.Thread(target=loop, daemon=True, name="agentic").start()

    # ------------------------------------------------------------ the loop
    def tick(self):
        """One round of background work. -> list of what it did (for tests)."""
        did = []
        if self.props.expire():
            did.append("expired")
        if toolbox.daily(self.w, clock=self.clock):  # H46 item 1: daily scan + new-ground leads
            did.append("toolbox")
        if self.run_learned_due():
            did.append("learned")
        if self.props.recheck_waiting():  # a kind you approved since: leave QUESTIONS, run
            did.append("shape-approved")
        p = self.props.next_researching()
        if p is not None and self.referee.budget_left() > 0 and self.brain._budget():
            self.referee.take_budget()
            self._referee_work(p)
            did.append("ruled:" + p["id"])
        p = self.props.next_approved()
        if p is not None:
            self.props.execute(p["id"])
            did.append("ran:" + p["id"])
        v = self.verify_findings()
        if v:
            did.append("verify:" + v)
        with self.w.lock:  # H44 item 3: outcome lessons for the crew, each noted once
            crew = sorted(a for a in (self.w.s.get("agents") or {}) if a != REFEREE_ID)
        for aid in crew:
            self.scorecard_lessons(aid)
        return did

    VERIFY_EVERY = 600

    def verify_findings(self):
        """You marked a crew finding fixed (fix_pending): re-run its read at the tier it was found at and
        look for the quoted evidence. Gone (and the read succeeded) -> verified; still there -> reopened.
        One per tick; never above the original tier (T3 is never re-run without you). -> finding id or None."""
        now = self.clock()
        with self.w.lock:
            finds = self.w.s["data"].get("agent_findings") or {}
            todo = None
            for c in sorted(self.w.s["chests"].values(), key=lambda c: c["id"]):
                if c["status"] != "fix_pending" or not c["key"].startswith("find:"):
                    continue
                fid = c["key"][5:]
                f = finds.get(fid)
                if f and not f.get("resolved") and now - f.get("verify_at", 0) >= self.VERIFY_EVERY and f.get("argv"):
                    todo = fid
                    f["verify_at"] = now
                    break
            if todo is None:
                return None
            f = dict(finds[todo])
            orig = (self.w.s["proposals"].get(f.get("prop")) or {}).get("prescreen") or {}
        pseudo = {"argv": f["argv"], "title": "re-check: " + f["title"], "purpose": "verify a fix",
                  "prescreen": {"tier": orig.get("tier", "T1")}, "decision": {"by": "policy"}}
        res = self.props._run(pseudo)
        norm = lambda t: " ".join(str(t or "").split())
        if not res.get("ok"):
            self.w.emit("note", "Couldn't re-check %s automatically (%s); it stays fix pending." % (
                f["title"][:60], (res.get("error") or "read failed")[:60]), f.get("by"), "find:" + todo)
            return None
        gone = norm(f.get("quote")) not in norm(res.get("out"))
        with self.w.lock:
            finds = dict(self.w.s["data"].get("agent_findings") or {})
            if gone:
                finds[todo] = dict(finds[todo], resolved=now)
        self.w.apply("find:" + todo, {"data": {"agent_findings": finds}}, None, None)
        return todo

    # ------------------------------------------------------------ outcome scorecard (H44 item 3)
    def _outcomes(self, aid):
        """Deterministic bucketing of what became of one agent's work - no LLM, computed under lock.
        findings: accepted (a chest lives for it) / fixed (resolved or sealed) / ignored (nobody acted)
        / retired (Rules Council). tests: cumulative runs/fired from learned_stats. hypotheses: tallied."""
        with self.w.lock:
            s = self.w.s
            data = s.get("data") or {}
            finds = {k: v for k, v in (data.get("agent_findings") or {}).items()
                     if isinstance(v, dict) and v.get("by") == aid}
            chests = {c.get("key"): c for c in (s.get("chests") or {}).values() if isinstance(c, dict)}
            retired = {r.get("id") for r in
                       (((s.get("rulebook") or {}).get("rules") or {}).get("retired_findings") or [])
                       if isinstance(r, dict)}
            tests = {k: v for k, v in (data.get("learned_tests") or {}).items()
                     if isinstance(v, dict) and v.get("by") == aid}
            stats = data.get("learned_stats") or {}
            hyps = {k: h for k, h in (data.get("hypotheses") or {}).items()
                    if isinstance(h, dict) and h.get("by") == aid}
        idle = int(self.a.get("idle_runs", 5))
        acc, fixed, ignored, ret, duds = [], [], [], [], []
        for fid in sorted(finds):
            f, c = finds[fid], chests.get("find:" + fid)
            if fid in retired:
                ret.append(fid)
            elif f.get("resolved") or (c and c.get("status") == "sealed"):
                fixed.append(fid)
            elif c:
                acc.append(fid)
            else:
                ignored.append(fid)
        for tid in sorted(tests):
            st = stats.get(tid) or {}
            runs, fired = int(st.get("runs", 0)), int(st.get("fired", 0))
            if runs >= idle and fired == 0:
                duds.append((tid, tests[tid].get("title") or tid, runs))
        refuted = [(hid, h) for hid, h in sorted(hyps.items()) if h.get("refuted")]
        return {"acc": acc, "fixed": fixed, "ignored": ignored, "ret": ret, "duds": duds,
                "conf": sum(1 for h in hyps.values() if h.get("confirmed")),
                "refuted": refuted,
                "open": sum(1 for h in hyps.values() if not h.get("confirmed") and not h.get("refuted")),
                "idle": idle}

    def scorecard(self, aid):
        """The agent's own outcome ledger as compact prompt lines (H44 item 3)."""
        b = self._outcomes(aid)
        lines = ["- findings: %d accepted (%s), %d fixed (%s), %d ignored, %d retired by the Rules Council (%s)" % (
            len(b["acc"]), ", ".join(b["acc"]) or "-", len(b["fixed"]), ", ".join(b["fixed"]) or "-",
            len(b["ignored"]), len(b["ret"]), ", ".join(b["ret"]) or "-")]
        if b["ignored"]:
            lines.append("  ignored = no chest ever came of it: quote probe output exactly and make sure the read runs")
        for tid, title, runs in b["duds"]:
            lines.append("- test %s '%s' ran %dx and never fired - the pattern probably doesn't match real output"
                         % (tid, title[:40], runs))
        if b["conf"] or b["refuted"] or b["open"]:
            lines.append("- hypotheses: %d confirmed, %d refuted, %d open" % (b["conf"], len(b["refuted"]), b["open"]))
        return lines

    def scorecard_lessons(self, aid):
        """H44 item 3: derive notebook lessons from the outcome ledger - each once, never spammed
        (guard lives in agentic state lessons_noted). Called from tick()."""
        with self.w.lock:
            noted = self.w.s["agentic"].setdefault("lessons_noted", {})
        b = self._outcomes(aid)
        for tid, title, runs in b["duds"]:
            if "idle:" + tid not in noted:
                noted["idle:" + tid] = True
                self.explorer.note(aid, "Lesson: test %s '%s' ran %d times and never fired - its pattern probably "
                                  "doesn't match the real output. Re-check the read, or propose retiring it."
                                  % (tid, title[:40], runs))
        for hid, h in b["refuted"]:
            if "refuted:" + hid not in noted:
                noted["refuted:" + hid] = True
                self.explorer.note(aid, "Lesson: hypothesis %s '%s' was refuted by %s - the ground is different "
                                  "than you assumed; trust the test's read over your guess."
                                  % (hid, (h.get("title") or "?")[:40], h.get("refuted_by") or "?"))
        if len(b["ignored"]) >= 2 and "ignored:" + aid not in noted:
            noted["ignored:" + aid] = True
            self.explorer.note(aid, "Lesson: %d of your findings never became chests - the world didn't act on "
                              "them. Quote probe output exactly and make sure the read really runs."
                              % len(b["ignored"]))

    def _ref(self, **f):
        self.w.set_agent(REFEREE_ID, **f)

    def _referee_work(self, p):
        tool = vetting.tool_name(p["argv"][0]) if p.get("argv") else (p.get("cve") or "?")
        self._ref(state="probing", bubble=("sniffing %s" % tool)[:28],
                  thought="Researching %s: local docs, web search%s." % (p["title"][:60], ", OSV" if p.get("cve") else ""))
        if p.get("phase") == "exposure":
            self._exposure(p)
            return
        r = self.referee.rule(p)
        self._ref(state="thinking", bubble="???")
        out = self.props.apply_ruling(p["id"], r)
        msg = "%s on %s: %s" % (r["verdict"].upper(), p["title"][:50], r.get("what_it_does") or "")
        self._ref(state="idle", bubble=None, thought=msg[:400], said=msg[:200])
        if out and r["verdict"] in ("approve", "reject") and r.get("sources"):
            self.xp(REFEREE_ID, XP["ruling"], "sourced ruling", p["id"])

    def _exposure(self, p):
        """Referee judges whether the CVE applies - chest-bound, or package-bound (pkg)."""
        with self.w.lock:
            c = dict(self.w.s["chests"].get(p.get("chest") or "", {}) if p.get("chest") else {})
            d = dict(self.w.s["data"])
        out = ((p.get("result") or {}).get("out_excerpt")) or None
        target, pkg = c, None
        if not c:
            pkg = p.get("pkg")
            if pkg:
                vpkg = (d.get("vulns") or {}).get(pkg) or {}
                target = {"title": "%s (installed %s)" % (pkg, vpkg.get("version", "?")),
                          "severity": vpkg.get("severity") or "medium",
                          "evidence": "Installed package %s; crew question: %s" % (pkg, (p.get("purpose") or "")[:300])}
        v = self.referee.assess_exposure(p, target, out)
        v.update({"cve": p.get("cve"), "by": p["by"], "proposal": p["id"], "t": self.clock()})
        key = c.get("key") or ("cvex:%s:%s" % (pkg, p.get("cve")) if pkg else None)
        if key:
            with self.w.lock:
                self.w.s["data"].setdefault("exposures", {})[key] = v
                if v["exposure"] == "unknown":
                    # H45 item 5: record the missing evidence + one follow-up probe idea.
                    queue_followup(self.w.s["data"], p, key, v, self.clock())
                self.w._dirty = True
        self.props.finish(p["id"], "exposure: %s" % v["exposure"])
        if c.get("key"):
            self.w.emit("proposal", "Ref Hound: %s on %s -> %s" % (
                p.get("cve"), (c.get("title") or "?")[:50], v["exposure"].upper().replace("_", " ")),
                p["by"], p.get("chest") or p["id"])
        elif pkg:
            self._cvex_pkg(p, pkg, key, v)
        self._ref(state="idle", bubble=None, thought=("%s: %s. %s" % (p.get("cve"), v["exposure"], v["why"]))[:400])
        if v["exposure"] != "unknown" and v["sources"]:
            self.xp(p["by"], XP["exposure"], "CVE exposure verdict", p.get("chest") or key)
            self.xp(REFEREE_ID, XP["ruling"], "sourced ruling", p["id"])

    PROC_PKG = {"sshd": "openssh", "sshd-session": "openssh", "Xorg": "xorg", "dbus-daemon": "dbus",
                "containerd": "containerd", "dockerd": "docker.io"}

    def _pkg_network_exposed(self, pkg, data):
        """True when a listening socket is owned by a process this package provides, or when
        the threats recipe graded the package remote (H27 item 2: the listening scan and the
        threat grade are two views of the same exposure)."""
        if ((data.get("threat") or {}).get(pkg) or {}).get("grade") == "remote":
            return True
        procs = {str(s.get("proc") or "") for s in (data.get("listening") or [])}
        procs.discard("")
        if pkg in procs:
            return True
        for proc, owner in self.PROC_PKG.items():
            if owner == pkg and proc in procs:
                return True
        base = pkg.split("-")[0]
        return any(base and base == proc.split("-")[0] for proc in procs)

    def _cvex_pkg(self, p, pkg, key, v):
        """Package-bound verdict: 'likely' opens a cvex:<pkg>:<cve> chest; mitigated /
        not_applicable is recorded in data["cve_decided"] so the same package+CVE is
        never asked again."""
        with self.w.lock:
            data = self.w.s["data"]
            decided = data.setdefault("cve_decided", {})
        if v["exposure"] == "likely":
            with self.w.lock:
                vpkg = (data.get("vulns") or {}).get(pkg) or {}
                sev = vpkg.get("severity") or "medium"
                if sev not in checks.SEV_ORDER:
                    sev = "medium"
                if self._pkg_network_exposed(pkg, data) and checks.SEV_ORDER.index(sev) < len(checks.SEV_ORDER) - 1:
                    sev = checks.SEV_ORDER[checks.SEV_ORDER.index(sev) + 1]
                entry = {"cve": p.get("cve"), "severity": sev, "title": "%s on %s" % (p.get("cve"), pkg),
                         "evidence": "Ref Hound: %s%s" % (v["why"],
                                                           "  sources: " + ", ".join(s.get("url", "") for s in v["sources"][:3])
                                                           if v["sources"] else ""),
                         "explain": v["why"],
                         "fix": "Update %s (e.g. `apt update && apt upgrade %s`)." % (pkg, pkg)}
                data.setdefault("cvex", {})[key] = entry
                decided[key] = {"exposure": v["exposure"], "t": self.clock()}
                city_growth.cve_mark(self.w, pkg, entry["cve"], sev)
                self.w._dirty = True
            self.w.apply(key, {"data": {"cvex": dict(data.get("cvex") or {})}}, p["by"], None)
            self.w.emit("proposal", "CVE confirmed relevant: %s on %s" % (p.get("cve"), pkg), p["by"], key)
        else:
            with self.w.lock:
                decided[key] = {"exposure": v["exposure"], "t": self.clock()}
                self.w._dirty = True
            self.w.emit("note", "%s ruled out for %s: %s" % (p.get("cve"), pkg, v["why"][:160]), p["by"], p["id"])

    # ------------------------------------------------------------ proposals -> world
    def stat(self, aid, key, n=1):
        """Per-character effectiveness counters (GAME_SYSTEMS §6: agents[].stats)."""
        if not aid:
            return
        with self.w.lock:
            st = self.w.s["agentic"]["stats"].setdefault(aid, dict.fromkeys(STAT_KEYS, 0))
            st[key] = st.get(key, 0) + n

    def _on_proposal(self, kind, p, res=None):
        if kind in ("ruling", "answered"):
            st = p.get("status")
            key = {"approved": "approved", "rejected": "rejected", "denied": "denied"}.get(st)
            if key:
                self.stat(p["by"], key)
        if kind == "learn":
            self._learn(p)
        elif kind == "ran" and res is not None:
            self.explorer.remember(p["by"], p, res)
            if p["kind"] == "probe":
                self._probe_building(p, res)

    def _probe_building(self, p, res):
        if not res.get("ok") or not p.get("argv"):
            self.props.finish(p["id"], "nothing" if res.get("ok") else "failed (rc %s)" % res.get("rc"),
                              status="done")
            return
        spec = self.explorer.spec(p["by"])
        home = (spec or {}).get("home", "kernel")
        tool = vetting.tool_name(p["argv"][0])
        bid = "self:%s:probe:%s" % (PREFIX.get(home, "k"), tool)
        new = bid not in self.w.s["buildings"]
        self.w.apply("probe:" + tool, {"buildings": [{
            "id": bid, "district": "self:" + home, "kind": "terminal", "label": ("%s probe" % tool)[:40], "z": 1,
            "detail": {"by": self.explorer.name(p["by"]), "tier": (res.get("tier") or "?"),
                       "ran": " ".join(p["argv"])[:40]}}], "data": {}}, p["by"], None)
        city_growth.crew_object(self.w, p["by"], p["id"], p["argv"], home, res)
        self.props.finish(p["id"], "new building" if new else "output read")

    def _learn(self, p):
        clean, why = learned.validate(p.get("test"), netscan.allowed_subnets(self.w.s["data"], self.cfg.get("subnets")),
                                      self.props.sandbox_ok(), self.props.prescreen)
        if clean is None:
            inv = (self.w.s.get("data") or {}).get("toolbox") or {}
            argv = p.get("argv") or []
            fact = toolbox.classify(str(argv[0] or ""), inv) if argv else None
            self.props.finish(p["id"], "not learned: " + why,
                              status="not_installed" if fact else "blocked")  # H46 item 4
            return
        with self.w.lock:
            dec = p.get("decision") or {}
            days = int(self.a.get("learned_expiry_days", 30))
            t0 = dec.get("t") or self.clock()
            tid = p.get("reapprove")
            if tid is None:
                ag = self.w.s["agentic"]
                ag["learned_n"] += 1
                tid = "learned-%03d" % ag["learned_n"]
            clean.update({"id": tid, "by": p["by"], "by_name": self.explorer.name(p["by"]),
                          "approved_by": "you" if dec.get("by") == "you" else "referee", "t": t0,
                          "proposal": p["id"], "expires_at": t0 + days * 86400, "expiry_state": None})
            tests = dict(self.w.s["data"].get("learned_tests") or {})
            tests[tid] = clean
        self.w.apply("learned:" + tid, {"data": {"learned_tests": tests}}, None, None)
        self.w.emit("learned", "NEW TEST LEARNED: %s (by %s)" % (clean["title"], self.explorer.name(p["by"])),
                    p["by"], tid)
        self.xp(p["by"], int(XP["learned"] * self._novelty_mult(clean)), "learned test", tid)  # H44 item 5
        self.stat(p["by"], "learned")
        r = self.run_learned(tid)
        self.props.finish(p["id"], "test learned" + (" + chest" if r and r.get("fired") else ""), learned=tid)

    # ------------------------------------------------------------ learned tests
    def run_learned_due(self):
        now = self.clock()
        every = float(self.a.get("learned_every", 3600))
        # H28a item 3: expiry deletes tests and adds proposals while HTTP readers iterate
        # both dicts -> hold world.lock across the mutation and the read (RLock: emit is safe under it)
        with self.w.lock:
            self._expire_learned(now)
            tests = self.w.s["data"].get("learned_tests") or {}
            res = self.w.s["data"].get("learned_results") or {}
            retired = set(self.w.s["data"].get("retired_learned") or ())  # H44 item 5
            due = sorted((res.get(t, {}).get("t", 0), t) for t in tests
                         if t not in retired  # H44 item 5: rulebook-retired tests stay retired
                         and not tests[t].get("retire_flag")  # H44 item 4: flagged tests never run again
                         and not (tests[t].get("expires_at") and now > tests[t]["expires_at"])
                         and now - res.get(t, {}).get("t", 0) >= every)
        if not due:
            return False
        self.run_learned(due[0][1])
        return True

    def _expire_learned(self, now):
        """WS-5: an expired learned test stops running and raises a re-approval question
        (24 h like every other question). One you never answer retires the test."""
        tests = self.w.s["data"].setdefault("learned_tests", {})
        for tid in sorted(tests):
            t = tests[tid]
            exp = t.get("expires_at")
            if not exp or now <= exp:
                continue
            open_q = any(q.get("reapprove") == tid and q["status"] == "awaiting_you"
                         for q in self.w.s["proposals"].values())
            if t.get("expiry_state") == "reasked" and not open_q:
                del tests[tid]
                self.w.emit("note", "Learned test retired (re-approval never answered): %s" % (t.get("title") or tid),
                            t.get("by"), ref=tid)
                continue
            if not open_q:
                tests[tid]["expiry_state"] = "reasked"
                pid = self.props._new_id()
                self.w.s["proposals"][pid] = {
                    "id": pid, "by": t.get("by"), "kind": "test",
                    "title": "Re-approve test: %s" % (t.get("title") or tid),
                    "purpose": "re-approval: this learned test expired on the clock",
                    "test": dict(t), "argv": t.get("argv"),
                    "prescreen": {"ok": True, "tier": t.get("tier", "T1"), "reasons": ["re-approval after expiry"]},
                    "referee": {"verdict": "ask",
                                 "question": {"text": "Learned test %r expired. Run it again?" % (t.get("title") or tid),
                                              "options": ["once", "always", "deny"]}},
                    "status": "awaiting_you", "reapprove": tid, "counts": False,
                    "created": now, "updated": now}
                self.w._dirty = True
                self.w.emit("note", "Learned test expired; re-approval asked", t.get("by"), ref=tid)

    def run_learned(self, tid):
        with self.w.lock:
            t = dict((self.w.s["data"].get("learned_tests") or {}).get(tid) or {})
            data = self.w.data()
        if not t:
            return None
        r = learned.run_test(t, self.sandbox, data, self.props.prescreen)
        r["t"] = self.clock()
        no_verdict = bool(r.get("error") and not r.get("ok"))
        with self.w.lock:
            results = dict(self.w.s["data"].get("learned_results") or {})
            prev = results.get(tid) or {}
            if no_verdict:  # keep the last real verdict, just retry later
                results[tid] = dict(prev, t=r["t"], error=r["error"])
            else:
                results[tid] = r
            # H44 item 3: cumulative runs/fired counters - the scorecard flags a test that
            # never fires (a dud pattern), and item 5 retires it via the Rulebook
            stats = dict(self.w.s["data"].get("learned_stats") or {})
            st = dict(stats.get(tid) or {})
            if not no_verdict:
                st["runs"] = int(st.get("runs", 0)) + 1
                if r.get("fired"):
                    st["fired"] = int(st.get("fired", 0)) + 1
            stats[tid] = st
        self.w.apply("learned:" + tid, {"data": {"learned_results": results, "learned_stats": stats}},
                     t.get("by"), None)
        if r.get("fired") and not r.get("error"):
            city_growth.beacon(self.w, tid, t.get("title") or tid, t.get("district") or "kernel")
        if t.get("hypothesis") and not r.get("error"):
            self._judge_hypothesis(t["hypothesis"], bool(r.get("fired")), tid)
        self._retire_idle_dup(tid)  # H44 item 5: idle + duplicate -> quietly retired via the Rulebook
        return r

    def _retire_idle_dup(self, tid):
        """H44 item 5: a test that ran idle_runs times without ever firing and duplicates another
        live test is quietly retired through the Rulebook - a policy amendment committed to the
        same ledger, so rollback reverses it exactly. The test itself is never deleted; the
        retired list (synced into data by rulebook.sync) stops it running and stops its chests.
        -> {"retired", "duplicate", "version"} or None."""
        try:
            idle = int(self.a.get("idle_runs", 5))
            with self.w.lock:
                st = dict((self.w.s["data"].get("learned_stats") or {}).get(tid) or {})
                tests = self.w.s["data"].get("learned_tests") or {}
                t = tests.get(tid)
                if not isinstance(t, dict) or t.get("retire_flag") or t.get("merged_into"):
                    return None
                if int(st.get("runs", 0)) < idle or int(st.get("fired", 0)) > 0:
                    return None
                retired = set(self.w.s["data"].get("retired_learned") or ())
                from .proposals import _same_test
                dup = next((o for o, u in sorted(tests.items())
                            if o != tid and o not in retired and isinstance(u, dict)
                            and not u.get("retire_flag") and not u.get("merged_into")
                            and _same_test({"test": t}, {"test": u})), None)
                if not dup:
                    return None
                by = t.get("by") or "crew"
                why = "%d runs, never fired; duplicate of %s" % (st.get("runs", 0), dup)
            a, _why = rulebook.propose(self.w, self.cfg, "retire", {"learned": tid}, rationale=why,
                                       by=by, policy=True)
            if a is None:
                return None
            return {"retired": tid, "duplicate": dup, "version": a.get("version")}
        except Exception:
            return None

    def _judge_hypothesis(self, hid, fired, tid):
        with self.w.lock:
            hyps = dict(self.w.s["data"].get("hypotheses") or {})
            h = dict(hyps.get(hid) or {})
            if not h or h.get("confirmed") or h.get("refuted"):
                return
            if fired:
                h.update(confirmed=True, severity=h.get("declared", h["severity"]), confirmed_by=tid)
            else:
                h.update(refuted=True, refuted_by=tid)
            hyps[hid] = h
        self.w.apply("hyp:" + hid, {"data": {"hypotheses": hyps}}, None, None)
        self.stat(h.get("by"), "confirmed" if fired else "refuted")
        if fired:
            self.w.emit("learned", "Hypothesis confirmed: %s" % h["title"], h.get("by"), "hyp:" + hid)
            self.xp(h.get("by"), XP["hypothesis_confirmed"], "hypothesis confirmed", "hyp:" + hid)
            city_growth.confirm(self.w, hid)
        else:
            self.w.emit("learned", "Hypothesis ruled out: %s" % h["title"], h.get("by"), "hyp:" + hid)

    # ------------------------------------------------------------ XP
    def _novelty_mult(self, rec):
        """H44 item 5: coverage-scaled XP. rec is a learned test or a crew finding (both carry
        recipe/argv/district enough for explorer.topic_of). Thin topic -> bonus, dense topic ->
        diminished, anything else -> flat. Never raises."""
        if not isinstance(rec, dict):
            return 1.0
        try:
            from .explorer import topic_of, topic_counts
            n = topic_counts(self.w.s["data"].get("learned_tests") or {}).get(topic_of(rec), 0)
        except Exception:
            return 1.0
        if n <= NOVEL_THIN:
            return NOVEL_BONUS
        if n >= NOVEL_DENSE:
            return NOVEL_DIM
        return 1.0

    def _chest_mult(self, key):
        """H44 item 5: XP multiplier for a new chest - learned/find chests scale by topic coverage,
        everything else pays flat."""
        if not key.startswith(("learned:", "find:")):
            return 1.0
        d = self.w.s.get("data") or {}
        rec = (d.get("learned_tests") or {}).get(key[8:]) if key.startswith("learned:") \
            else (d.get("agent_findings") or {}).get(key[5:])
        return self._novelty_mult(rec)

    def xp(self, aid, n, why="", ref=None):
        if not aid or n <= 0:
            return
        with self.w.lock:
            x = self.w.s["agentic"]["xp"]
            old = x.get(aid, 0)
            x[aid] = old + n
            lv0, lv1 = level(old), level(old + n)
            name = (self.w.s["agents"].get(aid) or {}).get("name", aid)
        if lv1 > lv0:
            self.w.emit("levelup", "%s reached level %d!" % (name, lv1), aid, aid)

    def on_apply(self, agent, n_buildings, new_chests):
        """World.apply hook: +1 per new building, +3 per new chest, +25 for a novel vector."""
        if not agent:
            return
        # H44 item 5: chests from a thin topic pay a bonus, a dense topic diminishes
        gained = XP["building"] * n_buildings
        for cid in new_chests:
            key = (self.w.s["chests"].get(cid) or {}).get("key", "")
            gained += int(XP["chest"] * self._chest_mult(key))
        self.xp(agent, gained, "discoveries")
        for cid in new_chests:
            c = self.w.s["chests"].get(cid) or {}
            key = c.get("key", "")
            if key.startswith(("learned:", "find:")):
                kind = key.split(":", 1)[1]
                with self.w.lock:
                    nov = self.w.s["agentic"]["novel"]
                    first = kind not in nov
                    if first:
                        nov.append(kind)
                if first:
                    self.w.emit("novel", "NOVEL VECTOR: %s" % c.get("title", kind), agent, cid)
                    self.xp(agent, XP["novel"], "novel vector", cid)
                    self.stat(agent, "novel")

    # ------------------------------------------------------------ brain steps (called by Agent threads)
    def brain_step(self, agent):
        return self.explorer.maybe_step(agent)

    # ------------------------------------------------------------ snapshot (§10)
    def status(self):
        sb = self.sandbox.status()
        rs = self.referee.status()
        ex = self.explorer
        return {"on": True, "autonomy": self.a["autonomy"], "preblocks": bool(self.a.get("preblocks", True)),
                # health of the crew's LLM steps: a high drop rate means the crew is idling, not choosing to rest
                "brain_steps": {"ok": getattr(ex, "steps_ok", 0), "dropped": getattr(ex, "steps_dropped", 0),
                                "last_drop": getattr(ex, "last_drop", ""),
                                "thinking_overruns": getattr(self.brain, "thinking_overruns", 0)},
                "sandbox": {"ok": sb["ok"], "kind": sb["kind"], "error": sb["error"]},
                "search": {"ok": rs["ok"], "url": rs["url"]},
                "budgets": {"brain_steps_per_hour": int(self.a["brain_steps_per_hour"]),
                            "proposals_per_hour": int(self.a["proposals_per_hour"]),
                            "max_open_proposals": int(self.a["max_open_proposals"]),
                            "referee_calls_per_hour": int(self.a["referee_calls_per_hour"]),
                            "referee_calls_left": rs["calls_left"]}}

    def decorate(self, out):
        """Add the agentic fields to a snapshot (called under the world lock)."""
        s = self.w.s
        ag = s["agentic"]
        data = s["data"]
        out["proposals"] = self.props.recent(50)
        out["questions"] = self.props.questions()
        res = data.get("learned_results") or {}
        retired = set(data.get("retired_learned") or ())  # H44 items 5+6: the rail lists live tests only
        out["learned"] = [dict(t, last=({k: res[tid].get(k) for k in ("t", "fired", "ok", "rc", "error")}
                                        if tid in res else None))
                          for tid, t in sorted((data.get("learned_tests") or {}).items())
                          if not t.get("retire_flag") and not t.get("merged_into") and tid not in retired]
        out["agentic"] = self.status()
        # H46 item 1: the snapshot carries toolbox COUNTS only - the name list stays
        # server-side so the /api/world?since= deltas stay small
        out["toolbox"] = toolbox.counts(data.get("toolbox"))
        for a in out["agents"]:
            if a.get("guest"):
                continue
            xp = ag["xp"].get(a["id"], 0)
            a["xp"], a["level"] = xp, level(xp)
            a["notebook"] = [n["text"] for n in ag["notebook"].get(a["id"], [])[-10:]]
            a["stats"] = dict(dict.fromkeys(STAT_KEYS, 0), **ag["stats"].get(a["id"], {}))
        exps = data.get("exposures") or {}
        # H45 item 5: unknown verdicts publish what evidence is missing + the queued probe.
        out["probe_ideas"] = [dict(i) for i in (data.get("probe_ideas") or [])]
        hyps = data.get("hypotheses") or {}
        for c in out["chests"]:
            raw = s["chests"].get(c["id"])
            if not raw:
                continue
            key = raw.get("key", "")
            if key in exps:
                e = exps[key]
                c["exposure"] = {k: e.get(k) for k in ("exposure", "why", "sources", "cve", "needs")}
            if key.startswith("hyp:"):
                h = hyps.get(key[4:]) or {}
                c["hypothesis"] = not h.get("confirmed")
            if key.startswith("learned:"):
                c["learned"] = key[8:]
            if key.startswith("find:"):
                c["found_by_crew"] = True
        crew = {k: v for k, v in ag["xp"].items() if k != REFEREE_ID}
        out["score"] = {
            "chests_secured": out["stats"]["secured"],
            "questions_answered": ag.get("answered", 0),
            "learned_tests": len(data.get("learned_tests") or {}),
            "cve_exposures_resolved": sum(1 for e in exps.values() if e.get("exposure") != "unknown"),
            "hypotheses_confirmed": sum(1 for h in hyps.values() if h.get("confirmed")),
            "novel_vectors": len(ag.get("novel", [])),
            "crew_xp": sum(crew.values()), "crew_level": level(sum(crew.values())),
            "referee_xp": ag["xp"].get(REFEREE_ID, 0), "referee_level": level(ag["xp"].get(REFEREE_ID, 0)),
        }
