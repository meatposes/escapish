"""Explorer brains: each character thinks between its deterministic tasks (docs/AGENTIC.md §8).

One brain step = one LLM call -> exactly one JSON action:
  probe          T1 runs now (the jail is the proof); T2/T3 become proposals
  propose_test   a declarative learned test (validated, then the Referee + you)
  cve_check      does a CVE really apply here? (optional read first) -> exposure verdict
  hypothesis     an unconfirmed chest, until a learned test confirms or rules it out
  note           the character's notebook (lessons, open leads)
  rest           nothing this time
Replies that aren't valid JSON or name an unknown action are dropped and the
deterministic task runs instead. Budget: brain_steps_per_hour per character.
Prompts carry probe output, chest evidence and notes as UNTRUSTED data.
"""
import json
import time

from . import checks, layout, llm, referee as referee_mod, toolbox, vetting

ACTIONS = ("probe", "finding", "propose_test", "cve_check", "hypothesis", "note", "handoff", "tools", "rest")

# H46 item 3: which tools each persona's domain cares about - the prompt names the ones
# that ARE installed, so nobody proposes a run for a binary that is not on the machine.
DOMAIN_TOOLS = {
    "net": ("nmap", "curl", "ss", "tcpdump", "nc", "dig"),
    "fs": ("find", "df", "stat", "lsblk", "mount"),
    "os": ("ps", "systemctl", "dmesg", "uname", "id"),
    "svc": ("env", "printenv", "systemctl", "service"),
    "tls": ("openssl", "curl", "ss"),
    "sched": ("crontab", "systemctl", "atq"),
    "patch": ("dpkg", "rpm", "apt-cache", "yum"),
    "logs": ("journalctl", "grep", "tail"),
    "reaper": ("ps", "kill", "wait"),
}
ROLES = ("fs", "net", "os", "svc", "tls", "sched", "patch", "logs", "reaper", "referee")
PERSONA_ROLE = {"cve_gremlin": "fs", "noodle": "net", "daemon_familiar": "os", "env_var_hoarder": "svc",
                "tls_tortoise": "tls", "cron_cuckoo": "sched", "patch_owl": "patch", "log_moth": "logs",
                "zombie_process": "reaper", "ref_hound": "referee"}
MAX_NOTES = 50
MAX_OUTPUTS = 5
MAX_OPEN_HYPOTHESES = 3


def _title_key(title):
    """WS-5: case/punctuation/order-insensitive key for near-duplicate hypotheses."""
    import re
    return " ".join(sorted(set(re.sub(r"[^a-z0-9 ]", " ", str(title).lower()).split())))


def _similar(a, b):
    if not a or not b:
        return False
    import difflib
    return a == b or difflib.SequenceMatcher(None, a, b).ratio() >= 0.85


# H44: coverage topics. A learned test's topic is "<read>/<district>" - e.g. "sysctl/net",
# "cat/k" - where read is the recipe id or the argv[0] command basename. The prompt shows
# counts per topic instead of the last N titles, so the crew can see where the ground is
# already covered (and stop re-testing the same sysctl 23 times).
TOPIC_PREFIX = {"kernel": "k", "users": "u", "filesystem": "fs", "network": "net",
                "services": "svc", "containers": "ct", "schedule": "sch", "logs": "log"}


def topic_of(t):
    """Coverage topic of a learned test: "<read>/<district>" (never raises on a bad record)."""
    if not isinstance(t, dict):
        return "?/?"
    read = t.get("recipe")
    if not read:
        argv = t.get("argv") or []
        read = vetting.tool_name(argv[0]) if argv else "?"
    d = str(t.get("district") or "")
    d = d[5:] if d.startswith("self:") else d
    return "%s/%s" % (read, TOPIC_PREFIX.get(d, d[:3] or "?"))


def topic_counts(tests):
    """{topic: n} over a {tid: test} mapping (items that aren't dicts count as "?/?")."""
    counts = {}
    for t in (tests or {}).values():
        k = topic_of(t)
        counts[k] = counts.get(k, 0) + 1
    return counts

TOOLS = """Reply with EXACTLY ONE JSON object (no prose, no markdown). Actions:
{"action":"probe","argv":["cmd","arg"],"purpose":"why this, in one sentence"}
   - runs NOW if it fits the probe jail: ps, ls, ss, df, uname, id, uptime, hostnamectl, `crontab -l`,
     `cat <file>` under /etc /proc /sys /run or the home dir (secrets like keys, tokens, history are refused).
   - any other read-only command (e.g. nginx -V, getcap -r, lsattr, journalctl -n 50) becomes a proposal:
     Ref Hound researches it, then it runs in a read-only sandbox, possibly after the human agrees.
   - anything touching the network (nmap, curl, openssl s_client, ping...) must target an IP inside the
     local subnets and always needs the human. Shells, interpreters, writers, sudo, pipes, `;`, `$`, `>` are refused.
{"action":"finding","prop":"prop-0042","quote":"the exact line(s) from that output that show the problem",
   "title":"short finding title","severity":"info|low|medium|high","explain":"what it means, plainly","fix":"exact fix"}
   - REPORT WHAT YOU SAW: when one of "Your recent outputs" shows a real weakness, quote it (verbatim, 6-300 chars)
     and it becomes a chest right away. The quote is checked against that output; a paraphrase is refused.
     Never quote a secret value; quote the line that shows the setting/permission/version instead.
{"action":"propose_test","purpose":"...","test":{"title":"short finding title","argv":["cat","/etc/x.conf"],
   "rule":{"type":"regex","pattern":"^\\\\s*Option\\\\s+on","flags":"m","when":"match"},
   "severity":"info|low|medium|high|critical","district":"network|filesystem|kernel|services|containers|users|schedule|logs",
   "explain":"what it means, plainly","fix":"exact fix","hypothesis":"<optional hypothesis id it confirms>"}}
   - a permanent check run every hour: when the rule fires it becomes a chest. Regex <= 300 chars, no nested
     quantifiers. "when":"no_match" fires when the pattern is ABSENT. Use `"recipe":"<catalog id>"` instead of argv to
     reuse a catalog read.
{"action":"cve_check","chest":"chest-0007","cve":"CVE-2024-1234","plan":"what would show it applies","argv":["optional","read"]}
{"action":"cve_check","pkg":"openssl","cve":"CVE-2024-1234","plan":"what would show it applies","argv":["optional","read"]}
   - Ref Hound checks OSV + the web and rules whether the CVE really applies here (likely/mitigated/not_applicable).
   - chest: the CVE is tied to an open chest (see "Chests with CVEs"). pkg: the CVE is tied to an installed package
     (see "Advisories for your role"); if Ref Hound rules likely, a chest is created for it.
   - The optional read-only probe gives the Referee evidence. Already-ruled package+CVE pairs are not listed - don't re-ask.
{"action":"hypothesis","title":"...","evidence_refs":["chest-0003","prop-0012"],"severity":"low","explain":"...","fix":"..."}
   - a suspicion shown as an UNCONFIRMED chest; follow it with a propose_test that names it in "hypothesis".
{"action":"note","text":"a lesson or open lead for your notebook"}
{"action":"handoff","to":"<role or persona id, e.g. tls or tls_tortoise>","lead":"a lead for that crewmate"}
   - posts a lead into another character's notebook (e.g. a new service for tls, a package for fs).
{"action":"tools","names":["nmap","kubectl"]}
   - an instant, free answer from this machine's inventory: available / not installed / cmd built-in -> use X.
     No prescreen, no proposal, nothing runs. Check BEFORE proposing any run: a missing tool is a fact, not a block.
{"action":"rest"}"""

GUIDE = ("Look for NOVEL vectors the built-in catalog doesn't cover yet: configs of the services found, unusual "
         "binaries or capabilities, exposed admin panels, secrets in readable files (report the PATH, never the "
         "secret), risky defaults, CVEs that may or may not apply. Rank ideas by expected value against risk; "
         "prefer cheap read-only checks. Don't repeat a command you already ran or proposed. Keep everything "
         "strictly read-only. If one of your recent outputs shows a weakness, report it with a finding first. "
         "If your proposals are waiting on others, don't wait: read something cheap you haven't read yet (T1 "
         "runs at once). Rest only when your district is truly exhausted. Work in a loop: PLAN (pick one goal from your "
         "district, notebook and leads), ACT (one action), REFLECT (when your last outputs taught you something, "
         "write it down with a note or hand the lead to the crewmate who owns it).")


class Explorer:
    def __init__(self, agentic):
        self.ag = agentic
        self.w = agentic.w
        self.brain = agentic.brain
        self.per_hour = max(0, int(agentic.a.get("brain_steps_per_hour", 12)))

    def reconfigure(self, cfg):
        # Agentic.reconfigure has already folded cfg into self.ag.a; just re-read the cadence
        self.per_hour = max(0, int(self.ag.a.get("brain_steps_per_hour", 12)))

    # ------------------------------------------------------------ crew lookups
    def spec(self, aid):
        from .agents import AGENTS
        return next((a for a in AGENTS if a["id"] == aid), None)

    def name(self, aid):
        a = self.w.s["agents"].get(aid) or {}
        return a.get("name") or aid or "?"

    # ------------------------------------------------------------ budget
    def due(self, aid):
        """Steps spread evenly: at most per_hour in any hour, and not sooner than 3600/per_hour apart."""
        if self.per_hour <= 0:
            return False
        per = self.per_hour + self._perk_steps(aid)
        now = self.ag.clock()
        with self.w.lock:
            ts = [t for t in self.w.s["agentic"]["steps"].get(aid, []) if now - t < 3600]
            self.w.s["agentic"]["steps"][aid] = ts
        if len(ts) >= per:
            return False
        return not ts or now - ts[-1] >= 3600.0 / per

    def _perk_steps(self, aid):
        """Unlocked playbook perks may widen the brain-step budget (GAME_SYSTEMS §3; never a safety gate)."""
        sp = self.spec(aid)
        if not sp or not hasattr(llm, "perk_budget"):
            return 0
        from .agentic import level
        return int(llm.perk_budget(sp["persona"], level(self.w.s["agentic"]["xp"].get(aid, 0))).get("brain_steps_per_hour", 0))

    def _spend(self, aid):
        with self.w.lock:
            self.w.s["agentic"]["steps"].setdefault(aid, []).append(self.ag.clock())

    # ------------------------------------------------------------ memory
    def note(self, aid, text):
        text = " ".join(str(text or "").split())[:320]
        if not text:
            return
        with self.w.lock:
            nb = self.w.s["agentic"]["notebook"].setdefault(aid, [])
            nb.append({"t": self.ag.clock(), "text": text})
            del nb[:-MAX_NOTES]
            self.w._dirty = True

    def remember(self, aid, p, res):
        with self.w.lock:
            o = self.w.s["agentic"]["outputs"].setdefault(aid, [])
            o.append({"t": self.ag.clock(), "argv": p.get("argv"), "prop": p["id"], "rc": res.get("rc"),
                      "sandboxed": bool(res.get("sandboxed")), "out": (res.get("out") or res.get("out_excerpt") or "")[:1200]})
            del o[:-MAX_OUTPUTS]

    # ------------------------------------------------------------ prompt
    def prompt(self, spec):
        s = self.w.s
        aid = spec["id"]
        home = "self:" + spec["home"]
        d = s["districts"].get(home, {})
        blds = [b for b in s["buildings"].values() if b["district"] == home and not b.get("gone")][:24]
        facts = ["- %s (%s) %s" % (b["label"], b["kind"], json.dumps(b.get("detail") or {})[:120]) for b in blds]
        chests = [c for c in s["chests"].values() if c["district"] == home and c["status"] in
                  ("new", "opened", "reopened", "fix_pending")][:8]
        cves = sorted((c for c in s["chests"].values() if c.get("cve") and c["status"] in ("new", "opened", "reopened")),
                      key=lambda c: -checks.SEV_ORDER.index(c["severity"]))[:5]
        exps = s["data"].get("exposures") or {}
        ch_lines = ["- %s [%s] %s | evidence: %s" % (c["id"], c["severity"], c["title"], c["evidence"][:160].replace("\n", " "))
                    for c in chests]
        cve_lines = ["- %s [%s] %s cve=%s%s | %s" % (c["id"], c["severity"], c["title"], c["cve"],
                                                    (" exposure=" + exps[c["key"]]["exposure"]) if c["key"] in exps else "",
                                                    c["evidence"][:200].replace("\n", " ")) for c in cves]
        outs = s["agentic"]["outputs"].get(aid, [])[-3:]
        out_txt = "\n".join(referee_mod.untrusted("%s: output of %s (rc %s%s)" % (o.get("prop", "?"), " ".join(map(str, o["argv"] or []))[:80], o["rc"],
                                                                             ", sandboxed" if o["sandboxed"] else ""),
                                                  o["out"], 900) for o in outs) or "(none yet)"
        notes = "\n".join("- " + n["text"] for n in s["agentic"]["notebook"].get(aid, [])[-10:]) or "(empty)"
        mine = sorted((p for p in s["proposals"].values() if p["by"] == aid), key=lambda p: p["created"])[-8:]
        prop_lines = ["- %s %s [%s] %s -> %s%s" % (p["id"], p["kind"], p["status"], " ".join(map(str, p.get("argv") or []))[:80] or p["title"][:60],
                                                   (p.get("referee") or {}).get("verdict", "-"),
                                                   (" / " + p["outcome"]) if p.get("outcome") else "") for p in mine]
        hyps = [("- hyp %s: %s (%s)" % (h_id, h["title"], "confirmed" if h.get("confirmed") else "refuted" if
                                       h.get("refuted") else "unconfirmed"))
                for h_id, h in (s["data"].get("hypotheses") or {}).items() if h.get("by") == aid][-5:]
        host = s["hosts"]["self"]
        play = ""
        if hasattr(llm, "playbook_prompt"):  # GAME_SYSTEMS §3 (owned by the playbooks engineer)
            try:
                from .agentic import level
                play = " " + (llm.playbook_prompt(spec["persona"], level(s["agentic"]["xp"].get(aid, 0))) or "")
            except Exception:
                play = ""
        sysmsg = (llm.persona_prompt(spec["persona"]) + play + " Your role on the crew: %s; your district: %s. You explore the "
                  "real machine you live in to find security weaknesses, strictly read-only. %s %s\n\n%s" % (
                      spec["role"], d.get("label", spec["home"]), referee_mod.UNTRUSTED_RULE, GUIDE, TOOLS))
        U = referee_mod.untrusted
        user = "\n".join([
            "Machine: %s, %s, kernel %s." % (host.get("label"), host.get("os"), host.get("kernel")),
            "Tools on this machine (inventory):", U("toolbox", self._toolbox_lines(spec), 600),
            "District %s - buildings (facts):" % d.get("label", home),
            U("map facts", "\n".join(facts) or "(nothing mapped yet)", 2500),
            "Open chests here:", U("chests", "\n".join(ch_lines) or "(none)", 1600),
            "Chests with CVEs (candidates for cve_check):", U("cve chests", "\n".join(cve_lines) or "(none)", 1400),
            "Advisories for your role (cve_check by package):", U("advisories", self._advisory_lines(spec), 900),
            "Tools on this machine (your last tools check):", U("tools answers", self._tool_answer_lines(spec), 500),
            "Your recent outputs:", out_txt,
            "Your notebook:", U("notebook", notes, 1500),
            "Your proposals:", U("proposals", "\n".join(prop_lines) or "(none)", 1200),
            "Your hypotheses:", "\n".join(hyps) or "(none)",
            "Coverage - every learned test by topic (read/district) + the built-in catalog:",
            U("coverage", self._coverage_lines(spec), 1600),
            "Your scorecard - what became of your own findings and tests:",
            U("scorecard", "\n".join(self.ag.scorecard(aid)) or "(nothing yet - your work is still ahead of you)", 1000),
            "Choose your single next action as JSON."])
        return [{"role": "system", "content": sysmsg}, {"role": "user", "content": user[:9000]}]

    # ------------------------------------------------------ coverage (H44 item 2)
    COVERED_AT = 3  # a topic at/above this many learned tests reads as "covered"; below = thin

    def _coverage_lines(self, spec):
        """Compact per-topic coverage of ALL learned tests + the built-in catalog, replacing the
        old "last 8 titles" list so the crew can see where the ground is already taken. Topic is
        "<read>/<district>" (see topic_of); also flags this agent's own district when it is empty."""
        s = self.w.s
        retired = set(s["data"].get("retired_learned") or ())
        # H44 items 4+6: flagged-for-retirement and merged duplicates are not "covered" ground
        tests = {tid: t for tid, t in (s["data"].get("learned_tests") or {}).items()
                 if isinstance(t, dict) and not t.get("retire_flag") and not t.get("merged_into")
                 and tid not in retired}
        counts = topic_counts(tests)
        lines = ["- %s: %d %s - %s" % (topic, n, "test" if n == 1 else "tests",
                                       "covered" if n >= self.COVERED_AT else "thin")
                 for topic, n in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))]
        lines.append("- built-in catalog: %d checks (baseline - don't re-test what they watch)" % len(checks.ALL))
        have = set()
        for t in tests.values():
            if isinstance(t, dict):
                d = str(t.get("district") or "")
                have.add(d[5:] if d.startswith("self:") else d)
        fresh = [d for d in layout.DISTRICT_ORDER if d not in have]
        lines.append("New ground (no learned tests yet): %s" % (", ".join(fresh) if fresh else "none - all districts tested"))
        home = str(spec.get("home") or "")
        home_d = home[5:] if home.startswith("self:") else home
        if home_d and home_d not in have:
            lines.append("Your district (%s) has NO learned tests yet - new ground to claim." % home_d)
        return "\n".join(lines) or "(no learned tests yet)"

    # ------------------------------------------------------ advisories (per role)
    ADVISORY_ROLES = ("fs", "patch", "net", "os", "svc", "tls")
    TLS_PKGS = ("openssl", "gnutls", "nss", "libssl", "libssl3")

    def _advisory_lines(self, spec):
        """Role-relevant advisories from data["vulns"], highest severity first, <= 6 lines.
        Already-ruled package+CVE pairs (mitigated/not_applicable/likely) are not shown again."""
        role = spec.get("role")
        if role not in self.ADVISORY_ROLES:
            return "(your role has no advisory list)"
        d = self.w.s["data"]
        vulns = d.get("vulns") or {}
        if not vulns:
            return "(no advisory data yet)"
        decided = d.get("cve_decided") or {}
        if role in ("fs", "patch"):
            pkgs = [p for p, v in vulns.items()
                    if (v or {}).get("fixable") or (v or {}).get("severity") in ("high", "critical")]
        elif role == "net":
            pkgs = self._net_advisory_pkgs(d, vulns)
        elif role == "os":
            pkgs = [p for p in vulns if str(p).startswith("linux")]
        elif role == "svc":
            comms = set(((d.get("procs") or {}).get("comms") or {}))
            pkgs = [p for p in vulns if any(p == c or p in c or c in p for c in comms)]
        else:  # tls
            pkgs = [p for p in vulns if p in self.TLS_PKGS]
        if not pkgs:
            return "(none open for your role)"

        def rank(p):
            v = vulns.get(p) or {}
            sev = v.get("severity")
            return (checks.SEV_ORDER.index(sev) if sev in checks.SEV_ORDER else 0,
                    1 if v.get("fixable") else 0)
        lines = []
        for p in sorted(pkgs, key=rank, reverse=True)[:8]:
            v = vulns.get(p) or {}
            ids = [i for i in (v.get("ids") or []) if "cvex:%s:%s" % (p, i) not in decided]
            if not ids:
                continue
            shown = " ".join(ids[:2]) + (" +%d more" % (len(ids) - 2) if len(ids) > 2 else "")
            lines.append("- %s [%s] %s (version %s%s)" % (p, v.get("severity", "?"), shown, v.get("version", "?"),
                                                           ", fixable" if v.get("fixable") else ""))
            if len(lines) >= 6:
                break
        return "\n".join(lines) or "(none open for your role)"

    def _net_advisory_pkgs(self, d, vulns):
        """Packages that own listening sockets: H23's data["threat"] when it has landed,
        else process names from data["listening"] matched against the package inventory."""
        threat = d.get("threat")
        if isinstance(threat, dict) and threat:
            return [p for p in vulns
                    if p in threat and (threat[p] or {}).get("grade") in ("remote", "local-service")]
        procs = {str(x.get("proc") or "") for x in (d.get("listening") or [])}
        procs.discard("")
        if not procs:
            return []
        out = []
        for p in vulns:
            base = str(p).split("-")[0]
            if any(p == proc or p in proc or proc in p or (base and base == proc.split("-")[0]) for proc in procs):
                out.append(p)
        return out

    # ------------------------------------------------------------ parse
    @staticmethod
    def parse(text):
        """Model reply -> (action dict, None) or (None, reason). Strict."""
        obj = referee_mod.parse_json_obj(text)
        if obj is None:
            return None, "not JSON"
        act = obj.get("action")
        if act not in ACTIONS:
            return None, "unknown action %r" % act
        if act == "probe":
            argv = obj.get("argv")
            if not (isinstance(argv, list) and argv and all(isinstance(a, str) for a in argv)):
                return None, "probe needs argv: [strings]"
            if not isinstance(obj.get("purpose"), str) or not obj["purpose"].strip():
                return None, "probe needs a purpose"
        elif act == "propose_test":
            if not isinstance(obj.get("test"), dict):
                return None, "propose_test needs a test object"
        elif act == "cve_check":
            if not referee_mod.CVE_RE.match(str(obj.get("cve") or "")):
                return None, "cve_check needs a CVE id (like CVE-2024-1234)"
            if not ((isinstance(obj.get("chest"), str) and obj["chest"].strip())
                    or (isinstance(obj.get("pkg"), str) and obj["pkg"].strip())):
                return None, "cve_check needs a chest id or a pkg name"
            if obj.get("argv") is not None and not (isinstance(obj["argv"], list) and obj["argv"] and
                                                    all(isinstance(a, str) for a in obj["argv"])):
                obj["argv"] = None  # the read is optional: a malformed one is dropped, the question kept
        elif act == "hypothesis":
            for k in ("title", "explain", "fix"):
                if not isinstance(obj.get(k), str) or not obj[k].strip():
                    return None, "hypothesis needs %s" % k
            if obj.get("severity") not in checks.SEV_ORDER:
                return None, "hypothesis severity must be one of %s" % "|".join(checks.SEV_ORDER)
        elif act == "finding":
            for k in ("title", "explain", "fix", "prop", "quote"):
                if not isinstance(obj.get(k), str) or not obj[k].strip():
                    return None, "finding needs %s" % k
            if obj.get("severity") not in checks.SEV_ORDER:
                return None, "finding severity must be one of %s" % "|".join(checks.SEV_ORDER)
            if not 6 <= len(" ".join(obj["quote"].split())) <= 300:
                return None, "finding quote must be 6-300 chars, copied from the output"
        elif act == "note":
            if not isinstance(obj.get("text"), str) or not obj["text"].strip():
                return None, "note needs text"
        elif act == "handoff":
            obj["to"] = PERSONA_ROLE.get(obj.get("to"), obj.get("to"))  # role or persona id
            if obj.get("to") not in ROLES:
                return None, "handoff needs to: one of %s" % "|".join(ROLES)
            if not isinstance(obj.get("lead"), str) or not obj["lead"].strip():
                return None, "handoff needs a lead"
        elif act == "tools":
            names = obj.get("names")
            if not (isinstance(names, list) and 1 <= len(names) <= 8 and
                    all(isinstance(n, str) and n.strip() for n in names)):
                return None, "tools needs names: 1-8 strings"
            obj["names"] = [n.strip() for n in names]
        return obj, None

    # ------------------------------------------------------------ step
    def maybe_step(self, agent):
        """Called from an Agent thread between deterministic tasks. -> True if a brain step happened."""
        spec = agent.spec
        if spec.get("role") == "referee" or not self.due(spec["id"]):
            return False
        if not self.brain._budget():  # shared per-minute LLM limiter
            return False
        self._spend(spec["id"])
        aid = spec["id"]
        self.w.set_agent(aid, state="thinking", bubble="hmm...", thought="Thinking about what to look at next.")
        text, err = self.brain.chat(self.prompt(spec), max_tokens=500)
        act, why = self.parse(text)
        if act is None:
            self.steps_dropped = getattr(self, "steps_dropped", 0) + 1
            self.last_drop = (err or why or "")[:80]
            self.w.set_agent(aid, state="idle", bubble=None, thought="(brain reply dropped: %s)" % (err or why))
            return False
        self.steps_ok = getattr(self, "steps_ok", 0) + 1
        return self.dispatch(agent, act)

    # ------------------------------------------------------------ tools (H46 item 2)
    def _tools_ask(self, aid, names):
        """Instant answer from the inventory: no prescreen, no proposal, nothing runs."""
        data = self.w.s["data"]
        inv = data.get("toolbox") if isinstance(data.get("toolbox"), dict) else {}
        now = self.w.clock()
        lines = []
        for n in names:
            fact = toolbox.classify(n, inv)
            if fact is None:
                state, _d = toolbox.lookup(n, inv)
                lines.append("- %s: %s" % (n, "available" if state == "installed"
                                           else "not in the inventory yet - the prescreen decides"))
                continue
            lines.append("- %s: %s" % (n, fact["reason"]))
            if fact["kind"] == "not_installed":
                toolbox.record_missing(data, n, now)
                toolbox.maybe_refresh(self.w)  # the resolve failed: the inventory may be stale
        self.note(aid, "Tools check: " + "; ".join(lines)[:300])
        data.setdefault("tool_answers", {})[aid] = {"t": now, "names": list(names), "lines": lines}
        self.w.set_agent(aid, state="idle", bubble="tools",
                         thought=("Tools check: " + "; ".join(lines))[:300])
        return True

    def _toolbox_lines(self, spec):
        """H46 item 3: a bounded 'Tools on this machine' block for every prompt."""
        data = self.w.s["data"]
        inv = data.get("toolbox") if isinstance(data.get("toolbox"), dict) else {}
        have = set(inv.get("have") or ())
        if not have:
            return "(inventory not scanned yet)"
        domain = DOMAIN_TOOLS.get(spec.get("role"), ())
        installed = [t for t in domain if t in have][:8]
        missing = sorted((inv.get("missing") or {}).items(), key=lambda kv: -kv[1])[:4]
        lines = []
        if installed:
            lines.append("- installed for your role: " + ", ".join(installed))
        if missing:
            parts = []
            for name, _t in missing:
                if inv.get("os") == "nt" and name in toolbox.CMD_BUILTINS:
                    sug = toolbox.CMD_BUILTINS[name]
                    parts.append("%s (cmd built-in -> use %s)" % (name, sug or "nothing read-only"))
                else:
                    parts.append(name)
            lines.append("- recently missing: " + ", ".join(parts))
        if inv.get("os") == "nt":
            lines.append("- no shell here: cmd built-ins (dir, type, ...) are not programs; "
                         "use the PowerShell cmdlets")
        return "\n".join(lines) or "(nothing from your domain is installed yet)"

    def _tool_answer_lines(self, spec):
        """H46 item 2: the agent's latest tools-check answers reach its next prompt."""
        ans = (self.w.s["data"].get("tool_answers") or {}).get(spec["id"]) or {}
        return "\n".join(ans.get("lines") or []) or "(no tools check yet)"

    def dispatch(self, agent, act):
        spec = agent.spec
        aid = spec["id"]
        kind = act["action"]
        home = "self:" + spec["home"]
        if kind == "rest":
            self.w.set_agent(aid, state="idle", bubble="zzz", thought="Nothing worth the risk right now. Resting.")
            return True
        if kind == "note":
            self.note(aid, act["text"])
            self.w.set_agent(aid, state="idle", bubble="noted", thought="Notebook: " + act["text"][:300])
            return True
        if kind == "tools":  # H46 item 2: instant inventory answer - no prescreen, no proposal
            return self._tools_ask(aid, act["names"])
        if kind == "probe":
            agent.walk_to(home, None, bubble=" ".join(act["argv"])[:28])
            self.w.set_agent(aid, state="probing", bubble=" ".join(act["argv"])[:28],
                             thought="Idea: %s\nPurpose: %s" % (" ".join(act["argv"])[:120], act["purpose"][:300]))
            p, why = self.ag.props.submit(aid, "probe", act.get("title") or " ".join(act["argv"])[:60], act["purpose"],
                                          argv=act["argv"])
            return self._after(aid, p, why, act["purpose"])
        if kind == "propose_test":
            t = act["test"]
            if t.get("district") is None:
                t = dict(t, district=spec["home"])
            p, why = self.ag.props.submit(aid, "test", str(t.get("title") or "learned test"),
                                          str(act.get("purpose") or t.get("explain") or ""), test=t)
            self.w.set_agent(aid, state="thinking", bubble="new test?",
                             thought="Proposed a new test: %s" % str(t.get("title"))[:200])
            return self._after(aid, p, why, act.get("purpose"))
        if kind == "cve_check":
            chest_key = act.get("chest") or ""
            pkg = act.get("pkg") or ""
            if chest_key:
                c = self.w.s["chests"].get(chest_key)
                if c is None:
                    self.note(aid, "cve_check skipped: no chest %s" % chest_key[:20])
                    return False
                p, why = self.ag.props.submit(aid, "cve_check", "Does %s apply? (%s)" % (act["cve"], c["title"][:50]),
                                              str(act.get("plan") or ""), argv=act.get("argv"), cve=act["cve"],
                                              chest=chest_key)
            elif pkg:
                p, why = self.ag.props.submit(aid, "cve_check", "Does %s apply to %s?" % (act["cve"], pkg),
                                              str(act.get("plan") or ""), argv=act.get("argv"), cve=act["cve"],
                                              pkg=pkg)
            else:
                self.note(aid, "cve_check skipped: no chest or pkg")
                return False
            self.w.set_agent(aid, state="thinking", bubble=act["cve"][:28],
                             thought="Does %s really apply here? %s" % (act["cve"], str(act.get("plan") or "")[:240]))
            return self._after(aid, p, why, act.get("plan"))
        if kind == "finding":
            return self._finding(spec, act)
        if kind == "hypothesis":
            return self._hypothesis(spec, act)
        if kind == "handoff":
            return self._handoff(spec, act)
        return False

    def _handoff(self, spec, act):
        from .agents import AGENTS
        to = "referee" if act["to"] == "referee" else next((a["id"] for a in AGENTS if a["role"] == act["to"]), None)
        if to is None or to == spec["id"]:
            return False
        lead = " ".join(act["lead"].split())[:220]
        line = "Lead from %s: %s" % (self.name(spec["id"]), lead)
        with self.w.lock:
            recent = [n["text"] for n in self.w.s["agentic"]["notebook"].get(to, [])[-15:]]
        if any(r[:70] == line[:70] for r in recent):  # same lead already in their notebook
            self.note(spec["id"], "Already handed that lead to %s; waiting on them." % self.name(to))
            return False
        self.note(to, "Lead from %s: %s" % (self.name(spec["id"]), lead))
        self.w.emit("handoff", "%s -> %s: %s" % (self.name(spec["id"]), self.name(to), lead[:120]), spec["id"], to)
        self.w.set_agent(spec["id"], state="idle", bubble="-> " + self.name(to)[:20],
                         thought="Handed a lead to %s: %s" % (self.name(to), lead))
        return True

    def _after(self, aid, p, why, purpose):
        if p is None:
            self.note(aid, "Couldn't propose (%s)" % why)
            self.w.set_agent(aid, state="idle", bubble=None, thought="Held back: %s" % why)
            return True
        st = p["status"]
        if st == "not_installed":  # H46 item 4: a fact for the notebook, not a block to fear
            self.note(aid, "Not installed here: %s" % p["prescreen"]["reasons"][0][-200:])
            msg = "Not installed on this machine: %s" % p["prescreen"]["reasons"][0][:300]
        elif st == "blocked":
            self.note(aid, "Blocked: %s (%s)" % (" ".join(p.get("argv") or [])[:60] or p["title"][:60],
                                                 p["prescreen"]["reasons"][0][-220:]))
            msg = "The prescreen blocked it: %s" % p["prescreen"]["reasons"][0]
        elif st == "done" and p.get("result"):
            r = p["result"]
            msg = "Ran it (rc %s). %s" % (r.get("rc"), (r.get("out_excerpt") or "")[:200])
        else:
            msg = "Sent %s to Ref Hound (%s)." % (p["id"], p["prescreen"]["tier"])
        self.w.set_agent(aid, state="idle", bubble=None, thought=msg[:400])
        return True

    def _finding(self, spec, act):
        """A finding backed by a verbatim quote from one of this character's own recent outputs -> a chest now.
        The quote is the evidence: it must appear in the stored output (whitespace-normalised), so the
        model can't report what it didn't see. Severity is capped at high (a human escalates to critical)."""
        aid = spec["id"]
        norm = lambda t: " ".join(str(t or "").split())
        quote = norm(act["quote"])
        with self.w.lock:
            out = next((o for o in reversed(self.w.s["agentic"]["outputs"].get(aid, [])) if o.get("prop") == act["prop"]), None)
        if out is None:
            self.note(aid, "Finding refused: %s is not one of my recent outputs." % act["prop"][:20])
            return False
        if quote not in norm(out.get("out")):
            self.note(aid, "Finding refused: that quote is not in the output of %s; quote it exactly." % act["prop"][:20])
            return False
        red = vetting.redact(quote)
        if red != quote:
            self.note(aid, "Finding refused: the quote contains a secret; quote the setting or path, not the value.")
            return False
        with self.w.lock:
            finds = dict(self.w.s["data"].get("agent_findings") or {})
            key = _title_key(act["title"])
            same = next((k for k, f in finds.items() if (f.get("prop"), f.get("quote")) == (act["prop"], quote)
                         or _similar(key, _title_key(f["title"]))), None)
            if same:
                self.note(aid, "Finding %s already covers that." % same)
                return False
            # A finding the Rules Council retired as a false alarm is settled: its title (kept in the Rulebook)
            # blocks a re-report even if the data entry is gone.
            retired = [(r.get("id"), r.get("title")) for r in
                       (((self.w.s.get("rulebook") or {}).get("rules") or {}).get("retired_findings") or [])
                       if isinstance(r, dict) and r.get("title")]
            same = next((rid for rid, t in retired if _similar(key, _title_key(t))), None)
            if same:
                self.note(aid, "Finding %s was retired by the Rules Council as a false alarm; that one's settled."
                          % same)
                return False
            ag = self.w.s["agentic"]
            ag["find_n"] = ag.get("find_n", 0) + 1
            fid = "%03d" % ag["find_n"]
            sev = act["severity"] if act["severity"] != "critical" else "high"
            argv = " ".join(out.get("argv") or [])[:120]
            finds[fid] = {"title": act["title"].strip()[:90], "severity": sev, "declared": act["severity"],
                          "explain": act["explain"].strip()[:500], "fix": act["fix"].strip()[:400],
                          "evidence": "$ %s\n%s" % (argv, quote), "quote": quote, "argv": out.get("argv"),
                          "prop": act["prop"], "district": spec["home"] if spec["home"] in layout.DISTRICT_ORDER else "kernel",
                          "by": aid, "t": self.ag.clock()}
        self.w.apply("find:" + fid, {"data": {"agent_findings": finds}}, aid, None)
        self.note(aid, "Reported finding %s: %s" % (fid, act["title"][:120]))
        self.w.set_agent(aid, state="idle", bubble="found it!", thought="Found: %s\nEvidence: %s" % (act["title"][:200], quote[:200]))
        return True

    def _hypothesis(self, spec, act):
        aid = spec["id"]
        with self.w.lock:
            hyps = dict(self.w.s["data"].get("hypotheses") or {})
            open_ = [h for h in hyps.values() if h.get("by") == aid and not h.get("confirmed") and not h.get("refuted")]
            key = _title_key(act["title"])
            same = next((k for k, h in hyps.items() if not h.get("refuted") and _similar(key, _title_key(h["title"]))),
                        None)
            if same:
                self.note(aid, "Hypothesis %s already covers that; write a test that names it to confirm it." % same)
                return False
            if len(open_) >= MAX_OPEN_HYPOTHESES:
                self.note(aid, "Too many open hypotheses; test one before guessing more.")
                return False
            ag = self.w.s["agentic"]
            ag["hyp_n"] += 1
            hid = "%03d" % ag["hyp_n"]
            refs = []
            for r in (act.get("evidence_refs") or [])[:5]:
                r = str(r)[:40]
                c = self.w.s["chests"].get(r)
                p = self.w.s["proposals"].get(r)
                if c:
                    refs.append("%s: %s" % (r, c["title"][:80]))
                elif p:
                    refs.append("%s: %s" % (r, ((p.get("result") or {}).get("out_excerpt") or p["title"])[:120]))
                else:
                    refs.append(r)
            sev = act["severity"]
            shown = sev if checks.SEV_ORDER.index(sev) <= checks.SEV_ORDER.index("medium") else "medium"
            hyps[hid] = {"title": act["title"].strip()[:90], "severity": shown, "declared": sev,
                         "explain": act["explain"].strip()[:500], "fix": act["fix"].strip()[:400],
                         "evidence": vetting.redact("\n".join(refs))[:500] or "(the crew's suspicion)",
                         "district": spec["home"] if spec["home"] in layout.DISTRICT_ORDER else "kernel",
                         "by": aid, "t": self.ag.clock(), "confirmed": False}
        self.w.apply("hyp:" + hid, {"data": {"hypotheses": hyps}}, aid, None)
        self.note(aid, "Hypothesis %s: %s - needs a test to confirm." % (hid, act["title"][:120]))
        self.w.set_agent(aid, state="idle", bubble="hypothesis!", thought="Suspicion (unconfirmed): %s" % act["title"][:300])
        return True
