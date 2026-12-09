"""Quests: short goals built from REAL open chests, completed by deterministic checks (docs/GAME_SYSTEMS.md §5).

world.s["quests"] = {n, done_n, items: {qid: Quest}}
Quest = {id, title, giver, story, goal{type, ...}, reward_xp, status: active|done|abandoned, progress: [have, need],
         created, finished?, story_by: template|llm}
Goal types:
  chests_resolved {keys}                every key's chest is verified or accepted
  severity_below  {district, severity}  no open chest at or above `severity` in the district
  learned_tests   {n}                   the learned-test catalog holds >= n tests
  ally_confirmed  {ally, port}          an ally's outside-in shows the port blocked
The server builds and validates the goal; the LLM (if on) only writes title +
story as strict JSON, with templates as the fallback. Completion is checked on
every reconcile and chest action - never on the LLM's word.
"""
import copy

from . import checks, rulebook

MAX_ACTIVE = 3
OPEN = ("new", "opened", "reopened", "fix_pending")
RESOLVED = ("verified", "accepted")
TOP_UP_GAP_S = 120
DISTRICT_GIVER = {"kernel": "daemon_familiar", "users": "daemon_familiar", "filesystem": "cve_gremlin",
                  "network": "noodle", "services": "env_var_hoarder", "containers": "env_var_hoarder",
                  "schedule": "cron_cuckoo", "logs": "log_moth"}
TEMPLATES = {
    "chests_resolved": ("Close %(n)d %(where)s chest(s)", "%(n)d open finding(s) in %(where)s: %(titles)s. Fix them, or accept "
                                              "them with a reason, and the crew will check."),
    "severity_below": ("Calm the %(where)s", "%(where)s still has %(n)d open finding(s) at %(sev)s or worse. "
                                              "Bring every one below %(sev)s."),
    "learned_tests": ("Teach the crew %(k)d new tricks", "The crew knows %(have)d learned test(s). Approve good ideas "
                                                         "until it knows %(n)d."),
    "ally_confirmed": ("Shut door %(port)s", "%(ally)s can reach port %(port)s from the LAN. Close it to outsiders "
                                              "and let your ally knock again."),
    "crew_maps": ("The city remembers", "The crew has raised %(have)d structure(s) from its own discoveries. "
                                         "Raise the count to %(n)d and the city will remember every one."),
}


def state(s):
    q = s.setdefault("quests", {})
    q.setdefault("n", 0)
    q.setdefault("done_n", 0)
    q.setdefault("items", {})
    q.setdefault("last_top_up", 0)
    return q


def active(s):
    return [q for q in state(s)["items"].values() if q["status"] == "active"]


# ------------------------------------------------------------------ deterministic goal checks
def progress(s, goal):
    """-> [have, need] from real state only."""
    t = goal.get("type")
    if t == "chests_resolved":
        by_key = {c["key"]: c for c in s["chests"].values()}
        keys = goal.get("keys") or []
        return [sum(1 for k in keys if (by_key.get(k) or {}).get("status") in RESOLVED), len(keys)]
    if t == "severity_below":
        floor = checks.SEV_ORDER.index(goal["severity"])
        left = sum(1 for c in s["chests"].values() if c["district"] == goal["district"] and c["status"] in OPEN
                   and checks.SEV_ORDER.index(c["severity"]) >= floor)
        start = max(goal.get("start", left), left, 1)
        return [start - left, start]
    if t == "learned_tests":
        have = len((s["data"].get("learned_tests") or {}))
        return [min(have, goal["n"]), goal["n"]]
    if t == "ally_confirmed":
        res = (((s["data"].get("outside_in") or {}).get(goal["ally"]) or {}).get("results") or {})
        return [1 if res.get(str(goal["port"])) is False else 0, 1]
    if t == "crew_maps":
        have = sum(1 for b in s["buildings"].values() if b["id"].startswith("growth:"))
        return [min(have, goal["n"]), goal["n"]]
    return [0, 1]


def check(world):
    """Re-evaluate every active quest (called under the world lock by reconcile / chest_action)."""
    s = world.s
    qs = s.get("quests")
    if not qs:
        return []
    done = []
    for q in qs["items"].values():
        if q["status"] != "active":
            continue
        q["progress"] = progress(s, q["goal"])
        if q["progress"][0] >= q["progress"][1]:
            q["status"] = "done"
            q["finished"] = world.clock()
            qs["done_n"] = qs.get("done_n", 0) + 1
            done.append(q["id"])
            world.emit("quest", "QUEST COMPLETE: %s (+%d XP)" % (q["title"], q["reward_xp"]), _agent_of(q["giver"]), q["id"])
            award(world, q)
    if done:
        world._dirty = True
    return done


def _agent_of(persona):
    from .agents import AGENTS
    return next((a["id"] for a in AGENTS if a["persona"] == persona), None)


def award(world, q):
    """Giver gets the full reward, every other crew member a quarter. Uses the agentic XP when it's on."""
    giver = _agent_of(q["giver"])
    crew = [aid for aid in world.s["agents"] if aid != giver and aid != "referee" and not aid.startswith("guest")]
    grants = ([(giver, q["reward_xp"])] if giver else []) + [(aid, q["reward_xp"] // 4) for aid in crew]
    for aid, n in grants:
        if n <= 0:
            continue
        if world.agentic is not None:
            world.agentic.xp(aid, n, "quest", q["id"])
        else:
            x = world.s.setdefault("crew_xp", {})
            x[aid] = x.get(aid, 0) + n


# ------------------------------------------------------------------ generation
def _family(key):
    return key.split(":", 1)[0]


def goal_candidates(s, peers_on=False, agentic_on=False):
    """Goals the server can build from real state right now (deterministic order, best first)."""
    taken = set()
    for q in active(s):
        g = q["goal"]
        taken |= set(g.get("keys") or [])
        taken.add((g["type"], g.get("district") or g.get("ally") or ""))
    out = []
    groups = {}
    for c in s["chests"].values():
        if c["status"] in OPEN and c["severity"] in ("low", "medium", "high", "critical") and c["key"] not in taken \
                and not c["key"].startswith(("hyp:", "ally:")):
            groups.setdefault(_family(c["key"]), []).append(c)
    ranked = sorted(groups.items(), key=lambda kv: (-max(checks.SEV_ORDER.index(c["severity"]) for c in kv[1]),
                                                    -len(kv[1]), kv[0]))
    for fam, cs in ranked:
        cs = sorted(cs, key=lambda c: (-checks.SEV_ORDER.index(c["severity"]), c["id"]))[:3]
        dist = cs[0]["district"]
        out.append({"goal": {"type": "chests_resolved", "keys": [c["key"] for c in cs]},
                    "giver": DISTRICT_GIVER.get(dist.split(":", 1)[-1], "zombie_process"),
                    "reward_xp": min(80, 20 + 15 * len(cs) + 5 * max(checks.SEV_ORDER.index(c["severity"]) for c in cs)),
                    "facts": {"what": fam, "n": len(cs), "where": dist.split(":", 1)[-1],
                              "titles": "; ".join(c["title"][:60] for c in cs)}})
    hot = {}
    for c in s["chests"].values():
        if c["status"] in OPEN and c["severity"] in ("high", "critical"):
            hot.setdefault(c["district"], []).append(c)
    for did, cs in sorted(hot.items(), key=lambda kv: -len(kv[1])):
        if ("severity_below", did) in taken or len(cs) < 2:
            continue
        out.append({"goal": {"type": "severity_below", "district": did, "severity": "high", "start": len(cs)},
                    "giver": DISTRICT_GIVER.get(did.split(":", 1)[-1], "zombie_process"),
                    "reward_xp": min(100, 30 + 10 * len(cs)),
                    "facts": {"where": did.split(":", 1)[-1], "n": len(cs), "sev": "high"}})
    if agentic_on and ("learned_tests", "") not in taken:
        have = len(s["data"].get("learned_tests") or {})
        out.append({"goal": {"type": "learned_tests", "n": have + 2}, "giver": "zombie_process", "reward_xp": 40,
                    "facts": {"k": 2, "have": have, "n": have + 2}})
    growth = sum(1 for b in s["buildings"].values() if b["id"].startswith("growth:"))
    if growth and ("crew_maps", "") not in taken:
        out.append({"goal": {"type": "crew_maps", "n": growth + 2}, "giver": "daemon_familiar", "reward_xp": 30,
                    "facts": {"have": growth, "n": growth + 2}})
    if peers_on:
        for pid, oi in sorted((s["data"].get("outside_in") or {}).items()):
            opened = sorted(int(p) for p, ok in (oi.get("results") or {}).items() if ok)
            if opened and ("ally_confirmed", pid) not in taken:
                out.append({"goal": {"type": "ally_confirmed", "ally": pid, "port": opened[0]}, "giver": "noodle",
                            "reward_xp": 50, "facts": {"ally": oi.get("name", "your ally"), "port": opened[0]}})
                break
    return out


def template_text(cand, rules=None):
    t = cand["goal"]["type"]
    for tpl in (rules or {}).get("quest_templates") or []:  # Rulebook quest templates take precedence
        if tpl.get("goal_type") == t:
            try:
                return tpl["title"] % cand["facts"], tpl["story"] % cand["facts"]
            except (KeyError, TypeError, ValueError):
                return tpl["title"], tpl["story"]
    title, story = TEMPLATES[t]
    return (title % cand["facts"])[:60], (story % cand["facts"])[:240]


def llm_text(brain, cand):
    """Brain writes {title, story} as strict JSON; anything else -> None (template fallback). "busy" = no budget now."""
    if brain is None or not brain.enabled():
        return None
    if not brain._budget():
        return "busy"
    from . import llm, referee
    msgs = [{"role": "system", "content": llm.persona_prompt(cand["giver"]) +
             " You give the human a short security quest in the game. Write a punchy title (<= 50 chars) and a 1-2 "
             "sentence story (<= 220 chars) in your voice, based ONLY on the facts given, that tells the human what to "
             "do (fix it, or accept it with a reason). Do not change the goal, do not invent findings or actions. " + referee.UNTRUSTED_RULE +
             ' Reply with ONLY JSON: {"title":"...","story":"..."}'},
            {"role": "user", "content": "Quest goal (fixed by the game): %s\n%s" % (
                cand["goal"]["type"], referee.untrusted("quest facts", repr(cand["facts"]), 1200))}]
    text, _ = brain.chat(msgs, max_tokens=300)
    return parse_story(text)


def parse_story(text):
    from . import referee
    obj = referee.parse_json_obj(text)
    if not isinstance(obj, dict) or set(obj) - {"title", "story"}:
        return None
    t, st = obj.get("title"), obj.get("story")
    if not isinstance(t, str) or not isinstance(st, str):
        return None
    t, st = rulebook.clean_text(t, 60), rulebook.clean_text(st, 240)
    if len(t) < 3 or len(st) < 10:
        return None
    return t, st


def create(world, cand, title, story, story_by):
    with world.lock:
        s = world.s
        qs = state(s)
        if len(active(s)) >= MAX_ACTIVE:
            return None
        g = cand["goal"]
        live = [c for c in goal_candidates(s, world.peers is not None, world.agentic is not None) if c["goal"]["type"] == g["type"]]
        if g["type"] == "chests_resolved" and not any(set(g["keys"]) & set(c["goal"]["keys"]) for c in live):
            return None  # state moved on while the brain was writing
        qs["n"] += 1
        q = {"id": "q-%03d" % qs["n"], "title": title, "giver": cand["giver"], "story": story,
             "goal": copy.deepcopy(g), "reward_xp": int(cand["reward_xp"]), "status": "active",
             "progress": progress(s, g), "created": world.clock(), "story_by": story_by}
        qs["items"][q["id"]] = q
        world.emit("quest", "New quest from %s: %s" % (cand["giver"].replace("_", " ").title(), title),
                   _agent_of(cand["giver"]), q["id"])
        world._dirty = True
        return q


def top_up(world, brain=None, cfg=None, force=False):
    """Keep up to MAX_ACTIVE quests. At most one new quest per TOP_UP_GAP_S unless forced. -> [new quest ids]"""
    made = []
    while True:
        with world.lock:
            s = world.s
            qs = state(s)
            now = world.clock()
            if len(active(s)) >= MAX_ACTIVE or (not force and now - qs["last_top_up"] < TOP_UP_GAP_S):
                return made
            cands = goal_candidates(s, world.peers is not None, world.agentic is not None)
            if not cands:
                return made
            cand = cands[0]
            qs["last_top_up"] = now
            rules = rulebook.state(s)["rules"]
        txt = llm_text(brain, cand)
        if txt == "busy":  # the shared LLM limiter is full: try again next round, templates after 3 misses
            with world.lock:
                qs["llm_busy"] = qs.get("llm_busy", 0) + 1
                if qs["llm_busy"] < 3 and not force:
                    qs["last_top_up"] = now - TOP_UP_GAP_S + 30
                    return made
            txt = None
        qs["llm_busy"] = 0
        by = "llm" if txt else "template"
        title, story = txt or template_text(cand, rules)
        q = create(world, cand, title, story, by)
        if q is None:
            return made
        made.append(q["id"])
        if not force:
            return made


def abandon(world, qid):
    with world.lock:
        q = state(world.s)["items"].get(qid)
        if q is None:
            return 404, {"error": "no such quest"}
        if q["status"] != "active":
            return 409, {"error": "quest is %s" % q["status"]}
        q["status"] = "abandoned"
        q["finished"] = world.clock()
        world.emit("quest", "Quest abandoned: %s" % q["title"], None, qid)
        world._dirty = True
        return 200, {"ok": True, "quest": dict(q)}


def public(s):
    qs = state(s)
    items = sorted(qs["items"].values(), key=lambda q: (q["status"] != "active", -q["created"]))
    act = [q for q in items if q["status"] == "active"]
    rest = [q for q in items if q["status"] != "active"][:10]
    return [{k: copy.deepcopy(q.get(k)) for k in ("id", "title", "giver", "story", "goal", "reward_xp", "status",
                                                    "progress", "created", "finished", "story_by")}
            for q in act + rest]
