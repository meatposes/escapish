# World Contract v1 (server <-> Godot client)

The **world server** (Python, `server/`) owns everything real: agents, probes,
facts, findings ("chests"), and the blueprint layout. It runs continuously and
persists to disk. The **Godot client** is a viewer + the human's triage UI. It
never computes game state; it renders the snapshot and posts human actions.

All coordinates are **iso grid cells** (integers or halves), origin = the self
host's kernel hub centre. +x runs down-right, +y runs down-left on screen. The
client owns projection, camera, animation. The server owns placement and must
be deterministic: same facts in -> same layout out. Positions of existing
buildings never move when new facts arrive (append-only growth).

## Endpoints (same origin, JSON)

| Method | Path | Body | Reply |
|---|---|---|---|
| GET | `/api/world` | - | full snapshot (below). H39: supports `?since=<seq>` (delta, see "World deltas") and `If-None-Match`/`ETag` (304 when the world seq is unchanged) |
| GET | `/api/events?since=<seq>` | - | `{"seq": int, "events": [Event]}` (poll every ~1s) |
| POST | `/api/chests/<id>/open` | `{}` | `{"ok": true, "chest": Chest}` |
| POST | `/api/chests/<id>/fix` | `{}` | human says fixed -> `fix_pending`, an agent re-verifies |
| POST | `/api/chests/<id>/accept` | `{"justification": str}` | accepted risk, justification stored (non-empty required) |
| POST | `/api/chests/<id>/reverify` | `{}` | **admin.** re-runs ONLY the probes that raised this chest (T1 jail, existing run paths, per-chest rate limit) on the real host. Finding gone -> chest `sealed` (permanent) + monument in its district + Wall of Sealed entry + XP for the finder; still there -> `{"outcome": "still_open", "why": ...}` |
| POST | `/api/away/seen` | `{}` | clears the "while you were away" digest |
| POST | `/api/chests/<id>/ask` | `{"question": str}` | **admin.** (asking spends LLM budget) `{"answer": str, "persona": id}`; 503 `{"error"}` when no LLM (10-40 s) |
| GET | `/api/llm/status` | - | same object as snapshot `brain` |
| POST | `/api/proposals/<id>/decide` | `{"choice": "once\|always\|deny", "note": str?}` | **admin.** `{"ok": true, "proposal": Proposal}`; 409 if not `awaiting_you` (or the prescreen now blocks it); 503 when the agentic layer is off |
| POST | `/api/proposals/decide-batch` | `{"choice": "once\|always\|deny", "ids": [str]?}` | **admin.** Decides the Referee's batch candidates (read-only T0-T2 questions already `awaiting_you`; T3 is never batched) in one call. `ids` optional: an id that is not a candidate comes back in `skipped`, never decided. 200 `{"ok": true, "decided": [id], "failed": [{"id", "error"}], "skipped": [id]}`; 400 bad choice / bad ids; 503 when the agentic layer is off |
| GET | `/api/settings` | - | `{"schema": [Section], "values": {key: value}, "restart_required": [key], "can_edit": bool, "locked": {key: why}, "setup_needed": bool}` (see Settings) |
| PUT | `/api/settings` | `{"values": {key: value}}` | **admin.** 200 `{"ok": true, "values", "restart_required", "errors": {}, "warnings"?}`; 400 `{"ok": false, "errors": {key: msg}}` and nothing changed; 403 not admin |
| POST | `/api/llm/test` | `{}` | **admin.** `{"ok": bool, "model": str, "latency_ms": int, "error": str\|null}` |
| POST | `/api/server/restart` | `{}` | **admin.** 202 `{"ok": true, "restarting": true}`; the server saves and re-execs itself (same command line); poll `/api/world` until it answers |
| POST | `/api/peers/<id>/pair\|approve\|reject\|unpair` | `{}` | **admin** unless from loopback (docs/PEERS.md) |
| POST | `/api/rulebook/<amd-id>/decide` | `{"choice": "approve\|reject", "edit": {diff fields}?}` | **admin.** 200 `{"ok": true, "amendment", "version", "rules"?}`; 400 bad choice / invalid edit; 404 not pending |
| POST | `/api/rulebook/rollback` | `{"version": int}` | **admin.** 200 `{"ok": true, "version": new, "undone": [amd-id], "rules"}`; 400 unless `0 <= version < current` |
| POST | `/api/rulebook/review` | `{}` | **admin.** Runs the Rules Council now: `{"ran": true, "proposed": [amd-id], "candidates": n, "llm": bool}` |
| POST | `/api/quests/<q-id>/abandon` | `{}` | **admin.** 200 `{"ok": true, "quest"}`; 404 unknown; 409 not active |

**Admin** = the request comes from loopback (127.0.0.1/::1, with a loopback `Host` and, if sent, a same-origin `Origin`), or carries `X-Escapish-Admin: <token>` matching `~/.config/escapish/admin.token`. The server prints `https://<addr>:<port>/#admin=<token>` at startup; the client stores the token from the URL fragment (localStorage / user settings) and sends the header. Non-admins get 403 on the admin-gated writes (the table above marks which), `can_edit: false`, and can still play. Every admin-gated 403 body carries `"code": "admin_required"` next to the prose `error` (H28); CSRF-origin 403s deliberately do not. The client checks `code` first and falls back to prose (H28c).

## Snapshot

```jsonc
{
  "version": 1,
  "seq": 1234,                       // latest event seq
  "now": 1764500000.0,               // server epoch seconds
  "operation": "MULTI-AGENT SCAN",
  "brain": {"enabled": true, "endpoint": "localhost:11434", "model": "llama3.1", "has_key": true,
            "ok": true|false|null, "error": ""},
  "roster": [{"id": "agent-05", "name": "TLS TORTOISE", "persona": "tls_tortoise", "role": "tls",
              "hint": "joins when a port faces the network", "recruited": false}],
  "away": {"since": 1764400000.0, "facts": 41, "chests": 3, "buildings": 12} | null,
  "hosts": [
    {"id": "self", "label": "atlas", "os": "Debian GNU/Linux 13", "kernel": "6.12.0-generic",
     "addr": "192.0.2.20", "kind": "self|neighbor", "state": "ghost|mapping|mapped",
     "origin": {"x": 0, "y": 0}}     // neighbors sit further out, linked by conduits
  ],
  "districts": [District],
  "links": [Link],
  "agents": [Agent],
  "chests": [Chest],
  "stats": {"facts": 212, "buildings": 37, "open_threats": 4, "secured": 2, "hosts": 3},
  "research": {"sources": {"dpkg": 123, "pypi": 4, "snap": 2, "containers": 3},  // package counts per source, last research pass (H27)
               "inventory_only": ["snap"]},  // sources with no OSV feed: inventoried and counted, never queried
  "settings_meta": {"can_edit": true, "restart_required": ["peers.port"], "name": ""},  // per request
  "setup_needed": true               // until ~/.config/escapish/settings.json exists (first-run setup)
}
```

## World deltas (H39)

The web client used to refetch the full ~280 KB snapshot on every event burst, which froze
the browser main thread while it parsed. `GET /api/world?since=<seq>` returns a compact
delta instead, when the server still remembers the snapshot at `<seq>` (a ring of the last
8 served snapshots, deep-copied under the world lock):

```json
{"seq": int, "full": false, "base": int,
 "changed": {"<section>": {"<id>": <object>}},   // id-keyed sections: new/changed objects by id
 "removed": {"<section>": ["<id>", ...]},        // id-keyed sections: ids gone from the world
 "set": {"<section>": <value>}}                  // everything else that differs, whole
```

Rules: `seq` is never diffed (the delta body carries its own seq); id-keyed sections
(districts, buildings, links, agents, chests, roster, hosts, quests, proposals, learned)
diff per id; unchanged sections are omitted; `settings_meta`/`setup_needed` are always
re-sent per request (they depend on who asks). A base older than the ring, or a malformed
`since`, falls back to the full snapshot. The client applies a delta to the model it
already has and must land on exactly what a fresh full fetch would give (except the
volatile `now` stamp). Full responses carry `ETag: "<seq>"`; a matching `If-None-Match`
with no new events gets `304` and an empty body. Events stay on `/api/events`.

## Settings

One schema, served by the server, rendered by the client (docs/GAME_SYSTEMS.md §2). Code: `server/escapish/settings.py`.

```jsonc
Section = {"id": "brain", "title": "LLM BRAIN", "help": "...", "fields": [Field]}
Field = {"key": "llm.url", "label": "Endpoint URL", "help": "...",
         "type": "bool|int|float|enum|string|url|cidr_list|host_port_list|secret|role_toggles|json",
         "min": 0, "max": 100, "step": 1,                    // int/float
         "options": [{"value": "ask", "label": "Ask me"}],   // enum, role_toggles
         "apply": "live|restart", "advanced": false,
         "warning": "...",                                  // optional
         "readonly": true}                                  // optional (data_path)
```

| Section | Keys |
|---|---|
| `general` | `name`, `pace` (restart), `data_path` (read-only) |
| `crew` | `roles` (restart), `agentic.autonomy`, `agentic.preblocks`, `agentic.brain_steps_per_hour`, `agentic.proposals_per_hour`, `agentic.max_open_proposals` |
| `brain` | `llm.enabled`, `llm.url`, `llm.model`, `llm.api_key` (secret), `llm.api_key_env`, `llm.timeout`, `llm.max_calls_per_min`, `llm.temperature`, `llm.extra` |
| `explore` | `research`, `research_every`, `neighbors`, `active_scan`, `sweep_every`, `subnets` |
| `referee` | `agentic.search_url`, `agentic.sandbox_image`, `agentic.referee_calls_per_hour` |
| `multiplayer` | `peers.enabled` (restart), `peers.name`, `peers.port` (restart), `peers.seeds`, `ally_check_every` |
| `rulebook` | `rulebook.auto_apply_minor`, `rulebook.review_every_hours` |

- **Validation.** Type, range, enum, URL scheme (http/https only, no credentials in the URL), CIDR (`0.0.0.0/0`-style blankets refused; non-private subnets accepted with a `warnings` entry), `host:port` (IPv4 or hostname), roles (known crew roles, at least one), JSON (object, ≤ 4 KB, no `messages`). Unknown keys are rejected. PUT is all-or-nothing.
- **`secret`** (`llm.api_key`): GET returns `{"set": bool, "source": "file|env|inline|"}`, never the key. PUT a string to write the key file (chmod 600), `null` to delete it. If an env var or inline key is set it still wins, and the PUT reply carries a warning.
- **`locked`**: keys the client must show read-only because a CLI flag (`--data`) or env var (`ESCAPISH_LLM_URL`, `ESCAPISH_LLM_MODEL`, `ESCAPISH_LLM_KEY_ENV`, `ESCAPISH_LLM_KEY_FILE`) sets them; a PUT to them is a 400.
- **`apply`**: `live` fields change the running server at once. `agentic.*` fields are `live` only while the agentic layer is running and supports live reconfigure, `restart` otherwise. `restart_required` lists keys whose saved value differs from what the running process booted with.
- **`setup_done`**: a PUT may send `{"values": {"setup_done": true}}` to finish (or skip) first-run setup without changing anything; any successful PUT also does.
- **Storage.** `~/.config/escapish/settings.json` (or `$ESCAPISH_CONFIG_DIR`), chmod 600; precedence CLI > settings.json > `--config` > shipped `server/escapish.toml`.

### District
```jsonc
{
  "id": "self:kernel",               // <host>:<kind>
  "host": "self",
  "kind": "kernel|filesystem|network|containers|services|users|schedule|logs|neighbor",
  "label": "KERNEL & OS SERVICES",
  "sub": "DATA PIPELINES",           // optional small caption
  "state": "ghost|mapping|mapped",
  "progress": 0.45,                  // 0..1, drives the agent mapping bar
  "rect": {"x": -4, "y": -4, "w": 8, "h": 8},   // ground plate in cells
  "shape": "ring|plate",             // kernel = ring hub, others = raised plate
  "buildings": [Building],
  "chests": ["chest-id"],           // chests hanging anywhere in this district
  "unknowns": [{"x": 3, "y": -2}]    // where to draw orange "?" (more to find)
}
```

### Building (one per real thing; the visual vocabulary)
```jsonc
{
  "id": "self:net:port:22",
  "kind": "rack|disk|container|folder|file|port|switch|process|user|terminal|tower|ring_segment|gateway|clock|log|cert|booth|watchtower|signal|sensor|config|daemon|binary|vault|package",
  "label": "sshd :22",
  "x": 2, "y": 1, "w": 1, "h": 1, "z": 2,   // footprint + height in cells
  "state": "ghost|built|warn|threat|secure",
  "born": 1764400123.0,              // client animates "draw-in" for recent ones
  "detail": {"k": "v"},              // small key/value list shown on hover
  "chests": ["chest-id", "..."]
}
```
State colours: ghost = dashed faint outline, built = cyan line-art, warn = amber,
threat = red with bug icon, secure = cyan + green check.

### Link
```jsonc
{"id": "l1", "from": "self:kernel", "to": "self:network", "kind": "conduit|wire|threat",
 "state": "ghost|active", "points": [{"x": 4, "y": 0}, {"x": 8, "y": 0}]}
```
Conduits carry data-pulse animation when `active`. `threat` = dashed red line.

### Agent
```jsonc
{
  "id": "agent-01", "name": "CVE GREMLIN", "role": "fs|net|os|svc|tls|sched|patch|logs|reaper",
  "persona": "noodle",               // optional companion persona id
  "x": 2.5, "y": -1.0,               // current cell (float; client tweens)
  "facing": "ne|nw|se|sw",
  "state": "idle|walking|probing|thinking|verifying",
  "bubble": "???" | "ls /etc" | null,
  "thought": "full reasoning text for the log drawer",
  "said": "latest in-character line from the LLM brain" | null,
  "district": "self:filesystem",
  "mapping": 0.38
}
```

### Chest (loot = real finding)
```jsonc
{
  "id": "chest-0007",
  "severity": "info|low|medium|high|critical",
  "status": "new|opened|fix_pending|verified|accepted|reopened|sealed",
  "title": "SSH accepts password logins",
  "district": "self:network", "building": "self:net:port:22",
  "evidence": "PasswordAuthentication yes  (/etc/ssh/sshd_config:58)",
  "explain": "Anyone who can reach port 22 can guess passwords...",
  "fix": "Set PasswordAuthentication no and reload sshd.",
  "cve": "CVE-2024-6387" | null,
  "found_at": 1764400200.0,
  "justification": null,
  "found_by": "crew-3" | null,
  "sealed_at": 1764400900.0 | null,
  "reopened_from": "chest-0007" | null
}
```

`sealed` is permanent: the finding is gone for good and the chest keeps its
id/title/severity/district/found_at/sealed_at/found_by. A finding that
returns against a sealed chest does NOT reopen it - reconcile creates a NEW
chest with status `reopened` and `reopened_from` = the seal's id. Sealed
chests are never swept to `verified` and refuse `fix`/`accept` (409).

### Event (feed + animation triggers)
```jsonc
{"seq": 1235, "t": 1764400300.0, "type": "fact|building|chest|agent|verify|host|district|recruit|say|rulebook|quest|handoff|...",
 "agent": "agent-01" | null, "text": "Mapped 14 listening sockets", "ref": "building/chest/district id"}
```

## Real-data notes (v1 server)
- Plates GROW: `rect.h` increases as buildings arrive (append-only rows).
- Kernel ring slots are polar, so ring buildings have fractional x/y.
- Neighbor districts: id `<hostid>:neighbor`, placed far out (tens of cells).
- Threat links run from a critical building to the kernel core `{x:0.5, y:0.5}`.
- `severity: info` chests are good news/context: render friendly, not alarming.
- A chest's `building` may be a district id when its building doesn't exist yet.
- **Threat grading** (`data["threat"]`, from the `threats` recipe): each vulnerable package is graded `remote` (listening on a non-loopback socket), `local-service` or `installed`. `check_threats` gives `remote` its own chest (key `threat:<pkg>`, severity at least medium, building `self:net:port:tcp:<port>`, or `self:fs:pkgs` when no port is known) and `local-service` its own chest at advisory severity; `installed` stays in the quiet bucket and raises no chest.
- **cvex chests**: `data["cvex"]` holds `{"cvex:<pkg>:<cve>": {...}}` — the crew's `cve_check` questions whose CVE the Referee judged to apply to this machine. `check_cvex` turns each entry into a chest and skips entries whose advisory no longer covers the package (unknown is not a finding).
- **Container end-of-life** (`check_container_eol`, H24): `data["container_images"][ref]` base/base-version come from image labels (`docker image inspect`, never an exec into a running container); a base past its end-of-life raises `ct:eol:<ref>` (high for Ubuntu LTS, medium otherwise). Images with no readable base are one `ct:eol:unknown` info finding — unknown is not EOL.
- **Research coverage** (`data["research"]`): `sources` = per-source package counts (`dpkg`, `pypi`, `snap`, `containers`); the OSV batch only covers sources with both an ecosystem and packages. `status` can be `"unsupported"` ("No CVE feed for this OS yet"); the batch re-runs when the OS ecosystem or the source counts change (default every 12 h, `explore.research_every`).

## Crew (persona -> role)
cve_gremlin fs (+CVE research) · noodle net · daemon_familiar os · env_var_hoarder svc — founding party.
tls_tortoise tls · cron_cuckoo sched · patch_owl patch · log_moth logs · zombie_process reaper (re-verifies
every "I fixed it") — recruited by real triggers (see `roster[].hint`); a `recruit` event announces each.

## Event semantics
- `recruit`: `agent` is the recruit's **agent id** (`agent-05`); `text` is "TLS Tortoise joined the crew!".
- `say`: `agent` is the speaker's agent id. A newer `say` replaces the bubble immediately; the latest line is also on `agents[].said`.
- Other `ref` values: building, chest or district id, depending on `type`. `away.since` is server epoch seconds.

## Agentic layer (docs/AGENTIC.md §10)
Present only when the agentic layer is on (`[agentic]` enabled, autonomy != off, LLM key set). Absent fields = off.

```jsonc
{
  "proposals": [Proposal],             // last 50, newest first (AGENTIC §6 shape)
  "questions": [{"id": "prop-0007", "by": "agent-02", "title": "...", "kind": "probe|test|cve_check",
                 "argv": ["nginx", "-V"], "tier": "T2|T3", "purpose": "...", "test": {...}|null, "cve": null,
                 "referee": {"verdict": "approve|reject|ask", "read_only": true, "network": false, "what_it_does": "...",
                             "risks": [], "sources": [{"title", "url"}], "question": {"text", "options"}|null,
                             "research": {"queries": [], "results": [{"title", "url"}], "docs": "man:nginx"|null}},
                 "options": ["once", "always", "deny"],
                 "lifted": ["sudo is a root wrapper"]}],   // H31: prescreen reasons the pre-blocks would have dropped (empty when preblocks is ON)
  "learned": [{"id": "learned-001", "title": "...", "argv": [...]|"recipe": "id", "rule": {...}, "severity": "low",
               "district": "network", "explain", "fix", "by": "agent-01", "by_name": "CVE GREMLIN",
               "approved_by": "you|referee", "tier": "T0|T1|T2", "t": 0,
               "last": {"t", "fired": bool, "ok": bool, "rc", "error"}|null}],
  "agentic": {"on": true, "autonomy": "ask|referee", "preblocks": true|false, "sandbox": {"ok": true, "kind": "docker|none", "error": ""},
              "search": {"ok": true|false|null, "url": ""},   // "" = search off
              "budgets": {"brain_steps_per_hour", "proposals_per_hour", "max_open_proposals",
                          "referee_calls_per_hour", "referee_calls_left"}},
  "score": {"chests_secured", "questions_answered", "learned_tests", "cve_exposures_resolved",
            "hypotheses_confirmed", "novel_vectors", "crew_xp", "crew_level", "referee_xp", "referee_level"}
}
```
- `agents[]` gain `xp`, `level` (= floor(sqrt(xp/10))), `notebook` (last 10 strings) and
  `stats {approved, rejected, denied, learned, confirmed, refuted, novel}`.
- **The Referee** is an agent entry `{"id": "referee", "name": "REF HOUND", "role": "referee", "persona": "ref_hound"}`
  standing by a building of kind **`booth`** (`id` `self:k:referee_booth`, label "REFEREE BOOTH", district
  `self:kernel`, at cell (5, 5), just outside the kernel ring). Draw it as a small striped referee booth.
  Its `state` is `probing` while researching and `thinking` while ruling.
- Explorer probes that ran add a `terminal` building `self:<prefix>:probe:<tool>` in the proposer's home district.
- `chests[]` may carry `exposure: {"exposure": "likely|mitigated|not_applicable|unknown", "why", "sources", "cve"}`,
  `hypothesis: true` (an agent's unconfirmed suspicion; title starts "Hypothesis: "; becomes `false` once a learned
  test confirms it), and `learned: "learned-001"` (found by a learned test).
- Events: `proposal` (new / ruling / needs you / ran; `ref` = proposal id, or chest id for an exposure verdict),
  `learned` (NEW TEST LEARNED, `ref` = test id; hypothesis confirmed/ruled out, `ref` = `hyp:<id>`),
  `levelup` (`agent` and `ref` = the agent id), `novel` (NOVEL VECTOR, `ref` = chest id),
  `handoff` (`agent` = giver, `ref` = receiving agent id).

## Playbooks, Rulebook, quests (docs/GAME_SYSTEMS.md §3-5)
Always present (not only with the agentic layer).

```jsonc
{
  "rulebook": {"version": 3, "last_review": 1764500000.0,
    "rules": {"severity_overrides": {"ct-root:*": {"severity": "medium", "context": ["cadvisor"], "from": "high",
                                                   "reason": "..."}},
              "refresh": {"uptime": 3600},                 // seconds, 300..86400
              "playbook_amendments": {"noodle": ["Ask the human before proposing nmap..."]},
              "retired_learned": ["learned-004"], "quest_templates": []},
    "pending": [Amendment],
    "history": [{"version": 3, "action": "apply", "amendment": "amd-0007", "kind": "severity", "diff": {...},
                 "by": "you|auto", "t": 0},
                {"version": 4, "action": "rollback", "to": 2, "undone": ["amd-0007"], "by": "you", "t": 0}]},  // last 20
  "quests": [Quest],                 // active first, then the last 10 done/abandoned
  "metrics": {"since", "checks", "recipes", "fired", "accepted", "fixed_verified", "reopened",
              "recipe_runs", "recipe_changes"},
  "crew_xp": {"agent-04": 60}        // only when the agentic layer is off (else quest XP goes to agents[].xp)
}
Amendment = {"id": "amd-0007", "kind": "severity|refresh|playbook|retire|quest_template",
             "diff": {"key": "ct-root:*", "severity": "medium", "from": "high", "context": ["cadvisor"]}
                   | {"recipe": "uptime", "seconds": 3600, "from": 1800} | {"persona": "noodle", "add": "..."}
                   | {"learned": "learned-004"} | {"template": {"goal_type", "title", "story"}},
             "summary": "ct-root:* -> medium when cadvisor", "rationale": "...", "risk": "...",
             "evidence": {"accepted": 3, "keys": 2, ...},  // numbers the Council computed (never the LLM)
             "minor": bool, "lowers": bool, "by": "referee", "text_by": "ref_hound|template",
             "status": "pending|applied|rejected|rolled_back", "created": 0, "version"?: 3, "approved_by"?: "you|auto"}
Quest = {"id": "q-012", "title": "Muzzle the Docker socket", "giver": "env_var_hoarder", "story": "...",
         "goal": {"type": "chests_resolved", "keys": ["ct-sock:ci-runner"]}
               | {"type": "severity_below", "district": "self:containers", "severity": "high", "start": 3}
               | {"type": "learned_tests", "n": 4} | {"type": "ally_confirmed", "ally": "<peer id>", "port": 9200},
         "reward_xp": 60, "status": "active|done|abandoned", "progress": [1, 2], "created": 0, "finished": null,
         "story_by": "llm|template"}
```
- `agents[]` (crew, not guests) gain `playbook {mission, questions[], moves[], leads[{to, when}],
  perks[{level, text, unlocked}], amendments[]}`; perks unlock at `max(1, level)`. `stats` is filled here too
  when the agentic layer doesn't provide it. `score.quests_done` is added when `score` exists.
- Severity overrides and retirements show up in the chest itself: new `severity`, and the `explain` text ends with
  `[Rulebook vN: high -> medium. reason]`. Severity can only be lowered by your approval; only minor amendments
  (refresh within bounds, playbook wording) auto-apply, and only with `rulebook.auto_apply_minor`.
- Events: `rulebook` (Council proposes / vN applied / rolled back; `ref` = amendment id or `rulebook`),
  `quest` (new / complete / abandoned; `ref` = quest id; `agent` = the giver's agent id when known),
  `handoff` (emitted by explorers; see the agentic section).

## Fixture
`docs/world_fixture.json` is a hand-made rich snapshot (self host fully grown +
one neighbor + chests of each severity) so the renderer can be built and
screenshotted without the server. The client loads it when `/api/world` fails
or when started with `--fixture`.
