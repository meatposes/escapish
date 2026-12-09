# Game systems: menus, settings, crew playbooks, and the living Rulebook

Owner (2026-12-01): "start building out the framework for some game menus and configurations that a user can set via GUI, and flesh out some of the characters/subagents more and how they will use agentic workflow with an LLM model to actually enhance the functionality of the game and the effectiveness of the scanning and exploration, how the LLM can actually improve the game and its rules over time."

This builds on `docs/AGENTIC.md` (explorers, the Referee, proposals, sandbox, learned tests). The safety rules in AGENTIC §1 apply to everything here.

---

## 1. Menus
The client shows a blueprint-styled **game menu**, opened with `Esc` or the ☰ button in the rail header:

| Menu | What's in it |
|---|---|
| **Resume** | back to the map |
| **Crew** | every character: portrait, level, XP, playbook summary, current goal, notebook, perks (unlocked and locked), on/off toggle |
| **Quests** | active and completed quests (§5) with progress |
| **Rulebook** | current rules version, pending amendments to approve, history with diffs, rollback (§4) |
| **Questions** | REF HOUND's open questions (shortcut to the question cards) |
| **Multiplayer** | nearby games, pairing, allies (docs/PEERS.md) |
| **Settings** | generated from the server's settings schema (§2), plus client-only display settings |
| **Help** | how to play, legend, safety promises, links to docs |
| **About** | version, server address, world file, credits |

The **first-run setup** (when the server reports `setup_needed: true`) walks through:
1. world name;
2. LLM brain (endpoint, model, key; Test connection);
3. what to explore (subnets, active scanning on/off);
4. autonomy (ask / referee).

All of it can be skipped, since defaults work.

## 2. Settings framework
**One schema, served by the server and rendered by the client.** No hand-built form per setting.

`GET /api/settings` → `{schema: [Section], values: {key: value}, restart_required: [key], can_edit: bool}`

```jsonc
Section = {"id": "brain", "title": "LLM BRAIN", "help": "...", "fields": [Field]}
Field = {
  "key": "llm.url",                      // dotted path into the config
  "label": "Endpoint URL", "help": "OpenAI-compatible base URL",
  "type": "bool|int|float|enum|string|url|cidr_list|host_port_list|secret|role_toggles|json",
  "min": 0, "max": 100, "step": 1,        // int/float
  "options": [{"value": "ask", "label": "Ask me"}],   // enum
  "apply": "live|restart",               // live = takes effect immediately
  "advanced": false,
  "warning": "Active scanning sends TCP connects on your LAN"   // shown when relevant
}
```

`PUT /api/settings {values: {key: value}}` → `{ok, values, restart_required, errors: {key: msg}}`
- The server validates every field by type, range, enum, CIDR validity and URL scheme.
- Unknown keys are rejected.
- The update is atomic: all fields apply or none.

**`secret` fields** (the LLM API key) are write-only:
- `GET` returns `{"set": true|false}`;
- `PUT` with a string writes it to the key file (chmod 600);
- `PUT` with `null` clears it.

**Storage.**
- User settings live in `~/.config/escapish/settings.json`, overlaid on the shipped `server/escapish.toml`, then on `--config`.
- The shipped file is never modified.
- Precedence: CLI flags > settings.json > --config > shipped defaults.

**Live apply.** The running config dict is updated in place: agents read `cfg` each loop, the brain and peers get a `reconfigure()`. Fields marked `restart` are listed in `restart_required`. `POST /api/server/restart` re-execs the server process.

**Editing is protected by an admin token.**
- On first run the server writes `~/.config/escapish/admin.token` (random, chmod 600) and prints one admin URL: `https://<addr>:8099/#admin=<token>`.
- The client stores the token in localStorage and sends `X-Escapish-Admin: <token>`.
- Requests from loopback (127.0.0.1/::1) count as admin automatically.
- Anyone else sees settings read-only (`can_edit: false`) and can still play.
- The token covers: settings writes, restart, rulebook decisions, autonomy changes, and pairing decisions *when the request isn't from loopback*.

**`POST /api/llm/test`** (admin) sends a one-line prompt to the configured endpoint. It returns `{ok, model, latency_ms, error}`.

### Sections and fields (v1)
| Section | Fields |
|---|---|
| **General** | `name` (world/peer name), `pace` (0.2–3.0), `data_path` (read-only display) |
| **Crew** | `roles` (role toggles per character), `agentic.autonomy` (ask/referee/off), `agentic.brain_steps_per_hour`, `agentic.proposals_per_hour`, `agentic.max_open_proposals` |
| **LLM brain** | `llm.enabled`, `llm.url`, `llm.model`, `llm.api_key` (secret), `llm.api_key_env` (advanced), `llm.timeout`, `llm.max_calls_per_min`, `llm.temperature` (advanced), `llm.extra` (json, advanced) |
| **Exploration** | `research`, `research_every`, `neighbors`, `active_scan` (warning), `sweep_every`, `subnets` (cidr_list; empty = auto) |
| **Referee** | `agentic.search_url`, `agentic.sandbox_image` (advanced), `agentic.referee_calls_per_hour` |
| **Multiplayer** | `peers.enabled` (restart), `peers.name`, `peers.port` (restart), `peers.seeds` (host_port_list), `ally_check_every` |
| **Rulebook** | `rulebook.auto_apply_minor` (bool, default false), `rulebook.review_every_hours` (default 24) |

**Client-only display settings** live in `user://settings.cfg` (native) or localStorage (web): UI scale, animation intensity, labels (all/hover/none), reduce motion, color-blind-safe severity palette, sound (future).

---

## 3. Crew playbooks: how each character uses the LLM
Each character has a **playbook**, stored in its persona file (`game/content/companions/<id>.json`, field `playbook`) and fed to its explorer prompt:
- **Mission:** what it's for.
- **Questions it asks:** its investigative instincts.
- **Moves:** the action kinds it favors.
- **Leads it follows:** cross-character hand-offs.
- **Perks:** unlocked by level. Perks widen *what it thinks about* or *how much budget it gets*. They never loosen the safety gates.

Every character's brain step follows the same loop, **Plan → Act → Reflect**:
1. **Plan:** read the district summary, notebook and open leads; pick one goal and one action; state the expected value.
2. **Act:** run the action through the gates (T1 runs now; T2/T3 becomes a proposal).
3. **Reflect:** after the result, write one notebook line: what was learned, what changed, and any new lead (possibly handed to another character).

**Hand-offs** are how characters collaborate: `{"action": "handoff", "to": "<role>", "lead": "..."}` posts a lead into that character's notebook. For example, Noodle finds port 9200 and hands "Elasticsearch on 192.0.2.11:9200, version?" to TLS Tortoise and CVE Gremlin.

| Character | Mission | Questions it asks | Signature moves | Perks (by level) |
|---|---|---|---|---|
| **CVE Gremlin** | Turn package inventories into real, prioritized exposure | Is this CVE reachable here? Is the vulnerable feature compiled or enabled? Is there a fix in my distro? | `cve_check` with config reads (`cat` of service configs, `nginx -V`, `ssh -V` in the sandbox); `propose_test` that detects the vulnerable setting | L2 two CVE checks per step. L3 checks containers' image packages (proposals). L5 writes "exploit precondition" tests |
| **Noodle** | Map every path in and out | What listens, for whom, from where? What's on the LAN that shouldn't be? | T3 proposals for service fingerprinting (`nmap -sV` on a single ally/neighbor, human-approved); outside-in on allies; hand-offs of new services | L2 banner reading on more ports. L3 suggests firewall rules as tests. L5 maps routes to other subnets (questions to you) |
| **Daemon Familiar** | Keep the kernel and accounts honest | Which hardening switch is off and why? Who can become root? | Reads `/proc/sys`, `/etc/sudoers.d` (jail), proposes tests for sysctl baselines | L3 proposes a hardening baseline test pack. L5 notices drift between boots |
| **Env Var Hoarder** | Find secrets and privilege in services and containers | Which container can escape? Which env var is a secret in plain sight? | Inspects compose files (`cat` under $HOME/opt jail), proposes tests for secrets in env, privileged flags | L2 masks and reports secret *shapes* (never values). L4 suggests least-privilege compose diffs |
| **TLS Tortoise** | Make every encrypted door trustworthy | Who signed this, when does it expire, which protocols? | Handshakes; proposes `openssl s_client` checks (T3); tests for weak protocols | L3 protocol and cipher sweeps (T3). L5 certificate inventory and renewal quests |
| **Cron Cuckoo** | Know everything that runs by itself | Does this job run something writable? Did a new job appear? | Reads job targets' permissions, proposes persistence-drift tests | L3 diffs schedules over time and pops out on any new job |
| **Patch Owl** | Keep the machine current | What's pending, what's overdue, what needs a reboot? | Update-age tests, reboot reminders, release-notes lookups via the Referee | L3 turns patch backlogs into quests |
| **Log Moth** | Notice the attacks that already happened | Who knocked, who got in, what crashed? | Pattern tests on logs (failed logins per IP, new sudo users); hypotheses of intrusion | L3 proposes alert-threshold tests. L5 correlates logs with Noodle's ports |
| **Zombie Process** | Never let a "fixed" thing stay broken | Is this fix still holding? What got resurrected? | Re-verification; reopen hunting; hygiene tests | L3 schedules surprise re-checks on old fixes |
| **REF HOUND** (Referee) | Keep the crew honest and safe | What does this command really do? Is this claim sourced? | Research and rule; chair the Rules Council (§4) | XP for sourced rulings; higher levels can research more per hour |

**Effectiveness measures** are tracked per character, shown in the Crew menu, and fed back into prompts:
- proposals approved / rejected / denied;
- tests learned and how often they fire;
- hypotheses confirmed vs refuted;
- CVE verdicts later contradicted;
- novel vectors found.

## 4. The living Rulebook: how the LLM improves the game over time
The game's rules (checks, severities, refresh intervals, playbooks, quest templates) are versioned data, the **Rulebook**. A versioned Rulebook can improve from evidence without anyone editing code.

**What can change through the Rulebook:**
1. **Learned tests:** new checks from the crew (AGENTIC §7).
2. **Severity calibration:** per finding key, raise or lower the default severity, or add a context rule. Example: "`ct-root:*` for exporter images (node-exporter, cadvisor) → medium, because their role requires host access".
3. **Refresh tuning:** per recipe interval. Probes whose output never changes slow down; drifty ones speed up (bounded: 5 min to 24 h).
4. **Playbook amendments:** new questions or heuristics added to a character's playbook. Example: "Gremlin: check `ssh -V` before reading OpenSSH CVEs".
5. **Quest templates** (§5).
6. **Check retirements:** disable a learned test that keeps proving noisy.

Built-in checks can be re-graded or tuned but never deleted. Safety gates are **not** in the Rulebook and cannot be changed by it.

**Where amendments come from: the Rules Council.** Every `rulebook.review_every_hours`, REF HOUND runs an **after-action review** (AAR) over the period's metrics:
- per check: fired / accepted-with-justification / fixed / verified / reopened;
- per recipe: how often its output changed;
- per character: proposal outcomes;
- your justifications.

It drafts amendments, each with: a diff, a rationale, the supporting numbers, and a risk statement (what could be missed).

**Examples:**
- "You accepted `ct-root` for 3 exporter containers with the same reason → propose a context rule."
- "`kern_log` hasn't changed in 14 days → slow it to 6 h."
- "Noodle's `nmap` proposals were denied 4/4 → amend Noodle's playbook: ask before proposing active fingerprinting."

**Who approves:**
- **Minor amendments** (refresh tuning within bounds; playbook wording) can auto-apply if `rulebook.auto_apply_minor`.
- **Everything else** goes to you as Rulebook items: approve / reject / edit.
- **Severity can only be lowered with your approval** (never automatically).

**Versioning.** Every applied amendment bumps `rulebook.version`, records who approved it, and can be **rolled back**. The snapshot exposes `rulebook {version, pending[], history[]}`.

The Rulebook is the game's long-term memory of *your* system and *your* decisions: the crew gets measurably sharper at your machine over time.

## 5. Quests
Quests are short goals generated by the LLM from real state and **completed by deterministic checks**, never by the LLM's word. They turn security work into a game loop.

```jsonc
{"id": "q-012", "title": "Muzzle the Docker socket", "giver": "env_var_hoarder",
 "story": "Two containers can drive Docker itself. Take their keys away.",
 "goal": {"type": "chests_resolved", "keys": ["ct-sock:ci-runner", "ct-sock:metrics-exporter"]},
 "reward_xp": 60, "status": "active|done|abandoned", "progress": [1, 2]}
```

**Goal types:**
- `chests_resolved`: the keys are verified or accepted;
- `severity_below`: no open chest at or above a severity in a district;
- `learned_tests`: N tests learned;
- `ally_confirmed`: an ally's outside-in shows a port blocked.

**Rules:**
- At most 3 active quests.
- The LLM writes the title and story; the server builds and validates the goal from real chest keys.
- Without a brain, quests come from templates.
- Completing a quest awards XP to the giver and the crew, fires a `quest` event, and counts towards your score.

## 6. Contract additions
- **Snapshot fields:**
  - `snapshot.settings_meta {can_edit, restart_required[]}`;
  - `snapshot.setup_needed`;
  - `snapshot.rulebook {version, pending[], history[]}`;
  - `snapshot.quests[]`;
  - `agents[].playbook {mission, questions[], perks[{level, text, unlocked}]}`;
  - `agents[].stats {approved, rejected, denied, learned, confirmed, refuted, novel}`.
- **Routes:**
  - `GET/PUT /api/settings`
  - `POST /api/llm/test`
  - `POST /api/server/restart`
  - `POST /api/rulebook/<id>/decide {choice: approve|reject, edit?}`
  - `POST /api/rulebook/rollback {version}`
  - `POST /api/quests/<id>/abandon`
- **Events:** `quest`, `rulebook`, `handoff`.
