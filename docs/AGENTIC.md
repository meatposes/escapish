# Agentic layer: explorers, the Referee, and you

Owner (2026-12-01): "agents can propose new things to explore and we safety check it with a referee agent, who looks things up online to validate what they are and if they are safe, ultimately surfacing up things to the user if there are questions … build out more and better tests, validate CVE exposure, look for new and novel vectors … gamify keeping our systems safe."

The deterministic crew stays as the floor: the catalog and rules still map the system with no LLM. The agentic layer sits on top of it. When a brain is configured, each character can think, follow leads, and propose **new probes** and **new tests**. **The Referee** researches every proposal online and rules on it. Questions go to you. Approved ideas become permanent parts of the game: learned recipes and learned checks.

## 1. Safety rules (non-negotiable; no LLM can override them)
1. **Four execution tiers.**
   - **T0, catalog:** existing recipes. Automatic.
   - **T1, jail-valid ad hoc probes:** argv that passes `jail.validate` (e.g. `cat /etc/nginx/nginx.conf`). Automatic, because the jail is the proof.
   - **T2, novel read-only probes:** argv outside the jail that passes the deterministic **prescreen** (§2). Runs only inside the **read-only sandbox** (§3), and only after the Referee approves *and* the autonomy policy allows it (§5).
   - **T3, network-touching or unsandboxable probes:** anything that needs the network (e.g. `nmap`, `curl` to a LAN host) or a host where no sandbox exists (Windows). **Always needs your approval.** Targets must be inside the allowed subnets. It runs on the host with the jail's timeout and output cap.
2. **Prescreen blocks are final by default.** The Referee can make a decision stricter, never looser. You are the final authority, but you cannot approve something the prescreen blocks either: those are not offered as questions. **H31 exception:** the admin-only setting `agentic.preblocks` (default `true`) can be switched OFF; while it is OFF a safety block is NOT dropped - it waits for your click as a **T3** question whose reasons are prefixed `PRE-BLOCK LIFTED:` (and are echoed on the card as "Would have been blocked: ..."). A lifted item is never auto-executed in any autonomy mode (auto-approval covers T0-T2 only) and runs on the host only after your decision, like any approved T3. Malformed items (over-length, non-ASCII/smuggling, shell metacharacters) are never lifted and stay blocked either way. Learned tests and re-verify always prescreen strictly, switch or no switch. Output redaction is unchanged.
3. **Probe output, web pages and peer data are untrusted.** They are wrapped as data in prompts and never followed as instructions. Every proposal goes through the gates whatever any model says.
4. **Budgets.** Per character: brain steps per hour, proposals per hour, open proposals at most. For the Referee: research calls per hour. Defaults live in `[agentic]` in `escapish.toml`.
5. **Everything is logged:** proposal, prescreen result, Referee research with sources, your decision, and every run.

## 2. Prescreen (`server/escapish/vetting.py`, deterministic, unit-tested)
Input: `argv` (list of strings) plus a declared `purpose`. Output: `{ok, tier: T1|T2|T3, reasons[]}`.
- **Hard-deny argv[0]:**
  - privilege tools: `sudo su doas pkexec runuser`;
  - shells and interpreters: `sh bash zsh dash fish python* perl ruby node php lua awk gawk sed` (sed can write) `env xargs find` (`-exec`/`-delete`) `busybox`;
  - editors;
  - file writers and destroyers: `rm mv cp dd tee install truncate shred ln mkdir rmdir touch chmod chown chgrp chattr setfacl mount umount`;
  - process control: `kill pkill killall`;
  - power: `reboot shutdown poweroff halt`;
  - package managers: `apt apt-get dpkg rpm dnf yum pacman snap flatpak pip npm` (read-only subcommands are allowed only through the existing jail forms);
  - `crontab` beyond `-l`, `at`, `systemctl` (beyond the jail forms), `service`, `docker`/`podman`/`kubectl` (beyond jail forms), `iptables nft ufw firewall-cmd`, `useradd usermod passwd chpasswd`, `ssh scp sftp rsync nc ncat socat telnet ftp`, `wget`, `curl` with `-o/-O/-T/-d/--data/-X POST|PUT|DELETE`.
- **Hard-deny arguments:**
  - shell metacharacters ``; | & $ ` > < ( ) { } \n``;
  - `-exec -delete --write -w -o` when the tool is known to write with them;
  - paths under `~/.ssh` private keys, `/etc/shadow` `/etc/gshadow`, `*/id_*` (without `.pub`), `*.pem` `*.key`, browser profiles, `~/.config/escapish/llm.key`;
  - URLs outside the allowed subnets.
- **PowerShell script gate (Windows):** a novel `powershell`/`pwsh -Command` script (one that is not a byte-for-byte fixed catalog recipe - those are T1 via the jail) is gated at argument level: it must be a single pipeline of exact read cmdlets from an allow-list (`Get-*`/`Test-*`/`Resolve-*` plus the formatters `Select-Object`, `Select-String`, `Measure-Object`, `Where-Object`, `Sort-Object`, `Group-Object`; `ConvertTo-Json` only as the final stage; anything not listed - aliases included - is blocked). Outside quoted strings, `;` and newlines split statements and `|` splits stages, while `{ } ( ) [ ] < > $ @ & ^ %` and the backtick are denied; `''` is a literal quote inside single quotes, and a backtick can never escape a `"` (backticks are denied outright). Parameters that write, reach out, or prompt (`-OutFile`/`-Out-File`, `-Credential`, `-AsJob`, `-JobName`, `-ComputerName`, `-CimSession`, `-SessionOption`, `-Server`, `-Uri`, …) are denied, and every token is checked against the secret-path list. Case is case-insensitive. A script that passes is *vetted*: the shell name is waived for that script only, and it lands on **T3** (novel on Windows - you approve it); anything else is hard-denied.
- **Binary must exist.** argv[0] must resolve to a binary under `/usr/bin /bin /usr/sbin /sbin /usr/local/bin` (Windows: under `%SystemRoot%\System32` or `Program Files`).
- **Tier decision:**
  - passes `jail.validate` → **T1**;
  - otherwise, if it names an IP or hostname, or the tool is in the network list (`nmap ping traceroute dig nslookup host curl openssl s_client arp-scan avahi-browse`) → **T3**;
  - else → **T2**.
- **Size limits:** argv ≤ 16 elements, each ≤ 256 chars.

## 3. Sandbox (`server/escapish/sandbox.py`)
Linux with Docker: T2 probes run as

```
docker run --rm [--pid=host] --network=none --read-only --cap-drop=ALL --cap-add=SYS_CHROOT --cap-add=SETUID --cap-add=SETGID --security-opt no-new-privileges -v /:/host:ro python:3.13-slim chroot --userspec=<uid>:<gid> --groups=<gid> /host <argv>
```

- **What it guarantees:**
  - the host filesystem is read-only;
  - the probe runs as your user (so `/etc/shadow` stays denied);
  - `--pid=host` only for probes whose tool reads process state (`ps`, `pgrep`, `top`, `lsof`, `ss`, `netstat`); every other probe runs in its own pid namespace, where host processes are invisible (the tighter choice, decided from the vetted argv);
  - no network;
  - no Docker access;
  - a fixed set of data dirs is always masked behind read-only tmpfs mounts (Escapish config, `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.config/gcloud`, `~/.kube`, `~/.docker`, `/root`, `/var/lib/docker`, browser profiles, plus `~`, `/tmp`, …) - your config may ADD masks (`[agentic] sandbox_mask`), never remove these.
- **Verified 2026-12-01:** writes failed with "Read-only file system" and the network was unreachable.
- **Limits:** 20 s timeout, 64 KB output cap. The image is configurable; it needs coreutils `chroot` with `--userspec`.
- **No sandbox available** (no Docker, Windows, or the container itself): T2 becomes T3, meaning you approve every run.

## 4. The Referee (`server/escapish/referee.py`): a character
**REF HOUND** is a bloodhound in a striped referee shirt with a whistle and a magnifying glass. It sniffs out what a command really does. It holds no map district; it stands by a **REFEREE BOOTH** building beside the kernel ring.

For every proposal the Referee researches before it rules:
- **local docs:** `man -P cat <tool>` (run through the jail) or `<tool> --help`, read-only;
- **web search:** any SearXNG-style JSON search at `[agentic] search_url` (off by default; the rest of the agentic layer works without it). It reads the top results' titles, snippets and URLs; it does not fetch arbitrary pages in v1;
- **OSV.dev** for CVE ids.

It answers with strict JSON:
`{verdict: approve|reject|ask, read_only: bool, network: bool, what_it_does, risks[], sources[{title,url}], question?: {text, options[]}}`
- It must cite at least one source for `approve`.
- `reject` must say why.
- `ask` must pose a concrete question for you.
- Malformed or unsourced output counts as `ask`.

## 5. Autonomy policy (`[agentic] autonomy`)
- **`referee`** (default since 2026-12-02): T1 is automatic; T2 runs automatically after a Referee approve, and only inside the read-only, network-less sandbox; T3 (network, or no sandbox, e.g. Windows) still needs you.
- **`ask`**: T2 needs Referee approve **and** your approval the first time; your "always" turns it into a learned recipe. T3 always needs your approval.
- **Batch:** `POST /api/proposals/decide-batch {"choice", "ids"}` (admin-gated) decides every question REF HOUND approved that is read-only T0–T2, in one go; the Questions page shows it as APPROVE ALL / ALWAYS ALL. T3 and Referee "ask" rulings are never batched.
- **Fewer repeats:** a learned test that matches an open proposal or the catalog (same read + pattern, or a near-identical title) is not asked again; a probe any crew member ran in the last hour is reused, not re-run.
- **`off`**: no agentic layer; the deterministic crew only.

## 6. Proposals (`server/escapish/proposals.py`)
```jsonc
{
  "id": "prop-0007", "by": "agent-02", "kind": "probe|test|cve_check|hypothesis",
  "title": "Check which nginx modules are compiled in",
  "argv": ["nginx", "-V"],
  "purpose": "nginx is listening on :443; know which modules (and CVEs) apply",
  "test": {...} | null,                 // kind=test: declarative check (§7)
  "cve": "CVE-2026-1234" | null,         // kind=cve_check
  "chest": "chest-0031" | null,          // what it's about
  "status": "prescreen|researching|awaiting_you|approved|running|done|rejected|denied|blocked|expired",
  "prescreen": {"ok": true, "tier": "T2", "reasons": []},
  "referee": {"verdict": "approve", "what_it_does": "...", "risks": [], "sources": [...], "question": null},
  "decision": {"by": "you|referee|policy", "choice": "once|always|deny", "t": 0} | null,
  "result": {"rc": 0, "out_excerpt": "...", "sandboxed": true} | null,
  "outcome": "new building / new chest / test learned / nothing" | null,
  "created": 0, "updated": 0
}
```
Lifecycle: `prescreen` → (blocked) or `researching` → Referee → `approved` | `rejected` | `awaiting_you` → (your choice) → `running` → `done`. Proposals waiting more than 24 h expire.

## 7. Learned tests (`server/escapish/learned.py`): declarative, never code
An approved `test` proposal becomes a **learned check** that runs on every refresh like a built-in one:
```jsonc
{"id": "learned-003", "by": "agent-01", "title": "nginx exposes server version",
 "argv": ["cat", "/etc/nginx/nginx.conf"],          // or "recipe": "<catalog id>"
 "rule": {"type": "regex", "pattern": "^\\s*server_tokens\\s+on", "flags": "m", "when": "match"},  // when: match|no_match
 "severity": "low", "district": "network",
 "explain": "...", "fix": "...", "approved_by": "you|referee", "t": 0}
```
- **Validation:** the regex compiles, is ≤ 300 chars, and has no nested quantifiers (ReDoS guard). Severity comes from the enum. Output is capped before matching.
- **Results:** a match produces a normal chest (key `learned:<id>`, deps `[learned:<id>]`). It gets fixed, verified, accepted and reopened like any other chest.
- **Origin:** learned tests appear in `docs/CATALOG.md` (generated) under "Learned by the crew".

## 8. The explorer brain (`server/escapish/explorer.py`)
When the brain is on, each character interleaves **brain steps** with its deterministic tasks (budget: `brain_steps_per_hour`, default 12).
- **Prompt:**
  - its persona and role;
  - a compact summary of its district: facts, open chests, recent outputs as untrusted data;
  - its **notebook** (lessons, open leads);
  - the tool list.
- **Reply:** exactly one JSON action:
  - `{"action": "probe", "argv": [...], "purpose": "..."}`: T1 runs now; T2/T3 becomes a proposal.
  - `{"action": "finding", "prop": "prop-0042", "quote": "...", "title": "...", "severity": "...", "explain": "...", "fix": "..."}`: **report what you saw.** The quote must appear verbatim (whitespace-normalised) in that character's own recent output of `prop`; it becomes a chest immediately (key `find:<n>`, scored as a novel vector). Quotes containing a secret are refused; `critical` is capped at `high`.
  - `{"action": "propose_test", "test": {...}, "purpose": "..."}`
  - `{"action": "cve_check", "chest": "...", "cve": "...", "plan": "...", "argv": [...]}`: validate whether a CVE actually applies (config enabled? feature compiled in? service exposed?). The result writes an **exposure verdict** onto the chest: `{"exposure": "likely|mitigated|not_applicable|unknown", "why": "...", "sources": [...]}`.
  - `{"action": "hypothesis", "title": "...", "evidence_refs": [...], "severity": "...", "explain": "...", "fix": "..."}`: becomes a **hypothesis chest** marked unconfirmed until a test or probe confirms it.
  - `{"action": "note", "text": "..."}`: added to the notebook (lessons learned; shown in the agent drawer).
  - `{"action": "rest"}`
- **Novel vectors:** the prompt asks the character to look for things the catalog doesn't cover yet: configs of the services found, unusual binaries, exposed admin panels, secrets in readable files, risky defaults. It ranks ideas by expected value against risk.
- **Validation:** replies that aren't valid JSON or name an unknown action are dropped, and the deterministic task runs instead.

## 9. Gamification
- **Crew XP** (shown in the rail and the agent drawer), awarded for:
  - +1 per new building;
  - +3 per new chest;
  - +10 per confirmed hypothesis;
  - +15 per learned test;
  - +20 per CVE exposure verdict backed by evidence;
  - +25 per **novel vector**: the first chest of a kind the built-in catalog doesn't have.
  - +30 per **sealed breach**: an admin reverify confirms the finding is gone for good (awarded to the finder).
- **Levels:** level = floor(sqrt(XP / 10)).
- **The Referee earns XP** per sourced ruling.
- **Events:**
  - `proposal`: new, researching, ruling, needs you, ran;
  - `learned`: NEW TEST LEARNED;
  - `levelup`;
  - `novel`: NOVEL VECTOR.
- **Your score panel:**
  - chests secured;
  - questions answered;
  - learned tests in the catalog;
  - CVE exposures resolved.

## 10. Contract additions (snapshot / API)
- `POST /api/chests/<id>/reverify` (**admin**, CSRF-guarded, per-chest rate limited): re-runs ONLY the probes that raised the chest, T1-only through the existing run paths (no new execution path, no prescreen bypass, no shell; the game is never written to). Response: `{"outcome": "sealed"|"still_open", "why": ...}` or a structured error.
- `growth["wall"]["seals"]` - the **Wall of Sealed**, one record per permanently sealed chest: `{chest, title, sev, district, t, by, sealed_at, building}` (written by `city_growth.seal_mark`). Each seal also raises a permanent `kind: "seal"` structure in its district (z=3 for critical/high, z=1 otherwise). The client's WALL OF SEALED menu page lists them.
- `snapshot.proposals`: the last 50 proposals, newest first, as in §6.
- `snapshot.questions`: proposals in `awaiting_you`, each `{id, by, title, argv, tier, referee: {...}, options: ["once", "always", "deny"], lifted: [...]}`. `lifted` (H31) lists the prescreen reasons the pre-blocks would have dropped; empty while `agentic.preblocks` is ON.
- `snapshot.learned`: the list of learned tests.
- `snapshot.agentic`: `{on, autonomy, preblocks, sandbox: {ok, kind, error}, search: {ok, url}}`. `preblocks` (H31) is the admin-only safety pre-blocks switch state, `true` by default.
- `agents[].xp`, `agents[].level`, `agents[].notebook` (last 10 notes).
- `chests[].exposure` (optional, §8). `chests[].hypothesis: true` for unconfirmed agent hypotheses.
- A `referee` agent entry: role `referee`, persona `ref_hound`.
- `POST /api/proposals/<id>/decide {"choice": "once|always|deny", "note": str?}` returns `{ok, proposal}`.
- Events `proposal`, `learned`, `levelup` and `novel` carry `ref` = the proposal, test or chest id.
