# Escapish — Game Design Spec v1.0 ("Blueprint")
*(2026-11-30. Supersedes the v0.9 design.)*

## 1. Pitch
An idle discovery game about **your own machine**. A small crew of AI agents explores the real system the game runs on (OS, kernel, filesystem, network, services, containers, users) and the LAN around it. Every real thing they find **builds** part of a glowing blueprint city. Every real problem they find drops a **loot chest**: a security finding with evidence, a plain-language explanation and a fix. You open the chests, fix things, and watch the city turn from red to secure. There's no clock, no turn limit and no win state. The system keeps changing, so the agents keep finding things.

## 2. Pillars
1. **Real or nothing.** Everything on the map, and every chest, comes from real read-only observation of the host or LAN. No fake targets, no authored discoveries, no simulated progress.
2. **The map is created, not revealed.** There's no fog over a pre-made board. A district plate exists because its agent started mapping it, and a building exists because a fact proved it.
3. **Loot is information.** The "shitty loot chests" of idle games, but every chest is meaningful: a config risk, an exposed service, a CVE you can patch, or good news.
4. **The human's job is to harden.** The human triages chests and fixes the system. The agents verify. Progress means a more secure machine, not a bigger number.
5. **Readable by non-experts.** Every chest explains *what it means* and *how to fix it* in plain words.

## 3. Roles
| Who | Does |
|---|---|
| **Agents** (9, persona'd) | Walk the blueprint, run jailed read-only probes, parse results into facts, research CVEs, discover neighbors, re-verify fixes |
| **Human** | Watches, opens chests, fixes things on the real system, marks them fixed or accepts the risk with a written justification |
| **World server** | Owns all state, runs agents 24/7, persists. Progress continues while the game window is closed |
| **Godot client** | Renders the blueprint and hosts the triage UI. Never computes game state |

The agents ARE the companion cast (art drafts: `game/assets/style_packs/midnight-city/companion_grid.png`):
| Character | Role | Why it fits |
|---|---|---|
| **CVE Gremlin** (bat-imp, chest badge) | fs: filesystem + CVE research | gets perkier with every fresh vulnerability |
| **Noodle** (ghost-noodle, data-cable tail) | net: network + neighbors | its cable tail crawls the wires to other hosts |
| **Daemon Familiar** (violet hooded daemon) | os: kernel + users | a background entity that lives with the daemons |
| **Env Var Hoarder** (mouse in a satchel of KEY=VALUE scrolls) | svc: services + containers | containers are where env vars pile up |
| **TLS Tortoise** (padlock shell, walks slow) | tls: handshakes exposed ports, reads certs | joins when a port faces the network |
| **Cron Cuckoo** (bird in a cuckoo clock) | sched: crontabs, cron dirs, timers / Windows tasks + startup | joins once services are mapped |
| **Patch Owl** (eye-patch owl) | patch: auto-updates, last update/upgrade / Windows hotfix age | joins once packages are inventoried |
| **Log Moth** (moth drawn to log-light) | logs: auth/kern logs / Windows Security log | joins if your account can read logs |
| **Zombie Process** (CRT with a Z, skull) | reaper: re-verifies every "I fixed it", plus hygiene (zombies, failed units, dead containers) | rises the first time you mark a fix |

Recruitment is the idle-game progression, and every trigger is real system state.

Characters render as crisp pixel sprites, each with a signature color kept out of the map's semantic palette (cyan/amber/red), so they always pop.

## 4. The loop
1. An agent picks a task. Priority order: the human's verify requests, then never-run probes, then role extras (CVE research, neighbor discovery), then refreshes that are due.
2. It walks to where the task applies, probes, thinks, and reports. Its facts become buildings (placed append-only) and its findings become chests.
3. **Endless by reality:** probes refresh on schedules (10 min to 6 h). Drift (a new port, a new container, a package update, a newly published CVE) produces new buildings and chests, or resolves old ones.
4. **Away digest:** when you come back after more than 5 minutes, you get "while you were away: N facts, N chests, N buildings, N hosts".

## 5. The blueprint (map)
- **Self host districts**: KERNEL & OS SERVICES (ring hub at the origin), NETWORK, FILESYSTEM, SERVICES, CONTAINER CLUSTER, USERS & ACCESS. Each is an iso plate that grows a row when full.
- **Neighbor hosts**: each discovered LAN machine becomes a new city block far out, linked to NETWORK by a wire. Its buildings are its open ports.
- **Building states**: ghost (gone or not yet proven), built, warn (open low/medium chest), threat (open high/critical), secure (all its chests verified or accepted).
- **Links**: conduits from the kernel hub to each district, wires to neighbors, red threat lines from critical findings to the kernel core ("this leads to root").
- Visual target: `docs/visual_target.webp` (dark-navy blueprint, cyan line-art, amber `?` unknowns, red threats, astronaut agents with view cones, right rail with per-agent mapping bars + minimap).

## 6. Chests (loot)
Severity grades rarity: **info** (good news or context), **low**, **medium**, **high**, **critical**.
Lifecycle: `new`, then `opened` when you look, then one of:
- **I FIXED IT** sets `fix_pending`. The owning agent re-runs the probes the finding depends on. Gone means `verified`; still there means back to `opened`, with a "still there" note.
- **ACCEPT RISK** requires a written justification and sets `accepted` (the building counts as secure).
- A problem that disappears on its own becomes `verified`. One that comes back after verified becomes `reopened`.

Shipped checks:
- **Network**: exposed databases and risky services, many services on 0.0.0.0, no host firewall, SSH password/root login.
- **Kernel**: ASLR, kptr, ptrace, unprivileged BPF, ip_forward, reboot pending, long uptime, out-of-tree modules, memory pressure.
- **Users**: extra UID 0, empty passwords, docker/lxd/disk group, sudo list.
- **Files**: shadow/passwd perms, world-writable /etc, full disks, plaintext credential stores, readable home, loose SSH keys.
- **Containers**: world-accessible docker.sock, sock mounts, privileged, host `/` mounts, host network, dangerous capabilities.
- **CVEs**: OSV.dev per installed source package. The running kernel is matched exactly. Patchable advisories are graded by distro priority; unfixed ones are capped at medium, and low-priority unfixed ones are folded into one info chest.
- **Neighbors**: risky open ports, SSH banners.

## 7. Safety contract
- **Probe jail** (`server/escapish/jail.py`): an allowlist of read-only commands with no shell. `cat` is path-jailed (/etc /proc /sys /run $HOME). Tools that *can* mutate (docker, systemctl, ip, dpkg-query) only run in exact read-only argv forms. 5 s timeout, output capped.
- **Network jail** (`server/escapish/netscan.py`): passive discovery from local tables. Light active discovery uses plain TCP connects only (no payloads, no logins), only inside allowed subnets. The default is the private, physical LANs the host is on. Sweeps never cover anything bigger than a /22. Configure in `server/escapish.toml`.
- **API**: binds 127.0.0.1 by default (no auth). HTTPS via `--tls-cert/--tls-key` for remote browsers.
- CVE lookups go only to the pinned OSV endpoint. Offline is an explicit state, never a faked result.

## 8. Architecture
- `server/world_server.py`: HTTP (static client + `/api/*` + legacy `/decide` `/research`), agents, autosave to `~/.local/share/escapish/world.json`.
- `server/escapish/`: `jail`, `recipes` (probe catalog + pure parsers), `checks` (findings), `research` (OSV), `netscan`, `layout` (append-only placement), `world` (state, reconcile, snapshot), `agents`.
- `docs/WORLD_CONTRACT.md`: the client/server JSON contract. `docs/world_fixture.json` is a rich sample for client work.
- `game/`: Godot 4.7.2 client (renderer + triage UI).
- Tests: `python3 -m unittest discover -s server/tests` (server) and the Godot headless tests in `game/tests/`.

## 9. Roadmap
- **LLM brain**: agents choose among candidate tasks and narrate findings in persona voice through `/decide` (the plumbing exists; it's optional, and the stub policy plays without a key).
- **Configurable subnets in-game**, plus an extra-subnets list (WAN/VPN segments directly connected).
- **Deeper neighbor mapping**: HTTP title/server banners, TLS cert names, service fingerprint, then CVE lookups for neighbor software.
- More checks: unattended-upgrades state, SUID inventory, cron, journald auth failures (needs adm group), TLS cert expiry, etc.
- Achievements / collection log for chests (idle-game meta) without fake rewards.
