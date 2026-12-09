# Escapish reference

An idle discovery game about **your own machine**. A crew of pixel companions explores the real system the game runs on, plus your LAN. Every real thing they find builds part of a glowing blueprint city. Every real problem drops a **loot chest**: a security finding with evidence, a plain-language explanation and a fix. Open chests, fix things, watch the city go from red to secure. There is no clock and no win state, because your system keeps changing. Design: `../GAME_DESIGN_SPEC.md`. New here? Start with the [README](../README.md).

Everything is **read-only**. Probes run from a fixed allowlist (no shell). Network discovery is plain TCP connects inside your own subnets, and nothing on your system is changed.

## What you get
- **A living map** of your machine and your LAN, built only from real discoveries. Findings become **loot chests** you triage: open, fix (then the crew re-verifies), or accept with a written reason.
- **A crew of 9** (plus REF HOUND) with real recipes: OS, packages, services, cron, Docker, SSH, logs, zombies, TLS certs on neighbors, CVE exposure via OSV.dev.
- **An agentic layer** (optional): the crew proposes its own probes. Every proposal passes a deterministic prescreen, a Referee that researches and can only tighten, and (by default) your approval. Approved probes become **learned tests** that re-run on a schedule; each test expires after 30 days and asks for re-approval.
- **A living Rulebook**: the crew's own review of its findings, with severities you can override by exact container name or image digest.
- **Multiplayer** (optional): pair a second game with a 6-digit code; both maps merge into allied cities, with encrypted traffic and read-only ally chests.
- **A settings menu** that edits the server live (LLM endpoint, crew pace and roles, subnets, autonomy), protected by an admin token.
- **`--self-check`**: a preflight that runs every probe once through the jail plus the environment checks, prints a redacted table, writes `selfcheck.json`.
- **Linux and Windows**: browser, native, Docker, and a self-contained Windows zip (client + embedded Python server + PowerShell catalog).

## Requirements (fresh clone)
- **Python 3.11+**: the server itself needs nothing else (stdlib only; nothing to pip-install).
- **Godot 4.7.2**: `./escapish serve` builds the web client, so serving needs Godot too - without it `serve` dies with "no Godot 4.7.2 binary". One command gets it: `./escapish fetch-godot` (downloads the two pinned files, verifies sha256, extracts with Python - no `unzip` needed). Or point `GODOT=` at your own Godot 4.7.2 binary. On minimal systems the binary may print `libfontconfig.so.1 missing` - harmless for headless use (tests, exports).
- **Optional, all cleanly OFF without them:**
  - Docker, for `./escapish docker` sandbox mode.
  - An OpenAI-compatible LLM endpoint: the optional brain (off by default; see [LLM brain](#llm-brain-optional)).
  - A web-search endpoint: off by default; set `search_url` in the Settings menu or `server/escapish.toml`.
  - A second machine, for multiplayer pairing.
- **Commands:** `./escapish fetch-godot` (toolchain), `./escapish test` (server + client suites), `./escapish serve` (play), `./escapish build windows` / `build linux` / `build web` (client bundles).

## Run it

| How | Command | What the crew maps |
|---|---|---|
| Browser, this machine | `./escapish serve` then open https://127.0.0.1:8099 | this Linux host + LAN |
| Browser, from another PC | `./escapish serve --lan` then open https://\<lan-ip\>:8099 | this Linux host + LAN |
| Docker (sandbox) | `./escapish docker` | the container |
| Docker (host view) | `./escapish docker --host-view` | host processes, sockets and LAN |
| Native Linux app | `./escapish build linux` then `game/dist/linux/escapish.x86_64` | this host (bundled server) |
| Windows app | `./escapish build windows` then unzip `game/dist/escapish-windows.zip` and run `escapish.exe` | that Windows PC + its LAN |
| Native app as a viewer | `escapish(.exe) --server=https://<server-ip>:8099` | whatever that server maps |

HTTPS uses a self-signed certificate (`~/.local/share/escapish/certs`). Accept the browser warning once, or import `escapish.crt` as trusted.

Playing needs **no login**. Bind only to networks you trust: the default is localhost, and `--lan` binds your LAN IP only.

**Settings (admin).** The in-game Settings menu edits the server's config live. From this machine (localhost) you are admin automatically. From another PC, open the **admin URL** the server prints when the token is first created (or on demand: `escapish-server --show-admin-link`):
```
admin URL (settings; keep private, loopback is admin anyway): https://<host>:8099/#admin=<token>
```
The client remembers the token. Lost it? `cat ~/.config/escapish/admin.token`; delete that file and restart to rotate it. Your changes are saved in `~/.config/escapish/settings.json` (on top of `server/escapish.toml` and `--config`; CLI flags still win). Details: `docs/SECURITY.md`, `docs/WORLD_CONTRACT.md` (Settings).

**Self-check (preflight).** Before first launch on a machine, especially a fresh Windows PC: `python3 server/world_server.py --self-check` (Linux) or `escapish-server.cmd --self-check` (Windows bundle). It runs every probe recipe once through the jail plus the environment checks (config dir and its restrictions, Docker sandbox, search endpoint, LLM endpoint and key presence, peer port), prints a redacted table and writes `<config dir>/selfcheck.json`. Exit 0 = all critical items pass, 1 = a critical item failed (the table says which), 2 = the report could not be written. The LLM key and admin token are scrubbed from the table and the JSON. It does not start the game.

## LLM brain (optional)
The characters speak in their own voices, and you can **ASK** them about any chest, through any OpenAI-compatible endpoint (Ollama, vLLM, OpenAI, Anthropic's compat API…). Configure it in the Settings menu (LLM BRAIN, with a Test button) or in `server/escapish.toml` under `[llm]`. The key comes from an env var (`api_key_env`) or a key file (default `~/.config/escapish/llm.key`, chmod 600). Without a key everything still works; only the voices and ASK are off. Note what leaves the machine: your questions and redacted probe output go to the LLM endpoint; if you enable web search, tool names and queries go to that search endpoint. The settings UI says so next to the LLM URL.

## Layout
- `server/`: the world server (Python 3.11+, stdlib only)
  - `world_server.py` serves HTTP and runs the agents, saving to `~/.local/share/escapish/world.json`.
  - `escapish/`:
    - jail: the probe allowlist
    - recipes: Linux; `recipes_ext` and `recipes_win` add the specialists and Windows
    - checks: findings
    - research: OSV.dev CVEs
    - netscan, tlsprobe, layout, world
    - agents: crew and recruitment
    - llm: the brain
  - `escapish.toml` holds the config. `tests/` holds the server unit tests.
- `game/`: the Godot 4.7.2 client, which renders the blueprint and hosts the triage UI.
- `docs/`:
  - `WORLD_CONTRACT.md`: the client/server JSON contract
  - `CATALOG.md`: every probe and finding, generated from the code
  - `SECURITY.md`: what the game may and may not do
  - `world_fixture.json`: a sample world
  - `visual_target.webp`: the art target
- `escapish` is the launcher. `Dockerfile` and `docker-entrypoint.sh` build the container image.

## Tests
`./escapish test` runs the server unit tests (`python3 -m unittest discover -s server/tests`) and the Godot headless tests (0 failures expected).

## Toolchain
Godot 4.7.2 editor + export templates live in `container/` (git-ignored, re-downloadable). Pinned versions:

| What | Where | sha256 |
|---|---|---|
| Godot 4.7.2 editor (Linux x86_64 zip) | `https://github.com/godotengine/godot/releases/download/4.7.2-stable/Godot_v4.7.2-stable_linux.x86_64.zip` | `cadd3204e728a35d3f13adb7fd0d7902636b79f6b95c40c265eb73b6c35329e4` |
| Web export templates | `https://github.com/godotengine/godot/releases/download/4.7.2-stable/Godot_v4.7.2-stable_export_templates.tpz` (`templates/*` inside) | `f298490b8d44d934be425a5a65a51bf15f422428b229a06a6e11d9ffea248011` |

`./escapish fetch-godot` does all of it in one command: downloads both pinned files, verifies sha256, extracts with Python's zipfile (no `unzip` needed) - the editor to `container/bin/Godot_v4.7.2-stable_linux.x86_64` (chmod +x), the `.tpz`'s `templates/*` files flat into `container/web_templates/`. On a minimal system the Godot binary may print `libfontconfig.so.1 missing`; that is harmless for headless use. Manually: extract the editor to `container/bin/Godot_v4.7.2-stable_linux.x86_64` and the web templates to `container/web_templates/` (or point `GODOT=` at your own binary and `./escapish` will find it). The Windows bundle downloads embedded Python 3.13 pinned in the launcher itself.
