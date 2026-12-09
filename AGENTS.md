# Notes for AI agents (and humans) working on Escapish

Read [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md) first. It explains the code and the safety rules. This file adds the house rules.

## Branch names are future crew members

Every branch is named after a character who could join the crew in a later release. Make one up: short, a bit silly, tied to what the work does. Write it in lowercase with hyphens.

| Work | Branch |
|---|---|
| Docs tone: say what it does, skip the reassurance; AI and SearXNG are requirements | `sass-squatch` |
| Automatic releases (Windows zip + Linux build on every merge) | `tag-toad` |
| CVE triage (KEV, EPSS, distro status, npm/Go/Cargo) | `zigbee-zombee` |

- Don't reuse a name from the current crew: Noodle, CVE Gremlin, Daemon Familiar, Env Var Hoarder, Cron Cuckoo, TLS Tortoise, Patch Owl, Log Moth, Ref Hound, Zombie Process.
- Don't reuse a branch name that already exists. Add yours to the table above in the same pull request.
- Each branch becomes one pull request into `main`.

## Releases happen by themselves

Every merge into `main` that changes the game builds and publishes a release (`.github/workflows/release.yml`): tests, the Windows zip, the Linux build, the next version tag, and a release page with notes made from the merged pull requests. Changes to docs alone do not make a release. `VERSION` holds `MAJOR.MINOR`; the patch number counts up by itself. Edit `VERSION` to start a new series. Never upload builds by hand.

## Hard rules

- **No personal data, ever.** No real hostnames, usernames, home paths, LAN or public addresses, MAC addresses, world files, logs or screenshots from a real machine. Use the fixtures, or the documentation address ranges `192.0.2.0/24`, `198.51.100.0/24` and `203.0.113.0/24`.
- **No secrets.** Never commit keys, tokens, `settings.json`, `admin.token` or `llm.key`.
- **Read-only stays read-only.** Probes never change the system, never log in anywhere, and never send payloads. Anything new that runs a command goes through the jail and the prescreen. See [docs/SECURITY.md](docs/SECURITY.md).
- **Tests never touch the network.** No real LLM, no real LAN host, no internet. Mock them.
- **Add files by name.** Never `git add -A`. Never commit `container/bin`, `container/web_templates` or `game/dist`.

## Before you open a pull request

1. `./escapish test` passes: server and client, 0 failures.
2. Tests use the real data shapes. For example, the snapshot sends `hosts` and `districts` as lists.
3. If the client changed, `./escapish build web`, open it in a real browser, click every path you touched, and read the browser console. Headless tests draw nothing, so they miss rendering bugs.
4. Web and Windows stay at feature parity.
5. The pull request says what changed, how you tested it, and anything you could not test.
