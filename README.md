# Escapish

Escapish is an idle game about **your own computer and your own network**.

A crew of small pixel characters looks at the real machine the game runs on. They also look at your local network. Each real thing they find becomes part of a glowing city map. Each real problem becomes a **loot chest**. A chest holds a security finding, the proof, a plain explanation, and a fix.

You open chests and fix problems. The crew checks your fix. The city slowly turns from red to green.

## Requirements

**Needed:**

| What | Why | Check |
|---|---|---|
| Linux, Windows, or Docker | Where the game and its crew run | |
| Python 3.11 or newer | The world server. Standard library only, nothing to `pip install`. (The Windows app bundles its own Python.) | `python3 --version` |
| Git | To download the code | `git --version` |
| Godot 4.7.2 | Builds the game screen. `./escapish fetch-godot` downloads the right version for you. | |
| A web browser | To play (or the Windows/Linux app) | |

**Optional (the game plays without them):**

| What | What it adds | Example |
|---|---|---|
| **Local AI endpoint**: any OpenAI-compatible chat API (Ollama, vLLM, llama.cpp server, LM Studio) | The crew talks, you can **ASK** them about a chest, and they invent new checks for you to approve. Without it, the crew still maps your system and finds chests. | `http://localhost:11434/v1` (Ollama) or `http://localhost:8000/v1` (vLLM) |
| **SearXNG endpoint**: a SearXNG instance with the JSON format turned on | The Referee looks up commands on the web before it rules on a new check. Without it, the Referee rules from what it already knows. | `http://localhost:8888` |
| Docker | Lets riskier read-only checks run in a locked-down sandbox, and lets you run the whole game in a container. | |
| A second computer running Escapish | Pairing: two games become allied cities. | |

SearXNG has the JSON format turned off by default. Turn it on in its `settings.yml`:

```yaml
search:
  formats:
    - html
    - json
```

Set both endpoints in the game under **MENU > SETTINGS** (LLM BRAIN and REFEREE), or during first-run setup.

## Quick start

```sh
git clone https://github.com/meatposes/escapish.git
cd escapish
./escapish fetch-godot     # gets Godot 4.7.2 (once)
./escapish serve           # builds the game screen and starts the server
```

Open **https://127.0.0.1:8099**, accept the self-signed certificate warning once, and follow the short setup. The crew starts exploring right away.

Want to play from another computer? Use `./escapish serve --lan` and open `https://<this-computer's-ip>:8099` there. Full steps are below.

![The city map: districts for the filesystem, kernel, network, services and containers, with the crew at work and open chests listed on the right](docs/images/map.png)

![An open chest: a critical finding with its evidence, what it means, and how to fix it](docs/images/chest.png)

*Screenshots from the built-in demo world. Every name and address in them is made up.*

**Escapish only looks. It does not change your system.** All checks are read-only. The crew does not log in to other machines or send attacks. Network checks are simple connections inside the address ranges you choose.

**Before you run it, read the [disclaimer](DISCLAIMER.md):** what it does, what leaves your computer, and why you should only scan what you own.

This page tells you how to start, set up and run the game. For full details, see [docs/REFERENCE.md](docs/REFERENCE.md).

---

## 1. Choose how to play

| You have | Do this |
|---|---|
| A Linux computer | Run the game in your browser: follow steps 2 to 4. |
| A Windows computer | Use the Windows app: see [Windows](#windows). |
| Docker | Run it in a container: see [Docker](#docker). |

You can also run the game on one computer and look at it from another computer's browser. See [Play from another computer](#play-from-another-computer).

---

## 2. Get what you need (Linux)

You need:

- **Python 3.11 or newer.** Check with `python3 --version`. You do not need to install any Python packages.
- **Git**, to download the code.
- **Godot 4.7.2.** This builds the game screen. One command gets it for you (see below).

Download the code and get Godot:

```sh
git clone https://github.com/meatposes/escapish.git
cd escapish
./escapish fetch-godot
```

`fetch-godot` downloads Godot, checks the files are correct, and puts them in `container/`. It may print `libfontconfig.so.1 missing`. That is fine. You can ignore it.

Already have Godot 4.7.2? Tell Escapish where it is instead:

```sh
export GODOT=/path/to/Godot_v4.7.2-stable_linux.x86_64
```

---

## 3. Start the game

```sh
./escapish serve
```

The first start takes a little longer, because it builds the game screen.

Open this address in your browser:

**https://127.0.0.1:8099**

Your browser will show a security warning. This is normal. Escapish makes its own certificate on your machine, and your browser does not know it yet. Choose "Advanced" and then "Continue" (the words change by browser). You only do this once.

To stop the game, press `Ctrl+C` in the terminal. Your world is saved. When you start again, the crew continues where they stopped.

---

## 4. Set it up (first-run setup)

The first time you open the game, a short setup appears. You can change every choice later in **MENU > SETTINGS**.

1. **NAME YOUR WORLD.** Pick a name. Other players you pair with will see it.
2. **LLM BRAIN** (optional). An AI model gives the crew their voices. It lets you **ASK** them questions about a chest. It also lets the crew invent new checks. Enter the address of any OpenAI-compatible service, the model name, and a key if the service needs one. Press **Test** to check it works. **No AI model? That is fine.** Leave this off. The crew still maps your system and finds chests.
3. **WHAT TO EXPLORE.** These are the address ranges the crew may look at. Leave it empty to use the private networks this computer is on. This is the safe choice for most people.
4. **AUTONOMY.** This controls who approves new checks the crew invents.
   - **Ask me**: every new idea comes to you first.
   - **Referee**: a Referee character can approve safe, read-only checks by itself. It can only make a check stricter, never looser.
5. **ALL SET.** The crew starts exploring.

You can press **SKIP SETUP** to use the defaults.

### Common LLM settings

| Service | Address | Example model |
|---|---|---|
| Ollama (on your machine) | `http://localhost:11434/v1` | `qwen3:8b` |
| OpenAI | `https://api.openai.com/v1` | `gpt-5-mini` |
| Anthropic | `https://api.anthropic.com/v1` | `claude-haiku-5-5` |

**What leaves your computer:** when the AI model is on, your questions and the check results (with secrets removed) go to that AI service. If you use a service on your own machine, like Ollama, nothing leaves your computer.

### Public addresses: a warning

Most people should only scan private address ranges. Examples are `192.168.x.x`, `10.x.x.x` and `172.16.x.x` to `172.31.x.x`.

If you add a range that includes **public internet addresses**, Escapish warns you and asks you to confirm. Some people own public addresses and want to check them. That is allowed. **Only scan addresses you own or have permission to test.** While a public range is on, the game shows **PUBLIC SCAN ON** at the top of the screen.

---

## 5. Play

- **The map** shows your machine as a city. Each part of your system is a district. Other machines on your network appear as blocks around it. Drag to move. Use the mouse wheel to zoom. Press `F` to see everything.
- **Chests** are problems the crew found. Open one to read what is wrong, why it matters, and how to fix it. After you fix it, press **I FIXED IT**. The crew checks again. If a problem is OK for you, press **ACCEPT RISK** and write a short reason.
- **The crew** walks the map. Click a character to see what it is doing and what it has learned.
- **Addresses.** Every machine the crew finds gets its own card: its names, open ports, services, certificates and the problems found on it. Open the **ADDRESSES** tab, or click a block on the map.
- **Questions.** When the crew wants to try a new check, it may ask you first. Open the **QUESTIONS** tab, then press **APPROVE** or **DENY**.

The game has no timer and no end. Your system keeps changing, so there is always more to find.

---

## Play from another computer

On the computer that runs the game:

```sh
./escapish serve --lan
```

In the Windows or Linux app, you can do this from the game menu instead: **OPEN THIS GAME TO OTHER PCS**.

Then, on the other computer, open **https://\<game-computer-ip\>:8099** (for example `https://192.168.1.20:8099`).

Anyone on your network can now see the game. **Settings need an admin password (token).** On the game computer you are admin automatically. To be admin from another computer, get the admin link:

```sh
./escapish serve --lan --show-admin-link
```

Open that link once on the other computer. The game remembers it. Keep the link private.

---

## Windows

1. Build the Windows app on a Linux computer: `./escapish build windows`. This makes `game/dist/escapish-windows.zip`.
2. Copy the zip to the Windows computer and unzip it.
3. Double-click **escapish.exe**.

The app starts its own server. The crew maps that Windows computer and its network. Python is included. You do not need to install anything.

Some checks (for example the Security log and BitLocker) need the app to run as Administrator. Without it, they are skipped.

Before the first start, you can run a test. Open a command prompt in the folder and run:

```
escapish-server.cmd --self-check
```

It runs each check once and prints a table of what works. More help is in `README.txt` inside the zip.

To view a game that runs on another computer instead:

```
escapish.exe --server=https://<server-ip>:8099
```

---

## Docker

```sh
./escapish docker               # the crew maps the inside of the container
./escapish docker --host-view   # the crew maps the host computer and your network
```

Then open https://127.0.0.1:8099.

---

## Play with a friend (pairing)

Two Escapish games on the same network can pair:

1. Open the **GAMES** tab. Other games on your network appear there.
2. Press **PAIR** next to the other game.
3. Both screens now show a 6-digit code. Check that the codes are the same. If they are different, press **REJECT**.

Both maps join into allied cities. When both games see the same machine, it becomes one shared block with one card. Traffic between the games is encrypted. You can see your ally's chests, but you cannot change them.

If the other game is on a different network, add its address in **SETTINGS > MULTIPLAYER > Seeds** (for example `192.168.5.20:8098`).

---

## Where things are saved

| What | Linux | Windows |
|---|---|---|
| Your world | `~/.local/share/escapish/world.json` | `%USERPROFILE%\.local\share\escapish\world.json` |
| Your settings | `~/.config/escapish/settings.json` | `%USERPROFILE%\.config\escapish\settings.json` |
| Admin token | `~/.config/escapish/admin.token` | `%USERPROFILE%\.config\escapish\admin.token` |
| AI key | `~/.config/escapish/llm.key` | `%USERPROFILE%\.config\escapish\llm.key` |

Keep the admin token and the AI key private. Delete `admin.token` and restart to make a new one.

---

## Something is wrong?

- **Run the self-check:** `python3 server/world_server.py --self-check`. It tests every check and your setup, then prints a table. It does not start the game.
- **"no Godot 4.7.2 binary":** run `./escapish fetch-godot`, or set `GODOT=`.
- **The browser cannot connect from another computer:** start with `--lan`, and check your firewall allows port 8099.
- **The crew does not talk and ASK does not work:** the AI model is off or cannot be reached. Open **SETTINGS > LLM BRAIN** and press **Test**.
- **Run the tests:** `./escapish test`.

---

## Learn more

- [DISCLAIMER.md](DISCLAIMER.md): what the game does and does not do, and who is responsible for what.
- [docs/REFERENCE.md](docs/REFERENCE.md): every command, option and file.
- [docs/SECURITY.md](docs/SECURITY.md): what the game may and may not do.
- [docs/CATALOG.md](docs/CATALOG.md): every check the crew runs.
- [GAME_DESIGN_SPEC.md](GAME_DESIGN_SPEC.md): how the game is designed.
- [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md): how the code works, and how to change it.
- [AGENTS.md](AGENTS.md): house rules for contributors, human or AI.

---

## Licence

Escapish is free and open source under the [Apache License 2.0](LICENSE).

---

## Credits

Made with Hermes, Claude, Qwen, and an abundance of spite and sarcasm.
