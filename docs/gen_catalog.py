"""Generate docs/CATALOG.md from the code: every probe the crew can run (Linux
and Windows) and every finding the checks can raise. Keeps the docs honest.
Run: python3 docs/gen_catalog.py"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "server"))
# recipes_ext is folded into recipes.LINUX_RECIPES (recipes.py appends it), so the
# table below already covers it; importing it here makes the dependency explicit and
# lets server/tests/test_h29_catalog.py assert the generator covers every recipe module.
from escapish import agents, checks, recipes, recipes_ext, recipes_win  # noqa: E402,F401

CREW = {a["role"]: a for a in agents.AGENTS}


def argv_text(r):
    if callable(r["argv"]):
        return "_(computed from earlier findings)_"
    out = []
    for a in r["argv"]:
        if a[0] == "powershell":
            name = next((k for k, v in recipes_win.SCRIPTS.items() if v == a[-1]), "?")
            out.append("PowerShell `%s`" % name)
        else:
            out.append("`%s`" % " ".join(a).replace("|", "\\|"))
    return "<br>".join(out[:4]) + (" (+%d more)" % (len(out) - 4) if len(out) > 4 else "")


def recipe_table(rs):
    rows = ["| Probe | Character | District | Runs | Refresh | Why |", "|---|---|---|---|---|---|"]
    for r in rs:
        c = CREW.get(r["role"], {"name": r["role"]})
        every = r["every"]
        ev = "%dh" % (every // 3600) if every >= 3600 else "%dm" % (every // 60)
        rows.append("| `%s` | %s | %s | %s | %s | %s |" % (r["id"], agents.display_name(c["name"]), r["district"],
                                                          argv_text(r), ev, r["why"].replace("|", "/")))
    return "\n".join(rows)


def findings():
    """Scan checks.py for F("key", "severity", "title" ...) calls."""
    src = open(checks.__file__).read()
    out = []
    for fn in re.split(r"\ndef ", src)[1:]:
        name = fn.split("(", 1)[0]
        if not name.startswith("check_"):
            continue
        for m in re.finditer(r'F\(\s*([^,]+),\s*("(?:info|low|medium|high|critical)"|[a-z_]+)\s*,\s*("[^"]*"|\([^)]*\)|[^,]+)',
                             fn):
            key = m.group(1).strip().strip('"').split(":")[0].split('" +')[0].strip('"')
            sev = m.group(2).strip('"')
            raw = m.group(3).strip()
            if raw.startswith('"'):
                title = re.sub(r"%[sd]|%\.\d+f", "…", raw.strip('"').replace("%%", "%"))
                title = title.replace("…%", "…%")
            else:
                title = "_(built from the finding)_"
            out.append((name[6:], key.strip('" '), sev if sev in checks.SEV_ORDER else "varies", title))
    return out


def world_path():
    """--world FILE, else $ESCAPISH_WORLD, else the default world file."""
    if "--world" in sys.argv:
        return sys.argv[sys.argv.index("--world") + 1]
    return os.environ.get("ESCAPISH_WORLD") or os.path.expanduser("~/.local/share/escapish/world.json")


def learned_section():
    """Learned by the crew: approved learned tests from a world file (AGENTIC §7). Tests only, never evidence."""
    import json
    path = world_path()
    tests = {}
    try:
        with open(path) as f:
            tests = (json.load(f).get("data") or {}).get("learned_tests") or {}
    except (OSError, ValueError):
        pass
    head = ("\n## Learned by the crew (%d)\nDeclarative tests invented by the characters, researched by Ref Hound and "
            "approved (`server/escapish/learned.py`). Source: `%s` (`--world FILE` to choose).\n\n" %
            (len(tests), os.path.basename(path)))
    if not tests:
        return head + "_None yet._\n"
    rows = ["| Test | Severity | District | Reads | Fires when | By | Approved by |", "|---|---|---|---|---|---|---|"]
    for tid, t in sorted(tests.items()):
        reads = "recipe `%s`" % t["recipe"] if t.get("recipe") else "`%s`" % " ".join(t.get("argv") or [])
        rule = t.get("rule") or {}
        rows.append("| `%s` %s | %s | %s | %s | %s `/%s/%s` | %s | %s |" % (
            tid, t.get("title", "").replace("|", "/"), t.get("severity"), t.get("district"), reads.replace("|", "\\|"),
            "matches" if rule.get("when") == "match" else "no match for", rule.get("pattern", "").replace("|", "\\|"),
            rule.get("flags", ""), agents.display_name(t.get("by_name") or t.get("by", "?")), t.get("approved_by", "?")))
    return head + "\n".join(rows) + "\n"


def playbook_section():
    """Crew playbooks from the persona files (GAME_SYSTEMS §3)."""
    from escapish import llm
    llm.load_personas([llm.COMPANIONS_DIR])
    out = ["\n## Crew playbooks\nFrom `game/content/companions/<id>.json` `playbook`, fed to each explorer prompt "
           "(`llm.playbook_prompt`). Perks widen thinking or budget only, never a safety gate.\n"]
    for pid in [a["persona"] for a in agents.AGENTS] + ["ref_hound"]:
        pb = llm.playbook(pid)
        if not pb:
            continue
        name = (llm._PERSONAS.get(pid) or {}).get("name", pid)
        perks = "<br>".join("L%d %s%s" % (k["level"], k["text"], (" _(budget %s)_" % ", ".join(
            "%s +%d" % kv for kv in sorted(k["effect"]["budget"].items()))) if k["effect"].get("budget") else "")
            for k in pb.get("perks") or [])
        out.append("### %s\n- **Mission:** %s\n- **Asks:** %s\n- **Moves:** %s\n- **Hands off to:** %s\n"
                   "- **Perks:** %s\n" % (name, pb["mission"], " ".join(pb["questions"]), ", ".join(pb["moves"]),
                                          "; ".join("%s (%s)" % (l["to"], l["when"]) for l in pb.get("leads") or []),
                                          perks))
    return "\n".join(out)


def rulebook_section():
    """The Rulebook's rules in force (GAME_SYSTEMS §4) from a world file."""
    import json
    path = world_path()
    rb = {}
    try:
        with open(path) as f:
            rb = json.load(f).get("rulebook") or {}
    except (OSError, ValueError):
        pass
    rules = rb.get("rules") or {}
    head = ("\n## Rulebook v%d\nRules learned from your decisions (`server/escapish/rulebook.py`). Source: `%s`.\n\n"
            % (rb.get("version", 0), os.path.basename(path)))
    rows = []
    for pat, o in sorted((rules.get("severity_overrides") or {}).items()):
        rows.append("| severity | `%s`%s | %s -> **%s** | %s |" % (pat, (" when " + "/".join(o["context"])) if
                                                                o.get("context") else "", o.get("from") or "default",
                                                                o["severity"], o.get("reason", "").replace("|", "/")))
    for rid, sec in sorted((rules.get("refresh") or {}).items()):
        rows.append("| refresh | `%s` | every %ds | |" % (rid, sec))
    for pid, texts in sorted((rules.get("playbook_amendments") or {}).items()):
        for t in texts:
            rows.append("| playbook | %s | %s | |" % (pid, t.replace("|", "/")))
    for tid in rules.get("retired_learned") or []:
        rows.append("| retired | `%s` | learned test shows as info | |" % tid)
    if not rows:
        return head + "_No amendments applied._\n"
    return head + "| Kind | Target | Rule | Reason |\n|---|---|---|---|\n" + "\n".join(rows) + "\n"


def build_doc():
    crew_rows = ["| Character | Role | Joins | Look |", "|---|---|---|---|"]
    looks = {"cve_gremlin": "bat-imp with a glowing CVE badge", "noodle": "ghost-noodle with a data-cable tail",
             "daemon_familiar": "violet hooded daemon with a halo", "env_var_hoarder": "mouse in a satchel of KEY=VALUE scrolls",
             "tls_tortoise": "tortoise with a padlock shell (walks slow)", "cron_cuckoo": "bird popping out of a cuckoo clock",
             "patch_owl": "owl with a patch over one eye", "log_moth": "moth circling a log lamp",
             "zombie_process": "green CRT with a Z and a skull"}
    for a in agents.AGENTS:
        crew_rows.append("| **%s** | %s | %s | %s |" % (agents.display_name(a["name"]), a["role"],
                                                       a.get("hint", "founding party"), looks.get(a["persona"], "")))
    f_rows = ["| Area | Finding | Severity | Title (template) |", "|---|---|---|---|"]
    for area, key, sev, title in findings():
        f_rows.append("| %s | `%s` | %s | %s |" % (area, key, sev, title.replace("|", "/")))
    doc = """# Escapish catalog (generated)
_Generated by `python3 docs/gen_catalog.py` from the code. Do not edit by hand._

## Crew
%s

## Linux probes (%d)
Every probe passes the jail (`server/escapish/jail.py`): read-only commands, no shell, fixed forms for tools that can change things.

%s

## Windows probes (%d)
Each is one fixed read-only PowerShell script (`server/escapish/recipes_win.py` `SCRIPTS`), matched byte-for-byte by the jail.

%s

## Python-side probes
- **CVE research** (CVE Gremlin): OSV.dev `/v1/querybatch` + `/v1/vulns/<id>`, pinned endpoint, read-only.
- **Neighbor discovery** (Noodle): ARP table, gateway and live peers; then plain TCP connects to %d common ports, only inside allowed subnets.
- **TLS handshakes** (TLS Tortoise): no verification, no payload; reads the certificate.

## Findings (%d templates)
%s
""" % ("\n".join(crew_rows), len(recipes.LINUX_RECIPES), recipe_table(recipes.LINUX_RECIPES), len(recipes_win.RECIPES),
       recipe_table(recipes_win.RECIPES), len(__import__("escapish.netscan", fromlist=["x"]).HOST_PORTS),
       len(f_rows) - 2, "\n".join(f_rows))
    doc += playbook_section()
    doc += learned_section()
    doc += rulebook_section()
    return doc


def main():
    doc = build_doc()
    path = os.path.join(ROOT, "docs", "CATALOG.md")
    open(path, "w").write(doc)
    print("wrote", path, "-", len(recipes.LINUX_RECIPES), "linux,", len(recipes_win.RECIPES), "windows,",
          len(findings()), "findings")


if __name__ == "__main__":
    main()
