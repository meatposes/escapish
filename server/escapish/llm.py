"""Pluggable LLM brain: any OpenAI-compatible chat endpoint.

Works with any OpenAI-compatible endpoint: Ollama (http://localhost:11434/v1),
vLLM, LM Studio, OpenAI, OpenRouter, or Anthropic's OpenAI-compatible endpoint.
Configured in
escapish.toml [llm]; the API key is read from an ENV VAR (api_key_env), or an
inline api_key if you really must. The key only ever travels in the
Authorization header - never logged, never in a reply.

The brain is optional flavor + help, never the rules: without it agents run
the deterministic policy and everything still works.
  narrate()  - persona voice comment on what the agent just found (async)
  ask()      - answer the human's question about a specific chest (sync)
"""
import json
import os
import threading
import time
import urllib.error
import urllib.request

DEFAULTS = {"enabled": True, "url": "", "model": "",
            "api_key_env": "", "api_key": "", "api_key_file": "~/.config/escapish/llm.key", "timeout": 60,
            "max_calls_per_min": 8, "temperature": 0.7, "max_tokens": 400}


class Brain:
    def __init__(self, cfg=None, opener=None, clock=time.time):
        c = dict(DEFAULTS)
        c.update((cfg or {}).get("llm", {}) if "llm" in (cfg or {}) else (cfg or {}))
        for k, env in (("url", "ESCAPISH_LLM_URL"), ("model", "ESCAPISH_LLM_MODEL"),
                       ("api_key_env", "ESCAPISH_LLM_KEY_ENV"), ("api_key_file", "ESCAPISH_LLM_KEY_FILE")):
            if os.environ.get(env):
                c[k] = os.environ[env]
        self.c = c
        self.opener = opener or (lambda r: urllib.request.urlopen(r, timeout=self.c["timeout"]))
        self.clock = clock
        self.calls = []
        self.lock = threading.Lock()
        self.last_ok = None
        self.last_error = ""

    # ---------------------------------------------------------------- config
    def key(self):
        """Inline key > env var > key file (first line; file should be chmod 600)."""
        k = self.c.get("api_key") or os.environ.get(self.c.get("api_key_env", ""), "")
        if not k and self.c.get("api_key_file"):
            try:
                with open(os.path.expanduser(self.c["api_key_file"])) as f:
                    k = f.readline().strip()
            except OSError:
                k = ""
        return k

    def reconfigure(self, cfg):
        """Live settings (settings.py): re-read [llm] from the mutated cfg; env overrides still win."""
        c = Brain(cfg).c
        with self.lock:
            if (c.get("url"), c.get("model")) != (self.c.get("url"), self.c.get("model")):
                self.last_ok, self.last_error = None, ""
            self.c = c

    def enabled(self):
        return bool(self.c.get("enabled")) and bool(self.c.get("url"))

    def status(self):
        url = self.c.get("url", "")
        return {"enabled": self.enabled(), "endpoint": url.split("://", 1)[-1].split("/", 1)[0],
                "model": self.c.get("model"), "has_key": bool(self.key()),
                "ok": self.last_ok, "error": self.last_error[:160]}

    def _budget(self):
        now = self.clock()
        with self.lock:
            self.calls = [t for t in self.calls if now - t < 60]
            if len(self.calls) >= self.c["max_calls_per_min"]:
                return False
            self.calls.append(now)
            return True

    # ---------------------------------------------------------------- transport
    def chat(self, messages, max_tokens=None, _retry=False):
        """-> (text or None, error or None). Never raises."""
        if not self.enabled():
            return None, "brain disabled"
        body = {"model": self.c["model"], "messages": messages, "temperature": self.c["temperature"],
                "max_tokens": max_tokens or self.c["max_tokens"]}
        body.update(self.c.get("extra") or {})  # provider-specific knobs from [llm.extra]
        headers = {"Content-Type": "application/json"}
        if self.key():
            headers["Authorization"] = "Bearer " + self.key()
        req = urllib.request.Request(self.c["url"].rstrip("/") + "/chat/completions",
                                     data=json.dumps(body).encode(), method="POST", headers=headers)
        try:
            data = json.loads(self.opener(req).read().decode())
            ch = data["choices"][0]
            msg = ch["message"]
            # Only the final answer is ever shown - never the model's reasoning.
            text = strip_think(msg.get("content") or "").strip()
            if not text and ch.get("finish_reason") == "length" and not _retry:
                # A thinking model spent the whole budget reasoning and never answered (live game
                # 2026-12-02: every crew step came back empty -> the crew only rested). Retry once
                # with room to finish; [llm.extra] chat_template_kwargs.enable_thinking=false avoids it.
                mt = body["max_tokens"]
                self.thinking_overruns = getattr(self, "thinking_overruns", 0) + 1
                return self.chat(messages, max_tokens=min(max(mt * 4, mt + 1500), 4000), _retry=True)
            self.last_ok, self.last_error = True, ""
            return (text or None), (None if text else "empty reply")
        except urllib.error.HTTPError as e:
            err = "http %d" % e.code
        except (urllib.error.URLError, OSError) as e:
            err = "unreachable: %s" % (getattr(e, "reason", e))
        except (ValueError, KeyError, IndexError, TypeError):
            err = "malformed reply"
        self.last_ok, self.last_error = False, err
        return None, err

    # ---------------------------------------------------------------- uses
    def narrate(self, persona, finding_text, context, on_done):
        """Async in-character one-liner about what the agent just found."""
        if not self.enabled() or not self._budget():
            return False

        def go():
            text, _ = self.chat([
                {"role": "system", "content": persona_prompt(persona) +
                 " Speak in first person, in character, 1-2 short sentences, plain words, no markdown. "
                 "Only state what the evidence shows; never invent facts."},
                {"role": "user", "content": "You just did this on the real machine you live in:\n%s\n\nResult:\n%s\n\n"
                 "Tell the human what you found and why it matters." % (context[:600], finding_text[:900])}],
                max_tokens=600)
            if text and not text.lower().startswith(("the user wants", "i need to", "okay,", "ok,")):
                on_done(text[:400])

        threading.Thread(target=go, daemon=True).start()
        return True

    def ask(self, persona, chest, question):
        if not self.enabled():
            return None, "brain disabled - set [llm] in escapish.toml"
        q = (question or "").strip()[:500] or "Explain this finding simply and tell me exactly how to fix it on this machine."
        return self.chat([
            {"role": "system", "content": persona_prompt(persona) +
             " You are helping the human secure THIS machine. Be concrete, accurate, brief (<= 150 words). "
             "Give exact commands when useful. If something can't be known from the evidence, say so."},
            {"role": "user", "content": "Finding: %s (severity %s)\nEvidence:\n%s\nWhat it means: %s\nSuggested fix: %s\n\n"
             "Question: %s" % (chest["title"], chest["severity"], chest["evidence"][:1200], chest["explain"],
                               chest["fix"], q)}], max_tokens=900)


def strip_think(text):
    """Reasoning models sometimes inline <think>...</think>; keep the answer."""
    if "</think>" in text:
        return text.split("</think>", 1)[1]
    return text


_PERSONAS = {}


def load_personas(dirs):
    for d in dirs:
        if not os.path.isdir(d):
            continue
        for f in sorted(os.listdir(d)):
            if f.endswith(".json"):
                try:
                    with open(os.path.join(d, f)) as fh:
                        p = json.load(fh)
                    _PERSONAS[p["id"]] = dict(_PERSONAS.get(p["id"]) or {}, **p)  # later dirs add, never erase
                except (OSError, ValueError, KeyError):
                    continue
    return _PERSONAS


def persona_prompt(pid):
    p = _PERSONAS.get(pid) or {}
    name = p.get("name", pid or "an agent")
    return ("You are %s, a small companion character inside the game Escapish, exploring the real computer you run on. "
            "%s" % (name, p.get("persona", "")))


# ------------------------------------------------------------------ crew playbooks (docs/GAME_SYSTEMS.md §3)
COMPANIONS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "game", "content", "companions")
PERK_EFFECT_KEYS = ("prompt", "budget")  # perks widen thinking or budget - never a safety gate
PERK_BUDGET_KEYS = ("brain_steps_per_hour", "proposals_per_hour", "referee_calls_per_hour")
_AMENDMENTS = {}  # persona -> [text], set by rulebook.sync() from the applied Rulebook


def playbook(pid):
    p = _PERSONAS.get(pid)
    if not (p and p.get("playbook")):
        load_personas([COMPANIONS_DIR])
        p = _PERSONAS.get(pid) or {}
    return p.get("playbook") or {}


def playbook_public(pid, level=1):
    """Snapshot form: agents[].playbook {mission, questions, moves, leads, perks[{level, text, unlocked}], amendments}."""
    pb = playbook(pid)
    if not pb:
        return None
    lv = max(1, int(level or 1))
    return {"mission": pb.get("mission", ""), "questions": list(pb.get("questions") or []),
            "moves": list(pb.get("moves") or []), "leads": [dict(x) for x in pb.get("leads") or []],
            "perks": [{"level": k["level"], "text": k["text"], "unlocked": lv >= k["level"]}
                      for k in pb.get("perks") or []],
            "amendments": list(_AMENDMENTS.get(pid) or [])}


def perk_budget(pid, level=1):
    """Budget bonuses from unlocked perks: {budget key: +n}. Only whitelisted keys, each capped at +6."""
    out = {}
    for k in playbook(pid).get("perks") or []:
        if max(1, int(level or 1)) < k.get("level", 99):
            continue
        for key, n in ((k.get("effect") or {}).get("budget") or {}).items():
            if key in PERK_BUDGET_KEYS and isinstance(n, int) and n > 0:
                out[key] = min(6, out.get(key, 0) + n)
    return out


def playbook_prompt(pid, level=1, amendments=None):
    """Playbook text for an explorer prompt: mission, questions, moves, leads, unlocked perks, Rulebook amendments."""
    pb = playbook(pid)
    if not pb:
        return ""
    lv = max(1, int(level or 1))
    lines = ["Your playbook (level %d):" % lv, "Mission: " + pb.get("mission", "")]
    if pb.get("questions"):
        lines.append("Questions you ask: " + " ".join(pb["questions"]))
    if pb.get("moves"):
        lines.append("Moves you favor: " + ", ".join(pb["moves"]))
    for ld in pb.get("leads") or []:
        lines.append("Hand off to %s when %s." % (ld.get("to"), ld.get("when")))
    for k in pb.get("perks") or []:
        if lv >= k.get("level", 99):
            lines.append(("Perk L%d: %s %s" % (k["level"], k["text"], (k.get("effect") or {}).get("prompt", "")))
                         .rstrip())
    am = _AMENDMENTS.get(pid) if amendments is None else amendments
    for a in am or []:
        lines.append("Rulebook: " + str(a)[:240])
    return "\n".join(lines)
