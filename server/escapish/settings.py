"""Settings framework (docs/GAME_SYSTEMS.md §2): one schema, served by the
server and rendered by the client.

  - SCHEMA: sections/fields; every field is a dotted key into the running cfg.
  - validate(field, value) per type; PUT is atomic (all fields or none).
  - User settings persist in <config dir>/settings.json (atomic, chmod 600),
    overlaid on shipped escapish.toml + --config. CLI flags win over all.
  - Live apply mutates the running cfg dict IN PLACE (agents/peers hold a
    reference) and calls reconfigure(cfg) on the brain / peers / agentic layer.
  - Secrets (the LLM key) are write-only: PUT writes the key file (chmod 600),
    GET shows {"set": bool}. The key is never logged or returned.
  - H33: entries this build cannot use (unknown keys, values invalid for it,
    inline secrets) are kept VERBATIM in settings.json and rewritten on every
    save, so an update never erases them. Renamed keys go through MIGRATIONS.
  - H34: settings.json carries a format version ("version"). A pre-H34 file
    loaded in an EXISTING install (settings.json, admin.token or llm.key
    present) gets the pre-H34 shipped defaults for the four keys H34 changed
    stored ONCE (never overwriting a stored value), then the version stamp; a
    FRESH config dir gets the new off defaults and the stamp only.
  - Admin: loopback (with a loopback Host and same-origin Origin) or the
    X-Escapish-Admin header matching <config dir>/admin.token.

The config dir is ~/.config/escapish, or $ESCAPISH_CONFIG_DIR.
"""
import copy
import hmac
import ipaddress
import json
import os
import re
import secrets
import subprocess
import tempfile
import threading
import time
from urllib.parse import urlparse

from . import agents

DEFAULT_KEY_FILE = "~/.config/escapish/llm.key"
ADMIN_HEADER = "X-Escapish-Admin"
MAX_BODY = 64 * 1024
JSON_MAX = 4096

AUTONOMY = [{"value": "ask", "label": "Ask me (Referee + you approve new probes)"},
            {"value": "referee", "label": "Referee decides (network probes still ask you)"},
            {"value": "off", "label": "Off (deterministic crew only)"}]


def _f(key, label, typ, help="", apply="live", advanced=False, **kw):
    d = {"key": key, "label": label, "type": typ, "help": help, "apply": apply, "advanced": advanced}
    d.update(kw)
    return d


# Internal (underscore) keys are stripped before the schema is served:
#   _default   value when the key is absent from cfg
#   _needs     "brain" | "peers" | "agentic": the object whose reconfigure() makes it live
#   _readonly  displayed, never written
#   _pattern   regex for string fields; _max_len string length cap
SCHEMA = [
    {"id": "general", "title": "GENERAL", "help": "Your world.", "fields": [
        _f("name", "World name", "string", "Shown to paired games (when the multiplayer name is empty).",
           _default="", _max_len=24, _needs="peers"),
        _f("pace", "Pace", "float", "Agent speed: 1.0 idle-game, 0.3 brisk, 3.0 lazy. Applies live to the running crew.",
           apply="live", min=0.2, max=3.0, step=0.1, _default=1.0, _needs="crew"),
        _f("data_path", "World file", "string", "Where the world is saved (read-only here).", apply="restart",
           readonly=True, _readonly=True, _default="~/.local/share/escapish/world.json"),
    ]},
    {"id": "crew", "title": "CREW", "help": "Who explores, and how much the agentic layer may do.", "fields": [
        _f("roles", "Crew roster", "role_toggles", "Characters allowed to run. Live: new ones recruit on their trigger, dropped ones step down.",
           apply="live", _default=[a["role"] for a in agents.AGENTS], _needs="crew"),
        _f("agentic.autonomy", "Autonomy", "enum", "Who approves new probes the crew invents.",
           options=AUTONOMY, _default="referee", _needs="agentic"),
        _f("agentic.brain_steps_per_hour", "Brain steps / hour", "int", "Per character.", min=0, max=120, step=1,
           _default=12, _needs="agentic"),
        _f("agentic.proposals_per_hour", "Proposals / hour", "int", "Per character.", min=0, max=60, step=1,
           _default=6, _needs="agentic"),
        _f("agentic.max_open_proposals", "Max open proposals", "int", "Per character.", min=0, max=20, step=1,
           _default=3, _needs="agentic"),
        _f("agentic.learned_expiry_days", "Learned-test expiry", "int",
           "Days before a learned test stops running and asks you to re-approve it.",
           _default=30, min=1, max=3650, step=1, _needs="agentic"),
        _f("agentic.preblocks", "Safety pre-blocks", "bool",
           "OFF: commands and targets the safety rules would block go to you for approval (T3) "
           "instead of being dropped. Secrets included. Output is still redacted.",
           _default=True, _needs="agentic"),
    ]},
    {"id": "brain", "title": "LLM BRAIN", "help": "Any OpenAI-compatible chat endpoint.", "fields": [
        _f("llm.enabled", "Brain on", "bool", "Voices, ASK and the agentic layer.", _default=False, _needs="brain"),
        _f("llm.url", "Endpoint URL", "url", "OpenAI-compatible base URL, e.g. http://localhost:11434/v1. Sends the crew's questions and redacted probe output to this URL.",
           _default="", allow_empty=True, _needs="brain"),
        _f("llm.model", "Model", "string", "Model name at that endpoint, e.g. llama3.1.", _default="", _max_len=200,
           _pattern=r"^[A-Za-z0-9._:/@+-]{1,200}$", _needs="brain"),
        _f("llm.api_key", "API key", "secret", "Stored in the key file (chmod 600). Never shown again.",
           _needs="brain"),
        _f("llm.api_key_env", "Key env var", "string", "Name of an env var holding the key (wins over the file).",
           advanced=True, _default="", _max_len=128, _pattern=r"^([A-Za-z_][A-Za-z0-9_]{0,127})?$", _needs="brain"),
        _f("llm.timeout", "Timeout (s)", "int", "", min=5, max=600, step=5, _default=60, _needs="brain"),
        _f("llm.max_calls_per_min", "Calls / minute", "int", "Budget for voices.", min=0, max=120, step=1,
           _default=8, _needs="brain"),
        _f("llm.temperature", "Temperature", "float", "", advanced=True, min=0.0, max=2.0, step=0.05,
           _default=0.7, _needs="brain"),
        _f("llm.extra", "Extra request fields", "json", "Provider-specific JSON object merged into each request.",
           advanced=True, _default={}, _needs="brain"),
    ]},
    {"id": "explore", "title": "EXPLORATION", "help": "What the crew looks at.", "fields": [
        _f("research", "CVE research (OSV.dev)", "bool", "Sends package names + versions to OSV.dev.",
           _default=True),
        _f("research_every", "Research every (s)", "int", "", min=600, max=604800, step=600, _default=43200),
        _f("neighbors", "Neighbor discovery", "bool", "Passive discovery of LAN neighbors.", _default=True),
        _f("active_scan", "Active scanning", "bool", "Light TCP sweep of the allowed subnets.", _default=True,
           warning="Active scanning sends TCP connects on your LAN"),
        _f("sweep_every", "Sweep every (s)", "int", "", min=600, max=604800, step=600, _default=21600),
        _f("subnets", "Allowed subnets", "cidr_list", "Empty = the private LANs this machine is on.",
           _default=[]),
    ]},
    {"id": "referee", "title": "REFEREE", "help": "REF HOUND's research and the sandbox.", "fields": [
        _f("agentic.search_url", "Search (SearXNG) URL", "url", "JSON API the Referee searches. Sends tool names and search queries; titles, snippets and URLs come back (pages are never fetched).",
           _default="", _needs="agentic", allow_empty=True),
        _f("agentic.sandbox_image", "Sandbox image", "string", "Read-only sandbox image (never pulled).",
           advanced=True, _default="python:3.13-slim", _max_len=200,
           _pattern=r"^[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9._-]{1,128})?(@sha256:[0-9a-f]{64})?$", _needs="agentic"),
        _f("agentic.referee_calls_per_hour", "Referee calls / hour", "int", "Total.", min=0, max=200, step=1,
           _default=20, _needs="agentic"),
    ]},
    {"id": "multiplayer", "title": "MULTIPLAYER", "help": "Find and pair with other games (docs/PEERS.md).",
     "fields": [
        _f("peers.enabled", "Multiplayer on", "bool", "", apply="restart", _default=True),
        _f("peers.name", "Name", "string", "Shown to other games; empty = world name / hostname.", _default="",
           _max_len=24, _needs="peers"),
        _f("peers.port", "Port", "int", "UDP beacon + TCP peer protocol.", apply="restart", min=1024, max=65535,
           step=1, _default=8098),
        _f("peers.seeds", "Seeds", "host_port_list", "Games to contact directly (host:port).", _default=[],
           _needs="peers"),
        _f("ally_check_every", "Ally check every (s)", "int", "Outside-in checks on allies.", min=60,
           max=86400, step=60, _default=900),
     ]},
    {"id": "rulebook", "title": "RULEBOOK", "help": "How the game's rules improve over time.", "fields": [
        _f("rulebook.auto_apply_minor", "Auto-apply minor amendments", "bool",
           "Refresh tuning and playbook wording only.", _default=False),
        _f("rulebook.review_every_hours", "Review every (h)", "int", "REF HOUND's after-action review.", min=1,
           max=720, step=1, _default=24),
    ]},
]
FIELDS = {f["key"]: f for s in SCHEMA for f in s["fields"]}
SPECIAL_KEYS = {"setup_done"}
ENV_LOCKS = {"llm.url": "ESCAPISH_LLM_URL", "llm.model": "ESCAPISH_LLM_MODEL",
             "llm.api_key_env": "ESCAPISH_LLM_KEY_ENV"}

# H33: renamed setting keys, old -> new. Values stored under the old name are
# migrated on load and written back under the new one, so a rename never costs
# the user their settings. Add an entry whenever a key is renamed.
MIGRATIONS = {}


# ---------------------------------------------------------------- paths

def _config_dir_candidates():
    """H37 item 2: where the config dir goes, preferred first, then fallback.

    $ESCAPISH_CONFIG_DIR wins outright. Otherwise honour $XDG_CONFIG_HOME
    (Linux) before ~/.config. If that location is not usable - a root-owned
    ~/.config is the clean-machine case that bricked `serve` - fall back to
    $XDG_DATA_HOME/escapish/config (~/.local/share/escapish/config) so the
    server keeps running. Windows is unchanged unless the dir is unwritable:
    the fallback only fires on an OSError.
    """
    env = os.environ.get("ESCAPISH_CONFIG_DIR")
    if env:
        return [os.path.abspath(os.path.expanduser(env))]
    cfg_home = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    data_home = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return [os.path.join(cfg_home, "escapish"),
            os.path.join(data_home, "escapish", "config")]


def _dir_usable(d):
    """d exists and is usable, or can be created usable. Never raises."""
    try:
        if os.path.isdir(d):
            return os.access(d, os.R_OK | os.W_OK | os.X_OK)
        os.makedirs(d, mode=0o700, exist_ok=True)
        return True
    except OSError:
        return False


def config_dir():
    cands = _config_dir_candidates()
    for c in cands:
        if _dir_usable(c):
            return c
    return cands[0]  # nothing usable: the item-1 warning path takes it from here


def settings_path():
    return os.path.join(config_dir(), "settings.json")


# H34 item 4: the settings format version stored in settings.json. Files
# written before H34 carry no version (or "version": 1, WS-0.5..H33).
SETTINGS_VERSION = 2
# The shipped defaults as they were BEFORE H34 changed them. These only ever
# land in pre-H34 configs (existing installs), never in a fresh one, so an
# update does not silently switch an existing install's brain off.
PRE_H34_DEFAULTS = {
    "llm.enabled": True,
    "llm.url": "http://localhost:8000/v1",
    "llm.model": "local-model",
    "agentic.search_url": "",
}


def admin_token_path():
    return os.path.join(config_dir(), "admin.token")


def lan_tls_paths():
    """The client-minted LAN certificate in the config dir (the native client
    writes it, H16). -> (cert, key) when both files exist, else (None, None).
    world_server.main() uses these automatically when no --tls-* flag is given."""
    d = os.path.join(config_dir(), "certs")
    c, k = os.path.join(d, "escapish.crt"), os.path.join(d, "escapish.pem")
    if os.path.isfile(c) and os.path.isfile(k):
        return c, k
    return None, None


def _ensure_dir(d):
    if not os.path.isdir(d):
        os.makedirs(d, mode=0o700, exist_ok=True)
        os.chmod(d, 0o700)
    elif os.path.abspath(d) == config_dir():
        try:
            os.chmod(d, 0o700)
        except OSError:
            pass
    if os.name == "nt":
        restrict_to_owner(d)  # Windows: the config/data dir itself is owner-only


SECRET_FILES = ("admin.token", "llm.key", "settings.json", os.path.join("certs", "escapish.pem"))


def lock_down_existing(cdir):
    """Windows, at server start: files written before owner-only ACLs existed (or copied in) are
    restricted now, not only on their next write. The dir first, then each secret present."""
    if os.name != "nt" or not os.path.isdir(cdir):
        return []
    done = [restrict_to_owner(cdir)]
    for name in SECRET_FILES:
        p = os.path.join(cdir, name)
        if os.path.isfile(p):
            done.append(restrict_to_owner(p))
    return done


_storage_warned = False


def note_unwritable_config_dir(exc, what):
    """H37 item 1: ONE clear console warning per process when the config dir
    cannot be written. The server keeps running; `what` simply is not saved.
    The Settings page shows the same reason via Settings.load_errors."""
    global _storage_warned
    if _storage_warned:
        return
    _storage_warned = True
    print("escapish: WARNING: the config dir %s is not writable (%s): %s will NOT be saved."
          " Set ESCAPISH_CONFIG_DIR to a writable folder."
          % (config_dir(), type(exc).__name__, what), flush=True)


def current_user_principal():
    """`USERDOMAIN\\USERNAME` from the environment (empty part skipped)."""
    return "\\".join(x for x in (os.environ.get("USERDOMAIN", ""), os.environ.get("USERNAME", "")) if x)


def restrict_to_owner(path):
    """On Windows, strip inherited ACL entries and leave exactly full control for the current user
    (chmod 600 is a no-op there). Fixed argv, no shell, windowless, 15 s timeout.
    No-op elsewhere. Never raises; -> (ok, detail)."""
    if os.name != "nt":
        return True, "no-op on %s" % os.name
    user = current_user_principal()
    if not user:
        return True, "no user"
    try:
        kw = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)}
        # a directory grants inheritable full control so files created in it later are owner-only too
        perm = ":(OI)(CI)F" if os.path.isdir(path) else ":F"
        p = subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", user + perm],
                           capture_output=True, timeout=15, **kw)
    except (OSError, subprocess.TimeoutExpired) as e:
        print("settings: icacls %s failed: %s" % (path, type(e).__name__))
        return False, type(e).__name__
    if p.returncode != 0:
        print("settings: icacls %s rc=%d" % (path, p.returncode))
        return False, "rc=%d" % p.returncode
    return True, "owner-only"


def atomic_write(path, data, mode=0o600):
    """Write bytes to path atomically with the given mode (tmp file in the same dir, then rename)."""
    d = os.path.dirname(os.path.abspath(path))
    _ensure_dir(d)
    fd, tmp = tempfile.mkstemp(prefix=".tmp-", dir=d)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


# ---------------------------------------------------------------- dotted keys

def get_dotted(cfg, key, default=None):
    cur = cfg
    for part in key.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return default
        cur = cur[part]
    return cur


def set_dotted(cfg, key, value):
    """Set in place: intermediate dicts are mutated, never replaced (others hold references)."""
    parts = key.split(".")
    cur = cfg
    for part in parts[:-1]:
        nxt = cur.get(part)
        if not isinstance(nxt, dict):
            nxt = {}
            cur[part] = nxt
        cur = nxt
    cur[parts[-1]] = value


# ---------------------------------------------------------------- validation

_HOST_RE = re.compile(r"^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,62})(\.[A-Za-z0-9]([A-Za-z0-9-]{0,62}))*$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


def _num(v, typ):
    if isinstance(v, bool):
        raise ValueError("must be a number")
    if typ == "int":
        if isinstance(v, float) and v.is_integer():
            v = int(v)
        if not isinstance(v, int):
            raise ValueError("must be a whole number")
        return v
    if not isinstance(v, (int, float)) or v != v or v in (float("inf"), float("-inf")):
        raise ValueError("must be a number")
    return float(v)


def _url(v, allow_empty=False):
    if not isinstance(v, str):
        raise ValueError("must be a URL string")
    if _CTRL_RE.search(v):
        raise ValueError("invalid URL")
    v = v.strip()
    if not v and allow_empty:
        return ""
    if len(v) > 2048 or _CTRL_RE.search(v) or " " in v:
        raise ValueError("invalid URL")
    u = urlparse(v)
    if u.scheme not in ("http", "https"):
        raise ValueError("URL must start with http:// or https://")
    if not u.hostname:
        raise ValueError("URL needs a host")
    if u.username or u.password or "@" in u.netloc:
        raise ValueError("no credentials in the URL (use the API key field)")
    try:
        u.port
    except ValueError:
        raise ValueError("invalid port in URL")
    return v


# H43 item 1: address space this game may sweep without a confirm - RFC1918
# private ranges, loopback, link-local, CGNAT (RFC6598) and IPv6 ULA/link-local.
_LOCAL_NETS = [ipaddress.ip_network(x) for x in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10")]


def is_local_net(n):
    """True when every address of n sits in private / loopback / link-local / CGNAT / ULA space."""
    return any(local.version == n.version and n.subnet_of(local) for local in _LOCAL_NETS)


def _cidrs(v):
    if not isinstance(v, list):
        raise ValueError("must be a list of CIDR subnets")
    if len(v) > 32:
        raise ValueError("at most 32 subnets")
    out, warn = [], []
    for s in v:
        if not isinstance(s, str) or len(s) > 64:
            raise ValueError("each subnet must be a string like 192.168.1.0/24")
        try:
            n = ipaddress.ip_network(s.strip(), strict=False)
        except ValueError:
            raise ValueError("not a subnet: %r" % s[:64])
        if n.prefixlen < (8 if n.version == 4 else 32):
            raise ValueError("%s is too broad" % n)
        if not is_local_net(n):
            warn.append("%s includes PUBLIC internet addresses. Only scan addresses you own or are authorised to test." % n)
        if str(n) not in out:
            out.append(str(n))
    return out, ("; ".join(warn)) if warn else None


def _host_ports(v):
    if not isinstance(v, list):
        raise ValueError("must be a list of host:port")
    if len(v) > 32:
        raise ValueError("at most 32 entries")
    out = []
    for s in v:
        if not isinstance(s, str) or len(s) > 260:
            raise ValueError("each entry must be host:port")
        host, sep, port = s.strip().rpartition(":")
        if not sep or not port.isdigit() or not (1 <= int(port) <= 65535):
            raise ValueError("bad host:port: %r" % s[:64])
        try:
            a = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            a = None
        if a is not None and a.version != 4:
            raise ValueError("IPv6 seeds are not supported: %r" % s[:64])
        if a is None and not _HOST_RE.match(host):
            raise ValueError("bad host: %r" % host[:64])
        out.append("%s:%d" % (host, int(port)))
    return out


def _roles(v):
    known = [a["role"] for a in agents.AGENTS]
    if not isinstance(v, list) or not all(isinstance(r, str) for r in v):
        raise ValueError("must be a list of roles")
    bad = [r for r in v if r not in known]
    if bad:
        raise ValueError("unknown role(s): " + ", ".join(r[:16] for r in bad[:5]))
    if not v:
        raise ValueError("keep at least one character")
    return [r for r in known if r in v]


def _depth(o, d=0):
    if d > 8:
        raise ValueError("nested too deep")
    if isinstance(o, dict):
        for k, x in o.items():
            _depth(x, d + 1)
    elif isinstance(o, list):
        for x in o:
            _depth(x, d + 1)


def validate(field, v):
    """-> (clean value, warning or None). Raises ValueError with a user-facing message."""
    t = field["type"]
    if field.get("_readonly"):
        raise ValueError("read-only")
    if t == "bool":
        if not isinstance(v, bool):
            raise ValueError("must be true or false")
        return v, None
    if t in ("int", "float"):
        n = _num(v, t)
        if "min" in field and n < field["min"]:
            raise ValueError("must be >= %s" % field["min"])
        if "max" in field and n > field["max"]:
            raise ValueError("must be <= %s" % field["max"])
        return n, None
    if t == "enum":
        opts = [o["value"] for o in field["options"]]
        if v not in opts:
            raise ValueError("must be one of: " + ", ".join(opts))
        return v, None
    if t == "string":
        if not isinstance(v, str):
            raise ValueError("must be text")
        v = v.strip()
        if len(v) > field.get("_max_len", 200):
            raise ValueError("at most %d characters" % field.get("_max_len", 200))
        if _CTRL_RE.search(v):
            raise ValueError("no control characters")
        if field.get("_pattern") and v and not re.match(field["_pattern"], v):
            raise ValueError("invalid format")
        return v, None
    if t == "url":
        return _url(v, field.get("allow_empty", False)), None
    if t == "cidr_list":
        return _cidrs(v)
    if t == "host_port_list":
        return _host_ports(v), None
    if t == "role_toggles":
        return _roles(v), None
    if t == "secret":
        if v is None:
            return None, None
        if not isinstance(v, str):
            raise ValueError("must be a string, or null to clear")
        v = v.strip()
        if not v or len(v) > 4096 or _CTRL_RE.search(v):
            raise ValueError("invalid key")
        return v, None
    if t == "json":
        if not isinstance(v, dict):
            raise ValueError("must be a JSON object")
        try:
            raw = json.dumps(v, allow_nan=False)
        except (TypeError, ValueError):
            raise ValueError("not serializable")
        if len(raw) > JSON_MAX:
            raise ValueError("at most %d bytes" % JSON_MAX)
        _depth(v)
        if "messages" in v:
            raise ValueError("'messages' is reserved")
        return json.loads(raw), None
    raise ValueError("unsupported type")


def public_schema(live_ok=None):
    """Schema without internal keys. live_ok(needs) -> bool decides live vs restart for _needs fields."""
    out = []
    for s in SCHEMA:
        fields = []
        for f in s["fields"]:
            g = {k: copy.deepcopy(v) for k, v in f.items() if not k.startswith("_")}
            if f["type"] == "role_toggles":
                g["options"] = [{"value": a["role"], "label": agents.display_name(a["name"]),
                                 "persona": a["persona"]} for a in agents.AGENTS]
            if f.get("_needs") and f["apply"] == "live" and live_ok is not None and not live_ok(f["_needs"]):
                g["apply"] = "restart"
            fields.append(g)
        out.append({k: s[k] for k in ("id", "title", "help")} | {"fields": fields})
    return out


# ---------------------------------------------------------------- admin

def load_admin_token(path=None):
    """Read the admin token, creating it (chmod 600) on first run. -> (token, created)."""
    path = path or admin_token_path()
    try:
        with open(path) as f:
            tok = f.readline().strip()
        if len(tok) >= 16:
            if os.stat(path).st_mode & 0o077:
                os.chmod(path, 0o600)
            return tok, False
    except OSError:
        pass
    tok = secrets.token_urlsafe(24)
    atomic_write(path, (tok + "\n").encode(), 0o600)
    restrict_to_owner(path)
    return tok, True


def is_loopback(ip):
    try:
        a = ipaddress.ip_address(str(ip).split("%", 1)[0])
    except ValueError:
        return False
    if a.version == 6 and a.ipv4_mapped:
        a = a.ipv4_mapped
    return a.is_loopback


def _host_only(h):
    h = (h or "").strip().lower()
    if h.startswith("["):
        return h[1:].split("]", 1)[0]
    return h.rsplit(":", 1)[0] if h.count(":") == 1 else h


def is_admin(client_ip, headers, token):
    """Admin = matching X-Escapish-Admin token, or loopback. Loopback also needs a loopback Host header
    (defeats DNS rebinding) and, when the browser sends one, a same-origin Origin (defeats CSRF)."""
    got = (headers.get(ADMIN_HEADER) or "") if headers is not None else ""
    if got and token and hmac.compare_digest(got.strip().encode("utf-8", "replace"), token.encode()):
        return True
    if not is_loopback(client_ip):
        return False
    host = (headers.get("Host") or "") if headers is not None else ""
    hn = _host_only(host)
    if hn and hn != "localhost" and not is_loopback(hn):
        return False
    origin = (headers.get("Origin") or "") if headers is not None else ""
    if origin and origin != "null":
        o = urlparse(origin)
        if (o.netloc or "").lower() != host.strip().lower():
            return False
    elif origin == "null":
        return False
    return True


# ---------------------------------------------------------------- the controller

class Settings:
    """Owns settings.json, the admin token and live apply for one running server."""

    def __init__(self, cfg, cli=None, path=None, token_path=None):
        self.cfg = cfg
        self.path = path or settings_path()
        self.token_path = token_path or admin_token_path()
        self.lock = threading.Lock()
        self.cli = dict(cli or {})
        self.brain = self.world = None
        self.restart_fn = None
        self.data_path = None
        self.user, self.setup_done, self.load_errors = {}, False, {}
        # H33: stored entries this build cannot use are kept VERBATIM (never
        # applied to cfg) and rewritten on every save, so an update cannot
        # erase user data. migrated maps old key -> new key (from MIGRATIONS).
        self.kept, self.migrated = {}, {}
        self._test_lock = threading.Lock()
        # $ESCAPISH_CONFIG_DIR moves the default key file with it.
        if os.environ.get("ESCAPISH_CONFIG_DIR") and get_dotted(cfg, "llm.api_key_file",
                                                                DEFAULT_KEY_FILE) == DEFAULT_KEY_FILE:
            set_dotted(cfg, "llm.api_key_file", os.path.join(config_dir(), "llm.key"))
        self._load()
        for k, v in self.user.items():
            set_dotted(cfg, k, copy.deepcopy(v))
        for k, v in self.cli.items():
            set_dotted(cfg, k, v)
        self.boot = {k: copy.deepcopy(self.value(k)) for k in FIELDS if FIELDS[k]["type"] != "secret"}
        self.token = None

    # ---------------------------------------------------------- storage
    def _quarantine(self, why):
        """H33: move an unreadable settings.json aside; never destroy user data."""
        try:
            moved = "%s.corrupt-%d" % (self.path, int(time.time() * 1000))
            os.replace(self.path, moved)
            return moved
        except OSError:
            print("settings: %s %s; leaving it in place" % (self.path, why))
            return None

    def _h34_write_doc(self, doc):
        """Persist an H34 upgrade doc. On failure the values still apply for
        this run and the write is retried at the next start (idempotent)."""
        try:
            atomic_write(self.path, (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode(), 0o600)
            restrict_to_owner(self.path)
            self._seen_sig = self._disk_sig()
            return True
        except OSError as e:
            # H37 item 1: the ONE clear warning (values still apply this run
            # and the write is retried at the next start - idempotent).
            note_unwritable_config_dir(e, "settings.json")
            return False

    def _h34_missing_doc(self):
        """H34: settings.json does not exist. An existing install (admin.token
        or llm.key already in the config dir) gets the pre-H34 defaults stored
        once; a fresh config dir gets the new off defaults and the stamp only.
        Works the same on Windows config dirs (pure os.path joins)."""
        cdir = os.path.dirname(self.path) or config_dir()
        existing = any(os.path.isfile(os.path.join(cdir, n)) for n in ("admin.token", "llm.key"))
        doc = {"version": SETTINGS_VERSION,
               "values": dict(PRE_H34_DEFAULTS) if existing else {}}
        if existing:
            doc["setup_done"] = True
        self._h34_write_doc(doc)
        return doc

    def _h34_pin_doc(self, d):
        """H34: a pre-H34 settings.json (no version, or version 1) in an
        existing install. Store the pre-H34 defaults for the four keys H34
        changed, once, for every key the user never stored; then stamp the
        version. Stored values are never touched, and a key a MIGRATIONS
        rename would deliver is left to the migration."""
        vals = d.get("values") if isinstance(d.get("values"), dict) else {}
        delivered = {new for old, new in MIGRATIONS.items() if old in vals}
        added = {k: copy.deepcopy(v) for k, v in PRE_H34_DEFAULTS.items()
                 if k not in vals and k not in delivered}
        doc = dict(d)
        doc["values"] = dict(vals, **added)
        doc["version"] = SETTINGS_VERSION
        doc.setdefault("setup_done", True)  # an existing install finished setup long ago
        doc["saved_at"] = int(time.time())
        self._h34_write_doc(doc)
        return doc

    def _disk_sig(self):
        """(mtime_ns, size) of settings.json, or None when it is missing."""
        try:
            st = os.stat(self.path)
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    def _reload_if_changed(self):
        """Saves write the whole file from memory. If settings.json changed since this
        process last read or wrote it (edited by hand, or written by another server
        process), re-read it first, so a save never puts old values back. -> True if reloaded."""
        if self._disk_sig() == getattr(self, "_seen_sig", None):
            return False
        print("settings: %s changed on disk since it was loaded; re-reading it before saving" % self.path)
        self.user, self.kept, self.load_errors = {}, {}, {}
        self._load()
        for k, v in self.user.items():
            set_dotted(self.cfg, k, copy.deepcopy(v))
        return True

    def _load(self):
        self._seen_sig = self._disk_sig()
        try:
            with open(self.path) as f:
                d = json.load(f)
        except FileNotFoundError:
            # H34: no file yet. Fresh config dir -> version stamp (the new off
            # defaults apply); existing install (admin.token / llm.key) -> the
            # pre-H34 defaults get stored once.
            d = self._h34_missing_doc()
            if d is None:
                return
        except (OSError, ValueError) as e:
            # H33: a file this build cannot parse is moved aside (never silently
            # dropped), so the bytes survive for a newer build or manual recovery.
            moved = self._quarantine("unreadable (%s)" % type(e).__name__)
            self.load_errors["_file"] = "settings.json could not be read; kept as %s" % (
                os.path.basename(moved) if moved else "settings.json.corrupt-*")
            print("settings: %s" % self.load_errors["_file"])
            return
        if not isinstance(d, dict):
            moved = self._quarantine("malformed")
            self.load_errors["_file"] = "settings.json was not an object; kept as %s" % (
                os.path.basename(moved) if moved else "settings.json.corrupt-*")
            print("settings: %s" % self.load_errors["_file"])
            return
        ver = d.get("version")
        if not (isinstance(ver, int) and not isinstance(ver, bool) and ver >= SETTINGS_VERSION):
            # H34: pre-H34 file (no version, or version 1): pin once, then stamp.
            d = self._h34_pin_doc(d)
        # H34: setup completion is a stored flag now; a stamp-only file (fresh
        # dir) must not count as "setup done" or the first-run wizard never runs.
        self.setup_done = bool(d.get("setup_done"))
        vals = d.get("values") if isinstance(d.get("values"), dict) else {}
        for k, v in vals.items():
            orig = k
            if k in MIGRATIONS:  # H33: a renamed key carries its value to the new name
                k = MIGRATIONS[k]
                self.migrated[orig] = k
            f = FIELDS.get(k)
            if f is None or f["type"] == "secret" or f.get("_readonly"):
                # H33: kept verbatim (never applied to cfg) and rewritten on
                # every save, so an update cannot erase entries this build
                # cannot use. The user sees the reason in-game (load_errors).
                self.kept[orig] = v
                self.load_errors[orig] = "unknown or not storable"
                continue
            try:
                self.user[k], _ = validate(f, v)
            except ValueError as e:
                # H33: the stored value is kept verbatim too; a newer build may
                # understand it, and the user can fix it from the settings page.
                self.kept[orig] = v
                self.load_errors[orig] = "invalid for this version: %s" % e
        for k, e in self.load_errors.items():
            print("settings: keeping %s in %s as-is: %s" % (k[:64], self.path, e))

    def _save(self, user):
        # H33: entries kept verbatim ride along on every save, so a settings
        # PUT can never erase values this build could not load.
        values = dict(self.kept)
        values.update(user)
        doc = {"version": SETTINGS_VERSION, "setup_done": True, "saved_at": int(time.time()), "values": values}
        atomic_write(self.path, (json.dumps(doc, indent=2, sort_keys=True) + "\n").encode(), 0o600)
        restrict_to_owner(self.path)
        self._seen_sig = self._disk_sig()

    # ---------------------------------------------------------- wiring
    def attach(self, world=None, brain=None, data_path=None, restart_fn=None):
        self.world, self.brain, self.data_path, self.restart_fn = world, brain, data_path, restart_fn
        if world is not None:
            world.settings = self
        self._reconfigure_all()

    def ensure_token(self):
        # H37 item 1: an unwritable config dir never stops the server. The
        # token then lives in memory for this run only (loopback stays admin),
        # the console got ONE clear warning, and the Settings page shows why
        # nothing is saved via load_errors.
        try:
            self.token, created = load_admin_token(self.token_path)
        except OSError as e:
            self.token, created = None, False
            self.load_errors["storage"] = (
                "config dir %s is not writable (%s): settings and the admin token are NOT saved"
                " - set ESCAPISH_CONFIG_DIR to a writable folder" % (config_dir(), type(e).__name__))
            note_unwritable_config_dir(e, "settings and the admin token")
            return self.token, created
        lock_down_existing(os.path.dirname(self.token_path) or config_dir())
        return self.token, created

    def admin_url(self, scheme, bind, port):
        host = "[%s]" % bind if ":" in bind else bind
        if bind in ("0.0.0.0", "::", ""):
            host = "127.0.0.1"
        return "%s://%s:%d/#admin=%s" % (scheme, host, port, self.token)

    def is_admin(self, client_ip, headers):
        return is_admin(client_ip, headers, self.token)

    # ---------------------------------------------------------- values
    def key_path(self):
        p = os.environ.get("ESCAPISH_LLM_KEY_FILE") or get_dotted(self.cfg, "llm.api_key_file") or \
            os.path.join(config_dir(), "llm.key")
        return os.path.abspath(os.path.expanduser(p))

    def _key_file_set(self):
        try:
            with open(self.key_path()) as f:
                return bool(f.readline().strip())
        except OSError:
            return False

    def secret_state(self):
        inline = bool(get_dotted(self.cfg, "llm.api_key"))
        env = bool(os.environ.get(get_dotted(self.cfg, "llm.api_key_env") or "", ""))
        filed = self._key_file_set()
        source = "inline" if inline else "env" if env else "file" if filed else ""
        return {"set": filed or inline or env, "source": source}

    def value(self, key):
        f = FIELDS[key]
        if f["type"] == "secret":
            return self.secret_state()
        if key == "data_path" and self.data_path:
            return self.data_path
        return copy.deepcopy(get_dotted(self.cfg, key, copy.deepcopy(f.get("_default"))))

    def values(self):
        return {k: self.value(k) for k in FIELDS}

    def locked(self):
        out = {k: "command line" for k in self.cli if k in FIELDS}
        for k, env in ENV_LOCKS.items():
            if os.environ.get(env):
                out[k] = "env " + env
        if os.environ.get("ESCAPISH_LLM_KEY_FILE"):
            out.setdefault("llm.api_key", "env ESCAPISH_LLM_KEY_FILE (key file path)")
        return out

    def _target(self, needs):
        if needs == "brain":
            return self.brain
        if self.world is None:
            return None
        return getattr(self.world, needs, None)

    def _live_ok(self, needs):
        if needs in ("peers", "crew") and self._target(needs) is None:
            return True  # layer off: the value is just stored, used when it starts
        t = self._target(needs)
        return t is not None and callable(getattr(t, "reconfigure", None))

    def restart_required(self):
        out = []
        for k, f in FIELDS.items():
            if f["type"] == "secret" or f.get("_readonly") or k not in self.boot:
                continue
            live = f["apply"] == "live" and (not f.get("_needs") or self._live_ok(f["_needs"]))
            if not live and self.value(k) != self.boot[k]:
                out.append(k)
        return out

    def meta(self, client_ip=None, headers=None):
        return {"can_edit": self.is_admin(client_ip, headers) if headers is not None else False,
                "restart_required": self.restart_required(), "name": get_dotted(self.cfg, "name", "") or ""}

    def setup_needed(self):
        # H34: the file can exist as a bare version stamp (fresh dir), so the
        # stored setup_done flag is the only truth.
        return not self.setup_done

    def get(self, client_ip=None, headers=None):
        return {"schema": public_schema(self._live_ok), "values": self.values(),
                "restart_required": self.restart_required(),
                "can_edit": self.is_admin(client_ip, headers) if headers is not None else False,
                "locked": self.locked(), "setup_needed": self.setup_needed(),
                # H33: stored entries this build could not load, with the reason.
                # Shown as a visible notice on the Settings page (never the values).
                "load_errors": dict(self.load_errors),
                # H37 item 2: the dir actually in use (XDG/fallback aware), so
                # the banner, the admin and the native client can see it.
                "config_dir": config_dir()}

    # ---------------------------------------------------------- PUT
    def public_scan_active(self):
        """H43 item 1: True while any stored subnet includes public address space."""
        subs = self.values().get("subnets", [])
        if not isinstance(subs, list):
            return False
        for s in subs:
            try:
                n = ipaddress.ip_network(str(s).strip(), strict=False)
            except (ValueError, TypeError):
                continue
            if not is_local_net(n):
                return True
        return False

    def put(self, values, confirm_public=False):
        """Atomic: validate everything, persist, then apply in place. -> (http code, body).
        H43 item 1: confirm_public=True is the admin's explicit OK to save public ranges."""
        if not isinstance(values, dict):
            return 400, {"ok": False, "errors": {"values": "must be an object"}}
        errors, clean, warnings = {}, {}, {}
        locked = self.locked()
        for k, v in values.items():
            if k in SPECIAL_KEYS:
                if not isinstance(v, bool):
                    errors[k] = "must be true or false"
                continue
            f = FIELDS.get(k) if isinstance(k, str) else None
            if f is None:
                errors[str(k)[:80]] = "unknown setting"
                continue
            if k in locked:
                errors[k] = "set by " + locked[k]
                continue
            try:
                clean[k], w = validate(f, v)
                if w:
                    # H43 item 1: a public range warns; without the explicit confirm
                    # flag it is rejected (warn + confirm, never block: confirmed saves pass).
                    if not confirm_public:
                        errors[k] = w
                    else:
                        warnings[k] = w
            except ValueError as e:
                errors[k] = str(e)
        if errors:
            return 400, {"ok": False, "errors": errors, "values": self.values(),
                         "restart_required": self.restart_required()}
        with self.lock:
            self._reload_if_changed()
            secret = clean.pop("llm.api_key", Ellipsis)
            before = {k: self.user.get(k) for k in clean}
            new_user = dict(self.user, **clean)
            old_key = Ellipsis
            try:
                if secret is not Ellipsis:
                    old_key = self._write_key(secret)
                self._save(new_user)
            except OSError as e:
                if old_key is not Ellipsis:
                    try:
                        self._restore_key(old_key)
                    except OSError:
                        pass
                return 500, {"ok": False, "errors": {"_": "could not save settings (%s)" % type(e).__name__},
                             "values": self.values(), "restart_required": self.restart_required()}
            self.user, self.setup_done = new_user, True
            changed = ["%s: %s -> %s" % (k, json.dumps(before[k])[:120], json.dumps(clean[k])[:120])
                       for k in sorted(clean) if before[k] != clean[k]]
            if changed or secret is not Ellipsis:
                # an audit line per save, so a setting that "comes back" can be traced (never the key)
                print("settings: saved " + "; ".join(changed + (["llm.api_key: (changed)"] if secret is not Ellipsis else [])),
                      flush=True)
            for k in clean:  # H33: a fresh valid value replaces any kept-verbatim copy
                self.kept.pop(k, None)
                self.load_errors.pop(k, None)
            if secret is not Ellipsis:
                # H33: a new key (or an explicit clear) supersedes any kept inline copy
                self.kept.pop("llm.api_key", None)
                self.load_errors.pop("llm.api_key", None)
            for k, v in clean.items():
                set_dotted(self.cfg, k, copy.deepcopy(v))
            if secret is None and get_dotted(self.cfg, "llm.api_key"):
                set_dotted(self.cfg, "llm.api_key", "")  # clearing also drops an inline key for this run
            self._reconfigure_all()
        if secret is not Ellipsis and secret is not None and self.secret_state()["source"] not in ("file", ""):
            warnings["llm.api_key"] = "saved, but the %s key takes precedence" % self.secret_state()["source"]
        out = {"ok": True, "values": self.values(), "restart_required": self.restart_required(), "errors": {}}
        if warnings:
            out["warnings"] = warnings
        return 200, out

    def _write_key(self, secret):
        """Write or clear the key file. Returns the previous contents (bytes or None) for rollback."""
        p = self.key_path()
        try:
            with open(p, "rb") as f:
                old = f.read()
        except OSError:
            old = None
        if secret is None:
            if old is not None:
                os.unlink(p)
        else:
            atomic_write(p, (secret + "\n").encode(), 0o600)
            restrict_to_owner(p)
        return old

    def _restore_key(self, old):
        p = self.key_path()
        if old is None:
            if os.path.exists(p):
                os.unlink(p)
        else:
            atomic_write(p, old, 0o600)
            restrict_to_owner(p)

    def _reconfigure_all(self):
        for needs in ("brain", "peers", "agentic", "crew"):
            t = self._target(needs)
            fn = getattr(t, "reconfigure", None) if t is not None else None
            if callable(fn):
                try:
                    fn(self.cfg)
                except Exception as e:  # a live-apply bug must not take the server down
                    print("settings: %s.reconfigure failed: %s" % (needs, type(e).__name__))

    # ---------------------------------------------------------- actions
    def llm_test(self):
        b = self.brain
        model = (b.c.get("model") if b is not None else None) or ""
        if b is None:
            return {"ok": False, "model": model, "latency_ms": 0, "error": "no brain"}
        if not self._test_lock.acquire(blocking=False):
            return {"ok": False, "model": model, "latency_ms": 0, "error": "a test is already running"}
        try:
            t0 = time.monotonic()
            text, err = b.chat([{"role": "user", "content": "Reply with the single word: pong"}], max_tokens=16)
            ms = int((time.monotonic() - t0) * 1000)
            return {"ok": text is not None, "model": model, "latency_ms": ms, "error": err}
        finally:
            self._test_lock.release()

    def restart(self, delay=0.4):
        """Graceful re-exec in the background (so the HTTP reply gets out first)."""
        if self.restart_fn is None:
            return False

        def go():
            time.sleep(delay)
            self.restart_fn()

        threading.Thread(target=go, daemon=True, name="restart").start()
        return True

    # ---------------------------------------------------------- HTTP glue (world_server)
    def route(self, method, path, body, client_ip, headers):
        """-> (code, obj) for settings routes, or None when the path isn't ours."""
        if path == "/api/settings":
            if method == "GET":
                return 200, self.get(client_ip, headers)
            if method != "PUT":
                return 405, {"error": "use GET or PUT"}
            if not self.is_admin(client_ip, headers):
                return 403, {"error": "admin token required", "code": "admin_required"}
            if len(body) > MAX_BODY:
                return 413, {"error": "body too large"}
            try:
                payload = json.loads(body.decode() or "{}")
            except (ValueError, UnicodeDecodeError, RecursionError):
                return 400, {"ok": False, "errors": {"_": "body must be JSON"}}
            if not isinstance(payload, dict) or not isinstance(payload.get("values", {}), dict):
                return 400, {"ok": False, "errors": {"values": "body must be {\"values\": {key: value}}"}}
            return self.put(payload.get("values", {}), bool(payload.get("confirm_public", False)))
        if path == "/api/llm/test":
            if method != "POST":
                return 405, {"error": "use POST"}
            if not self.is_admin(client_ip, headers):
                return 403, {"error": "admin token required", "code": "admin_required"}
            return 200, self.llm_test()
        if path == "/api/server/restart":
            if method != "POST":
                return 405, {"error": "use POST"}
            if not self.is_admin(client_ip, headers):
                return 403, {"error": "admin token required", "code": "admin_required"}
            if not self.restart():
                return 503, {"error": "restart not available"}
            return 202, {"ok": True, "restarting": True}
        return None
