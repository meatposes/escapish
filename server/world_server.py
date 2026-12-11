#!/usr/bin/env python3
"""Escapish world server: runs the agents 24/7 and serves the client.

  python3 server/world_server.py [PORT] [--dir STATIC_DIR] [--bind ADDR]
                                  [--config FILE] [--data FILE] [--no-agents]
                                  [--tls-cert F --tls-key K]
                                  [--self-check] [--show-admin-link] [--allow-firewall]
                                  [--log-file PATH]

--self-check: preflight for this machine. Runs every probe recipe once through
the jail, checks the environment (config dir, Docker sandbox, LLM endpoint,
SearXNG, peer port), prints a redacted table and writes
<config dir>/selfcheck.json, then exits (0 = all critical items pass,
1 = a critical item failed, 2 = report not written). No server is started.

Routes (see docs/WORLD_CONTRACT.md):
  GET  /api/world, /api/events?since=N
  POST /api/chests/<id>/open|fix|accept, /api/away/seen
  GET  /api/llm/status, POST /api/chests/<id>/ask   (LLM brain, optional)
  POST /api/proposals/<id>/decide                    (agentic layer: once|always|deny)
  POST /api/proposals/<id>/rerule                    (agentic layer: re-ask after a failed ruling)
  POST /api/agentic/shapes/forget                    (agentic layer: forget an approved command shape)
  POST /api/rulebook/<amd-id>/decide, /api/rulebook/rollback, /api/rulebook/review, /api/quests/<id>/abandon
  GET/PUT /api/settings, POST /api/llm/test, POST /api/server/restart   (settings.py; writes need admin)
  GET  everything else -> static files from --dir (the Godot web export)
Stdlib only. Binds 127.0.0.1 by default. Settings/restart/pairing need admin (loopback or admin token).
"""
import email.utils
import gzip
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import tomllib
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from escapish import agentic as agentic_mod, agents, llm, peers as peers_mod, recipes, world as world_mod  # noqa: E402
from escapish import selfcheck as selfcheck_mod, settings as settings_mod  # noqa: E402
from escapish import quests as quests_mod, rulebook as rulebook_mod  # noqa: E402
from escapish import sealing as sealing_mod  # noqa: E402

_NUL_RE = re.compile(r"(\\+)u0000")


def _no_nul(text):
    """JSON text with every escaped NUL as a space. An odd run of backslashes before u0000 is an
    escape; an even run is a literal backslash followed by the letters u0000 (left alone)."""
    return _NUL_RE.sub(lambda m: m.group(1)[:-1] + " " if len(m.group(1)) % 2 else m.group(0), text)

# unpair is NOT dead: peers.reject() is its handler (state -> "seen", pairing key and
# ally shares cleared, "Unpaired from" logged) and the client's UNPAIR button posts it
# (world_model.gd / world_client.gd / test_blueprint.gd). Verified 2026-12-04 (H28 item 9).
PEER_RE = re.compile(r"^/api/peers/([A-Za-z0-9_-]+)/(pair|approve|reject|unpair)$")
CHEST_RE = re.compile(r"^/api/chests/([A-Za-z0-9_-]+)/(open|fix|accept|ask|reverify)$")
PROP_RE = re.compile(r"^/api/proposals/(prop-[0-9]{1,8})/decide$")
PROP_RERULE_RE = re.compile(r"^/api/proposals/(prop-[0-9]{1,8})/rerule$")  # H42 item 2
RULE_RE = re.compile(r"^/api/rulebook/(amd-[0-9]{1,8})/decide$")
QUEST_RE = re.compile(r"^/api/quests/(q-[0-9]{1,8})/abandon$")

# The ./escapish launcher and the client both expect 8099; the server default used to
# be 8090, so a bare `python3 world_server.py` served a port nothing talked to (H28 item 9).
DEFAULT_PORT = 8099


def parse_content_length(headers):
    """Content-Length, defensively (H28 item 2). -> (n, err): err is the HTTP status to
    answer with when the header is present but not a non-negative integer. Garbage used
    to crash int() (-> 500) and a negative value made read(n) swallow the whole stream."""
    raw = headers.get("Content-Length")
    if raw is None:
        return 0, None
    try:
        n = int(str(raw).strip())
    except ValueError:
        return 0, 400
    if n < 0:
        return 0, 400
    return n, None


DEFAULT_CONFIG = os.path.join(HERE, "escapish.toml")


def load_config(path):
    """Shipped defaults (server/escapish.toml) overlaid by the user's file."""
    cfg = {}
    for p in [DEFAULT_CONFIG] + ([path] if path and os.path.abspath(path) != os.path.abspath(DEFAULT_CONFIG) else []):
        if p and os.path.exists(p):
            with open(p, "rb") as f:
                over = tomllib.load(f)
            for k, v in over.items():
                cfg[k] = dict(cfg.get(k, {}), **v) if isinstance(v, dict) and isinstance(cfg.get(k), dict) else v
    return cfg


def recipe_counts():
    out = {}
    for r in recipes.RECIPES:
        out[r["district"]] = out.get(r["district"], 0) + 1
    return out


# --log-file: where stdout/stderr go when the server logs to a file. A Windows
# restart spawns a detached copy with NO console, so everything it prints
# afterwards is lost unless it is written to a file. The log is line-buffered
# and rotated once the active file reaches LOG_MAX_BYTES, keeping LOG_KEEP old
# files (server.log.1..3).
LOG_MAX_BYTES = 1024 * 1024  # 1 MB
LOG_KEEP = 3


def _log_owner_only(path):
    """Make a log file owner-only: strip inherited ACLs on Windows (chmod 600 is
    a no-op there), 0600 elsewhere. Never raises."""
    if os.name == "nt":
        settings_mod.restrict_to_owner(path)
    else:
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


class RotatingLog:
    """Line-buffered stand-in for sys.stdout/sys.stderr that rotates at
    LOG_MAX_BYTES, keeping LOG_KEEP old files, created owner-only. Used when the
    server runs with --log-file PATH."""

    def __init__(self, path):
        self.path = path
        self._open()

    def _open(self):
        d = os.path.dirname(os.path.abspath(self.path))
        if d and not os.path.isdir(d):
            os.makedirs(d, mode=0o700, exist_ok=True)
        self.f = open(self.path, "a", buffering=1, encoding="utf-8")
        _log_owner_only(self.path)

    def _rotate(self):
        # shift .1->.2->.3 (the oldest falls off), then current->.1, and reopen.
        self.f.close()
        for i in range(LOG_KEEP - 1, 0, -1):
            src = "%s.%d" % (self.path, i)
            if os.path.exists(src):
                os.replace(src, "%s.%d" % (self.path, i + 1))
        if os.path.exists(self.path):
            os.replace(self.path, self.path + ".1")
        self._open()

    def write(self, s):
        try:
            if os.path.getsize(self.path) >= LOG_MAX_BYTES:
                self._rotate()
        except OSError:
            pass
        return self.f.write(s)

    def flush(self):
        self.f.flush()

    def close(self):
        try:
            self.f.close()
        except Exception:
            pass

    def isatty(self):
        return False


def restart_process(argv, sockets):
    """Re-run this same command line. The listening sockets are closed first so
    the new process can bind: exec keeps the old file descriptors open, and on
    Windows os.execv is not a clean re-exec at all (new PID, the console
    detaches, the listening socket can stay held).

    Linux: os.execv replaces the image in place.
    Windows: spawn a detached copy (no console, new process group) and exit
    without further cleanup.
    """
    for s in sockets:
        try:
            s.close()
        except OSError:
            pass
    if os.name == "nt":
        # The detached child has no console: point it at a log file so its output
        # survives. A restart is a re-exec, so drop --show-admin-link: the token
        # already lives in its file, and re-printing it into a persistent log
        # (admin_link_line prints it only on create / --show-admin-link) would
        # leak it. Add --log-file only when the command line does not already set
        # one, so a second restart reuses the same path.
        argv = list(argv)
        while "--show-admin-link" in argv:
            argv.remove("--show-admin-link")
        if "--log-file" in argv:
            log_path = argv[argv.index("--log-file") + 1]
        else:
            log_path = os.path.join(settings_mod.config_dir(), "server.log")
            argv += ["--log-file", log_path]
        print("escapish: after restart the server logs to " + log_path, flush=True)
        # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP (winbase.h); the
        # attributes exist on Windows, the hex values are the fallback.
        subprocess.Popen(list(argv), close_fds=True,
                         creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x00000200)
                         | getattr(subprocess, "CREATE_NEW_DETACHED_PROCESS", 0x00000008))
        os._exit(0)
        return  # unreachable in production (os._exit); keeps the branch closed for tests
    os.execv(argv[0], list(argv))


def _same_origin(headers):
    """CSRF guard for play actions: a browser-sent Origin must match the Host we were reached at."""
    origin = headers.get("Origin") or ""
    if not origin:
        return True  # non-browser clients (curl, the native app) send none
    host = headers.get("Host") or ""
    return urlparse(origin).netloc.lower() == host.lower()


def make_handler(world, root, brain):
    class Handler(SimpleHTTPRequestHandler):
        def __init__(self, *a, **kw):
            super().__init__(*a, directory=root, **kw)

        def log_message(self, fmt, *args):
            if os.environ.get("ESCAPISH_VERBOSE_LOG"):
                super().log_message(fmt, *args)

        def _gzip_ok(self):
            return "gzip" in (self.headers.get("Accept-Encoding") or "").lower()

        def _json(self, code, obj, etag=None):
            # a NUL already stored in the world (older /proc reads, banners) becomes a space on the wire:
            # Godot's JSON parser warns on every one (~300 console errors a minute)
            data = _no_nul(json.dumps(obj, separators=(",", ":"))).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            if etag:
                self.send_header("ETag", etag)  # H39: /api/world conditional GET
            if len(data) > 2048 and self._gzip_ok():  # the world snapshot is ~250 KB; ~10x smaller gzipped
                data = gzip.compress(data, 5)
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Vary", "Accept-Encoding")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _static_gz(self, path):
            """Serve <file>.gz (written by `./escapish build web`) for big static files when the browser
            takes gzip: the 40 MB index.wasm is ~10 MB on the wire. 304 on an unchanged reload."""
            if not path.endswith((".wasm", ".pck", ".js")) or not self._gzip_ok():
                return False
            fs = self.translate_path(path)
            gz = fs + ".gz"
            try:
                st, gst = os.stat(fs), os.stat(gz)
            except OSError:
                return False
            if gst.st_mtime < st.st_mtime:
                return False  # stale .gz from an older export: serve the plain file
            lm = email.utils.formatdate(st.st_mtime, usegmt=True)
            ims = self.headers.get("If-Modified-Since")
            if ims:
                try:
                    if email.utils.parsedate_to_datetime(ims).timestamp() >= int(st.st_mtime):
                        self.send_response(304)
                        self.send_header("Last-Modified", lm)
                        self.end_headers()
                        return True
                except (TypeError, ValueError):
                    pass
            self.send_response(200)
            self.send_header("Content-Type", self.guess_type(fs))
            self.send_header("Content-Encoding", "gzip")
            self.send_header("Vary", "Accept-Encoding")
            self.send_header("Content-Length", str(gst.st_size))
            self.send_header("Last-Modified", lm)
            self.end_headers()
            with open(gz, "rb") as fh:
                while True:
                    chunk = fh.read(1 << 20)
                    if not chunk:
                        break
                    self.wfile.write(chunk)
            return True

        def end_headers(self):
            # Godot web export: keep the same-origin isolation headers harmless
            # for the single-threaded build; no-store so a re-export shows up.
            if not self.path.startswith("/api/"):
                self.send_header("Cache-Control", "no-cache")
            super().end_headers()

        def _settings_route(self, method, path, body):
            """Settings / admin routes (escapish/settings.py); None when not ours or settings aren't wired."""
            st = getattr(world, "settings", None)
            if st is None:
                return None
            return st.route(method, path, body, self.client_address[0], self.headers)

        def do_PUT(self):
            n, err = parse_content_length(self.headers)
            if err:
                return self._json(err, {"error": "bad Content-Length"})
            if n > settings_mod.MAX_BODY:
                return self._json(413, {"error": "body too large"})
            body = self.rfile.read(n) if n else b""
            r = self._settings_route("PUT", urlparse(self.path).path, body)
            return self._json(*r) if r is not None else self._json(404, {"error": "not found"})

        def do_GET(self):
            u = urlparse(self.path)
            r = self._settings_route("GET", u.path, b"")
            if r is not None:
                return self._json(*r)
            if u.path == "/api/world":
                # H39: ?since=<seq> serves a compact delta while the base snapshot is in the
                # ring; a stale base (or no since) serves the full snapshot. Full responses
                # carry an ETag; a matching If-None-Match (world unchanged) gets a 304.
                snap = world.snapshot()
                seq = int(snap.get("seq", 0))
                world.ring_store(seq, snap)
                etag = '"%d"' % seq
                st = getattr(world, "settings", None)
                since = -1  # -1 = "no since": serve full. 0 is a valid base (fresh world).
                try:
                    raw = parse_qs(u.query).get("since", [None])[0]
                    since = int(raw) if raw is not None else -1
                except ValueError:
                    since = -1
                if since >= 0:
                    old = world.ring_get(since)
                    if old is not None:
                        diff = world_mod.diff_snapshots(old, snap)
                        d: dict = {"seq": seq, "full": False, "base": since,
                                   "changed": diff.get("changed", {}), "removed": diff.get("removed", {}),
                                   "set": diff.get("set", {})}
                        if st is not None:  # per request: can_edit depends on who asks
                            set_ = dict(d["set"])
                            set_["settings_meta"] = st.meta(self.client_address[0], self.headers)
                            set_["setup_needed"] = st.setup_needed()
                            set_["public_scan"] = st.public_scan_active()  # H43 item 1: HUD flag
                            d["set"] = set_
                        return self._json(200, d, etag=etag)
                if st is not None:  # per request: can_edit depends on who asks
                    snap["settings_meta"] = st.meta(self.client_address[0], self.headers)
                    snap["setup_needed"] = st.setup_needed()
                    snap["public_scan"] = st.public_scan_active()  # H43 item 1: HUD flag
                if self.headers.get("If-None-Match") == etag:
                    self.send_response(304)
                    self.send_header("ETag", etag)
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                return self._json(200, snap, etag=etag)
            if u.path == "/api/events":
                try:
                    since = int(parse_qs(u.query).get("since", ["0"])[0])
                except ValueError:
                    since = 0
                return self._json(200, world.events_since(since))
            if u.path == "/api/llm/status":
                return self._json(200, brain.status())
            if u.path == "/api/lan-address":
                # H35 item f: the address OTHER PCs should use - the
                # default-route IPv4 (UDP connect trick), not adapter order.
                # a test PC advertised the Hyper-V NAT 172.19.80.1 while the
                # reachable address was 192.168.77.9.
                return self._json(200, {"address": default_route_ip()})
            if self._static_gz(u.path):
                return None
            return super().do_GET()

        def do_POST(self):
            # Cap before reading: a POST used to read an unbounded Content-Length (H28 item 2).
            n, err = parse_content_length(self.headers)
            if err:
                return self._json(err, {"error": "bad Content-Length"})
            if n > settings_mod.MAX_BODY:
                return self._json(413, {"error": "body too large"})
            body = self.rfile.read(n) if n else b""
            u = urlparse(self.path)
            r = self._settings_route("POST", u.path, body)
            if r is not None:
                return self._json(*r)
            pm = PEER_RE.match(u.path)
            if pm:
                st = getattr(world, "settings", None)
                if st is not None and not st.is_admin(self.client_address[0], self.headers):
                    return self._json(403, {"error": "admin token required (pairing from another machine)",
                                            "code": "admin_required"})
                if world.peers is None:
                    return self._json(503, {"error": "multiplayer is off ([peers] enabled = false)"})
                act = pm.group(2)
                if act == "pair":
                    return self._json(*world.peers.pair(pm.group(1)))
                if act == "approve":
                    return self._json(*world.peers.approve(pm.group(1)))
                return self._json(*world.peers.reject(pm.group(1)))
            m = CHEST_RE.match(u.path)
            if m and not _same_origin(self.headers):
                return self._json(403, {"error": "cross-site request refused"})
            if m:
                try:
                    payload = json.loads(body.decode() or "{}")
                except ValueError:
                    return self._json(400, {"error": "body must be JSON"})
                if not isinstance(payload, dict):
                    payload = {}
                if m.group(2) == "ask":
                    # asking spends LLM budget: admin only, same gate as proposals (H28 item 9)
                    st = getattr(world, "settings", None)
                    if st is not None and not st.is_admin(self.client_address[0], self.headers):
                        return self._json(403, {"error": "admin token required", "code": "admin_required"})
                    c = world.find_chest(m.group(1))
                    if c is None:
                        return self._json(404, {"error": "no such chest"})
                    persona = agents.owner_persona(c)
                    text, err = brain.ask(persona, c, str(payload.get("question", "")))
                    if text is None:
                        return self._json(503, {"error": err})
                    return self._json(200, {"answer": text, "persona": persona})
                if m.group(2) == "reverify":
                    # H30: re-runs T1-only probes through the existing run paths (sealing);
                    # same admin gate as ask; the CSRF guard above already covers this route.
                    st = getattr(world, "settings", None)
                    if st is not None and not st.is_admin(self.client_address[0], self.headers):
                        return self._json(403, {"error": "admin token required", "code": "admin_required"})
                    return self._json(*sealing_mod.reverify(world, m.group(1)))
                code, obj = world.chest_action(m.group(1), m.group(2), payload.get("justification"))
                return self._json(code, obj)
            if u.path == "/api/proposals/decide-batch":
                # same human gate as a single decision; only REF HOUND-approved T0-T2 are ever touched
                st = getattr(world, "settings", None)
                if st is not None and not st.is_admin(self.client_address[0], self.headers):
                    return self._json(403, {"error": "admin token required to decide proposals",
                                            "code": "admin_required"})
                if world.agentic is None:
                    return self._json(503, {"error": "the agentic layer is off ([agentic] / no LLM key)"})
                try:
                    payload = json.loads(body.decode() or "{}")
                except ValueError:
                    return self._json(400, {"error": "body must be JSON"})
                ids = payload.get("ids") if isinstance(payload, dict) else None
                if ids is not None and not (isinstance(ids, list) and all(isinstance(i, str) for i in ids)):
                    return self._json(400, {"error": "ids must be a list of proposal ids"})
                return self._json(*world.agentic.props.decide_batch(str((payload or {}).get("choice", "")), ids))
            pr = PROP_RERULE_RE.match(u.path)
            if pr:
                # H42 item 2: re-ask the Referee after a failed ruling; same admin gate as /decide.
                st = getattr(world, "settings", None)
                if st is not None and not st.is_admin(self.client_address[0], self.headers):
                    return self._json(403, {"error": "admin token required to decide proposals",
                                            "code": "admin_required"})
                if world.agentic is None:
                    return self._json(503, {"error": "the agentic layer is off ([agentic] / no LLM key)"})
                return self._json(*world.agentic.props.rerule(pr.group(1)))
            if u.path == "/api/agentic/shapes/forget":
                # H48 item 1: the player forgets an approved command shape. Same admin gate
                # as /decide (it loosens a future approval), same CSRF surface.
                st = getattr(world, "settings", None)
                if st is not None and not st.is_admin(self.client_address[0], self.headers):
                    return self._json(403, {"error": "admin token required to forget a shape",
                                            "code": "admin_required"})
                if world.agentic is None:
                    return self._json(503, {"error": "the agentic layer is off ([agentic] / no LLM key)"})
                try:
                    payload = json.loads(body.decode() or "{}")
                except ValueError:
                    return self._json(400, {"error": "body must be JSON"})
                if not isinstance(payload, dict):
                    return self._json(400, {"error": "body must be a JSON object"})
                prop = payload.get("prop") if isinstance(payload.get("prop"), str) else None
                key = payload.get("shape") if isinstance(payload.get("shape"), str) else None
                return self._json(*world.agentic.props.forget_shape(prop=prop, shape_key=key))
            pr = PROP_RE.match(u.path)
            if pr:
                # The human safety gate: only an admin may approve what the crew runs (blocks CSRF + LAN visitors).
                st = getattr(world, "settings", None)
                if st is not None and not st.is_admin(self.client_address[0], self.headers):
                    return self._json(403, {"error": "admin token required to decide proposals",
                                            "code": "admin_required"})
                if world.agentic is None:
                    return self._json(503, {"error": "the agentic layer is off ([agentic] / no LLM key)"})
                try:
                    payload = json.loads(body.decode() or "{}")
                except ValueError:
                    return self._json(400, {"error": "body must be JSON"})
                if not isinstance(payload, dict):
                    return self._json(400, {"error": "body must be a JSON object"})
                note = payload.get("note")
                return self._json(*world.agentic.props.decide(pr.group(1), str(payload.get("choice", "")),
                                                              note if isinstance(note, str) else None))
            if u.path.startswith("/api/rulebook/") or QUEST_RE.match(u.path):
                return self._json(*self._rulebook_route(u.path, body))
            if u.path == "/api/away/seen":
                if not _same_origin(self.headers):
                    return self._json(403, {"error": "cross-origin POST"})
                world.away_seen()
                return self._json(200, {"ok": True})
            return self._json(404, {"error": "not found"})

        def _rulebook_route(self, path, body):
            """Rulebook decisions / rollback / Council review, quest abandon (docs/GAME_SYSTEMS.md §4-6)."""
            st = getattr(world, "settings", None)
            if st is not None and not st.is_admin(self.client_address[0], self.headers):
                return 403, {"error": "admin token required", "code": "admin_required"}
            try:
                payload = json.loads(body.decode() or "{}")
            except ValueError:
                return 400, {"error": "body must be JSON"}
            if not isinstance(payload, dict):
                return 400, {"error": "body must be a JSON object"}
            rm, qm = RULE_RE.match(path), QUEST_RE.match(path)
            if rm:
                return rulebook_mod.decide(world, rm.group(1), str(payload.get("choice", "")), payload.get("edit"))
            if path == "/api/rulebook/rollback":
                return rulebook_mod.rollback(world, payload.get("version"))
            if path == "/api/rulebook/review":
                return 200, rulebook_mod.review(world, brain, getattr(world, "cfg", None) or {}, force=True)
            if qm:
                return quests_mod.abandon(world, qm.group(1))
            return 404, {"error": "not found"}

    return Handler


def admin_link_line(sett, scheme, bind, port, created, show):
    """The admin link line. The token URL is printed when the token is first
    created, or when the user passes --show-admin-link; otherwise a pointer to
    the token file (the token itself is not re-printed on every startup)."""
    # H37 item 1: no saved token when the config dir is unwritable (the
    # default keeps stubs without .token on the old path).
    if getattr(sett, "token", "set") is None:
        return "admin: no token saved (config dir not writable; see the warning above)"
    if created or show:
        return "admin URL (settings; keep private, loopback is admin anyway): " + sett.admin_url(scheme, bind, port)
    return "admin link: run with --show-admin-link (token file: ~/.config/escapish/admin.token)"


def firewall_argv(port):
    """The two netsh rules --allow-firewall applies (TCP + UDP on the peer port)."""
    base = ["netsh", "advfirewall", "firewall", "add", "rule", "name=Escapish peers",
            "dir=in", "action=allow", "profile=private"]
    return [base + ["protocol=TCP", "localport=%d" % port],
            base + ["protocol=UDP", "localport=%d" % port]]


def firewall_apply(port, run=None):
    """--allow-firewall: add inbound peer-port rules on Windows. Best-effort:
    the rules need an elevated prompt, so a failure is printed, not fatal."""
    if os.name != "nt":
        return ["skipped: --allow-firewall is a Windows feature (netsh)"]
    run = run or subprocess.run
    out = []
    for argv in firewall_argv(port):
        try:
            p = run(argv, capture_output=True, timeout=15)
            txt = ((p.stdout or "") + (p.stderr or "")).strip()
            out.append("%s: %s" % (" ".join(argv[5:8]), txt[:160] or ("rc=%d" % p.returncode)))
        except (OSError, subprocess.TimeoutExpired) as e:
            out.append("%s: %s (run the prompt as Administrator and retry)" % (" ".join(argv[5:8]), type(e).__name__))
    return out


def may_auto_tls(bind):
    """H35 item a - one clear rule: a loopback bind NEVER auto-TLSes.

    The native client starts the bundled server on 127.0.0.1 while LAN share
    is off; a cert minted by an earlier LAN session must not turn that into
    an HTTPS endpoint the client cannot reach. LAN and wildcard binds keep
    the H16 behaviour (use the minted cert automatically). Explicit
    --tls-cert/--tls-key flags are unaffected and always honoured.
    """
    b = (bind or "").strip().lower()
    if b in ("", "0.0.0.0", "::"):
        return True
    if b in ("localhost", "::1") or b.startswith("127."):
        return False
    return True


def server_info_path():
    """The config-dir marker file (H35 item c)."""
    return os.path.join(settings_mod.config_dir(), "server.running")


def write_server_info(port, scheme, bind):
    """Leave the marker: who serves this config dir, on which port, with
    which scheme. Atomic and owner-only; removal is pid-guarded. H37 item 1:
    best-effort - an unwritable config dir is ONE clear warning, never a crash."""
    info = {"pid": os.getpid(), "port": int(port), "scheme": scheme, "bind": bind}
    try:
        settings_mod.atomic_write(server_info_path(), json.dumps(info).encode("utf-8"))
    except OSError as e:
        settings_mod.note_unwritable_config_dir(e, "the server.running marker (server discovery)")


def read_server_info():
    """The marker as a dict, or None when missing, corrupt, or without a pid."""
    try:
        with open(server_info_path(), "r", encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not data.get("pid"):
        return None
    return data


def remove_server_info(pid=None):
    """Remove the marker - only when it describes THIS server. The pid guard
    never deletes a manually started ./start.sh's record, nor a marker a
    re-spawned server already rewrote. False = not ours or already gone."""
    if pid is None:
        pid = os.getpid()
    info = read_server_info()
    if info is None or int(info.get("pid", -1)) != int(pid):
        return False
    try:
        os.remove(server_info_path())
        return True
    except OSError:
        return False


def default_route_ip():
    """The IPv4 the OS picks for outbound traffic (UDP connect trick - no
    packet leaves the machine). "" when there is no route. This is the
    address other PCs should use; adapter order is NOT."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 53))
        return s.getsockname()[0]
    except OSError:
        return ""
    finally:
        s.close()


def brain_banner(bs, api_key_env=""):
    """H37 item 6: the one honest startup line about the brain. The old
    empty fragments ("model= endpoint= key=NO (set )") are gone: say what
    is actually true. Pure function of brain.status() - tested directly."""
    if bs.get("enabled"):
        return "brain: on model=%s endpoint=%s key=%s" % (
            bs.get("model") or "default", bs.get("endpoint"),
            "yes" if bs.get("has_key") else "NO (set %s)" % (api_key_env or "the key in Settings"))
    if bs.get("endpoint") or bs.get("model") or bs.get("has_key"):
        return "brain: off (configured but disabled; enable it in Settings)"
    return "brain: off (not configured; set it in Settings)"


def main(argv):
    port, root, bind = DEFAULT_PORT, os.path.join(HERE, "..", "web_build"), "127.0.0.1"
    cfg_path = os.environ.get("ESCAPISH_CONFIG", DEFAULT_CONFIG)
    data_path = None
    cert = key = None
    log_file = None
    run_agents = True
    self_check = False
    show_admin = False
    allow_fw = False
    i = 0
    while i < len(argv):
        a = argv[i]
        if a in ("--dir", "--bind", "--config", "--data", "--tls-cert", "--tls-key", "--log-file"):
            v = argv[i + 1]
            if a == "--dir":
                root = v
            elif a == "--bind":
                bind = v
            elif a == "--config":
                cfg_path = v
            elif a == "--tls-cert":
                cert = v
            elif a == "--tls-key":
                key = v
            elif a == "--log-file":
                log_file = v
            else:
                data_path = v
            i += 2
            continue
        elif a == "--self-check":
            self_check = True
        elif a == "--show-admin-link":
            show_admin = True
        elif a == "--allow-firewall":
            allow_fw = True
        elif a == "--no-agents":
            run_agents = False
        elif a.isdigit():
            port = int(a)
        else:
            print("unknown argument: " + a)
            return 2
        i += 1
    # --log-file: from here on, stdout/stderr go to that file (line-buffered,
    # rotated at 1 MB, owner-only). On a Windows restart the detached child has no
    # console, so this is what keeps its output from being lost. The first
    # interactive start passes no --log-file and keeps printing to the console.
    if log_file:
        _lg = RotatingLog(log_file)
        sys.stdout = _lg
        sys.stderr = _lg
    cfg = load_config(cfg_path)
    # ~/.config/escapish/settings.json overlays shipped + --config; CLI flags win (docs/GAME_SYSTEMS.md §2).
    sett = settings_mod.Settings(cfg, cli={"data_path": data_path} if data_path else None)
    if self_check:
        return selfcheck_mod.run(cfg)
    data_path = os.path.expanduser(data_path or cfg.get("data_path", "~/.local/share/escapish/world.json"))
    world = world_mod.World(data_path, recipe_count=recipe_counts())
    brain = llm.Brain(cfg)
    llm.load_personas([os.path.join(HERE, "..", "game", "content", "companions"),
                       os.path.join(HERE, "personas")])
    world.brain_status = brain.status
    world.emit("host", "World server online")
    stop = threading.Event()
    ag = None
    if run_agents and agentic_mod.wanted(cfg, brain):
        ag = agentic_mod.Agentic(world, cfg, brain)
    elif run_agents:
        agentic_mod.retire(world)
    if run_agents:
        stop, _ = agents.start(world, cfg, brain=brain, agentic=ag)
    if ag is not None:
        ag.start(stop)
    if (cfg.get("peers") or {}).get("enabled", True) and run_agents:
        peers_mod.Peers(world, cfg).start()
    world.cfg = cfg  # the Rules Council reads [rulebook] live (settings update cfg in place)
    rulebook_mod.sync(world)
    if run_agents:
        rulebook_mod.start(world, cfg, brain, stop)

    def saver():
        while not stop.wait(3.0):
            world.save()

    threading.Thread(target=saver, daemon=True).start()
    def restart():
        """POST /api/server/restart: save, then re-exec the same command line
        (Linux: os.execv in place; Windows: detached copy + exit - see
        restart_process)."""
        stop.set()
        world.save(force=True)
        sys.stdout.flush()
        argv = list(getattr(sys, "orig_argv", None) or [sys.executable] + sys.argv)
        socks = [httpd.socket]
        p = getattr(world, "peers", None)
        if p is not None:
            if getattr(p, "tcp_srv", None) is not None:
                socks.append(p.tcp_srv.socket)
            if getattr(p, "udp", None) is not None:
                socks.append(p.udp)
        restart_process(argv, socks)

    sett.attach(world=world, brain=brain, data_path=data_path, restart_fn=restart)
    root = os.path.abspath(root)
    # Retry the bind for up to ~10 s: after a restart the old listener was
    # closed, but the port can still linger in TIME_WAIT.
    httpd = peers_mod.bind_with_retry(lambda: ThreadingHTTPServer((bind, port), make_handler(world, root, brain)))
    # H16: the native client mints a LAN certificate in the config dir; use it
    # automatically when no --tls-* flag was given (a manual --bind launch
    # then also serves HTTPS).
    if not (cert and key) and may_auto_tls(bind):
        # H35 item a: a loopback bind NEVER auto-TLSes - the cert an earlier
        # LAN share minted into the config dir must not lock the client out of
        # its own server (STOP SHARING -> endless connect loop on a test PC).
        cert, key = settings_mod.lan_tls_paths()
    scheme = "http"
    if cert and key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        scheme = "https"
    # H35 item c: the marker lets any client (including one that lost its pid
    # record after a Windows restart self-restart) re-find this server: pid,
    # port, scheme, bind. Removed on shutdown, pid-guarded.
    write_server_info(port, scheme, bind)
    bs = brain.status()
    print(brain_banner(bs, brain.c.get("api_key_env") or ""), flush=True)
    print("escapish world server: " + scheme + "://%s:%d  static=%s  data=%s  agents=%s" %
          (bind, port, root, data_path, "on" if run_agents else "off"), flush=True)
    # H37 item 2: state which config dir is actually in use (XDG/fallback aware).
    print("config: " + settings_mod.config_dir(), flush=True)
    if allow_fw:
        for line in firewall_apply(int((cfg.get("peers") or {}).get("port") or 8098)):
            print("firewall: " + line, flush=True)
    _, created = sett.ensure_token()
    print(admin_link_line(sett, scheme, bind, port, created, show_admin), flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        remove_server_info()
        stop.set()
        world.save(force=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
