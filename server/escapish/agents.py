"""Agents: independent workers that walk the blueprint and run probes.

Each agent owns a role (a slice of the recipe catalog) and loops forever:
  pick task -> walk to where it applies -> probe -> think -> world.apply.
Task priority: the human's verify requests > never-run recipes > role
extras (CVE research for FS, neighbor discovery for NET) > due refreshes.
Pacing is wall-clock (idle-game feel); tests run with Pace(0).
"""
import os
import threading
import time
import urllib.error

from . import addrs, exploitfeed, jail, layout, netscan, recipes, research, rulebook, tlsprobe

def _user():
    import getpass
    try:
        return getpass.getuser()
    except Exception:
        return ""


def _fixed_once(w):
    return bool(w.s.get("fixed_once"))


def _services_mapped(w):
    return "services" in w.s["runs"] and "processes" in w.s["runs"]


def _can_read_logs(w):
    if os.name == "nt":
        return bool(w.s["data"].get("me_admin"))
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return True
    return _user() in ((w.s["data"].get("groups") or {}).get("adm") or [])


def _exposed_port(w):
    return any(p.get("exposure") != "local" for p in w.s["data"].get("listening") or [])


def _packages_known(w):
    return bool(w.s["data"].get("packages")) or (os.name == "nt" and "services" in w.s["runs"])


# The crew. The first four are the founding party; the rest join when the
# world makes them useful (idle-game progression, all triggered by REAL state).
AGENTS = [
    {"id": "agent-01", "name": "CVE GREMLIN", "role": "fs", "persona": "cve_gremlin", "home": "filesystem"},
    {"id": "agent-02", "name": "NOODLE", "role": "net", "persona": "noodle", "home": "network"},
    {"id": "agent-03", "name": "DAEMON FAMILIAR", "role": "os", "persona": "daemon_familiar", "home": "kernel"},
    {"id": "agent-04", "name": "ENV VAR HOARDER", "role": "svc", "persona": "env_var_hoarder", "home": "containers"},
    {"id": "agent-05", "name": "TLS TORTOISE", "role": "tls", "persona": "tls_tortoise", "home": "network",
     "trigger": _exposed_port, "hint": "joins when a port faces the network", "slow": 2.0},
    {"id": "agent-06", "name": "CRON CUCKOO", "role": "sched", "persona": "cron_cuckoo", "home": "schedule",
     "trigger": _services_mapped, "hint": "joins once services are mapped"},
    {"id": "agent-07", "name": "PATCH OWL", "role": "patch", "persona": "patch_owl", "home": "filesystem",
     "trigger": _packages_known, "hint": "joins once packages are inventoried"},
    {"id": "agent-08", "name": "LOG MOTH", "role": "logs", "persona": "log_moth", "home": "logs",
     "trigger": _can_read_logs, "hint": "joins if your account can read logs (adm group)"},
    {"id": "agent-09", "name": "ZOMBIE PROCESS", "role": "reaper", "persona": "zombie_process", "home": "services",
     "trigger": _fixed_once, "hint": "rises the first time you mark a fix", "verifier": True},
]


class Pace:
    def __init__(self, scale=1.0):
        self.walk, self.probe, self.think, self.gap, self.idle = (1.6 * scale, 1.4 * scale, 1.2 * scale,
                                                                  0.8 * scale, 8.0 * scale)
        self.detail_every = 1.5 * scale


def _facing(x0, y0, x1, y1):
    sx, sy = (x1 - x0) - (y1 - y0), (x1 - x0) + (y1 - y0)
    if abs(sx) < 1e-6 and abs(sy) < 1e-6:
        return None
    return ("s" if sy >= 0 else "n") + ("e" if sx >= 0 else "w")


class Agent(threading.Thread):
    def __init__(self, world, spec, config, pace, stop, opener=None, brain=None, agentic=None):
        super().__init__(daemon=True, name=spec["id"])
        self.brain = brain
        self.agentic = agentic  # agentic.Agentic: brain steps between deterministic tasks (None = off)
        self.w, self.spec, self.cfg, self.pace, self.stop = world, spec, config, pace, stop
        self.retired = threading.Event()  # per-agent stop: reconfigure retires one seat without halting the crew
        if spec.get("slow"):
            self.pace = Pace(1.0)
            for k in ("walk", "probe", "think", "gap", "idle", "detail_every"):
                setattr(self.pace, k, getattr(pace, k) * spec["slow"])
        self.opener = opener or research.default_opener
        self.recipes = [r for r in recipes.RECIPES if r["role"] == spec["role"]]
        self.ids = {r["id"] for r in self.recipes}
        home = "self:" + spec["home"]
        st = world.s["agents"].get(spec["id"], {})
        cx, cy = layout.center(world.s["districts"][home])
        world.set_agent(spec["id"], name=spec["name"], role=spec["role"], persona=spec["persona"],
                        x=st.get("x", cx), y=st.get("y", cy), facing=st.get("facing", "se"), state="idle",
                        bubble=None, thought=st.get("thought", ""), district=st.get("district", home))

    # ---------------------------------------------------------------- loop
    def run(self):
        while not self.stop.is_set() and not self.retired.is_set():
            try:
                did = self.step()
            except Exception as e:  # an agent never dies; it reports and carries on
                import traceback
                traceback.print_exc()
                self.w.emit("agent", "%s stumbled: %s" % (self.spec["name"], e), self.spec["id"])
                did = False
            self._sleep(self.pace.gap if did else self.pace.idle)

    def _sleep(self, s):
        if s <= 0:
            return
        end = time.time() + s
        while not self.stop.is_set() and not self.retired.is_set():
            left = end - time.time()
            if left <= 0:
                return
            self.stop.wait(min(0.25, left))

    def retire(self):
        """Stop just this seat (a live role toggle); the thread exits at its next wake, <= 0.25s."""
        self.retired.set()

    def step(self):
        """Pick and run one task. -> True if work was done."""
        now = self.w.clock()
        claim = set(recipes.BY_ID) | {"research"} if self.spec.get("verifier") else \
            self.ids | ({"research"} if self.spec["role"] == "fs" else set())
        if self.spec.get("verifier") or not self.w.has_verifier():
            v = self.w.take_verify(claim)
        else:
            v = self.w.take_verify(set(t for t in claim if t.startswith("tls:")))
        if v:
            return self._verify(v)
        data = self.w.data()
        runs = self.w.s["runs"]
        for r in self.recipes:
            if r["id"] not in runs and self._ready(r, data):
                return self.run_recipe(r, data)
        if self.agentic is not None and self.agentic.brain_step(self):  # think, follow leads, propose
            return True
        if self.spec["role"] == "fs" and self._research(data):
            return True
        if self.spec["role"] == "net" and self._allies(data):
            return True
        if self.spec["role"] == "net" and self._neighbors(data):
            return True
        if self.spec["role"] == "tls" and self._tls(data):
            return True
        due = [r for r in self.recipes if self._ready(r, data) and now - runs[r["id"]]["t"] >= rulebook.every(self.w, r)]
        if due:
            due.sort(key=lambda r: runs[r["id"]]["t"])
            return self.run_recipe(due[0], data)
        self.w.set_agent(self.spec["id"], state="idle", bubble=None)
        return False

    def _ready(self, r, data):
        req = r.get("requires")
        if not req:
            return True
        return bool(data.get(req))

    def _verify(self, rid):
        if rid.startswith("tls:"):
            return self._tls(self.w.data(), only=rid[4:])
        if rid.startswith("nb:"):
            return False
        if rid == "research":
            return self._research(self.w.data(), force=True)
        r = recipes.BY_ID.get(rid)
        return self.run_recipe(r, self.w.data(), verifying=True) if r else False

    # ---------------------------------------------------------------- motion
    def _goal(self, district_id, src):
        s = self.w.s
        for b in s["buildings"].values():
            if b.get("src") == src and not b.get("gone"):
                return b["x"] + b["w"] / 2.0, b["y"] + b["h"] + 0.35
        d = s["districts"].get(district_id)
        if d is None:
            return None
        nf = layout.next_free(d, 1)
        return (nf[0]["x"], nf[0]["y"] + 0.6) if nf else layout.center(d)

    def walk_to(self, district_id, src, bubble=None):
        tgt = self._goal(district_id, src)
        a = self.w.s["agents"][self.spec["id"]]
        if tgt:
            f = _facing(a["x"], a["y"], tgt[0], tgt[1]) or a.get("facing", "se")
            self.w.set_agent(self.spec["id"], state="walking", x=round(tgt[0], 2), y=round(tgt[1], 2), facing=f,
                             bubble=bubble, district=district_id)
            self._sleep(self.pace.walk)

    # ---------------------------------------------------------------- recipes
    def run_recipe(self, r, data, verifying=False):
        did = "self:" + r["district"]
        argvs = recipes.argvs_for(r, data)
        self.walk_to(did, r["id"])
        shown = " ".join(argvs[0])[:28] if argvs else r["id"]
        self.w.set_agent(self.spec["id"], state="verifying" if verifying else "probing", bubble=shown)
        t0 = time.monotonic()
        results = [jail.run(a) for a in argvs]
        self._sleep(max(0.0, self.pace.probe - (time.monotonic() - t0)))
        self.w.set_agent(self.spec["id"], state="thinking", bubble="???", thought=r["why"])
        self._sleep(self.pace.think)
        upd = r["parse"](results, data)
        if r["id"] == "packages":
            self._repatch_vulns(data, upd)
        new = self.w.apply(r["id"], upd, self.spec["id"], r["district"]) or []
        self.w.set_agent(self.spec["id"], state="idle", bubble=None,
                         thought="%s\n> %s" % (r["why"], upd.get("say", "")))
        self._narrate(r, upd, new)
        if r["id"] == "listen" and os.name != "nt":  # sshd drop-ins are discovered by listing the dir
            self._sshd_dropins()
        return True

    def _narrate(self, r, upd, new_chests):
        """Persona voice via the LLM brain - only when something worth saying happened."""
        if not self.brain or not new_chests:
            return
        with self.w.lock:
            titles = ["[%s] %s" % (self.w.s["chests"][c]["severity"], self.w.s["chests"][c]["title"])
                      for c in new_chests if c in self.w.s["chests"]]
        aid, name = self.spec["id"], self.spec["name"]

        def done(text):
            self.w.set_agent(aid, thought=text, said=text)
            self.w.emit("say", "%s: %s" % (name, text), aid)

        self.brain.narrate(self.spec["persona"], "\n".join(titles + ["", upd.get("say", "")]), r["why"], done)

    def _sshd_dropins(self):
        res = jail.run(["ls", "/etc/ssh/sshd_config.d"])
        files = ["/etc/ssh/sshd_config.d/" + f for f in res["out"].split() if f.endswith(".conf")] if res["ok"] else []
        with self.w.lock:
            self.w.s["data"]["_sshd_dropins"] = files[:8]

    # ---------------------------------------------------------------- research (FS agent)
    def _research(self, data, force=False):
        if not self.cfg.get("research", True):
            return False
        srcs = research.sources(data)
        if not srcs:
            return False
        counts = {}
        for s, _e, p in srcs:
            counts[s] = counts.get(s, 0) + len(p)
        # Inventory-only sources (snap: OSV has no Snap ecosystem) are counted but never queried.
        with_eco = [(s, e, p) for s, e, p in srcs if e and p and not research.inventory_only(s)]
        rs = data.get("research") or {}
        eco = research.ecosystem(data.get("os"))
        now = self.w.clock()
        if not with_eco:
            if rs.get("status") != "unsupported":
                self._set_research(dict(rs, status="unsupported", sources=counts),
                                   "No CVE feed for this OS yet")
            return False
        stale = now - rs.get("batched_at", 0) > self.cfg.get("research_every", 12 * 3600)
        if force or stale or rs.get("eco") != eco or rs.get("sources") != counts:
            return self._research_batch(data, with_eco, counts)
        # H45 item 1: rank by real-world exploitation - one paced tick of the
        # exploit feeds (CISA KEV + FIRST EPSS), cached daily in research state.
        ex = rs.get("exploit") or {}
        cves = sorted({c for ids in (rs.get("hits") or {}).values()
                       for c in (exploitfeed.cve_of(i) for i in ids) if c})
        if exploitfeed.due(ex, now, cves):
            return self._research_exploit(rs, ex, cves)
        pending = [i for ids in rs.get("hits", {}).values() for i in ids if i not in rs.get("details", {})]
        if pending:
            return self._research_details(data, eco, rs, pending[:8])
        return False

    def _set_research(self, rs, say, ran=True):
        data = self.w.data()
        pkgs = data.get("packages") or {}
        meta = rs.get("hitmeta") or {}
        # Mark inventory-only sources (snap) so the client can show "inventory only" instead of a live count.
        counts = rs.get("sources") or {}
        stamped = dict(rs, inventory_only=sorted(s for s in counts if research.inventory_only(s)))
        vulns = {}
        for key, ids in rs.get("hits", {}).items():
            m = meta.get(key)
            name, ver = (m["name"], m["version"]) if m else (key, pkgs.get(key, "?"))
            vulns[key] = research.fold(name, ver, ids, rs.get("details", {}))
        self.w.apply("research", {"data": {"research": stamped, "vulns": vulns}, "say": say}, self.spec["id"], None)

    def _research_batch(self, data, srcs, counts):
        self.walk_to("self:filesystem", "packages", bubble="OSV.dev")
        n_all = sum(len(p) for _s, _e, p in srcs)
        self.w.set_agent(self.spec["id"], state="probing", bubble="querying OSV.dev",
                         thought="Matching %d packages across %d sources against published advisories."
                         % (n_all, len(srcs)))
        hits, meta = {}, {}
        try:
            for source, eco, pkgs in srcs:
                names = research.order_packages(pkgs) if source == "dpkg" else sorted(pkgs)
                for i in range(0, len(names), 200):
                    r = research.query_batch(eco, pkgs, names[i:i + 200], self.opener)
                    for name, ids in r.items():
                        key = name if source == "dpkg" else "%s:%s" % (source, name)
                        hits[key] = ids
                        meta[key] = {"source": source, "eco": eco, "name": name, "version": pkgs[name]}
        except (urllib.error.URLError, OSError, ValueError) as e:
            rs = dict(data.get("research") or {}, status="offline", error=str(e)[:120],
                      batched_at=self.w.clock(), sources=counts)
            self._set_research(rs, "CVE feed unreachable - will retry later")
            return True
        old = (data.get("research") or {}).get("details", {})
        rs = {"eco": research.ecosystem(data.get("os")), "status": "ok", "batched_at": self.w.clock(),
              "hits": hits, "sources": counts, "hitmeta": meta,
              "details": {k: v for k, v in old.items() if any(k in ids for ids in hits.values())}}
        n = sum(len(v) for v in hits.values())
        self._set_research(rs, "%d packages have published advisories across %d sources (%d total)"
                           % (len(hits), len(counts), n))
        return True

    def _research_details(self, data, eco, rs, ids):
        self.walk_to("self:filesystem", "packages", bubble="reading advisories")
        self.w.set_agent(self.spec["id"], state="probing", bubble="reading %d advisories" % len(ids))
        meta = rs.get("hitmeta") or {}
        pkg_of = {}
        for key, l in rs["hits"].items():
            m = meta.get(key)
            e, name = (m["eco"], m["name"]) if m else (eco, key)
            for i in l:
                pkg_of[i] = (e, name)
        det = dict(rs.get("details", {}))
        for i in ids:
            try:
                e, name = pkg_of.get(i, (eco, ""))
                det[i] = research.summarize(research._get("/vulns/" + i, self.opener), e, name)
            except (urllib.error.URLError, OSError, ValueError):
                det[i] = {"fixable": False, "priority": "", "cve": i}
            self._sleep(self.pace.detail_every)
        rs = dict(rs, details=det)
        left = sum(1 for l in rs["hits"].values() for i in l if i not in det)
        self._set_research(rs, "Read %d advisories (%d left to triage)" % (len(ids), left))
        return True

    def _research_exploit(self, rs, ex, cves):
        """H45 item 1: one paced tick of the exploit feeds (CISA KEV + FIRST
        EPSS), cached daily. Offline = explicit status, old cache kept."""
        self.walk_to("self:filesystem", "packages", bubble="checking exploit feeds")
        self.w.set_agent(self.spec["id"], state="probing", bubble="reading exploit feeds",
                         thought="Ranking advisories by real-world exploitation: CISA KEV + FIRST EPSS.")
        ex2, say = exploitfeed.refresh(ex, cves, self.opener, self.w.clock())
        self._set_research(dict(rs, exploit=ex2), say)
        return True

    def _repatch_vulns(self, data, upd):
        """Packages changed version -> re-ask OSV for just those, so a 'fixed' chest verifies honestly."""
        rs = data.get("research") or {}
        old, new = data.get("packages") or {}, upd["data"].get("packages") or {}
        changed = [p for p in rs.get("hits", {}) if old.get(p) != new.get(p)]
        eco = rs.get("eco")
        if not changed or not eco:
            return
        try:
            fresh = research.query_batch(eco, new, [p for p in changed if p in new], self.opener)
        except (urllib.error.URLError, OSError, ValueError):
            return
        hits = dict(rs["hits"])
        for p in changed:
            if p in fresh:
                hits[p] = fresh[p]
            else:
                hits.pop(p, None)
        rs = dict(rs, hits=hits)
        vulns = {p: research.fold(p, new.get(p, "?"), ids, rs.get("details", {})) for p, ids in hits.items()}
        upd["data"]["research"] = rs
        upd["data"]["vulns"] = vulns

    # ---------------------------------------------------------------- neighbors (NET agent)
    def _neighbors(self, data):
        if not self.cfg.get("neighbors", True) or "arp" not in self.w.s["runs"] or "routes" not in self.w.s["runs"]:
            return False
        nets = netscan.allowed_subnets(data, self.cfg.get("subnets"))
        # H49 item 3: container IPs Docker reports enter the jail BY NAME (a /32
        # each) so they are scanned individually; the bridge network itself is
        # never added, so the bridge range is never swept.
        container_ips = data.get("container_ips") or {}
        nets = nets + netscan.docker_jail_nets(container_ips)
        if not nets:
            return False
        # H49 item 3: each reported IP becomes an address with source
        # "docker network <name>", tied to its container + published ports.
        self.w.docker_addresses(container_ips)
        cands = netscan.passive_candidates(data, nets)
        for ip, info in sorted(container_ips.items()):
            cands.setdefault(ip, "docker network %s" % (info.get("network") or "?"))
        for ip in sorted(cands):
            self.w.address_seen(ip, cands[ip])  # H43 item 2: every source, not just the first
        for ip, why in sorted(cands.items()):
            if ip not in (data.get("neighbors") or {}):
                self.w.ensure_neighbor(ip, "", why, self.spec["id"])
                return True
        if not self.cfg.get("active_scan", True):
            return False
        data = self.w.data()
        for ip, nb in sorted((data.get("neighbors") or {}).items()):
            if not nb.get("scanned"):
                return self._scan(ip, nb, nets)
        # H43 item 2: re-profile when a new source sees it, or on a slow schedule
        nowp = self.w.clock()
        rep = self.cfg.get("reprofile_every", 12 * 3600)
        for ip, rec in sorted((self.w.data().get("addresses") or {}).items()):
            if set(rec.get("sources") or {}) - set(rec.get("profile_sources") or {}) or \
                    nowp - (rec.get("profiled_at") or 0) > rep:
                return self._reprofile(ip, nets)
        now = self.w.clock()
        sw = data.get("sweep") or {}
        targets = netscan.sweep_targets(nets, data)
        if targets and now - sw.get("done_at", 0) > self.cfg.get("sweep_every", 6 * 3600):
            pos = sw.get("pos", 0)
            if self.w.peers is not None:  # split the sweep with paired games on the same subnet
                mine, n = self.w.peers.sweep_share(str(nets[0]))
                while n > 1 and pos < len(targets) and (pos // 32) % n != mine:
                    pos += 32
            if pos >= len(targets):
                with self.w.lock:
                    self.w.s["data"]["sweep"] = {"pos": 0, "done_at": now}
                return False
            chunk = targets[pos:pos + 32]
            self.walk_to("self:network", "routes", bubble="sweep %s.." % chunk[0])
            self.w.set_agent(self.spec["id"], state="probing", bubble="sweeping %s +%d" % (chunk[0], len(chunk) - 1),
                             thought="Knocking on a few common ports across %s to find quiet machines." %
                                     ", ".join(str(n) for n in nets))
            up = netscan.sweep_chunk(chunk, nets)
            for ip in up:
                self.w.address_seen(ip, "sweep")  # H43 item 2: every source, not just the first
                if ip not in (self.w.s["data"].get("neighbors") or {}):
                    self.w.ensure_neighbor(ip, netscan.reverse_name(ip), "sweep", self.spec["id"])
            pos += 32
            with self.w.lock:
                self.w.s["data"]["sweep"] = {"pos": 0 if pos >= len(targets) else pos,
                                             "done_at": now if pos >= len(targets) else sw.get("done_at", 0)}
            return True
        return False

    # ---------------------------------------------------------------- TLS (Tortoise)
    def _tls_targets(self, data):
        out = []
        for p in data.get("listening") or []:
            if p["proto"] == "tcp" and p.get("exposure") != "local":
                out.append(("self:%d" % p["port"], "127.0.0.1", p["port"], "self", True))
        for ip, nb in sorted((data.get("neighbors") or {}).items()):
            for port in nb.get("ports", []):
                if port not in (21, 22, 23, 25, 53, 111, 139, 445, 3306, 5432, 6379, 11211, 27017, 1883, 5900, 3389):
                    out.append(("%s:%d" % (ip, port), ip, port, nb["host_id"], True))
        return out

    def _tls(self, data, only=None):
        now = self.w.clock()
        seen = data.get("tls") or {}
        targets = self._tls_targets(data)
        if only:
            targets = [t for t in targets if t[0] == only]
        else:
            targets = [t for t in targets if t[0] not in seen or now - seen[t[0]].get("t", 0) > 6 * 3600]
        if not targets:
            return False
        key, host, port, hid, exposed = targets[0]
        if hid != "self":
            nets = netscan.allowed_subnets(data, self.cfg.get("subnets"))
            if not netscan.in_jail(host, nets):
                return False
        did = "self:network" if hid == "self" else hid + ":neighbor"
        pbid = ("self:net:port:tcp:%d" % port) if hid == "self" else "%s:port:%d" % (hid, port)
        self.walk_to(did, None, bubble="handshake :%d" % port)
        b = self.w.s["buildings"].get(pbid)
        if b:
            self.w.set_agent(self.spec["id"], x=b["x"] + 0.5, y=b["y"] + 1.3)
        self.w.set_agent(self.spec["id"], state="probing", bubble="TLS hello :%d" % port,
                         thought="Shaking hands with :%d to read its certificate. Slowly. Carefully." % port)
        res = tlsprobe.handshake(host, port)
        self._sleep(self.pace.probe)
        res.update({"t": now, "exposed": exposed, "where": "%s:%d" % ("this machine" if hid == "self" else host, port)})
        bld = []
        if res.get("tls"):
            cbid = ("self:net:tls:%d" % port) if hid == "self" else "%s:tls:%d" % (hid, port)
            res["building"] = cbid
            dl = res.get("days_left")
            bld.append({"id": cbid, "district": did, "kind": "cert",
                        "label": ("TLS :%d %s" % (port, res.get("cn") or "")).strip(), "z": 1,
                        "detail": {"cn": (res.get("cn") or "-")[:40], "issuer": (res.get("issuer") or "-")[:40],
                                   "expires": "%sd" % int(dl) if dl is not None else "?", "version": res.get("version") or "?"}})
        tls = dict(seen)
        tls[key] = res
        say = ("%s: %s, cert %s, %s days left" % (res["where"], res.get("version"), res.get("cn") or "?",
                                                   int(res["days_left"]) if res.get("days_left") is not None else "?")
               if res.get("tls") else "%s doesn't speak TLS" % res["where"])
        new = self.w.apply("tls:" + key, {"data": {"tls": tls}, "buildings": bld, "say": say}, self.spec["id"], None) or []
        self.w.set_agent(self.spec["id"], state="idle", bubble=None)
        self._narrate({"why": "TLS handshake with %s" % res["where"]}, {"say": say}, new)
        return True

    # ---------------------------------------------------------------- allies (Noodle visits)
    def _allies(self, data):
        peers = self.w.peers
        if peers is None:
            return False
        now = self.w.clock()
        done = data.get("ally_checks") or {}
        for pid, p in sorted(self.w.s.get("peers", {}).items()):
            if p["state"] != "paired" or p.get("offline") or now - done.get(pid, 0) < self.cfg.get("ally_check_every", 900):
                continue
            share = (self.w.s.get("ally_shares") or {}).get(pid, {}).get("share")
            if not share or not peers.allowed(p["addr"]):
                continue
            ports = sorted({int(x["port"]) for x in share.get("listening") or []
                            if x.get("proto") == "tcp" and x.get("exposure") != "local"})[:60]
            return self._visit_ally(p, ports, now)
        return False

    def _visit_ally(self, p, ports, now):
        snap = self.w.snapshot()
        dist = next((d for d in snap["districts"] if d.get("ally") == p["id"] and d["kind"] == "network"), None)
        if dist:
            r = dist["rect"]
            self.w.set_agent(self.spec["id"], state="walking", x=r["x"] + r["w"] / 2.0, y=r["y"] + r["h"] + 0.6,
                             facing="ne", bubble="-> " + p["name"], district=dist["id"])
            self._sleep(self.pace.walk * 2)
        me = {"id": self.spec["id"], "name": self.spec["name"], "persona": self.spec["persona"]}
        try:
            self.w.peers.send_visit(p, me, int(max(10, self.pace.probe * 6 + len(ports) * 0.6)))
        except Exception:
            pass
        self.w.set_agent(self.spec["id"], state="probing", bubble="knocking on %s" % p["name"],
                         thought="Visiting %s to knock on its %d open doors from outside - proof beats guesses."
                                 % (p["name"], len(ports)))
        import concurrent.futures as cf
        with cf.ThreadPoolExecutor(8) as ex:
            res = list(ex.map(lambda port: (port, netscan.tcp_probe(p["addr"], port)[0]), ports))
        self._sleep(self.pace.probe)
        results = [{"port": port, "proto": "tcp", "reachable": ok, "t": now} for port, ok in res]
        try:
            self.w.peers.send_report(p, results)
            say = "Knocked on %d of %s's ports from here: %d answered" % (len(ports), p["name"], sum(ok for _, ok in res))
        except Exception as e:
            say = "Couldn't deliver my report to %s (%s)" % (p["name"], str(e)[:60])
        with self.w.lock:
            self.w.s["data"].setdefault("ally_checks", {})[p["id"]] = now
        self.w.emit("fact", say, self.spec["id"], "ally:" + p["id"])
        self.w.set_agent(self.spec["id"], state="idle", bubble=None)
        return True

    def _scan(self, ip, nb, nets):
        did = nb["host_id"] + ":neighbor"
        self.walk_to(did, "nb:" + ip, bubble="-> " + ip)
        self.w.set_agent(self.spec["id"], state="probing", bubble="knock %s" % ip,
                         thought="Checking which doors %s has open (plain TCP connects, nothing more)." % ip)
        label = nb.get("label") if nb.get("label") != ip else ""
        # H43 item 2: wider port list incl. the self host's own listeners
        res = netscan.scan_host(ip, nets, port_list=addrs.wide_ports(self.w.data()))
        name = label or netscan.reverse_name(ip)
        if name and name != nb.get("label"):
            with self.w.lock:
                nbs = self.w.s["data"]["neighbors"][ip]
                nbs["label"] = name
                self.w.s["hosts"][nb["host_id"]]["label"] = name
                self.w.s["districts"][did]["label"] = "%s %s" % (name.upper(), ip)
        self._sleep(self.pace.think)
        self.w.neighbor_scanned(ip, res, self.spec["id"])
        # H43 item 2: fold the same scan into data["addresses"][ip] (no double knock)
        # H49 item 2: opt the profile into the NetBIOS node-status clue (jail-checked).
        prof = addrs.profile(ip, self.w.data(), nets, scan=res,
                             hooks={"netbios": lambda a: netscan.nbstat_query(a, nets)})
        rec = self.w.address_profiled(ip, prof)
        self._label_device(ip, nb, did, rec)
        self.w.set_agent(self.spec["id"], state="idle", bubble=None)
        return True

    def _label_device(self, ip, nb, did, rec):
        """H49 item 2: when the profile identified what this address is, put the
        guess on the host label (map + host list) so the crew calls it by what it
        is. Only when we have a guess AND no better name (rDNS/label) yet, so a
        real hostname is never overwritten by a class guess."""
        dev = (rec or {}).get("device") or {}
        guess = str(dev.get("guess") or "")
        if not guess:
            return
        with self.w.lock:
            nbs = self.w.s["data"]["neighbors"].get(ip) or {}
            cur = str(nbs.get("label") or "")
            if cur and cur != ip:
                return  # a real name (rDNS/label) wins over the class guess
            self.w.s["data"]["neighbors"][ip]["label"] = guess
            self.w.s["hosts"][nb["host_id"]]["label"] = guess
            self.w.s["districts"][did]["label"] = "%s %s" % (guess.upper(), ip)

    def _reprofile(self, ip, nets):
        """H43 item 2: slow-schedule / new-source re-profile of data["addresses"][ip]."""
        self.w.set_agent(self.spec["id"], state="probing", bubble="profile " + ip,
                         thought="Re-profiling %s - new sighting or stale profile." % ip)
        # H49 item 2: re-collect with the NetBIOS clue too (jail-checked, opt-in).
        self.w.address_profiled(ip, addrs.profile(ip, self.w.data(), nets,
                                                  hooks={"netbios": lambda a: netscan.nbstat_query(a, nets)}))
        self._sleep(self.pace.probe)
        self.w.set_agent(self.spec["id"], state="idle", bubble=None)
        return True


def display_name(name):
    """'TLS TORTOISE' -> 'TLS Tortoise' (acronyms stay upright)."""
    return " ".join(w if w in ("TLS", "CVE", "OS") else w.title() for w in name.split())


class Crew:
    """The live-managed crew (settings §2): the founding party, the recruiter, and reconfigure().

    reconfigure(cfg) is the live apply for the 'crew' settings: pace rescales the shared
    cadence in place, and roles toggles seats -- a dropped role retires just that character's
    thread (a per-agent stop, the rest keep walking); a re-added role is picked up by the
    recruiter on its next tick. world.crew is the target the settings framework reconfigures."""

    def __init__(self, world, config, pace=None, opener=None, brain=None, agentic=None):
        self.w = world
        self.config = config
        self.opener = opener
        self.brain = brain
        self.agentic = agentic
        self.pace = pace or Pace(config.get("pace", 1.0))
        self.stop = threading.Event()
        self.running = {}
        self.allowed = list(config.get("roles") or [a["role"] for a in AGENTS])
        self._refresh_roster()

    def _refresh_roster(self):
        self.w.roster = [dict((k, v) for k, v in a.items() if k in ("id", "name", "persona", "role", "hint"))
                         for a in AGENTS if a["role"] in self.allowed]
        self.w.verifier_ids = {a["id"] for a in AGENTS if a.get("verifier")}

    def launch(self, spec):
        a = Agent(self.w, spec, self.config, self.pace, self.stop, self.opener, self.brain, self.agentic)
        self.running[spec["id"]] = a
        a.start()

    def recruit(self):
        for spec in AGENTS:
            if spec["id"] in self.running or spec["role"] not in self.allowed:
                continue
            trig = spec.get("trigger")
            recruited = spec["id"] in self.w.s.setdefault("recruited", [])
            if trig is None or recruited or trig(self.w):
                if trig is not None and not recruited:
                    self.w.s["recruited"].append(spec["id"])
                    self.w.emit("recruit", "%s joined the crew!" % display_name(spec["name"]), spec["id"])
                self.launch(spec)

    def _recruiter(self):
        while not self.stop.is_set():
            self.recruit()
            self.stop.wait(2.0)

    def start(self):
        threading.Thread(target=self._recruiter, daemon=True, name="recruiter").start()
        return self.stop, self.running

    def _retire(self, aid):
        agent = self.running.pop(aid, None)
        if agent is not None:
            agent.retire()
        rec = self.w.s.get("recruited")
        if rec and aid in rec:
            rec.remove(aid)  # free the seat so the role can be re-enabled and re-launched
        with self.w.lock:
            self.w.s["agents"].pop(aid, None)

    def reconfigure(self, cfg):
        """Live apply for [crew]: pace rescales the shared cadence; roles retires/refreshes seats."""
        c = cfg or self.config
        try:
            base = Pace(float(c.get("pace", 1.0)))
        except (TypeError, ValueError):
            base = Pace(1.0)
        for k in ("walk", "probe", "think", "gap", "idle", "detail_every"):
            setattr(self.pace, k, getattr(base, k))  # agents read the shared Pace at their next sleep
        new_roles = list(c.get("roles") or [a["role"] for a in AGENTS])
        for a in AGENTS:
            if a["role"] in self.allowed and a["role"] not in new_roles:
                self._retire(a["id"])
        self.allowed = new_roles
        self._refresh_roster()


def start(world, config, pace=None, opener=None, brain=None, agentic=None):
    """Start the founding party and a recruiter that adds specialists when their trigger fires."""
    crew = Crew(world, config, pace=pace, opener=opener, brain=brain, agentic=agentic)
    world.crew = crew  # the settings framework live-applies crew.* through crew.reconfigure
    return crew.start()


def owner_persona(chest):
    """Which character answers questions about a chest: the owner of its first dep recipe."""
    roles = {r["id"]: r["role"] for r in recipes.RECIPES}
    roles.update({"research": "fs"})
    role = next((roles[d] for d in chest.get("deps", []) if d in roles), "net" if str(chest.get("district", "")).startswith("h") else "os")
    return next((a["persona"] for a in AGENTS if a["role"] == role), AGENTS[0]["persona"])
