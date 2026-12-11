"""The world: the single source of truth the client renders.

Owns: hosts, districts, buildings (positions via layout), raw data facts,
chests (findings), agents' public state, the event feed, persistence.
Thread-safe (one RLock); agents mutate through apply()/set_agent().
"""
import copy
import json
import os
import re
import threading
import time

from . import addrs, checks, city_growth, layout, metrics, quests, research, rulebook, settings

OPEN = ("new", "opened", "reopened", "fix_pending")
AWAY_AFTER_S = 300
MAX_EVENTS = 500
SNAP_RING = 8  # H39: served snapshots kept for /api/world?since= deltas (WORLD_CONTRACT "World deltas")
PREFIX_DISTRICT = {"k": "kernel", "u": "users", "fs": "filesystem", "net": "network", "svc": "services",
                   "ct": "containers", "sch": "schedule", "log": "logs"}


def _title_overlap(a, b):
    """H48 item 3: loose title similarity for folding learned chests - at least half the
    words of the shorter title shared. 'webapp container privilege and mount check' folds
    with 'container webapp inspect for privilege' (3 of 5 shared)."""
    ta = {w for w in re.findall(r"[a-z0-9]+", str(a).lower())}
    tb = {w for w in re.findall(r"[a-z0-9]+", str(b).lower())}
    if not ta or not tb:
        return False
    return len(ta & tb) / min(len(ta), len(tb)) >= 0.5


def fresh_state(now):
    hosts = {"self": {"id": "self", "label": "this machine", "os": "?", "kernel": "?", "addr": "",
                      "kind": "self", "origin": {"x": 0, "y": 0}}}
    return {"version": 1, "created": now, "seq": 0, "events": [], "hosts": hosts,
            "districts": layout.make_self_districts(), "buildings": {}, "data": {}, "chests": {}, "chest_n": 0,
            "runs": {}, "agents": {}, "client_seen": None, "away": None, "neighbor_n": 0}


def backfill_addresses(state, now):
    """H43 3b: worlds saved before address profiles existed carry data["neighbors"]
    (ports, banners, why) but no data["addresses"], so the ADDRESSES tab starts
    empty. Seed one record per neighbour that lacks one, from data already in
    hand - no sockets, no I/O. Idempotent: records that exist are never touched.
    Returns the number of records seeded."""
    if not isinstance(state, dict):
        return 0
    data = state.get("data")
    if not isinstance(data, dict):
        return 0
    nbs = data.get("neighbors")
    if not isinstance(nbs, dict) or not nbs:
        return 0
    addrs_map = data.get("addresses")
    if not isinstance(addrs_map, dict):
        addrs_map = {}
        data["addresses"] = addrs_map
    seeded = 0
    for ip in sorted(nbs):
        nb = nbs[ip]
        if not isinstance(nb, dict) or ip in addrs_map:
            continue
        why = addrs.sanitize(str(nb.get("why") or "neighbor"), 32) or "neighbor"
        rec = {"first_seen": now, "last_seen": now, "sources": {why: now}}
        raw_banners = nb.get("banners")
        banners = raw_banners if isinstance(raw_banners, dict) else {}
        ports = {}
        for p in nb.get("ports") or []:
            try:
                p = int(p)
            except (TypeError, ValueError):
                continue
            info = {"open": True, "first_seen": now, "last_seen": now}
            b = banners.get(str(p))
            if b is None:
                b = banners.get(p)
            if b:
                info["banner"] = addrs.sanitize(str(b), addrs.BANNER_CAP)
            ports[str(p)] = info
        if ports:
            rec["ports"] = ports
        mac = addrs.mac_of(ip, data)
        if mac:
            rec["mac"] = mac
            vendor = addrs.vendor_of(mac)
            if vendor:
                rec["vendor"] = vendor
        addrs_map[ip] = rec
        seeded += 1
    return seeded


def _id_keyed(lst):
    """True when every member of a snapshot list is a dict with a string id (diffable per id)."""
    return all(isinstance(x, dict) and isinstance(x.get("id"), str) for x in lst)


def diff_snapshots(old, cur):
    """H39: compact delta between two snapshots of the same shape.

    Id-keyed lists (districts, agents, chests, ...) diff per id into "changed"
    (new or differing, keyed by id) and "removed" (id lists). Everything else
    that differs goes whole into "set". "seq" is never diffed: a delta body
    carries its own seq. Pure: no I/O, no mutation, safe for tests."""
    changed, removed, set_ = {}, {}, {}
    for key, cv in cur.items():
        if key == "seq":
            continue
        ov = old.get(key)
        if ov == cv:
            continue
        if isinstance(ov, list) and isinstance(cv, list) and _id_keyed(ov) and _id_keyed(cv):
            om = {o["id"]: o for o in ov}
            ch = {o["id"]: o for o in cv if om.get(o["id"]) != o}
            rm = [i for i, o in om.items() if not any(x["id"] == i for x in cv)]
            if ch:
                changed[key] = ch
            if rm:
                removed[key] = rm
        else:
            set_[key] = cv
    return {"changed": changed, "removed": removed, "set": set_}


class World:
    def __init__(self, path=None, clock=time.time, recipe_count=None):
        self.path = path
        self.clock = clock
        self.lock = threading.RLock()
        self.recipe_count = recipe_count or {}  # district kind -> number of recipes (progress denominator)
        self.verify_queue = []
        self.brain_status = None  # callable -> llm status dict (set by the server)
        self.roster = []          # crew definitions (set by agents.start)
        self.peers = None         # peers.Peers when multiplayer is on
        self.agentic = None       # agentic.Agentic when the agentic layer is on (adds snapshot fields)
        self.on_apply = None      # agentic hook: (agent, new building count, new chest ids) -> XP
        self.verifier_ids = set()  # (recipe_id) requested by the human's "I fixed it"
        self.s = None
        if path and os.path.exists(path):
            try:
                with open(path) as f:
                    self.s = json.load(f)
            except (OSError, ValueError):
                self.s = None
        if not self.s or self.s.get("version") != 1:
            self.s = fresh_state(clock())
        backfill_addresses(self.s, clock())  # H43 3b: seed address records for pre-profile worlds
        addrs.relabel_vendors(self.s)  # H49 item 1: one-shot full-table vendor re-label (guarded, idempotent)
        self._dirty = False
        self._snap_ring = {}  # H39: seq -> deep-copied served snapshot, for /api/world?since= deltas

    # ------------------------------------------------------------ H39 world deltas
    def ring_store(self, seq, snap):
        """Remember a served snapshot (deep copy: the snapshot shares nested refs with live state)."""
        with self.lock:
            self._snap_ring[int(seq)] = copy.deepcopy(snap)
            while len(self._snap_ring) > SNAP_RING:
                self._snap_ring.pop(min(self._snap_ring))

    def ring_get(self, seq):
        with self.lock:
            return self._snap_ring.get(int(seq))

    # ------------------------------------------------------------ events
    def emit(self, type_, text, agent=None, ref=None):
        with self.lock:
            self.s["seq"] += 1
            ev = {"seq": self.s["seq"], "t": self.clock(), "type": type_, "agent": agent, "text": text, "ref": ref}
            self.s["events"].append(ev)
            del self.s["events"][:-MAX_EVENTS]
            self._dirty = True
            return ev

    def events_since(self, seq):
        with self.lock:
            self._touch_client()
            return {"seq": self.s["seq"], "events": [e for e in self.s["events"] if e["seq"] > seq]}

    # ------------------------------------------------------------ data in
    def data(self):
        with self.lock:
            return copy.deepcopy(self.s["data"])

    def apply(self, recipe_id, update, agent=None, district_kind=None):
        """Merge one recipe's parsed Update; place new buildings; reconcile chests."""
        with self.lock:
            now = self.clock()
            s = self.s
            s["data"].update(update.get("data", {}))
            seen = set()
            nb0 = len(s["buildings"])
            for b in update.get("buildings", []):
                seen.add(b["id"])
                self._upsert_building(b, recipe_id, now, agent)
            n_bld = len(s["buildings"]) - nb0
            for bid, b in s["buildings"].items():  # things this recipe used to see and no longer does
                if b.get("src") == recipe_id and bid not in seen and not b.get("gone"):
                    b["gone"] = True
                    self.emit("building", "%s is gone" % b["label"], agent, bid)
                elif b.get("src") == recipe_id and bid in seen and b.get("gone"):
                    b["gone"] = False
            first = recipe_id not in s["runs"]
            s["runs"][recipe_id] = {"t": now, "district": district_kind}
            metrics.recipe_run(s, recipe_id, update, now)
            if update.get("say"):
                self.emit("fact", update["say"], agent, "self:" + district_kind if district_kind else None)
            self._sync_host_identity()
            before = s["chest_n"]
            self.reconcile({recipe_id})
            if first and district_kind:
                self._district_progress_event(district_kind, agent)
            self._dirty = True
            new = ["chest-%04d" % n for n in range(before + 1, s["chest_n"] + 1)]
            if self.on_apply is not None and agent:
                self.on_apply(agent, n_bld, new)
            chests = s.get("chests") or {}
            city_growth.findings(self, [chests.get(cid) for cid in new])
            return new

    def _upsert_building(self, b, src, now, agent):
        s = self.s
        old = s["buildings"].get(b["id"])
        if old:
            old.update({k: b[k] for k in ("label", "detail") if k in b})
            return
        d = s["districts"].get(b["district"])
        if d is None:
            return
        x, y = layout.place(d, b.get("w", 1), b.get("h", 1))
        nb = {"id": b["id"], "district": b["district"], "kind": b["kind"], "label": b["label"], "x": x, "y": y,
              "w": b.get("w", 1), "h": b.get("h", 1), "z": b.get("z", 1), "detail": b.get("detail", {}),
              "born": now, "src": src, "gone": False}
        s["buildings"][b["id"]] = nb
        self.emit("building", "Built %s" % b["label"], agent, b["id"])

    def _sync_host_identity(self):
        d = self.s["data"]
        h = self.s["hosts"]["self"]
        if d.get("os"):
            h["os"] = d["os"]["pretty"]
        if d.get("kernel"):
            h["kernel"] = d["kernel"]["release"]
        gw = d.get("gateway") or {}
        for i in d.get("ifaces") or []:
            if i["name"] == gw.get("dev") and i["addrs"]:
                h["addr"] = i["addrs"][0].split("/")[0]

    def _district_progress_event(self, kind, agent):
        p = self.progress("self:" + kind)
        if p >= 1.0:
            self.emit("district", "%s fully mapped" % self.s["districts"]["self:" + kind]["label"], agent, "self:" + kind)

    # ------------------------------------------------------------ neighbors
    def ensure_neighbor(self, ip, label, why, agent=None):
        with self.lock:
            nbs = self.s["data"].setdefault("neighbors", {})
            if ip in nbs:
                return nbs[ip]
            hid = "h" + ip.replace(".", "-").replace(":", "-")
            idx = self.s["neighbor_n"]
            self.s["neighbor_n"] = idx + 1
            self.s["hosts"][hid] = {"id": hid, "label": label or ip, "os": "?", "kernel": "?", "addr": ip,
                                    "kind": "neighbor", "origin": None}
            d = layout.make_neighbor_district(hid, label or ip, idx)
            d["sub"] = why.upper()[:28]
            self.s["districts"][d["id"]] = d
            cx, cy = layout.center(d)
            self.s["hosts"][hid]["origin"] = {"x": cx, "y": cy}
            nbs[ip] = {"host_id": hid, "label": label or ip, "why": why, "scanned": False, "ports": [], "banners": {}}
            self._upsert_building({"id": hid + ":host", "district": d["id"], "kind": "tower", "label": label or ip,
                                   "z": 3, "detail": {"addr": ip, "seen via": why[:40]}}, "nb:" + ip, self.clock(), agent)
            self.emit("host", "Spotted a neighbor: %s (%s)" % (label or ip, why), agent, d["id"])
            self._dirty = True
            return nbs[ip]

    def neighbor_scanned(self, ip, result, agent=None):
        with self.lock:
            nb = self.s["data"]["neighbors"][ip]
            nb["scanned"] = True
            nb["ports"] = result["ports"]
            nb["banners"] = {str(k): v for k, v in result["banners"].items()}
            from .recipes import WELL_KNOWN
            blds = [{"id": "%s:port:%d" % (nb["host_id"], p), "district": nb["host_id"] + ":neighbor", "kind": "port",
                     "label": ("%s :%d" % (WELL_KNOWN.get(p, ""), p)).strip(), "z": 2,
                     "detail": {"banner": nb["banners"].get(str(p), "")[:40] or "-"}} for p in result["ports"]]
            blds.append({"id": nb["host_id"] + ":host", "district": nb["host_id"] + ":neighbor", "kind": "tower",
                         "label": nb["label"], "z": 3, "detail": {"addr": ip, "open ports": str(len(result["ports"]))}})
            self.apply("nb:" + ip, {"buildings": blds, "data": {},
                                    "say": "%s: %d open ports" % (nb["label"], len(result["ports"]))}, agent, None)

    # ------------------------------------------------ H43 item 2: address profiles
    def address_seen(self, ip, source):
        """Record how an address was found - every source, with first/last times."""
        with self.lock:
            now = self.clock()
            rec = self.s["data"].setdefault("addresses", {}).setdefault(
                ip, {"first_seen": now, "last_seen": now, "sources": {}})
            rec["last_seen"] = max(rec.get("last_seen") or 0, now)
            rec["sources"][source] = now
            self.s["seq"] += 1  # delta path (/api/world?since=) keys off seq
            return rec

    def docker_addresses(self, container_ips):
        """H49 item 3 (address fields only): each container IP Docker reports
        becomes an address with source "docker network <name>", tied to its
        container, and its published ports are seeded so they link to services.
        -> number of addresses written. No network here; the per-IP /32 jail is
        the agent's concern (netscan.docker_jail_nets)."""
        if not isinstance(container_ips, dict):
            return 0
        n = 0
        with self.lock:
            now = self.clock()
            for ip, info in container_ips.items():
                if not isinstance(info, dict):
                    continue
                net = str(info.get("network") or "")
                rec = self.address_seen(ip, "docker network %s" % (net or "?"))
                rec["container"] = str(info.get("container") or "")
                rec["docker_network"] = net
                pt = rec.setdefault("ports", {})
                for p in (info.get("ports") or []):
                    if isinstance(p, int):
                        pt.setdefault(str(p), {"first_seen": now, "last_seen": now})
                n += 1
        return n

    def address_profiled(self, ip, prof):
        """Merge one profiling run into data["addresses"][ip]; open ports are a union."""
        with self.lock:
            now = self.clock()
            rec = self.s["data"].setdefault("addresses", {}).setdefault(
                ip, {"first_seen": now, "last_seen": now, "sources": {}})
            for k, v in prof.items():
                if k == "ports":
                    for p, info in (v or {}).items():
                        cur = rec.setdefault("ports", {}).setdefault(p, {"first_seen": now})
                        cur["last_seen"] = now
                        if info.get("banner"):
                            cur["banner"] = info["banner"]
                elif v:
                    rec[k] = v
            rec["profiled_at"] = now
            rec["profile_runs"] = int(rec.get("profile_runs") or 0) + 1
            rec["profile_sources"] = dict(rec.get("sources") or {})
            self._refresh_cve(rec)  # H43 item 5
            self.s["seq"] += 1
            return rec

    def address_ally_merge(self, ip, ally, rec):
        """H43 item 4: union an ally's profile into data["addresses"][ip] - one card,
        one district: sources keyed ally:<name> with the ally's own times, and
        ports/banners unioned per port. peers only calls this after the networks
        verified (addrs.same_network)."""
        with self.lock:
            now = self.clock()
            their_last = float(rec.get("last_seen") or now)
            their_first = float(rec.get("first_seen") or their_last)
            out = self.s["data"].setdefault("addresses", {}).setdefault(
                ip, {"ip": ip, "first_seen": their_first, "last_seen": their_last, "sources": {}})
            out["first_seen"] = min(float(out.get("first_seen") or their_first), their_first)
            out["last_seen"] = max(float(out.get("last_seen") or 0), their_last)
            src = "ally:" + str(ally)
            out["sources"][src] = max(float(out["sources"].get(src) or 0), their_last)
            self._ally_union(out, rec, their_last)
            self._refresh_cve(out)  # H43 item 5
            self.s["seq"] += 1  # delta path (/api/world?since=) keys off seq
            return out

    def address_foreign(self, ip, nk, ally, rec):
        """H43 item 4: an address seen on a DIFFERENT LAN keeps its own record, keyed
        by network fingerprint + ip - the same private IP over there is not here."""
        with self.lock:
            now = self.clock()
            their_last = float(rec.get("last_seen") or now)
            their_first = float(rec.get("first_seen") or their_last)
            key = nk + "|" + ip
            out = self.s["data"].setdefault("addresses", {}).setdefault(
                key, {"ip": ip, "net_fp": nk, "first_seen": their_first,
                      "last_seen": their_last, "sources": {}})
            out["first_seen"] = min(float(out.get("first_seen") or their_first), their_first)
            out["last_seen"] = max(float(out.get("last_seen") or 0), their_last)
            src = "ally:" + str(ally)
            out["sources"][src] = max(float(out["sources"].get(src) or 0), their_last)
            self._ally_union(out, rec, their_last)
            self._refresh_cve(out)  # H43 item 5
            self.s["seq"] += 1
            return out

    def _ally_union(self, rec_out, rec, their_last):
        """Union ports/banners with per-port times into rec_out (caller holds the lock)."""
        for p, info in (rec.get("ports") or {}).items():
            if not isinstance(info, dict):
                continue
            p_last = float(info.get("last_seen") or their_last)
            cur = rec_out.setdefault("ports", {}).setdefault(str(p), {"first_seen": p_last})
            cur["last_seen"] = max(float(cur.get("last_seen") or 0), p_last)
            if info.get("banner") and not cur.get("banner"):
                cur["banner"] = addrs.sanitize(str(info["banner"]), addrs.BANNER_CAP)
        for k in ("rdns", "mac", "vendor", "http", "tls", "mdns"):
            v = rec.get(k)
            if v and not rec_out.get(k):
                rec_out[k] = v

    def _refresh_cve(self, rec):
        """H43 item 5: banner product/versions -> CVE candidates on the record;
        the key is dropped when nothing matches (research.banner_candidates)."""
        cands = research.banner_candidates(rec)
        if cands:
            rec["cve"] = cands
        else:
            rec.pop("cve", None)
        return rec

    # ------------------------------------------------------------ chests
    def reconcile(self, ran):
        s = self.s
        findings = rulebook.overlay(s, checks.run_all(s["data"]))  # Rulebook severity overrides / retirements
        before = metrics.statuses(s)
        by_key = {c["key"]: c for c in s["chests"].values()}
        now = self.clock()
        live = set()
        for f in findings:
            live.add(f["key"])
            c = by_key.get(f["key"])
            # H30 item 2: sealed is permanent. A finding that returns against a sealed
            # chest gets a NEW chest referencing the old seal; the seal is never touched.
            sealed_ref = c["id"] if c is not None and c.get("status") == "sealed" else None
            if sealed_ref:
                c = None
            bld = f["building"] if f["building"] in s["buildings"] else self._fallback_building(f["building"])
            fields = {k: f[k] for k in ("severity", "title", "evidence", "explain", "fix", "cve", "deps",
                                        "kev", "epss", "patch_now", "group") if k in f}
            if c is None:
                s["chest_n"] += 1
                cid = "chest-%04d" % s["chest_n"]
                c = dict(fields, id=cid, key=f["key"], status="reopened" if sealed_ref else "new",
                         building=bld, district=self._district_of(bld, f["building"]), found_at=now,
                         justification=None, resolved_at=None)
                if sealed_ref:
                    c["reopened_from"] = sealed_ref
                s["chests"][cid] = c
                if sealed_ref:
                    self.emit("chest", "%s came back (was sealed %s): %s"
                              % (f["severity"].upper(), sealed_ref, f["title"]), None, cid)
                else:
                    self.emit("chest", "%s loot: %s" % (f["severity"].upper(), f["title"]), None, cid)
                continue
            c.update(fields)
            c["building"] = bld
            c["district"] = self._district_of(bld, f["building"])
            if c["status"] == "fix_pending" and ran & set(c["deps"]):
                c["status"] = "opened"
                c["verify_failed"] = now
                self.emit("verify", "Still there: %s" % c["title"], None, c["id"])
            elif c["status"] == "verified":
                c["status"] = "reopened"
                self.emit("chest", "Came back: %s" % c["title"], None, c["id"])
        for c in s["chests"].values():
            if c["key"] in live or c["status"] in ("verified", "sealed") or not (ran & set(c["deps"])):
                continue
            was = c["status"]
            c["status"] = "verified"
            c["resolved_at"] = now
            self.emit("verify", ("Verified fixed: %s" if was == "fix_pending" else "Resolved: %s") % c["title"],
                      None, c["id"])
        self._fold_learned(now)  # H48 item 3: near-duplicate learned chests fold as extra evidence
        metrics.after_reconcile(s, before, now)
        quests.check(self)

    def _fold_learned(self, now):
        """H48 item 3: near-duplicate learned chests (same target + similar title) fold into
        the oldest one of the group as extra evidence. Marks only - never deleted."""
        from .explorer import _similar, _title_key
        s = self.s
        by_group = {}
        for c in sorted(s["chests"].values(), key=lambda c: (c.get("found_at") or 0, c["id"])):
            g = c.get("group") or ""
            if not g.startswith("learned-topic:") or c.get("folded_into"):
                continue
            by_group.setdefault(g, []).append(c)
        for members in by_group.values():
            keeper = members[0]
            for c in members[1:]:
                if c.get("folded_into"):
                    continue
                kt, ct = keeper.get("title", ""), c.get("title", "")
                if not (_similar(_title_key(kt), _title_key(ct)) or _title_overlap(kt, ct)):
                    continue
                c["folded_into"] = {"keeper": keeper["id"], "t": now}
                extra = keeper.setdefault("extra_evidence", [])
                row = {"title": c.get("title", ""), "evidence": c.get("evidence", ""), "from": c["id"]}
                if row not in extra:
                    extra.append(row)
                self._dirty = True

    def _fallback_building(self, bid):
        parts = bid.split(":")
        if parts[0] == "self" and len(parts) > 1 and parts[1] in PREFIX_DISTRICT:
            return "self:" + PREFIX_DISTRICT[parts[1]]
        return bid

    def _district_of(self, bld, raw):
        b = self.s["buildings"].get(bld)
        if b:
            return b["district"]
        if bld in self.s["districts"]:
            return bld
        return self._fallback_building(raw)

    def chest_action(self, cid, action, justification=None):
        with self.lock:
            c = self.s["chests"].get(cid)
            if c is None and cid.startswith("ally:"):
                return 409, {"error": "this chest belongs to an ally; triage it on their game"}
            if c is None:
                return 404, {"error": "no such chest"}
            if c.get("status") == "sealed" and action in ("fix", "accept"):
                # H30 item 2: a seal is permanent; only reverify can re-probe it (and it stays sealed).
                return 409, {"error": "sealed is permanent", "sealed_at": c.get("sealed_at")}
            if action == "open":
                if c["status"] == "new":
                    c["status"] = "opened"
            elif action == "fix":
                if c["status"] in ("verified",):
                    return 409, {"error": "already verified"}
                c["status"] = "fix_pending"
                self.s["fixed_once"] = True
                for r in c["deps"]:
                    if r not in self.verify_queue:
                        self.verify_queue.append(r)
                self.emit("verify", "You marked fixed: %s - sending an agent to check" % c["title"], None, cid)
            elif action == "accept":
                j = (justification or "").strip()
                if not j:
                    return 400, {"error": "a justification is required to accept a risk"}
                c["status"] = "accepted"
                c["justification"] = j[:500]
                self.emit("chest", "Risk accepted: %s" % c["title"], None, cid)
            else:
                return 400, {"error": "unknown action"}
            metrics.on_action(self.s, c, action, self.clock())
            quests.check(self)
            self._dirty = True
            return 200, {"ok": True, "chest": self._public_chest(c)}

    def has_verifier(self):
        return any(v in self.s["agents"] for v in self.verifier_ids)

    def take_verify(self, recipe_ids):
        """An agent claims a pending verification among the recipes it owns."""
        with self.lock:
            for r in list(self.verify_queue):
                if r in recipe_ids:
                    self.verify_queue.remove(r)
                    return r
            return None

    # ------------------------------------------------------------ agents
    def set_agent(self, agent_id, **fields):
        with self.lock:
            a = self.s["agents"].setdefault(agent_id, {"id": agent_id})
            a.update(fields)
            if "state" in fields and fields["state"] in ("probing", "verifying") and fields.get("bubble"):
                self.emit("agent", "%s: %s" % (a.get("name", agent_id), fields["bubble"]), agent_id,
                          a.get("district"))

    # ------------------------------------------------------------ views
    def progress(self, district_id):
        d = self.s["districts"][district_id]
        if d["host"] != "self":
            nb = next((n for n in (self.s["data"].get("neighbors") or {}).values() if n["host_id"] == d["host"]), None)
            return 1.0 if nb and nb.get("scanned") else 0.1
        total = self.recipe_count.get(d["kind"], 0)
        if not total:
            return 0.0
        done = sum(1 for r in self.s["runs"].values() if r.get("district") == d["kind"])
        return round(min(1.0, done / total), 3)

    def _building_state(self, b, chests_by_b):
        if b.get("gone"):
            return "ghost"
        cs = chests_by_b.get(b["id"], [])
        open_ = [c for c in cs if c["status"] in OPEN and c["severity"] != "info"]
        if any(c["severity"] in ("high", "critical") for c in open_):
            return "threat"
        if open_:
            return "warn"
        if any(c["status"] in ("verified", "accepted") for c in cs if c["severity"] != "info"):
            return "secure"
        return "built"

    def _public_chest(self, c):
        return {k: c.get(k) for k in ("id", "severity", "status", "title", "district", "building", "evidence",
                                      "explain", "fix", "cve", "found_at", "justification",
                                      "kev", "epss", "patch_now", "group", "folded_into", "extra_evidence")}

    def _touch_client(self):
        now = self.clock()
        last = self.s.get("client_seen")
        if last and now - last > AWAY_AFTER_S and not self.s.get("away"):
            evs = [e for e in self.s["events"] if e["t"] > last]
            self.s["away"] = {"since": last, "facts": sum(1 for e in evs if e["type"] == "fact"),
                              "chests": sum(1 for e in evs if e["type"] == "chest"),
                              "buildings": sum(1 for e in evs if e["type"] == "building"),
                              "hosts": sum(1 for e in evs if e["type"] == "host")}
        self.s["client_seen"] = now

    def away_seen(self):
        with self.lock:
            self.s["away"] = None
            self._dirty = True

    def snapshot(self, for_peer=False):
        with self.lock:
            self._touch_client()
            s = self.s
            chests_by_b = {}
            for c in s["chests"].values():
                chests_by_b.setdefault(c["building"], []).append(c)
            districts = []
            for did, d in s["districts"].items():
                blds = []
                for b in s["buildings"].values():
                    if b["district"] != did:
                        continue
                    pb = {k: b[k] for k in ("id", "kind", "label", "x", "y", "w", "h", "z", "born", "detail")}
                    pb["state"] = self._building_state(b, chests_by_b)
                    pb["chests"] = [c["id"] for c in chests_by_b.get(b["id"], [])]
                    blds.append(pb)
                prog = self.progress(did)
                runs_left = prog < 1.0
                districts.append({
                    "id": did, "host": d["host"], "kind": d["kind"], "label": d["label"], "sub": d.get("sub", ""),
                    "state": "ghost" if not blds else ("mapped" if prog >= 1.0 else "mapping"),
                    "progress": prog, "rect": dict(d["rect"]), "shape": d["shape"], "buildings": blds,
                    # H47 item 1: the city grows UP - buildings roll up into
                    # city blocks (render layer only; buildings/chests untouched)
                    "blocks": layout.district_blocks(d, blds),
                    "chests": [c["id"] for c in s["chests"].values() if c["district"] == did],
                    "unknowns": layout.next_free(d, 2 if runs_left else 0)})
            dmap = s["districts"]
            links = []
            core = dmap["self:kernel"]
            for did, d in dmap.items():
                if did == "self:kernel":
                    continue
                src = core if d["host"] == "self" else dmap["self:network"]
                has = any(b["district"] == did for b in s["buildings"].values())
                links.append({"id": "l:" + did, "from": src["id"], "to": did,
                              "kind": "conduit" if d["host"] == "self" else "wire",
                              "state": "active" if has else "ghost", "points": layout.link_points(src, d)})
            for c in s["chests"].values():
                b = s["buildings"].get(c["building"])
                if b and c["status"] in OPEN and c["severity"] == "critical":
                    links.append({"id": "t:" + c["id"], "from": b["district"], "to": "self:kernel", "kind": "threat",
                                  "state": "active", "points": [{"x": b["x"] + 0.5, "y": b["y"] + 0.5},
                                                                {"x": 0.5, "y": 0.5}]})
            # H26: a remotely-exposed service draws its threat line from the service
            # building it maps to (label match), else from the district's threat tower.
            threat = s["data"].get("threat") or {}
            if threat:
                svc = [b for b in s["buildings"].values()
                       if b["district"] == "self:services" and not b.get("gone")]
                towers = sorted((b for b in svc if b.get("kind") == "tower"), key=lambda b: b["id"])
                nbd = None
                for h in sorted(s["hosts"].values(), key=lambda h: h["id"]):
                    if h["kind"] != "neighbor":
                        continue
                    cand = dmap.get(h["id"] + ":neighbor")
                    if cand:
                        nbd = cand
                        break
                nd = dmap.get("self:network")
                for pkg in sorted(threat):
                    t = threat[pkg]
                    if not isinstance(t, dict) or t.get("grade") != "remote":
                        continue
                    src = next((b for b in svc if b["label"] in (pkg, t.get("process") or "")), None)
                    src = src or (towers[0] if towers else None)
                    if src is None:
                        continue
                    # Brief item 3: the line ends at the neighbor host that can reach
                    # the service, else at the network edge facing the building.
                    tgt = nbd or nd
                    if tgt is None:
                        continue
                    ex, ey = layout._edge_toward(tgt, src["x"] + 0.5, src["y"] + 0.5)
                    links.append({"id": "th:" + pkg, "from": src["district"], "to": tgt["id"],
                                  "kind": "threat", "state": "active",
                                  "points": [{"x": src["x"] + 0.5, "y": src["y"] + 0.5},
                                             {"x": round(ex, 2), "y": round(ey, 2)}]})
            hosts = []
            for h in s["hosts"].values():
                hd = dmap.get(h["id"] + ":neighbor") if h["kind"] == "neighbor" else None
                st = "mapping"
                if hd is not None:
                    st = "mapped" if self.progress(hd["id"]) >= 1.0 else "ghost"
                hosts.append(dict(h, state=st))
            agents = []
            for a in s["agents"].values():
                pa = {k: a.get(k) for k in ("id", "name", "role", "persona", "x", "y", "facing", "state", "bubble",
                                            "thought", "district", "said")}
                pa["mapping"] = self.progress(a["district"]) if a.get("district") in dmap else 0.0
                agents.append(pa)
            # H45 item 1: Patch-now (fixable + KEV/high EPSS) first, then KEV,
            # then EPSS score, then distro severity, then newest first.
            chests = sorted((self._public_chest(c) for c in s["chests"].values()),
                            key=lambda c: (c["status"] not in OPEN, -int(bool(c.get("patch_now"))),
                                           -int(bool(c.get("kev"))), -float(c.get("epss") or 0.0),
                                           -checks.SEV_ORDER.index(c["severity"]), -c["found_at"]))
            n_open = sum(1 for c in s["chests"].values() if c["status"] in OPEN and c["severity"] in
                         ("medium", "high", "critical"))
            res = s["data"].get("research") or {}
            out = {
                "version": 1, "seq": s["seq"], "now": self.clock(), "operation": "MULTI-AGENT SCAN",
                "brain": self.brain_status() if self.brain_status else None,
                "roster": [dict(r, recruited=r["id"] in s["agents"]) for r in self.roster],
                "away": s.get("away"), "hosts": hosts, "districts": districts, "links": links, "agents": agents,
                "chests": chests,
                # H27 item 3: research coverage published for the client (WORLD_CONTRACT)
                "research": {"sources": res.get("sources") or {},
                             "inventory_only": res.get("inventory_only") or []},
                # H43 item 2: address profiles ride the snapshot -> /api/world?since= deltas
                "addresses": copy.deepcopy(s["data"].get("addresses") or {}),
                "stats": {"facts": sum(1 for e in s["events"] if e["type"] == "fact") + len(s["runs"]),
                          "buildings": len(s["buildings"]),
                          "crew_buildings": sum(1 for b in s["buildings"].values() if b["id"].startswith("growth:")),
                          "open_threats": n_open,
                          "secured": sum(1 for c in s["chests"].values() if c["status"] in ("verified", "accepted")
                                         and c["severity"] != "info"),
                          "hosts": len(s["hosts"])},
            }
            if not for_peer and self.agentic is not None:
                self.agentic.decorate(out)
            if not for_peer and self.peers is not None:
                self._add_allies(out)
            if not for_peer:
                rulebook.decorate(self, out)
            return out

    def find_chest(self, cid):
        """Own chest, or an ally's (read-only copy) by its prefixed id."""
        with self.lock:
            if cid in self.s["chests"]:
                return dict(self.s["chests"][cid])
            if cid.startswith("ally:"):
                _, pid, raw = cid.split(":", 2)
                sh = (self.s.get("ally_shares") or {}).get(pid)
                for c in (sh or {}).get("share", {}).get("chests", []):
                    if c["id"] == raw:
                        return dict(c, ally=sh["share"].get("name", pid))
            return None

    def _add_allies(self, out):
        """Peers list, allied cities (translated far out), ally chests, guests."""
        s = self.s
        peers = s.get("peers") or {}
        out["peers"] = [self.peers.public(p) for p in peers.values()]
        out["peer_listener"] = dict(self.peers.status, id=self.peers.id, name=self.peers.name)
        paired = {pid: p for pid, p in peers.items() if p["state"] == "paired"}
        ally_addrs = {p["addr"] for p in paired.values()}
        hidden = {d["id"] for d in out["districts"] if d["kind"] == "neighbor" and
                  (s["hosts"].get(d["host"]) or {}).get("addr") in ally_addrs}
        out["districts"] = [d for d in out["districts"] if d["id"] not in hidden]
        out["links"] = [l for l in out["links"] if l["to"] not in hidden and l["from"] not in hidden]
        out["hosts"] = [h for h in out["hosts"] if h["id"] + ":neighbor" not in hidden]
        net = s["districts"]["self:network"]
        for i, pid in enumerate(sorted(paired)):
            sh = (s.get("ally_shares") or {}).get(pid)
            if not sh:
                continue
            share, p = sh["share"], paired[pid]
            ox, oy = layout.ALLY_SLOTS[i % len(layout.ALLY_SLOTS)]
            pre = "ally:%s:" % pid
            kernel = None
            for d in share.get("districts") or []:
                r = d["rect"]
                nd = dict(d, id=pre + d["id"], host="ally:" + pid, ally=pid,
                          rect={"x": r["x"] + ox, "y": r["y"] + oy, "w": r["w"], "h": r["h"]},
                          chests=[pre + c for c in d.get("chests", [])],
                          unknowns=[{"x": u["x"] + ox, "y": u["y"] + oy} for u in d.get("unknowns", [])],
                          buildings=[dict(b, id=pre + b["id"], x=b["x"] + ox, y=b["y"] + oy,
                                          chests=[pre + c for c in b.get("chests", [])]) for b in d.get("buildings", [])])
                if d["kind"] == "kernel":
                    nd["label"] = "%s · %s" % (p["name"].upper(), d["label"])
                    kernel = nd
                out["districts"].append(nd)
            if kernel is None:
                continue
            for nd in [x for x in out["districts"] if x.get("ally") == pid and x is not kernel]:
                out["links"].append({"id": "l:" + nd["id"], "from": kernel["id"], "to": nd["id"], "kind": "conduit",
                                     "state": "active", "points": layout.link_points(kernel, nd)})
            out["links"].append({"id": "ally:" + pid, "from": "self:network", "to": kernel["id"], "kind": "ally",
                                 "state": "ghost" if p.get("offline") else "active",
                                 "points": layout.link_points(net, kernel)})
            # H43 item 4: a link between my block on an address the ally sees too and
            # the ally city itself (one card, one district - these are the links).
            shared = sorted(set((s.get("data") or {}).get("addresses") or {})
                            & set(share.get("addresses") or {}))
            for ip in shared[:8]:
                nb = next((d for d in out["districts"] if d.get("kind") == "neighbor"
                           and (s["hosts"].get(d["host"]) or {}).get("addr") == ip), None)
                out["links"].append({"id": "al:%s:%s" % (pid, ip),
                                     "from": (nb or net).get("id", "self:network"), "to": kernel["id"],
                                     "kind": "ally", "state": "ghost" if p.get("offline") else "active",
                                     "points": layout.link_points(nb or net, kernel)})
            h = share.get("host") or {}
            out["hosts"].append({"id": "ally:" + pid, "label": p["name"], "os": h.get("os", "?"),
                                 "kernel": h.get("kernel", "?"), "addr": p["addr"], "kind": "ally",
                                 "state": "offline" if p.get("offline") else "mapped", "origin": {"x": ox, "y": oy}})
            for c in share.get("chests") or []:
                out["chests"].append(dict(c, id=pre + c["id"], building=pre + c["building"],
                                          district=pre + c["district"], ally=p["name"]))
        cx, cy = layout.center(net)
        for k, g in enumerate(sorted((s.get("guests") or {}).values(), key=lambda g: g["id"])):
            out["agents"].append({"id": g["id"], "name": g["name"], "role": "guest", "persona": g["persona"],
                                  "x": round(cx - 2 + 1.5 * k, 2), "y": round(net["rect"]["y"] + net["rect"]["h"] + 0.8, 2),
                                  "facing": "sw", "state": "probing", "bubble": "visiting from " + g["from"],
                                  "thought": "Visiting from %s to check your doors from outside." % g["from"],
                                  "district": "self:network", "said": None, "mapping": 0.0, "guest": {"from": g["from"]}})
        out["stats"]["allies"] = len(paired)

    # ------------------------------------------------------------ persistence
    def save(self, force=False):
        if not self.path:
            return
        with self.lock:
            if not (self._dirty or force):
                return
            tmp = self.path + ".tmp"
            os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
            with open(tmp, "w") as f:
                json.dump(self.s, f, default=list)
            if os.name != "nt":  # H28a item 6: owner-only before the replace; world.json holds peer keys
                os.chmod(tmp, 0o600)
            os.replace(tmp, self.path)
            settings.restrict_to_owner(self.path)  # Windows: world.json (incl. peer keys) is owner-only
            self._dirty = False
