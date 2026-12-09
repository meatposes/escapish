class_name WorldModel
extends RefCounted
## Pure, deterministic helpers over a World Contract v1 snapshot:
## parsing/normalising, id indexes, diffing two snapshots, and building
## the HTTP requests for human chest actions. No nodes, no I/O.

## H28c item 8: the World Contract version this client speaks. Skew against
## it is reported with reject_reason() instead of looking like "server down".
const VERSION := 1

const BUILDING_KINDS := [
	"rack", "disk", "container", "folder", "file", "port", "switch",
	"process", "user", "terminal", "tower", "ring_segment", "gateway",
	"clock", "log", "cert", "booth", "watchtower", "signal", "sensor",
	"config", "daemon", "binary", "vault", "package",
]
const DISTRICT_KINDS := ["kernel", "filesystem", "network", "containers", "services", "users", "schedule", "logs", "neighbor"]
const BUILDING_STATES := ["ghost", "built", "warn", "threat", "secure"]
const SEVERITIES := ["critical", "high", "medium", "low", "info"]
const CHEST_ACTIONS := ["open", "fix", "accept", "reverify"]
const ROLE_TAGS := {"fs": "FS", "net": "NET", "os": "OS", "svc": "SVC", "containers": "CTR", "neighbors": "NBR",
	"tls": "TLS", "sched": "SCHED", "patch": "PATCH", "logs": "LOGS", "reaper": "REAPER", "referee": "REF"}
const PEER_STATES := ["seen", "outgoing", "incoming", "paired", "lost"]
const PEER_ACTIONS := ["pair", "approve", "reject", "unpair"]
const DECIDE_CHOICES := ["once", "always", "deny"]
const PROPOSAL_STATUSES := ["prescreen", "researching", "awaiting_you", "approved", "running", "done", "rejected", "denied", "blocked", "not_installed", "expired"]
const EXPOSURES := ["likely", "mitigated", "not_applicable", "unknown"]

var snap: Dictionary = {}
var buildings: Dictionary = {}  # id -> Building (with "_district" added)
var districts: Dictionary = {}  # id -> District
var agents: Dictionary = {}  # id -> Agent
var chests: Dictionary = {}  # id -> Chest
## H39: when the last update was an in-place delta merge (apply_delta), the
## new/changed ids in WorldModel.diff() shape; views read this when the old
## and current model are the same object, so pop-in/celebration effects keep
## working without a full reparse.
var last_delta_diff: Dictionary = {}
## Map content version: bumps only when a delta touches what the map's cached
## image draws. Deltas that only move agents or update counters (most of them,
## about one per second with the crew running) leave it alone, so the map does
## not re-render its whole static image for them.
const MAP_KEYS := ["districts", "links", "chests", "hosts"]
var map_rev := 0


## Parse JSON text into a model. Returns null when the text is not a
## version-1 world snapshot.
static func parse_text(text: String) -> WorldModel:
	var j := JSON.new()
	if j.parse(text) != OK:
		return null
	var data: Variant = j.data
	if typeof(data) != TYPE_DICTIONARY:
		return null
	return from_dict(data as Dictionary)


## H28c item 8: why parse_text() would refuse this body, "" when the body is
## fine (or unparseable - that is a transport error, not skew). Returns
## "VERSION SKEW: server speaks vN, this client speaks v1 - update the game"
## when the snapshot is a different World Contract version than VERSION.
static func reject_reason(text: String) -> String:
	var d: Variant = JSON.parse_string(text)
	if typeof(d) != TYPE_DICTIONARY:
		return ""
	var dd: Dictionary = d
	if not dd.has("districts"):
		return ""
	var v := int(dd.get("version", 0))
	if v != VERSION:
		return "VERSION SKEW: server speaks v%d, this client speaks v%d - update the game" % [v, VERSION]
	return ""


static func from_dict(d: Dictionary) -> WorldModel:
	if not d.has("districts") or int(d.get("version", 0)) != VERSION:
		return null
	var m := WorldModel.new()
	m._load(d)
	return m


## H39: (re)build snap + the id indexes from a snapshot dict. Shared by
## from_dict() and apply_delta() so a delta-merged model is exactly what a
## full reparse of the same snapshot produces.
func _load(d: Dictionary) -> void:
	snap = d
	districts.clear()
	buildings.clear()
	agents.clear()
	chests.clear()
	for dv in _arr(d, "districts"):
		var dist: Dictionary = dv
		districts[str(dist.get("id", ""))] = dist
		for bv in _arr(dist, "buildings"):
			var b: Dictionary = bv
			b["_district"] = str(dist.get("id", ""))
			buildings[str(b.get("id", ""))] = b
	for av in _arr(d, "agents"):
		var a: Dictionary = av
		agents[str(a.get("id", ""))] = a
	for cv in _arr(d, "chests"):
		var c: Dictionary = cv
		chests[str(c.get("id", ""))] = c


static func _arr(d: Dictionary, key: String) -> Array:
	var v: Variant = d.get(key, [])
	if typeof(v) == TYPE_ARRAY:
		return v as Array
	return []


func seq() -> int:
	return int(snap.get("seq", 0))


func now() -> float:
	return float(snap.get("now", 0.0))


func operation() -> String:
	return str(snap.get("operation", ""))


func away() -> Dictionary:
	var v: Variant = snap.get("away", null)
	if typeof(v) == TYPE_DICTIONARY:
		return v as Dictionary
	return {}


func brain() -> Dictionary:
	var v: Variant = snap.get("brain", null)
	return v as Dictionary if typeof(v) == TYPE_DICTIONARY else {}


## Crew roster; falls back to the agents list for older snapshots.
func roster() -> Array:
	var r := _arr(snap, "roster")
	if not r.is_empty():
		return r
	var out: Array = []
	for av in agent_list():
		var a: Dictionary = av
		out.append({"id": a.get("id", ""), "name": a.get("name", ""), "persona": a.get("persona", ""), "role": a.get("role", ""), "recruited": true})
	return out


## Agent id for a recruit event's `agent` (an agent id or a persona id).
func agent_for(ref: String) -> String:
	if agents.has(ref):
		return ref
	for id in agents.keys():
		if str((agents[id] as Dictionary).get("persona", "")) == ref:
			return id
	return ""


## Which character should answer a question about a chest (before the
## server says): the agent working the chest's district, else the first.
func guess_answerer(chest: Dictionary) -> Dictionary:
	var did := str(chest.get("district", ""))
	for av in agent_list():
		if str((av as Dictionary).get("district", "")) == did:
			return av
	var al := agent_list()
	return al[0] if not al.is_empty() else {}


func _dict(key: String) -> Dictionary:
	var v: Variant = snap.get(key, null)
	return v as Dictionary if typeof(v) == TYPE_DICTIONARY else {}


func peers() -> Array:
	return _arr(snap, "peers")


func peer_listener() -> Dictionary:
	return _dict("peer_listener")


func questions() -> Array:
	return _arr(snap, "questions")


func proposals() -> Array:
	return _arr(snap, "proposals")


func toolbox() -> Dictionary:
	return _dict("toolbox")  # H46 item 7: {tools, missing, os, t} - counts only


func learned() -> Array:
	return _arr(snap, "learned")


func agentic() -> Dictionary:
	return _dict("agentic")


func preblocks_on() -> bool:
	# H31: safety pre-blocks state; absent key = ON (the server default).
	return bool(agentic().get("preblocks", true))


func lifted(q: Dictionary) -> Array:
	# H31: what the safety pre-blocks would have dropped from a question/proposal.
	var v = q.get("lifted", [])
	return v if typeof(v) == TYPE_ARRAY else []


func score() -> Dictionary:
	return _dict("score")


func proposal(id: String) -> Dictionary:
	for pv in proposals():
		if str((pv as Dictionary).get("id", "")) == id:
			return pv
	for qv in questions():
		if str((qv as Dictionary).get("id", "")) == id:
			return qv
	return {}


## The peer currently mid-pairing (outgoing/incoming), else {}.
func pairing_peer() -> Dictionary:
	for pv in peers():
		if str((pv as Dictionary).get("state", "")) in ["outgoing", "incoming"]:
			return pv
	return {}


func peer_by_id(id: String) -> Dictionary:
	for pv in peers():
		if str((pv as Dictionary).get("id", "")) == id:
			return pv
	return {}


## Display name for an ally (district `ally` = peer id; chest `ally` = name).
func ally_name(ally: String) -> String:
	var p := peer_by_id(ally)
	if not p.is_empty():
		return str(p.get("name", ally))
	for hv in host_list():
		var h: Dictionary = hv
		if str(h.get("id", "")) == ally or str(h.get("id", "")) == "ally:" + ally:
			return str(h.get("label", ally))
	return ally


## Is this ally's game offline (host state offline, or peer lost)?
func ally_offline(ally: String) -> bool:
	for hv in host_list():
		var h: Dictionary = hv
		if str(h.get("kind", "")) == "ally" and (str(h.get("id", "")).ends_with(ally) or str(h.get("ally", "")) == ally):
			return str(h.get("state", "")) == "offline"
	return str(peer_by_id(ally).get("state", "")) == "lost"


static func is_ally_district(d: Dictionary) -> bool:
	return str(d.get("ally", "")) != "" or str(d.get("id", "")).begins_with("ally:")


static func district_ally(d: Dictionary) -> String:
	var a := str(d.get("ally", ""))
	if a == "" and str(d.get("id", "")).begins_with("ally:"):
		a = str(d.get("id", "")).get_slice(":", 1)
	return a


static func is_ally_chest(c: Dictionary) -> bool:
	var a: Variant = c.get("ally", null)
	return typeof(a) == TYPE_STRING and (a as String) != ""


## Human actions allowed on a chest. Ally chests are read-only (ASK only).
static func chest_actions(c: Dictionary) -> Array:
	return ["ask"] if is_ally_chest(c) else ["open", "fix", "accept", "ask"]


static func is_guest(a: Dictionary) -> bool:
	return typeof(a.get("guest", null)) == TYPE_DICTIONARY


static func level_for(xp: float) -> int:
	return int(floor(sqrt(maxf(xp, 0.0) / 10.0)))


## 0..1 progress from the current level's XP floor to the next.
static func xp_progress(xp: float) -> float:
	var l := level_for(xp)
	var lo := 10.0 * l * l
	var hi := 10.0 * (l + 1) * (l + 1)
	return clampf((xp - lo) / (hi - lo), 0.0, 1.0)


## H45 item 6: the patch-now group - fixable + (KEV or high EPSS). The server
## marks patch_now on vuln chests (checks.py) and sorts the group first.
static func patch_now_group(chests: Array) -> Array:
	var out: Array = []
	for cv in chests:
		if typeof(cv) == TYPE_DICTIONARY and bool((cv as Dictionary).get("patch_now", false)):
			out.append(cv)
	return out


## Chests for the rail: "mine" | "allies" | "all", sorted as chests_sorted().
func chests_filtered(which: String) -> Array:
	var out: Array = []
	for cv in chests_sorted():
		var ally := is_ally_chest(cv as Dictionary)
		if which == "all" or (which == "allies" and ally) or (which == "mine" and not ally):
			out.append(cv)
	return out


## Cell bounds of home districts, or of everything incl. allied cities.
func cells_bounds(include_allies: bool) -> Rect2:
	var first := true
	var out := Rect2()
	for dv in district_list():
		var d: Dictionary = dv
		if not include_allies and is_ally_district(d):
			continue
		var r := rect_of(d)
		out = r if first else out.merge(r)
		first = false
	return out


func setup_needed() -> bool:
	return bool(snap.get("setup_needed", false))


func settings_meta() -> Dictionary:
	return _dict("settings_meta")


func rulebook() -> Dictionary:
	return _dict("rulebook")


func quests() -> Array:
	return _arr(snap, "quests")


## Agent id for a role or id ("handoff" refs may be either).
func agent_for_role(ref: String) -> String:
	var id := agent_for(ref)
	if id != "":
		return id
	for av in agent_list():
		if str((av as Dictionary).get("role", "")) == ref:
			return str((av as Dictionary).get("id", ""))
	return ""


func agent_for_persona(persona: String) -> String:
	for av in agent_list():
		if str((av as Dictionary).get("persona", "")) == persona:
			return str((av as Dictionary).get("id", ""))
	return ""


func stats() -> Dictionary:
	var v: Variant = snap.get("stats", {})
	return v as Dictionary if typeof(v) == TYPE_DICTIONARY else {}


func district_list() -> Array:
	return _arr(snap, "districts")


func link_list() -> Array:
	return _arr(snap, "links")


func agent_list() -> Array:
	return _arr(snap, "agents")


func chest_list() -> Array:
	return _arr(snap, "chests")


func host_list() -> Array:
	return _arr(snap, "hosts")


## Chests sorted for the rail: new first, then by severity, then newest.
func chests_sorted() -> Array:
	var out := chest_list().duplicate()
	out.sort_custom(func(a: Dictionary, b: Dictionary) -> bool:
		var an := 0 if str(a.get("status", "")) in ["new", "reopened"] else 1
		var bn := 0 if str(b.get("status", "")) in ["new", "reopened"] else 1
		if an != bn:
			return an < bn
		var asv := SEVERITIES.find(str(a.get("severity", "info")))
		var bsv := SEVERITIES.find(str(b.get("severity", "info")))
		if asv != bsv:
			return asv < bsv
		return float(a.get("found_at", 0.0)) > float(b.get("found_at", 0.0)))
	return out


func new_chest_count() -> int:
	var n := 0
	for c in chest_list():
		if str((c as Dictionary).get("status", "")) in ["new", "reopened"]:
			n += 1
	return n


static func addr_list_from(v: Variant) -> Array:
	## H43 item 3: data["addresses"] -> rail rows, newest sighting first.
	var out: Array = []
	if typeof(v) != TYPE_DICTIONARY:
		return out
	for k in (v as Dictionary).keys():
		var rv: Variant = (v as Dictionary)[k]
		var rec: Dictionary = rv if typeof(rv) == TYPE_DICTIONARY else {}
		var rip: Variant = rec.get("ip")  # GDScript `or` yields a bool - no Python-style fallback
		out.append({"ip": str(rip) if rip != null and str(rip) != "" else str(k), "key": str(k), "last_seen": float(rec.get("last_seen", 0.0)), "rec": rec})
	out.sort_custom(func(a: Dictionary, b: Dictionary) -> bool:
		return float(a.get("last_seen", 0.0)) > float(b.get("last_seen", 0.0)))
	return out


func address_list() -> Array:
	var rows := addr_list_from(snap.get("addresses", {}))
	var names := host_labels(snap.get("hosts", []))
	for r in rows:
		(r as Dictionary)["label"] = str(names.get(str((r as Dictionary)["ip"]), ""))
	return rows


## Hosts arrive as a LIST of {id, addr, label, ...} in the snapshot (a dict
## in older fixtures/tests); normalise to id -> host.
static func hosts_by_id(hosts: Variant) -> Dictionary:
	if typeof(hosts) == TYPE_DICTIONARY:
		return hosts
	var out := {}
	if typeof(hosts) == TYPE_ARRAY:
		for hv in hosts:
			if typeof(hv) == TYPE_DICTIONARY:
				out[str((hv as Dictionary).get("id", ""))] = hv
	return out


## ip -> the name the map shows for it ("" when the label is just the ip).
static func host_labels(hosts: Variant) -> Dictionary:
	var out := {}
	var byid := hosts_by_id(hosts)
	for hid in byid:
		var h: Dictionary = byid[hid]
		var a := str(h.get("addr", ""))
		var l := str(h.get("label", ""))
		if a != "" and l != "" and l != a:
			out[a] = l
	return out


func address_count() -> int:
	var v: Variant = snap.get("addresses", {})
	return (v as Dictionary).size() if typeof(v) == TYPE_DICTIONARY else 0


static func name_prefix(a: String, b: String) -> String:
	## H43 3c: the shared leading run (>= 4 chars) of two host names, accepted
	## only at a label boundary so "nas" never matches "nano". "" = unrelated.
	if a == "" or b == "":
		return ""
	var la := a.to_lower()
	var lb := b.to_lower()
	var n := mini(la.length(), lb.length())
	var i := 0
	while i < n and la[i] == lb[i]:
		i += 1
	if i < 4:
		return ""
	var p := la.substr(0, i)
	var lastc := p[p.length() - 1]
	var c := la[i] if i < la.length() else "."
	var e := lb[i] if i < lb.length() else "."
	var br := lastc == "." or lastc == "-" or lastc == "_" \
			or c == "." or c == "-" or c == "_" or e == "." or e == "-" or e == "_"
	return p if br else ""


static func addr_district(hosts: Variant, districts: Variant, ip: String) -> String:
	## H43 3c: the id of the neighbour district whose host record carries this
	## address, "" when the address has no district on the map.
	hosts = hosts_by_id(hosts)  # the snapshot sends hosts as a LIST
	if ip == "" or typeof(districts) != TYPE_DICTIONARY:
		return ""
	for did in (districts as Dictionary).keys():
		var d: Dictionary = (districts as Dictionary)[did]
		if str(d.get("kind", "")) != "neighbor":
			continue
		var h: Variant = (hosts as Dictionary).get(str(d.get("host", "")), null)
		if typeof(h) == TYPE_DICTIONARY and str((h as Dictionary).get("addr", "")) == ip:
			return str(did)
	return ""


static func addr_buildings(buildings: Variant, district_id: String) -> Array:
	## H43 3c: every building on the address's district - label, kind, detail.
	var out: Array = []
	if district_id == "" or typeof(buildings) != TYPE_DICTIONARY:
		return out
	for bid in (buildings as Dictionary).keys():
		var b: Dictionary = (buildings as Dictionary)[bid]
		if str(b.get("_district", "")) != district_id:
			continue
		var det := ""
		var dv: Variant = b.get("detail", null)
		if typeof(dv) == TYPE_DICTIONARY:
			var parts: Array = []
			for k in (dv as Dictionary).keys():
				parts.append("%s: %s" % [str(k), str((dv as Dictionary)[k])])
			det = ", ".join(parts)
		out.append({"label": str(b.get("label", "")), "kind": str(b.get("kind", "")), "detail": det})
	out.sort_custom(func(a: Dictionary, b: Dictionary) -> bool:
		return str(a["kind"]) + str(a["label"]) < str(b["kind"]) + str(b["label"]))
	return out


static func addr_chests(chests: Variant, district_id: String) -> Array:
	## H43 3c: the chests on the address's district - id, title, severity, status.
	var out: Array = []
	if district_id == "" or typeof(chests) != TYPE_DICTIONARY:
		return out
	for cid in (chests as Dictionary).keys():
		var c: Dictionary = (chests as Dictionary)[cid]
		if str(c.get("district", "")) != district_id:
			continue
		out.append({"id": str(cid), "title": str(c.get("title", "")),
				"severity": str(c.get("severity", "info")), "status": str(c.get("status", ""))})
	out.sort_custom(func(a: Dictionary, b: Dictionary) -> bool:
		return SEVERITIES.find(str(a["severity"])) < SEVERITIES.find(str(b["severity"])))
	return out


static func addr_related(recs: Variant, ip: String, links: Variant) -> Array:
	## H43 3c: other addresses linked to this one - same network fingerprint
	## (gateway), same vendor, a shared name prefix, or seen by an ally city.
	var out: Array = []
	if typeof(recs) != TYPE_DICTIONARY or ip == "":
		return out
	var rd := recs as Dictionary
	var mv: Variant = rd.get(ip, null)
	var mine: Dictionary = mv if typeof(mv) == TYPE_DICTIONARY else {}
	var ally: Array = []
	if typeof(links) == TYPE_ARRAY:
		for l in (links as Array):
			if typeof(l) != TYPE_DICTIONARY:
				continue
			var lid := str((l as Dictionary).get("id", ""))
			if lid.begins_with("al:"):
				ally.append(lid)
	for k in rd.keys():
		if str(k) == ip:
			continue
		var rv: Variant = rd.get(k, null)
		if typeof(rv) != TYPE_DICTIONARY:
			continue
		var r: Dictionary = rv
		var why := ""
		var nfp := str(mine.get("net_fp", ""))
		if nfp != "" and nfp == str(r.get("net_fp", "")):
			why = "same network"
		elif str(mine.get("vendor", "")) != "" and str(mine.get("vendor", "")) == str(r.get("vendor", "")):
			why = "same vendor"
		elif name_prefix(str(mine.get("rdns", "")), str(r.get("rdns", ""))) != "":
			why = "name prefix"
		else:
			var rip0 := str(r.get("ip", ""))
			for lid in ally:
				if lid.ends_with(":" + str(k)) or (rip0 != "" and lid.ends_with(":" + rip0)):
					why = "ally city sees it"
					break
		if why != "":
			var rip := str(r.get("ip", ""))
			out.append({"ip": rip if rip != "" else str(k), "why": why})
	out.sort_custom(func(a: Dictionary, b: Dictionary) -> bool:
		return str(a["ip"]) < str(b["ip"]))
	return out


static func hit_addr(b: Variant) -> String:
	## H43 3d: the address a map hit stands for - a neighbour host tower
	## carries its ip in detail.addr; anything else is not an address.
	if typeof(b) != TYPE_DICTIONARY:
		return ""
	var dv: Variant = (b as Dictionary).get("detail", null)
	if typeof(dv) != TYPE_DICTIONARY:
		return ""
	return str((dv as Dictionary).get("addr", ""))


static func district_addr(districts: Variant, hosts: Variant, buildings: Variant, did: String) -> String:
	## H43 3d: the address a district stands for - its host record's addr,
	## falling back to the host tower building's detail.addr.
	if typeof(districts) != TYPE_DICTIONARY or did == "":
		return ""
	var dv: Variant = (districts as Dictionary).get(did, null)
	if typeof(dv) != TYPE_DICTIONARY:
		return ""
	var hid := str((dv as Dictionary).get("host", ""))
	hosts = hosts_by_id(hosts)  # the snapshot sends hosts as a LIST
	if typeof(hosts) == TYPE_DICTIONARY:
		var hv: Variant = (hosts as Dictionary).get(hid, null)
		if typeof(hv) == TYPE_DICTIONARY:
			var a := str((hv as Dictionary).get("addr", ""))
			if a != "":
				return a
	if typeof(buildings) == TYPE_DICTIONARY:
		return hit_addr((buildings as Dictionary).get(hid + ":host", null))
	return ""


static func rect_of(d: Dictionary) -> Rect2:
	var r: Variant = d.get("rect", {})
	if typeof(r) != TYPE_DICTIONARY:
		return Rect2()
	var rd: Dictionary = r
	return Rect2(float(rd.get("x", 0)), float(rd.get("y", 0)), float(rd.get("w", 1)), float(rd.get("h", 1)))


## Cell-space bounds of every district (for "frame all").
func world_cells_bounds() -> Rect2:
	var first := true
	var out := Rect2()
	for dv in district_list():
		var r := rect_of(dv as Dictionary)
		out = r if first else out.merge(r)
		first = false
	return out


static func role_tag(role: String) -> String:
	return str(ROLE_TAGS.get(role, role.to_upper()))


## Diff two snapshots by id. `old` may be null (first load: everything is
## "new" but callers usually ignore that). Returns arrays of ids.
static func diff(old: WorldModel, cur: WorldModel) -> Dictionary:
	var out := {
		"new_buildings": [], "changed_buildings": [], "new_agents": [], "moved_agents": [],
		"new_chests": [], "changed_chests": [], "new_districts": [],
	}
	if cur == null:
		return out
	for id in cur.districts.keys():
		if old == null or not old.districts.has(id):
			(out["new_districts"] as Array).append(id)
	for id in cur.buildings.keys():
		if old == null or not old.buildings.has(id):
			(out["new_buildings"] as Array).append(id)
		elif str((old.buildings[id] as Dictionary).get("state", "")) != str((cur.buildings[id] as Dictionary).get("state", "")):
			(out["changed_buildings"] as Array).append(id)
	for id in cur.agents.keys():
		if old == null or not old.agents.has(id):
			(out["new_agents"] as Array).append(id)
		else:
			var a: Dictionary = old.agents[id]
			var b: Dictionary = cur.agents[id]
			if not is_equal_approx(float(a.get("x", 0)), float(b.get("x", 0))) or not is_equal_approx(float(a.get("y", 0)), float(b.get("y", 0))):
				(out["moved_agents"] as Array).append(id)
	for id in cur.chests.keys():
		if old == null or not old.chests.has(id):
			(out["new_chests"] as Array).append(id)
		elif str((old.chests[id] as Dictionary).get("status", "")) != str((cur.chests[id] as Dictionary).get("status", "")):
			(out["changed_chests"] as Array).append(id)
	return out


## Build the HTTP request for a human chest action.
## Returns {"ok": bool, "error": String, "method": "POST", "url": String, "body": String}.
static func chest_request(base: String, chest_id: String, action: String, justification: String = "") -> Dictionary:
	if chest_id.strip_edges() == "":
		return {"ok": false, "error": "missing chest id"}
	if not action in CHEST_ACTIONS:
		return {"ok": false, "error": "unknown action"}
	var body := {}
	if action == "accept":
		var j := justification.strip_edges()
		if j == "":
			return {"ok": false, "error": "justification required"}
		body["justification"] = j
	return {
		"ok": true, "error": "", "method": "POST",
		"url": "%s/api/chests/%s/%s" % [base, chest_id.uri_encode(), action],
		"body": JSON.stringify(body),
	}


## The chest status a successful action leaves behind (for reconciling after a lost reply).
static func status_after(action: String) -> String:
	return {"open": "opened", "fix": "fix_pending", "accept": "accepted"}.get(action, "")


static func ask_request(base: String, chest_id: String, question: String) -> Dictionary:
	var q := question.strip_edges()
	if chest_id.strip_edges() == "" or q == "":
		return {"ok": false, "error": "question required"}
	return {"ok": true, "error": "", "method": "POST", "url": "%s/api/chests/%s/ask" % [base, chest_id.uri_encode()], "body": JSON.stringify({"question": q})}


static func decide_request(base: String, proposal_id: String, choice: String, note: String = "") -> Dictionary:
	if proposal_id.strip_edges() == "" or not choice in DECIDE_CHOICES:
		return {"ok": false, "error": "bad decision"}
	var body := {"choice": choice}
	if note.strip_edges() != "":
		body["note"] = note.strip_edges()
	return {"ok": true, "error": "", "method": "POST", "url": "%s/api/proposals/%s/decide" % [base, proposal_id.uri_encode()], "body": JSON.stringify(body)}


## H42 item 2: ask the Referee to rule again after a FAILED ruling. The server
## (Proposals.rerule) does the gating: awaiting_you + failed ruling + 30 s per proposal.
static func rerule_request(base: String, proposal_id: String) -> Dictionary:
	if proposal_id.strip_edges() == "":
		return {"ok": false, "error": "bad proposal id"}
	return {"ok": true, "error": "", "method": "POST", "url": "%s/api/proposals/%s/rerule" % [base, proposal_id.uri_encode()], "body": ""}


## Questions REF HOUND already approved that are read-only T0-T2: they can be decided together.
## Mirrors server Proposals.batch_candidates (T3 and Referee "ask" rulings never batch).
static func batch_candidates(qs: Array) -> Array:
	var out: Array = []
	for qv in qs:
		if typeof(qv) != TYPE_DICTIONARY:
			continue
		var q: Dictionary = qv
		var rf: Dictionary = q.get("referee", {}) if typeof(q.get("referee", {})) == TYPE_DICTIONARY else {}
		if str(rf.get("verdict", "")) == "approve" and str(q.get("tier", "")) in ["T0", "T1", "T2"]:
			out.append(str(q.get("id", "")))
	return out


## POST /api/proposals/decide-batch {choice, ids}: the ids the human saw, so nothing new sneaks in.
static func decide_batch_request(base: String, choice: String, ids: Array) -> Dictionary:
	if not choice in DECIDE_CHOICES or ids.is_empty():
		return {"ok": false, "error": "bad batch decision"}
	return {"ok": true, "error": "", "method": "POST", "url": "%s/api/proposals/decide-batch" % base,
		"body": JSON.stringify({"choice": choice, "ids": ids})}


static func peer_request(base: String, peer_id: String, action: String) -> Dictionary:
	if peer_id.strip_edges() == "" or not action in PEER_ACTIONS:
		return {"ok": false, "error": "bad peer action"}
	return {"ok": true, "error": "", "method": "POST", "url": "%s/api/peers/%s/%s" % [base, peer_id.uri_encode(), action], "body": "{}"}


## Like chest_request, but refuses triage on read-only ally chests.
static func chest_request_for(base: String, chest: Dictionary, action: String, justification: String = "") -> Dictionary:
	if not action in chest_actions(chest):
		return {"ok": false, "error": "read-only: this chest belongs to an ally"}
	return chest_request(base, str(chest.get("id", "")), action, justification)


static func _post(url: String, body: Variant) -> Dictionary:
	return {"ok": true, "error": "", "method": "POST", "url": url, "body": JSON.stringify(body)}


static func settings_put_request(base: String, values: Dictionary, confirm_public := false) -> Dictionary:
	if values.is_empty():
		return {"ok": false, "error": "nothing to save"}
	var body := {"values": values}
	if confirm_public:  # H43 item 1: the admin confirmed public address space
		body["confirm_public"] = true
	return {"ok": true, "error": "", "method": "PUT", "url": base + "/api/settings", "body": JSON.stringify(body)}


## H43 item 1: true when a CIDR includes addresses outside private / loopback /
## link-local / CGNAT space. Mirrors server settings.is_local_net (IPv4 only:
## the settings form only accepts IPv4 CIDRs, so ULA never reaches this code).
static func cidr_is_public(cidr: String) -> bool:
	var t := cidr.strip_edges()
	var slash := t.find("/")
	if slash < 1:
		return false
	var octets := t.substr(0, slash).split(".")
	if octets.size() != 4:
		return false
	var ip := 0
	for o in octets:
		var ost := str(o)
		if ost.length() > 3 or not ost.is_valid_int():
			return false
		var ov := int(ost)
		if ov > 255:
			return false
		ip = (ip << 8) | ov
	var pre_s := t.substr(slash + 1)
	if not pre_s.is_valid_int():
		return false
	var pre := int(pre_s)
	if pre < 0 or pre > 32:
		return false
	var mask := ((1 << 32) - 1) - ((1 << (32 - pre)) - 1)
	var start := ip & mask
	var end := start | (((1 << 32) - 1) - mask)
	# fully inside one of these -> local: 10/8, 172.16/12, 192.168/16,
	# 127/8 loopback, 169.254/16 link-local, 100.64/10 CGNAT
	for r in [[0x0A000000, 0x0AFFFFFF], [0xAC100000, 0xAC1FFFFF], [0xC0A80000, 0xC0A8FFFF],
			[0x7F000000, 0x7FFFFFFF], [0xA9FE0000, 0xA9FEFFFF], [0x64400000, 0x647FFFFF]]:
		if start >= int(r[0]) and end <= int(r[1]):
			return false
	return true


## H43 item 1: true when a saved-values dict carries any public subnet. The
## settings PUT then needs confirm_public = true (the server re-checks anyway).
static func subnets_public(values: Dictionary) -> bool:
	var v: Variant = values.get("subnets", null)
	if typeof(v) != TYPE_ARRAY:
		return false
	for s in v:
		if cidr_is_public(str(s)):
			return true
	return false


static func llm_test_request(base: String) -> Dictionary:
	return _post(base + "/api/llm/test", {})


static func restart_request(base: String) -> Dictionary:
	return _post(base + "/api/server/restart", {})


static func rulebook_decide_request(base: String, amendment_id: String, choice: String, edit: Variant = null) -> Dictionary:
	if amendment_id.strip_edges() == "" or not choice in ["approve", "reject"]:
		return {"ok": false, "error": "bad rulebook decision"}
	var body := {"choice": choice}
	if typeof(edit) == TYPE_DICTIONARY and not (edit as Dictionary).is_empty():
		body["edit"] = edit
	return _post("%s/api/rulebook/%s/decide" % [base, amendment_id.uri_encode()], body)


static func rollback_request(base: String, version: int) -> Dictionary:
	if version < 0:
		return {"ok": false, "error": "bad version"}
	return _post(base + "/api/rulebook/rollback", {"version": version})


static func review_request(base: String) -> Dictionary:
	return _post(base + "/api/rulebook/review", {})


static func quest_abandon_request(base: String, quest_id: String) -> Dictionary:
	if quest_id.strip_edges() == "":
		return {"ok": false, "error": "missing quest id"}
	return _post("%s/api/quests/%s/abandon" % [base, quest_id.uri_encode()], {})


## Client-side validation (the server re-validates). "" = ok, else a message.
static func check_cidr(s: String) -> String:
	var t := s.strip_edges()
	var parts := t.split("/")
	if parts.size() != 2 or not parts[1].is_valid_int():
		return "use a.b.c.d/prefix"
	var oct := parts[0].split(".")
	if oct.size() != 4:
		return "use a.b.c.d/prefix"
	for o in oct:
		if not o.is_valid_int() or int(o) < 0 or int(o) > 255:
			return "each part must be 0-255"
	if int(parts[1]) < 8 or int(parts[1]) > 32:
		return "prefix must be /8 to /32"
	return ""


static func check_host_port(s: String) -> String:
	var t := s.strip_edges()
	var i := t.rfind(":")
	if i <= 0:
		return "use host:port"
	var port := t.substr(i + 1)
	if not port.is_valid_int() or int(port) < 1 or int(port) > 65535:
		return "port must be 1-65535"
	var host := t.substr(0, i)
	for ch in host:
		if not (ch.is_valid_identifier() or ch in ".-0123456789"):
			return "bad host name"
	return ""


## Pure seed-list logic for the "add a game by address" UI. The settings API is
## the source of truth; these only compute the next list so the UI can react
## (show "added - looking for it" or an error) around the round-trip.
## Returns {ok, error, added, seeds}.
static func seeds_add(seeds: Array, addr: String) -> Dictionary:
	var a := addr.strip_edges()
	var msg := check_host_port(a)
	if msg != "":
		return {"ok": false, "error": msg, "added": false, "seeds": seeds.duplicate()}
	if a in seeds:
		return {"ok": true, "error": "", "added": false, "seeds": seeds.duplicate()}
	var out := seeds.duplicate()
	out.append(a)
	return {"ok": true, "error": "", "added": true, "seeds": out}


## The seed list without `addr`. Idempotent: removing an absent entry is a no-op.
static func seeds_remove(seeds: Array, addr: String) -> Dictionary:
	var a := addr.strip_edges()
	var out := seeds.duplicate()
	out.erase(a)
	return {"ok": true, "error": "", "seeds": out}


## Peers that were not paired in `prev` (or were absent) but ARE paired in
## `cur`. Drives the allied-city banner and the initial camera framing: on the
## first snapshot `prev` is empty, so every already-paired peer is a transition.
## Returns [{id, name}, ...].
static func peers_paired_transitions(prev_peers: Array, cur_peers: Array) -> Array:
	var was := {}
	for pv in prev_peers:
		var p: Dictionary = pv
		was[str(p.get("id", ""))] = str(p.get("state", "")) == "paired"
	var out: Array = []
	for cv in cur_peers:
		var p: Dictionary = cv
		var pid := str(p.get("id", ""))
		if pid == "":
			continue
		if str(p.get("state", "")) == "paired" and not bool(was.get(pid, false)):
			out.append({"id": pid, "name": str(p.get("name", pid))})
	return out


## Human-readable lines for a Rulebook amendment diff.
static func amendment_lines(a: Dictionary) -> Array:
	var d: Dictionary = a.get("diff", {}) if typeof(a.get("diff", {})) == TYPE_DICTIONARY else {}
	var out: Array = []
	match str(a.get("kind", "")):
		"severity":
			out.append("Finding %s: severity -> %s" % [str(d.get("key", "?")), str(d.get("severity", "default")) if d.get("severity", null) != null else "default"])
			if typeof(d.get("context", null)) == TYPE_ARRAY and not (d["context"] as Array).is_empty():
				out.append("only when: " + ", ".join(PackedStringArray((d["context"] as Array).map(func(x: Variant) -> String: return str(x)))))
		"refresh":
			out.append("Recheck %s every %s (was %s)" % [str(d.get("recipe", "?")), human_duration(float(d.get("seconds", 0))) if d.get("seconds", null) else "default", human_duration(float(d.get("from", 0))) if d.get("from", null) else "default"])
		"playbook":
			out.append("%s's playbook gains: \"%s\"" % [str(d.get("persona", "?")).replace("_", " ").capitalize(), str(d.get("add", ""))])
		"retire":
			out.append("Retire learned test %s" % str(d.get("learned", "?")))
		"quest_template", "quest":
			var tpl: Variant = d.get("template", {})
			out.append("New quest template: %s" % (str((tpl as Dictionary).get("title", "?")) if typeof(tpl) == TYPE_DICTIONARY else str(tpl)))
		_:
			for k in d.keys():
				out.append("%s: %s" % [str(k), str(d[k])])
	return out


static func away_seen_request(base: String) -> Dictionary:
	return {"ok": true, "error": "", "method": "POST", "url": base + "/api/away/seen", "body": "{}"}


static func events_url(base: String, since: int) -> String:
	return "%s/api/events?since=%d" % [base, since]


## H39: the delta endpoint. The server answers with a compact delta while it
## still remembers the snapshot at `since` (WORLD_CONTRACT "World deltas"),
## or with a full snapshot when it does not (delta carries "full": true).
static func world_delta_url(base: String, since: int) -> String:
	return "%s/api/world?since=%d" % [base, since]


## H39: merge a server delta into this model in place. Returns false - and
## changes nothing - when the body is not a usable delta (empty, a full
## snapshot, version skew, stale seq, malformed sections); callers then do
## one full fetch. On success the model equals what a full reparse of the
## merged snapshot gives, and last_delta_diff carries the new/changed ids in
## WorldModel.diff() shape for the views.
func apply_delta(delta: Dictionary) -> bool:
	if delta.is_empty() or delta.get("full", true) != false:
		return false
	if int(delta.get("version", VERSION)) != VERSION:
		return false
	var dseq := int(delta.get("seq", 0))
	if dseq < seq():
		return false
	var changed: Variant = delta.get("changed", {})
	var removed: Variant = delta.get("removed", {})
	var setd: Variant = delta.get("set", {})
	if typeof(changed) != TYPE_DICTIONARY or typeof(removed) != TYPE_DICTIONARY or typeof(setd) != TYPE_DICTIONARY:
		return false
	# Validate every section BEFORE touching snap, so a malformed delta can
	# never leave a half-merged model behind.
	for key in (changed as Dictionary):
		if typeof((changed as Dictionary)[key]) != TYPE_DICTIONARY:
			return false
	for key in (removed as Dictionary):
		if typeof((removed as Dictionary)[key]) != TYPE_ARRAY:
			return false
	# Pre-merge index copies so last_delta_diff can split new vs changed.
	var ob := buildings.duplicate()
	var oa := agents.duplicate()
	var oc := chests.duplicate()
	var od := districts.duplicate()
	for key in (changed as Dictionary):
		var by_id: Variant = (changed as Dictionary)[key]
		var lst: Array = _arr(snap, key).duplicate()
		var idx := {}
		for i in range(lst.size()):
			var o: Variant = lst[i]
			if typeof(o) == TYPE_DICTIONARY and (o as Dictionary).has("id"):
				idx[str((o as Dictionary)["id"])] = i
		for oid in (by_id as Dictionary):
			var o: Variant = (by_id as Dictionary)[oid]
			var i: int = int(idx.get(str(oid), -1))
			if i >= 0:
				lst[i] = o
			else:
				lst.append(o)
		snap[key] = lst
	for key in (removed as Dictionary):
		var ids: Variant = (removed as Dictionary)[key]
		var keep: Array = []
		for o in _arr(snap, key):
			if typeof(o) == TYPE_DICTIONARY and (ids as Array).has(str((o as Dictionary).get("id", ""))):
				continue
			keep.append(o)
		snap[key] = keep
	for key in (setd as Dictionary):
		snap[key] = (setd as Dictionary)[key]
	for key in MAP_KEYS:
		if (changed as Dictionary).has(key) or (removed as Dictionary).has(key) or (setd as Dictionary).has(key):
			map_rev += 1
			break
	snap["seq"] = dseq
	_load(snap)
	last_delta_diff = _diff_dicts(od, ob, oa, oc, districts, buildings, agents, chests)
	return true


## H39: WorldModel.diff() over id-index dicts - used when a delta was applied
## in place and old == cur is the same object, so the pair diff would be empty.
static func _diff_dicts(od: Dictionary, ob: Dictionary, oa: Dictionary, oc: Dictionary,
		nd: Dictionary, nb: Dictionary, na: Dictionary, nc: Dictionary) -> Dictionary:
	var out := {
		"new_buildings": [] as Array, "changed_buildings": [] as Array,
		"new_agents": [] as Array, "moved_agents": [] as Array,
		"new_chests": [] as Array, "changed_chests": [] as Array,
		"new_districts": [] as Array,
	}
	for id in nd.keys():
		if not od.has(id):
			(out["new_districts"] as Array).append(id)
	for id in nb.keys():
		if not ob.has(id):
			(out["new_buildings"] as Array).append(id)
		elif str((ob[id] as Dictionary).get("state", "")) != str((nb[id] as Dictionary).get("state", "")):
			(out["changed_buildings"] as Array).append(id)
	for id in na.keys():
		if not oa.has(id):
			(out["new_agents"] as Array).append(id)
		else:
			var a: Dictionary = oa[id]
			var b: Dictionary = na[id]
			if not is_equal_approx(float(a.get("x", 0)), float(b.get("x", 0))) \
					or not is_equal_approx(float(a.get("y", 0)), float(b.get("y", 0))):
				(out["moved_agents"] as Array).append(id)
	for id in nc.keys():
		if not oc.has(id):
			(out["new_chests"] as Array).append(id)
		elif str((oc[id] as Dictionary).get("status", "")) != str((nc[id] as Dictionary).get("status", "")):
			(out["changed_chests"] as Array).append(id)
	return out


## Local (fixture-mode) application of a chest action, mirroring the
## server's documented state transitions.
func apply_chest_action_locally(chest_id: String, action: String, justification: String = "") -> bool:
	if not chests.has(chest_id):
		return false
	var c: Dictionary = chests[chest_id]
	match action:
		"open":
			if str(c.get("status", "")) in ["new", "reopened"]:
				c["status"] = "opened"
		"fix":
			c["status"] = "fix_pending"
		"accept":
			if justification.strip_edges() == "":
				return false
			c["status"] = "accepted"
			c["justification"] = justification.strip_edges()
		_:
			return false
	return true


## Format seconds as a short human duration ("8h 00m", "4m").
static func human_duration(sec: float) -> String:
	var s := int(max(sec, 0.0))
	if s >= 86400:
		return "%dd %02dh" % [s / 86400, (s % 86400) / 3600]
	if s >= 3600:
		return "%dh %02dm" % [s / 3600, (s % 3600) / 60]
	if s >= 60:
		return "%dm" % (s / 60)
	return "%ds" % s
