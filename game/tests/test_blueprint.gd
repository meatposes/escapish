extends SceneTree
## Headless pure-logic tests for the v1 blueprint client.
## Run from game/:  <godot> --headless -s res://tests/test_blueprint.gd
## Exits nonzero on any failure.

var failures := 0
var sections := 0
const SECTIONS := 49


func _initialize() -> void:
	_test_iso()
	_test_parse()
	_test_kind_dispatch()
	_test_diff()
	_test_chest_requests()
	_test_local_actions()
	_test_sprites()
	_test_round2()
	_test_round3()
	_test_round4()
	_test_fixture_in_sync()
	_test_admin_errors()
	_test_peers_address()
	_test_peers_seeds()
	_test_peers_transitions()
	_test_question_batch()
	_test_refresh_coalesce()
	_test_render_split()
	await _test_h38_static_layer()
	_test_h28c_connection()
	_test_h31_preblocks()
	_test_h35_stop_sharing()
	await _test_peer_clicks()
	await _test_rail_real_scene()
	_test_servers_page()
	await _test_servers_clicks()
	await _test_servers_model()
	_test_h39_deltas()
	_test_h41_f3_overlay()
	_test_h41_offline_ally()
	_test_h41_overlaps()
	_test_h41_drawer_scroll()
	_test_h41_fits()
	_test_h41_zoom_scale()
	_test_h41_link_glow()
	_test_h42_rerule()
	_test_settings_ui_9dec()
	_test_h42_pointer_spread()
	_test_h42_legend_fold()
	_test_h43_addr_card()
	_test_h43_card_content()
	_test_h43_map_hit()
	_test_h45_badges()
	_test_h46_toolbox()
	_test_h49_device_card()
	await _test_h48_profiles()

	_test_h47_art_family()
	_test_h47_blocks()
	_test_h47_transit()
	_test_h47_draw()
	_check("all %d test sections ran to completion (no script errors)" % SECTIONS, sections == SECTIONS)
	print("test_blueprint: %d failure(s)" % failures)
	quit(1 if failures > 0 else 0)


func _test_h46_toolbox() -> void:
	# H46 item 7: a missing tool is a fact, not a block - the card says so
	# plainly, in the real snapshot shape (proposals.py public(): status +
	# prescreen dict carrying not_installed; the client sees only that).
	var cmdlet := "'dir' is a cmd.exe built-in, not a program - the game never runs a shell; use Get-ChildItem"
	var nt := {
		"id": "prop-0001", "by": "agent-01", "kind": "probe", "title": "list the corner",
		"argv": ["dir"], "purpose": "why", "test": null, "cve": null, "chest": null,
		"status": "not_installed",
		"prescreen": {"ok": false, "tier": null, "reasons": [cmdlet], "argv": null,
			"lifted": [], "not_installed": true},
		"referee": null, "decision": null, "result": null,
		"outcome": cmdlet, "created": 1.0, "updated": 1.0,
	}
	_check("h46: not_installed fact rides the prescreen dict", ProposalCard.not_installed(nt))
	var t3 := {"status": "awaiting_you",
		"prescreen": {"ok": true, "tier": "T3", "reasons": ["x"],
			"lifted": ["binary 'ping' not found in /usr/bin"]}}
	_check("h46: a normal T3 card is not a missing-tool fact", not ProposalCard.not_installed(t3))
	_check("h46: status alone is enough", ProposalCard.not_installed({"status": "not_installed"}))
	# the card body really renders the fact and drops the old red lift lines
	# (no add_child: in the -s SceneTree harness _ready never fires on its own)
	var card := ProposalCard.new()
	card._ready()
	card.show_proposal(nt, false)
	var body := ""
	for o in card._ops(420.0):
		body += str(o)
	card.free()
	_check("h46: card says NOT INSTALLED ON THIS MACHINE with the cmdlet suggestion",
		body.find("NOT INSTALLED ON THIS MACHINE") >= 0 and body.find("Get-ChildItem") >= 0)
	_check("h46: card never says 'Would have been blocked' for a missing tool",
		body.find("Would have been blocked") < 0)
	# snapshot counts reach the drawer header
	var wm := WorldModel.new()
	wm.snap = {"toolbox": {"tools": 123, "missing": 2, "os": "nt", "t": 5.0},
		"hosts": [], "districts": [], "agents": [], "proposals": [], "questions": []}
	_check("h46: world model exposes the toolbox counts", int((wm.toolbox() as Dictionary).get("tools", 0)) == 123)
	var wm2 := WorldModel.new()
	wm2.snap = {}
	_check("h46: a snapshot without toolbox counts is empty, never a crash", (wm2.toolbox() as Dictionary).is_empty())
	var dr := AgentDrawer.new()
	dr._ready()
	dr.show_agent({"id": "agent-01", "persona": "witch", "name": "Test Witch", "role": "net",
		"state": "idle", "thought": "looking", "mapping": 0.5, "district": "net:edge",
		"notebook": [{"t": 1.0, "text": "not installed here: dir"}]})
	dr.tools_known = 7
	_check("h46: drawer carries the knows-N-tools count and still lays out",
		dr.tools_known == 7 and dr.wanted_height(420.0) > 0.0)
	dr.free()
	_check("h46: not_installed is a known proposal status", WorldModel.PROPOSAL_STATUSES.has("not_installed"))
	_check("h46: rail colours the new status", Rail.STATUS_COLORS.has("not_installed"))
	sections += 1


func _test_h48_profiles() -> void:
	# H48 items 3+4: grouped chest rows, shape-grouped asks and the per-type profile
	# card - exercised on the REAL snapshot shape (GET /api/world returns hosts,
	# chests and questions as LISTS; the group fields ride the chest dicts).
	var snap := {
		"hosts": [{"id": "self", "label": "this machine", "os": "linux", "kernel": "6.8.0-generic",
				  "addr": "192.0.2.20", "kind": "self"}],
		"districts": [], "links": [], "agents": [], "proposals": [],
		"chests": [
			{"id": "chest-0001", "key": "ct-priv:web", "group": "container-privileged", "severity": "critical",
			 "status": "new", "title": "Container 'web' runs privileged", "fix": "Drop --privileged",
			 "found_at": 900.0, "district": "self:containers", "building": "self:ct:web"},
			{"id": "chest-0002", "key": "ct-priv:db", "group": "container-privileged", "severity": "critical",
			 "status": "new", "title": "Container 'db' runs privileged", "fix": "Drop --privileged",
			 "found_at": 950.0, "district": "self:containers", "building": "self:ct:db"},
			{"id": "chest-0003", "key": "ssh-password", "group": "host-ssh", "severity": "high",
			 "status": "new", "title": "SSH accepts password logins", "fix": "keys only",
			 "found_at": 990.0, "district": "self:network", "building": "self:net:port:tcp:22"},
			{"id": "chest-0004", "key": "db-exposed:3306", "group": "service-exposed:database", "severity": "high",
			 "status": "new", "title": "MySQL listens on every interface", "fix": "bind localhost",
			 "found_at": 995.0, "district": "self:services", "building": "self:net:port:tcp:3306"},
			{"id": "chest-0005", "key": "learned:learned-009", "group": "learned-topic:cat/ct:cat /etc/x",
			 "severity": "low", "status": "opened", "title": "Something odd", "fix": "look",
			 "found_at": 999.0, "district": "self:containers", "building": "self:containers"},
		],
		"questions": [
			{"id": "prop-0001", "by": "a1", "title": "ports", "kind": "probe",
			 "argv": ["ss", "-tlnp", "sport", "=", ":8080"], "tier": "T2", "status": "awaiting_you",
			 "referee": {}, "lifted": [], "options": ["once", "always", "deny"]},
			{"id": "prop-0002", "by": "a2", "title": "ports again", "kind": "probe",
			 "argv": ["ss", "-tlnp", "sport", "=", ":9090"], "tier": "T2", "status": "awaiting_you",
			 "referee": {}, "lifted": [], "options": ["once", "always", "deny"]},
			{"id": "prop-0003", "by": "a1", "title": "docker caps", "kind": "probe",
			 "argv": ["docker", "inspect", "web"], "tier": "T2", "status": "awaiting_you",
			 "referee": {}, "lifted": [], "options": ["once", "always", "deny"]},
		],
	}
	var wm := WorldModel.new()
	wm.snap = snap
	# --- pure row builders (no scene) ---
	_check("h48: group labels are human",
		   Rail.group_label("container-privileged", "") == "CONTAINERS THAT RUN PRIVILEGED"
		   and Rail.group_label("host-ssh", "") == "SSH ON THIS HOST")
	_check("h48: learned-topic groups label with the keeper title",
		   Rail.group_label("learned-topic:cat/ct:x", "odd thing") == "ODD THING")
	_check("h48: shape text keeps ports as :<n>",
		   Rail.shape_text(["ss", "-tlnp", "sport", "=", ":8080"]) == "ss -tlnp sport = :<n>")
	_check("h48: shape text folds paths to their folder", Rail.shape_text(["cat", "/etc/hosts"]) == "cat /etc")
	_check("h48: shape args: numbers, ports, pids, paths, literals",
		   Rail.shape_arg(":9090") == ":<n>" and Rail.shape_arg("1234") == "<n>"
		   and Rail.shape_arg("/a/b/c") == "/a/b" and Rail.shape_arg("x.conf") == "x.conf")
	# Claude review on the live snapshot: the server sends "group": null for ungrouped chests,
	# and one-string filters; top-level paths are their own kind
	_check("h48: a null group is no group",
		   Rail.new()._chest_group_rows([{"id": "c1", "group": null}, {"id": "c2", "group": null}]).size() == 2
		   and Rail.nstr(null) == "")
	_check("h48: one-string filter shapes like the split form",
		   Rail.shape_text(["ss", "-tlnp", "sport = :8082"]) == Rail.shape_text(["ss", "-tlnp", "sport", "=", ":9094"]))
	_check("h48: a top-level path is its own kind", Rail.shape_arg("/home") == "/home" and Rail.shape_arg("/srv/") == "/srv/")
	var rail0 := Rail.new()
	var crows: Array = rail0._chest_group_rows(wm.chests_filtered("all"))
	var group_rows := 0
	var chest_rows := 0
	for rv in crows:
		var row: Dictionary = rv
		if str(row.get("kind", "")) == "group":
			group_rows += 1
		elif str(row.get("kind", "")) == "chest":
			chest_rows += 1
	_check("h48: one rail row per chest GROUP (5 chests -> 4 group rows, 0 stand-alones)",
		   group_rows == 4 and chest_rows == 0)
	rail0._chest_groups_open["container-privileged"] = true
	var crows2: Array = rail0._chest_group_rows(wm.chests_filtered("all"))
	var member_ids: Array = []
	for rv in crows2:
		var row: Dictionary = rv
		if str(row.get("kind", "")) == "chest":
			member_ids.append(str((row.get("chest", {}) as Dictionary).get("id", "")))
	_check("h48: an expanded group lists its members as chest rows",
		   crows2.size() == 6 and member_ids.has("chest-0001") and member_ids.has("chest-0002"))
	var qrows: Array = rail0._question_rows(wm.questions())
	var shape_row := {}
	for rv in qrows:
		var row: Dictionary = rv
		if str(row.get("kind", "")) == "shape":
			shape_row = row
	_check("h48: same-shape asks collapse into ONE row, the odd one keeps its own",
		   qrows.size() == 2 and not shape_row.is_empty())
	_check("h48: the shape row is 'ss -tlnp sport = :<n>' with both asks",
		   str(shape_row.get("shape", "")) == "ss -tlnp sport = :<n>"
		   and (shape_row.get("members", []) as Array).size() == 2)
	rail0.free()
	# --- the real scene: running SubViewport, drawn rows, synthetic clicks ---
	var sv := SubViewport.new()
	sv.size = Vector2(1280, 720)
	root.add_child(sv)
	await process_frame
	var map := BlueprintMap.new()
	map.name = "Map"
	sv.add_child(map)
	var ui := CanvasLayer.new()
	ui.layer = 10
	sv.add_child(ui)
	var rail := Rail.new()
	rail.name = "Rail"
	rail.map = map
	ui.add_child(rail)
	map.set_map_rect(Rect2(0, 0, 998, 720))
	rail.position = Vector2(998, 0)
	rail.size = Vector2(282, 720)
	rail.model = wm
	var opened: Array = []
	rail.chest_selected.connect(func(cid: String) -> void: opened.append(cid))
	for i in 3:
		await process_frame
	var grp := _rail_row(rail, "container-privileged", "chest_group")
	_check("h48: the chest tab draws the group row", grp.size.x > 0.0)
	if grp.size.x > 0.0:
		_push_click(sv, rail.position + grp.get_center())
		for i in 2:
			await process_frame
		_check("h48: clicking the group row expands it",
			   bool(rail._chest_groups_open.get("container-privileged", false)))
		_check("h48: expanded members are drawn chest rows",
			   _rail_row(rail, "chest-0001", "chest").size.x > 0.0
			   and _rail_row(rail, "chest-0002", "chest").size.x > 0.0)
		_push_click(sv, rail.position + _rail_row(rail, "chest-0001", "chest").get_center())
		for i in 2:
			await process_frame
		_check("h48: a member row fires chest_selected", opened == ["chest-0001"])
	var pbtn := _rail_row(rail, "container-privileged", "profile_btn")
	_check("h48: the group row carries a PROFILE button", pbtn.size.x > 0.0)
	if pbtn.size.x > 0.0:
		_push_click(sv, rail.position + pbtn.get_center())
		for i in 2:
			await process_frame
		var card = rail._profile_card
		_check("h48: PROFILE opens the container profile, laid out",
			   card != null and card.visible and str(card.kind) == "container"
			   and str(card.title) == "CONTAINERS THAT RUN PRIVILEGED" and card._panel.size.x > 0.0)
		_check("h48: the profile carries the group's chests and its asks",
			   card != null and (card.ctx.get("members", []) as Array).size() == 2
			   and (card.ctx.get("asks", []) as Array).size() == 1)
	rail._tab = "questions"
	rail._dirty = true
	for i in 2:
		await process_frame
	_check("h48: the questions tab draws the shape row with APPROVE BOTH",
		   _rail_row(rail, "ss -tlnp sport = :<n>", "shape_approve").size.x > 0.0)
	sv.free()
	sections += 1


func _test_h45_badges() -> void:
	# H45 item 6: KEV/EPSS badges + patch-now group + needs header, in the real
	# snapshot shape the server sends (checks.py: kev = CVE id list, epss = 0..1,
	# patch_now = bool; agentic.decorate: exposure.needs on unknown verdicts).
	var c := {"id": "v1", "kev": ["CVE-2024-6387"], "epss": 0.87, "patch_now": true}
	var b: Array = Rail.vuln_badges(c)
	_check("badges: KEV + EPSS % + PATCH NOW from the snapshot shape",
		b.size() == 3 and str(b[0]) == "KEV" and str(b[1]) == "EPSS 87.0%" and str(b[2]) == "PATCH NOW")
	var c2 := {"id": "v2", "kev": [], "epss": 0.0, "patch_now": false}
	_check("badges: a quiet chest draws no chips", (Rail.vuln_badges(c2) as Array).is_empty())
	var c3 := {"id": "v3", "kev": ["CVE-1"], "epss": 0.0}
	_check("badges: KEV without a score still badges", (Rail.vuln_badges(c3) as Array) == ["KEV"])
	var group := WorldModel.patch_now_group([{"id": "a", "patch_now": true}, {"id": "b"},
	                                         {"id": "c", "patch_now": true}])
	_check("group: patch_now_group keeps only the marked chests", group.size() == 2)
	var ed := {"exposure": "unknown", "needs": "a citable source (OSV or vendor advisory) for this CVE"}
	_check("needs: unknown header names the missing evidence",
		Palette.exposure_header(ed) == "CVE EXPOSURE: EXPOSURE UNKNOWN - NEEDS A CITABLE SOURCE (OSV OR VENDOR ADVISORY) FOR THIS CVE")
	_check("needs: a known verdict is unchanged",
		Palette.exposure_header({"exposure": "mitigated"}) == "CVE EXPOSURE: MITIGATED")
	sections += 1


func _check(label: String, cond: bool) -> void:
	if cond:
		print("  PASS  " + label)
	else:
		failures += 1
		print("  FAIL  " + label)


func _fixture_text() -> String:
	var f := FileAccess.open("res://content/world_fixture.json", FileAccess.READ)
	return f.get_as_text() if f != null else ""


func _test_iso() -> void:
	var ok := true
	for c in [Vector2(0, 0), Vector2(3, -2), Vector2(-17.5, 9.25), Vector2(26, -20)]:
		var back := Iso.to_cell(Iso.to_world(c))
		if back.distance_to(c) > 0.0001:
			ok = false
	_check("iso: to_cell(to_world(c)) round-trips", ok)
	_check("iso: +x runs down-right", Iso.to_world(Vector2(1, 0)).x > 0 and Iso.to_world(Vector2(1, 0)).y > 0)
	_check("iso: +y runs down-left", Iso.to_world(Vector2(0, 1)).x < 0 and Iso.to_world(Vector2(0, 1)).y > 0)
	_check("iso: 2:1 ratio", is_equal_approx(Iso.to_world(Vector2(1, 0)).x, 2.0 * Iso.to_world(Vector2(1, 0)).y))
	_check("iso: z raises on screen", Iso.to_world(Vector2(2, 2), 1.0).y < Iso.to_world(Vector2(2, 2), 0.0).y)
	_check("iso: z round-trip", Iso.to_cell(Iso.to_world(Vector2(4, 1), 2.0), 2.0).distance_to(Vector2(4, 1)) < 0.0001)
	_check("iso: facing ne points up-right", Iso.facing_dir("ne").x > 0 and Iso.facing_dir("ne").y < 0)
	_check("iso: facing sw points down-left", Iso.facing_dir("sw").x < 0 and Iso.facing_dir("sw").y > 0)
	sections += 1

func _test_parse() -> void:
	var m := WorldModel.parse_text(_fixture_text())
	_check("parse: fixture parses", m != null)
	if m == null:
		return
	_check("parse: seq", m.seq() == 1234)
	_check("parse: operation", m.operation() == "MULTI-AGENT SCAN")
	_check("parse: 6 districts", m.districts.size() == 6)
	_check("parse: building index", m.buildings.has("self:net:port:22"))
	_check("parse: building knows its district", str((m.buildings["self:net:port:22"] as Dictionary).get("_district", "")) == "self:network")
	_check("parse: 4 agents", m.agents.size() == 4)
	_check("parse: 6 chests", m.chests.size() == 6)
	_check("parse: away digest", int(m.away().get("chests", 0)) == 3)
	_check("parse: new chest count", m.new_chest_count() == 3)
	var sorted := m.chests_sorted()
	_check("parse: rail sort puts critical new chest first", str((sorted[0] as Dictionary).get("id", "")) == "chest-0005")
	_check("parse: rail sort puts verified info last", str((sorted[sorted.size() - 1] as Dictionary).get("id", "")) == "chest-0004")
	_check("parse: world bounds cover districts", m.world_cells_bounds().has_point(Vector2(25, -5)))
	_check("parse: rejects garbage", WorldModel.parse_text("not json") == null)
	_check("parse: rejects wrong version", WorldModel.from_dict({"version": 2, "districts": []}) == null)
	# H28c item 8: version skew is named, not lumped in with "server down"
	_check("parse: skew named for v2 server", WorldModel.reject_reason('{"version": 2, "districts": []}') == "VERSION SKEW: server speaks v2, this client speaks v1 - update the game")
	_check("parse: skew names the server version", WorldModel.reject_reason('{"version": 7, "districts": []}').find("server speaks v7") >= 0)
	_check("parse: no skew for a good v1 body", WorldModel.reject_reason(_fixture_text()) == "")
	_check("parse: no skew for garbage", WorldModel.reject_reason("not json") == "")
	_check("parse: away null -> empty", WorldModel.from_dict({"version": 1, "districts": [], "away": null}).away().is_empty())
	sections += 1

func _test_kind_dispatch() -> void:
	var g := Glyphs.new(null)
	var ok := true
	for k in WorldModel.BUILDING_KINDS:
		var fn := Glyphs.drawer_for(k)
		if fn == "" or not g.has_method(fn):
			ok = false
			print("    missing drawer for kind: " + k)
	_check("glyphs: every contract building kind has a drawer", ok)
	_check("glyphs: unknown kind -> generic fallback", Glyphs.drawer_for("spaceship") == "")
	var contract := FileAccess.open("res://content/world_fixture.json", FileAccess.READ)
	var m := WorldModel.parse_text(contract.get_as_text())
	var all_known := true
	for id in m.buildings.keys():
		if not str((m.buildings[id] as Dictionary).get("kind", "")) in WorldModel.BUILDING_KINDS:
			all_known = false
	_check("glyphs: fixture kinds are all contract kinds", all_known)
	for s in WorldModel.BUILDING_STATES:
		var st := Glyphs.style(s)
		if not st.has("col"):
			ok = false
	_check("glyphs: style for every building state", ok)
	_check("glyphs: ghost is dashed, built is not", bool(Glyphs.style("ghost")["dash"]) and not bool(Glyphs.style("built")["dash"]))
	sections += 1

func _test_diff() -> void:
	var a := WorldModel.parse_text(_fixture_text())
	var d2: Dictionary = JSON.parse_string(_fixture_text())
	# add a building, move an agent, change a chest status
	var net: Dictionary = (d2["districts"] as Array)[1]
	(net["buildings"] as Array).append({"id": "self:net:port:443", "kind": "port", "label": "https :443", "x": 0, "y": -15, "w": 1, "h": 1, "z": 2, "state": "built", "born": 1764500001.0, "detail": {}, "chests": []})
	((d2["agents"] as Array)[0] as Dictionary)["x"] = -12.0
	((d2["chests"] as Array)[1] as Dictionary)["status"] = "fix_pending"
	(d2["agents"] as Array).append({"id": "agent-05", "name": "AGENT 05", "role": "neighbors", "x": 20, "y": -10, "facing": "sw", "state": "walking", "bubble": null, "thought": "", "district": "n1:neighbor", "mapping": 0.0})
	var b := WorldModel.from_dict(d2)
	var d := WorldModel.diff(a, b)
	_check("diff: new building detected", d["new_buildings"] == ["self:net:port:443"])
	_check("diff: moved agent detected", d["moved_agents"] == ["agent-01"])
	_check("diff: new agent detected", d["new_agents"] == ["agent-05"])
	_check("diff: chest status change detected", d["changed_chests"] == ["chest-0002"])
	_check("diff: nothing spurious", (d["new_chests"] as Array).is_empty() and (d["new_districts"] as Array).is_empty())
	var same := WorldModel.diff(a, WorldModel.parse_text(_fixture_text()))
	_check("diff: identical snapshots -> empty", (same["new_buildings"] as Array).is_empty() and (same["moved_agents"] as Array).is_empty())
	var first := WorldModel.diff(null, a)
	_check("diff: first load marks all buildings new", (first["new_buildings"] as Array).size() == a.buildings.size())
	sections += 1

func _test_chest_requests() -> void:
	var base := "http://h:1"
	var o := WorldModel.chest_request(base, "chest-0001", "open")
	_check("req: open url", o["ok"] and o["url"] == "http://h:1/api/chests/chest-0001/open" and o["method"] == "POST" and o["body"] == "{}")
	var f := WorldModel.chest_request(base, "chest-0001", "fix")
	_check("req: fix url", f["ok"] and f["url"] == "http://h:1/api/chests/chest-0001/fix")
	var acc := WorldModel.chest_request(base, "chest-0001", "accept", "  lab box, offline  ")
	var body: Dictionary = JSON.parse_string(str(acc["body"]))
	_check("req: accept carries trimmed justification", acc["ok"] and str(body.get("justification", "")) == "lab box, offline")
	_check("req: accept without justification refused", not WorldModel.chest_request(base, "c", "accept", "   ")["ok"])
	_check("req: unknown action refused", not WorldModel.chest_request(base, "c", "delete")["ok"])
	_check("req: missing id refused", not WorldModel.chest_request(base, "", "open")["ok"])
	_check("req: away seen", WorldModel.away_seen_request(base)["url"] == "http://h:1/api/away/seen")
	_check("req: events url", WorldModel.events_url(base, 1234) == "http://h:1/api/events?since=1234")
	# H30 item 4: the admin reverify action rides the same request builder.
	var rv := WorldModel.chest_request(base, "chest-0001", "reverify")
	_check("req: reverify url", rv["ok"] and rv["url"] == "http://h:1/api/chests/chest-0001/reverify" and rv["method"] == "POST")
	_check("req: reverify is a chest action", "reverify" in WorldModel.CHEST_ACTIONS)
	_check("palette: sealed badge is bright cyan", Palette.status_color("sealed") == Palette.CYAN_BRIGHT)
	_check("glyphs: seal kind reuses the tower glyph", Glyphs.drawer_for("seal") == "_k_tower")
	_check("glyphs: wall monument glyph", Glyphs.drawer_for("wall") == "_k_watchtower")
	_check("menu: wall of sealed page exists", ["wall", "WALL OF SEALED"] in GameMenu.PAGES)
	sections += 1

func _test_local_actions() -> void:
	var m := WorldModel.parse_text(_fixture_text())
	_check("local: open new chest", m.apply_chest_action_locally("chest-0001", "open") and str(m.chests["chest-0001"]["status"]) == "opened")
	_check("local: fix -> fix_pending", m.apply_chest_action_locally("chest-0001", "fix") and str(m.chests["chest-0001"]["status"]) == "fix_pending")
	_check("local: accept needs justification", not m.apply_chest_action_locally("chest-0002", "accept", ""))
	_check("local: accept stores justification", m.apply_chest_action_locally("chest-0002", "accept", "isolated VLAN") and str(m.chests["chest-0002"]["justification"]) == "isolated VLAN")
	_check("local: snapshot list reflects change", m.new_chest_count() == 2)
	_check("duration: hours", WorldModel.human_duration(28800.0) == "8h 00m")
	sections += 1

func _test_sprites() -> void:
	var ok := true
	for persona in Sprites.CREW:
		var img := Sprites.build_image(persona)
		if img == null or img.get_width() < 14 or img.get_height() < 14:
			ok = false
		var sg := Sprites.sig(persona)
		# signature colours must stay off the map's semantic palette
		for pc in [Palette.CYAN, Palette.AMBER, Palette.RED]:
			if Vector3(sg.r, sg.g, sg.b).distance_to(Vector3(pc.r, pc.g, pc.b)) < 0.25:
				ok = false
	_check("sprites: every cast persona bakes and has an off-palette signature", ok)
	_check("sprites: crew of 10 (incl. referee)", Sprites.CREW.size() == 10)
	# all 9 must be mutually distinct: signature colours AND silhouettes
	var distinct := true
	for i in range(Sprites.CREW.size()):
		for j in range(i + 1, Sprites.CREW.size()):
			var a: String = Sprites.CREW[i]
			var b: String = Sprites.CREW[j]
			var ca := Sprites.sig(a)
			var cb := Sprites.sig(b)
			if Vector3(ca.r, ca.g, ca.b).distance_to(Vector3(cb.r, cb.g, cb.b)) < 0.12:
				distinct = false
				print("    too-similar colours: %s / %s" % [a, b])
			if Sprites.info(a)["rows"] == Sprites.info(b)["rows"]:
				distinct = false
	_check("sprites: all crew members have distinct colours and bitmaps", distinct)
	var sil := Sprites.texture("tls_tortoise", false, true).get_image()
	var sil_ok := true
	for yy in range(sil.get_height()):
		for xx in range(sil.get_width()):
			var c := sil.get_pixel(xx, yy)
			if c.a > 0.0 and c != Sprites.SILHOUETTE and c != Color("#3a5a78"):
				sil_ok = false
	_check("sprites: locked crew renders as a flat silhouette", sil_ok)
	_check("sprites: traits (tortoise slow, zombie tilts, moth flutters, cuckoo has a bird)", float(Sprites.trait_of("tls_tortoise", "speed", 1.0)) < 1.0 and bool(Sprites.trait_of("zombie_process", "tilt", false)) and bool(Sprites.trait_of("log_moth", "flutter", false)) and Sprites.trait_of("cron_cuckoo", "bird", "") != "")
	_check("sprites: unknown persona -> generic fallback", Sprites.key_for("mystery") == "_generic" and Sprites.build_image("mystery") != null)
	var m := WorldModel.parse_text(_fixture_text())
	var cast_ok := true
	for id in m.agents.keys():
		if Sprites.key_for(str((m.agents[id] as Dictionary).get("persona", ""))) == "_generic":
			cast_ok = false
	_check("sprites: every fixture agent has its own sprite", cast_ok)
	var img2 := Sprites.build_image("noodle")
	_check("sprites: 1px outline baked around the bitmap", img2.get_pixel(0, 0).a == 0.0 and img2.get_width() == Sprites.grid_size("noodle").x + 2)
	sections += 1


func _test_round2() -> void:
	# markdown: markers consumed, structure kept
	var md := Markdown.parse("# Fix it\n\nRun **this** now: `systemctl reload ssh`\n- first *step*\n2. second\n```\nsudo vi /etc/ssh/sshd_config\n```")
	var kinds: Array = []
	for b in md:
		kinds.append(str((b as Dictionary)["kind"]))
	_check("md: block kinds", kinds == ["h", "gap", "p", "li", "li", "code"])
	var plain := Markdown.plain(md)
	_check("md: no raw asterisks or backticks survive", plain.find("*") < 0 and plain.find("`") < 0)
	var runs: Array = (md[2] as Dictionary)["runs"]
	var styles: Array = []
	for r in runs:
		styles.append(int(r[1]))
	_check("md: inline bold + code styles", Markdown.BOLD in styles and Markdown.CODE in styles)
	_check("md: snake_case stays literal", Markdown.plain(Markdown.parse("set listen_addresses")) == "set listen_addresses")
	_check("md: numbered bullet kept", str((md[4] as Dictionary)["bullet"]) == "2.")
	# ask request
	var ask := WorldModel.ask_request("https://h:1", "chest-0001", "  How do I fix this here?  ")
	var ab: Dictionary = JSON.parse_string(str(ask["body"]))
	_check("ask: url + trimmed question", ask["ok"] and ask["url"] == "https://h:1/api/chests/chest-0001/ask" and str(ab["question"]) == "How do I fix this here?")
	_check("ask: empty question refused", not WorldModel.ask_request("x", "c", "  ")["ok"])
	# roster / brain / answerer
	var m := WorldModel.parse_text(_fixture_text())
	_check("roster: present or derived", m.roster().size() >= m.agents.size())
	_check("roster: agent_for resolves id and persona", m.agent_for("agent-02") == "agent-02" and m.agent_for("noodle") == "agent-02" and m.agent_for("nobody") == "")
	var who := m.guess_answerer(m.chests["chest-0001"])
	_check("ask: answerer guessed from chest district", str(who.get("district", "")) == "self:network")
	var m2 := WorldModel.from_dict({"version": 1, "districts": [], "brain": {"enabled": true, "ok": false, "error": "timeout"}})
	_check("brain: parsed", str(m2.brain().get("error", "")) == "timeout" and WorldModel.from_dict({"version": 1, "districts": []}).brain().is_empty())
	# native connect helpers
	_check("url: normalize adds https + trims slash", WorldClient.normalize_url(" 10.44.0.20:8099/ ") == "https://10.44.0.20:8099")
	_check("url: host_of", WorldClient.host_of("https://10.44.0.20:8099/api") == "10.44.0.20")
	_check("url: private hosts trusted by default", WorldClient.is_private_url("https://10.44.0.20:8099") and WorldClient.is_private_url("http://127.0.0.1:8099") and WorldClient.is_private_url("https://172.20.1.1") and not WorldClient.is_private_url("https://example.com") and not WorldClient.is_private_url("https://172.40.0.1"))
	# H34: the shipped default is loopback, and the no-file fallback's trust can
	# never exceed what the default itself deserves (no auto-trust of a
	# non-loopback default). Save/restore any settings.cfg so suite state is kept.
	var h34_dir := DirAccess.open("user://")
	var h34_had := h34_dir != null and h34_dir.file_exists("settings.cfg")
	var h34_backup := ""
	if h34_had:
		h34_backup = FileAccess.get_file_as_string("user://settings.cfg")
		h34_dir.remove("settings.cfg")
	var h34_fb: Dictionary = WorldClient.saved_settings()
	_check("h34: DEFAULT_SERVER is loopback", WorldClient.DEFAULT_SERVER == "https://127.0.0.1:8099" and WorldClient.is_private_url(WorldClient.DEFAULT_SERVER))
	_check("h34: fallback trust follows the loopback default", str(h34_fb["url"]) == WorldClient.DEFAULT_SERVER and bool(h34_fb["trust"]) == WorldClient.is_private_url(str(h34_fb["url"])))
	if h34_had:
		var h34_wf := FileAccess.open("user://settings.cfg", FileAccess.WRITE)
		h34_wf.store_string(h34_backup)
	_check("kinds: round-2 building kinds present", "clock" in WorldModel.BUILDING_KINDS and "log" in WorldModel.BUILDING_KINDS and "cert" in WorldModel.BUILDING_KINDS)
	_check("roles: new role tags", WorldModel.role_tag("reaper") == "REAPER" and WorldModel.role_tag("sched") == "SCHED")
	sections += 1


func _test_round3() -> void:
	var snap := {
		"version": 1, "districts": [
			{"id": "self:kernel", "rect": {"x": -4, "y": -4, "w": 8, "h": 8}, "buildings": []},
			{"id": "ally:p1:kernel", "ally": "p1", "rect": {"x": 91, "y": -4, "w": 8, "h": 8}, "buildings": []},
		],
		"hosts": [{"id": "ally:p1", "kind": "ally", "label": "bravo", "state": "offline"}],
		"peers": [
			{"id": "p1", "name": "bravo", "addr": "10.44.0.21", "state": "paired", "code": null},
			{"id": "p2", "name": "charlie", "addr": "10.44.0.22", "state": "incoming", "code": "123456", "i_approved": false, "they_approved": true},
		],
		"peer_listener": {"ok": false, "addr": "10.44.0.20:8098", "error": "address in use"},
		"chests": [
			{"id": "c-mine", "severity": "high", "status": "new", "title": "mine"},
			{"id": "c-ally", "severity": "medium", "status": "new", "title": "theirs", "ally": "bravo",
				"exposure": {"exposure": "mitigated", "why": "module not loaded", "sources": []}},
			{"id": "c-hyp", "severity": "low", "status": "new", "title": "maybe", "hypothesis": true},
		],
		"agents": [
			{"id": "agent-10", "persona": "ref_hound", "role": "referee", "xp": 250, "level": 5, "notebook": ["cite sources"]},
			{"id": "guest-1", "persona": "noodle", "guest": {"from": "bravo"}},
		],
		"questions": [{"id": "prop-0007", "by": "agent-02", "title": "nginx -V", "argv": ["nginx", "-V"], "tier": "T2", "referee": {"verdict": "ask"}, "options": ["once", "always", "deny"]}],
		"proposals": [{"id": "prop-0007", "status": "awaiting_you", "purpose": "modules"}, {"id": "prop-0006", "status": "done"}],
		"learned": [{"id": "learned-003", "title": "nginx exposes server version", "severity": "low"}],
		"agentic": {"on": true, "autonomy": "ask", "sandbox": {"ok": true, "kind": "bwrap"}, "search": {"ok": false, "url": "x"}},
		"score": {"chests_secured": 2, "questions_answered": 1},
	}
	var m := WorldModel.from_dict(snap)
	_check("peers: parsed + pairing peer found", m.peers().size() == 2 and str(m.pairing_peer().get("id", "")) == "p2")
	_check("peers: listener down detected", not bool(m.peer_listener().get("ok", true)))
	_check("peers: pairing code formatted", PairingModal.format_code("123456") == "123 456" and PairingModal.format_code(null) == "--- ---")
	_check("ally: district detected + ally id", WorldModel.is_ally_district(m.districts["ally:p1:kernel"]) and WorldModel.district_ally(m.districts["ally:p1:kernel"]) == "p1")
	_check("ally: name + offline", m.ally_name("p1") == "bravo" and m.ally_offline("p1"))
	_check("ally: home bounds exclude allies, full bounds include them", not m.cells_bounds(false).has_point(Vector2(95, 0)) and m.cells_bounds(true).has_point(Vector2(95, 0)))
	_check("ally chest: read-only (ask only)", WorldModel.chest_actions(m.chests["c-ally"]) == ["ask"] and "fix" in WorldModel.chest_actions(m.chests["c-mine"]))
	_check("ally chest: fix/accept/open requests refused", not WorldModel.chest_request_for("b", m.chests["c-ally"], "fix")["ok"] and not WorldModel.chest_request_for("b", m.chests["c-ally"], "accept", "why")["ok"] and not WorldModel.chest_request_for("b", m.chests["c-ally"], "open")["ok"])
	_check("ally chest: own chest still allowed", WorldModel.chest_request_for("b", m.chests["c-mine"], "fix")["ok"])
	_check("chests: filters mine/allies/all", m.chests_filtered("mine").size() == 2 and m.chests_filtered("allies").size() == 1 and m.chests_filtered("all").size() == 3)
	_check("chests: exposure style", Palette.exposure_style("mitigated")[0] == "MITIGATED" and Palette.exposure_style("likely")[1] == Palette.RED)
	_check("guest: detected", WorldModel.is_guest(m.agents["guest-1"]) and not WorldModel.is_guest(m.agents["agent-10"]))
	_check("peers: PEER_STATES has the 5 states", WorldModel.PEER_STATES.size() == 5 and "incoming" in WorldModel.PEER_STATES and "paired" in WorldModel.PEER_STATES and "lost" in WorldModel.PEER_STATES)
	_check("peers: PEER_ACTIONS has the 4 actions", WorldModel.PEER_ACTIONS.size() == 4 and "pair" in WorldModel.PEER_ACTIONS and "approve" in WorldModel.PEER_ACTIONS and "unpair" in WorldModel.PEER_ACTIONS)
	var pr := WorldModel.peer_request("https://h", "p2", "approve")
	_check("peer: approve url", pr["ok"] and pr["url"] == "https://h/api/peers/p2/approve")
	_check("peer: url for every action", WorldModel.peer_request("https://h", "p2", "pair")["url"] == "https://h/api/peers/p2/pair" and WorldModel.peer_request("https://h", "p2", "reject")["url"] == "https://h/api/peers/p2/reject" and WorldModel.peer_request("https://h", "p2", "unpair")["url"] == "https://h/api/peers/p2/unpair")
	_check("peer: bad action refused", not WorldModel.peer_request("h", "p2", "nuke")["ok"] and not WorldModel.peer_request("h", "", "pair")["ok"])
	_check("peers: peer_by_id resolves + unknown is empty", str(m.peer_by_id("p1").get("id", "")) == "p1" and str(m.peer_by_id("p2").get("state", "")) == "incoming" and m.peer_by_id("zzz").is_empty())
	var dr := WorldModel.decide_request("https://h", "prop-0007", "always")
	var db: Dictionary = JSON.parse_string(str(dr["body"]))
	_check("decide: url + body", dr["ok"] and dr["url"] == "https://h/api/proposals/prop-0007/decide" and str(db["choice"]) == "always" and not db.has("note"))
	_check("decide: bad choice refused", not WorldModel.decide_request("h", "prop-1", "maybe")["ok"])
	_check("decide: note passed through", str((JSON.parse_string(str(WorldModel.decide_request("h", "p", "deny", " too risky ")["body"])) as Dictionary)["note"]) == "too risky")
	_check("agentic: questions/proposals/learned/score parsed", m.questions().size() == 1 and m.proposals().size() == 2 and m.learned().size() == 1 and int(m.score().get("chests_secured", 0)) == 2)
	_check("agentic: proposal lookup", str(m.proposal("prop-0006").get("status", "")) == "done")
	_check("agentic: status line fields", bool(m.agentic().get("on", false)) and str((m.agentic()["sandbox"] as Dictionary)["kind"]) == "bwrap")
	_check("xp: level = floor(sqrt(xp/10))", WorldModel.level_for(250) == 5 and WorldModel.level_for(9) == 0 and WorldModel.level_for(10) == 1)
	_check("xp: progress in 0..1", is_equal_approx(WorldModel.xp_progress(250), 0.0) and WorldModel.xp_progress(300) > 0.0 and WorldModel.xp_progress(300) < 1.0)
	_check("referee: sprite exists and is distinct", Sprites.key_for("ref_hound") == "ref_hound" and "ref_hound" in Sprites.CREW)
	_check("referee: booth building kind drawable", "booth" in WorldModel.BUILDING_KINDS and Glyphs.new(null).has_method(Glyphs.drawer_for("booth")))
	_check("roles: referee tag", WorldModel.role_tag("referee") == "REF")
	_check("argv: rendered with quoting", Rail._argv_text(["grep", "-r", "a b"]) == "grep -r 'a b'")
	sections += 1


func _test_round4() -> void:
	var base := "https://h"
	var put := WorldModel.settings_put_request(base, {"llm.model": "x", "pace": 1.5})
	# H43 item 1: public address space classification + the confirm flag on the PUT
	_check("cidr: public classified", WorldModel.cidr_is_public("8.8.8.0/24") and WorldModel.cidr_is_public("100.63.0.0/16") and WorldModel.cidr_is_public("172.15.0.0/16") and WorldModel.cidr_is_public("172.32.0.0/16"))
	_check("cidr: local ranges", not WorldModel.cidr_is_public("10.1.2.0/24") and not WorldModel.cidr_is_public("172.16.5.0/24") and not WorldModel.cidr_is_public("172.16.0.0/16") and not WorldModel.cidr_is_public("192.168.1.0/24") and not WorldModel.cidr_is_public("127.0.0.1/8") and not WorldModel.cidr_is_public("169.254.10.0/24") and not WorldModel.cidr_is_public("100.64.0.0/10"))
	_check("settings: confirm flag rides the PUT", (JSON.parse_string(str(WorldModel.settings_put_request(base, {"subnets": ["8.8.8.0/24"]}, true)["body"])) as Dictionary).has("confirm_public") and not (JSON.parse_string(str(WorldModel.settings_put_request(base, {"subnets": ["10.44.0.0/24"]})["body"])) as Dictionary).has("confirm_public"))
	_check("settings: subnets_public", WorldModel.subnets_public({"subnets": ["10.44.0.0/24", "8.8.8.0/24"]}) and not WorldModel.subnets_public({"subnets": ["10.44.0.0/24"]}) and not WorldModel.subnets_public({}))
	var pb: Dictionary = JSON.parse_string(str(put["body"]))
	_check("settings: PUT body is {values: ...}", put["ok"] and put["method"] == "PUT" and put["url"] == "https://h/api/settings" and (pb["values"] as Dictionary)["llm.model"] == "x")
	_check("settings: empty PUT refused", not WorldModel.settings_put_request(base, {})["ok"])
	_check("settings: secret clear sends null", JSON.parse_string(str(WorldModel.settings_put_request(base, {"llm.api_key": null})["body"]))["values"].has("llm.api_key"))
	_check("llm test + restart routes", WorldModel.llm_test_request(base)["url"] == "https://h/api/llm/test" and WorldModel.restart_request(base)["url"] == "https://h/api/server/restart")
	var rd := WorldModel.rulebook_decide_request(base, "amd-0003", "approve")
	_check("rulebook: decide url + body", rd["ok"] and rd["url"] == "https://h/api/rulebook/amd-0003/decide" and str(JSON.parse_string(str(rd["body"]))["choice"]) == "approve")
	_check("rulebook: bad choice refused", not WorldModel.rulebook_decide_request(base, "amd-1", "maybe")["ok"])
	_check("rulebook: edit passed through", (JSON.parse_string(str(WorldModel.rulebook_decide_request(base, "a", "approve", {"seconds": 600})["body"])) as Dictionary).has("edit"))
	_check("rulebook: rollback body", int(JSON.parse_string(str(WorldModel.rollback_request(base, 4)["body"]))["version"]) == 4 and not WorldModel.rollback_request(base, -1)["ok"])
	_check("rulebook: review route", WorldModel.review_request(base)["url"] == "https://h/api/rulebook/review")
	_check("quests: abandon route", WorldModel.quest_abandon_request(base, "q-012")["url"] == "https://h/api/quests/q-012/abandon" and not WorldModel.quest_abandon_request(base, "")["ok"])
	_check("cidr: valid", WorldModel.check_cidr("10.44.0.0/24") == "" and WorldModel.check_cidr(" 192.168.1.0/16 ") == "")
	_check("cidr: invalid caught", WorldModel.check_cidr("10.0.0/24") != "" and WorldModel.check_cidr("10.44.0.300/24") != "" and WorldModel.check_cidr("10.44.0.0") != "" and WorldModel.check_cidr("10.44.0.0/40") != "")
	_check("host:port: valid", WorldModel.check_host_port("10.44.0.21:8098") == "" and WorldModel.check_host_port("bravo.lan:8098") == "")
	_check("host:port: invalid caught", WorldModel.check_host_port("10.44.0.21") != "" and WorldModel.check_host_port("h:99999") != "" and WorldModel.check_host_port(":80") != "")
	var lines := WorldModel.amendment_lines({"kind": "refresh", "diff": {"recipe": "kern_log", "seconds": 21600, "from": 900}})
	_check("rulebook: refresh diff readable", lines.size() == 1 and str(lines[0]).find("kern_log") >= 0 and str(lines[0]).find("6h") >= 0)
	_check("rulebook: severity diff readable", str(WorldModel.amendment_lines({"kind": "severity", "diff": {"key": "ct-root:*", "severity": "medium", "context": ["exporter"]}})[1]).find("exporter") >= 0)
	_check("rulebook: playbook diff readable", str(WorldModel.amendment_lines({"kind": "playbook", "diff": {"persona": "cve_gremlin", "add": "check ssh -V"}})[0]).find("check ssh -V") >= 0)
	var m := WorldModel.from_dict({"version": 1, "districts": [], "setup_needed": true,
		"settings_meta": {"can_edit": true, "restart_required": ["pace"]},
		"rulebook": {"version": 3, "pending": [{"id": "amd-1"}], "history": []},
		"quests": [{"id": "q-1", "status": "active", "progress": [1, 2]}],
		"agents": [{"id": "agent-02", "role": "net", "persona": "noodle", "playbook": {"mission": "map paths", "perks": [{"level": 2, "text": "x", "unlocked": true}]}, "stats": {"approved": 3}}]})
	_check("snapshot: setup/meta/rulebook/quests parsed", m.setup_needed() and bool(m.settings_meta()["can_edit"]) and int(m.rulebook()["version"]) == 3 and m.quests().size() == 1)
	_check("handoff: ref resolves by role or id", m.agent_for_role("net") == "agent-02" and m.agent_for_role("agent-02") == "agent-02" and m.agent_for_role("nobody") == "")
	var dp := DisplayPrefs.sanitize({"ui_scale": 9.0, "anim": -1.0, "labels": "bogus", "reduce_motion": true, "render_scale": 4.0})
	_check("display: prefs sanitized", is_equal_approx(float(dp["ui_scale"]), 1.5) and is_equal_approx(float(dp["anim"]), 0.0) and dp["labels"] == "all" and is_equal_approx(float(dp["render_scale"]), 1.0))
	_check("display: render scale floors at 50%", is_equal_approx(float(DisplayPrefs.sanitize({"render_scale": 0.1})["render_scale"]), 0.5))
	_check("display: reduce motion freezes animation", DisplayPrefs.anim_speed(dp) == 0.0 and DisplayPrefs.anim_speed(DisplayPrefs.DEFAULTS) == 1.0)
	_check("display: section fields all local", DisplayPrefs.section()["fields"].all(func(f: Dictionary) -> bool: return SettingsForm.is_local(str(f["key"]))))
	Palette.cb_safe = true
	var cb := Palette.sev_color("critical")
	Palette.cb_safe = false
	_check("display: colour-blind palette swaps severity colours", cb != Palette.sev_color("critical"))
	# settings form logic (no tree needed for these)
	var f := SettingsForm.new()
	f.sections = [{"id": "g", "fields": [{"key": "pace", "type": "float"}, {"key": "x", "type": "bool", "advanced": true}]}, DisplayPrefs.section()]
	f.values = {"pace": 1.0, "x": false}
	f.can_edit = true
	f.set_val("pace", 1.5)
	f.set_val("display.labels", "none")
	_check("form: server edits are dirty, local ones are not", f.dirty.has("pace") and not f.dirty.has("display.labels"))
	f.set_val("pace", 1.0)
	_check("form: setting back to the saved value clears dirty", not f.dirty.has("pace"))
	f.section_id = "g"
	_check("form: advanced fields hidden until toggled", f._visible_fields().size() == 1)
	f.show_advanced = true
	_check("form: advanced shown when toggled", f._visible_fields().size() == 2)
	f.can_edit = false
	_check("form: read-only when can_edit=false (local still editable)", not f.editable({"key": "pace"}) and f.editable({"key": "display.labels"}))
	# H33: stored settings the server could not load show as a visible notice
	f.load_data({"schema": [], "values": {}, "load_errors": {"llm.timeout": "invalid for this version: x", "_file": "settings.json could not be read"}})
	var ln: Array = f.load_notice_lines()
	_check("H33: load errors become notice lines", ln.size() == 2 and str(ln[0]).begins_with("llm.timeout:") and str(ln[1]).begins_with("_file:"))
	f.load_data({"schema": [], "values": {}})
	_check("H33: clean load -> no notice", f.load_notice_lines().is_empty())
	f.free()
	# admin gate: surface the server's words, detect admin 403s, attach the header
	var e403 := WorldClient.error_text(false, 403, '{"error": "admin token required to decide proposals"}')
	_check("errors: 4xx body's error text surfaced", e403 == "admin token required to decide proposals")
	_check("errors: admin 403 detected", WorldClient.needs_admin(403, e403) and not WorldClient.needs_admin(409, e403) and not WorldClient.needs_admin(403, "forbidden"))
	# H28c item 5: the structured "code": "admin_required" wins; prose stays the fallback
	_check("errors: structured admin_required code wins", WorldClient.needs_admin(403, "you may not do that", {"code": "admin_required"}))
	_check("errors: structured code needs no 403", WorldClient.needs_admin(500, "", {"code": "admin_required"}))
	_check("errors: prose fallback still works", WorldClient.needs_admin(403, "admin token required"))
	_check("errors: other codes do not flag", not WorldClient.needs_admin(403, "forbidden", {"code": "forbidden"}))
	_check("errors: field errors joined", WorldClient.error_text(false, 400, '{"ok": false, "errors": {"pace": "must be <= 3.0"}}') == "pace: must be <= 3.0")
	_check("errors: generic retry only for real timeouts", WorldClient.error_text(false, 0, "").find("try again") >= 0 and WorldClient.error_text(false, 502, "<html>").find("502") >= 0)
	_check("errors: success has no message", WorldClient.error_text(true, 200, '{"ok": true}') == "")
	var hd := WorldClient.request_headers("tok123")
	_check("headers: X-Escapish-Admin attached when a token is set", "X-Escapish-Admin: tok123" in hd)
	_check("headers: none without a token", not Array(WorldClient.request_headers("")).any(func(h: String) -> bool: return h.begins_with("X-Escapish-Admin")))
	_check("headers: JSON content type always", "Content-Type: application/json" in hd)
	# native: config dir, LAN args, cert minting (into a temp config dir)
	var tmp := OS.get_cache_dir().path_join("escapish_test_cfg_%d" % Time.get_ticks_usec())
	OS.set_environment("ESCAPISH_CONFIG_DIR", tmp)
	_check("native: config dir honours ESCAPISH_CONFIG_DIR", WorldClient.server_config_dir() == tmp)
	var la := WorldClient.local_server_args("/x/world_server.py", 8100, "10.44.0.20")
	_check("native: LAN args bind + TLS", la[1] == "8100" and la[3] == "10.44.0.20" and "--tls-cert" in la and "--tls-key" in la)
	_check("native: loopback args have no TLS", not "--tls-cert" in WorldClient.local_server_args("/x/w.py", 8099))
	_check("native: cert minted", WorldClient.mint_lan_cert() == "" and FileAccess.file_exists(str(WorldClient.cert_paths()[0])) and FileAccess.file_exists(str(WorldClient.cert_paths()[1])))
	var crt := X509Certificate.new()
	_check("native: minted cert loads back", crt.load(str(WorldClient.cert_paths()[0])) == OK)
	var tf := FileAccess.open(tmp.path_join("admin.token"), FileAccess.WRITE)
	tf.store_string("tok-abc\n")
	tf.close()
	_check("native: admin token read from the server's config dir", WorldClient.local_admin_token() == "tok-abc")
	OS.unset_environment("ESCAPISH_CONFIG_DIR")
	# H37 item 2: $XDG_CONFIG_HOME honoured before ~/.config; an unusable
	# config home falls back to $XDG_DATA_HOME/escapish/config (mirrors the
	# server's settings.config_dir()).
	var xdg := tmp.path_join("xdgcfg")
	OS.set_environment("XDG_CONFIG_HOME", xdg)
	_check("native: XDG_CONFIG_HOME honoured", WorldClient.server_config_dir() == xdg.path_join("escapish"))
	var blocker := tmp.path_join("blocker")
	var bf := FileAccess.open(blocker, FileAccess.WRITE)
	if bf != null:
		bf.store_string("not a dir")
	OS.set_environment("XDG_CONFIG_HOME", blocker)
	OS.set_environment("XDG_DATA_HOME", tmp.path_join("xdgdata"))
	_check("native: unusable config home falls back to data home",
		   WorldClient.server_config_dir() == tmp.path_join("xdgdata/escapish/config"))
	OS.unset_environment("XDG_CONFIG_HOME")
	OS.unset_environment("XDG_DATA_HOME")
	sections += 1


func _test_fixture_in_sync() -> void:
	# res://content/world_fixture.json must match docs/world_fixture.json
	var docs := ProjectSettings.globalize_path("res://").path_join("../docs/world_fixture.json")
	var f := FileAccess.open(docs, FileAccess.READ)
	if f == null:
		print("  SKIP  fixture sync (docs/ not present)")
		sections += 1
		return
	var a: Variant = JSON.parse_string(f.get_as_text())
	var b: Variant = JSON.parse_string(_fixture_text())
	_check("fixture: game copy in sync with docs/world_fixture.json", a == b)
	sections += 1


func _test_admin_errors() -> void:
	# needs_admin: only a 403 that mentions "admin"
	_check("admin: 403 admin detected", WorldClient.needs_admin(403, "admin token required to decide proposals"))
	_check("admin: 403 without 'admin' not flagged", not WorldClient.needs_admin(403, "forbidden"))
	_check("admin: non-403 never flagged", not WorldClient.needs_admin(200, "admin") and not WorldClient.needs_admin(409, "admin token required"))
	# chest_writes: which chest actions the read-only lock gates
	_check("admin: fix/accept are gated chest writes", WorldClient.chest_writes("fix") and WorldClient.chest_writes("accept"))
	_check("admin: open/ask stay open to everyone", not WorldClient.chest_writes("open") and not WorldClient.chest_writes("ask") and not WorldClient.chest_writes("reverify"))
	# ChestCard: a locked card asks for the admin link instead of firing.
	# (No add_child: in the -s SceneTree harness _ready never fires on its own;
	# call it directly. Lambdas capture value types by copy, so the counters
	# live in a dict, which IS captured by reference.)
	var card := ChestCard.new()
	card._ready()
	var box := {"fired": "", "asked": ""}
	card.action_requested.connect(func(_id: String, a: String, _j: String) -> void: box["fired"] = a)
	card.admin_locked_click.connect(func(a: String) -> void: box["asked"] = a)
	card.chest = {"id": "c1", "status": "new", "severity": "high"}
	card.locked = true
	card._on_button("fix")
	_check("card: locked fix asks for the admin link", box["asked"] == "fix" and box["fired"] == "")
	card._on_button("accept")
	_check("card: locked accept asks for the admin link (no justification step)", box["asked"] == "accept" and box["fired"] == "" and not card._accept_mode)
	card._on_button("open")
	_check("card: open is never locked", box["asked"] == "accept")
	card.replay_click("fix")
	_check("card: replay while still locked is a no-op", box["fired"] == "")
	card.locked = false
	card.replay_click("fix")
	_check("card: replay after unlock fires the action", box["fired"] == "fix")
	card.free()
	sections += 1


func _test_peers_address() -> void:
	# Good: host:port, hostname:port, ipv4:port.
	_check("addr: ipv4:port is valid", WorldModel.check_host_port("10.44.0.42:8098") == "")
	_check("addr: hostname:port is valid", WorldModel.check_host_port("alpha:8098") == "")
	_check("addr: ipv4 with port", WorldModel.check_host_port("192.168.1.5:9000") == "")
	# Bad: no port, empty, out-of-range port, non-numeric port, bad host.
	_check("addr: bare host (no port) rejected", WorldModel.check_host_port("alpha") != "")
	_check("addr: empty rejected", WorldModel.check_host_port("") != "")
	_check("addr: port 0 rejected", WorldModel.check_host_port("alpha:0") != "")
	_check("addr: port 70000 rejected", WorldModel.check_host_port("alpha:70000") != "")
	_check("addr: non-numeric port rejected", WorldModel.check_host_port("alpha:abc") != "")
	_check("addr: bad host chars rejected", WorldModel.check_host_port("al pha:8098") != "")
	sections += 1


func _test_peers_seeds() -> void:
	var s: Array = []
	var r := WorldModel.seeds_add(s, "10.44.0.42:8098")
	_check("seeds: add to empty -> added", bool(r["ok"]) and bool(r["added"]) and (r["seeds"] as Array).size() == 1)
	var s1: Array = r["seeds"]
	var r2 := WorldModel.seeds_add(s1, "10.44.0.42:8098")
	_check("seeds: add existing -> not added again", bool(r2["ok"]) and not bool(r2["added"]) and (r2["seeds"] as Array).size() == 1)
	var r3 := WorldModel.seeds_add(s1, "nope")
	_check("seeds: bad address rejected, list unchanged", not bool(r3["ok"]) and r3["error"] != "" and (r3["seeds"] as Array).size() == 1)
	var r4 := WorldModel.seeds_add(s1, "10.44.0.43:8098")
	_check("seeds: add second -> two entries", bool(r4["added"]) and (r4["seeds"] as Array).size() == 2)
	var s2: Array = r4["seeds"]
	var r5 := WorldModel.seeds_remove(s2, "10.44.0.42:8098")
	_check("seeds: remove present -> one left", bool(r5["ok"]) and (r5["seeds"] as Array).size() == 1)
	var s3: Array = r5["seeds"]
	var r6 := WorldModel.seeds_remove(s3, "10.44.0.99:8098")
	_check("seeds: remove absent -> no-op", bool(r6["ok"]) and (r6["seeds"] as Array).size() == 1)
	_check("seeds: source list unmutated", s1.size() == 1)
	sections += 1


func _test_peers_transitions() -> void:
	var prev: Array = [
		{"id": "alpha", "name": "Alpha", "state": "idle"},
		{"id": "bravo", "name": "Bravo", "state": "seen"},
	]
	var cur: Array = [
		{"id": "alpha", "name": "Alpha", "state": "idle"},
		{"id": "bravo", "name": "Bravo", "state": "paired"},
	]
	var t := WorldModel.peers_paired_transitions(prev, cur)
	_check("transitions: newly paired detected", t.size() == 1 and str((t[0] as Dictionary).get("id", "")) == "bravo")
	_check("transitions: name carried for banner", str((t[0] as Dictionary).get("name", "")) == "Bravo")
	var prev2: Array = [{"id": "bravo", "name": "Bravo", "state": "paired"}]
	var cur2: Array = [{"id": "bravo", "name": "Bravo", "state": "paired"}]
	_check("transitions: already-paired not re-reported", WorldModel.peers_paired_transitions(prev2, cur2).is_empty())
	var cur3: Array = [
		{"id": "alpha", "name": "Alpha", "state": "idle"},
		{"id": "bravo", "name": "Bravo", "state": "paired"},
		{"id": "charlie", "name": "Charlie", "state": "paired"},
	]
	_check("transitions: first snapshot reports every paired peer", WorldModel.peers_paired_transitions([], cur3).size() == 2)
	var prev4: Array = [{"id": "bravo", "name": "Bravo", "state": "paired"}]
	var cur4: Array = [{"id": "bravo", "name": "Bravo", "state": "seen"}]
	_check("transitions: unpair is not a transition", WorldModel.peers_paired_transitions(prev4, cur4).is_empty())
	sections += 1


func _test_question_batch() -> void:
	var qs: Array = [
		{"id": "prop-1", "tier": "T2", "referee": {"verdict": "approve"}},
		{"id": "prop-2", "tier": "T3", "referee": {"verdict": "approve"}},
		{"id": "prop-3", "tier": "T2", "referee": {"verdict": "ask"}},
		{"id": "prop-4", "tier": "T1", "referee": {"verdict": "approve"}},
		{"id": "prop-5", "tier": "T2"},
	]
	var b := WorldModel.batch_candidates(qs)
	_check("batch: only REF HOUND-approved T0-T2", b == ["prop-1", "prop-4"])
	var r := WorldModel.decide_batch_request("https://h:1", "once", b)
	_check("batch: request url", bool(r.get("ok", false)) and str(r.get("url", "")) == "https://h:1/api/proposals/decide-batch")
	var body: Dictionary = JSON.parse_string(str(r.get("body", "{}")))
	_check("batch: ids the human saw are sent", body.get("ids", []) == ["prop-1", "prop-4"] and str(body.get("choice", "")) == "once")
	_check("batch: empty or bad choice refused", not bool(WorldModel.decide_batch_request("x", "once", []).get("ok", true))
		and not bool(WorldModel.decide_batch_request("x", "maybe", ["prop-1"]).get("ok", true)))
	sections += 1


func _test_refresh_coalesce() -> void:
	_check("refresh: first refresh runs at once", WorldClient.refresh_wait(1000, -100000) <= 0.0)
	_check("refresh: 1 s after the last one waits ~2 s", is_equal_approx(WorldClient.refresh_wait(11000, 10000), 2.0))
	_check("refresh: 3 s after runs", WorldClient.refresh_wait(13000, 10000) <= 0.0)
	sections += 1


func _sstate() -> Dictionary:
	return {"seq": 5, "cam": Vector2(100, 200), "zoom": 1.0, "vp": Vector2(1280, 720), "prefs": ["all", 1.0]}


# H38: the static layer renders into a SubViewport armed UPDATE_ONCE only while
# _needs_static_now() is true; steady-state frames must not re-record it (the
# browser build re-submitted ~40k draw calls per frame - measured by Claude).
# Headless honours the arm (probed: UPDATE_ONCE renders exactly once, then the
# mode settles back to DISABLED), so this asserts the state machine + blit
# wiring as the native proxy for the WebGL draw-call budget.
func _test_h38_static_layer() -> void:
	var map := BlueprintMap.new()
	map.set_map_rect(Rect2(0, 0, 1280, 720))
	root.add_child(map)
	if map.g == null:
		map._ready()
	map._cam_target = map.cam
	map._zoom_target = map.zoom
	for i in 3:  # first frame paints the static layer once (initial render)
		await process_frame
	_check("h38: static layer lives in a SubViewport child", map._sv != null and map._sv.get_parent() == map)
	_check("h38: blit shows the viewport texture", map._sv_blit != null and map._sv_blit.texture == map._sv.get_texture())
	_check("h38: blit ignores mouse (map keeps _unhandled_input)", map._sv_blit.mouse_filter == Control.MOUSE_FILTER_IGNORE)
	_check("h38: blit is under _top in tree order", map._sv_blit.get_index() < map._top.get_index())
	_check("h38: warmup frames painted the static layer", map.bench_static >= 1)
	var static0 := map.bench_static
	var tops0 := map.top_redraws
	for i in 10:  # steady state: nothing changes
		await process_frame
	_check("h38: steady frames re-record the animated layer every frame", map.top_redraws - tops0 >= 10)
	_check("h38: steady frames never re-record the static layer", map.bench_static == static0)
	_check("h38: static viewport disarmed in steady state", map._sv.render_target_update_mode == SubViewport.UPDATE_DISABLED)
	map.labels_mode = "none"  # a real static-state change (prefs key in _static_state)
	await process_frame
	# Headless may skip the ONCE flush of the arm frame (probed: the dummy
	# renderer consumes UPDATE_ONCE inconsistently), so accept "armed OR
	# already consumed". A real renderer always renders an armed ONCE on the
	# next flush (Viewport contract).
	_check("h38: a static-state change arms one re-record", \
		map._sv.render_target_update_mode == SubViewport.UPDATE_ONCE or map.bench_static > static0)
	for i in map.SV_HOLD_FRAMES + 2:  # the viewport keeps rendering SV_HOLD_FRAMES after a change
		await process_frame
	_check("h38: rearms back to DISABLED once settled", map._sv.render_target_update_mode == SubViewport.UPDATE_DISABLED)
	# Deterministic gate unit (no flush timing): a second change is detected
	# exactly once - _needs_static_now marks _last_static on the true hit.
	map.anim_speed = 0.5
	_check("h38: gate detects a state change exactly once", map._needs_static_now() and not map._needs_static_now())
	root.remove_child(map)
	sections += 1


func _test_render_split() -> void:
	# --- H22b: pure-function change detection for the gated static layer ---
	_check("split: first draw (empty last) -> true", BlueprintMap.needs_static_redraw({}, _sstate()))
	var s := _sstate()
	_check("split: identical state -> false", not BlueprintMap.needs_static_redraw(s.duplicate(true), s.duplicate(true)))
	var s2 := s.duplicate(true)
	s2["seq"] = int(s["seq"]) + 1
	_check("split: seq change -> true", BlueprintMap.needs_static_redraw(s.duplicate(true), s2))
	var sc := s.duplicate(true)
	sc["cam"] = Vector2(110, 200)
	_check("split: camera >1px -> true", BlueprintMap.needs_static_redraw(s.duplicate(true), sc))
	var sc2 := s.duplicate(true)
	sc2["cam"] = Vector2(100.5, 200)
	_check("split: camera <=1px -> false", not BlueprintMap.needs_static_redraw(s.duplicate(true), sc2))
	var sz := s.duplicate(true)
	sz["zoom"] = float(s["zoom"]) * 1.05
	_check("split: zoom >0.1% -> true", BlueprintMap.needs_static_redraw(s.duplicate(true), sz))
	var sz2 := s.duplicate(true)
	sz2["zoom"] = float(s["zoom"]) * 1.0005
	_check("split: zoom <=0.1% -> false", not BlueprintMap.needs_static_redraw(s.duplicate(true), sz2))
	var sv := s.duplicate(true)
	sv["vp"] = Vector2(1281, 720)
	_check("split: viewport resize -> true", BlueprintMap.needs_static_redraw(s.duplicate(true), sv))
	var sp := s.duplicate(true)
	sp["prefs"] = ["all", 0.5]
	_check("split: prefs change -> true", BlueprintMap.needs_static_redraw(s.duplicate(true), sp))
	# --- H22b: the hit arrays are split; pick() must check agents first ---
	var map := BlueprintMap.new()
	root.add_child(map)
	if map.g == null:
		map._ready()
	map.set_map_rect(Rect2(0, 0, 1280, 720))
	var rect := PackedVector2Array([Vector2(100, 100), Vector2(140, 100), Vector2(140, 140), Vector2(100, 140)])
	map._agent_hits = [{"poly": rect, "id": "agent-x", "kind": "agent"}]
	map._building_hits = [{"poly": rect, "id": "bldg-y", "kind": "building"}]
	var h := map.pick(Vector2(120, 120))
	_check("split: pick() prefers an agent hit over a building hit", str(h.get("kind", "")) == "agent" and str(h.get("id", "")) == "agent-x")
	map._agent_hits = []
	h = map.pick(Vector2(120, 120))
	_check("split: pick() falls back to a building hit", str(h.get("kind", "")) == "building" and str(h.get("id", "")) == "bldg-y")
	_check("split: pick() on empty space -> {}", map.pick(Vector2(500, 500)).is_empty())
	map._district_hits = [{"poly": rect, "id": "self:kernel", "kind": "district"}]
	_check("split: pick_district() reads _district_hits", map.pick_district(Vector2(120, 120)) == "self:kernel")
	_check("split: pick_district() on empty space -> ''", map.pick_district(Vector2(500, 500)) == "")
	root.remove_child(map)
	map.queue_free()
	sections += 1


func _test_h28c_connection() -> void:
	# H28c item 7: the poll-failure counter is pure (poll_outcome) - three
	# consecutive misses flip the connection to "lost", a good poll flips back.
	var o1: Dictionary = WorldClient.poll_outcome(false, 0)
	var o2: Dictionary = WorldClient.poll_outcome(false, int(o1["fails"]))
	var o3: Dictionary = WorldClient.poll_outcome(false, int(o2["fails"]))
	_check("connection: 1st miss stays live", int(o1["fails"]) == 1 and str(o1["state"]) == "live")
	_check("connection: 2nd miss stays live", int(o2["fails"]) == 2 and str(o2["state"]) == "live")
	_check("connection: 3rd consecutive miss -> lost", int(o3["fails"]) == 3 and str(o3["state"]) == "lost")
	var o4: Dictionary = WorldClient.poll_outcome(true, 3)
	_check("connection: good poll resets to live/0", int(o4["fails"]) == 0 and str(o4["state"]) == "live")
	var o5: Dictionary = WorldClient.poll_outcome(false, 2)
	_check("connection: prev 2 + miss -> lost", int(o5["fails"]) == 3 and str(o5["state"]) == "lost")
	var o6: Dictionary = WorldClient.poll_outcome(false, 0, 2)
	var o7: Dictionary = WorldClient.poll_outcome(false, int(o6["fails"]), 2)
	_check("connection: custom limit 2 trips on 2nd miss", int(o6["fails"]) == 1 and str(o6["state"]) == "live"
		and int(o7["fails"]) == 2 and str(o7["state"]) == "lost")
	sections += 1


func _test_h31_preblocks() -> void:
	var m := WorldModel.from_dict({"version": 1, "districts": [],
		"agentic": {"on": true, "autonomy": "ask", "preblocks": false},
		"questions": [{"id": "q1", "tier": "T3", "lifted": ["sudo is a root wrapper"]}]})
	_check("h31: preblocks false parses", not m.preblocks_on())
	var m2 := WorldModel.from_dict({"version": 1, "districts": [], "agentic": {"on": true}})
	_check("h31: missing preblocks key = ON (server default)", m2.preblocks_on())
	var m3 := WorldModel.from_dict({"version": 1, "districts": []})
	_check("h31: no agentic block = ON", m3.preblocks_on())
	var qs: Array = m.questions()
	_check("h31: lifted reasons parsed", qs.size() == 1 and m.lifted(qs[0]) == ["sudo is a root wrapper"])
	_check("h31: lifted absent = empty", m2.lifted({"id": "q2"}).is_empty())
	_check("h31: lifted non-array = empty", m2.lifted({"lifted": "nope"}).is_empty())
	sections += 1


func _test_peer_clicks() -> void:
	# H32: PAIR / JUMP TO CITY must fire when clicked WHERE THEY ARE DRAWN.
	# Replicates the real input path headlessly: a running SubViewport
	# (1280x800), a rail and the menu placed exactly like blueprint_main
	# _layout places them, a real WorldModel snapshot, real _draw/_gui_input,
	# and synthetic clicks at the drawn button positions. The menu draws its
	# multiplayer buttons onto _canvas, which sits 60px below _content; the
	# pre-H32 hit rects were computed from _content, so every multiplayer
	# button answered 60px above where it was drawn.
	var vs := Vector2(1280, 800)
	var sv := SubViewport.new()
	sv.size = vs
	root.add_child(sv)
	await process_frame
	var rw := clampf(round(vs.x * 0.22), 270.0, 400.0)  # RAIL_FRAC/MIN/MAX
	var rail := Rail.new()
	rail.position = Vector2(vs.x - rw, 0.0)
	rail.size = Vector2(rw, vs.y)
	sv.add_child(rail)
	var menu := GameMenu.new()
	menu.position = Vector2.ZERO
	menu.size = vs
	sv.add_child(menu)
	if rail._plate == null:
		rail._ready()
	if menu._canvas == null:
		menu._ready()
	var snap := {
		"version": 1,
		"districts": [{"id": "self:kernel", "rect": {"x": -4, "y": -4, "w": 8, "h": 8}, "buildings": []}],
		"hosts": [],
		"peers": [
			{"id": "p_seen", "name": "bravo", "addr": "10.44.0.21", "state": "seen", "code": null},
			{"id": "p_paired", "name": "charlie", "addr": "10.44.0.22", "state": "paired", "code": null},
		],
		"peer_listener": {"ok": true, "addr": "10.44.0.20:8098", "name": "alex-pc"},
		"chests": [],
		"agents": [],
		"questions": [],
		"proposals": [],
		"learned": [],
		"agentic": {},
		"score": {},
	}
	var m := WorldModel.from_dict(snap)
	rail.model = m
	menu.model = m
	var rail_cmds: Array = []
	var rail_jumps: Array = []
	rail.peer_command.connect(func(pid: String, act: String) -> void: rail_cmds.append("%s:%s" % [pid, act]))
	rail.ally_jump.connect(func(pid: String) -> void: rail_jumps.append(pid))
	var menu_cmds: Array = []
	var menu_jumps: Array = []
	menu.peer_command.connect(func(pid: String, act: String) -> void: menu_cmds.append("%s:%s" % [pid, act]))
	menu.ally_jump.connect(func(pid: String) -> void: menu_jumps.append(pid))
	# --- rail: real click on the GAMES tab row, then the peer buttons.
	for i in 3:
		await process_frame
	var games_tab := _rail_row(rail, "games", "tab")
	_check("rail: GAMES tab row is drawn", games_tab.size.x > 0.0)
	if games_tab.size.x > 0.0:
		_push_click(sv, rail.position + games_tab.get_center())
		for i in 2:
			await process_frame
	_check("rail: clicking the drawn GAMES tab switches to it", rail._tab == "games")
	var pair_row := _rail_row(rail, "p_seen|pair", "btn")
	_check("rail: PAIR button is drawn on the GAMES tab", pair_row.size.x > 0.0)
	if pair_row.size.x > 0.0:
		_push_click(sv, rail.position + pair_row.get_center())
		for i in 2:
			await process_frame
	_check("rail: PAIR fires at its drawn position (got %s)" % [rail_cmds], rail_cmds == ["p_seen:pair"])
	var jump_row := _rail_row(rail, "p_paired|jump", "btn")
	_check("rail: JUMP button is drawn on the GAMES tab", jump_row.size.x > 0.0)
	if jump_row.size.x > 0.0:
		_push_click(sv, rail.position + jump_row.get_center())
		for i in 2:
			await process_frame
	_check("rail: JUMP fires at its drawn position (got %s)" % [rail_jumps], rail_jumps == ["p_paired"])
	# --- menu: multiplayer page, clicks at the drawn button positions.
	menu.open("multiplayer")
	for i in 3:
		await process_frame
	var w := menu._content.size.x - 10.0
	var y := _mp_first_row_y(menu, w, m)
	# row 0 (p_seen, "seen"): PAIR, right-aligned. row 1 (p_paired, "paired"):
	# UNPAIR then JUMP TO CITY, right-aligned, pitch 50.
	var bw_pair := menu.g.text_w("PAIR", 11) + 18.0
	var r_pair := Rect2(w - 10.0 - bw_pair, y + 11.0, bw_pair, 22.0)
	var bw_unpair := menu.g.text_w("UNPAIR", 11) + 18.0
	var bw_jump := menu.g.text_w("JUMP TO CITY", 11) + 18.0
	var r_jump := Rect2(w - 10.0 - bw_unpair - 8.0 - bw_jump, y + 50.0 + 11.0, bw_jump, 22.0)
	_push_click(sv, menu._canvas.position + r_pair.get_center())
	for i in 2:
		await process_frame
	_check("menu: PAIR fires at its drawn position (got %s)" % [menu_cmds], menu_cmds == ["p_seen:pair"])
	_push_click(sv, menu._canvas.position + r_jump.get_center())
	for i in 2:
		await process_frame
	_check("menu: JUMP TO CITY fires at its drawn position and closes the menu (got %s, visible=%s)" % [menu_jumps, menu.visible],
		menu_jumps == ["p_paired"] and not menu.visible)
	# --- menu: a peer whose state changed while the page is open must redraw,
	# so the NEW button answers at the NEW drawn position.
	menu.close()
	var snap2: Dictionary = snap.duplicate(true)
	snap2["peers"] = [{"id": "p_seen", "name": "bravo", "addr": "10.44.0.21", "state": "paired", "code": null}]
	var m2 := WorldModel.from_dict(snap2)
	menu.model = m2
	menu.open("multiplayer")
	for i in 3:
		await process_frame
	var y2 := _mp_first_row_y(menu, w, m2)
	var bw_unpair2 := menu.g.text_w("UNPAIR", 11) + 18.0
	var r_unpair := Rect2(w - 10.0 - bw_unpair2, y2 + 11.0, bw_unpair2, 22.0)
	menu_cmds.clear()
	_push_click(sv, menu._canvas.position + r_unpair.get_center())
	for i in 2:
		await process_frame
	_check("menu: state change while open redraws and the new UNPAIR fires (got %s)" % [menu_cmds],
		menu_cmds == ["p_seen:unpair"])
	# --- menu: SHOW CODE on an outgoing peer fires at its drawn position
	# (same _pbtn hit-rect path as PAIR / JUMP TO CITY / UNPAIR): it closes
	# the menu and emits pairing_open.
	var opens: Array = []
	menu.pairing_open.connect(func(pid: String) -> void: opens.append(pid))
	var snap3: Dictionary = snap.duplicate(true)
	snap3["peers"] = [{"id": "p_out", "name": "delta", "addr": "10.44.0.23", "state": "outgoing", "code": null}]
	var m3 := WorldModel.from_dict(snap3)
	menu.model = m3
	menu.open("multiplayer")
	for i in 3:
		await process_frame
	var y3 := _mp_first_row_y(menu, w, m3)
	var bw_code := menu.g.text_w("SHOW CODE", 11) + 18.0
	var r_code := Rect2(w - 10.0 - bw_code, y3 + 11.0, bw_code, 22.0)
	_push_click(sv, menu._canvas.position + r_code.get_center())
	for i in 2:
		await process_frame
	_check("menu: SHOW CODE fires at its drawn position and opens the pairing modal (got %s, visible=%s)" % [opens, menu.visible],
		opens == ["p_out"] and not menu.visible)
	root.remove_child(sv)
	sv.queue_free()
	sections += 1


func _rail_row(rail: Rail, id: String, kind: String) -> Rect2:
	for rv in rail._rows:
		var row: Dictionary = rv
		if str(row.get("id", "")) == id and str(row.get("kind", "")) == kind:
			return row.get("rect") as Rect2
	return Rect2()


func _push_click(sv: SubViewport, at: Vector2) -> void:
	for pressed in [true, false]:
		var mb := InputEventMouseButton.new()
		mb.button_index = MOUSE_BUTTON_LEFT
		mb.pressed = pressed
		mb.position = at
		mb.global_position = at
		sv.push_input(mb)


func _mp_first_row_y(menu: GameMenu, w: float, m: WorldModel) -> float:
	# Mirrors the _p_multiplayer prologue to land on the first peer row's y:
	# the listener paragraph (wrapped with the menu's own Glyphs, same font
	# metrics the page uses), no hint (the snapshot has none), and _lan_share,
	# a pass-through while client == null. _para's drawing is deliberately
	# skipped (this runs outside a draw pass); its height is exactly
	# wrap_plain's line count * (fs + 5) with at.y = 0 and fs = 13.
	var li := m.peer_listener()
	var text := "Listening on %s as '%s'. Other Escapish games on your network appear below." % [str(li.get("addr", "?")), str(li.get("name", "?"))]
	var y := float(menu.g.wrap_plain(text, w, 13).size()) * 18.0
	y = menu._lan_share(y + 8.0, w)
	y += 8.0
	return y


func _test_rail_real_scene() -> void:
	# H32 steer (Claude): the player reports the rail GAMES tab too, so run the
	# rail the way he uses it - the FULL blueprint_main scene graph (map +
	# CanvasLayer layer 10 + rail + drawer + every overlay panel closed and
	# placed by _layout), menu CLOSED, a poll-style model swap between draw
	# and click, the GAMES tab scrolled, and three geometries: 1920x1080
	# (rail width clamps to RAIL_MAX 400), 1280x720 (width 282) and
	# 1536x864 - the logical base _apply_ui_scale renders when the window is
	# 1920x1080 at ui_scale 1.25 (content scale is an engine input
	# transform; the app lays out from the logical visible rect, which a
	# SubViewport of the base size reproduces exactly). WorldClient is
	# deliberately NOT built: its boot() can start a local server and the
	# brief forbids touching servers; the rail tolerates _client == null.
	for vs in [Vector2(1920, 1080), Vector2(1280, 720), Vector2(1536, 864)]:
		var tag := "%dx%d" % [int(vs.x), int(vs.y)]
		var sv := SubViewport.new()
		sv.size = vs
		root.add_child(sv)
		await process_frame
		var rw := clampf(round(vs.x * 0.22), 270.0, 400.0)  # RAIL_FRAC/MIN/MAX
		# --- the scene graph, in blueprint_main._ready's add order ---
		var map := BlueprintMap.new()
		map.name = "Map"
		sv.add_child(map)
		var ui := CanvasLayer.new()
		ui.layer = 10
		sv.add_child(ui)
		var rail := Rail.new()
		rail.name = "Rail"
		rail.map = map
		ui.add_child(rail)
		var drawer := AgentDrawer.new()
		drawer.name = "AgentDrawer"
		ui.add_child(drawer)
		var card := ChestCard.new()
		ui.add_child(card)
		var away := AwayPanel.new()
		ui.add_child(away)
		var prop := ProposalCard.new()
		ui.add_child(prop)
		var pairing := PairingModal.new()
		ui.add_child(pairing)
		var wizard := SetupWizard.new()
		ui.add_child(wizard)
		var menu := GameMenu.new()
		ui.add_child(menu)
		var admin := AdminPrompt.new()
		ui.add_child(admin)
		var cpanel := ConnectPanel.new()
		ui.add_child(cpanel)
		# --- _layout / _layout_drawer, verbatim ---
		map.set_map_rect(Rect2(0, 0, vs.x - rw, vs.y))
		rail.position = Vector2(vs.x - rw, 0.0)
		rail.size = Vector2(rw, vs.y)
		for p in [card, away, cpanel, pairing, prop, menu, wizard, admin]:
			p.position = Vector2.ZERO
			p.size = vs
		var mr := map.map_rect
		var dw := minf(560.0, mr.size.x - 40.0)
		var dh := minf(drawer.wanted_height(dw), mr.size.y * 0.6)
		drawer.position = Vector2(mr.position.x + 20.0, mr.end.y - dh - 40.0)
		drawer.size = Vector2(dw, dh)
		# --- 24 peers so the GAMES tab list scrolls at every size ---
		var states := ["seen", "paired", "outgoing", "incoming", "lost"]
		var peers: Array = []
		for i in 24:
			peers.append({"id": "g%d" % i, "name": "game-%d" % i, "addr": "10.0.9.%d" % i,
				"state": states[i % 5], "code": null})
		rail.model = WorldModel.from_dict(_scene_snapshot(peers))
		var cmds: Array = []
		var jumps: Array = []
		rail.peer_command.connect(func(pid: String, act: String) -> void: cmds.append("%s:%s" % [pid, act]))
		rail.ally_jump.connect(func(pid: String) -> void: jumps.append(pid))
		for i in 3:
			await process_frame
		# --- every overlay starts closed and none of them covers the rail ---
		var overlays: Array = [drawer, card, away, prop, pairing, wizard, menu, admin, cpanel]
		var closed := true
		var overlap := 0
		var rr := Rect2(rail.position, rail.size)
		for p in overlays:
			var c := p as Control
			closed = closed and not c.visible
			if c.visible and c.get_global_rect().intersects(rr):
				overlap += 1
		_check("rail real scene %s: every overlay starts closed, none covers the rail (overlaps=%d)" % [tag, overlap],
			closed and overlap == 0)
		# --- GAMES tab at scroll 0: PAIR fires at its drawn position ---
		var tab := _rail_row(rail, "games", "tab")
		_check("rail real scene %s: GAMES tab is drawn" % tag, tab.size.x > 0.0)
		if tab.size.x > 0.0:
			_push_click(sv, rail.position + tab.get_center())
			for i in 2:
				await process_frame
		_check("rail real scene %s: GAMES tab click switches" % tag, rail._tab == "games")
		var pair0 := _rail_row(rail, "g0|pair", "btn")
		_check("rail real scene %s: PAIR is drawn on the GAMES tab" % tag, pair0.size.x > 0.0)
		if pair0.size.x > 0.0:
			_push_click(sv, rail.position + pair0.get_center())
			for i in 2:
				await process_frame
		_check("rail real scene %s: PAIR fires at its drawn position (got %s)" % [tag, cmds], cmds == ["g0:pair"])
		# --- the scrolled GAMES tab: rows shift, the drawn button still fires ---
		rail._scroll = 3
		for i in 2:
			await process_frame
		_check("rail real scene %s: scroll applied, row 0 scrolled out" % tag,
			rail._scroll == 3 and _rail_row(rail, "g0|pair", "btn").size.x == 0.0)
		# g6 is "paired" (states[6 % 5]) -> UNPAIR + JUMP; JUMP is the reported button.
		var jump6 := _rail_row(rail, "g6|jump", "btn")
		_check("rail real scene %s: JUMP is drawn on the scrolled tab" % tag, jump6.size.x > 0.0)
		if jump6.size.x > 0.0:
			_push_click(sv, rail.position + jump6.get_center())
			for i in 2:
				await process_frame
		_check("rail real scene %s: JUMP fires at its drawn position while scrolled (got %s)" % [tag, jumps],
			jumps == ["g6"])
		# --- wheel scroll moves the list ---
		var wheel := InputEventMouseButton.new()
		wheel.button_index = MOUSE_BUTTON_WHEEL_DOWN
		wheel.pressed = true
		wheel.position = rail.position + Vector2(rail.size.x * 0.5, rail.size.y * 0.5)
		wheel.global_position = wheel.position
		sv.push_input(wheel)
		for i in 2:
			await process_frame
		_check("rail real scene %s: wheel down scrolls the list (3 -> %d)" % [tag, rail._scroll], rail._scroll == 4)
		# --- world refresh between draw and click (the poll redraws) ---
		# g0 flips seen -> paired; after the redraw frames the NEW row must
		# carry UNPAIR at the new position and it must fire there.
		rail._scroll = 0
		var peers2: Array = []
		for i in 24:
			var s2: String = states[i % 5]
			if i == 0:
				s2 = "paired"
			peers2.append({"id": "g%d" % i, "name": "game-%d" % i, "addr": "10.0.9.%d" % i,
				"state": s2, "code": null})
		rail.model = WorldModel.from_dict(_scene_snapshot(peers2))
		for i in 2:
			await process_frame
		var unpair0 := _rail_row(rail, "g0|unpair", "btn")
		_check("rail real scene %s: refreshed model redraws UNPAIR on row 0" % tag, unpair0.size.x > 0.0)
		if unpair0.size.x > 0.0:
			_push_click(sv, rail.position + unpair0.get_center())
			for i in 2:
				await process_frame
		_check("rail real scene %s: UNPAIR fires after a refresh (got %s)" % [tag, cmds],
			cmds == ["g0:pair", "g0:unpair"])
		# --- the refresh lands between draw and click: g0 flips paired ->
		# seen and the OLD drawn UNPAIR position is clicked with no frame in
		# between. Whichever frame's rows the click meets, the hit must be
		# g0's own action - never another peer's, never a dead click.
		if unpair0.size.x > 0.0:
			var peers3: Array = []
			for i in 24:
				var s3: String = states[i % 5]
				if i == 0:
					s3 = "seen"
				peers3.append({"id": "g%d" % i, "name": "game-%d" % i, "addr": "10.0.9.%d" % i,
					"state": s3, "code": null})
			rail.model = WorldModel.from_dict(_scene_snapshot(peers3))
			cmds.clear()
			jumps.clear()
			_push_click(sv, rail.position + unpair0.get_center())
			await process_frame
			await process_frame
			var fired: Array = cmds.duplicate()
			fired.append_array(jumps)
			_check("rail real scene %s: same-frame click after a refresh still hits g0 (got %s)" % [tag, fired],
				fired.size() == 1 and str(fired[0]).get_slice(":", 0) == "g0")
		# --- poll stress: five refreshes one poll apart, clicking the
		# CURRENT drawn action after each; every click must fire.
		cmds.clear()
		var seq_ok := true
		var seq_log: Array = []
		for k in 5:
			var st := "paired" if k % 2 == 0 else "seen"
			var pk: Array = []
			for i in 24:
				var s: String = states[i % 5]
				if i == 0:
					s = st
				pk.append({"id": "g%d" % i, "name": "game-%d" % i, "addr": "10.0.9.%d" % i,
					"state": s, "code": null})
			rail.model = WorldModel.from_dict(_scene_snapshot(pk))
			for i in 2:
				await process_frame
			var row := _rail_row(rail, "g0|unpair" if st == "paired" else "g0|pair", "btn")
			var before := cmds.size()
			if row.size.x > 0.0:
				_push_click(sv, rail.position + row.get_center())
				for i in 2:
					await process_frame
			if cmds.size() == before:
				seq_ok = false
				break
			seq_log.append(cmds[cmds.size() - 1])
		_check("rail real scene %s: five poll refreshes, each click fires the current row's action (got %s)" % [tag, seq_log],
			seq_ok and seq_log == ["g0:unpair", "g0:pair", "g0:unpair", "g0:pair", "g0:unpair"])
		root.remove_child(sv)
		sv.queue_free()
		await process_frame
	sections += 1


func _scene_snapshot(peers: Array) -> Dictionary:
	return {
		"version": 1,
		"districts": [{"id": "self:kernel", "rect": {"x": -4, "y": -4, "w": 8, "h": 8}, "buildings": []}],
		"hosts": [],
		"peers": peers,
		"peer_listener": {"ok": true, "addr": "10.0.9.1:8098", "name": "test-pc"},
		"chests": [],
		"agents": [],
		"questions": [],
		"proposals": [],
		"learned": [],
		"agentic": {},
		"score": {},
	}


func _test_h35_stop_sharing() -> void:
	sections += 1
	# --- brief item b: the wake ladder must not loop forever on a scheme mismatch ---
	_check("h35 wake: booting (TCP not up yet) keeps waiting",
		WorldClient.wake_step(true, false, "http", 0, 60) == "wait")
	_check("h35 wake: attempts exhausted while nothing listens",
		WorldClient.wake_step(true, false, "http", 59, 60) == "THE LOCAL SERVER DID NOT ANSWER")
	_check("h35 wake: process died -> caller moves to the next port",
		WorldClient.wake_step(false, false, "http", 3, 60) == "exit")
	_check("h35 wake: TCP up but silent on http -> try https ONCE",
		WorldClient.wake_step(true, true, "http", 3, 60) == "https")
	_check("h35 wake: https also silent -> definite reason on the connect screen",
		WorldClient.wake_step(true, true, "https", 4, 60) ==
		"THE LOCAL SERVER IS LISTENING BUT ANSWERED NEITHER HTTP NOR HTTPS (STALE BUNDLED SERVER?)")
	_check("h35 wake: scheme flip keeps host:port (http->https)",
		WorldClient.flip_scheme("http://127.0.0.1:8099") == "https://127.0.0.1:8099")
	_check("h35 wake: scheme flip keeps host:port (https->http)",
		WorldClient.flip_scheme("https://192.168.77.9:8099") == "http://192.168.77.9:8099")
	# --- brief item a/c: server.running marker + the scheme the client expects ---
	var info := WorldClient.parse_server_info(
		'{"pid": 42, "port": 8123, "scheme": "https", "bind": "10.44.0.20"}')
	_check("h35 info: parses pid/port/scheme/bind",
		info == {"pid": 42, "port": 8123, "scheme": "https", "bind": "10.44.0.20"})
	_check("h35 info: garbage -> empty dict", WorldClient.parse_server_info("not json{{").is_empty())
	_check("h35 info: no pid -> empty dict (never trust it)",
		WorldClient.parse_server_info('{"port": 8099}').is_empty())
	_check("h35 url: the marker's scheme is authoritative",
		WorldClient.server_url("https", "10.44.0.20", 8099) == "https://10.44.0.20:8099")
	_check("h35 url: wildcard bind -> loopback host for a local client",
		WorldClient.server_url("http", "0.0.0.0", 8123) == "http://127.0.0.1:8123")
	# --- brief item c: a Windows restart detaches a COPY; both pids must die ---
	_check("h35 stop: marker pid == current pid -> one kill",
		WorldClient.server_stop_pids(42, {"pid": 42}) == [42])
	_check("h35 stop: restart changed the pid -> current first, then marker",
		WorldClient.server_stop_pids(42, {"pid": 43}) == [42, 43])
	_check("h35 stop: current pid gone, marker alive -> kill the marker",
		WorldClient.server_stop_pids(-1, {"pid": 43}) == [43])
	_check("h35 stop: no marker -> current pid only",
		WorldClient.server_stop_pids(42, {}) == [42])
	# --- brief item d: the share section never acts on somebody else's server ---
	_check("h35 share: own bundled server -> may act",
		WorldClient.lan_share_gate(true, true) == "")
	_check("h35 share: CONNECTed to another machine -> says why",
		WorldClient.lan_share_gate(true, false).find("ANOTHER SERVER") >= 0)
	_check("h35 share: no bundled server -> says why",
		WorldClient.lan_share_gate(false, false).find("BUNDLED") >= 0)
	# item d wiring: host/ownership of a base_url is pure, so it is testable
	_check("h35 share: url_host strips scheme and port",
		WorldClient.url_host("http://127.0.0.1:8099/api/world") == "127.0.0.1"
		and WorldClient.url_host("https://192.168.77.9:8123") == "192.168.77.9")
	_check("h35 share: url_is_own - loopback is ours",
		WorldClient.url_is_own("http://127.0.0.1:8099", []))
	_check("h35 share: url_is_own - another machine's address is not ours",
		not WorldClient.url_is_own("http://10.44.0.50:8099", ["10.44.0.20"]))
	_check("h35 share: url_is_own - our own LAN address is ours",
		WorldClient.url_is_own("https://192.168.77.9:8123", ["192.168.77.9"]))
	# --- steered item f: the server's default-route address wins; local
	# ranking is only the fallback (libvirt virbr0 / docker / WSL are noise) ---
	_check("h35 lan: server address beats the local list (10.1.2.3 over 192.168.122.1)",
		WorldClient.chosen_lan_ip("10.1.2.3", ["192.168.122.1", "10.1.2.3"]) == "10.1.2.3")
	_check("h35 lan: server silent -> fall back to local ranking",
		WorldClient.chosen_lan_ip("", ["172.19.80.1", "192.168.77.9"]) == "192.168.77.9")
	_check("h35 lan: server garbage -> fall back",
		WorldClient.chosen_lan_ip("not an ip", ["10.44.0.5"]) == "10.44.0.5")
	_check("h35 lan: Hyper-V 172.19.80.1 loses to the real LAN 192.168.77.9",
		WorldClient.pick_lan_ip(["172.19.80.1", "192.168.77.9"]) == "192.168.77.9")
	_check("h35 lan: full adapter list ranks 192.168 over 10.x, link-local, loopback, IPv6",
		WorldClient.pick_lan_ip(["fe80::1", "127.0.0.1", "169.254.7.7", "172.19.80.1",
			"10.4.5.6", "192.168.1.23"]) == "192.168.1.23")
	_check("h35 lan: 10.x beats Hyper-V when no 192.168 exists",
		WorldClient.pick_lan_ip(["172.19.80.1", "10.44.0.5"]) == "10.44.0.5")
	_check("h35 lan: docker/WSL-only machine advertises nothing (the server address is the answer)",
		WorldClient.pick_lan_ip(["172.20.1.2"]).is_empty())
	_check("h35 lan: libvirt virbr0 192.168.122.1 is never advertised",
		WorldClient.pick_lan_ip(["192.168.122.1"]).is_empty())
	_check("h35 lan: nothing private -> empty",
		WorldClient.pick_lan_ip(["127.0.0.1", "::1", "169.254.1.1"]).is_empty())
	_check("h35 lan: empty list -> empty", WorldClient.pick_lan_ip([]).is_empty())
	_check("h35 lan: public 172.32.x is not a private range",
		WorldClient.lan_ip_rank("172.32.0.1") == 9)
	_check("h35 lan: libvirt virbr0 ranks 9", WorldClient.lan_ip_rank("192.168.122.1") == 9)


func _test_servers_page() -> void:
	# H36 item 1: recent-server list rules (pure helpers - no user:// I/O).
	var a := WorldClient.recent_add([], "https://10.44.0.5:8099")
	_check("h36 recents: first add is [url]", a.size() == 1 and a[0] == "https://10.44.0.5:8099")
	var b := WorldClient.recent_add(a, "https://10.44.0.6:8099")
	_check("h36 recents: newest first",
		b.size() == 2 and b[0] == "https://10.44.0.6:8099" and b[1] == "https://10.44.0.5:8099")
	var c := WorldClient.recent_add(b, "https://10.44.0.5:8099/")
	_check("h36 recents: re-add normalizes, moves to front, no dup",
		c.size() == 2 and c[0] == "https://10.44.0.5:8099" and c[1] == "https://10.44.0.6:8099")
	var d: Array = []
	for i in range(7):
		d = WorldClient.recent_add(d, "https://10.44.0.%d:8099" % (20 + i))
	_check("h36 recents: capped at 5, newest kept",
		d.size() == 5 and d[0] == "https://10.44.0.26:8099" and d[4] == "https://10.44.0.22:8099")
	_check("h36 recents: blank url ignored", WorldClient.recent_add(d, "   ").size() == d.size())
	var e := WorldClient.recent_remove(d, "https://10.44.0.26:8099")
	_check("h36 recents: forget removes exactly one",
		e.size() == 4 and not e.has("https://10.44.0.26:8099"))
	_check("h36 recents: forget unknown url is a no-op",
		WorldClient.recent_remove(e, "https://192.0.2.99:8099").size() == e.size())
	sections += 1


func _test_servers_clicks() -> void:
	# H36 item 3: SERVERS rows must answer clicks where they are drawn, and a
	# failed switch must land back on the page with the reason. Same harness
	# as _test_peer_clicks: real SubViewport, real menu, real _draw, synthetic
	# clicks. _phits rects are already menu-space (the canvas offset is baked
	# in), so the click position IS the hit center. settings.cfg is saved and
	# restored like the H34 section so suite state is kept.
	var h36_dir := DirAccess.open("user://")
	var h36_had := h36_dir != null and h36_dir.file_exists("settings.cfg")
	var h36_backup := ""
	if h36_had:
		h36_backup = FileAccess.get_file_as_string("user://settings.cfg")
		h36_dir.remove("settings.cfg")
	var vs := Vector2(1280, 800)
	var sv := SubViewport.new()
	sv.size = vs
	root.add_child(sv)
	await process_frame
	var menu := GameMenu.new()
	menu.position = Vector2.ZERO
	menu.size = vs
	sv.add_child(menu)
	if menu._canvas == null:
		menu._ready()
	menu.open("servers")
	await process_frame
	await process_frame
	_check("h36 srv: PAGES has the servers entry", ["servers", "SERVERS"] in GameMenu.PAGES)
	var local_hit = null
	for hv in menu._phits:
		var h: Dictionary = hv
		if str(h["kind"]) == "srv" and str(h["id"]).begins_with("local|"):
			local_hit = h
	_check("h36 srv: THIS PC row is drawn with no world loaded (model null)", local_hit != null)
	if local_hit != null:
		_push_click(sv, (local_hit["rect"] as Rect2).get_center())
		await process_frame
	_check("h36 srv: clicking a row with no client is a safe no-op", menu.visible and menu.page == "servers")
	WorldClient.remember_server("https://10.44.0.77:8099")
	WorldClient.remember_server("https://10.44.0.78:8099")
	menu.open("servers")
	await process_frame
	var fx = null
	for hv in menu._phits:
		var h: Dictionary = hv
		if str(h["kind"]) == "srvforget" and str(h["id"]) == "https://10.44.0.78:8099":
			fx = h
	_check("h36 srv: recent rows are drawn from settings.cfg", WorldClient.recent_servers().size() == 2)
	if fx != null:
		_push_click(sv, (fx["rect"] as Rect2).get_center())
		await process_frame
	_check("h36 srv: clicking x forgets exactly that server",
		WorldClient.recent_servers() == ["https://10.44.0.77:8099"])
	menu.page = "crew"
	menu._on_client_status("need_connect", "CONNECTION REFUSED")
	_check("h36 srv: a failed switch returns to SERVERS with the reason",
		menu.page == "servers" and menu._srv_msg == "CONNECTION REFUSED")
	menu.open("servers")
	menu._on_client_status("live", "https://10.44.0.20:8099")
	_check("h36 srv: going live closes the menu so the world is visible", not menu.visible)
	if h36_had:
		var h36_wf := FileAccess.open("user://settings.cfg", FileAccess.WRITE)
		h36_wf.store_string(h36_backup)
	else:
		var h36_d := DirAccess.open("user://")
		if h36_d != null and h36_d.file_exists("settings.cfg"):
			h36_d.remove("settings.cfg")
	sections += 1


func _test_settings_ui_9dec() -> void:
	# Ports and long periods are typed, not slid; small ranges keep their slider.
	_check("use_slider: port is a number box", not SettingsForm.use_slider({"key": "peers.port", "type": "int", "min": 1024, "max": 65535}))
	_check("use_slider: 600..604800 s step 600 is a number box", not SettingsForm.use_slider({"key": "sweep_every", "type": "int", "min": 600, "max": 604800, "step": 600}))
	_check("use_slider: pace / ui scale keep sliders", SettingsForm.use_slider({"key": "pace", "type": "float", "min": 0.2, "max": 3.0, "step": 0.1})
		and SettingsForm.use_slider({"key": "display.ui_scale", "type": "float", "min": 0.75, "max": 1.5, "step": 0.05}))
	# Bigger default text, backing off on narrow windows; a larger user choice always wins.
	_check("ui scale: 1.0 is boosted on a wide window", is_equal_approx(DisplayPrefs.effective_ui_scale(1.0, 1920.0), 1.15))
	_check("ui scale: boost backs off to keep 1000 logical px", is_equal_approx(DisplayPrefs.effective_ui_scale(1.0, 1100.0), 1.1))
	_check("ui scale: no boost below 1000 px wide", is_equal_approx(DisplayPrefs.effective_ui_scale(1.0, 900.0), 1.0))
	_check("ui scale: user 1.5 always wins", is_equal_approx(DisplayPrefs.effective_ui_scale(1.5, 900.0), 1.5))
	var ui_f: Dictionary = (DisplayPrefs.section()["fields"] as Array)[0]
	_check("ui scale applies on release", str(ui_f["key"]) == "display.ui_scale" and bool(ui_f.get("on_release", false)))


func _test_h42_rerule() -> void:
	# H42 item 2: the rerule request builder and the card's failed-ruling gate.
	var rr := WorldModel.rerule_request("https://h", "prop-0007")
	_check("rerule: POST url", rr["ok"] and rr["url"] == "https://h/api/proposals/prop-0007/rerule" and rr["method"] == "POST")
	_check("rerule: empty id refused", not WorldModel.rerule_request("h", " ")["ok"])
	var fail_backend := {"status": "awaiting_you", "referee": {"valid": false, "fail": "backend", "verdict": "ask"}}
	_check("ruling_failed: retryable fails (backend/auth/malformed)", ProposalCard.ruling_failed(fail_backend)
		and ProposalCard.ruling_failed({"status": "awaiting_you", "referee": {"valid": false, "fail": "auth"}})
		and ProposalCard.ruling_failed({"status": "awaiting_you", "referee": {"valid": false, "fail": "malformed"}}))
	_check("ruling_failed: valid ruling never", not ProposalCard.ruling_failed({"status": "awaiting_you", "referee": {"valid": true, "verdict": "approve"}}))
	_check("ruling_failed: disabled brain is not retryable from the card", not ProposalCard.ruling_failed({"status": "awaiting_you", "referee": {"valid": false, "fail": "disabled"}}))
	_check("ruling_failed: only awaiting_you", not ProposalCard.ruling_failed({"status": "done", "referee": {"valid": false, "fail": "backend"}}))
	_check("ruling_failed: pre-H42 failure (text, no fail key)", ProposalCard.ruling_failed({"status": "awaiting_you", "referee": {"valid": false, "what_it_does": "The Referee couldn't produce a ruling (unreachable: timed out)."}}))
	_check("ruling_failed: a normal ask is not a failure", not ProposalCard.ruling_failed({"status": "awaiting_you", "referee": {"valid": false, "what_it_does": "Reads /etc/group."}}))
	_check("ruling_failed: missing referee is not a failure", not ProposalCard.ruling_failed({"status": "awaiting_you"}))
	sections += 1


func _test_h42_pointer_spread() -> void:
	# H42 item 4: the edge-pointer stacking helper (pure).
	_check("spread: empty", BlueprintMap.spread_along_edge([], 64.0, 0.0, 600.0).is_empty())
	var sp: Array = BlueprintMap.spread_along_edge([100.0, 102.0, 104.0], 64.0, 0.0, 600.0)
	_check("spread: stacked points get gaps", sp[0] == 100.0 and sp[1] == 164.0 and sp[2] == 228.0)
	var sp2: Array = BlueprintMap.spread_along_edge([560.0, 570.0, 580.0], 64.0, 0.0, 600.0)
	# forward: 560, 624, 688 -> overflow 88 -> pulled back to 472, 536, 600
	_check("spread: overflow pulls back inside", sp2[0] == 472.0 and sp2[1] == 536.0 and sp2[2] == 600.0)
	var sp3: Array = BlueprintMap.spread_along_edge([300.0, 100.0, 120.0], 64.0, 0.0, 600.0)
	# sorted 100, 120, 300 -> 100, 164, 300; input order kept (300 stays at index 0)
	_check("spread: input order kept", sp3[0] == 300.0 and sp3[1] == 100.0 and sp3[2] == 164.0)
	var sp4: Array = BlueprintMap.spread_along_edge([50.0, 55.0, 400.0, 405.0], 64.0, 0.0, 900.0)
	var s4: Array = sp4.duplicate()
	s4.sort()
	_check("spread: min gap holds", float(s4[1]) - float(s4[0]) >= 64.0 - 0.001 and float(s4[3]) - float(s4[2]) >= 64.0 - 0.001)
	sections += 1


func _test_h42_legend_fold() -> void:
	# H42 item 5: legend fold state - pure helpers (never touch user://).
	_check("legend fold: default is unfolded", not WorldClient.legend_fold_get({}))
	_check("legend fold: reads a stored true", WorldClient.legend_fold_get({"legend_folded": true}))
	var s: Dictionary = WorldClient.legend_fold_set({}, true)
	_check("legend fold: set stores the flag", WorldClient.legend_fold_get(s))
	var s2: Dictionary = WorldClient.legend_fold_set(s, false)
	_check("legend fold: folds back out", not WorldClient.legend_fold_get(s2))
	_check("legend fold: set leaves the input alone", WorldClient.legend_fold_get(s))
	sections += 1


class SpyClient extends WorldClient:
	# H36: records which client method each SERVERS row action calls, with no
	# network and no server process. Overrides mirror WorldClient signatures.
	var calls: Array = []

	func connect_to(url: String, trust: bool) -> void:
		calls.append(["connect_to", url, trust])

	func start_local_server(port: int = WorldClient.LOCAL_PORT, lan_bind_override: String = "") -> void:
		calls.append(["start_local_server", port])

	func stop_local_server() -> void:
		calls.append(["stop_local_server"])

	func set_lan_share(on: bool) -> String:
		calls.append(["set_lan_share", on])
		return ""

	func fetch_settings(cb: Callable = Callable()) -> void:
		pass


func _test_servers_model() -> void:
	# H36 brief test #1: the page lists rows from a live-like model (local +
	# 1 paired + 1 seen peer + 2 recent); clicking each row's action through
	# the real input path calls the right client method; switching does not
	# touch lan_share; tokens stay per server.
	var h36m_had := false
	var h36m_backup := ""
	var h36m_d := DirAccess.open("user://")
	if h36m_d != null and h36m_d.file_exists("settings.cfg"):
		h36m_had = true
		h36m_backup = FileAccess.get_file_as_string("user://settings.cfg")
		h36m_d.remove("user://settings.cfg")
	WorldClient.remember_server("https://10.44.0.77:8099")
	WorldClient.remember_server("https://10.44.0.78:8099")
	var snap := {"version": 1, "districts": [], "peers": [
		{"id": "p_seen", "name": "bravo", "addr": "10.44.0.21", "state": "seen", "code": null},
		{"id": "p_paired", "name": "charlie", "addr": "10.44.0.22", "state": "paired", "code": null}]}
	var m := WorldModel.from_dict(snap)
	var vs := Vector2(1280, 800)
	var sv := SubViewport.new()
	sv.size = vs
	root.add_child(sv)
	var menu := GameMenu.new()
	menu.position = Vector2.ZERO
	menu.size = vs
	sv.add_child(menu)
	if menu._canvas == null:
		menu._ready()
	menu.model = m
	var spy := SpyClient.new()
	menu.client = spy
	menu.open("servers")
	await process_frame
	await process_frame
	var has_local := false
	var has_paired := false
	var has_seen := false
	var n_recent := 0
	for hv in menu._phits:
		var h: Dictionary = hv
		if str(h["kind"]) != "srv":
			continue
		var rid := str(h["id"])
		if rid.begins_with("local|"):
			has_local = true
		elif rid == "net|https://10.44.0.22:8099":
			has_paired = true
		elif rid == "net|https://10.44.0.21:8099":
			has_seen = true
		elif rid.begins_with("recent|"):
			n_recent += 1
	_check("h36 model: local row drawn", has_local)
	_check("h36 model: paired peer row drawn from the model", has_paired)
	_check("h36 model: seen peer row drawn from the model", has_seen)
	_check("h36 model: recent rows drawn", n_recent == 2)

	# THIS PC row with nothing running -> start_local_server.
	var local_hit = null
	for hv in menu._phits:
		var h: Dictionary = hv
		if str(h["kind"]) == "srv" and str(h["id"]).begins_with("local|"):
			local_hit = h
	if local_hit != null:
		_push_click(sv, (local_hit["rect"] as Rect2).get_center())
		_check("h36 model: THIS PC row starts the local server",
			spy.calls.any(func(c: Array) -> bool: return c[0] == "start_local_server"))
		# Running now -> the same row reuses it (connect_to, no second server).
		spy.calls.clear()
		spy.server_pid = 123
		_push_click(sv, (local_hit["rect"] as Rect2).get_center())
		var reused := false
		for c in spy.calls:
			var ca: Array = c
			if ca[0] == "connect_to" and ca[1] == "https://127.0.0.1:8099":
				reused = true
		_check("h36 model: THIS PC row reuses a running server", reused)
	else:
		_check("h36 model: THIS PC row starts the local server", false)
		_check("h36 model: THIS PC row reuses a running server", false)

	# On this PC -> the STOP SERVER row appears and stops it.
	spy.base_url = WorldClient.DEFAULT_SERVER
	spy.server_pid = -1
	menu._canvas.queue_redraw()
	await process_frame
	await process_frame
	var stop_hit = null
	for hv in menu._phits:
		var h: Dictionary = hv
		if str(h["kind"]) == "srv" and str(h["id"]) == "stop|":
			stop_hit = h
	if stop_hit != null:
		_push_click(sv, (stop_hit["rect"] as Rect2).get_center())
		_check("h36 model: STOP SERVER row stops the local server",
			spy.calls.any(func(c: Array) -> bool: return c[0] == "stop_local_server"))
	else:
		_check("h36 model: STOP SERVER row stops the local server", false)

	# Peer + recent rows go through connect_to with the row's own url.
	spy.calls.clear()
	var paired_hit = null
	var rec_hit = null
	for hv in menu._phits:
		var h: Dictionary = hv
		if str(h["kind"]) != "srv":
			continue
		if str(h["id"]) == "net|https://10.44.0.22:8099":
			paired_hit = h
		elif str(h["id"]) == "recent|https://10.44.0.78:8099":
			rec_hit = h
	if paired_hit != null:
		_push_click(sv, (paired_hit["rect"] as Rect2).get_center())
	if rec_hit != null:
		_push_click(sv, (rec_hit["rect"] as Rect2).get_center())
	var hit_paired := false
	var hit_recent := false
	for c in spy.calls:
		var ca: Array = c
		if ca[0] == "connect_to" and ca[1] == "https://10.44.0.22:8099":
			hit_paired = true
		elif ca[0] == "connect_to" and ca[1] == "https://10.44.0.78:8099":
			hit_recent = true
	_check("h36 model: paired peer row click calls connect_to on that url", hit_paired)
	_check("h36 model: recent row click calls connect_to on that url", hit_recent)

	# Switching servers never touches lan_share.
	var touched_share := false
	for c in spy.calls:
		var ca: Array = c
		if ca[0] == "set_lan_share":
			touched_share = true
	_check("h36 model: switching never touches lan_share", not touched_share)

	# Tokens stay per server: store one for each, read back separately.
	WorldClient.store_token("https://10.44.0.77:8099", "tok-a")
	WorldClient.store_token("https://10.44.0.78:8099", "tok-b")
	_check("h36 model: tokens stay per server",
		spy.token_for("https://10.44.0.77:8099") == "tok-a"
		and spy.token_for("https://10.44.0.78:8099") == "tok-b"
		and spy.token_for("https://10.44.0.22:8099") == "")

	menu.queue_free()
	sv.queue_free()
	if h36m_had:
		var h36m_wf := FileAccess.open("user://settings.cfg", FileAccess.WRITE)
		if h36m_wf != null:
			h36m_wf.store_string(h36m_backup)
	else:
		var h36m_d2 := DirAccess.open("user://")
		if h36m_d2 != null and h36m_d2.file_exists("settings.cfg"):
			h36m_d2.remove("settings.cfg")
	sections += 1

func _test_h39_deltas() -> void:
	# H39 item 3: apply_delta() must land the model on exactly what a full
	# reparse of the edited snapshot gives - over a series of deltas - and
	# reject unusable deltas without touching the model.
	sections += 1
	var text := _fixture_text()
	var m1: WorldModel = WorldModel.parse_text(text)
	_check("h39: fixture parses", m1 != null)
	if m1 == null:
		return
	var seq0 := m1.seq()
	var dist_id := String(m1.districts.keys()[0])
	var old_dist: Dictionary = m1.districts[dist_id]
	var chest_id := String(m1.chests.keys()[0]) if not m1.chests.is_empty() else ""
	_check("h39: world_delta_url", WorldModel.world_delta_url("http://h:1", 7) == "http://h:1/api/world?since=7")

	# One edited district: state flip + first building to "threat".
	var new_dist: Dictionary = old_dist.duplicate(true)
	new_dist["state"] = "threat"
	var bl: Array = (new_dist.get("buildings", []) as Array).duplicate(true)
	var bid := ""
	var old_state := ""
	if not bl.is_empty():
		var b0: Dictionary = bl[0]
		bid = String(b0.get("id", ""))
		old_state = String(b0.get("state", ""))
		b0["state"] = "threat"
		bl[0] = b0
		new_dist["buildings"] = bl
	var new_agent := {"id": "h39-agent", "name": "H39", "persona": "", "role": "", "x": 1.0, "y": 2.0}

	# The same edits applied to a fresh parse = what a full fetch would give.
	var want: Dictionary = JSON.parse_string(text)
	var wl: Array = want["districts"]
	wl[0] = new_dist
	if chest_id != "":
		var keep: Array = []
		for c in (want["chests"] as Array):
			if String((c as Dictionary).get("id", "")) != chest_id:
				keep.append(c)
		want["chests"] = keep
	(want["agents"] as Array).append(new_agent)
	want["stats"] = {"facts": 99}
	want["seq"] = seq0 + 1

	# Delta 1: district changed, chest removed, agent added, stats replaced.
	var delta1 := {
		"full": false, "base": seq0, "seq": seq0 + 1,
		"changed": {"districts": {dist_id: new_dist}, "agents": {"h39-agent": new_agent}},
		"removed": {"chests": [chest_id] if chest_id != "" else []},
		"set": {"stats": {"facts": 99}},
	}
	_check("h39: delta1 accepted", m1.apply_delta(delta1))
	var m2: WorldModel = WorldModel.from_dict(want.duplicate(true))
	_check("h39: delta1 == full reparse (snap)", m1.snap == m2.snap)
	_check("h39: delta1 == full reparse (indexes)",
		m1.buildings == m2.buildings and m1.agents == m2.agents
		and m1.chests == m2.chests and m1.districts == m2.districts)
	_check("h39: delta1 seq moved", m1.seq() == seq0 + 1)
	if bid != "" and old_state != "threat":
		_check("h39: delta1 diff shape",
			(m1.last_delta_diff.get("changed_buildings", []) as Array).has(bid)
			and (m1.last_delta_diff.get("new_agents", []) as Array).has("h39-agent")
			and not (m1.last_delta_diff.get("new_districts", []) as Array).has(dist_id))

	# Delta 2: move the agent - the diff shape flips new -> moved.
	var ag2 := {"id": "h39-agent", "name": "H39", "persona": "", "role": "", "x": 5.0, "y": 6.0}
	var delta2 := {"full": false, "base": seq0 + 1, "seq": seq0 + 2,
		"changed": {"agents": {"h39-agent": ag2}}}
	var wa: Array = want["agents"]
	wa[wa.size() - 1] = ag2
	want["seq"] = seq0 + 2
	_check("h39: delta2 accepted", m1.apply_delta(delta2))
	var m3: WorldModel = WorldModel.from_dict(want.duplicate(true))
	_check("h39: delta2 == full reparse (snap)", m1.snap == m3.snap)
	_check("h39: delta2 moved_agents",
		(m1.last_delta_diff.get("moved_agents", []) as Array) == ["h39-agent"]
		and not (m1.last_delta_diff.get("new_agents", []) as Array).has("h39-agent"))

	# Unusable deltas are rejected without touching the model.
	var snap_before := m1.snap.duplicate(true)
	var seq_now := m1.seq()
	_check("h39: full snapshot rejected", not m1.apply_delta({"full": true, "seq": seq_now + 1}))
	_check("h39: empty rejected", not m1.apply_delta({}))
	_check("h39: stale seq rejected", not m1.apply_delta({"full": false, "seq": seq_now - 1,
		"changed": {}, "removed": {}, "set": {}}))
	_check("h39: malformed section rejected", not m1.apply_delta({"full": false, "seq": seq_now + 1, "changed": 5}))
	_check("h39: model untouched by rejects", m1.snap == snap_before)


func _test_h41_f3_overlay() -> void:
	# H41 item 1: the F3 overlay line list is a pure function of a stats dict.
	var s := {
		"fps": 60.0, "frame_avg_ms": 8.0, "frame_worst_ms": 16.0,
		"map_ms": 1.5, "top_ms": 0.5, "static_per_s": 0.0, "world_per_s": 1.0,
		"world_kind": "delta", "world_bytes": 2048, "render_scale": 0.75,
		"fps_cap": 60,
	}
	var lines: Array = BlueprintMap.debug_lines(s)
	_check("h41 f3: 10 lines", lines.size() == 10)
	var empties := 0
	for l in lines:
		if str(l) == "":
			empties += 1
	_check("h41 f3: no empty lines", empties == 0)
	_check("h41 f3: fps line", str(lines[1]) == "fps  60")
	_check("h41 f3: frame avg+worst", str(lines[2]) == "frame  avg 8.0 ms  worst 16.0 ms (2s)")
	_check("h41 f3: map ms", str(lines[3]) == "map  1.50 ms")
	_check("h41 f3: top ms", str(lines[4]) == "top  0.50 ms")
	_check("h41 f3: static rate", str(lines[5]) == "static re-render  0 /s")
	_check("h41 f3: world rate", str(lines[6]) == "world update  1 /s")
	_check("h41 f3: last world delta 2.0 KB", str(lines[7]) == "last world  delta  2.0 KB")
	_check("h41 f3: render scale", str(lines[8]) == "render scale  75%")
	_check("h41 f3: fps cap", str(lines[9]) == "fps cap  60")
	# an empty dict must not crash: "none" update, "unlimited" cap
	var d: Array = BlueprintMap.debug_lines({})
	_check("h41 f3: empty stats -> 10 lines", d.size() == 10)
	_check("h41 f3: empty stats -> none", str(d[7]) == "last world  none  0 B")
	_check("h41 f3: empty stats -> unlimited cap", str(d[9]) == "fps cap  unlimited")
	# byte formatting
	_check("h41 f3: fmt_kb bytes", BlueprintMap.fmt_kb(512) == "512 B")
	_check("h41 f3: fmt_kb kb", BlueprintMap.fmt_kb(2048) == "2.0 KB")
	_check("h41 f3: fmt_kb mb", BlueprintMap.fmt_kb(5 * 1024 * 1024) == "5.0 MB")
	sections += 1


func _test_h41_offline_ally() -> void:
	# H41 item 2: an offline-but-paired ally must read as offline on map+panel.
	var m: WorldModel = WorldModel.from_dict({
		"version": 1,
		"districts": [{"id": "ally:p1:net", "ally": "p1", "label": "P1 NET", "state": "mapped"}],
		"links": [{"id": "ally:p1", "kind": "ally", "state": "active", "from": "self:network", "to": "ally:p1:net", "points": []}],
		"hosts": [{"id": "ally:p1", "kind": "ally", "state": "offline", "label": "P1"}],
		"peers": [{"id": "p1", "name": "P1", "state": "paired"}],
	})
	_check("h41 ally: model parses", m != null)
	_check("h41 ally: host offline -> ally_offline", m.ally_offline("p1"))
	_check("h41 ally: is_ally_district", WorldModel.is_ally_district(m.districts["ally:p1:net"]))
	_check("h41 ally: district_ally", WorldModel.district_ally(m.districts["ally:p1:net"]) == "p1")
	# peer lost -> offline even with no host entry
	var m2: WorldModel = WorldModel.from_dict({
		"version": 1,
		"districts": [],
		"hosts": [],
		"peers": [{"id": "p2", "name": "P2", "state": "lost"}],
	})
	_check("h41 ally: peer lost -> offline", m2.ally_offline("p2"))
	# online host -> not offline
	var m3: WorldModel = WorldModel.from_dict({
		"version": 1,
		"districts": [],
		"hosts": [{"id": "ally:p3", "kind": "ally", "state": "mapped"}],
		"peers": [{"id": "p3", "name": "P3", "state": "paired"}],
	})
	_check("h41 ally: online host -> not offline", not m3.ally_offline("p3"))
	# link -> ally id extraction (drives the no-pulse-when-offline guard)
	_check("h41 ally: link_ally_id ally link", BlueprintMap.link_ally_id({"id": "ally:p1"}) == "p1")
	_check("h41 ally: link_ally_id conduit", BlueprintMap.link_ally_id({"id": "l:x", "kind": "conduit"}) == "")
	# H41 item 2b: ghost style helper - desaturated + translucent husk look
	var spread := func(c: Color) -> float:
		return maxf(c.r, maxf(c.g, c.b)) - minf(c.r, minf(c.g, c.b))
	var gc := Glyphs.ghost_col(Palette.RED)
	_check("h41 ally: ghost_col alpha 0.35", absf(gc.a - 0.35) < 0.001)
	_check("h41 ally: ghost_col desaturated", spread.call(gc) < spread.call(Palette.RED) * 0.5)
	var gst := Glyphs.style("built", 1.0, true)
	_check("h41 ally: ghost style dash + no glow", gst["dash"] == true and gst["glow"] == false)
	_check("h41 ally: ghost style alpha", float(gst["col"].a) <= 0.36)
	var st0 := Glyphs.style("built", 1.0)
	_check("h41 ally: plain style unaffected", st0["dash"] == false and float(st0["col"].a) > 0.9)
	# link -> owning ally (ally link id, or target district's ally field)
	var md := {"ally:p1:net": {"id": "ally:p1:net", "ally": "p1"}}
	_check("h41 ally: owner via ally link", BlueprintMap.link_owner_ally({"id": "ally:p1"}, {}) == "p1")
	_check("h41 ally: owner via target district", BlueprintMap.link_owner_ally({"id": "l:1", "to": "ally:p1:net"}, md) == "p1")
	_check("h41 ally: owner none", BlueprintMap.link_owner_ally({"id": "l:2", "to": "x"}, md) == "")
	sections += 1


func _test_h41_overlaps() -> void:
	# H41 item 3: banner/label/tag collision - the pure rect helper the
	# placement code now uses for building labels and threat tags.
	var boxes := [Rect2(0, 0, 40, 20), Rect2(100, 0, 40, 20)]
	_check("h41 ovl: empty list never hits", not BlueprintMap.rects_hit([], Rect2(10, 10, 10, 10)))
	_check("h41 ovl: overlapping rect hits", BlueprintMap.rects_hit(boxes, Rect2(30, 10, 20, 20)))
	_check("h41 ovl: clear rect misses", not BlueprintMap.rects_hit(boxes, Rect2(50, 0, 20, 20)))
	_check("h41 ovl: pad widens the hit", BlueprintMap.rects_hit([Rect2(0, 0, 40, 20)], Rect2(43, 5, 5, 5), 6.0))
	_check("h41 ovl: no pad, same rect misses", not BlueprintMap.rects_hit([Rect2(0, 0, 40, 20)], Rect2(43, 5, 5, 5)))
	sections += 1


func _test_h41_drawer_scroll() -> void:
	# H41 item 4/4b: scroll maths now lives on BlueprintOverlay (shared with
	# the chest card and proposal card); the drawer drives it via scroll_handle.
	_check("h41 scroll: clamp negative to 0", BlueprintOverlay.scroll_clamp(-10.0, 100.0) == 0.0)
	_check("h41 scroll: clamp over max", BlueprintOverlay.scroll_clamp(150.0, 100.0) == 100.0)
	_check("h41 scroll: clamp mid", BlueprintOverlay.scroll_clamp(40.0, 100.0) == 40.0)
	_check("h41 scroll: clamp negative max", BlueprintOverlay.scroll_clamp(10.0, -5.0) == 0.0)
	var track := Rect2(0, 0, 4, 100.0)
	_check("h41 scroll: fits -> no thumb", BlueprintOverlay.scroll_thumb(track, 0.0, 0.0, 150.0, 200.0) == Rect2())
	var th := BlueprintOverlay.scroll_thumb(track, 0.0, 200.0, 400.0, 200.0)
	_check("h41 scroll: thumb height", absf(th.size.y - 50.0) < 0.01)
	_check("h41 scroll: thumb at top", absf(th.position.y) < 0.01)
	var th2 := BlueprintOverlay.scroll_thumb(track, 200.0, 200.0, 400.0, 200.0)
	_check("h41 scroll: thumb at bottom", absf(th2.position.y - 50.0) < 0.01)
	var th3 := BlueprintOverlay.scroll_thumb(track, 100.0, 200.0, 400.0, 200.0)
	_check("h41 scroll: thumb mid", absf(th3.position.y - 25.0) < 0.01)
	# H41 item 4b: thumb-drag mapping (pure) - pointer y -> scroll offset.
	_check("h41 drag: top of track -> 0", absf(BlueprintOverlay.scroll_drag_to(track, 50.0, 200.0, 0.0)) < 0.01)
	_check("h41 drag: mid track -> mid", absf(BlueprintOverlay.scroll_drag_to(track, 50.0, 200.0, 25.0) - 100.0) < 0.01)
	_check("h41 drag: bottom -> max", absf(BlueprintOverlay.scroll_drag_to(track, 50.0, 200.0, 50.0) - 200.0) < 0.01)
	_check("h41 drag: clamped past ends", absf(BlueprintOverlay.scroll_drag_to(track, 50.0, 200.0, 999.0) - 200.0) < 0.01)
	_check("h41 drag: no travel -> 0", BlueprintOverlay.scroll_drag_to(track, 100.0, 200.0, 10.0) == 0.0)
	# H41 item 4c: visible-window helper (pure) - line indices inside a band.
	var w1: Array = BlueprintOverlay.scroll_window(10, 21.0, 0.0, 0.0, 0.0, 250.0)
	_check("h41 window: all lines visible", not w1.is_empty() and int(w1[0]) == 0 and int(w1[1]) == 9)
	var w1b: Array = BlueprintOverlay.scroll_window(10, 21.0, 0.0, 0.0, 0.0, 100.0)
	_check("h41 window: short band trims", not w1b.is_empty() and int(w1b[0]) == 0 and int(w1b[1]) == 3)
	var w2: Array = BlueprintOverlay.scroll_window(10, 21.0, 100.0, 0.0, 0.0, 100.0)
	_check("h41 window: scrolled window", not w2.is_empty() and int(w2[0]) == 4 and int(w2[1]) == 8)
	var w3: Array = BlueprintOverlay.scroll_window(10, 21.0, 500.0, 0.0, 0.0, 100.0)
	_check("h41 window: fully scrolled out", w3.is_empty())
	_check("h41 band: empty band shows everything", BlueprintOverlay.band_vis(Rect2(), 9999.0, 10.0))
	_check("h41 band: section inside band", BlueprintOverlay.band_vis(Rect2(0, 0, 10, 50), 40.0, 20.0))
	_check("h41 band: section outside band", not BlueprintOverlay.band_vis(Rect2(0, 0, 10, 50), 60.0, 20.0))
	# H41 item 4c: the shared component's setup clamps + reports max scroll.
	var ov := BlueprintOverlay.new()
	ov.scroll_setup(500.0, 200.0)
	_check("h41 comp: scroll_max", ov.scroll_max() == 300.0)
	ov.scroll = 999.0
	ov.scroll_setup(500.0, 200.0)
	_check("h41 comp: setup clamps scroll", ov.scroll == 300.0)
	ov.scroll_setup(100.0, 200.0)
	_check("h41 comp: fits -> no scroll", ov.scroll_max() == 0.0 and ov.scroll == 0.0)
	ov.free()
	sections += 1


func _test_h41_fits() -> void:
	# H41 item 3a: Rail._fit_static truncates with ".." and never exceeds w -
	# the shared helper behind every header/row fit in the panels.
	var g := Glyphs.new()
	_check("h41 fit: short string untouched", Rail._fit_static(g, "OK", 100.0, 12) == "OK")
	var f := Rail._fit_static(g, "A VERY LONG VALUE THAT MUST NOT OVERFLOW ITS NEIGHBOUR", 60.0, 12)
	_check("h41 fit: truncated with ..", f.ends_with(".."))
	_check("h41 fit: fits the width", g.text_w(f, 12) <= 60.5)
	_check("h41 fit: empty string safe", Rail._fit_static(g, "", 10.0, 12) == "")
	_check("h41 fit: zero width floors to one char", Rail._fit_static(g, "AB", 0.0, 12).length() <= 3)
	sections += 1


func _test_h41_zoom_scale() -> void:
	# H41 item 5: the log-spaced zoom scale maps both ways.
	_check("h41 zoom: u(ZOOM_MIN)=0", absf(BlueprintMap.zoom_to_u(BlueprintMap.ZOOM_MIN)) < 1e-6)
	_check("h41 zoom: u(ZOOM_MAX)=1", absf(BlueprintMap.zoom_to_u(BlueprintMap.ZOOM_MAX) - 1.0) < 1e-6)
	_check("h41 zoom: round trip", absf(BlueprintMap.u_to_zoom(BlueprintMap.zoom_to_u(0.9)) - 0.9) < 1e-6)
	_check("h41 zoom: clamped low", BlueprintMap.zoom_to_u(0.001) == 0.0)
	_check("h41 zoom: clamped high", BlueprintMap.zoom_to_u(99.0) == 1.0)
	_check("h41 zoom: monotonic", BlueprintMap.zoom_to_u(0.3) < BlueprintMap.zoom_to_u(1.2))
	# log spacing: the midpoint u is the geometric mean of the zoom range
	_check("h41 zoom: log spaced", absf(BlueprintMap.u_to_zoom(0.5) - sqrt(BlueprintMap.ZOOM_MIN * BlueprintMap.ZOOM_MAX)) < 1e-6)
	sections += 1


func _test_h41_link_glow() -> void:
	# H41 item 6: the breathing-glow helpers are pure + deterministic.
	_check("h41 glow: phase deterministic", BlueprintMap.link_phase("l:42") == BlueprintMap.link_phase("l:42"))
	_check("h41 glow: phase in range", BlueprintMap.link_phase("l:7") >= 0.0 and BlueprintMap.link_phase("l:7") < TAU)
	_check("h41 glow: phases differ", BlueprintMap.link_phase("l:1") != BlueprintMap.link_phase("l:2"))
	_check("h41 glow: breathe mid", absf(BlueprintMap.link_breathe(0.0, 0.0) - 0.5) < 1e-6)
	_check("h41 glow: breathe peak", absf(BlueprintMap.link_breathe(0.75, 0.0) - 1.0) < 1e-6)
	_check("h41 glow: breathe trough", absf(BlueprintMap.link_breathe(2.25, 0.0)) < 1e-6)
	var segp := PackedVector2Array()
	var segc := PackedColorArray()
	BlueprintMap.link_segments(PackedVector2Array([Vector2(0, 0), Vector2(10, 0), Vector2(10, 10)]), Color.WHITE, segp, segc)
	_check("glow segments: pairs", segp.size() == 4 and segp[1] == segp[2])
	_check("glow segments: one colour per segment", segc.size() * 2 == segp.size())
	_check("h41 glow: 3s period", absf(BlueprintMap.link_breathe(1.0, 0.3) - BlueprintMap.link_breathe(4.0, 0.3)) < 1e-6)
	sections += 1


func _test_h43_addr_card() -> void:
	# H43 item 3: address card helpers - generic extra keys, value/time
	# formatting, and the rail list ordering (newest sighting first).
	var rec := {
		"first_seen": 1000.0, "last_seen": 2000.0,
		"sources": {"sweep": 1000.0, "passive": 1500.0},
		"ports": {"22": {"open": true, "banner": "SSH-2.0-dropbear"}, "443": {"open": true}},
		"rdns": "router.lan", "mac": "b8:27:eb:11:22:33", "vendor": "Raspberry Pi",
		"mdns": {"name": "box.local"}, "znotes": ["a", "b"],
	}
	var ek := AddressCard.extra_keys(rec)
	_check("h43 card: extra keys found", ek == ["mdns", "znotes"])
	_check("h43 card: known keys excluded", not ek.has("ports") and not ek.has("vendor"))
	_check("h43 card: no extras -> empty", AddressCard.extra_keys({"ports": {}}) == [])
	_check("h43 card: fmt int", AddressCard.fmt_val(42) == "42")
	_check("h43 card: fmt float", AddressCard.fmt_val(2.5) == "2.5")
	_check("h43 card: fmt bool", AddressCard.fmt_val(true) == "yes" and AddressCard.fmt_val(false) == "no")
	_check("h43 card: fmt string", AddressCard.fmt_val("ssh") == "ssh")
	_check("h43 card: fmt dict", AddressCard.fmt_val({"a": 1}).begins_with("{"))
	_check("h43 card: fmt array", AddressCard.fmt_val([1, 2]).begins_with("["))
	_check("h43 card: fmt null", AddressCard.fmt_val(null) == "-")
	_check("h43 card: fmt time blank", AddressCard.fmt_t(0.0) == "" and AddressCard.fmt_t(null) == "")
	_check("h43 card: fmt time readable", AddressCard.fmt_t(1765000000.0).contains(":"))
	var l1 := WorldModel.addr_list_from({"10.44.0.7": {"last_seen": 5.0}, "10.44.0.1": {"last_seen": 9.0}})
	_check("h43 card: list newest first", l1.size() == 2 and str(l1[0]["ip"]) == "10.44.0.1" and str(l1[1]["ip"]) == "10.44.0.7")
	_check("h43 card: list missing time ok", WorldModel.addr_list_from({"1.1.1.1": {}}).size() == 1)
	_check("h43 card: list non-dict safe", WorldModel.addr_list_from("nope") == [] and WorldModel.addr_list_from(null) == [])
	var fx := WorldModel.addr_list_from({"dead01|10.9.0.7": {"ip": "10.9.0.7", "last_seen": 1.0}})
	_check("h43 card: foreign key shows real ip", fx.size() == 1 and fx[0]["ip"] == "10.9.0.7")
	_check("h43 card: foreign row keeps its key", fx[0]["key"] == "dead01|10.9.0.7")
	var card := AddressCard.new()
	card.show_address("10.44.0.7", rec)
	_check("h43 card: show sets fields", card.ip == "10.44.0.7" and card.rec == rec and card.visible)
	var cve_rec := {"cve": [{"product": "openssh", "version": "9.6p1", "port": "22",
			"package": "openssh-server", "via": "banner", "status": "version seen, not checked"},
			{"product": "busybox", "version": "", "port": "80",
			"package": "", "via": "http", "status": "version seen, not checked"}]}
	var cl := AddressCard.cve_lines(cve_rec)
	_check("h43 card: cve line mapped", cl.size() == 2 and cl[0] == "openssh 9.6p1 port 22 -> openssh-server  (version seen, not checked)")
	_check("h43 card: cve line unmapped", cl.size() == 2 and cl[1] == "busybox port 80  (version seen, not checked)")
	_check("h43 card: cve lines safe on empty", AddressCard.cve_lines({}) == [] and AddressCard.cve_lines({"cve": "nope"}) == [])
	_check("h43 card: cve is a known key", not AddressCard.extra_keys(cve_rec).has("cve"))
	sections += 1


func _test_h43_card_content() -> void:
	# H43 3c: the address card's context helpers - district lookup, buildings
	# and chests on the district, related addresses - all pure dict work.
	var hosts := {"h10-44-0-7": {"id": "h10-44-0-7", "addr": "10.44.0.7", "kind": "neighbor"},
			"self": {"id": "self", "addr": "10.44.0.1", "kind": "self"}}
	var districts := {
		"h10-44-0-7:neighbor": {"id": "h10-44-0-7:neighbor", "host": "h10-44-0-7", "kind": "neighbor"},
		"kernel:core": {"id": "kernel:core", "host": "self", "kind": "kernel"}}
	var buildings := {
		"h10-44-0-7:host": {"id": "h10-44-0-7:host", "_district": "h10-44-0-7:neighbor", "kind": "tower",
			"label": "nas", "detail": {"addr": "10.44.0.7", "seen via": "sweep"}},
		"h10-44-0-7:port:22": {"id": "h10-44-0-7:port:22", "_district": "h10-44-0-7:neighbor", "kind": "port",
			"label": "22", "detail": {"open": true}}}
	var chests := {"c9": {"id": "c9", "district": "h10-44-0-7:neighbor", "title": "open ssh",
		"severity": "high", "status": "new"}}
	_check("h43 3c: district for ip", WorldModel.addr_district(hosts, districts, "10.44.0.7") == "h10-44-0-7:neighbor")
	_check("h43 3c: district unknown ip", WorldModel.addr_district(hosts, districts, "10.44.0.99") == "")
	_check("h43 3c: district skips non-neighbour", WorldModel.addr_district(hosts, districts, "10.44.0.1") == "")
	# the live snapshot sends hosts as a LIST (H43 tests only used a dict; the card came up empty in the browser)
	var hlist: Array = []
	for hk in (hosts as Dictionary):
		hlist.append((hosts as Dictionary)[hk])
	_check("hosts list: district for ip", WorldModel.addr_district(hlist, districts, "10.44.0.7") == "h10-44-0-7:neighbor")
	_check("hosts list: district maps to ip", WorldModel.district_addr(districts, hlist, {}, "h10-44-0-7:neighbor") == "10.44.0.7")
	var hl := WorldModel.host_labels([{"id": "a", "addr": "10.44.0.5", "label": "Kestrel"}, {"id": "b", "addr": "10.44.0.6", "label": "10.44.0.6"}])
	_check("host labels: name kept, bare ip dropped", hl.get("10.44.0.5", "") == "Kestrel" and not hl.has("10.44.0.6"))
	var rows: Array = WorldModel.addr_buildings(buildings, "h10-44-0-7:neighbor")
	_check("h43 3c: building rows sorted", rows.size() == 2 and str(rows[0]["kind"]) == "port" and str(rows[1]["kind"]) == "tower")
	_check("h43 3c: building detail flattened", str(rows[1]["detail"]).contains("addr: 10.44.0.7"))
	_check("h43 3c: buildings empty on unknown district", WorldModel.addr_buildings(buildings, "nope").is_empty())
	var crows: Array = WorldModel.addr_chests(chests, "h10-44-0-7:neighbor")
	_check("h43 3c: chest row fields", crows.size() == 1 and str(crows[0]["title"]) == "open ssh" \
			and str(crows[0]["severity"]) == "high" and str(crows[0]["status"]) == "new" and str(crows[0]["id"]) == "c9")
	_check("h43 3c: chests empty on unknown district", WorldModel.addr_chests(chests, "nope").is_empty())
	var recs := {
		"10.44.0.7": {"vendor": "Raspberry Pi", "rdns": "nas-1.lan", "net_fp": "aa|bb"},
		"10.44.0.8": {"vendor": "Raspberry Pi", "rdns": "nas-2.lan"},
		"10.44.0.9": {"vendor": "Dell", "rdns": "printer.lan", "net_fp": "aa|bb"},
		"10.44.0.10": {"vendor": "Synology", "rdns": "backup.lan"}}
	var links := [{"id": "al:peer1:10.44.0.10"}]
	var rel: Array = WorldModel.addr_related(recs, "10.44.0.7", links)
	var relmap := {}
	for r in rel:
		relmap[str((r as Dictionary)["ip"])] = str((r as Dictionary)["why"])
	_check("h43 3c: related finds all three", rel.size() == 3)
	_check("h43 3c: related why vendor", relmap.get("10.44.0.8", "") == "same vendor")
	_check("h43 3c: related why network", relmap.get("10.44.0.9", "") == "same network")
	_check("h43 3c: related why ally", relmap.get("10.44.0.10", "") == "ally city sees it")
	_check("h43 3c: related excludes self", not relmap.has("10.44.0.7"))
	_check("h43 3c: name prefix boundary", WorldModel.name_prefix("nas-1.lan", "nas-2.lan") == "nas-" \
			and WorldModel.name_prefix("nas", "nano") == "" and WorldModel.name_prefix("router.lan", "router2.lan") == "router")
	var card := AddressCard.new()
	var mine_rec: Dictionary = recs["10.44.0.7"]
	card.show_address("10.44.0.7", mine_rec, {"chests": crows})
	_check("h43 3c: card stores ctx", card.visible and card.ctx.has("chests") and (card.ctx["chests"] as Array).size() == 1)
	card.show_address("10.44.0.8", {})
	_check("h43 3c: card two-arg call still works", card.visible and card.ctx.is_empty())
	sections += 1


func _test_h43_map_hit() -> void:
	# H43 3d: map hit -> ip. A neighbour host tower carries its ip in
	# detail.addr; a district resolves through its host record, tower as
	# fallback. Own-city hits and junk resolve to "".
	var districts := {
		"h10-44-0-7:neighbor": {"id": "h10-44-0-7:neighbor", "host": "h10-44-0-7", "kind": "neighbor"},
		"kernel:core": {"id": "kernel:core", "host": "self", "kind": "kernel"}}
	var hosts := {"h10-44-0-7": {"id": "h10-44-0-7", "addr": "10.44.0.7", "kind": "neighbor"},
			"self": {"id": "self", "addr": "", "kind": "self"}}
	var buildings := {
		"h10-44-0-7:host": {"id": "h10-44-0-7:host", "kind": "tower", "label": "nas",
			"detail": {"addr": "10.44.0.7", "seen via": "sweep"}},
		"h10-44-0-7:port:22": {"id": "h10-44-0-7:port:22", "kind": "port", "label": "ssh :22",
			"detail": {"banner": "-"}}}
	_check("h43 3d: tower hit maps to ip", WorldModel.hit_addr(buildings["h10-44-0-7:host"]) == "10.44.0.7")
	_check("h43 3d: port hit is not an address", WorldModel.hit_addr(buildings["h10-44-0-7:port:22"]) == "")
	_check("h43 3d: junk hit is not an address", WorldModel.hit_addr({}) == "" and WorldModel.hit_addr(null) == "")
	_check("h43 3d: district maps to ip", WorldModel.district_addr(districts, hosts, buildings, "h10-44-0-7:neighbor") == "10.44.0.7")
	_check("h43 3d: district tower fallback", WorldModel.district_addr(districts, {}, buildings, "h10-44-0-7:neighbor") == "10.44.0.7")
	_check("h43 3d: own district has no address", WorldModel.district_addr(districts, hosts, buildings, "kernel:core") == "")
	_check("h43 3d: unknown district", WorldModel.district_addr(districts, hosts, buildings, "nope") == "")
	sections += 1


func _test_h49_device_card() -> void:
	# H49 item 2: the address card shows the server's device guess. Real
	# snapshot shape - data["addresses"][ip] is a rec carrying a "device"
	# dict ({guess, confidence, clues}) straight out of addrs.identify().
	var rec := {
		"first_seen": 1000.0, "last_seen": 2000.0,
		"sources": {"sweep": 1000.0},
		"ports": {"9100": {"open": true}},
		"vendor": "Raspberry Pi Foundation",
		"device": {"guess": "printer", "confidence": "medium",
				"clues": ["port 9100 -> printer",
					"vendor Raspberry Pi Foundation -> single-board computer"]},
	}
	var dl := AddressCard.device_lines(rec)
	_check("h49 card: device head line", dl.size() == 3 and dl[0] == "printer, medium")
	_check("h49 card: device clue lines", dl.size() == 3 and str(dl[1]).contains("port 9100"))
	_check("h49 card: no lines without a guess",
			AddressCard.device_lines({"device": {"guess": "", "confidence": "", "clues": []}}) == [])
	_check("h49 card: no lines without a device",
			AddressCard.device_lines({}) == [] and AddressCard.device_lines({"device": "nope"}) == [])
	_check("h49 card: device is a known key", not AddressCard.extra_keys(rec).has("device"))
	# the card opens and lays out with a device-bearing rec (real shape)
	var card := AddressCard.new()
	card.show_address("192.0.2.7", rec, {"label": "printer"})
	_check("h49 card: opens with a device",
			card.visible and card.ip == "192.0.2.7" and (card.rec as Dictionary).has("device"))
	card.free()
	sections += 1


func _test_h47_art_family() -> void:
	# H47 item 2: district style picks the art family (the server grows the
	# tiers; the client picks the look per root).
	_check("h47: filesystem -> high-rise towers", BlueprintMap.art_family("filesystem", "hut") == "highrise")
	_check("h47: containers -> apartment complex", BlueprintMap.art_family("containers", "office") == "apartment")
	_check("h47: users start as houses", BlueprintMap.art_family("users", "hut") == "house")
	_check("h47: users grow into mansions", BlueprintMap.art_family("users", "office") == "mansion")
	_check("h47: services/network -> offices",
		BlueprintMap.art_family("services", "hut") == "office" and BlueprintMap.art_family("network", "house") == "office")
	_check("h47: neighbors/kernel -> city blocks",
		BlueprintMap.art_family("neighbor", "house") == "city" and BlueprintMap.art_family("kernel", "hut") == "city")
	sections += 1


func _test_h47_blocks() -> void:
	# H47 item 3: the block helpers mirror the server's ONE tier table
	# (layout.GROWTH_TIERS: hut cap 1, house cap 4, office cap 16,
	# skyscraper cap 64; at most 3 of a tier before the next rolls up).
	_check("h47: tier for 1..3 is hut", BlueprintMap.block_tier_for(1) == "hut" and BlueprintMap.block_tier_for(3) == "hut")
	_check("h47: tier for 4..12 is house", BlueprintMap.block_tier_for(4) == "house" and BlueprintMap.block_tier_for(12) == "house")
	_check("h47: tier for 13..48 is office", BlueprintMap.block_tier_for(13) == "office" and BlueprintMap.block_tier_for(48) == "office")
	_check("h47: tier for 49+ is skyscraper", BlueprintMap.block_tier_for(49) == "skyscraper" and BlueprintMap.block_tier_for(300) == "skyscraper")
	_check("h47: 12 members -> three 4-floor houses", BlueprintMap.block_structures(12) == [4, 4, 4])
	_check("h47: 300 members -> five 60-floor skyscrapers", BlueprintMap.block_structures(300) == [60, 60, 60, 60, 60])
	var sum_ok := true
	for n in [1, 5, 13, 49, 100, 300]:
		var s: Array = BlueprintMap.block_structures(n)
		var t := 0
		for v in s:
			t += int(v)
		if t != n:
			sum_ok = false
	_check("h47: structures always sum to n", sum_ok)
	_check("h47: hover label", BlueprintMap.block_label("office", "/etc", 23, 3) == "OFFICE  /etc  23 floors  (3 threats)")
	_check("h47: hover label without threats", BlueprintMap.block_label("hut", "root", 1, 0) == "HUT  root  1 floors")
	_check("h47: height grows with floors",
		BlueprintMap.tier_height("hut", 1) < BlueprintMap.tier_height("house", 4)
		and BlueprintMap.tier_height("house", 4) < BlueprintMap.tier_height("office", 16)
		and BlueprintMap.tier_height("office", 16) < BlueprintMap.tier_height("skyscraper", 64)
		and BlueprintMap.tier_height("skyscraper", 49) < BlueprintMap.tier_height("skyscraper", 64))
	var many: Array = []
	for i in 60:
		many.append({"id": "l%d" % i, "kind": "conduit"})
	var lanes: Dictionary = BlueprintMap.trunk_lanes(many)
	var one_lane := true
	for k in lanes:
		if absf(float(lanes[k])) > 0.001:
			one_lane = false
	_check("lines: 60 links of one kind share ONE lane (no 30-cell band)", one_lane and lanes.size() == 60)
	var two: Dictionary = BlueprintMap.trunk_lanes([{"id": "a", "kind": "ally"}, {"id": "b", "kind": "conduit"}, {"id": "c", "kind": "conduit"}])
	_check("lines: each kind gets its own lane", float(two["a"]) != float(two["b"]) and two["b"] == two["c"])
	var elsewhere: Dictionary = BlueprintMap.trunk_lanes([{"id": "z", "kind": "ally"}])
	_check("lines: a kind's lane is the same from every station (trunks merge)", elsewhere["z"] == two["a"])
	# two routes share the trunk (0,0)->(0,10) then turn opposite ways; offset,
	# the shared leg must stay one line (same points), not fan apart
	var ra: Array = BlueprintMap.offset_cells([Vector2(0, 0), Vector2(0, 10), Vector2(-6, 4)], -0.75)
	var rb: Array = BlueprintMap.offset_cells([Vector2(0, 0), Vector2(0, 10), Vector2(6, 16)], -0.75)
	_check("lines: a shared trunk stays one line through a sharp turn",
		(ra[0] as Vector2).is_equal_approx(rb[0]) and is_equal_approx((ra[1] as Vector2).x, (rb[1] as Vector2).x)
		and is_equal_approx((ra[1] as Vector2).x, (ra[0] as Vector2).x))
	var fwd: Array = BlueprintMap.offset_cells([Vector2(0, 0), Vector2(0, 10)], 0.75)
	var back: Array = BlueprintMap.offset_cells([Vector2(0, 10), Vector2(0, 0)], 0.75)
	_check("lines: a leg run either way sits on the same side", is_equal_approx((fwd[0] as Vector2).x, (back[0] as Vector2).x))
	_check("growth: a shack is smaller than a house is smaller than an office",
		BlueprintMap.block_footprint("hut") < BlueprintMap.block_footprint("house")
		and BlueprintMap.block_footprint("house") < BlueprintMap.block_footprint("office"))
	_check("growth: the smallest skyscraper towers over the biggest office",
		BlueprintMap.tier_height("skyscraper", 17) > BlueprintMap.tier_height("office", 16) * 1.3)
	_check("h47: the plate shrinks to the block bounds",
		BlueprintMap.blocks_bounds([{"x": 2.0, "y": 3.0, "w": 1, "h": 1}, {"x": 6.0, "y": 1.0, "w": 1, "h": 1}])
		== Rect2(2.0, 1.0, 5.0, 3.0))
	# H43 lesson: the REAL snapshot shape - GET /api/world sends hosts and
	# districts as LISTS; the block list rides inside each district.
	var snap := {
		"version": 1, "seq": 1, "now": 1.0,
		"hosts": [{"id": "self", "label": "this machine", "kind": "self"}],
		"districts": [
			{"id": "self:filesystem", "host": "self", "kind": "filesystem", "label": "FILESYSTEM",
			 "rect": {"x": -18, "y": -9, "w": 9, "h": 7}, "shape": "plate", "state": "mapped",
			 "buildings": [{"id": "self:fs:f1", "kind": "file", "label": "/etc/hosts", "x": -17.0, "y": -8.0,
				"w": 1, "h": 1, "z": 1, "state": "built", "chests": []}],
			 "blocks": [{"id": "blk:self:filesystem:srv:0", "district": "self:filesystem", "parent": "/srv",
				"tier": "office", "floors": 23, "members": ["self:fs:f1"], "x": -17.0, "y": -8.0, "w": 1, "h": 1}]},
		],
		"links": [], "agents": [], "chests": [],
	}
	var wm := WorldModel.from_dict(snap)
	_check("h47: snapshot parses with districts as a list", wm != null and wm.districts.has("self:filesystem"))
	var d: Dictionary = wm.districts["self:filesystem"]
	_check("h47: blocks ride the district in the real shape", WorldModel._arr(d, "blocks").size() == 1)
	sections += 1


## H47 item 4: every segment of a polyline is 0, 45 or 90 degrees.
func _octi_ok(pts: Array) -> bool:
	for i in range(pts.size() - 1):
		var a: Dictionary = pts[i]
		var b: Dictionary = pts[i + 1]
		var dx := absf(float(b["x"]) - float(a["x"]))
		var dy := absf(float(b["y"]) - float(a["y"]))
		if dx < 0.001 or dy < 0.001 or absf(dx - dy) < 0.001:
			continue
		return false
	return pts.size() >= 2


func _test_h47_transit() -> void:
	# H47 item 4: links draw with the REAL snapshot shape - these points are
	# verbatim what server layout.link_points() produced for a self-host
	# world (octilinear routes through the core and gateway hubs).
	var l_self_fs: Array = [{"x": 0.0, "y": -4.0}, {"x": 0.0, "y": -6.0}, {"x": -0.5, "y": -5.5}, {"x": -9.0, "y": -5.5}]
	var l_self_net: Array = [{"x": 0.0, "y": -4.0}, {"x": 0.0, "y": -6.0}, {"x": 2.0, "y": -8.0}, {"x": 2.0, "y": -9.0}]
	var l_nb: Array = [{"x": 8.0, "y": -13.0}, {"x": 10.0, "y": -13.0}, {"x": 11.0, "y": -14.0}, {"x": 21.0, "y": -14.0}]
	_check("h47: self-link points are octilinear (0/45/90)", _octi_ok(l_self_fs) and _octi_ok(l_self_net))
	_check("h47: neighbor-link points are octilinear (0/45/90)", _octi_ok(l_nb))
	_check("h47: self links share the core trunk (same station + hub)",
		l_self_fs[0] == l_self_net[0] and l_self_fs[1] == l_self_net[1])
	_check("h47: neighbor links hang off the gateway hub",
		l_nb[0] == {"x": 8.0, "y": -13.0} and l_nb[1] == {"x": 10.0, "y": -13.0})
	# the real snapshot link shape rides the model and parses into points
	var snap := {
		"version": 1, "seq": 1, "now": 1.0,
		"hosts": [{"id": "self", "label": "this machine", "kind": "self"}],
		"districts": [], "agents": [], "chests": [],
		"links": [
			{"id": "l:self:filesystem", "from": "self:kernel", "to": "self:filesystem", "kind": "conduit",
			 "state": "active", "points": l_self_fs},
			{"id": "l:h-192-0-2-5:neighbor", "from": "self:network", "to": "h-192-0-2-5:neighbor", "kind": "wire",
			 "state": "active", "points": l_nb},
		],
	}
	var wm := WorldModel.from_dict(snap)
	_check("h47: links ride the real snapshot (list of links)", wm != null and wm.link_list().size() == 2)
	var bm := BlueprintMap.new()
	var lp: Array = bm._link_pts(wm.link_list()[0] as Dictionary)
	_check("h47: _link_pts parses the real points", lp.size() == 4 and (lp[0] as Vector2) == Vector2(0.0, -4.0))
	bm.free()
	sections += 1


func _test_h47_draw() -> void:
	# H47 item 3 (H38 lesson): blocks must actually RENDER - a real
	# BlueprintMap with the real snapshot shape produces block hits at CITY
	# zoom, hides the individual buildings, and a focused block shows its
	# members; DETAIL zoom draws the buildings again.
	var snap := {
		"version": 1, "seq": 1, "now": 1000.0,
		"hosts": [{"id": "self", "label": "this machine", "kind": "self"}],
		"districts": [
			{"id": "self:kernel", "host": "self", "kind": "kernel", "label": "KERNEL", "sub": "",
			 "rect": {"x": -4, "y": -4, "w": 8, "h": 8}, "shape": "ring", "state": "mapped",
			 "buildings": [], "blocks": [], "chests": [], "unknowns": []},
			{"id": "self:filesystem", "host": "self", "kind": "filesystem", "label": "FILESYSTEM", "sub": "",
			 "rect": {"x": -18, "y": -9, "w": 9, "h": 7}, "shape": "plate", "state": "mapped",
			 "buildings": [
				 {"id": "self:fs:f1", "kind": "file", "label": "/etc/hosts", "x": -17.0, "y": -8.0, "w": 1, "h": 1,
				  "z": 1, "born": 900.0, "state": "threat", "chests": []},
				 {"id": "self:fs:f2", "kind": "file", "label": "/etc/shadow", "x": -15.0, "y": -8.0, "w": 1, "h": 1,
				  "z": 1, "born": 901.0, "state": "built", "chests": []},
				 {"id": "self:fs:f3", "kind": "file", "label": "/var/log/auth", "x": -13.0, "y": -8.0, "w": 1, "h": 1,
				  "z": 1, "born": 902.0, "state": "built", "chests": []}],
			 "blocks": [
				 {"id": "blk:self:filesystem:etc:0", "district": "self:filesystem", "parent": "/etc", "tier": "house",
				  "floors": 2, "members": ["self:fs:f1", "self:fs:f2"], "x": -17.0, "y": -8.0, "w": 1, "h": 1},
				 {"id": "blk:self:filesystem:var:0", "district": "self:filesystem", "parent": "/var", "tier": "hut",
				  "floors": 1, "members": ["self:fs:f3"], "x": -15.0, "y": -8.0, "w": 1, "h": 1}],
			 "chests": [], "unknowns": []},
		],
		"links": [{"id": "l:self:filesystem", "from": "self:kernel", "to": "self:filesystem", "kind": "conduit",
				   "state": "active",
				   "points": [{"x": 0.0, "y": -4.0}, {"x": 0.0, "y": -6.0}, {"x": -0.5, "y": -5.5}, {"x": -9.0, "y": -5.5}]}],
		"agents": [], "chests": [],
	}
	var wm := WorldModel.from_dict(snap)
	var map := BlueprintMap.new()
	root.add_child(map)
	map.set_model(wm, {})
	map.zoom = 0.5  # CITY side of the slider
	map._draw_static()
	_check("h47: CITY zoom draws the blocks (not blank)", map._block_hits.size() == 2)
	_check("h47: block index carries the threat count for the hover label",
		int((map._block_index.get("blk:self:filesystem:etc:0", {}) as Dictionary).get("threats", 0)) == 1)
	_check("h47: CITY zoom hides the individual buildings", map._building_hits.is_empty())
	map._focus_block = "blk:self:filesystem:etc:0"
	map._draw_static()
	_check("h47: a focused block shows its members as buildings", map._building_hits.size() == 2)
	map._focus_block = ""
	map.zoom = 1.5  # DETAIL side
	map._draw_static()
	_check("h47: DETAIL zoom draws the individual buildings", map._building_hits.size() == 3)
	root.remove_child(map)
	map.free()
	sections += 1
