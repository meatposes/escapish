extends Node
## Escapish v1 client root: wires WorldClient -> BlueprintMap + Rail +
## overlays. The client only renders the server's snapshot and posts the
## human's triage actions (see docs/WORLD_CONTRACT.md).

const RAIL_FRAC := 0.22
const RAIL_MIN := 270.0
const RAIL_MAX := 400.0

var client: WorldClient = null
var map: BlueprintMap = null
var rail: Rail = null
var card: ChestCard = null
var addr_card: AddressCard = null
var away_panel: AwayPanel = null
var drawer: AgentDrawer = null
var connect_panel: ConnectPanel = null
var pairing: PairingModal = null
var prop_card: ProposalCard = null
var menu: GameMenu = null
var admin_prompt: AdminPrompt = null
var wizard: SetupWizard = null
var prefs: Dictionary = {}
var _setup_checked := false
var _pair_dismissed: Dictionary = {}  # peer id -> "state|code" the human said LATER to
var _was_paired: Dictionary = {}
var _ui: CanvasLayer = null
var _away_shown := false


func _ready() -> void:
	# The map redraws every frame; on a 120-144 Hz monitor that is 2-3x the work for no visible gain
	# (and the web build is single-threaded). 60 fps is plenty for this game.
	if Engine.max_fps == 0 or Engine.max_fps > 60:
		Engine.max_fps = 60
	RenderingServer.set_default_clear_color(Palette.BG_BOTTOM)
	map = BlueprintMap.new()
	map.name = "Map"
	add_child(map)
	_ui = CanvasLayer.new()
	_ui.layer = 10
	add_child(_ui)
	rail = Rail.new()
	rail.name = "Rail"
	rail.map = map
	_ui.add_child(rail)
	drawer = AgentDrawer.new()
	drawer.name = "AgentDrawer"
	_ui.add_child(drawer)
	card = ChestCard.new()
	card.name = "ChestCard"
	_ui.add_child(card)
	addr_card = AddressCard.new()
	addr_card.name = "AddressCard"
	addr_card.visible = false
	addr_card.closed.connect(func() -> void: addr_card.visible = false)
	addr_card.chest_clicked.connect(open_chest)  # H43 3c: a chest row opens the chest card
	_ui.add_child(addr_card)
	away_panel = AwayPanel.new()
	away_panel.name = "AwayPanel"
	_ui.add_child(away_panel)
	prop_card = ProposalCard.new()
	prop_card.name = "ProposalCard"
	_ui.add_child(prop_card)
	pairing = PairingModal.new()
	pairing.name = "PairingModal"
	_ui.add_child(pairing)
	wizard = SetupWizard.new()
	wizard.name = "SetupWizard"
	_ui.add_child(wizard)
	menu = GameMenu.new()
	menu.name = "GameMenu"
	_ui.add_child(menu)
	admin_prompt = AdminPrompt.new()
	admin_prompt.name = "AdminPrompt"
	_ui.add_child(admin_prompt)
	connect_panel = ConnectPanel.new()
	connect_panel.name = "ConnectPanel"
	_ui.add_child(connect_panel)
	client = WorldClient.new()
	client.name = "WorldClient"
	add_child(client)

	wizard.client = client
	menu.client = client
	prefs = DisplayPrefs.load_prefs()
	menu.prefs = prefs
	menu.display_changed.connect(_apply_display)
	menu.open_question.connect(func(id: String) -> void: _open_proposal(id))
	menu.peer_command.connect(_peer_command)
	menu.ally_jump.connect(func(pid: String) -> void: map.focus_ally(pid))
	menu.pairing_open.connect(func(pid: String) -> void:
		var p := client.model.peer_by_id(pid) if client.model != null else {}
		if not p.is_empty():
			pairing.show_peer(p))
	rail.menu_requested.connect(func() -> void: menu.open())
	connect_panel.token_entered.connect(func(tok: String) -> void: client.set_admin_token(tok))
	get_window().size_changed.connect(func() -> void: _apply_canvas(float(prefs.get("ui_scale", 1.0)), float(prefs.get("render_scale", 1.0))))
	client.world_changed.connect(_on_world)
	# H30 item 4: the reverify verdict (sealed / still open + why) toasts the card.
	client.reverify_verdict.connect(func(cid: String, sealed: bool, why: String) -> void:
		if card.visible and str(card.chest.get("id", "")) == cid:
			card.reverify_toast(sealed, why))
	client.status_changed.connect(_on_status)
	connect_panel.connect_requested.connect(func(u: String, tr: bool) -> void: client.connect_to(u, tr))
	connect_panel.local_requested.connect(func() -> void: client.start_local_server())
	connect_panel.demo_requested.connect(func() -> void: client.load_fixture())
	connect_panel.servers_requested.connect(func() -> void: menu.open("servers"))
	connect_panel.cancelled.connect(func() -> void: pass)
	rail.switch_server.connect(func() -> void:
		menu.open("servers"))  # H36: the rail's server label opens the SERVERS page
	card.ask_requested.connect(_on_ask)
	rail.question_selected.connect(func(id: String) -> void: _open_proposal(id))
	rail.proposal_selected.connect(func(id: String) -> void: _open_proposal(id))
	rail.peer_command.connect(_peer_command)
	rail.ally_jump.connect(func(pid: String) -> void: map.focus_ally(pid))
	rail.pairing_open.connect(func(pid: String) -> void:
		var p := client.model.peer_by_id(pid) if client.model != null else {}
		if not p.is_empty():
			pairing.show_peer(p))
	pairing.peer_command.connect(_peer_command)
	pairing.dismissed.connect(func(pid: String) -> void:
		var p := client.model.peer_by_id(pid) if client.model != null else {}
		_pair_dismissed[pid] = "%s|%s" % [str(p.get("state", "")), str(p.get("code", ""))])
	prop_card.decided.connect(_decide)
	prop_card.rerule_requested.connect(_rerule)  # H42 item 2
	client.action_failed.connect(func(m: String) -> void:
		if card.visible:
			card.set_result(false, "", m)
		else:
			map.toast(m.to_upper(), Palette.RED))
	client.admin_required.connect(func(msg: String, retry: Callable) -> void:
		admin_prompt.show_prompt(msg, client.base_url, retry))
	admin_prompt.token_saved.connect(func(tok: String, retry: Callable) -> void:
		client.set_admin_token(tok)
		client.fetch_settings()
		client._get_world(false)
		if retry.is_valid():
			retry.call())
	map.building_clicked.connect(_on_building_clicked)
	map.agent_clicked.connect(_on_agent)
	map.district_clicked.connect(_on_district_clicked)
	rail.chest_selected.connect(open_chest)
	rail.address_selected.connect(open_address)
	rail.agent_selected.connect(func(id: String) -> void:
		_on_agent(id)
		map.focus_agent(id))
	rail.minimap_jump.connect(func(w: Vector2) -> void: map._cam_target = w)
	card.action_requested.connect(_on_chest_action)
	card.admin_locked_click.connect(_on_chest_locked)
	away_panel.seen.connect(func() -> void: client.away_seen())
	get_viewport().size_changed.connect(_layout)
	_apply_display(prefs)
	_layout()


## 4.7 web: anchors inside a CanvasLayer are unreliable, so every control
## is positioned and sized explicitly from the viewport.
func _layout() -> void:
	var vs := get_viewport().get_visible_rect().size
	var rw := clampf(round(vs.x * RAIL_FRAC), RAIL_MIN, RAIL_MAX)
	if vs.x < 700.0:
		rw = round(vs.x * 0.36)
	rail.position = Vector2(vs.x - rw, 0)
	rail.size = Vector2(rw, vs.y)
	map.set_map_rect(Rect2(0, 0, vs.x - rw, vs.y))
	for o in [card, addr_card, away_panel, connect_panel, pairing, prop_card, menu, wizard, admin_prompt]:
		(o as Control).position = Vector2.ZERO
		(o as Control).size = vs
	_layout_drawer()


func _layout_drawer() -> void:
	var mr := map.map_rect
	var w := minf(560.0, mr.size.x - 40.0)
	var h := minf(drawer.wanted_height(w), mr.size.y * 0.6)
	drawer.position = Vector2(mr.position.x + 20, mr.end.y - h - 40)
	drawer.size = Vector2(w, h)


func _on_world(m: WorldModel, events: Array) -> void:
	var old := map.model
	# H39: a delta merge mutates the model in place (old == m), so the pair
	# diff would come out empty; the model carries the delta's own
	# new/changed ids in that case.
	var d: Dictionary = m.last_delta_diff if old == m else WorldModel.diff(old, m)
	map.source = client.source
	map.world_stats = client.world_update_stats  # H41 item 1: F3 overlay stats
	map.set_model(m, d)
	rail.model = m
	rail.feed = client.feed
	if card.visible:
		card.refresh(m.chests.get(str(card.chest.get("id", "")), card.chest))
		card.locked = admin_locked() and client.admin_token == ""
	if drawer.visible:
		drawer.tools_known = int((m.toolbox() as Dictionary).get("tools", 0))  # H46 item 7
		drawer.refresh(m.agents.get(str(drawer.agent.get("id", "")), drawer.agent))
	if not _away_shown and not m.away().is_empty():
		_away_shown = true
		away_panel.show_away(m.away(), m.now())
	prop_card.model = m
	prop_card.locked = admin_locked() and client.admin_token == ""
	menu.model = m
	_maybe_setup(m)
	for ev in events:
		_on_event(m, ev as Dictionary)
	_sync_pairing(m)


func _on_building_clicked(id: String) -> void:
	var m := client.model
	if m == null or not m.buildings.has(id):
		return
	var b: Dictionary = m.buildings[id]
	# H43 3d: a neighbour host tower opens the address card
	var aip := WorldModel.hit_addr(b)
	if aip != "":
		open_address(aip)
		return
	var cl: Array = WorldModel._arr(b, "chests")
	if cl.is_empty():
		return
	# prefer a new chest, else the worst one
	var best := ""
	var best_rank := 99
	for cv in cl:
		var c: Dictionary = m.chests.get(str(cv), {})
		if c.is_empty():
			continue
		var rank := WorldModel.SEVERITIES.find(str(c.get("severity", "info")))
		if str(c.get("status", "")) in ["new", "reopened"]:
			rank -= 10
		if rank < best_rank:
			best_rank = rank
			best = str(cv)
	if best != "":
		open_chest(best)


func _on_district_clicked(did: String) -> void:
	## H43 3d: a neighbour district plate opens the address card for its host.
	var m := client.model
	if m == null:
		return
	var ip := WorldModel.district_addr(m.districts, m.snap.get("hosts", {}), m.buildings, did)
	if ip != "":
		open_address(ip)


func open_address(ip: String) -> void:
	## H43 item 3: the ADDRESSES rail tab opens the full profile card.
	var m := client.model
	if m == null or addr_card == null:
		return
	var av: Variant = m.snap.get("addresses", {})
	var recs: Dictionary = av if typeof(av) == TYPE_DICTIONARY else {}
	var rv: Variant = recs.get(ip, {})
	var rec: Dictionary = rv if typeof(rv) == TYPE_DICTIONARY else {}
	# H43 item 4: foreign records are keyed fingerprint|ip; the card title is the real ip
	var rip: Variant = rec.get("ip")  # GDScript `or` yields a bool - no Python-style fallback
	var tip := str(rip) if rip != null and str(rip) != "" else ip
	# H43 3c: buildings + chests on the address's district, and related addresses
	var did := WorldModel.addr_district(m.snap.get("hosts", {}), m.districts, tip)
	addr_card.show_address(tip, rec, {
		"label": str(WorldModel.host_labels(m.snap.get("hosts", [])).get(tip, "")),
		"buildings": WorldModel.addr_buildings(m.buildings, did),
		"chests": WorldModel.addr_chests(m.chests, did),
		"related": WorldModel.addr_related(recs, tip, m.snap.get("links", [])),
	})


func open_chest(id: String) -> void:
	var m := client.model
	if m == null or not m.chests.has(id):
		return
	var c: Dictionary = m.chests[id]
	var b: Dictionary = m.buildings.get(str(c.get("building", "")), {})
	var dl := ""
	var dd: Dictionary = m.districts.get(str(c.get("district", "")), {})
	if not dd.is_empty():
		dl = str(dd.get("label", ""))
	var is_new := str(c.get("status", "")) in ["new", "reopened"]
	card.answerer = m.guess_answerer(c)
	card.show_chest(c, b, dl, is_new)
	card.locked = admin_locked() and client.admin_token == ""
	if is_new and not WorldModel.is_ally_chest(c):
		client.chest_action(id, "open")


func _on_chest_action(id: String, action: String, justification: String) -> void:
	client.chest_action(id, action, justification, func(ok: bool, err: String, code: int) -> void:
		card.set_result(ok, action, err)
		if client.model != null and client.model.chests.has(id):
			card.refresh(client.model.chests[id]))


## A read-only client (can_edit=false, no token) clicked a gated chest write
## (fix/accept): explain, grab the admin token, unlock, then re-run the click.
func _on_chest_locked(action: String) -> void:
	if not WorldClient.chest_writes(action):
		return
	var go := func() -> void:
		card.replay_click(action)
	admin_prompt.show_prompt("fixes and accepted risks need the admin token", client.base_url, go)


func _on_event(m: WorldModel, e: Dictionary) -> void:
	var ty := str(e.get("type", ""))
	var ref := str(e.get("ref", ""))
	var aid := m.agent_for(str(e.get("agent", "")))
	match ty:
		"recruit":
			if aid != "":
				map.celebrate(aid)
		"learned":
			var title := str(e.get("text", ""))
			for lv in m.learned():
				if str((lv as Dictionary).get("id", "")) == ref:
					title = str((lv as Dictionary).get("title", title))
			map.banner("NEW TEST LEARNED: " + title.to_upper(), Color("#fff6a0"), str((m.agents.get(aid, {}) as Dictionary).get("persona", "")))
		"novel":
			map.banner("NOVEL VECTOR!", Color("#ff9cf5"), str((m.agents.get(aid, {}) as Dictionary).get("persona", "")))
		"levelup":
			if aid != "":
				map.levelup(aid, int((m.agents[aid] as Dictionary).get("level", 0)))
		"proposal":
			# the Referee blows the whistle when it rules
			for av in m.agent_list():
				var a: Dictionary = av
				if str(a.get("persona", "")) == "ref_hound":
					var tx := str(e.get("text", "")).to_lower()
					if str(a.get("id", "")) == str(e.get("agent", "")) or tx.find("rul") >= 0 or tx.find("approv") >= 0 or tx.find("reject") >= 0 or tx.find("needs you") >= 0:
						map.whistle(str(a.get("id", "")))
		"quest":
			var tx := str(e.get("text", ""))
			if tx.to_upper().begins_with("QUEST COMPLETE"):
				map.banner(tx.to_upper(), Color("#fff6a0"), str((m.agents.get(aid, {}) as Dictionary).get("persona", "")))
				var xp := tx.get_slice("(+", 1).get_slice(" ", 0)
				for av in m.agent_list():
					map.xp_burst(str((av as Dictionary).get("id", "")), "+%s XP" % xp if xp.is_valid_int() else "+XP")
			else:
				map.toast(tx, Color("#fff6a0"))
		"rulebook":
			map.toast(str(e.get("text", "Rulebook updated")), Palette.CYAN)
		"handoff":
			var to := m.agent_for_role(str(e.get("ref", "")))
			if aid != "" and to != "":
				map.handoff(aid, to)
		"visit":
			map.banner(str(e.get("text", "A VISITOR ARRIVED")).to_upper(), Palette.ALLY, str((m.agents.get(aid, {}) as Dictionary).get("persona", "")))
		"note":
			# H26 item 5: "<character> mapped <object>" pulses at the building it mapped
			var ntx := str(e.get("text", ""))
			if ref != "" and m.buildings.has(ref):
				map.pulse_mapped(ref, ntx, Palette.CYAN_BRIGHT)
			elif ntx != "":
				map.toast(ntx, Palette.CYAN)


## Pop the pairing modal for a pending pairing; celebrate a new pairing.
func _sync_pairing(m: WorldModel) -> void:
	# Allied-city notice: rebuild a minimal previous snapshot from _was_paired and
	# diff it against the current peers. A peer that just became paired gets a
	# banner; on the first snapshot (no previous state) every already-paired peer
	# counts, and allied cities go into the initial camera framing.
	var peers := m.peers()
	var prev: Array = []
	for pid in _was_paired:
		prev.append({"id": str(pid), "state": "paired" if bool(_was_paired[pid]) else "not"})
	var trans := WorldModel.peers_paired_transitions(prev, peers)
	var first := _was_paired.is_empty()
	for tv in trans:
		var t: Dictionary = tv
		map.banner("Allied city: " + str(t.get("name", "")) + " - press F to jump there", Palette.ALLY, "", 10.0)
		if first:
			map.frame_all(false, true)
	for pv in peers:
		var p: Dictionary = pv
		var pid := str(p.get("id", ""))
		_was_paired[pid] = str(p.get("state", "")) == "paired"
		if pairing.visible and str(pairing.peer.get("id", "")) == pid:
			pairing.refresh(p)
			if not str(p.get("state", "")) in ["outgoing", "incoming", "paired"]:
				pairing.visible = false
	var pp := m.pairing_peer()
	if not pp.is_empty() and not pairing.visible:
		var key := "%s|%s" % [str(pp.get("state", "")), str(pp.get("code", ""))]
		if str(_pair_dismissed.get(str(pp.get("id", "")), "")) != key:
			pairing.show_peer(pp)


## Is this screen known NOT to be admin? (settings_meta.can_edit == false)
func admin_locked() -> bool:
	var m := client.model
	if m == null or m.settings_meta().is_empty():
		return false
	return not bool(m.settings_meta().get("can_edit", true))


func _decide(id: String, choice: String) -> void:
	var go := func() -> void:
		client.decide(id, choice, func(ok: bool, err: String, code: int) -> void:
			prop_card.set_result(ok, err, code))
	if admin_locked() and client.admin_token == "":
		# known non-admin: explain first, then send with the token
		prop_card.set_result(false, "approvals need the admin link", 403)
		admin_prompt.show_prompt("approvals need the admin token", client.base_url, go)
		return
	go.call()


## H42 item 2: the human asks the Referee to rule again after a failed ruling.
func _rerule(id: String) -> void:
	var go := func() -> void:
		client.rerule(id, func(ok: bool, err: String, code: int) -> void:
			prop_card.set_result(ok, err, code))
	if admin_locked() and client.admin_token == "":
		prop_card.set_result(false, "re-asking needs the admin link", 403)
		admin_prompt.show_prompt("re-asking needs the admin token", client.base_url, go)
		return
	go.call()


func _peer_command(pid: String, action: String) -> void:
	client.peer_action(pid, action, func(_ok: bool) -> void: pass)
	if action == "pair":
		var p := client.model.peer_by_id(pid) if client.model != null else {}
		if not p.is_empty():
			pairing.show_peer(p)


func _open_proposal(id: String) -> void:
	var m := client.model
	if m == null:
		return
	var q := {}
	for qv in m.questions():
		if str((qv as Dictionary).get("id", "")) == id:
			q = qv
	var full := m.proposal(id)
	if not q.is_empty():
		# merge the full proposal (purpose, prescreen...) under the question
		var merged := full.duplicate()
		merged.merge(q, true)
		prop_card.show_proposal(merged, true)
	elif not full.is_empty():
		prop_card.show_proposal(full, str(full.get("status", "")) == "awaiting_you")


func _on_ask(id: String, question: String) -> void:
	client.ask(id, question, func(ok: bool, answer: String, persona: String, err: String) -> void:
		if card.visible and str(card.chest.get("id", "")) == id:
			card.set_answer(ok, answer, persona, err))


## First-run setup: only for an admin screen (others can't save anyway).
func _maybe_setup(m: WorldModel) -> void:
	if _setup_checked or client.source != "live" or not m.setup_needed():
		return
	_setup_checked = true
	client.fetch_settings(func(ok: bool) -> void:
		if ok and bool(client.settings.get("can_edit", false)) and bool(client.settings.get("setup_needed", true)):
			wizard.start(client.settings))


func _apply_display(p: Dictionary) -> void:
	prefs = DisplayPrefs.sanitize(p)
	map.anim_speed = DisplayPrefs.anim_speed(prefs)
	map.labels_mode = str(prefs["labels"])
	Palette.cb_safe = bool(prefs["cb_palette"])
	_apply_canvas(float(prefs["ui_scale"]), float(prefs["render_scale"]))


## UI scale: render the canvas at 1/scale logical size (crisp, not blurry).
## H40 (d4): render_scale (browser only) additionally caps the render
## resolution at r x the canvas size - 100% / 75% / 50% in DISPLAY.
func _apply_canvas(s: float, r: float) -> void:
	var win := get_window()
	if WorldClient.is_web():
		r = clampf(r, 0.5, 1.0)
	else:
		r = 1.0
	if map != null:
		map.render_scale = r  # H41 item 1: F3 overlay reports the effective scale
	s = DisplayPrefs.effective_ui_scale(s, float(win.size.x))
	if is_equal_approx(s, 1.0) and is_equal_approx(r, 1.0):
		if win.content_scale_mode != Window.CONTENT_SCALE_MODE_DISABLED:
			win.content_scale_mode = Window.CONTENT_SCALE_MODE_DISABLED
			win.content_scale_factor = 1.0
		return
	var base := Vector2i((Vector2(win.size) * r / s).floor())
	if win.content_scale_mode != Window.CONTENT_SCALE_MODE_CANVAS_ITEMS:
		win.content_scale_mode = Window.CONTENT_SCALE_MODE_CANVAS_ITEMS
		win.content_scale_aspect = Window.CONTENT_SCALE_ASPECT_EXPAND
	if win.content_scale_size != base:
		win.content_scale_size = base


func _on_status(state: String, msg: String) -> void:
	match state:
		"restarting":
			connect_panel.show_waking("RESTARTING THE SERVER...", "connecting")
		"need_connect":
			connect_panel.show_connect(msg, WorldClient.bundled_server() != "", client.model != null and client.source == "live")
		"waking":
			connect_panel.show_waking(msg, "waking")
		"connecting":
			if not WorldClient.is_web():
				connect_panel.show_waking(msg, "connecting")
		_:
			connect_panel.visible = false
	rail.server_label = "" if WorldClient.is_web() or client.source != "live" else client.base_url
	if not WorldClient.is_web() and client.source == "fixture":
		rail.server_label = "OFFLINE DEMO"


func _on_agent(id: String) -> void:
	var m := client.model
	if m == null or not m.agents.has(id):
		return
	drawer.show_agent(m.agents[id])
	_layout_drawer()


func _unhandled_key_input(event: InputEvent) -> void:
	if event is InputEventKey and (event as InputEventKey).pressed and (event as InputEventKey).keycode == KEY_ESCAPE:
		# Esc: close the drawer, else open the game menu (modals handle their own Esc)
		for o in [card, addr_card, away_panel, connect_panel, pairing, prop_card, menu, wizard, admin_prompt]:
			if (o as Control).visible:
				return
		if drawer.visible:
			drawer.visible = false
		else:
			menu.open()
		get_viewport().set_input_as_handled()
