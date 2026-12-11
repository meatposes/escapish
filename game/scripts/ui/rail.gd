class_name Rail
extends Control
## Right-hand status rail, drawn entirely in _draw (crisp on web, where
## Control stylebox overrides are unreliable). Sections: operation, agents
## with mapping bars, discovery feed, minimap, stats, chest (loot) list.

signal chest_selected(chest_id: String)
signal minimap_jump(world_px: Vector2)
signal agent_selected(agent_id: String)
signal switch_server
signal menu_requested
signal address_selected(ip: String)

var _server_label := ""  # native builds: shown in the footer with SWITCH
var server_label: String:  # H40 (c): property so external writes flag _dirty
	set(v):
		_server_label = v
		_dirty = true
	get:
		return _server_label
var _selected := ""  # roster id expanded in the crew grid
var _brain_rect := Rect2()
var _switch_rect := Rect2()
var _tab := "chests"  # crew | chests | questions | games | log
var _chest_filter := "mine"  # mine | allies | all
var _chest_groups_open := {}  # H48 item 3: group key -> expanded (members shown under the row)

signal question_selected(proposal_id: String)
signal proposal_selected(proposal_id: String)
signal peer_command(peer_id: String, action: String)
signal ally_jump(peer_id: String)
signal pairing_open(peer_id: String)

const TAB_SHORT := {"ADDRESSES": "ADDRS", "QUESTIONS": "ASKS"}
const TABS := [["crew", "CREW"], ["chests", "CHESTS"], ["addresses", "ADDRESSES"], ["questions", "QUESTIONS"], ["games", "GAMES"], ["log", "LOG"]]
const STATUS_COLORS := {
	"prescreen": "#8aa0b8", "researching": "#b8a8ff", "awaiting_you": "#f0a030", "approved": "#4fe0c0",
	"running": "#38c8f0", "done": "#3ce08a", "rejected": "#e04030", "denied": "#c07070",
	"blocked": "#e04030", "not_installed": "#38c8f0", "expired": "#6a7a8a",
}

var _model: WorldModel = null
var model: WorldModel:  # H40 (c): property so external writes flag _dirty
	set(v):
		_model = v
		_dirty = true
	get:
		return _model
var _feed: Array = []
var feed: Array:  # H40 (c): property so external writes flag _dirty
	set(v):
		_feed = v
		_dirty = true
	get:
		return _feed
var map: BlueprintMap = null
var t := 0.0
var g: Glyphs = null

var _rows: Array = []  # [{rect, id, kind}]
var _minimap_rect := Rect2()
var _minimap_world := Rect2()  # world px bounds shown by the minimap
var _scroll := 0
var _max_scroll := 0
var _hover := Vector2(-1, -1)
var _portraits: Array = []  # [tex, rect] drawn by the nearest-filtered child
var _plate: Control = null
var _sv_rail: SubViewport = null   # H38 step 3: cached static rail content
var _sv_layer: Control = null      # H38 step 3: the viewport's draw layer
var _sv_blit: TextureRect = null   # H38 step 3: single-texture blit on the rail
var _anim: Control = null          # H38 step 3: animated-bits overlay child
var _anim_data: Dictionary = {}    # H38 step 3: anim positions recorded per draw
var _client: WorldClient = null  # H28c item 7: resolved lazily; the CONNECTION LOST band reads connection_state


var _last_sig := ""  # H38 item 2: everything _draw depends on, as one string
var _dirty := true  # H40 (c): an internal input changed; rebuild the signature
var _last_cs := "none"  # H40 (c): last polled connection_state / visible / size
var _last_vis := false
var _last_size := Vector2.ZERO
var _last_scroll := 0  # H40 (c): scroll is polled too - tests write it directly
const SV_HOLD_FRAMES := 2  # H38 fix: frames the rail viewport keeps rendering after a change
var _sv_hold := 0
var _band_q: Control = null  # pulsing REF HOUND question banner (small child)
var _band_q_data: Dictionary = {}
var _band_c: Control = null  # pulsing CONNECTION LOST band (small child)
var _band_c_data: Dictionary = {}


func _ready() -> void:
	g = Glyphs.new(self)
	mouse_filter = Control.MOUSE_FILTER_STOP
	clip_contents = true
	_build_rail_cache()
	_plate = Control.new()
	_plate.mouse_filter = Control.MOUSE_FILTER_IGNORE
	_plate.texture_filter = CanvasItem.TEXTURE_FILTER_NEAREST
	_plate.draw.connect(func() -> void:
		for pv in _portraits:
			_plate.draw_texture_rect(pv[0], pv[1], false, pv[2] if (pv as Array).size() > 2 else Color.WHITE))
	# H38 item 2: the two pulsing bands live in tiny children (added BEFORE
	# _plate so the NEAREST-filtered portraits stay on top of the band ink).
	_band_q = Control.new()
	_band_q.mouse_filter = Control.MOUSE_FILTER_IGNORE
	_band_q.visible = false
	_band_q.draw.connect(_draw_band_q)
	add_child(_band_q)
	_band_c = Control.new()
	_band_c.mouse_filter = Control.MOUSE_FILTER_IGNORE
	_band_c.visible = false
	_band_c.draw.connect(_draw_band_c)
	add_child(_band_c)
	add_child(_plate)


func _build_rail_cache() -> void:
	# H38 step 3: the rail's static content is recorded ONCE into a
	# SubViewport (same pattern as the map's static layer, H38 step 1) and
	# blitted as a single texture. Godot re-submits every recorded canvas
	# command to the GPU every frame (H22b), so the win is the one blit, not
	# a cheaper _draw. Guarded: script-mode tests force _ready twice.
	if _sv_layer != null:
		return
	if DisplayServer.get_name() == "headless":
		# H38 step 3: the headless dummy renderer ignores
		# render_target_update_mode after a viewport's first frame
		# (probed: later ONCE/ALWAYS arms never re-fire), so there is
		# no viewport to cache into here. Record onto a plain canvas
		# item - exactly the pre-step-3 path every test was green on.
		_sv_layer = Control.new()
		_sv_layer.name = "RailDraw"
		_sv_layer.mouse_filter = Control.MOUSE_FILTER_IGNORE
		_sv_layer.size = size
		add_child(_sv_layer)
		_sv_layer.draw.connect(_draw_content)
		_anim = Control.new()
		_anim.name = "RailAnim"
		_anim.mouse_filter = Control.MOUSE_FILTER_IGNORE
		_anim.size = size
		add_child(_anim)
		return
	_sv_rail = SubViewport.new()
	_sv_rail.name = "RailCache"
	_sv_rail.transparent_bg = true
	_sv_rail.gui_disable_input = true
	_sv_rail.render_target_update_mode = SubViewport.UPDATE_DISABLED
	_sv_layer = Control.new()
	_sv_layer.name = "RailDraw"
	_sv_layer.draw.connect(_draw_content)
	_sv_rail.add_child(_sv_layer)
	add_child(_sv_rail)
	_sv_blit = TextureRect.new()
	_sv_blit.name = "RailBlit"
	_sv_blit.texture = _sv_rail.get_texture()
	_sv_blit.texture_filter = CanvasItem.TEXTURE_FILTER_NEAREST
	_sv_blit.mouse_filter = Control.MOUSE_FILTER_IGNORE
	_sv_blit.size = size
	add_child(_sv_blit)
	_anim = Control.new()
	_anim.name = "RailAnim"
	_anim.mouse_filter = Control.MOUSE_FILTER_IGNORE
	_anim.draw.connect(_draw_anim)
	add_child(_anim)


func _sync_cache() -> void:
	# H38 step 3: viewport + blit track the rail's size 1:1.
	if _sv_rail == null:
		return
	_sv_rail.size = Vector2i(size)
	_sv_layer.size = size
	_sv_blit.size = size


func _draw_anim() -> void:
	# H38 step 3: the genuinely animated bits - DISCOVERING dots, the NEW
	# chest badge, the brain halo, the pulsing map dots - redraw here on a
	# tiny child, off the cached rail texture.
	if _anim_data.is_empty():
		return
	g.ci = _anim
	g.t = t
	if _anim_data.has("dots"):
		var dp: Dictionary = _anim_data["dots"]
		g.text(dp["pos"], ".".repeat(1 + int(t * 2.0) % 3), 13, Palette.WHITE)
	if _anim_data.has("new_badge"):
		var nb: Dictionary = _anim_data["new_badge"]
		var br: Rect2 = nb["br"]
		var pulse := 0.5 + 0.5 * sin(t * 3.0)
		_anim.draw_rect(br, Palette.with_alpha(Palette.AMBER, 0.18 + 0.1 * pulse))
		_anim.draw_rect(br, Palette.AMBER, false, 1.0)
		g.text(br.position + Vector2(5, 13), nb["label"], 11, Palette.AMBER)
	if _anim_data.has("brain_glow"):
		var bg: Dictionary = _anim_data["brain_glow"]
		var pulse2 := 0.7 + 0.3 * sin(t * 3.0)
		_anim.draw_circle(bg["pos"], 7.0, Palette.with_alpha(bg["col"], 0.15 * pulse2))
	for pd in _anim_data.get("pulse_dots", []):
		var c: Dictionary = pd
		var pulse3 := 0.6 + 0.4 * sin(t * float(c["f"]) + float(c["ph"]))
		_anim.draw_circle(c["pos"], float(c["r"]), Palette.with_alpha(c["col"], pulse3))


func _process(delta: float) -> void:
	t += delta
	if _client == null or not is_instance_valid(_client):
		# H28c item 7: the CONNECTION LOST band reads WorldClient.connection_state
		# directly. blueprint_main names the node "WorldClient"; resolving it here
		# keeps the wiring inside rail.gd (blueprint_main.gd is outside H28c's scope).
		_client = get_tree().root.find_child("WorldClient", true, false) as WorldClient
	# H38 step 3: the static content is cached in a SubViewport and blitted
	# as one texture; a change signature re-records it ONCE (UPDATE_ONCE,
	# offscreen). The animated bits (bands, dots, pulses) redraw as small
	# children at frame rate.
	# H40 (c): the 13-field signature String is only rebuilt when an input
	# changed. Internal writes (hover/tab/scroll/filter/selection) set
	# _dirty; the externally owned scalars (connection, visible, size) are
	# compared each frame - cheap, no String building.
	var changed := false
	var cs := "none" if _client == null else str(_client.connection_state)
	if _dirty or cs != _last_cs or visible != _last_vis or size != _last_size or _scroll != _last_scroll:
		_dirty = false
		_last_cs = cs
		_last_vis = visible
		_last_size = size
		_last_scroll = _scroll
		var sig := _rail_signature()
		changed = sig != _last_sig
		if changed:
			_last_sig = sig
			_sync_cache()
			_plate.size = size
			_plate.queue_redraw()
	if _sv_rail != null:
		if changed and visible:
			# H38 fix: a change must RE-RECORD the layer (queue_redraw) AND
			# render the viewport for a couple of frames, then stop. Before,
			# nothing re-recorded it and _draw_content disarmed the viewport
			# during the very frame it recorded, so the rail stayed blank in
			# real browsers (2026-12-07).
			_sv_layer.queue_redraw()
			_sv_rail.render_target_update_mode = SubViewport.UPDATE_ALWAYS
			_sv_hold = SV_HOLD_FRAMES
		elif not visible:
			_sv_rail.render_target_update_mode = SubViewport.UPDATE_DISABLED
			_sv_hold = 0
		elif _sv_hold > 0:
			_sv_hold -= 1
			if _sv_hold == 0:
				_sv_rail.render_target_update_mode = SubViewport.UPDATE_DISABLED
	elif changed:
		# headless: plain recording host - redraw like the old path
		_sv_layer.size = size
		_anim.size = size
		_sv_layer.queue_redraw()
	if _band_q.is_visible_in_tree():
		_band_q.queue_redraw()
	if _band_c.is_visible_in_tree():
		_band_c.queue_redraw()
	if not _anim_data.is_empty():
		_anim.queue_redraw()


func _rail_signature() -> String:
	var ms := -1 if model == null else model.seq()
	var mi := 0 if model == null else int(model.get_instance_id())
	var cs := "none" if _client == null else str(_client.connection_state)
	# H48 item 3: the expanded chest groups are part of what _draw depends on -
	# without them in the signature a toggle never re-records the cached layer.
	var og := ""
	for k in _chest_groups_open.keys():
		if bool(_chest_groups_open[k]):
			og += str(k) + ","
	return "%d|%d|%d|%s|%s|%d|%d|%d|%s|%s|%d|%s|%s|%s" % [
		ms, mi, feed.size(), _hover, server_label, int(size.x), int(size.y),
		_selected.hash(), _tab, _chest_filter, _scroll, cs, str(visible), og]


func _draw_content() -> void:
	# H38 step 3: recorded into the RailCache SubViewport's layer (blitted as
	# one texture), NOT onto the rail canvas itself.
	g.ci = _sv_layer
	g.t = t
	_rows.clear()
	_portraits.clear()
	_anim_data.clear()
	_anim_data["pulse_dots"] = []
	# H38 item 2: bands are re-shown by the draw functions below when active.
	_band_q.visible = false
	_band_c.visible = false
	var W := size.x
	var H := size.y
	_sv_layer.draw_rect(Rect2(Vector2.ZERO, size), Palette.with_alpha(Palette.BG_BOTTOM, 0.94))
	_sv_layer.draw_rect(Rect2(Vector2.ZERO, Vector2(W, H)), Palette.with_alpha(Palette.CYAN, 0.02))
	_sv_layer.draw_line(Vector2(0.5, 0), Vector2(0.5, H), Palette.with_alpha(Palette.CYAN, 0.55), 1.0)
	_sv_layer.draw_line(Vector2(3.5, 0), Vector2(3.5, H), Palette.with_alpha(Palette.CYAN, 0.12), 1.0)
	if model == null:
		return
	var pad := 18.0
	var x := pad
	var cw := W - pad * 2.0
	var y := 14.0
	var big := 17 if W >= 300 else 15
	var mid := 15 if W >= 300 else 13
	var small := 12
	# operation
	y += big
	g.text(Vector2(x, y), "OPERATION:", big, Palette.WHITE)
	y += big + 4
	g.text(Vector2(x, y), _fit(model.operation(), cw - 40, big), big, Palette.AMBER)
	# game menu button (also Esc)
	var mr := Rect2(W - pad - 32, 12, 32, 28)
	var mh := mr.has_point(_hover)
	_sv_layer.draw_rect(mr, Palette.with_alpha(Palette.CYAN, 0.22 if mh else 0.07))
	_sv_layer.draw_rect(mr, Palette.CYAN, false, 1.0)
	for k in range(3):
		_sv_layer.draw_rect(Rect2(mr.position + Vector2(8, 8 + k * 5), Vector2(16, 2)), Palette.WHITE if mh else Palette.CYAN)
	_rows.append({"rect": mr, "id": "menu", "kind": "menu"})
	y += 14
	# H28c item 7: CONNECTION LOST band while the live poll keeps failing
	if _client != null and _client.connection_state == "lost":
		y += _draw_connection_band(x, y, cw)
	# brain + agentic status
	y += 2
	_draw_brain(Rect2(x, y, cw, 18))
	y += 19
	y = _draw_agentic(x, y, cw)
	# REF HOUND question banner (always visible when something waits on you)
	y = _draw_question_banner(x, y + 2, cw)
	# minimap + stats
	var mm_h := clampf(cw * 0.5, 70.0, 170.0 if H >= 860.0 else 96.0)
	_minimap_rect = Rect2(x, y + 4, cw, mm_h)
	_draw_minimap(_minimap_rect)
	y += mm_h + 8
	var st := model.stats()
	var stat_items := [
		["FACTS", str(int(st.get("facts", 0))), Palette.TEXT],
		["BUILT", str(int(st.get("buildings", 0))), Palette.TEXT],
		["THREATS", str(int(st.get("open_threats", 0))), Palette.RED],
		["SECURED", str(int(st.get("secured", 0))), Palette.GREEN],
	]
	var colw := cw / 4.0
	for i in range(stat_items.size()):
		var it: Array = stat_items[i]
		var sx := x + colw * i
		g.text(Vector2(sx, y + 10), str(it[0]), 10, Palette.TEXT_DIM)
		g.text(Vector2(sx + g.text_w(str(it[0]), 10) + 6, y + 11), str(it[1]), 13, it[2])
	y += 20
	# tabs
	y = _draw_tabs(x, y, cw)
	var foot_h := 30.0 if server_label != "" else 0.0
	var body := Rect2(x, y + 4, cw, H - y - 8 - foot_h)
	match _tab:
		"crew":
			_tab_crew(body)
		"addresses":
			_tab_addresses(body)
		"questions":
			_tab_questions(body)
		"games":
			_tab_games(body)
		"log":
			_tab_log(body)
		_:
			_tab_chests(body)
	_switch_rect = Rect2()
	if server_label != "":
		var fy := H - foot_h
		_sv_layer.draw_line(Vector2(x, fy), Vector2(x + cw, fy), Palette.with_alpha(Palette.CYAN, 0.3), 1.0)
		var sw := g.text_w("SWITCH", 11) + 14
		_switch_rect = Rect2(x + cw - sw, fy + 6, sw, 19)
		var hov := _switch_rect.has_point(_hover)
		_sv_layer.draw_rect(_switch_rect, Palette.with_alpha(Palette.CYAN, 0.2 if hov else 0.06))
		_sv_layer.draw_rect(_switch_rect, Palette.CYAN, false, 1.0)
		g.text(_switch_rect.position + Vector2(7, 14), "SWITCH", 11, Palette.CYAN)
		g.text(Vector2(x, fy + 20), _fit("SERVER: " + server_label, cw - sw - 8, 11), 11, Palette.TEXT_DIM)
	_draw_brain_tip()


func _draw_agentic(x: float, y: float, cw: float) -> float:
	var a := model.agentic()
	if a.is_empty():
		return y
	var on := bool(a.get("on", false))
	var parts: Array = []
	var col := Palette.TEXT_DIM
	if on:
		parts.append("AGENTIC: " + str(a.get("autonomy", "on")).to_upper())
		var sb: Dictionary = a.get("sandbox", {}) if typeof(a.get("sandbox", {})) == TYPE_DICTIONARY else {}
		parts.append("SANDBOX " + (str(sb.get("kind", "")).to_upper() if bool(sb.get("ok", false)) else "DOWN"))
		var se: Dictionary = a.get("search", {}) if typeof(a.get("search", {})) == TYPE_DICTIONARY else {}
		parts.append("SEARCH " + ("OK" if se.get("ok") == true else "DOWN"))
		col = Palette.GREEN if bool(sb.get("ok", false)) and se.get("ok") == true else Palette.AMBER
	else:
		parts.append("AGENTIC: OFF")
	_sv_layer.draw_circle(Vector2(x + 5, y + 8), 3.0, col)
	g.text(Vector2(x + 16, y + 13), _fit("  ".join(parts), cw - 18, 11), 11, Palette.TEXT_DIM if col == Palette.GREEN else col)
	# H31: while the safety pre-blocks are OFF, say so in red - blocked items now
	# wait for your click as T3 instead of being dropped.
	if not bool(a.get("preblocks", true)):
		g.text(Vector2(x + 16, y + 27), "PRE-BLOCKS OFF", 11, Palette.RED)
		return y + 32
	return y + 18


func _draw_question_banner(x: float, y: float, cw: float) -> float:
	var qs := model.questions()
	if qs.is_empty():
		return y
	var r := Rect2(x - 4, y, cw + 8, 34)
	var hov := r.has_point(_hover)
	# H38 item 2: the portrait stays with the NEAREST-filtered _plate child;
	# the pulsing glow/ink/border/label/count move to the _band_q child.
	var tex := Sprites.texture("ref_hound")
	var ts := tex.get_size()
	_portraits.append([tex, Rect2((r.position + Vector2(4, (r.size.y - ts.y) * 0.5)).round(), ts)])
	var label := "REF HOUND HAS A QUESTION" if qs.size() == 1 else "REF HOUND HAS %d QUESTIONS" % qs.size()
	_band_q.position = r.position
	_band_q.size = r.size
	_band_q.visible = true
	_band_q_data = {
		"bw": 2.0 if hov else 1.4,
		"label": _fit(label, r.size.x - ts.x - 40, 14),
		"ts": ts,
		"count": qs.size(),
	}
	_rows.append({"rect": r, "id": str((qs[0] as Dictionary).get("id", "")), "kind": "question"})
	return y + 40


func _draw_connection_band(x: float, y: float, cw: float) -> float:
	# H28c item 7: POLL_FAIL_LIMIT consecutive event polls failed. The world
	# shown may be stale - say so instead of looking healthy. Polling keeps
	# running and the band clears on the first good poll.
	# H38 item 2: the pulse lives in the _band_c child; the rail only lays out.
	var r := Rect2(x - 4, y, cw + 8, 26)
	_band_c.position = r.position
	_band_c.size = r.size
	_band_c.visible = true
	_band_c_data = {"label": _fit("CONNECTION LOST - RETRYING", r.size.x - 16, 12)}
	return y + 32


func _draw_band_q() -> void:
	if _band_q_data.is_empty():
		return
	g.ci = _band_q
	g.t = t
	var r := Rect2(Vector2.ZERO, _band_q.size)
	var pulse := 0.5 + 0.5 * sin(t * 4.0)
	_band_q.draw_rect(r.grow(2), Palette.with_alpha(Palette.AMBER, 0.10 + 0.10 * pulse))
	_band_q.draw_rect(r, Palette.with_alpha(Palette.INK, 0.95))
	_band_q.draw_rect(r, Palette.AMBER, false, float(_band_q_data["bw"]))
	var ts: Vector2 = _band_q_data["ts"]
	g.text(Vector2(ts.x + 10, 22), _band_q_data["label"], 14, Palette.AMBER)
	var n := int(_band_q_data["count"])
	var bx := Rect2(r.end.x - 26, 7, 20, 20)
	_band_q.draw_rect(bx, Palette.AMBER)
	g.text(bx.position + Vector2(10 - g.text_w(str(n), 13) * 0.5, 15), str(n), 13, Palette.INK)


func _draw_band_c() -> void:
	if _band_c_data.is_empty():
		return
	g.ci = _band_c
	g.t = t
	var r := Rect2(Vector2.ZERO, _band_c.size)
	var pulse := 0.5 + 0.5 * sin(t * 4.0)
	_band_c.draw_rect(r.grow(2), Palette.with_alpha(Palette.RED, 0.10 + 0.10 * pulse))
	_band_c.draw_rect(r, Palette.with_alpha(Palette.INK, 0.95))
	_band_c.draw_rect(r, Palette.RED, false, 1.4)
	g.text(Vector2(8, 17), _band_c_data["label"], 12, Palette.RED)


func _draw_tabs(x: float, y: float, cw: float) -> float:
	var counts := {
		"crew": "", "chests": str(model.new_chest_count()) if model.new_chest_count() > 0 else "",
		"questions": str(model.questions().size()) if not model.questions().is_empty() else "",
		"games": "!" if not model.pairing_peer().is_empty() or (not model.peer_listener().is_empty() and not bool(model.peer_listener().get("ok", true))) else "",
		"addresses": str(model.address_count()) if model.address_count() > 0 else "",
		"log": "",
	}
	var fs := 11
	# six tabs + count badges overflow a narrow rail and the old scale-to-fit
	# squeezed labels into each other (2026-12-09 browser check): fall back
	# to short labels, then a smaller font, before scaling.
	var labels: Array = []
	for tv in TABS:
		labels.append(str(tv[1]))
	var widths: Array = []
	var total := 0.0
	for attempt in 3:
		if attempt == 1:
			labels = labels.map(func(l: String) -> String: return TAB_SHORT.get(l, l))
		elif attempt == 2:
			fs = 10
		widths = []
		total = 0.0
		for i in range(TABS.size()):
			var cs := str(counts[TABS[i][0]])
			var w := g.text_w(str(labels[i]), fs) + 10 + (g.text_w(cs, 10) + 8 if cs != "" else 0.0)
			widths.append(w)
			total += w
		if total <= cw:
			break
	var k := cw / total  # >= 1 normally: spread the spare width
	var tx := x
	_sv_layer.draw_line(Vector2(x, y + 24), Vector2(x + cw, y + 24), Palette.with_alpha(Palette.CYAN, 0.4), 1.0)
	for i in range(TABS.size()):
		var id: String = TABS[i][0]
		var w: float = widths[i] * k
		var r := Rect2(tx, y + 2, w - 2, 22)
		var on := id == _tab
		var hov := r.has_point(_hover)
		_sv_layer.draw_rect(r, Palette.with_alpha(Palette.CYAN, 0.18 if on else (0.08 if hov else 0.03)))
		if on:
			_sv_layer.draw_rect(Rect2(r.position.x, r.end.y - 2, r.size.x, 2), Palette.CYAN_BRIGHT)
		var lab: String = labels[i]
		var cnt := str(counts[id])
		var lw := g.text_w(lab, fs) + (g.text_w(cnt, 10) + 8 if cnt != "" else 0.0)
		var lx := r.position.x + (r.size.x - lw) * 0.5
		g.text(Vector2(lx, r.position.y + 15), lab, fs, Palette.WHITE if on else Palette.TEXT_DIM)
		if cnt != "":
			var bc := Palette.AMBER if id in ["questions", "games"] else Palette.CYAN
			var br := Rect2(lx + g.text_w(lab, fs) + 3, r.position.y + 4, g.text_w(cnt, 10) + 6, 13)
			_sv_layer.draw_rect(br, Palette.with_alpha(bc, 0.85 if id == "questions" else 0.3))
			g.text(br.position + Vector2(3, 10), cnt, 10, Palette.INK if id == "questions" else bc)
		_rows.append({"rect": r, "id": id, "kind": "tab"})
		tx += w
	return y + 26


func _portrait(persona: String, at: Vector2, max_h: float, silhouette: bool = false) -> Vector2:
	var tex := Sprites.texture(persona, false, silhouette)
	var ts := tex.get_size()
	var k := maxf(1.0, floorf(max_h / ts.y))
	var sz := ts * k
	_portraits.append([tex, Rect2(at.round(), sz)])
	return sz


func _persona_of(agent_id: String) -> String:
	var a: Dictionary = model.agents.get(agent_id, {})
	if not a.is_empty():
		return str(a.get("persona", ""))
	for rv in model.roster():
		if str((rv as Dictionary).get("id", "")) == agent_id:
			return str((rv as Dictionary).get("persona", ""))
	return ""


func _chip(at: Vector2, text: String, col: Color, filled: bool = false) -> Rect2:
	var w := g.text_w(text, 10) + 8
	var r := Rect2(at.round(), Vector2(w, 14))
	_sv_layer.draw_rect(r, Palette.with_alpha(col, 0.9 if filled else 0.15))
	_sv_layer.draw_rect(r, col, false, 1.0)
	g.text(r.position + Vector2(4, 11), text, 10, Palette.INK if filled else col)
	return r


func _btn(r: Rect2, label: String, col: Color, id: String) -> void:
	var hov := r.has_point(_hover)
	_sv_layer.draw_rect(r, Palette.with_alpha(col, 0.25 if hov else 0.08))
	_sv_layer.draw_rect(r, col, false, 1.0)
	g.text(r.position + Vector2((r.size.x - g.text_w(label, 10)) * 0.5, 12), label, 10, Palette.WHITE if hov else col)
	_rows.append({"rect": r, "id": id, "kind": "btn"})


# ---------------------------------------------------------------- tabs

func _scroll_list(body: Rect2, n: int, row_h: float) -> Array:
	var visible := maxi(1, int(body.size.y / row_h))
	_max_scroll = maxi(0, n - visible)
	var old_scroll := _scroll
	_scroll = clampi(_scroll, 0, _max_scroll)
	if _scroll != old_scroll:
		_dirty = true  # H40 (c)
	return [_scroll, mini(n, _scroll + visible), visible]


func _more(body: Rect2, n: int, shown_to: int) -> void:
	if n - shown_to > 0:
		g.text(Vector2(body.position.x, body.end.y + 2), "%d MORE  (SCROLL)" % (n - shown_to), 11, Palette.TEXT_DIM)


func _tab_chests(body: Rect2) -> void:
	var x := body.position.x
	var y := body.position.y
	var mine := model.chests_filtered("mine").size()
	var allies := model.chests_filtered("allies").size()
	var fx := x
	for fv in [["mine", "MINE %d" % mine], ["allies", "ALLIES %d" % allies], ["all", "ALL %d" % (mine + allies)]]:
		var on: bool = fv[0] == _chest_filter
		var w := g.text_w(str(fv[1]), 11) + 14
		var r := Rect2(fx, y, w, 18)
		var col := Palette.ALLY if fv[0] == "allies" else Palette.CYAN
		_sv_layer.draw_rect(r, Palette.with_alpha(col, 0.25 if on else 0.05))
		_sv_layer.draw_rect(r, Palette.with_alpha(col, 1.0 if on else 0.45), false, 1.0)
		g.text(r.position + Vector2(7, 13), str(fv[1]), 11, Palette.WHITE if on else col)
		_rows.append({"rect": r, "id": fv[0], "kind": "filter"})
		fx += w + 6
	var nn := model.new_chest_count()
	if nn > 0:
		var nt := "%d NEW" % nn
		var tw := g.text_w(nt, 11) + 10
		var br := Rect2(x + body.size.x - tw, y, tw, 18)
		# H38 step 3: the pulsing badge is drawn by the _anim overlay child.
		_anim_data["new_badge"] = {"br": br, "label": nt}
	var list := model.chests_filtered(_chest_filter)
	var lb := Rect2(x, y + 24, body.size.x, body.size.y - 38)
	if list.is_empty():
		g.text(lb.position + Vector2(0, 16), "NO CHESTS HERE YET" if _chest_filter != "allies" else "NO ALLY CHESTS - PAIR A NEARBY GAME", 11, Palette.TEXT_DIM)
		return
	# H48 item 3: one row per GROUP (the same check across instances); the row expands to members.
	var rows := _chest_group_rows(list)
	var rng := _scroll_list(lb, rows.size(), 38.0)
	var yy := lb.position.y
	for i in range(int(rng[0]), int(rng[1])):
		var row: Dictionary = rows[i]
		var r := Rect2(x - 6, yy, body.size.x + 12, 34)
		if str(row["kind"]) == "group":
			_draw_chest_group_row(r, row)
			_rows.append({"rect": r, "id": str(row["group"]), "kind": "chest_group"})
		else:
			var c: Dictionary = row["chest"]
			_draw_chest_row(r, c)
			_rows.append({"rect": r, "id": str(c.get("id", "")), "kind": "chest"})
		yy += 38
	_more(lb, rows.size(), int(rng[1]))


const GROUP_LABELS := {
	"container-privileged": "CONTAINERS THAT RUN PRIVILEGED",
	"container-mounts-host-root": "CONTAINERS THAT MOUNT THE HOST ROOT",
	"container-docker-socket": "CONTAINERS THAT CONTROL DOCKER",
	"container-host-network": "CONTAINERS ON THE HOST NETWORK",
	"container-dangerous-caps": "CONTAINERS WITH DANGEROUS CAPABILITIES",
	"service-exposed:database": "DATABASES EXPOSED ON EVERY INTERFACE",
	"service-exposed:risky-service": "RISKY SERVICES EXPOSED",
	"host-ssh": "SSH ON THIS HOST",
	"host-firewall": "HOST FIREWALL",
}
const SEV_RANK := {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


static func nstr(v: Variant) -> String:
	"""JSON null -> "" (str(null) is "<null>", which grouped every ungrouped chest as one)."""
	return "" if v == null else str(v)


static func group_label(grp: String, keeper_title: String) -> String:
	if GROUP_LABELS.has(grp):
		return GROUP_LABELS[grp]
	if grp.begins_with("learned-topic:"):
		return keeper_title.to_upper() if keeper_title != "" else grp
	return grp.replace(":", " ").replace("_", " ").to_upper()


func _chest_group_rows(list: Array) -> Array:
	"""H48 item 3: the chest list as rail rows - grouped chests get ONE row at the first
	member's position (members follow when the group is expanded), stand-alones their row."""
	var out: Array = []
	var seen := {}
	for v in list:
		var c: Dictionary = v
		var grp := nstr(c.get("group"))
		if grp == "":
			out.append({"kind": "chest", "chest": c})
			continue
		if seen.has(grp):
			continue
		var members: Array = []
		for w in list:
			var d: Dictionary = w
			if nstr(d.get("group")) == grp:
				members.append(d)
		seen[grp] = members
		out.append({"kind": "group", "group": grp, "members": members})
		if bool(_chest_groups_open.get(grp, false)):
			for m in members:
				out.append({"kind": "chest", "chest": m})
	return out


func _draw_chest_group_row(r: Rect2, row: Dictionary) -> void:
	"""H48 item 3: 'Containers that run privileged (2)' - worst severity, one fix, expands."""
	var grp := str(row["group"])
	var members: Array = row["members"]
	var worst := "info"
	var worst_i := -1
	var fix := ""
	var keeper_title := ""
	for v in members:
		var m: Dictionary = v
		var sev := str(m.get("severity", "info"))
		var i: int = int(SEV_RANK.get(sev, 0))
		if i > worst_i:
			worst_i = i
			worst = sev
			fix = str(m.get("fix", ""))
			keeper_title = str(m.get("title", ""))
	var col := Palette.sev_color(worst)
	var open := bool(_chest_groups_open.get(grp, false))
	var hov := r.has_point(_hover)
	_sv_layer.draw_rect(r, Palette.with_alpha(col, 0.14 if hov else 0.06))
	_sv_layer.draw_rect(Rect2(r.position, Vector2(3, r.size.y)), col)
	var label := group_label(grp, keeper_title) + " (%d)" % members.size()
	g.text(r.position + Vector2(12, 14), _fit(label, r.size.x - 100, 12), 12, col)
	g.text(r.position + Vector2(12, 29), _fit("FIX: " + fix, r.size.x - 100, 10), 10, Palette.TEXT_DIM)
	_chip(Vector2(r.end.x - 76, r.position.y + 4), worst.to_upper(), col, true)
	g.text(Vector2(r.end.x - 22, r.position.y + 30), "[-]" if open else "[+]", 10, Palette.TEXT_DIM)
	# H48 item 4: the group's PROFILE button - registered BEFORE the group row itself
	# (the caller appends it after this call) so it wins the hit test; the row toggles
	# the expansion.
	var pbr := Rect2(r.end.x - 92, r.position.y + 18, 60, 14)
	var phov := pbr.has_point(_hover)
	_sv_layer.draw_rect(pbr, Palette.with_alpha(Palette.CYAN, 0.25 if phov else 0.08))
	_sv_layer.draw_rect(pbr, Palette.CYAN, false, 1.0)
	g.text(pbr.position + Vector2((60.0 - g.text_w("PROFILE", 9)) * 0.5, 10), "PROFILE", 9,
		   Palette.WHITE if phov else Palette.CYAN)
	_rows.append({"rect": pbr, "id": grp, "kind": "profile_btn"})


var _profile_card: ProfileCard = null  # H48 item 4: hosted inside the rail's own CanvasLayer


func _open_profile(grp: String) -> void:
	"""H48 item 4: a group opens the profile for its type. blueprint_main.gd is outside
	this brief's file list, so the card is hosted inside the rail's own CanvasLayer
	(the H28c pattern) and sized from the viewport on open."""
	if model == null:
		return
	var kind := ProfileCard.kind_for_group(grp)
	var members: Array = []
	for v in model.chests_filtered("all"):
		var c: Dictionary = v
		if nstr(c.get("group")) == grp:
			members.append(c)
	var asks: Array = []
	for v in model.questions():
		var q: Dictionary = v
		if _ask_matches(q, kind, grp):
			asks.append(q)
	var last := 0.0
	for m in members:
		var mm: Dictionary = m
		last = maxf(last, float(mm.get("found_at", 0.0)))
	var keeper := ""
	if not members.is_empty():
		keeper = str((members[0] as Dictionary).get("title", ""))
	if _profile_card == null or not is_instance_valid(_profile_card):
		var parent := get_parent()
		if parent == null:
			return
		_profile_card = ProfileCard.new()
		_profile_card.name = "ProfileCard"
		parent.add_child(_profile_card)
		_profile_card.chest_clicked.connect(func(cid: String) -> void: chest_selected.emit(cid))
		_profile_card.question_clicked.connect(func(pid: String) -> void: question_selected.emit(pid))
		_profile_card.closed.connect(func() -> void: _profile_card.visible = false)
	var vs := size
	if get_viewport() != null:
		vs = get_viewport().get_visible_rect().size
	_profile_card.position = Vector2.ZERO
	_profile_card.size = vs
	var ctx := {"facts": _profile_facts(kind, grp, members), "members": members, "asks": asks, "last": last}
	_profile_card.show_profile(kind, grp, group_label(grp, keeper), ctx)


func _profile_facts(kind: String, grp: String, members: Array) -> Array:
	var facts: Array = []
	facts.append("%d chest%s in this group" % [members.size(), "" if members.size() == 1 else "s"])
	var worst := "info"
	var worst_i := -1
	for v in members:
		var m: Dictionary = v
		var sev := str(m.get("severity", "info"))
		var i: int = int(SEV_RANK.get(sev, 0))
		if i > worst_i:
			worst_i = i
			worst = sev
	facts.append("worst severity: " + worst.to_upper())
	if kind == "host" and model != null:
		for hv in model.host_list():
			var h: Dictionary = hv
			if str(h.get("id", "")) == "self":
				facts.append("os: %s  kernel: %s" % [str(h.get("os", "?")), str(h.get("kernel", "?"))])
				var addr := str(h.get("addr", ""))
				if addr != "":
					facts.append("addr: " + addr)
				break
	if kind == "service":
		facts.append("read by: listening-port scans (ss)")
	if kind == "container":
		facts.append("read by: docker inspect / container configs")
	return facts


func _ask_matches(q: Dictionary, kind: String, grp: String) -> bool:
	"""Which open asks belong to this profile - a heuristic over the argv text:
	the read the group's checks use."""
	var text := _argv_text(q.get("argv", []))
	if kind == "container":
		return text.contains("docker") or text.contains("podman") or text.contains("inspect") or text.contains("ctr")
	if kind == "service":
		return text.contains("ss") or text.contains("netstat") or text.contains("listen")
	if kind == "host":
		return text.contains("ssh") or text.contains("firewall") or text.contains("ufw") or text.contains("sysctl")
	# learned-topic groups: learned-topic:<read>/<district>:<target> - match the read
	var read := grp.get_slice("learned-topic:", 1).get_slice("/", 0)
	return read != "" and text.contains(read)


func _tab_addresses(body: Rect2) -> void:
	var x := body.position.x
	var list: Array = model.address_list()
	if list.is_empty():
		g.text(Vector2(x, body.position.y + 16), "NO ADDRESSES PROFILED YET", 11, Palette.TEXT_DIM)
		return
	var lb := Rect2(x, body.position.y, body.size.x, body.size.y - 14)
	var rng := _scroll_list(lb, list.size(), 40.0)
	var yy := lb.position.y
	for i in range(int(rng[0]), int(rng[1])):
		var a: Dictionary = list[i]
		var r := Rect2(x - 6, yy, body.size.x + 12, 36)
		var hov := r.has_point(_hover)
		_sv_layer.draw_rect(r, Palette.with_alpha(Palette.CYAN, 0.1 if hov else 0.03))
		var rec: Dictionary = a.get("rec", {})
		var pv: Variant = rec.get("ports", {})
		var ports: Dictionary = pv if typeof(pv) == TYPE_DICTIONARY else {}
		var sub := "%d ports" % ports.size()
		var vend := str(rec.get("vendor", ""))
		var rdns := str(rec.get("rdns", ""))
		if vend != "":
			sub += "  " + vend
		elif rdns != "":
			sub += "  " + rdns
		g.text(r.position + Vector2(8, 15), _fit(str(a.get("ip", "")), r.size.x * 0.6, 12), 12, Palette.CYAN_BRIGHT)
		var nm := str(a.get("label", ""))
		if nm != "":
			var ipw := g.text_w(str(a.get("ip", "")), 12) + 18.0
			g.text(r.position + Vector2(8 + ipw, 15), _fit(nm.to_upper(), r.size.x - ipw - 16.0, 11), 11, Palette.TEXT_DIM)
		g.text(r.position + Vector2(8, 30), _fit(sub, r.size.x - 16, 10), 10, Palette.TEXT_DIM)
		_rows.append({"rect": r, "id": str(a.get("key", a.get("ip", ""))), "kind": "address"})
		yy += 40
	_more(lb, list.size(), int(rng[1]))


func _tab_crew(body: Rect2) -> void:
	var x := body.position.x
	var cw := body.size.x
	var y := _draw_crew(x, body.position.y, cw, size.y) + 2
	# discovering feed - H38 step 3: the dots animate on the _anim overlay
	g.text(Vector2(x, y + 13), "DISCOVERING", 13, Palette.WHITE)
	_anim_data["dots"] = {"pos": Vector2(x + g.text_w("DISCOVERING", 13), y + 13)}
	y += 18
	for ln in _feed_lines():
		if y + 16 > body.end.y:
			return
		y += 15
		g.text(Vector2(x, y), _fit(str(ln[0]), cw, 11), 11, ln[1])
	y += 10
	# score
	var sc := model.score()
	if not sc.is_empty() and y + 40 < body.end.y:
		g.text(Vector2(x, y + 12), "YOUR SCORE", 13, Palette.WHITE)
		y += 18
		var keys := sc.keys()
		var colw := cw / maxf(1.0, minf(4.0, keys.size()))
		for i in range(mini(4, keys.size())):
			var kk := str(keys[i])
			var sx := x + colw * i
			g.text(Vector2(sx, y + 11), _fit(_score_label(kk), colw - 4, 9), 9, Palette.TEXT_DIM)
			var v: Variant = sc[keys[i]]
			var vs := str(int(v)) if typeof(v) in [TYPE_INT, TYPE_FLOAT] and is_equal_approx(float(v), round(float(v))) else str(v)
			g.text(Vector2(sx, y + 27), vs, 15, Palette.AMBER)
		y += 34
	# learned tests
	var learned := model.learned()
	if y + 30 < body.end.y:
		g.text(Vector2(x, y + 13), "CREW-LEARNED TESTS  %d" % learned.size(), 13, Palette.WHITE)
		y += 20
		if learned.is_empty():
			g.text(Vector2(x, y + 11), "NONE YET - APPROVED TEST PROPOSALS LAND HERE", 10, Palette.TEXT_DIM)
		for lv in learned:
			if y + 28 > body.end.y:
				break
			var l: Dictionary = lv
			var persona := _persona_of(str(l.get("by", "")))
			_portrait(persona, Vector2(x, y + 2), 22.0)
			var sev := str(l.get("severity", "info"))
			var chip := _chip(Vector2(x + cw - g.text_w(sev.to_upper(), 10) - 8, y + 3), sev.to_upper(), Palette.sev_color(sev))
			g.text(Vector2(x + 30, y + 13), _fit(str(l.get("title", "")), chip.position.x - x - 36, 12), 12, Palette.TEXT)
			g.text(Vector2(x + 30, y + 25), "APPROVED BY " + str(l.get("approved_by", "?")).to_upper(), 9, Palette.TEXT_DIM)
			y += 30


func _score_label(k: String) -> String:
	match k:
		"chests_secured", "secured":
			return "SECURED"
		"questions_answered", "questions":
			return "ANSWERED"
		"learned_tests", "learned":
			return "LEARNED"
		"cve_exposures_resolved", "exposures_resolved", "exposures":
			return "CVE CHECKED"
	return k.replace("_", " ").to_upper()


func _tab_questions(body: Rect2) -> void:
	var qs := model.questions()
	var x := body.position.x
	if qs.is_empty():
		_portrait("ref_hound", Vector2(x, body.position.y + 4), 40.0)
		g.text(Vector2(x + 54, body.position.y + 20), "NO QUESTIONS RIGHT NOW", 13, Palette.TEXT)
		g.text(Vector2(x + 54, body.position.y + 36), "REF HOUND RULES ON PROPOSALS", 10, Palette.TEXT_DIM)
		g.text(Vector2(x + 54, body.position.y + 50), "AND ONLY ASKS WHEN IT NEEDS YOU", 10, Palette.TEXT_DIM)
		return
	# H48 item 3: asks group by command SHAPE - "ss -tlnp sport = :<n> x2 - approve both"
	var rows := _question_rows(qs)
	var rng := _scroll_list(body, rows.size(), 62.0)
	var y := body.position.y
	for i in range(int(rng[0]), int(rng[1])):
		var row: Dictionary = rows[i]
		var r := Rect2(x - 6, y, body.size.x + 12, 58)
		if str(row["kind"]) == "shape":
			_draw_question_shape_row(r, row)
		else:
			var q: Dictionary = row["q"]
			_draw_question_row(r, q)
		y += 62
	_more(body, rows.size(), int(rng[1]))


func _question_rows(qs: Array) -> Array:
	"""H48 item 3: questions as rail rows - the same command shape collapses into ONE row
	with an approve-the-group button; a shape with a single ask keeps its own row."""
	var out: Array = []
	var order: Array = []
	var by_shape := {}
	for v in qs:
		var q: Dictionary = v
		var sh := shape_text(q.get("argv", []))
		var key := sh if sh != "" else "prop:" + str(q.get("id", ""))
		if not by_shape.has(key):
			by_shape[key] = []
			order.append(key)
		(by_shape[key] as Array).append(q)
	for key in order:
		var members: Array = by_shape[key]
		var sh := shape_text(members[0].get("argv", []))
		if members.size() > 1 and sh != "":
			out.append({"kind": "shape", "shape": sh, "members": members})
		else:
			for q in members:
				out.append({"kind": "question", "q": q})
	return out


func _draw_question_row(r: Rect2, q: Dictionary) -> void:
	var hov := r.has_point(_hover)
	_sv_layer.draw_rect(r, Palette.with_alpha(Palette.AMBER, 0.12 if hov else 0.05))
	_sv_layer.draw_rect(Rect2(r.position, Vector2(3, r.size.y)), Palette.AMBER)
	_portrait(_persona_of(str(q.get("by", ""))), r.position + Vector2(10, 6), 22.0)
	var tier := str(q.get("tier", ""))
	var chip := _chip(Vector2(r.end.x - 8 - g.text_w(_tier_text(tier), 10) - 8, r.position.y + 6), _tier_text(tier), Palette.AMBER if tier == "T3" else Palette.TEAL, tier == "T3")
	g.text(r.position + Vector2(40, 18), _fit(str(q.get("title", "")), chip.position.x - r.position.x - 46, 13), 13, Palette.WHITE)
	g.text(r.position + Vector2(40, 36), _fit("$ " + _argv_text(q.get("argv", [])), r.size.x - 50, 11), 11, Palette.CYAN_BRIGHT)
	g.text(r.position + Vector2(40, 51), "TAP TO DECIDE: RUN ONCE / ALWAYS / DENY", 9, Palette.TEXT_DIM)
	_rows.append({"rect": r, "id": str(q.get("id", "")), "kind": "question"})


func _draw_question_shape_row(r: Rect2, row: Dictionary) -> void:
	var members: Array = row["members"]
	var shape := str(row["shape"])
	var q0: Dictionary = members[0]
	var hov := r.has_point(_hover)
	_sv_layer.draw_rect(r, Palette.with_alpha(Palette.AMBER, 0.14 if hov else 0.06))
	_sv_layer.draw_rect(Rect2(r.position, Vector2(3, r.size.y)), Palette.AMBER)
	_portrait(_persona_of(str(q0.get("by", ""))), r.position + Vector2(10, 6), 22.0)
	var tier := str(q0.get("tier", ""))
	_chip(Vector2(r.end.x - 8 - g.text_w(_tier_text(tier), 10) - 8, r.position.y + 6), _tier_text(tier), Palette.AMBER if tier == "T3" else Palette.TEAL, tier == "T3")
	g.text(r.position + Vector2(40, 18), _fit("$ " + shape + "  x%d" % members.size(), r.size.x - 130, 13), 13, Palette.CYAN_BRIGHT)
	g.text(r.position + Vector2(40, 36), _fit("%d ASKS OF THE SAME KIND" % members.size(), r.size.x - 150, 9), 9, Palette.TEXT_DIM)
	g.text(r.position + Vector2(40, 51), "TAP THE ROW FOR THE FIRST CARD", 9, Palette.TEXT_DIM)
	# the button is registered BEFORE the full row so it wins the hit test
	var bw := g.text_w("APPROVE BOTH", 11) + 16
	var br := Rect2(r.end.x - 12 - bw, r.position.y + 32, bw, 20)
	var bhov := br.has_point(_hover)
	_sv_layer.draw_rect(br, Palette.with_alpha(Palette.TEAL, 0.25 if bhov else 0.10))
	_sv_layer.draw_rect(br, Palette.TEAL, false, 1.0)
	g.text(br.position + Vector2((bw - g.text_w("APPROVE BOTH", 11)) * 0.5, 14), "APPROVE BOTH", 11, Palette.WHITE if bhov else Palette.TEAL)
	_rows.append({"rect": br, "id": shape, "kind": "shape_approve"})
	_rows.append({"rect": r, "id": str(q0.get("id", "")), "kind": "question"})


static func shape_text(v: Variant) -> String:
	"""H48 item 3: "the same kind" on the rail - mirrors the server's shape(argv):
	numbers/ports/pids -> <n>, paths -> their parent folder."""
	if typeof(v) != TYPE_ARRAY:
		return ""
	var arr: Array = v
	if arr.is_empty():
		return ""
	var parts: Array = [str(arr[0])]
	var flags: Array = []
	var args: Array = []
	var toks: Array = []
	for i in range(1, arr.size()):  # "sport = :8082" as ONE argv is the same as split words
		for w in str(arr[i]).split(" ", false):
			toks.append(w)
	for tok in toks:
		var t := str(tok)
		if t.begins_with("-") and t.length() > 1:
			flags.append(t)
		else:
			args.append(shape_arg(t))
	flags.sort()
	parts.append_array(flags)
	parts.append_array(args)
	return " ".join(parts)


static func shape_arg(t: String) -> String:
	var core := t.substr(1) if t.begins_with(":") else t
	if core != "" and core.is_valid_int():
		return ":<n>" if t.begins_with(":") else "<n>"
	if t.begins_with("/") or t.begins_with("./") or t.begins_with("../") or t.begins_with("~") or t.find("/") >= 0:
		var i := t.rfind("/")
		if i < 0:
			return "<path>"
		var p := t.rstrip("/").substr(0, t.rstrip("/").rfind("/"))
		return p if p != "" else t  # a top-level path (/home) is its own kind, as on the server
	return t


func _approve_shape_group(shape: String) -> void:
	"""H48 item 3: approving the group approves the shape - every decide records it
	server-side (Proposals.decide). T3 members stay individual: they always ask."""
	if _client == null or not is_instance_valid(_client):
		_client = get_tree().root.find_child("WorldClient", true, false) as WorldClient
	if _client == null or model == null:
		return
	for v in model.questions():
		var q: Dictionary = v
		if str(q.get("tier", "")) == "T3":
			continue
		if shape_text(q.get("argv", [])) == shape:
			_client.decide(str(q.get("id", "")), "once")


static func _tier_text(tier: String) -> String:
	match tier:
		"T3":
			return "T3 NEEDS YOU"
		"T2":
			return "T2 SANDBOXED"
		"T1":
			return "T1 READ-ONLY"
	return tier if tier != "" else "?"


static func _argv_text(v: Variant) -> String:
	if typeof(v) != TYPE_ARRAY:
		return str(v)
	var parts: PackedStringArray = []
	for a in v as Array:
		var s := str(a)
		parts.append("'" + s + "'" if s.find(" ") >= 0 or s == "" else s)
	return " ".join(parts)


func _tab_games(body: Rect2) -> void:
	var x := body.position.x
	var cw := body.size.x
	var y := body.position.y
	var li := model.peer_listener()
	if li.is_empty():
		g.text(Vector2(x, y + 12), "MULTIPLAYER IS OFF ON THIS SERVER", 11, Palette.TEXT_DIM)
		y += 20
	elif bool(li.get("ok", false)):
		_sv_layer.draw_circle(Vector2(x + 5, y + 8), 3.5, Palette.GREEN)
		g.text(Vector2(x + 14, y + 12), _fit("LISTENING ON %s AS '%s'" % [str(li.get("addr", "?")), str(li.get("name", "?"))], cw - 16, 11), 11, Palette.TEXT)
		y += 20
	else:
		var lines := g.wrap_plain("PEER LISTENER DOWN: " + str(li.get("error", "unknown error")), cw - 16, 11)
		var r := Rect2(x - 4, y, cw + 8, lines.size() * 14.0 + 10)
		_sv_layer.draw_rect(r, Palette.with_alpha(Palette.RED, 0.15))
		_sv_layer.draw_rect(r, Palette.RED, false, 1.2)
		var ly := y + 4
		for ln in lines:
			ly += 14
			g.text(Vector2(x + 4, ly - 2), str(ln), 11, Palette.RED)
		y += r.size.y + 6
	g.text(Vector2(x, y + 13), "NEARBY GAMES", 13, Palette.WHITE)
	y += 20
	var ps := model.peers()
	if ps.is_empty():
		g.text(Vector2(x, y + 12), "NO OTHER ESCAPISH GAMES SEEN ON YOUR NETWORK YET", 10, Palette.TEXT_DIM)
		return
	var lb := Rect2(x, y, cw, body.end.y - y)
	var rng := _scroll_list(lb, ps.size(), 50.0)
	for i in range(int(rng[0]), int(rng[1])):
		var p: Dictionary = ps[i]
		var pid := str(p.get("id", ""))
		var stt := str(p.get("state", "seen"))
		var offline := model.ally_offline(pid) or (stt == "paired" and model.now() - float(p.get("last_seen", model.now())) > 120.0)
		var r := Rect2(x - 6, y, cw + 12, 46)
		var col := Palette.ALLY if stt == "paired" else (Palette.AMBER if stt in ["outgoing", "incoming"] else (Palette.TEXT_DIM if stt == "lost" else Palette.CYAN))
		_sv_layer.draw_rect(r, Palette.with_alpha(col, 0.06))
		_sv_layer.draw_rect(Rect2(r.position, Vector2(3, r.size.y)), col)
		g.text(r.position + Vector2(10, 17), _fit(str(p.get("name", "?")), cw * 0.5, 13), 13, Palette.WHITE if stt != "lost" else Palette.TEXT_DIM)
		# H41 item 3a: fit the address so a long one never runs into the chip
		var addr_s := _fit(str(p.get("addr", "")), cw * 0.40, 10)
		g.text(r.position + Vector2(10, 33), addr_s, 10, Palette.TEXT_DIM)
		var chip_t := stt.to_upper() + (" / OFFLINE" if offline else "")
		_chip(Vector2(r.position.x + 10 + g.text_w(addr_s, 10) + 8, r.position.y + 23), chip_t, col, stt in ["outgoing", "incoming"])
		var bx := r.end.x - 8
		var acts: Array = []
		match stt:
			"seen":
				acts = [["PAIR", "pair", Palette.CYAN]]
			"outgoing", "incoming":
				acts = [["CODE", "open", Palette.AMBER]]
			"paired":
				acts = [["UNPAIR", "unpair", Palette.TEXT_DIM], ["JUMP", "jump", Palette.ALLY]]
		for av in acts:
			var w := g.text_w(str(av[0]), 10) + 14
			bx -= w
			_btn(Rect2(bx, r.position.y + 6, w, 17), str(av[0]), av[2], "%s|%s" % [pid, av[1]])
			bx -= 6
		y += 50
	_more(lb, ps.size(), int(rng[1]))


func _tab_log(body: Rect2) -> void:
	var x := body.position.x
	var ps := model.proposals()
	if ps.is_empty():
		g.text(Vector2(x, body.position.y + 14), "NO PROPOSALS YET", 12, Palette.TEXT)
		g.text(Vector2(x, body.position.y + 30), "WHEN A CHARACTER WANTS TO RUN SOMETHING NEW,", 10, Palette.TEXT_DIM)
		g.text(Vector2(x, body.position.y + 43), "IT SHOWS UP HERE WITH THE REFEREE'S RULING", 10, Palette.TEXT_DIM)
		return
	var rng := _scroll_list(body, ps.size(), 44.0)
	var y := body.position.y
	for i in range(int(rng[0]), int(rng[1])):
		var pr: Dictionary = ps[i]
		var r := Rect2(x - 6, y, body.size.x + 12, 40)
		var stt := str(pr.get("status", ""))
		var col := Color(str(STATUS_COLORS.get(stt, "#8aa0b8")))
		var hov := r.has_point(_hover)
		_sv_layer.draw_rect(r, Palette.with_alpha(col, 0.10 if hov else 0.04))
		_sv_layer.draw_rect(Rect2(r.position, Vector2(3, r.size.y)), col)
		_portrait(_persona_of(str(pr.get("by", ""))), r.position + Vector2(9, 9), 22.0)
		var chip := _chip(Vector2(r.end.x - 8 - g.text_w(stt.replace("_", " ").to_upper(), 10) - 8, r.position.y + 4), stt.replace("_", " ").to_upper(), col, stt == "awaiting_you")
		g.text(r.position + Vector2(38, 16), _fit(str(pr.get("title", "")), chip.position.x - r.position.x - 44, 12), 12, Palette.WHITE)
		var sub := str(pr.get("outcome", "")) if pr.get("outcome", null) != null else str(pr.get("kind", "")).to_upper()
		g.text(r.position + Vector2(38, 32), _fit(sub, r.size.x - 48, 10), 10, Palette.TEXT_DIM)
		_rows.append({"rect": r, "id": str(pr.get("id", "")), "kind": "proposal"})
		y += 44
	_more(body, ps.size(), int(rng[1]))


func _draw_brain(r: Rect2) -> void:
	_brain_rect = r
	var b := model.brain()
	var label := "BRAIN: OFF"
	var col := Palette.TEXT_DIM
	if not b.is_empty() and bool(b.get("enabled", false)):
		label = "BRAIN: %s @ %s" % [str(b.get("model", "?")).to_upper(), str(b.get("endpoint", "?"))]
		var err := str(b.get("error", ""))
		var ok: Variant = b.get("ok", null)
		if typeof(ok) == TYPE_BOOL and bool(ok):
			col = Palette.GREEN
		elif err != "" or (typeof(ok) == TYPE_BOOL and not bool(ok)):
			col = Palette.RED
		else:
			col = Palette.AMBER
	elif b.is_empty():
		label = "BRAIN: UNKNOWN"
		col = Palette.AMBER
	var glow_at := r.position + Vector2(5, r.size.y * 0.5)
	# H38 step 3: the pulsing halo is drawn by the _anim overlay child.
	_anim_data["brain_glow"] = {"pos": glow_at, "col": col}
	_sv_layer.draw_circle(glow_at, 4.0, col)
	g.text(r.position + Vector2(16, r.size.y - 4), _fit(label, r.size.x - 18, 12), 12, col if col != Palette.GREEN else Palette.TEXT)


func _draw_brain_tip() -> void:
	if not _brain_rect.has_point(_hover):
		return
	var b := model.brain()
	var lines: Array = []
	if b.is_empty():
		lines = ["NO BRAIN INFO FROM THE SERVER"]
	else:
		lines.append("MODEL: %s" % str(b.get("model", "?")))
		lines.append("ENDPOINT: %s" % str(b.get("endpoint", "?")))
		lines.append("KEY: %s" % ("SET" if bool(b.get("has_key", false)) else "MISSING"))
		var err := str(b.get("error", ""))
		if err != "":
			for ln in g.wrap_plain("ERROR: " + err, size.x - 60, 12):
				lines.append(ln)
	var h := lines.size() * 16.0 + 12.0
	var r := Rect2(_brain_rect.position + Vector2(0, _brain_rect.size.y + 4), Vector2(size.x - 36, h))
	_sv_layer.draw_rect(r, Palette.PANEL)
	_sv_layer.draw_rect(r, Palette.CYAN, false, 1.0)
	var y := r.position.y + 4
	for ln in lines:
		y += 16
		g.text(Vector2(r.position.x + 8, y), str(ln), 12, Palette.RED if str(ln).begins_with("ERROR") else Palette.TEXT)


func _draw_crew(x: float, y: float, cw: float, H: float) -> float:
	var roster := model.roster()
	var n_rec := 0
	for rv in roster:
		if bool((rv as Dictionary).get("recruited", false)):
			n_rec += 1
	g.text(Vector2(x, y + 12), "CREW", 15, Palette.WHITE)
	var cnt := "%d / %d RECRUITED" % [n_rec, roster.size()]
	g.text(Vector2(x + cw - g.text_w(cnt, 11), y + 12), cnt, 11, Palette.TEXT_DIM)
	y += 20
	if _selected == "" or not _roster_has(roster, _selected):
		_selected = ""
		for rv in roster:
			if bool((rv as Dictionary).get("recruited", false)):
				_selected = str((rv as Dictionary).get("id", ""))
				break
		_dirty = true  # H40 (c): selection may have changed during recording
	var tile := 42.0
	var gap := 5.0
	var cols := maxi(1, int((cw + gap) / (tile + gap)))
	var tx := x
	var ty := y
	var sel: Dictionary = {}
	for i in range(roster.size()):
		var r: Dictionary = roster[i]
		var id := str(r.get("id", ""))
		var persona := str(r.get("persona", ""))
		var rec := bool(r.get("recruited", false))
		var col := Sprites.sig(persona)
		var a: Dictionary = model.agents.get(id, {})
		var cell := Rect2(tx, ty, tile, tile)
		var is_sel := id == _selected
		if is_sel:
			sel = r
		var hov := cell.has_point(_hover)
		_sv_layer.draw_rect(cell, Palette.with_alpha(col if rec else Palette.TEXT_DIM, (0.22 if is_sel else 0.08) if rec else 0.04))
		_sv_layer.draw_rect(cell, Palette.with_alpha(col if rec else Palette.TEXT_DIM, (1.0 if is_sel else 0.55) if rec else 0.3), false, 2.0 if is_sel else 1.0)
		if hov:
			_sv_layer.draw_rect(cell.grow(2), Palette.with_alpha(col, 0.3), false, 1.0)
		var tex := Sprites.texture(persona, false, not rec)
		var ts := tex.get_size()
		var k := floorf(minf((tile - 8) / ts.x, (tile - 10) / ts.y))
		k = maxf(k, 1.0)
		var tsz := ts * k
		_portraits.append([tex, Rect2((cell.get_center() - tsz * 0.5 + Vector2(0, -2)).round(), tsz)])
		if rec and a.has("level"):
			var lv := "L%d" % int(a.get("level", 0))
			var lr := Rect2(cell.position + Vector2(1, 1), Vector2(g.text_w(lv, 9) + 5, 11))
			_sv_layer.draw_rect(lr, Palette.with_alpha(Palette.INK, 0.9))
			_sv_layer.draw_rect(lr, Palette.with_alpha(Color("#fff6a0"), 0.9), false, 1.0)
			g.text(lr.position + Vector2(3, 9), lv, 9, Color("#fff6a0"))
		if rec:
			var pct := float(a.get("mapping", 0.0))
			_sv_layer.draw_rect(Rect2(cell.position.x + 3, cell.end.y - 5, tile - 6, 3), Palette.with_alpha(Palette.INK, 0.9))
			_sv_layer.draw_rect(Rect2(cell.position.x + 3, cell.end.y - 5, (tile - 6) * clampf(pct, 0.0, 1.0), 3), col)
			var st := str(a.get("state", ""))
			if st in ["probing", "verifying", "walking"]:
				_anim_data["pulse_dots"].append({"pos": cell.position + Vector2(tile - 5, 5), "r": 2.5, "col": col, "f": 6.0, "ph": float(i)})
		else:
			g.text(cell.position + Vector2(tile - 11, 14), "?", 13, Palette.with_alpha(Palette.AMBER, 0.8))
		_rows.append({"rect": cell, "id": id, "kind": "crew"})
		tx += tile + gap
		if (i + 1) % cols == 0 and i + 1 < roster.size():
			tx = x
			ty += tile + gap
	y = ty + tile + 8
	# expanded member
	if not sel.is_empty():
		var id := str(sel.get("id", ""))
		var persona := str(sel.get("persona", ""))
		var col := Sprites.sig(persona)
		var rec := bool(sel.get("recruited", false))
		var a: Dictionary = model.agents.get(id, {})
		var nm := "%s / %s" % [str(sel.get("name", Sprites.display_name(persona, ""))).to_upper(), WorldModel.role_tag(str(sel.get("role", "")))]
		if rec:
			var st := str(a.get("state", "")).to_upper()
			g.text(Vector2(x, y + 14), _fit(nm, cw - g.text_w(st, 11) - 8, 15), 15, col)
			g.text(Vector2(x + cw - g.text_w(st, 11), y + 14), st, 11, Palette.TEXT_DIM)
			var pct := float(a.get("mapping", 0.0))
			var mp := "MAPPING %d%%" % int(round(pct * 100.0))
			g.text(Vector2(x, y + 31), mp, 11, Palette.WHITE)
			var bx := x + g.text_w(mp, 11) + 10
			_bar(Rect2(bx, y + 24, x + cw - bx, 6), pct, col)
			y += 36
			if a.has("xp"):
				var xp := float(a.get("xp", 0))
				var lvl := int(a.get("level", WorldModel.level_for(xp)))
				var xt := "LEVEL %d  %d XP" % [lvl, int(xp)]
				g.text(Vector2(x, y + 9), xt, 11, Color("#fff6a0"))
				var bx2 := x + g.text_w(xt, 11) + 10
				_bar(Rect2(bx2, y + 2, x + cw - bx2, 6), WorldModel.xp_progress(xp), Color("#fff6a0"))
				y += 16
			var said_v: Variant = a.get("said", null)
			if typeof(said_v) == TYPE_STRING and (said_v as String).strip_edges() != "" and H >= 760.0:
				g.text(Vector2(x, y + 13), _fit("\"" + (said_v as String).strip_edges().replace("\n", " ") + "\"", cw, 11), 11, Palette.with_alpha(col, 0.75))
				y += 18
		else:
			g.text(Vector2(x, y + 14), _fit(nm, cw, 15), 15, Palette.TEXT_DIM)
			var hint := str(sel.get("hint", "not yet recruited"))
			g.text(Vector2(x, y + 31), _fit("LOCKED - " + hint.to_upper(), cw, 11), 11, Palette.with_alpha(Palette.AMBER, 0.8))
			y += 36
	return y


func _roster_has(roster: Array, id: String) -> bool:
	for rv in roster:
		if str((rv as Dictionary).get("id", "")) == id:
			return true
	return false


## H45 item 6: badge chips for a vuln chest in the real snapshot shape
## (server checks.py: kev = list of CVE ids, epss = 0..1 score, patch_now = bool).
static func vuln_badges(c: Dictionary) -> Array:
	var out: Array = []
	var kev: Variant = c.get("kev", null)
	if typeof(kev) == TYPE_ARRAY and not (kev as Array).is_empty():
		out.append("KEV")
	# NOTE: GDScript `or` yields a bool, so no `x or 0` defaulting here.
	var epss_raw: Variant = c.get("epss", 0)
	var epss := 0.0
	if typeof(epss_raw) == TYPE_FLOAT or typeof(epss_raw) == TYPE_INT:
		epss = float(epss_raw)
	if epss > 0.0:
		out.append("EPSS %.1f%%" % (epss * 100.0))
	if bool(c.get("patch_now", false)):
		out.append("PATCH NOW")
	return out


static func _fit_static(gl: Glyphs, s: String, w: float, size: int) -> String:
	if gl.text_w(s, size) <= w:
		return s
	var out := s
	while out.length() > 1 and gl.text_w(out + "..", size) > w:
		out = out.substr(0, out.length() - 1)
	return out + ".."


func _fit(s: String, w: float, size: int) -> String:
	if g.text_w(s, size) <= w:
		return s
	var out := s
	while out.length() > 1 and g.text_w(out + "..", size) > w:
		out = out.substr(0, out.length() - 1)
	return out + ".."


func _bar(r: Rect2, v: float, col: Color) -> void:
	_sv_layer.draw_rect(r, Palette.with_alpha(Palette.INK, 0.9))
	_sv_layer.draw_rect(r, Palette.with_alpha(col, 0.45), false, 1.0)
	var f := Rect2(r.position + Vector2(1, 1), Vector2(maxf(0.0, (r.size.x - 2) * clampf(v, 0.0, 1.0)), r.size.y - 2))
	_sv_layer.draw_rect(f, Palette.with_alpha(col, 0.85))
	_sv_layer.draw_rect(Rect2(f.position, Vector2(f.size.x, 1)), Palette.with_alpha(Palette.WHITE, 0.4))


func _feed_lines() -> Array:
	var out: Array = []
	var tail := feed.slice(maxi(0, feed.size() - 3))
	tail.reverse()
	for ev in tail:
		var e: Dictionary = ev
		var ty := str(e.get("type", ""))
		var col := Palette.TEAL
		if ty == "chest":
			col = Palette.AMBER
		elif ty == "verify":
			col = Palette.GREEN
		out.append([str(e.get("text", "")).to_upper(), col])
	if out.is_empty():
		out.append(["SCAN ACTIVE", Palette.GREEN])
		for av in model.agent_list():
			var a: Dictionary = av
			var b: Variant = a.get("bubble", null)
			if typeof(b) == TYPE_STRING and (b as String) != "" and (b as String) != "???":
				out.append(["%s: %s" % [str(a.get("name", "")), (b as String)], Palette.TEAL])
				break
		out.append(["%d FACTS MAPPED" % int(model.stats().get("facts", 0)), Palette.TEAL])
	return out.slice(0, 3)


func _draw_minimap(r: Rect2) -> void:
	_sv_layer.draw_rect(r, Palette.with_alpha(Palette.INK, 0.9))
	_sv_layer.draw_rect(r, Palette.with_alpha(Palette.CYAN, 0.5), false, 1.0)
	# world bounds in projected px
	var first := true
	var b := Rect2()
	for dv in model.district_list():
		var rb := Iso.rect_bounds(WorldModel.rect_of(dv as Dictionary))
		b = rb if first else b.merge(rb)
		first = false
	b = b.grow(80)
	var inner := r.grow_individual(-8, -22, -8, -8)
	var k := minf(inner.size.x / b.size.x, inner.size.y / b.size.y)
	var off := inner.get_center() - b.get_center() * k
	_minimap_world = Rect2(-off / k, inner.size / k)
	# blobby clouds for each district (deterministic)
	for dv in model.district_list():
		var d: Dictionary = dv
		var dr := WorldModel.rect_of(d)
		var ghost := str(d.get("state", "")) == "ghost"
		var prog := float(d.get("progress", 0.0))
		var rng := RandomNumberGenerator.new()
		rng.seed = hash(str(d.get("id", "")))
		var n := int(10 + dr.size.x * dr.size.y * 0.25)
		for i in range(n):
			var cell := dr.position + Vector2(rng.randf() * dr.size.x, rng.randf() * dr.size.y)
			var q := off + Iso.to_world(cell) * k
			var rad := rng.randf_range(0.7, 1.5) * k * Iso.TILE_W
			var a := (0.05 if ghost else 0.06 + 0.08 * prog)
			_sv_layer.draw_circle(q, rad, Color(0.75, 0.85, 0.92, a))
		var poly := PackedVector2Array()
		for cpt in [dr.position, Vector2(dr.end.x, dr.position.y), dr.end, Vector2(dr.position.x, dr.end.y), dr.position]:
			poly.append(off + Iso.to_world(cpt) * k)
		_sv_layer.draw_polyline(poly, Palette.with_alpha(Palette.CYAN, 0.25 if ghost else 0.6), 1.0, true)
	# threats as red dots, agents as cyan dots
	for cv in model.chest_list():
		var c: Dictionary = cv
		if str(c.get("severity", "")) in ["high", "critical"] and str(c.get("status", "")) in ["new", "opened", "reopened"]:
			var bb: Dictionary = model.buildings.get(str(c.get("building", "")), {})
			if not bb.is_empty():
				var q := off + Iso.to_world(Vector2(float(bb.get("x", 0)) + 0.5, float(bb.get("y", 0)) + 0.5)) * k
				_anim_data["pulse_dots"].append({"pos": q, "r": 2.5, "col": Palette.RED, "f": 4.0, "ph": 0.0})
	for av in model.agent_list():
		var a: Dictionary = av
		var q := off + Iso.to_world(Vector2(float(a.get("x", 0)), float(a.get("y", 0)))) * k
		_sv_layer.draw_circle(q, 2.2, Palette.CYAN_BRIGHT)
	_sv_layer.draw_rect(Rect2(r.position + Vector2(1, 1), Vector2(g.text_w("MAP ACQUISITION", 11) + 14, 20)), Palette.with_alpha(Palette.INK, 0.9))
	g.text(r.position + Vector2(8, 15), "MAP ACQUISITION", 11, Palette.AMBER)
	# camera viewport rect
	if map != null:
		var tl := map.screen_to_world(map.map_rect.position)
		var br := map.screen_to_world(map.map_rect.end)
		var vr := Rect2(off + tl * k, (br - tl) * k).intersection(r.grow_individual(-2, -22, -2, -2))
		_sv_layer.draw_rect(vr, Palette.with_alpha(Palette.WHITE, 0.08))
		_sv_layer.draw_rect(vr, Palette.WHITE, false, 1.0)


func _draw_chest_row(r: Rect2, c: Dictionary) -> void:
	var sev := str(c.get("severity", "info"))
	var status := str(c.get("status", ""))
	var col := Palette.sev_color(sev)
	var hov := r.has_point(_hover)
	var is_new := status in ["new", "reopened"]
	_sv_layer.draw_rect(r, Palette.with_alpha(col, 0.10 if hov else 0.04))
	_sv_layer.draw_rect(Rect2(r.position, Vector2(3, r.size.y)), col)
	if hov:
		_sv_layer.draw_rect(r, Palette.with_alpha(col, 0.6), false, 1.0)
	var ic := r.position + Vector2(20, r.size.y * 0.55)
	if sev in ["high", "critical"]:
		g.zoom = 1.0
		g.bug(ic, 7.0, col)
	else:
		g.chest_icon(ic, 7.5, col, 0.0)
	var tx := r.position.x + 38
	var tw := r.size.x - 44
	var tag := sev.to_upper()
	g.text(Vector2(tx, r.position.y + 14), tag, 11, col)
	var cx := tx + g.text_w(tag, 11) + 6
	var stx := status.replace("_", " ").to_upper()
	if is_new:
		stx = "NEW!"
	var chip_end := r.end.x - 12 - g.text_w(stx, 11)  # chips stop before the status text
	if WorldModel.is_ally_chest(c):
		cx = _chip(Vector2(cx, r.position.y + 3), "ON " + str(c.get("ally", "")).to_upper(), Palette.ALLY).end.x + 4
	if bool(c.get("hypothesis", false)):
		cx = _chip(Vector2(cx, r.position.y + 3), "HYPOTHESIS", Palette.with_alpha(Palette.AMBER, 0.8)).end.x + 4
	var ex: Variant = c.get("exposure", null)
	if typeof(ex) == TYPE_DICTIONARY:
		var es := Palette.exposure_style(str((ex as Dictionary).get("exposure", "")))
		if str(es[0]) != "" and cx + g.text_w(str(es[0]), 10) + 8 < chip_end:
			cx = _chip(Vector2(cx, r.position.y + 3), str(es[0]), es[1]).end.x + 4  # the next chip starts after it
	# H45 item 6: KEV / EPSS % / PATCH NOW badges from the real snapshot shape
	# (checks.py: kev = CVE id list, epss = 0..1 score, patch_now = bool).
	for bl in vuln_badges(c):
		var bw := g.text_w(str(bl), 10) + 12
		if cx + bw > chip_end:
			break
		var bcol := Palette.RED if str(bl) == "KEV" else (Palette.AMBER if str(bl).begins_with("EPSS") else Palette.GREEN)
		cx = _chip(Vector2(cx, r.position.y + 3), str(bl), bcol, str(bl) == "PATCH NOW").end.x + 4
	g.text(Vector2(r.end.x - 6 - g.text_w(stx, 11), r.position.y + 14), stx, 11, Palette.status_color(status))
	var title := str(c.get("title", ""))
	var dim := status in ["verified", "accepted"]
	g.text(Vector2(tx, r.position.y + 29), _fit(title, tw, 13), 13, Palette.TEXT_DIM if dim else Palette.WHITE)


func _gui_input(event: InputEvent) -> void:
	if event is InputEventMouseMotion:
		var hp := (event as InputEventMouseMotion).position
		if hp != _hover:
			_hover = hp
			_dirty = true  # H40 (c)
		var over := false
		for rv in _rows:
			if ((rv as Dictionary)["rect"] as Rect2).has_point(_hover):
				over = true
		mouse_default_cursor_shape = Control.CURSOR_POINTING_HAND if over or _minimap_rect.has_point(_hover) else Control.CURSOR_ARROW
	elif event is InputEventMouseButton and (event as InputEventMouseButton).pressed:
		var mb := event as InputEventMouseButton
		if mb.button_index == MOUSE_BUTTON_WHEEL_UP:
			_scroll = maxi(0, _scroll - 1)
			_dirty = true  # H40 (c)
		elif mb.button_index == MOUSE_BUTTON_WHEEL_DOWN:
			_scroll = mini(_max_scroll, _scroll + 1)
			_dirty = true  # H40 (c)
		elif mb.button_index == MOUSE_BUTTON_LEFT:
			if _minimap_rect.has_point(mb.position) and _minimap_world.size.x > 0:
				var u := (mb.position - _minimap_rect.grow_individual(-8, -22, -8, -8).position) / _minimap_rect.grow_individual(-8, -22, -8, -8).size
				minimap_jump.emit(_minimap_world.position + _minimap_world.size * u)
				return
			if _switch_rect.has_point(mb.position):
				switch_server.emit()
				return
			for rv in _rows:
				var row: Dictionary = rv
				if (row["rect"] as Rect2).has_point(mb.position):
					if row["kind"] == "menu":
						menu_requested.emit()
					elif row["kind"] == "tab":
						if _tab != str(row["id"]):
							_tab = str(row["id"])
							_scroll = 0
							_dirty = true  # H40 (c)
					elif row["kind"] == "filter":
						_chest_filter = str(row["id"])
						_scroll = 0
						_dirty = true  # H40 (c)
					elif row["kind"] == "question":
						question_selected.emit(str(row["id"]))
					elif row["kind"] == "chest_group":  # H48 item 3: expand/collapse the group
						var grp := str(row["id"])
						_chest_groups_open[grp] = not bool(_chest_groups_open.get(grp, false))
						_dirty = true  # H40 (c)
					elif row["kind"] == "shape_approve":  # H48 item 3: approve the group = approve the shape
						_approve_shape_group(str(row["id"]))
					elif row["kind"] == "profile_btn":  # H48 item 4: the group's per-type profile
						_open_profile(str(row["id"]))
					elif row["kind"] == "proposal":
						proposal_selected.emit(str(row["id"]))
					elif row["kind"] == "btn":
						var pid := str(row["id"]).get_slice("|", 0)
						var act := str(row["id"]).get_slice("|", 1)
						if act == "jump":
							ally_jump.emit(pid)
						elif act == "open":
							pairing_open.emit(pid)
						else:
							peer_command.emit(pid, act)
					elif row["kind"] == "chest":
						chest_selected.emit(str(row["id"]))
					elif row["kind"] == "address":
						address_selected.emit(str(row["id"]))
					elif row["kind"] == "crew":
						var rid := str(row["id"])
						if rid == _selected and model != null and model.agents.has(rid):
							agent_selected.emit(rid)
						_selected = rid
						_dirty = true  # H40 (c)
					else:
						agent_selected.emit(str(row["id"]))
					return
		accept_event()


func _notification(what: int) -> void:
	if what == NOTIFICATION_MOUSE_EXIT:
		_hover = Vector2(-1, -1)
		_dirty = true  # H40 (c)
