class_name GameMenu
extends BlueprintOverlay
## The blueprint game menu (docs/GAME_SYSTEMS.md §1). Esc or the rail's
## menu button opens it. Pages draw into a clipped canvas and scroll.

signal open_question(proposal_id: String)
signal peer_command(peer_id: String, action: String)
signal ally_jump(peer_id: String)
signal pairing_open(peer_id: String)
signal display_changed(prefs: Dictionary)

const PAGES := [["resume", "RESUME"], ["crew", "CREW"], ["quests", "QUESTS"], ["rulebook", "RULEBOOK"], ["wall", "WALL OF SEALED"], ["questions", "QUESTIONS"], ["multiplayer", "MULTIPLAYER"], ["servers", "SERVERS"], ["settings", "SETTINGS"], ["help", "HELP"], ["about", "ABOUT"]]

var _model: WorldModel = null
## H38 item 2: the owner assigns this on every world update; queue the redraw
## here so the menu no longer needs the base class's per-frame redraw.
var model: WorldModel:
	set(v):
		_model = v
		queue_redraw()
	get:
		return _model
var client: WorldClient = null
var prefs: Dictionary = DisplayPrefs.DEFAULTS.duplicate()
var _page := "crew"
## H38 item 2: pages are switched from outside (button handlers, owner code);
## queue the redraw here so the menu never needs the base class's per-frame
## redraw.
var page: String:
	set(v):
		_page = v
		queue_redraw()
	get:
		return _page
var _sel := 1
var _panel := Rect2()
var _content := Rect2()
var _canvas: Control = null
var _plate: Control = null
var _sprites: Array = []
var _phits: Array = []  # page hits, menu coords: {rect, kind, id}
var _scroll: Dictionary = {}
var _page_h := 0.0
var _crew_sel := ""
var form: SettingsForm = null
var _set_section := ""
var _save_msg := ""
var _save_ok := true
var _busy := ""
var _sec_user := false
var _lan_msg := ""  # the human picked a settings tab
# "Add a game by address" box on the MULTIPLAYER page (H9b). A real Control so
# the line edit captures typing and the ADD button captures clicks.
var addby: Control = null
var _mp_text: LineEdit = null
var _mp_seeds: Array = []
var _mp_loaded := false
# H21: the address we just dialed, so the page can say "no reply yet" after ~15 s.
var _mp_wait_addr := ""
var _mp_wait_host := ""
var _mp_wait_t := 0.0
# H36: SERVERS page - the add-a-server box, the cached recent list, and a
# one-per-open settings fetch so "games on your network" is never stale-empty.
var srvadd: Control = null
var _srv_text: LineEdit = null
var _srv_recent: Array = []
var _srv_loaded := false
var _srv_msg := ""  # H36: why the last switch failed, shown on the page
var _srv_state_msg := ""  # H36: last status message, for the THIS PC status line
var _srv_trust: CheckBox = null  # H36: trust self-signed (own network only)
var _srv_tok: LineEdit = null  # H36: optional per-server admin token
var _status_bound := false  # H36: menu.client arrives from blueprint_main, bind lazily


func _ready() -> void:
	super._ready()
	visible = false
	_canvas = Control.new()
	_canvas.clip_contents = true
	_canvas.mouse_filter = Control.MOUSE_FILTER_IGNORE
	_canvas.draw.connect(_draw_page)
	add_child(_canvas)
	_plate = Control.new()
	_plate.mouse_filter = Control.MOUSE_FILTER_IGNORE
	_plate.texture_filter = CanvasItem.TEXTURE_FILTER_NEAREST
	_plate.draw.connect(func() -> void:
		for sv in _sprites:
			_plate.draw_texture_rect(sv[0], sv[1], false, sv[2]))
	_canvas.add_child(_plate)
	form = SettingsForm.new()
	form.visible = false
	form.local_changed.connect(_on_local)
	form.test_llm.connect(_on_test_llm)
	add_child(form)
	# Add-a-game-by-address box: a line edit + ADD button, laid out above the
	# multiplayer canvas (see _draw) so it is visible and captures input.
	addby = Control.new()
	addby.visible = false
	addby.mouse_filter = Control.MOUSE_FILTER_IGNORE
	_mp_text = LineEdit.new()
	_mp_text.placeholder_text = "host or host:port (default 8098)"
	_mp_text.mouse_filter = Control.MOUSE_FILTER_STOP
	_mp_text.size = Vector2(240, 26)
	addby.add_child(_mp_text)
	var _ab := Button.new()
	_ab.text = "ADD"
	_ab.mouse_filter = Control.MOUSE_FILTER_STOP
	_ab.pressed.connect(_mp_add_seed)
	addby.add_child(_ab)
	add_child(addby)
	# H36: add-a-server box for the SERVERS page - same pattern as addby.
	# The pressed wiring lands with the page actions; the band is the
	# "ADD A SERVER" row of the page.
	srvadd = Control.new()
	srvadd.visible = false
	srvadd.mouse_filter = Control.MOUSE_FILTER_IGNORE
	var _sl := Label.new()
	_sl.text = "ADD A SERVER"
	_sl.add_theme_font_size_override("font_size", 12)
	_sl.modulate = Palette.AMBER
	_sl.position = Vector2(0, 2)
	_sl.size = Vector2(160, 16)
	srvadd.add_child(_sl)
	_srv_text = LineEdit.new()
	_srv_text.placeholder_text = "address of another server, e.g. https://192.168.1.20:8099"
	_srv_text.mouse_filter = Control.MOUSE_FILTER_STOP
	srvadd.add_child(_srv_text)
	var _sbtn := Button.new()
	_sbtn.text = "ADD"
	_sbtn.mouse_filter = Control.MOUSE_FILTER_STOP
	_sbtn.pressed.connect(_srv_add_dial)
	srvadd.add_child(_sbtn)
	# H36: trust box + optional per-server token (brief: ADD A SERVER row).
	_srv_trust = CheckBox.new()
	_srv_trust.text = "TRUST SELF-SIGNED (OWN NETWORK ONLY)"
	_srv_trust.add_theme_font_size_override("font_size", 10)
	_srv_trust.mouse_filter = Control.MOUSE_FILTER_STOP
	srvadd.add_child(_srv_trust)
	_srv_tok = LineEdit.new()
	_srv_tok.placeholder_text = "admin token for this server (optional)"
	_srv_tok.add_theme_font_size_override("font_size", 11)
	_srv_tok.mouse_filter = Control.MOUSE_FILTER_STOP
	srvadd.add_child(_srv_tok)
	add_child(srvadd)


func open(p: String = "") -> void:
	if p != "":
		page = p
	_srv_recent = WorldClient.recent_servers()  # H36: fresh list every open
	_srv_msg = ""
	queue_redraw()  # H38 item 2: the fresh list needs a repaint
	if client != null and not _status_bound:
		_status_bound = true
		client.status_changed.connect(_on_client_status)
	for i in range(PAGES.size()):
		if PAGES[i][0] == page:
			_sel = i
	visible = true
	t = 0.0
	if page == "settings":
		_load_settings()


func close() -> void:
	visible = false
	form.visible = false


func _load_settings() -> void:
	if client == null:
		return
	client.fetch_settings(func(_ok: bool) -> void: _refresh_form())
	_refresh_form()


func _refresh_form() -> void:
	if client == null:
		return
	var data: Dictionary = client.settings if not client.settings.is_empty() else {"schema": [], "values": {}, "can_edit": false}
	var keep_dirty := form.dirty.duplicate()
	form.load_data(data, DisplayPrefs.section(), DisplayPrefs.as_values(prefs))
	for k in keep_dirty.keys():
		form.dirty[k] = keep_dirty[k]
	if not _sec_user and not client.settings.is_empty():
		_set_section = ""
	if _set_section == "" or form.sections.filter(func(s: Dictionary) -> bool: return str(s.get("id", "")) == _set_section).is_empty():
		_set_section = str((form.sections[0] as Dictionary).get("id", "")) if not form.sections.is_empty() else ""
	form.section_id = _set_section
	queue_redraw()  # tabs + hit rects come from form.sections: repaint when they change


func _on_local(key: String, value: Variant) -> void:
	prefs[key.trim_prefix("display.")] = value
	prefs = DisplayPrefs.sanitize(prefs)
	DisplayPrefs.save_prefs(prefs)
	display_changed.emit(prefs)
	queue_redraw()


func _on_test_llm() -> void:
	client.llm_test(func(ok: bool, d: Dictionary, code: int) -> void:
		if ok and bool(d.get("ok", false)):
			form.llm_result = "OK: %s answered in %d ms" % [str(d.get("model", "model")), int(d.get("latency_ms", 0))]
			form.llm_result_ok = true
		else:
			form.llm_result = "FAILED: %s" % str(d.get("error", "HTTP %d" % code))
			form.llm_result_ok = false)


func _save() -> void:
	if form.dirty.is_empty():
		return
	_busy = "save"
	_save_msg = "SAVING..."
	client.put_settings(form.dirty.duplicate(), func(ok: bool, d: Dictionary, code: int) -> void:
		_busy = ""
		if ok and bool(d.get("ok", true)):
			_save_ok = true
			_save_msg = "SAVED"
			form.dirty.clear()
			form.errors.clear()
			if typeof(d.get("values", null)) == TYPE_DICTIONARY:
				form.values.merge(d["values"], true)
			if typeof(d.get("restart_required", null)) == TYPE_ARRAY:
				form.restart_keys = d["restart_required"]
			form._sync_edits()
		else:
			_save_ok = false
			var errs: Variant = d.get("errors", {})
			if typeof(errs) == TYPE_DICTIONARY:
				for k in (errs as Dictionary).keys():
					form.errors[k] = (errs as Dictionary)[k]
			_save_msg = "NOT SAVED: " + (str((errs as Dictionary).get("_", "fix the fields marked in red")) if typeof(errs) == TYPE_DICTIONARY else str(d.get("error", "HTTP %d" % code)))
			if code == 403:
				_save_msg = "NOT SAVED: THIS SCREEN IS NOT ADMIN (ASK THE HOST FOR THE ADMIN LINK)")


# ---------------------------------------------------------------- frame

func _draw() -> void:
	begin_draw()
	var vs := size
	draw_rect(Rect2(Vector2.ZERO, vs), Palette.SHADE)
	var pw := minf(1120.0, vs.x - 28.0)
	var ph := minf(740.0, vs.y - 24.0)
	_panel = Rect2(Vector2(round((vs.x - pw) * 0.5), round((vs.y - ph) * 0.5)), Vector2(pw, ph))
	frame(_panel, Palette.CYAN)
	var nav_w := 190.0 if pw > 900 else 160.0
	var x := _panel.position.x + 18
	var y := _panel.position.y + 36
	g.text(Vector2(x, y), "ESCAPISH", 22, Palette.CYAN)
	g.text(Vector2(x, y + 16), "GAME MENU", 10, Palette.TEXT_DIM)
	y += 34
	for i in range(PAGES.size()):
		var id: String = PAGES[i][0]
		var r := Rect2(x - 6, y, nav_w - 18, 32)
		var on := id == page
		var hov := r.has_point(_hover)
		if on or i == _sel:
			draw_rect(r, Palette.with_alpha(Palette.CYAN, 0.22 if on else 0.08))
		elif hov:
			draw_rect(r, Palette.with_alpha(Palette.CYAN, 0.08))
		if on:
			draw_rect(Rect2(r.position, Vector2(3, r.size.y)), Palette.CYAN_BRIGHT)
		var lab: String = PAGES[i][1]
		g.text(r.position + Vector2(14, 21), lab, 15, Palette.WHITE if on else Palette.TEXT)
		var badge := _badge(id)
		if badge != "":
			var bw := g.text_w(badge, 11) + 10
			var br := Rect2(r.end.x - bw - 6, r.position.y + 8, bw, 16)
			draw_rect(br, Palette.AMBER)
			g.text(br.position + Vector2(5, 12), badge, 11, Palette.INK)
		button(r, "", Palette.CYAN, "nav:" + id, true)
		y += 36
	g.text(Vector2(x, _panel.end.y - 34), "ESC: CLOSE", 10, Palette.TEXT_DIM)
	g.text(Vector2(x, _panel.end.y - 20), "UP/DOWN + ENTER: NAVIGATE", 10, Palette.TEXT_DIM)
	draw_line(Vector2(_panel.position.x + nav_w, _panel.position.y + 14), Vector2(_panel.position.x + nav_w, _panel.end.y - 14), Palette.with_alpha(Palette.CYAN, 0.35), 1.0)
	# page header
	var cx := _panel.position.x + nav_w + 22
	var cw := _panel.end.x - cx - 22
	g.text(Vector2(cx, _panel.position.y + 38), _title(page), 20, Palette.WHITE)
	button(Rect2(_panel.end.x - 22 - button_w("CLOSE", 12), _panel.position.y + 16, button_w("CLOSE", 12), 28), "CLOSE", Palette.CYAN, "close", true, 12)
	var top := _panel.position.y + 56
	var foot := 0.0
	if page == "settings":
		top = _settings_header(Vector2(cx, top), cw)
		foot = 52.0
		_settings_footer(Rect2(cx, _panel.end.y - 48, cw, 36))
	_content = Rect2(cx, top, cw, _panel.end.y - top - 16 - foot)
	form.visible = page == "settings"
	_canvas.visible = page != "settings"
	addby.visible = page == "multiplayer"
	srvadd.visible = page == "servers"
	if page == "settings":
		form.position = _content.position
		form.size = _content.size
	elif page == "multiplayer":
		if not _mp_loaded:
			_mp_loaded = true
			_load_multiplayer()
		addby.position = _content.position
		addby.size = Vector2(cw, 60.0)
		_mp_text.position = Vector2(0, 17)
		_mp_text.size = Vector2(240, 26)
		for cb in addby.get_children():
			if cb is Button:
				cb.position = Vector2(248, 17)
				cb.size = Vector2(64, 26)
		_canvas.position = _content.position + Vector2(0, 60)
		_canvas.size = Vector2(cw, _content.size.y - 60)
		_plate.size = _canvas.size
		# H32: keep the canvas in step with the model while the page is open;
		# without this, _phits kept the hit rects of the previous snapshot
		# after a peer state change.
		_canvas.queue_redraw()
	elif page == "servers":
		if not _srv_loaded:
			_srv_loaded = true
			if client != null:
				client.fetch_settings(func(_ok: bool) -> void: queue_redraw())
		srvadd.position = _content.position
		srvadd.size = Vector2(cw, 92.0)
		for cb in srvadd.get_children():
			if cb == _srv_trust:
				cb.position = Vector2(0, 50)
				cb.size = Vector2(minf(252.0, cw), 24)
			elif cb == _srv_tok:
				cb.position = Vector2(minf(258.0, cw - 150.0), 50)
				cb.size = Vector2(maxf(120.0, cw - minf(258.0, cw - 150.0) - 8.0), 24)
			elif cb is LineEdit:
				cb.position = Vector2(0, 20)
				cb.size = Vector2(260, 26)
			elif cb is Button:
				cb.position = Vector2(268, 20)
				cb.size = Vector2(64, 26)
		_canvas.position = _content.position + Vector2(0, 92)
		_canvas.size = Vector2(cw, _content.size.y - 92)
		_plate.size = _canvas.size
		_canvas.queue_redraw()
	else:
		_mp_loaded = false
		_srv_loaded = false
		_canvas.position = _content.position
		_canvas.size = _content.size
		_plate.size = _content.size
		_canvas.queue_redraw()


func _title(p: String) -> String:
	for pv in PAGES:
		if pv[0] == p:
			return str(pv[1])
	return p.to_upper()


func _badge(id: String) -> String:
	if model == null:
		return ""
	match id:
		"questions":
			return str(model.questions().size()) if not model.questions().is_empty() else ""
		"rulebook":
			var pend: Array = model.rulebook().get("pending", []) if typeof(model.rulebook().get("pending", [])) == TYPE_ARRAY else []
			return str(pend.size()) if not pend.is_empty() else ""
		"multiplayer":
			return "!" if not model.pairing_peer().is_empty() else ""
		"settings":
			var rr: Array = model.settings_meta().get("restart_required", []) if typeof(model.settings_meta().get("restart_required", [])) == TYPE_ARRAY else []
			return "!" if not rr.is_empty() else ""
	return ""


# ---------------------------------------------------------------- settings chrome

func _settings_header(at: Vector2, w: float) -> float:
	var y := at.y
	var sx := at.x
	for sv in form.sections:
		var sd: Dictionary = sv
		var id := str(sd.get("id", ""))
		var lab := str(sd.get("title", id))
		var bw := g.text_w(lab, 11) + 16
		if sx + bw > at.x + w:
			sx = at.x
			y += 28
		var r := Rect2(sx, y, bw, 24)
		var on := id == _set_section
		var col := Palette.ALLY if bool(sd.get("local", false)) else Palette.CYAN
		draw_rect(r, Palette.with_alpha(col, 0.25 if on else (0.1 if r.has_point(_hover) else 0.03)))
		draw_rect(r, Palette.with_alpha(col, 1.0 if on else 0.4), false, 1.0)
		g.text(r.position + Vector2(8, 16), lab, 11, Palette.WHITE if on else col)
		_buttons.append({"rect": r, "id": "sec:" + id, "enabled": true})
		sx += bw + 6
	y += 32
	# help + advanced toggle
	var sec := {}
	for sv in form.sections:
		if str((sv as Dictionary).get("id", "")) == _set_section:
			sec = sv
	var help := str(sec.get("help", ""))
	if form.has_advanced():
		var lab2 := "HIDE ADVANCED" if form.show_advanced else "SHOW ADVANCED"
		button(Rect2(at.x + w - button_w(lab2, 11), y - 4, button_w(lab2, 11), 22), lab2, Palette.TEXT_DIM, "adv", true, 11)
	if help != "":
		g.text(Vector2(at.x, y + 10), Rail._fit_static(g, help, w - 140, 12), 12, Palette.TEXT_DIM)
	y += 22
	var offline := client == null or client.source != "live"
	if offline:
		_notice(Vector2(at.x, y), w, "OFFLINE DEMO: connect to a world server to change its settings. DISPLAY settings still work here.", Palette.AMBER)
		y += 30
	elif not form.can_edit and not bool(sec.get("local", false)):
		_notice(Vector2(at.x, y), w, "READ-ONLY: ask the host for the admin link (https://<server>/#admin=...)%s." % ("" if WorldClient.is_web() else ", or paste the admin token on the CONNECT screen"), Palette.AMBER)
		y += 30
	if not form.restart_keys.is_empty():
		var rr := Rect2(at.x, y, w, 30)
		draw_rect(rr, Palette.with_alpha(Palette.AMBER, 0.14))
		draw_rect(rr, Palette.AMBER, false, 1.2)
		var keys := ", ".join(PackedStringArray(form.restart_keys.map(func(k: Variant) -> String: return str(k))))
		g.text(rr.position + Vector2(10, 20), Rail._fit_static(g, "RESTART REQUIRED: " + keys, w - 190, 12), 12, Palette.AMBER)
		if form.can_edit:
			var lab3 := "RESTARTING..." if _busy == "restart" else "RESTART SERVER"
			button(Rect2(rr.end.x - button_w(lab3, 11) - 4, y + 4, button_w(lab3, 11), 22), lab3, Palette.AMBER, "restart", _busy == "", 11)
		y += 36
	return y


func _notice(at: Vector2, w: float, text: String, col: Color) -> void:
	var r := Rect2(at, Vector2(w, 24))
	draw_rect(r, Palette.with_alpha(col, 0.10))
	draw_rect(Rect2(at, Vector2(3, 24)), col)
	g.text(at + Vector2(10, 16), Rail._fit_static(g, text, w - 14, 12), 12, col)


func _settings_footer(r: Rect2) -> void:
	var n := form.dirty.size()
	if n > 0 and form.can_edit:
		var lab := "SAVE CHANGES (%d)" % n
		button(Rect2(r.position.x, r.position.y, button_w(lab, 14), 34), lab, Palette.TEAL, "save", _busy == "", 14)
		button(Rect2(r.position.x + button_w(lab, 14) + 10, r.position.y, button_w("DISCARD", 13), 34), "DISCARD", Palette.TEXT_DIM, "discard", true, 13)
	if _save_msg != "":
		g.text(Vector2(r.position.x + (300 if n > 0 else 0), r.position.y + 22), Rail._fit_static(g, _save_msg, r.size.x - 300, 12), 12, Palette.GREEN if _save_ok else Palette.RED)


# ---------------------------------------------------------------- pages (canvas)

func _cv() -> Control:
	return _canvas


func _draw_page() -> void:
	_sprites.clear()
	_phits.clear()
	_plate.queue_redraw()
	g.ci = _canvas
	var w := _content.size.x - 10
	var sc := float(_scroll.get(page, 0.0))
	var y := -sc
	if model == null and page != "servers":  # H36: SERVERS works with no world
		g.text(Vector2(0, 20), "NO WORLD LOADED", 14, Palette.TEXT_DIM)
		g.ci = self
		return
	match page:
		"resume":
			y = _p_resume(y, w)
		"crew":
			y = _p_crew(y, w)
		"quests":
			y = _p_quests(y, w)
		"rulebook":
			y = _p_rulebook(y, w)
		"wall":
			y = _p_wall(y, w)
		"questions":
			y = _p_questions(y, w)
		"multiplayer":
			y = _p_multiplayer(y, w)
		"servers":
			y = _p_servers(y, w)
		"help":
			y = _p_help(y, w)
		"about":
			y = _p_about(y, w)
	_page_h = y + sc
	var maxs := maxf(0.0, _page_h - _content.size.y)
	if sc > maxs:
		_scroll[page] = maxs
	if _page_h > _content.size.y:
		var th := _content.size.y * _content.size.y / _page_h
		_canvas.draw_rect(Rect2(_content.size.x - 4, 0, 3, _content.size.y), Palette.with_alpha(Palette.CYAN, 0.12))
		_canvas.draw_rect(Rect2(_content.size.x - 4, (_content.size.y - th) * sc / maxf(1.0, maxs), 3, th), Palette.CYAN)
	g.ci = self


func _ctext(p: Vector2, s: String, fs: int, col: Color) -> void:
	if p.y > -fs and p.y < _content.size.y + fs:
		g.text(p, s, fs, col)


func _para(at: Vector2, s: String, w: float, fs: int, col: Color) -> float:
	var y := at.y
	for ln in g.wrap_plain(s, w, fs):
		y += fs + 5
		_ctext(Vector2(at.x, y), str(ln), fs, col)
	return y


func _sprite(persona: String, at: Vector2, max_h: float, sil: bool = false, mod: Color = Color.WHITE) -> Vector2:
	var tex := Sprites.texture(persona, false, sil)
	var ts := tex.get_size()
	var k := maxf(1.0, floorf(max_h / ts.y))
	_sprites.append([tex, Rect2(at.round(), ts * k), mod])
	return ts * k


func _pbtn(r: Rect2, label: String, col: Color, kind: String, id: String, enabled: bool = true) -> void:
	# H32: buttons are drawn onto _canvas, so hit rects must live in the same
	# space. The multiplayer page parks _canvas 60px below _content (the
	# add-by band); rects keyed to _content answered 60px above the drawn
	# button, which is why PAIR / JUMP TO CITY "did not take clicks".
	var mr := Rect2(r.position + _canvas.position, r.size)
	var vis := Rect2(_canvas.position, _canvas.size)
	var hov := enabled and mr.has_point(_hover)
	var c := col if enabled else Palette.with_alpha(Palette.TEXT_DIM, 0.4)
	_canvas.draw_rect(r, Palette.with_alpha(c, 0.25 if hov else 0.08))
	_canvas.draw_rect(r, c, false, 1.0)
	g.text(r.position + Vector2((r.size.x - g.text_w(label, 11)) * 0.5, r.size.y * 0.5 + 4), label, 11, Palette.WHITE if hov else c)
	if enabled and mr.intersects(vis):
		_phits.append({"rect": mr, "kind": kind, "id": id})


func _pchip(at: Vector2, text: String, col: Color, filled: bool = false) -> Rect2:
	var r := Rect2(at.round(), Vector2(g.text_w(text, 10) + 8, 15))
	_canvas.draw_rect(r, Palette.with_alpha(col, 0.9 if filled else 0.12))
	_canvas.draw_rect(r, col, false, 1.0)
	g.text(r.position + Vector2(4, 11), text, 10, Palette.INK if filled else col)
	return r


func _section(y: float, w: float, title: String, x0: float = 0.0) -> float:
	y += 22
	_ctext(Vector2(x0, y), title, 13, Palette.AMBER)
	_canvas.draw_line(Vector2(x0 + g.text_w(title, 13) + 8, y - 4), Vector2(w, y - 4), Palette.with_alpha(Palette.AMBER, 0.25), 1.0)
	return y + 6


static func _num_str(v: Variant) -> String:
	if typeof(v) in [TYPE_INT, TYPE_FLOAT] and is_equal_approx(float(v), round(float(v))):
		return str(int(v))
	return str(v)


func _p_resume(y: float, w: float) -> float:
	y = _para(Vector2(0, y), "The crew keeps exploring while this menu is open. Press ESC or RESUME to go back to the map.", w, 14, Palette.TEXT)
	_pbtn(Rect2(0, y + 16, 160, 36), "RESUME", Palette.CYAN, "resume", "")
	return y + 60


func _p_crew(y: float, w: float) -> float:
	var roster := model.roster()
	if _crew_sel == "" and not roster.is_empty():
		_crew_sel = str((roster[0] as Dictionary).get("id", ""))
	# left list
	var lw := 200.0
	var ly := y
	for rv in roster:
		var r: Dictionary = rv
		var id := str(r.get("id", ""))
		var persona := str(r.get("persona", ""))
		var rec := bool(r.get("recruited", true))
		var a: Dictionary = model.agents.get(id, {})
		var row := Rect2(0, ly, lw, 40)
		var on := id == _crew_sel
		var col := Sprites.sig(persona)
		_canvas.draw_rect(row, Palette.with_alpha(col if rec else Palette.TEXT_DIM, 0.18 if on else 0.04))
		if on:
			_canvas.draw_rect(Rect2(row.position, Vector2(3, 40)), col)
		_sprite(persona, Vector2(8, ly + 4), 32.0, not rec)
		_ctext(Vector2(48, ly + 17), Rail._fit_static(g, str(r.get("name", "")).to_upper(), lw - 56, 12), 12, col if rec else Palette.TEXT_DIM)
		_ctext(Vector2(48, ly + 32), ("LEVEL %d" % int(a.get("level", 0))) if rec else "NOT YET RECRUITED", 10, Palette.TEXT_DIM)
		_phits.append({"rect": Rect2(row.position + _content.position, row.size), "kind": "crew", "id": id})
		ly += 44
	# detail
	var dx := lw + 20
	var dw := w - dx
	var sel: Dictionary = {}
	for rv in roster:
		if str((rv as Dictionary).get("id", "")) == _crew_sel:
			sel = rv
	if sel.is_empty():
		return ly
	var a2: Dictionary = model.agents.get(_crew_sel, {})
	var persona2 := str(sel.get("persona", ""))
	var col2 := Sprites.sig(persona2)
	var rec2 := bool(sel.get("recruited", true))
	var ps := _sprite(persona2, Vector2(dx, y), 72.0, not rec2)
	var tx := dx + ps.x + 16
	# H41 item 3a: fit the crew detail lines so long names/hints stay on the page
	var av_w := maxf(60.0, w - tx - 8.0)
	_ctext(Vector2(tx, y + 22), Rail._fit_static(g, str(sel.get("name", "")).to_upper(), av_w, 20), 20, col2)
	_ctext(Vector2(tx, y + 40), Rail._fit_static(g, "ROLE: %s" % WorldModel.role_tag(str(sel.get("role", ""))), av_w, 11), 11, Palette.TEXT_DIM)
	if rec2:
		var xp := float(a2.get("xp", 0))
		var lvl := int(a2.get("level", WorldModel.level_for(xp)))
		_ctext(Vector2(tx, y + 60), Rail._fit_static(g, "LEVEL %d   %d XP" % [lvl, int(xp)], av_w, 13), 13, Color("#fff6a0"))
		var bar := Rect2(tx, y + 66, minf(260.0, dw - ps.x - 16), 6)
		_canvas.draw_rect(bar, Palette.with_alpha(Palette.INK, 0.9))
		_canvas.draw_rect(Rect2(bar.position, Vector2(bar.size.x * WorldModel.xp_progress(xp), 6)), Color("#fff6a0"))
	else:
		_ctext(Vector2(tx, y + 60), Rail._fit_static(g, "LOCKED - " + str(sel.get("hint", "not yet recruited")).to_upper(), av_w, 11), 11, Palette.AMBER)
	# enable toggle (roles via settings)
	var roles_f := form.field("roles") if form != null else {}
	if not roles_f.is_empty():
		var on_list: Array = form.cur("roles") if typeof(form.cur("roles")) == TYPE_ARRAY else []
		var role := str(sel.get("role", ""))
		var on2 := role in on_list
		var lab := "ENABLED" if on2 else "DISABLED"
		_pbtn(Rect2(dw + dx - 120, y + 4, 120, 26), lab, Palette.TEAL if on2 else Palette.TEXT_DIM, "role_toggle", role, form.can_edit)
		if not form.can_edit:
			_ctext(Vector2(dw + dx - 120, y + 44), "ADMIN ONLY", 9, Palette.TEXT_DIM)
	y += maxf(ps.y, 76.0) + 6
	var pb: Dictionary = a2.get("playbook", {}) if typeof(a2.get("playbook", {})) == TYPE_DICTIONARY else {}
	if not pb.is_empty():
		y = _section(y, w, "MISSION", dx)
		y = _para(Vector2(dx, y), str(pb.get("mission", "")), dw, 14, Palette.TEXT)
		var qs: Array = pb.get("questions", []) if typeof(pb.get("questions", [])) == TYPE_ARRAY else []
		if not qs.is_empty():
			y = _section(y, w, "QUESTIONS IT ASKS", dx)
			for q in qs:
				y = _para(Vector2(dx, y), "- " + str(q), dw, 13, Palette.TEXT)
		var perks: Array = pb.get("perks", []) if typeof(pb.get("perks", [])) == TYPE_ARRAY else []
		if not perks.is_empty():
			y = _section(y, w, "PERKS", dx)
			for pv in perks:
				var p: Dictionary = pv if typeof(pv) == TYPE_DICTIONARY else {"text": str(pv)}
				var unl := bool(p.get("unlocked", false))
				y += 4
				_pchip(Vector2(dx, y + 2), "L%d" % int(p.get("level", 0)), Color("#fff6a0") if unl else Palette.TEXT_DIM, unl)
				var yy := _para(Vector2(dx + 40, y - 3), str(p.get("text", "")) + ("" if unl else "  (LOCKED)"), dw - 40, 13, Palette.TEXT if unl else Palette.TEXT_DIM)
				y = maxf(yy, y + 18)
	elif rec2:
		y = _section(y, w, "MISSION", dx)
		y = _para(Vector2(dx, y), "No playbook from the server yet.", dw, 13, Palette.TEXT_DIM)
	var st: Dictionary = a2.get("stats", {}) if typeof(a2.get("stats", {})) == TYPE_DICTIONARY else {}
	if not st.is_empty():
		y = _section(y, w, "EFFECTIVENESS", dx)
		var keys := ["approved", "rejected", "denied", "learned", "confirmed", "refuted", "novel"]
		var colw := dw / 4.0
		for i in range(keys.size()):
			var kx := dx + colw * (i % 4)
			var ky := y + 18 + int(i / 4) * 36
			_ctext(Vector2(kx, ky), str(keys[i]).to_upper(), 10, Palette.TEXT_DIM)
			var v: Variant = st.get(keys[i], 0)
			_ctext(Vector2(kx, ky + 18), str(int(v)) if typeof(v) in [TYPE_INT, TYPE_FLOAT] else str(v), 16, Palette.AMBER)
		y += 18 + ceil(keys.size() / 4.0) * 36
	var nb: Array = a2.get("notebook", []) if typeof(a2.get("notebook", [])) == TYPE_ARRAY else []
	if not nb.is_empty():
		y = _section(y, w, "NOTEBOOK", dx)
		for n in nb:
			y = _para(Vector2(dx, y), "- " + (str((n as Dictionary).get("text", n)) if typeof(n) == TYPE_DICTIONARY else str(n)), dw, 13, Palette.TEXT_DIM)
	# H27 item 3: research coverage line, from the server snapshot (WORLD_CONTRACT "research")
	var resv: Dictionary = model.snap.get("research", {}) if model != null and typeof(model.snap.get("research", {})) == TYPE_DICTIONARY else {}
	var srcs: Dictionary = resv.get("sources", {}) if typeof(resv.get("sources", {})) == TYPE_DICTIONARY else {}
	if not srcs.is_empty():
		var inv: Array = resv.get("inventory_only", []) if typeof(resv.get("inventory_only", [])) == TYPE_ARRAY else []
		var bits: Array = []
		for src in [["dpkg", "dpkg"], ["PyPI", "pypi"], ["containers", "containers"], ["snap", "snap"]]:
			if srcs.has(src[1]):
				bits.append(str(src[0]) + " " + _num_str(srcs[src[1]]) + (" (inventory only)" if inv.has(src[1]) else ""))
		y = _para(Vector2(0, y), "CVE search covers: " + ", ".join(bits) + ".", w, 13, Palette.TEXT_DIM)
	return maxf(y, ly) + 10


func _p_quests(y: float, w: float) -> float:
	var qs := model.quests()
	if qs.is_empty():
		return _para(Vector2(0, y), "No quests yet. The crew turns what it finds into short goals; completing one earns XP for the giver and the whole crew.", w, 14, Palette.TEXT_DIM)
	var ordered: Array = qs.filter(func(q: Dictionary) -> bool: return str(q.get("status", "")) == "active")
	ordered.append_array(qs.filter(func(q: Dictionary) -> bool: return str(q.get("status", "")) != "active"))
	var n_active := qs.filter(func(q: Dictionary) -> bool: return str(q.get("status", "")) == "active").size()
	_ctext(Vector2(0, y + 14), "%d ACTIVE (MAX 3)   %d FINISHED" % [n_active, qs.size() - n_active], 12, Palette.TEXT_DIM)
	y += 26
	for qv in ordered:
		var q: Dictionary = qv
		var st := str(q.get("status", "active"))
		var active := st == "active"
		var persona := str(q.get("giver", ""))
		var col := Sprites.sig(persona)
		var story := g.wrap_plain(str(q.get("story", "")), w - 90, 13)
		var h := 64.0 + story.size() * 18.0
		var card := Rect2(0, y, w, h)
		_canvas.draw_rect(card, Palette.with_alpha(col if active else Palette.TEXT_DIM, 0.07))
		_canvas.draw_rect(Rect2(card.position, Vector2(3, h)), col if active else Palette.TEXT_DIM)
		_sprite(persona, Vector2(12, y + 10), 40.0, false, Color(1, 1, 1, 1.0 if active else 0.5))
		_ctext(Vector2(70, y + 22), Rail._fit_static(g, str(q.get("title", "")), w - 300, 16), 16, Palette.WHITE if active else Palette.TEXT_DIM)
		var sc: Color = {"active": Palette.CYAN, "done": Palette.GREEN, "abandoned": Palette.TEXT_DIM}.get(st, Palette.TEXT_DIM)
		var chip := _pchip(Vector2(w - 12 - g.text_w(st.to_upper(), 10) - 8, y + 10), st.to_upper(), sc, st == "done")
		_ctext(Vector2(chip.position.x - g.text_w("+%d XP" % int(q.get("reward_xp", 0)), 11) - 10, y + 21), "+%d XP" % int(q.get("reward_xp", 0)), 11, Color("#fff6a0"))
		var yy := y + 26
		for ln in story:
			yy += 18
			_ctext(Vector2(70, yy), str(ln), 13, Palette.TEXT)
		var pr: Array = q.get("progress", [0, 1]) if typeof(q.get("progress", [0, 1])) == TYPE_ARRAY else [0, 1]
		var a := float(pr[0]) if pr.size() > 0 else 0.0
		var b := maxf(1.0, float(pr[1]) if pr.size() > 1 else 1.0)
		var bar := Rect2(70, yy + 12, w - 260, 8)
		_canvas.draw_rect(bar, Palette.with_alpha(Palette.INK, 0.9))
		_canvas.draw_rect(Rect2(bar.position, Vector2(bar.size.x * clampf(a / b, 0.0, 1.0), 8)), col if active else Palette.GREEN)
		_ctext(Vector2(bar.end.x + 10, yy + 20), "%d / %d" % [int(a), int(b)], 12, Palette.WHITE)
		if active:
			_pbtn(Rect2(w - 100, yy + 6, 90, 22), "ABANDON", Palette.TEXT_DIM, "quest_abandon", str(q.get("id", "")))
		y += h + 10
	return y


func _p_rulebook(y: float, w: float) -> float:
	var rb := model.rulebook()
	_ctext(Vector2(0, y + 18), "RULES VERSION %d" % int(rb.get("version", 0)), 18, Palette.CYAN)
	_pbtn(Rect2(w - 170, y + 2, 160, 26), "RUN REVIEW NOW", Palette.TEAL, "review", "")
	y += 28
	y = _para(Vector2(0, y), "REF HOUND's Rules Council reviews what happened and proposes amendments. Safety gates are not part of the Rulebook and cannot be changed by it. Severities are only lowered with your approval.", w, 12, Palette.TEXT_DIM)
	var pend: Array = rb.get("pending", []) if typeof(rb.get("pending", [])) == TYPE_ARRAY else []
	y = _section(y + 4, w, "PENDING AMENDMENTS  %d" % pend.size())
	if pend.is_empty():
		y = _para(Vector2(0, y), "Nothing waiting on you.", w, 13, Palette.TEXT_DIM)
	for av in pend:
		var a: Dictionary = av
		var lines := WorldModel.amendment_lines(a)
		var rat := g.wrap_plain(str(a.get("rationale", "")), w - 30, 13)
		var risk := g.wrap_plain("Risk: " + str(a.get("risk", "")), w - 30, 12) if str(a.get("risk", "")) != "" else []
		var ev: Dictionary = a.get("evidence", {}) if typeof(a.get("evidence", {})) == TYPE_DICTIONARY else {}
		var h := 52.0 + lines.size() * 20.0 + rat.size() * 18.0 + risk.size() * 17.0 + (26.0 if not ev.is_empty() else 0.0) + 44.0
		var card := Rect2(0, y + 4, w, h)
		_canvas.draw_rect(card, Palette.with_alpha(Palette.CYAN, 0.05))
		_canvas.draw_rect(card, Palette.with_alpha(Palette.CYAN, 0.4), false, 1.0)
		var cx := 12.0
		cx = _pchip(Vector2(cx, y + 14), str(a.get("kind", "")).to_upper(), Palette.CYAN).end.x + 6
		if bool(a.get("minor", false)):
			cx = _pchip(Vector2(cx, y + 14), "MINOR", Palette.TEAL).end.x + 6
		if bool(a.get("lowers", false)):
			cx = _pchip(Vector2(cx, y + 14), "LOWERS A SEVERITY", Palette.AMBER, true).end.x + 6
		_ctext(Vector2(cx + 4, y + 25), Rail._fit_static(g, str(a.get("summary", "")), w - cx - 20, 12), 12, Palette.TEXT_DIM)
		var yy := y + 36
		for ln in lines:
			yy += 20
			_canvas.draw_rect(Rect2(12, yy - 15, w - 24, 19), Palette.with_alpha(Palette.INK, 0.9))
			_ctext(Vector2(20, yy), Rail._fit_static(g, str(ln), w - 40, 13), 13, Palette.CYAN_BRIGHT)
		yy += 6
		for ln in rat:
			yy += 18
			_ctext(Vector2(12, yy), str(ln), 13, Palette.TEXT)
		if not ev.is_empty():
			var ex := 12.0
			yy += 8
			for k in ev.keys():
				var txt := "%s: %s" % [str(k).replace("_", " ").to_upper(), _num_str(ev[k])]
				if ex + g.text_w(txt, 10) + 12 > w:
					break
				ex = _pchip(Vector2(ex, yy), txt, Palette.TEXT_DIM).end.x + 6
			yy += 18
		for ln in risk:
			yy += 17
			_ctext(Vector2(12, yy), str(ln), 12, Palette.AMBER)
		_pbtn(Rect2(12, yy + 10, 110, 28), "APPROVE", Palette.TEAL, "rb_approve", str(a.get("id", "")))
		_pbtn(Rect2(132, yy + 10, 100, 28), "REJECT", Palette.RED, "rb_reject", str(a.get("id", "")))
		y += h + 12
	var hist: Array = rb.get("history", []) if typeof(rb.get("history", [])) == TYPE_ARRAY else []
	y = _section(y, w, "HISTORY")
	if hist.is_empty():
		y = _para(Vector2(0, y), "No amendments applied yet.", w, 13, Palette.TEXT_DIM)
	for i in range(hist.size() - 1, -1, -1):
		var h2: Dictionary = hist[i]
		var ver := int(h2.get("version", 0))
		var act := str(h2.get("action", "apply"))
		var desc := str(h2.get("summary", "")) if str(h2.get("summary", "")) != "" else (", ".join(PackedStringArray(WorldModel.amendment_lines(h2).map(func(x: Variant) -> String: return str(x)))) if act == "apply" else "rolled back to v%s" % str(h2.get("to", "?")))
		var row := Rect2(0, y + 4, w, 30)
		_canvas.draw_rect(row, Palette.with_alpha(Palette.CYAN, 0.04))
		_ctext(Vector2(10, y + 24), "v%d" % ver, 14, Palette.CYAN)
		_ctext(Vector2(56, y + 24), Rail._fit_static(g, "%s  (%s)" % [desc, str(h2.get("by", ""))], w - 240, 12), 12, Palette.TEXT)
		if ver != int(rb.get("version", 0)):
			_pbtn(Rect2(w - 170, y + 8, 160, 22), "ROLL BACK TO v%d" % ver, Palette.AMBER, "rb_rollback", str(ver))
		else:
			_pchip(Vector2(w - 80, y + 11), "CURRENT", Palette.GREEN, true)
		y += 34
	return y + 10


func _p_questions(y: float, w: float) -> float:
	var qs := model.questions()
	if qs.is_empty():
		return _para(Vector2(0, y), "REF HOUND has no open questions. It only asks when a command needs your judgement.", w, 14, Palette.TEXT_DIM)
	var batch := WorldModel.batch_candidates(qs)
	if not batch.is_empty():
		var row0 := Rect2(0, y, w, 40)
		_canvas.draw_rect(row0, Palette.with_alpha(Palette.TEAL, 0.08))
		_ctext(Vector2(12, y + 25), Rail._fit_static(g, "REF HOUND approved %d read-only question(s). Network/T3 ones stay below for you." % batch.size(), w - 330, 13), 13, Palette.TEXT)
		_pbtn(Rect2(w - 312, y + 9, 170, 22), "APPROVE ALL %d ONCE" % batch.size(), Palette.TEAL, "qbatch", "once")
		_pbtn(Rect2(w - 136, y + 9, 124, 22), "ALWAYS ALL", Palette.TEAL, "qbatch", "always")
		y += 48
	for qv in qs:
		var q: Dictionary = qv
		var row := Rect2(0, y, w, 58)
		var hov := Rect2(row.position + _content.position, row.size).has_point(_hover)
		_canvas.draw_rect(row, Palette.with_alpha(Palette.AMBER, 0.12 if hov else 0.05))
		_canvas.draw_rect(Rect2(row.position, Vector2(3, 58)), Palette.AMBER)
		var persona := ""
		var a: Dictionary = model.agents.get(str(q.get("by", "")), {})
		persona = str(a.get("persona", ""))
		_sprite(persona, Vector2(12, y + 8), 40.0)
		_ctext(Vector2(64, y + 22), Rail._fit_static(g, str(q.get("title", "")), w - 220, 15), 15, Palette.WHITE)
		_ctext(Vector2(64, y + 42), Rail._fit_static(g, "$ " + Rail._argv_text(q.get("argv", [])), w - 220, 12), 12, Palette.CYAN_BRIGHT)
		_pchip(Vector2(w - 140, y + 10), Rail._tier_text(str(q.get("tier", ""))), Palette.AMBER if str(q.get("tier", "")) == "T3" else Palette.TEAL, str(q.get("tier", "")) == "T3")
		_pbtn(Rect2(w - 140, y + 30, 128, 22), "OPEN", Palette.AMBER, "question", str(q.get("id", "")))
		y += 64
	return y


func _p_multiplayer(y: float, w: float) -> float:
	var li := model.peer_listener()
	if li.is_empty():
		y = _para(Vector2(0, y), "Multiplayer is off on this server (Settings > Multiplayer).", w, 13, Palette.TEXT_DIM)
	elif bool(li.get("ok", false)):
		y = _para(Vector2(0, y), "Listening on %s as '%s'. Other Escapish games on your network appear below." % [str(li.get("addr", "?")), str(li.get("name", "?"))], w, 13, Palette.TEXT)
	else:
		y = _para(Vector2(0, y), "PEER LISTENER DOWN: " + str(li.get("error", "")), w, 13, Palette.RED)
	if str(li.get("hint", "")) != "":
		y = _para(Vector2(0, y + 2), "HINT: " + str(li.get("hint", "")), w, 12, Palette.AMBER)
	y = _lan_share(y + 8, w)
	y += 8
	for pv in model.peers():
		var p: Dictionary = pv
		var pid := str(p.get("id", ""))
		var stt := str(p.get("state", ""))
		var col := Palette.ALLY if stt == "paired" else (Palette.AMBER if stt in ["outgoing", "incoming"] else (Palette.TEXT_DIM if stt == "lost" else Palette.CYAN))
		var row := Rect2(0, y, w, 44)
		_canvas.draw_rect(row, Palette.with_alpha(col, 0.06))
		_canvas.draw_rect(Rect2(row.position, Vector2(3, 44)), col)
		_ctext(Vector2(12, y + 19), str(p.get("name", "")), 15, Palette.WHITE)
		_ctext(Vector2(12, y + 36), str(p.get("addr", "")), 11, Palette.TEXT_DIM)
		_pchip(Vector2(160, y + 8), stt.to_upper(), col, stt in ["outgoing", "incoming"])
		var bx := w - 10
		var acts: Array = []
		match stt:
			"seen":
				acts = [["PAIR", "pair"]]
			"outgoing", "incoming":
				acts = [["SHOW CODE", "open"]]
			"paired":
				acts = [["UNPAIR", "unpair"], ["JUMP TO CITY", "jump"]]
		for av in acts:
			var bw := g.text_w(str(av[0]), 11) + 18
			bx -= bw
			_pbtn(Rect2(bx, y + 11, bw, 22), str(av[0]), col, "peer", "%s|%s" % [pid, av[1]])
			bx -= 8
		y += 50
	# Direct seeds (H9b): the games we dial by address, each with a remove (x).
	if _mp_seeds.size() > 0:
		y = _para(Vector2(0, y + 6), "Direct seeds (dial by address):", w, 12, Palette.TEXT_DIM)
		for sv in _mp_seeds:
			_ctext(Vector2(12, y + 4), str(sv), 12, Palette.CYAN)
			_pbtn(Rect2(w - 26, y + 2, 18, 16), "x", Palette.AMBER, "seedrm", str(sv))
			y += 18
		y += 4
	# H21: a dialed address that never shows up gets an explanation, with the
	# likely cause (the other side's firewall, or a wrong address).
	if _mp_wait_addr != "" and _mp_wait_t > 0.0:
		var waited := Time.get_ticks_msec() / 1000.0 - _mp_wait_t
		var seen_it := false
		for pv2 in model.peers():
			if str(pv2.get("addr", "")) == _mp_wait_host:
				seen_it = true
		if waited >= 15.0 and not seen_it:
			y = _para(Vector2(0, y + 2), "No reply from %s after ~15 s. Likely a firewall on the other side (allow UDP and TCP 8098 for the game) or a wrong address." % _mp_wait_addr, w, 12, Palette.AMBER)
	if model.peers().is_empty():
		y = _para(Vector2(0, y), "No other games seen yet.", w, 13, Palette.TEXT_DIM)
		if bool(li.get("ok", false)):
			y = _para(Vector2(0, y + 2), "To pair: 1) the other player opens Escapish on their machine.  2) they look for '%s' in their menu and press PAIR." % str(li.get("name", "your game")), w, 12, Palette.AMBER)
	return y


## Native + bundled server: open this game to other PCs over HTTPS.
func _lan_share(y: float, w: float) -> float:
	if WorldClient.is_web() or client == null:
		return y
	# H35 item d: only OUR OWN bundled server may be acted on. On another
	# machine's server (or none at all) the section explains why instead of
	# offering buttons that would restart a server we do not control.
	var own_addrs: Array = IP.get_local_addresses()
	if client.lan_address != "" and not own_addrs.has(client.lan_address):
		own_addrs.append(client.lan_address)
	var gate := WorldClient.lan_share_gate(WorldClient.bundled_server() != "",
			WorldClient.url_is_own(client.base_url, own_addrs))
	if gate != "":
		y = _section(y, w, "OPEN THIS GAME TO OTHER PCS")
		return _para(Vector2(0, y), gate, w, 12, Palette.AMBER)
	y = _section(y, w, "OPEN THIS GAME TO OTHER PCS")
	var on := client.lan_share_enabled()
	y = _para(Vector2(0, y), "Restarts the bundled server on your LAN address with a self-signed HTTPS certificate made on this PC (CN = your LAN address, valid 2 years; Godot can't add SAN entries, so browsers warn once - accept it).", w, 12, Palette.TEXT_DIM)
	# H35 2b (steer): show WHICH address was chosen - the bundled server's
	# default-route answer when it is reachable, local ranking otherwise.
	var chosen := WorldClient.chosen_lan_ip(client.lan_address, IP.get_local_addresses())
	if chosen != "":
		y = _para(Vector2(0, y), "LAN ADDRESS ON THIS PC:  %s" % chosen, w, 13, Palette.CYAN)
	var lab := "STOP SHARING ON THE LAN" if on else "LET OTHER PCS OPEN THIS GAME IN A BROWSER"
	_pbtn(Rect2(0, y + 10, g.text_w(lab, 11) + 24, 26), lab, Palette.AMBER if on else Palette.TEAL, "lan_share", "off" if on else "on", _busy == "")
	y += 44
	if _lan_msg != "":
		y = _para(Vector2(0, y), _lan_msg, w, 12, Palette.RED)
	if on and client.base_url.begins_with("https://"):
		y = _para(Vector2(0, y), "OPEN ON ANOTHER PC:  " + client.base_url + "/", w, 14, Palette.CYAN_BRIGHT)
		if client.admin_token != "":
			y = _para(Vector2(0, y), "ADMIN LINK (keep private):  %s/#admin=%s" % [client.base_url, client.admin_token], w, 12, Palette.AMBER)
		y = _para(Vector2(0, y), "Windows may ask to allow Python through the firewall - allow it on private networks.", w, 11, Palette.TEXT_DIM)
	return y


## H36: the SERVERS page - switch servers any time, from the menu, with or
## without a world loaded. Rows only in this pass: every row is a click
## target feeding _page_action; the dial/stop wiring lands with the actions.
func _p_servers(y: float, w: float) -> float:
	var cur := WorldClient.normalize_url(client.base_url) if client != null else ""
	var local_url := WorldClient.normalize_url(WorldClient.DEFAULT_SERVER)
	if _srv_msg != "":
		y = _para(Vector2(0, y), "COULD NOT CONNECT: %s" % _srv_msg, w, 12, Palette.RED)
		y += 4
	# --- THIS PC ---
	y = _section(y, w, "THIS PC")
	var on_local := cur == local_url
	_pbtn(Rect2(0, y, w, 30), "YOU ARE ON THIS PC" if on_local else "PLAY ON THIS PC  (%s)" % local_url,
		Palette.TEXT_DIM if on_local else Palette.GREEN, "srv", "local|" + local_url, not on_local)
	if on_local:
		_pbtn(Rect2(w - 96, y + 4, 92, 22), "STOP SERVER", Palette.RED, "srv", "stop|")
	# H36: THIS PC status (running / waking / failed + reason) and the LAN
	# share switch - the brief puts the toggle here; MULTIPLAYER keeps its own.
	var srv_st := client.state if client != null else "stopped"
	y = _para(Vector2(0, y + 4), "SERVER STATUS: %s%s" % [srv_st.to_upper(),
		(" - " + _srv_state_msg.to_upper()) if _srv_state_msg != "" else ""], w, 11,
		Palette.GREEN if srv_st == "live" else (Palette.RED if srv_st == "need_connect" else Palette.AMBER))
	y = _lan_share(y + 6, w)
	y += 38
	# --- GAMES ON YOUR NETWORK ---
	# H36: peers the world already knows (paired + seen), then the server's
	# own seed list; every row connects through the same safe path.
	y = _section(y, w, "GAMES ON YOUR NETWORK")
	var seen_urls: Array = []
	if model != null:
		for pv in model.peers():
			var p: Dictionary = pv
			var pa := str(p.get("addr", ""))
			if pa == "":
				continue
			var pu := "https://" + (pa if ":" in pa else pa + ":%d" % WorldClient.LOCAL_PORT)
			if pu in seen_urls:
				continue
			seen_urls.append(pu)
			_pbtn(Rect2(0, y, w, 26), "CONNECT TO %s (%s) - %s" % [
				str(p.get("name", "?")).to_upper(), pa, str(p.get("state", "")).to_upper()],
				Palette.CYAN, "srv", "net|" + pu)
			y += 32
	var seeds: Array = []
	if client != null:
		var v: Dictionary = client.settings.get("values", {})
		seeds = v.get("peers.seeds", []) as Array
	for sv in seeds:
		var su := WorldClient.normalize_url(str(sv))
		if su in seen_urls:
			continue
		seen_urls.append(su)
		_pbtn(Rect2(0, y, w, 26), su, Palette.CYAN, "srv", "net|" + su)
		y += 32
	if seen_urls.is_empty():
		y = _para(Vector2(0, y), "None seen on this server yet.", w, 12, Palette.TEXT_DIM)
	y += 6
	# --- RECENT (max 5, newest first) ---
	y = _section(y, w, "RECENT")
	if _srv_recent.is_empty():
		y = _para(Vector2(0, y), "No other servers yet - add one in the box above.", w, 12, Palette.TEXT_DIM)
	for ru in _srv_recent:
		var here := str(ru) == cur
		_pbtn(Rect2(0, y, w - 30, 26), "%s%s" % [ru, "  (current)" if here else ""],
			Palette.TEXT_DIM if here else Palette.TEAL, "srv", "recent|" + str(ru), not here)
		_pbtn(Rect2(w - 26, y + 3, 20, 20), "x", Palette.AMBER, "srvforget", str(ru))
		y += 32
	y = _para(Vector2(0, y + 10), "Switching servers never changes this game's sharing settings.", w, 11, Palette.TEXT_DIM)
	return y


## H36: row actions. None of these touch lan_share or the sharing UI - a
## server switch only changes which server we talk to.
func _srv_act(which: String, url: String, trust_override := -1.0) -> void:
	if client == null:
		return
	_srv_msg = ""
	match which:
		"local":
			if client.server_pid >= 0:
				client.connect_to(WorldClient.DEFAULT_SERVER, WorldClient.saved_trust(WorldClient.DEFAULT_SERVER))
			else:
				client.start_local_server()
		"stop":
			client.stop_local_server()
		_:
			var trust := WorldClient.saved_trust(url)
			if trust_override >= 0.0:
				trust = trust_override >= 1.0
			client.connect_to(url, trust)
	_canvas.queue_redraw()


## H36 ADD A SERVER: private/loopback addresses are trusted automatically; a
## public host only connects when the box is checked. The token, if typed, is
## stored for exactly this server - never carried to another one.
func _srv_add_dial() -> void:
	var u := _srv_text.text.strip_edges()
	if u == "":
		return
	u = WorldClient.normalize_url(u)
	if _srv_tok != null and _srv_tok.text.strip_edges() != "":
		WorldClient.store_token(u, _srv_tok.text)
		_srv_tok.text = ""
	var trust := WorldClient.is_private_url(u) or (_srv_trust != null and _srv_trust.button_pressed)
	if _srv_trust != null:
		_srv_trust.button_pressed = false
	_srv_text.text = ""
	_srv_act("net", u, 1.0 if trust else 0.0)


## H36: the client's state lands here while the menu is open. Going live
## closes the menu so the world is visible; a failed switch lands back on
## SERVERS with the reason (the brief: failed connect returns to SERVERS).
func _on_client_status(state: String, message: String) -> void:
	_srv_state_msg = message
	if not visible:
		return
	if state == "live":
		close()
	elif state == "need_connect":
		page = "servers"
		_srv_msg = message if message != "" else "THE SERVER DID NOT ANSWER"
		_srv_recent = WorldClient.recent_servers()
		queue_redraw()
		_canvas.queue_redraw()


func _p_help(y: float, w: float) -> float:
	var parts := [
		["HOW TO PLAY", "Your crew of characters maps this machine into a blueprint city and opens loot chests: real findings. Click a chest (map or right rail) to see the evidence, what it means and how to fix it. Fix it and press I FIXED IT; the crew re-verifies. Or ACCEPT RISK with a reason. Drag to pan, wheel to zoom, double-click a district to focus, F to frame everything."],
		["LEGEND", "Cyan = built / mapped.  Amber = warning.  Red = threat (bug icon).  Green check = secured.  Dashed outline = ghost (not mapped yet).  Amber ? = more to find.  Gold outline = an allied game's city."],
		["SAFETY PROMISES", "The crew only reads. New commands it invents go through REF HOUND, who researches them first; anything outside the read-only sandbox asks you. Settings writes, restarts and rule changes need the admin token. Pairing shares maps only after both humans confirm the same code."],
		["DOCS", "docs/WORLD_CONTRACT.md, docs/AGENTIC.md, docs/PEERS.md, docs/GAME_SYSTEMS.md in the repository."],
	]
	for pv in parts:
		y = _section(y, w, str(pv[0]))
		y = _para(Vector2(0, y), str(pv[1]), w, 13, Palette.TEXT)
	return y + 10


func _p_wall(y: float, w: float) -> float:
	# H30 item 4: the Wall of Sealed - every breach permanently sealed, newest first.
	var seals: Array = []
	for bid in model.buildings:
		var b: Dictionary = model.buildings[bid]
		if str(b.get("kind", "")) == "seal":
			seals.append(b)
	if seals.is_empty():
		return _para(Vector2(0, y), "No breaches sealed yet. Fix a finding on the real host, then RE-VERIFY its chest - a monument will stand here forever.", w, 14, Palette.TEXT_DIM)
	seals.sort_custom(func(a, b):
		return float((a.get("detail", {}) as Dictionary).get("sealed_at", 0)) > float((b.get("detail", {}) as Dictionary).get("sealed_at", 0)))
	_ctext(Vector2(0, y + 14), "%d SEALED" % seals.size(), 12, Palette.TEXT_DIM)
	y += 26
	for sv in seals:
		var b: Dictionary = sv
		var d: Dictionary = b.get("detail", {}) if typeof(b.get("detail", {})) == TYPE_DICTIONARY else {}
		var dd: Dictionary = model.districts.get(str(b.get("district", "")), {})
		var who := str(d.get("by", ""))
		var line := "%s  |  %s  |  sealed by %s  |  T+%d" % [
			str(d.get("title", b.get("label", "?"))),
			str(dd.get("label", b.get("district", "?"))),
			who if who != "" else "the city",
			int(float(d.get("sealed_at", 0)))]
		y += 22
		_ctext(Vector2(0, y), line.left(100), 12, Palette.CYAN_BRIGHT)
	return y + 10


func _p_about(y: float, w: float) -> float:
	var vals: Dictionary = client.settings.get("values", {}) if client != null and typeof(client.settings.get("values", {})) == TYPE_DICTIONARY else {}
	var rows := [
		["CLIENT", "Escapish v1 blueprint client (Godot 4.7)"],
		["SERVER", client.base_url if client != null and client.source == "live" else "offline demo (fixture)"],
		["WORLD FILE", str(vals.get("data_path", "-"))],
		["WORLD NAME", str(vals.get("name", model.settings_meta().get("name", "-")))],
		["BRAIN", "%s @ %s" % [str(model.brain().get("model", "-")), str(model.brain().get("endpoint", "-"))]],
		["RULES", "v%d" % int(model.rulebook().get("version", 0))],
		["ADMIN", "yes" if bool(model.settings_meta().get("can_edit", false)) else "no (read-only settings)"],
		["CREDITS", "Share Tech Mono (OFL, Carrois Type Design). Godot Engine (MIT). Crew sprites drawn in code."],
	]
	for rv in rows:
		y += 24
		_ctext(Vector2(0, y), str(rv[0]), 11, Palette.TEXT_DIM)
		y = _para(Vector2(130, y - 18), str(rv[1]), w - 130, 13, Palette.TEXT) + 2
	return y + 10


# ---------------------------------------------------------------- input

func _gui_input(event: InputEvent) -> void:
	if event is InputEventMouseButton:
		var mb := event as InputEventMouseButton
		if mb.pressed and mb.button_index in [MOUSE_BUTTON_WHEEL_UP, MOUSE_BUTTON_WHEEL_DOWN] and _content.has_point(mb.position) and page != "settings":
			var maxs := maxf(0.0, _page_h - _content.size.y)
			_scroll[page] = clampf(float(_scroll.get(page, 0.0)) + (48.0 if mb.button_index == MOUSE_BUTTON_WHEEL_DOWN else -48.0), 0.0, maxs)
			accept_event()
			return
		if mb.pressed and mb.button_index == MOUSE_BUTTON_LEFT and page != "settings":
			for hv in _phits:
				var h: Dictionary = hv
				# H32: hit rects are canvas-space; only clicks inside the
				# canvas's visible area may fire them (clipped drawing).
				if (h["rect"] as Rect2).has_point(mb.position) and Rect2(_canvas.position, _canvas.size).has_point(mb.position):
					_page_action(str(h["kind"]), str(h["id"]))
					accept_event()
					return
	super._gui_input(event)


func _page_action(kind: String, id: String) -> void:
	match kind:
		"resume":
			close()
		"crew":
			_crew_sel = id
		"role_toggle":
			var lst: Array = (form.cur("roles") as Array).duplicate() if typeof(form.cur("roles")) == TYPE_ARRAY else []
			if id in lst:
				lst.erase(id)
			else:
				lst.append(id)
			client.put_settings({"roles": lst}, func(ok: bool, d: Dictionary, _c: int) -> void:
				if ok:
					form.values["roles"] = lst
				else:
					model.snap["_crew_error"] = str((d.get("errors", {}) as Dictionary).get("roles", d.get("error", ""))) if typeof(d.get("errors", {})) == TYPE_DICTIONARY else "")
		"lan_share":
			_lan_msg = client.set_lan_share(id == "on")
		"quest_abandon":
			client.game_action(WorldModel.quest_abandon_request(client.base_url, id))
		"review":
			client.game_action(WorldModel.review_request(client.base_url))
		"rb_approve":
			client.game_action(WorldModel.rulebook_decide_request(client.base_url, id, "approve"))
		"rb_reject":
			client.game_action(WorldModel.rulebook_decide_request(client.base_url, id, "reject"))
		"rb_rollback":
			client.game_action(WorldModel.rollback_request(client.base_url, int(id)))
		"question":
			close()
			open_question.emit(id)
		"qbatch":
			client.game_action(WorldModel.decide_batch_request(client.base_url, id, WorldModel.batch_candidates(model.questions())))
		"seedrm":
			_mp_remove_seed(id)
		"srv":
			_srv_act(id.get_slice("|", 0), id.get_slice("|", 1))
		"srvforget":
			WorldClient.forget_server(id)
			_srv_recent = WorldClient.recent_servers()
			_srv_msg = ""
			_canvas.queue_redraw()
		"peer":
			var pid := id.get_slice("|", 0)
			var act := id.get_slice("|", 1)
			if act == "jump":
				close()
				ally_jump.emit(pid)
			elif act == "open":
				close()
				pairing_open.emit(pid)
			else:
				peer_command.emit(pid, act)


func _on_button(id: String) -> void:
	if id.begins_with("nav:"):
		var p := id.trim_prefix("nav:")
		if p == "resume":
			close()
			return
		page = p
		for i in range(PAGES.size()):
			if PAGES[i][0] == page:
				_sel = i
		if page == "settings":
			_load_settings()
		return
	if id.begins_with("sec:"):
		_set_section = id.trim_prefix("sec:")
		_sec_user = true
		form.section_id = _set_section
		form.scroll = 0.0
		return
	match id:
		"close":
			close()
		"adv":
			form.show_advanced = not form.show_advanced
		"save":
			_save()
		"discard":
			form.discard()
			_save_msg = ""
		"restart":
			_busy = "restart"
			client.restart_server(func(ok: bool) -> void:
				_busy = ""
				_save_ok = ok
				_save_msg = "SERVER RESTARTED" if ok else "RESTART FAILED"
				_load_settings())


func _unhandled_key_input(event: InputEvent) -> void:
	if not visible or not (event is InputEventKey) or not (event as InputEventKey).pressed:
		return
	var k := (event as InputEventKey).keycode
	var typing := get_viewport().gui_get_focus_owner() is LineEdit or get_viewport().gui_get_focus_owner() is TextEdit
	if k == KEY_ESCAPE:
		if typing:
			get_viewport().gui_get_focus_owner().release_focus()
		else:
			close()
		get_viewport().set_input_as_handled()
		return
	if typing:
		return
	if k == KEY_UP or k == KEY_DOWN:
		_sel = clampi(_sel + (1 if k == KEY_DOWN else -1), 0, PAGES.size() - 1)
		get_viewport().set_input_as_handled()
	elif k == KEY_ENTER or k == KEY_KP_ENTER or k == KEY_SPACE:
		_on_button("nav:" + str(PAGES[_sel][0]))
		get_viewport().set_input_as_handled()


# ---- Add a game by address (H9b) ----
func _load_multiplayer() -> void:
	if client == null:
		return
	client.fetch_settings(func(_ok: bool) -> void: _mp_refresh_seeds())


func _mp_refresh_seeds() -> void:
	var v: Dictionary = client.settings.get("values", {}) if client != null else {}
	_mp_seeds = (v.get("peers.seeds", []) as Array).duplicate()
	queue_redraw()


func _mp_add_seed() -> void:
	if client == null:
		return
	var addr := _mp_text.text.strip_edges()
	var r := WorldModel.seeds_add(_mp_seeds, addr)
	if not bool(r.get("ok", false)):
		_lan_msg = str(r.get("error", "bad address"))
		queue_redraw()
		return
	_mp_text.text = ""
	client.put_settings({"peers.seeds": r.get("seeds", [])}, func(ok: bool, d: Dictionary, _code: int) -> void:
		if ok:
			var v: Dictionary = d.get("values", {})
			_mp_seeds = (v.get("peers.seeds", _mp_seeds) as Array).duplicate()
			_mp_wait_addr = addr
			_mp_wait_host = addr.rsplit(":", true, 1)[0]
			_mp_wait_t = Time.get_ticks_msec() / 1000.0
			_lan_msg = "added - looking for it"
		else:
			var er = d.get("errors", {})
			_lan_msg = _first_error(er) if typeof(er) == TYPE_DICTIONARY and not (er as Dictionary).is_empty() else str(d.get("error", "settings refused the change"))
		queue_redraw())


func _mp_remove_seed(a: String) -> void:
	if client == null:
		return
	if a == _mp_wait_addr:
		_mp_wait_addr = ""
		_mp_wait_host = ""
		_mp_wait_t = 0.0
	var r := WorldModel.seeds_remove(_mp_seeds, a)
	client.put_settings({"peers.seeds": r.get("seeds", [])}, func(ok: bool, d: Dictionary, _code: int) -> void:
		if ok:
			var v: Dictionary = d.get("values", {})
			_mp_seeds = (v.get("peers.seeds", _mp_seeds) as Array).duplicate()
			_lan_msg = "removed"
		else:
			var er = d.get("errors", {})
			_lan_msg = _first_error(er) if typeof(er) == TYPE_DICTIONARY and not (er as Dictionary).is_empty() else str(d.get("error", "settings refused the change"))
		queue_redraw())


func _first_error(er: Variant) -> String:
	if typeof(er) != TYPE_DICTIONARY:
		return ""
	var dd: Dictionary = er
	for k in dd:
		return str(dd[k])
	return ""
