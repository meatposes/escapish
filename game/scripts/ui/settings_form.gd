class_name SettingsForm
extends Control
## Renders a settings schema (docs/GAME_SYSTEMS.md §2) generically: one
## widget per field type. Server fields collect into `dirty` (saved
## atomically by the owner); "display.*" fields are local and apply live.

signal local_changed(key: String, value: Variant)
signal test_llm

const ROW_GAP := 14.0

var sections: Array = []
var values: Dictionary = {}
var dirty: Dictionary = {}
var errors: Dictionary = {}
var locked: Dictionary = {}
var restart_keys: Array = []
var can_edit := false
var show_advanced := false
var section_id := ""  # "" = all sections
var only_keys: Array = []  # wizard: render just these keys (in this order)
# H38 item 2: llm_result/scroll are written from outside (wizard, game menu)
# and the form no longer re-records every frame, so these queue their own
# redraw on assignment.
var _llm_result := ""
var llm_result: String:
	set(v):
		_llm_result = v
		queue_redraw()
	get:
		return _llm_result

var llm_result_ok := false

var _scroll := 0.0
var scroll: float:
	set(v):
		_scroll = v
		queue_redraw()
	get:
		return _scroll
var content_h := 0.0
var load_errors: Dictionary = {}  # H33: server reported these stored settings could not be loaded

var g: Glyphs = null
var _hover := Vector2(-1, -1)
var _was_visible := false  # H38 item 2: hidden->visible transition redraw
var _hits: Array = []  # [{rect, key, kind, data}]
var _edits: Dictionary = {}  # key -> LineEdit (string/url/int/float/secret)
var _adds: Dictionary = {}  # key -> LineEdit (list "add" field)
var _jsons: Dictionary = {}  # key -> TextEdit
var _secret_open: Dictionary = {}
var _add_err: Dictionary = {}
var _confirm_key := ""  # H31: key awaiting the in-page confirm (preblocks OFF)
var _confirm_kind := ""  # H43: "preblocks" | "cidr" - which confirm plate is up
var _confirm_data := ""  # H43: the pending public CIDR (kind "cidr")
var _drag_key := ""
var _drag_pending := false  # an on_release field changed during this drag
var _shown: Dictionary = {}  # child inputs placed this frame
var _plate: Control = null
var _sprites: Array = []


func _ready() -> void:
	resized.connect(func() -> void: queue_redraw())
	g = Glyphs.new(self)
	clip_contents = true
	mouse_filter = Control.MOUSE_FILTER_STOP
	_plate = Control.new()
	_plate.mouse_filter = Control.MOUSE_FILTER_IGNORE
	_plate.texture_filter = CanvasItem.TEXTURE_FILTER_NEAREST
	_plate.draw.connect(func() -> void:
		for sv in _sprites:
			_plate.draw_texture_rect(sv[0], sv[1], false, sv[2]))
	add_child(_plate)


## Load a GET /api/settings reply (+ optional local section/values).
func load_data(data: Dictionary, local_section: Dictionary = {}, local_values: Dictionary = {}) -> void:
	sections = (data.get("schema", []) as Array).duplicate() if typeof(data.get("schema", [])) == TYPE_ARRAY else []
	if not local_section.is_empty():
		sections.append(local_section)
	values = (data.get("values", {}) as Dictionary).duplicate(true) if typeof(data.get("values", {})) == TYPE_DICTIONARY else {}
	values.merge(local_values, true)
	can_edit = bool(data.get("can_edit", false))
	locked = data.get("locked", {}) if typeof(data.get("locked", {})) == TYPE_DICTIONARY else {}
	restart_keys = data.get("restart_required", []) if typeof(data.get("restart_required", [])) == TYPE_ARRAY else []
	load_errors = data.get("load_errors", {}) if typeof(data.get("load_errors", {})) == TYPE_DICTIONARY else {}
	dirty.clear()
	errors.clear()
	_sync_edits()
	queue_redraw()

## H33: one line per stored setting the server could not load (empty = none).
func load_notice_lines() -> Array:
	var out: Array = []
	for k in load_errors:
		out.append("%s: %s" % [str(k), str(load_errors[k])])
	return out


func field(key: String) -> Dictionary:
	for sv in sections:
		for fv in (sv as Dictionary).get("fields", []):
			if str((fv as Dictionary).get("key", "")) == key:
				return fv
	return {}


func cur(key: String) -> Variant:
	return dirty[key] if dirty.has(key) else values.get(key, null)


static func is_local(key: String) -> bool:
	return key.begins_with("display.")


func editable(f: Dictionary) -> bool:
	var key := str(f.get("key", ""))
	if is_local(key):
		return true
	return can_edit and not bool(f.get("readonly", false)) and not locked.has(key)


func set_val(key: String, v: Variant) -> void:
	if key == _confirm_key and bool(v):  # H31: back ON -> the confirm is moot
		_confirm_key = ""
	if is_local(key):
		values[key] = v
		if key == _drag_key and bool(field(key).get("on_release", false)):
			_drag_pending = true  # rescaling under the cursor mid-drag moved the slider away
		else:
			local_changed.emit(key, v)
	else:
		if values.has(key) and values[key] == v:
			dirty.erase(key)
		else:
			dirty[key] = v
		errors.erase(key)
	queue_redraw()


func discard() -> void:
	dirty.clear()
	errors.clear()
	_confirm_key = ""
	_sync_edits()
	queue_redraw()


## Fields to render, in order.
func _visible_fields() -> Array:
	var out: Array = []
	if not only_keys.is_empty():
		for k in only_keys:
			var f := field(str(k))
			if not f.is_empty():
				out.append(f)
		return out
	for sv in sections:
		var sd: Dictionary = sv
		if section_id != "" and str(sd.get("id", "")) != section_id:
			continue
		for fv in sd.get("fields", []):
			var f: Dictionary = fv
			if bool(f.get("advanced", false)) and not show_advanced:
				continue
			out.append(f)
	return out


func has_advanced() -> bool:
	for sv in sections:
		var sd: Dictionary = sv
		if section_id != "" and str(sd.get("id", "")) != section_id:
			continue
		for fv in sd.get("fields", []):
			if bool((fv as Dictionary).get("advanced", false)):
				return true
	return false


# ---------------------------------------------------------------- child inputs

func _mk_edit(secret: bool = false) -> LineEdit:
	var e := LineEdit.new()
	e.add_theme_font_override("font", Palette.font())
	e.add_theme_font_size_override("font_size", 14)
	e.add_theme_color_override("font_color", Palette.WHITE)
	e.add_theme_color_override("font_uneditable_color", Palette.TEXT_DIM)
	e.add_theme_color_override("font_placeholder_color", Palette.TEXT_DIM)
	e.add_theme_color_override("caret_color", Palette.CYAN_BRIGHT)
	var empty := StyleBoxEmpty.new()
	empty.content_margin_left = 8
	for st in ["normal", "focus", "read_only"]:
		e.add_theme_stylebox_override(st, empty)
	e.secret = secret
	e.visible = false
	add_child(e)
	return e


func _sync_edits() -> void:
	for sv in sections:
		for fv in (sv as Dictionary).get("fields", []):
			var f: Dictionary = fv
			var key := str(f.get("key", ""))
			var ty := str(f.get("type", ""))
			if ty in ["string", "url", "int", "float"]:
				if not _edits.has(key):
					var e := _mk_edit()
					e.text_changed.connect(func(tx: String) -> void: _on_text(key, tx))
					_edits[key] = e
				var v: Variant = cur(key)
				(_edits[key] as LineEdit).text = _num_text(v, f) if ty in ["int", "float"] else (str(v) if v != null else "")
			elif ty == "secret":
				if not _edits.has(key):
					var e2 := _mk_edit(true)
					e2.placeholder_text = "paste the key"
					_edits[key] = e2
				(_edits[key] as LineEdit).text = ""
			elif ty in ["cidr_list", "host_port_list"]:
				if not _adds.has(key):
					var e3 := _mk_edit()
					e3.placeholder_text = "add 192.0.2.0/24" if ty == "cidr_list" else "add host:port"
					e3.text_changed.connect(func(_t: String) -> void: queue_redraw())
					e3.text_submitted.connect(func(_t: String) -> void: _add_item(key))
					_adds[key] = e3
				(_adds[key] as LineEdit).text = ""
			elif ty == "json":
				if not _jsons.has(key):
					var te := TextEdit.new()
					te.add_theme_font_override("font", Palette.font())
					te.add_theme_font_size_override("font_size", 13)
					te.add_theme_color_override("font_color", Palette.CYAN_BRIGHT)
					var sb := StyleBoxFlat.new()
					sb.bg_color = Palette.with_alpha(Palette.INK, 0.95)
					sb.border_color = Palette.with_alpha(Palette.CYAN, 0.5)
					sb.set_border_width_all(1)
					sb.content_margin_left = 8
					sb.content_margin_top = 6
					for st in ["normal", "focus", "read_only"]:
						te.add_theme_stylebox_override(st, sb)
					te.visible = false
					te.text_changed.connect(func() -> void: _on_json(key))
					add_child(te)
					_jsons[key] = te
				var jv: Variant = cur(key)
				(_jsons[key] as TextEdit).text = JSON.stringify(jv, "  ") if jv != null else "{}"


func _num_text(v: Variant, f: Dictionary) -> String:
	if v == null:
		return ""
	if str(f.get("type", "")) == "int":
		return str(int(v))
	var step := float(f.get("step", 0.1))
	var dec := 0 if step >= 1.0 else (1 if step >= 0.1 else 2)
	return ("%." + str(dec) + "f") % float(v)


func _on_text(key: String, tx: String) -> void:
	var f := field(key)
	var ty := str(f.get("type", ""))
	if ty == "int":
		if tx.strip_edges().is_valid_int():
			set_val(key, int(tx))
		else:
			errors[key] = "whole number"
	elif ty == "float":
		if tx.strip_edges().is_valid_float():
			set_val(key, float(tx))
		else:
			errors[key] = "number"
	else:
		set_val(key, tx)
	queue_redraw()


func _on_json(key: String) -> void:
	var te: TextEdit = _jsons[key]
	var j := JSON.new()
	if j.parse(te.text) == OK and typeof(j.data) == TYPE_DICTIONARY:
		set_val(key, j.data)
	else:
		errors[key] = "not a valid JSON object (line %d)" % (j.get_error_line() + 1)
		queue_redraw()


func _add_item(key: String, confirmed := false) -> void:
	var e: LineEdit = _adds[key]
	var item := e.text.strip_edges()
	if item == "":
		return
	var ty := str(field(key).get("type", ""))
	var msg := WorldModel.check_cidr(item) if ty == "cidr_list" else WorldModel.check_host_port(item)
	if msg != "":
		_add_err[key] = msg
		queue_redraw()
		return
	_add_err.erase(key)
	# H43 item 1: a PUBLIC subnet needs an explicit in-page confirm before it lands.
	if ty == "cidr_list" and not confirmed and WorldModel.cidr_is_public(item):
		if _confirm_key != "" and _confirm_kind == "cidr":
			_add_err[key] = "confirm or cancel the pending range first"
		else:
			_confirm_key = key
			_confirm_kind = "cidr"
			_confirm_data = item
		queue_redraw()
		return
	var lst: Array = (cur(key) as Array).duplicate() if typeof(cur(key)) == TYPE_ARRAY else []
	if not item in lst:
		lst.append(item)
	set_val(key, lst)
	e.text = ""


## H43 item 1: in-page confirm before a PUBLIC subnet is added (warn + confirm,
## never block: "I OWN IT - ADD" proceeds; the server still re-checks).
func _draw_cidr_confirm(at: Vector2, w: float) -> float:
	var h := 84.0
	var r := Rect2(at.x, at.y, w, h)
	draw_rect(r, Palette.with_alpha(Palette.AMBER, 0.10))
	draw_rect(r, Palette.AMBER, false, 1.4)
	g.text(r.position + Vector2(10, 20), _confirm_data.to_upper() + " IS PUBLIC", 13, Palette.AMBER)
	g.text(r.position + Vector2(10, 38), "Only scan addresses you own or are authorised to test.", 11, Palette.TEXT_DIM)
	var b_yes := Rect2(r.position + Vector2(10, 50), Vector2(150, 24))
	var b_no := Rect2(r.position + Vector2(170, 50), Vector2(110, 24))
	draw_rect(b_yes, Palette.AMBER)
	g.text(b_yes.position + Vector2(10, 17), "I OWN IT - ADD", 12, Palette.INK)
	draw_rect(b_no, Palette.TEXT_DIM, false, 1.2)
	g.text(b_no.position + Vector2(10, 17), "CANCEL", 12, Palette.TEXT_DIM)
	_hits.append({"rect": b_yes, "key": _confirm_key, "kind": "confirm_add"})
	_hits.append({"rect": b_no, "key": _confirm_key, "kind": "confirm_cancel"})
	return r.end.y


# ---------------------------------------------------------------- draw

func _process(_d: float) -> void:
	# H38 item 2: no unconditional per-frame redraw. The hidden->visible
	# transition queues one; input, scroll, resize and llm_result changes
	# queue their own (properties above, _gui_input below).
	if visible != _was_visible:
		_was_visible = visible
		if visible:
			queue_redraw()


func _draw() -> void:
	_hits.clear()
	_sprites.clear()
	_plate.size = size
	_plate.queue_redraw()
	g.ci = self
	_shown.clear()
	var w := size.x - 14.0
	var y := 4.0 - scroll
	# H33: stored settings this build could not load stay on disk (kept verbatim)
	# but must be visible in-game, not only on the server console.
	var notice: Array = load_notice_lines()
	if not notice.is_empty():
		var shown := mini(notice.size(), 5)
		var nh := 36.0 + 14.0 * shown + (18.0 if notice.size() > shown else 0.0)
		var nr := Rect2(0, y, w, nh)
		draw_rect(nr, Palette.with_alpha(Palette.AMBER, 0.12))
		draw_rect(nr, Palette.AMBER, false, 1.2)
		g.text(nr.position + Vector2(10, 20), "SAVED SETTINGS COULD NOT BE LOADED", 13, Palette.AMBER)
		for i in shown:
			g.text(nr.position + Vector2(10, 38.0 + 14.0 * i),
				Rail._fit_static(g, str(notice[i]), w - 20.0, 11), 11, Palette.TEXT_DIM)
		if notice.size() > shown:
			g.text(nr.position + Vector2(10, 38.0 + 14.0 * shown),
				"+%d more (see the server log)" % (notice.size() - shown), 11, Palette.TEXT_DIM)
		y += nh + ROW_GAP
	var last_sec := ""
	for fv in _visible_fields():
		var f: Dictionary = fv
		y = _draw_field(f, Vector2(0, y), w) + ROW_GAP
	# H31: in-page confirm before the safety pre-blocks go OFF (no OS dialogs).
	# H43: the same plate pattern covers the public-subnet confirm (_confirm_kind).
	var cf: Dictionary = field(_confirm_key) if _confirm_key != "" else {}
	if _confirm_key != "" and (cf.is_empty() or not editable(cf)):
		_confirm_key = ""
		_confirm_kind = ""
		_confirm_data = ""
	if _confirm_key != "":
		if _confirm_kind == "cidr":
			y = _draw_cidr_confirm(Vector2(0, y), w) + ROW_GAP
		else:
			y = _draw_confirm(Vector2(0, y), w) + ROW_GAP
	content_h = y + scroll
	# Toggle child inputs only when that changes: hiding a focused LineEdit
	# every frame would drop keyboard focus and make it impossible to type.
	for e in _edits.values() + _adds.values() + _jsons.values():
		var want := _shown.has(e)
		if (e as Control).visible != want:
			(e as Control).visible = want
	scroll = clampf(scroll, 0.0, maxf(0.0, content_h - size.y))
	if content_h > size.y:
		var th := size.y * size.y / content_h
		draw_rect(Rect2(size.x - 4, 0, 3, size.y), Palette.with_alpha(Palette.CYAN, 0.12))
		draw_rect(Rect2(size.x - 4, (size.y - th) * scroll / maxf(1.0, content_h - size.y), 3, th), Palette.CYAN)
	var _u := last_sec


## H31: in-page confirm before the safety pre-blocks go OFF (no OS dialogs).
func _draw_confirm(at: Vector2, w: float) -> float:
	var h := 84.0
	var r := Rect2(at.x, at.y, w, h)
	draw_rect(r, Palette.with_alpha(Palette.RED, 0.10))
	draw_rect(r, Palette.RED, false, 1.4)
	g.text(r.position + Vector2(10, 20), "TURN SAFETY PRE-BLOCKS OFF?", 13, Palette.RED)
	g.text(r.position + Vector2(10, 38), "Blocked commands will wait for your click (T3). Secrets included.", 11, Palette.TEXT_DIM)
	var b_off := Rect2(r.position + Vector2(10, 50), Vector2(110, 24))
	var b_keep := Rect2(r.position + Vector2(130, 50), Vector2(110, 24))
	draw_rect(b_off, Palette.RED)
	g.text(b_off.position + Vector2(10, 17), "TURN OFF", 12, Palette.INK)
	draw_rect(b_keep, Palette.TEXT_DIM, false, 1.2)
	g.text(b_keep.position + Vector2(10, 17), "KEEP ON", 12, Palette.TEXT_DIM)
	_hits.append({"rect": b_off, "key": _confirm_key, "kind": "confirm_off"})
	_hits.append({"rect": b_keep, "key": _confirm_key, "kind": "confirm_cancel"})
	return r.end.y


func _visible_y(y: float, h: float) -> bool:
	return y + h > 0.0 and y < size.y


func _draw_field(f: Dictionary, at: Vector2, w: float) -> float:
	var key := str(f.get("key", ""))
	var ty := str(f.get("type", ""))
	var ed := editable(f)
	var y := at.y
	# label row
	var lc := Palette.WHITE if ed else Palette.TEXT_DIM
	g.text(Vector2(at.x, y + 14), str(f.get("label", key)), 14, lc)
	var cx := at.x + g.text_w(str(f.get("label", key)), 14) + 10
	if dirty.has(key):
		cx = _chip(Vector2(cx, y + 2), "CHANGED", Palette.CYAN).end.x + 6
	if str(f.get("apply", "live")) == "restart" and not is_local(key):
		cx = _chip(Vector2(cx, y + 2), "RESTART", Palette.AMBER).end.x + 6
	if restart_keys.has(key):
		cx = _chip(Vector2(cx, y + 2), "PENDING RESTART", Palette.AMBER, true).end.x + 6
	if locked.has(key):
		cx = _chip(Vector2(cx, y + 2), "LOCKED: " + str(locked[key]).to_upper(), Palette.TEXT_DIM).end.x + 6
	y += 20
	var help := str(f.get("help", ""))
	if help != "":
		for ln in g.wrap_plain(help, w, 11).slice(0, 2):
			g.text(Vector2(at.x, y + 10), str(ln), 11, Palette.TEXT_DIM)
			y += 14
	y += 4
	var v: Variant = cur(key)
	match ty:
		"bool":
			var r := Rect2(at.x, y, 44, 22)
			var on := bool(v)
			draw_rect(r, Palette.with_alpha(Palette.TEAL if on else Palette.TEXT_DIM, 0.3 if on else 0.1))
			draw_rect(r, Palette.TEAL if on else Palette.TEXT_DIM, false, 1.2)
			draw_rect(Rect2(r.position + Vector2(24 if on else 3, 3), Vector2(17, 16)), Palette.WHITE if ed else Palette.TEXT_DIM)
			g.text(Vector2(r.end.x + 10, y + 16), "ON" if on else "OFF", 13, Palette.TEAL if on else Palette.TEXT_DIM)
			if ed:
				_hits.append({"rect": r.grow(4), "key": key, "kind": "toggle"})
			y += 26
		"int", "float":
			var mn := float(f.get("min", 0.0))
			var mx := float(f.get("max", 100.0))
			if not use_slider(f):
				_edit_box(key, Rect2(at.x, y, minf(w, 220.0), 26), ed)
				g.text(Vector2(at.x + minf(w, 220.0) + 12, y + 18), "%s to %s" % [_num_text(mn, f), _num_text(mx, f)], 11, Palette.TEXT_DIM)
				y += 34
			else:
				var fv := float(v) if v != null else mn
				var bar := Rect2(at.x, y + 8, maxf(80.0, w - 130.0), 6)
				draw_rect(bar, Palette.with_alpha(Palette.INK, 0.95))
				draw_rect(bar, Palette.with_alpha(Palette.CYAN, 0.5), false, 1.0)
				var u := clampf((fv - mn) / maxf(0.0001, mx - mn), 0.0, 1.0)
				draw_rect(Rect2(bar.position, Vector2(bar.size.x * u, bar.size.y)), Palette.with_alpha(Palette.CYAN, 0.8 if ed else 0.3))
				draw_circle(bar.position + Vector2(bar.size.x * u, 3), 7.0, Palette.WHITE if ed else Palette.TEXT_DIM)
				g.text(Vector2(bar.position.x, y + 30), _num_text(mn, f), 10, Palette.TEXT_DIM)
				g.text(Vector2(bar.end.x - g.text_w(_num_text(mx, f), 10), y + 30), _num_text(mx, f), 10, Palette.TEXT_DIM)
				if ed:
					_hits.append({"rect": bar.grow_individual(4, 10, 4, 10), "key": key, "kind": "slider", "data": [bar, mn, mx]})
				var er := Rect2(bar.end.x + 14, y, w - bar.size.x - 14, 26)
				_edit_box(key, er, ed)
				y += 34
		"enum":
			var opts: Array = f.get("options", [])
			var sx := at.x
			for ov in opts:
				var o: Dictionary = ov if typeof(ov) == TYPE_DICTIONARY else {"value": ov, "label": str(ov)}
				var lab := str(o.get("label", o.get("value", "")))
				var bw := g.text_w(lab, 12) + 18
				if sx + bw > at.x + w:
					sx = at.x
					y += 28
				var r2 := Rect2(sx, y, bw, 24)
				var on2 := str(o.get("value", "")) == str(v)
				draw_rect(r2, Palette.with_alpha(Palette.CYAN, 0.3 if on2 else (0.1 if r2.has_point(_hover) and ed else 0.03)))
				draw_rect(r2, Palette.with_alpha(Palette.CYAN, 1.0 if on2 else 0.4), false, 1.0)
				g.text(r2.position + Vector2(9, 16), lab, 12, Palette.WHITE if on2 else (Palette.CYAN if ed else Palette.TEXT_DIM))
				if ed:
					_hits.append({"rect": r2, "key": key, "kind": "enum", "data": o.get("value", "")})
				sx += bw + 6
			y += 30
		"string", "url":
			if bool(f.get("readonly", false)):
				g.text(Vector2(at.x, y + 16), Rail._fit_static(g, str(v), w, 13), 13, Palette.TEXT)
				y += 24
			else:
				_edit_box(key, Rect2(at.x, y, w, 28), ed)
				if ty == "url" and str(v) != "" and not (str(v).begins_with("http://") or str(v).begins_with("https://")):
					g.text(Vector2(at.x, y + 42), "must start with http:// or https://", 11, Palette.AMBER)
					y += 16
				y += 32
		"secret":
			var is_set := typeof(v) == TYPE_DICTIONARY and bool((v as Dictionary).get("set", false))
			var cleared := dirty.has(key) and dirty[key] == null
			var pending := dirty.has(key) and typeof(dirty[key]) == TYPE_STRING
			var stt := "WILL BE CLEARED" if cleared else ("NEW KEY READY TO SAVE" if pending else ("KEY SET" if is_set else "NOT SET"))
			var sc := Palette.AMBER if cleared or pending else (Palette.GREEN if is_set else Palette.TEXT_DIM)
			draw_circle(Vector2(at.x + 6, y + 12), 4.0, sc)
			g.text(Vector2(at.x + 16, y + 16), stt, 13, sc)
			var bx := at.x + 20 + g.text_w(stt, 13) + 14
			if ed:
				if not bool(_secret_open.get(key, false)):
					_small_btn(Rect2(bx, y + 1, g.text_w("SET KEY...", 11) + 16, 22), "SET KEY...", Palette.CYAN, key, "secret_open")
					bx += g.text_w("SET KEY...", 11) + 22
				if is_set or pending:
					_small_btn(Rect2(bx, y + 1, g.text_w("CLEAR", 11) + 16, 22), "CLEAR", Palette.RED, key, "secret_clear")
			y += 28
			if bool(_secret_open.get(key, false)) and ed:
				var r3 := Rect2(at.x, y, w - 90, 28)
				_edit_box(key, r3, true)
				_small_btn(Rect2(r3.end.x + 8, y + 3, 80, 22), "USE KEY", Palette.TEAL, key, "secret_use")
				y += 34
			if key.begins_with("llm."):
				y = _llm_test_row(at, y, w)
		"cidr_list", "host_port_list":
			var lst: Array = v if typeof(v) == TYPE_ARRAY else []
			var sx2 := at.x
			if lst.is_empty():
				g.text(Vector2(at.x, y + 14), "(empty = automatic)" if ty == "cidr_list" else "(none)", 12, Palette.TEXT_DIM)
				y += 22
			else:
				for it in lst:
					var lab2 := str(it)
					var cw := g.text_w(lab2, 12) + (34 if ed else 16)
					if sx2 + cw > at.x + w:
						sx2 = at.x
						y += 26
					var cr := Rect2(sx2, y, cw, 22)
					draw_rect(cr, Palette.with_alpha(Palette.CYAN, 0.12))
					draw_rect(cr, Palette.with_alpha(Palette.CYAN, 0.6), false, 1.0)
					g.text(cr.position + Vector2(8, 15), lab2, 12, Palette.WHITE)
					if ed:
						var xr := Rect2(cr.end.x - 20, cr.position.y + 3, 16, 16)
						g.text(xr.position + Vector2(4, 12), "x", 12, Palette.RED if xr.has_point(_hover) else Palette.TEXT_DIM)
						_hits.append({"rect": xr, "key": key, "kind": "chip_del", "data": it})
					sx2 += cw + 6
				y += 28
			if ed:
				var ar := Rect2(at.x, y, w - 70, 26)
				var ae: LineEdit = _adds[key]
				var amsg := ""
				if ae.text.strip_edges() != "":
					amsg = WorldModel.check_cidr(ae.text) if ty == "cidr_list" else WorldModel.check_host_port(ae.text)
				_input_bg(ar, ae.has_focus(), amsg != "")
				if _visible_y(ar.position.y, ar.size.y):
					_shown[ae] = true
					ae.position = ar.position
					ae.size = ar.size
				_small_btn(Rect2(ar.end.x + 8, y + 2, 62, 22), "ADD", Palette.CYAN, key, "chip_add")
				y += 30
				var shown := amsg if amsg != "" else str(_add_err.get(key, ""))
				if shown != "":
					g.text(Vector2(at.x, y + 10), shown, 11, Palette.RED)
					y += 16
		"role_toggles":
			var opts2: Array = f.get("options", [])
			var on_list: Array = v if typeof(v) == TYPE_ARRAY else []
			var sx3 := at.x
			for ov in opts2:
				var o2: Dictionary = ov
				var role := str(o2.get("value", ""))
				var on3 := role in on_list
				if sx3 + 52 > at.x + w:
					sx3 = at.x
					y += 66
				var cell := Rect2(sx3, y, 50, 62)
				var col := Sprites.sig(str(o2.get("persona", "")))
				draw_rect(cell, Palette.with_alpha(col if on3 else Palette.TEXT_DIM, 0.18 if on3 else 0.04))
				draw_rect(cell, Palette.with_alpha(col if on3 else Palette.TEXT_DIM, 0.9 if on3 else 0.3), false, 1.2)
				var tex := Sprites.texture(str(o2.get("persona", "")), false, not on3)
				var ts := tex.get_size()
				var k := maxf(1.0, floorf(40.0 / maxf(ts.x, ts.y)))
				_sprites.append([tex, Rect2((cell.position + Vector2((50 - ts.x * k) * 0.5, 4)).round(), ts * k), Color.WHITE])
				g.text(cell.position + Vector2((50 - g.text_w(role.to_upper(), 9)) * 0.5, 58), role.to_upper(), 9, col if on3 else Palette.TEXT_DIM)
				if ed:
					_hits.append({"rect": cell, "key": key, "kind": "role", "data": role})
				sx3 += 56
			y += 68
		"json":
			var jr := Rect2(at.x, y, w, 96)
			if _visible_y(jr.position.y, jr.size.y):
				var te: TextEdit = _jsons[key]
				_shown[te] = true
				te.editable = ed
				te.position = jr.position
				te.size = jr.size
			y += 100
		_:
			g.text(Vector2(at.x, y + 14), str(v), 12, Palette.TEXT)
			y += 20
	# warning (bools: only when on)
	var warn := str(f.get("warning", ""))
	if warn != "" and (ty != "bool" or bool(v)):
		draw_rect(Rect2(at.x, y, w, 22), Palette.with_alpha(Palette.AMBER, 0.12))
		draw_rect(Rect2(at.x, y, 3, 22), Palette.AMBER)
		g.text(Vector2(at.x + 10, y + 15), Rail._fit_static(g, "! " + warn, w - 14, 12), 12, Palette.AMBER)
		y += 26
	if errors.has(key):
		g.text(Vector2(at.x, y + 12), Rail._fit_static(g, str(errors[key]), w, 12), 12, Palette.RED)
		y += 18
	return y


func _llm_test_row(at: Vector2, y: float, w: float) -> float:
	if not can_edit:
		return y
	_small_btn(Rect2(at.x, y + 2, g.text_w("TEST CONNECTION", 11) + 16, 22), "TEST CONNECTION", Palette.TEAL, "llm", "llm_test")
	if llm_result != "":
		g.text(Vector2(at.x + g.text_w("TEST CONNECTION", 11) + 28, y + 17), Rail._fit_static(g, llm_result, w - 160, 12), 12, Palette.GREEN if llm_result_ok else Palette.RED)
	return y + 30


func _edit_box(key: String, r: Rect2, ed: bool) -> void:
	var e: LineEdit = _edits[key]
	_input_bg(r, e.has_focus(), errors.has(key))
	if _visible_y(r.position.y, r.size.y):
		_shown[e] = true
		e.editable = ed
		e.position = r.position
		e.size = r.size


func _input_bg(r: Rect2, focus: bool, bad: bool) -> void:
	draw_rect(r, Palette.with_alpha(Palette.INK, 0.95))
	draw_rect(r, Palette.RED if bad else (Palette.CYAN if focus else Palette.with_alpha(Palette.CYAN, 0.45)), false, 1.0)


func _chip(at: Vector2, text: String, col: Color, filled: bool = false) -> Rect2:
	var r := Rect2(at.round(), Vector2(g.text_w(text, 9) + 8, 14))
	draw_rect(r, Palette.with_alpha(col, 0.9 if filled else 0.12))
	draw_rect(r, col, false, 1.0)
	g.text(r.position + Vector2(4, 11), text, 9, Palette.INK if filled else col)
	return r


func _small_btn(r: Rect2, label: String, col: Color, key: String, kind: String) -> void:
	var hov := r.has_point(_hover)
	draw_rect(r, Palette.with_alpha(col, 0.25 if hov else 0.08))
	draw_rect(r, col, false, 1.0)
	g.text(r.position + Vector2((r.size.x - g.text_w(label, 11)) * 0.5, r.size.y * 0.5 + 4), label, 11, Palette.WHITE if hov else col)
	_hits.append({"rect": r, "key": key, "kind": kind})


# ---------------------------------------------------------------- input

func _gui_input(event: InputEvent) -> void:
	if event is InputEventMouseMotion:
		var old_hover := _hover
		_hover = (event as InputEventMouseMotion).position
		if _drag_key != "":
			_slide(_drag_key, _hover.x)
		if _hover != old_hover:
			queue_redraw()
		var over := false
		for h in _hits:
			if ((h as Dictionary)["rect"] as Rect2).has_point(_hover):
				over = true
		mouse_default_cursor_shape = Control.CURSOR_POINTING_HAND if over else Control.CURSOR_ARROW
	elif event is InputEventMouseButton:
		var mb := event as InputEventMouseButton
		if mb.button_index == MOUSE_BUTTON_WHEEL_UP or mb.button_index == MOUSE_BUTTON_WHEEL_DOWN:
			if mb.pressed:
				scroll = clampf(scroll + (40.0 if mb.button_index == MOUSE_BUTTON_WHEEL_DOWN else -40.0), 0.0, maxf(0.0, content_h - size.y))
			accept_event()
			return
		if mb.button_index != MOUSE_BUTTON_LEFT:
			return
		if not mb.pressed:
			_end_drag()
			return
		for hv in _hits:
			var h: Dictionary = hv
			if not (h["rect"] as Rect2).has_point(mb.position):
				continue
			var key := str(h["key"])
			match str(h["kind"]):
				"toggle":
					var nxt := not bool(cur(key))
					if key == "agentic.preblocks" and not nxt and _confirm_key == "":
						_confirm_key = key  # H31: OFF needs an in-page confirm first
						_confirm_kind = "preblocks"
					else:
						set_val(key, nxt)
				"confirm_off":
					set_val(key, false)
					_confirm_key = ""
					_confirm_kind = ""
					_confirm_data = ""
				"confirm_cancel":
					_confirm_key = ""
					_confirm_kind = ""
					_confirm_data = ""
				"confirm_add":  # H43 item 1: the pending public subnet is confirmed
					var pend := _confirm_data
					_confirm_key = ""
					_confirm_kind = ""
					_confirm_data = ""
					if pend != "" and _adds.has(key):
						_adds[key].text = pend
						_add_item(key, true)
				"enum":
					set_val(key, h["data"])
				"slider":
					_drag_key = key
					_slide(key, mb.position.x)
				"chip_del":
					var lst: Array = (cur(key) as Array).duplicate()
					lst.erase(h["data"])
					set_val(key, lst)
				"chip_add":
					_add_item(key)
				"role":
					var on_list: Array = (cur(key) as Array).duplicate() if typeof(cur(key)) == TYPE_ARRAY else []
					if h["data"] in on_list:
						on_list.erase(h["data"])
					else:
						on_list.append(h["data"])
					set_val(key, on_list)
				"secret_open":
					_secret_open[key] = true
					(_edits[key] as LineEdit).grab_focus.call_deferred()
				"secret_clear":
					set_val(key, null)
					_secret_open[key] = false
				"secret_use":
					var tx := (_edits[key] as LineEdit).text.strip_edges()
					if tx != "":
						set_val(key, tx)
						_secret_open[key] = false
						(_edits[key] as LineEdit).text = ""
				"llm_test":
					llm_result = "TESTING..."
					llm_result_ok = true
					test_llm.emit()
			accept_event()
			queue_redraw()
			return


func _end_drag() -> void:
	var k := _drag_key
	_drag_key = ""
	if _drag_pending and k != "":
		_drag_pending = false
		local_changed.emit(k, values[k])


## Sliders only where dragging makes sense; a port or a 600..604800 s period is typed.
static func use_slider(f: Dictionary) -> bool:
	if str(f.get("key", "")).ends_with("port"):
		return false
	var mn := float(f.get("min", 0.0))
	var mx := float(f.get("max", 100.0))
	var step := float(f.get("step", 1.0 if str(f.get("type", "")) == "int" else 0.1))
	return step > 0.0 and (mx - mn) / step <= 240.0


func _slide(key: String, px: float) -> void:
	for hv in _hits:
		var h: Dictionary = hv
		if str(h["key"]) == key and str(h["kind"]) == "slider":
			var bar: Rect2 = (h["data"] as Array)[0]
			var mn: float = (h["data"] as Array)[1]
			var mx: float = (h["data"] as Array)[2]
			var f := field(key)
			var step := float(f.get("step", 1.0 if str(f.get("type", "")) == "int" else 0.1))
			var v := mn + clampf((px - bar.position.x) / bar.size.x, 0.0, 1.0) * (mx - mn)
			v = snappedf(v, step)
			if str(f.get("type", "")) == "int":
				set_val(key, int(v))
			else:
				set_val(key, v)
			if _edits.has(key):
				(_edits[key] as LineEdit).text = _num_text(cur(key), f)
			return
