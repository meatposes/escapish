class_name ProfileCard
extends BlueprintOverlay
## H48 item 4: the per-type profile. Clicking a group (or a building of that
## type) opens the profile for its kind - container, service/port, file/folder,
## host - with facts, its chests, its asks and last checked. Compact; reuses
## the H43 address-card pattern (sections, lines, shared scroll component).
## The rail precomputes ctx from the REAL snapshot shape (chests/questions are
## LISTS): {"facts": [String], "members": [chest dict], "asks": [question dict],
## "last": float}.

signal closed
signal chest_clicked(chest_id: String)  # a chest row opens the chest card (rail forwards it)
signal question_clicked(proposal_id: String)  # an ask row opens the proposal card

const KIND_LABELS := {"container": "CONTAINERS", "service": "SERVICES / PORTS",
					  "folder": "FILES / FOLDERS", "host": "HOST", "topic": "LEARNED TOPIC"}

var kind := ""
var key := ""
var title := ""
var ctx := {}
var _panel := Rect2()
var _band := Rect2()


static func kind_for_group(grp: String) -> String:
	## A group key -> the profile kind it opens (H48 item 4).
	if grp.begins_with("container-"):
		return "container"
	if grp.begins_with("service-exposed:"):
		return "service"
	if grp.begins_with("host-"):
		return "host"
	if grp.begins_with("learned-topic:"):
		# learned-topic:<read>/<district>:<target> - the read decides the kind
		var read := grp.get_slice("learned-topic:", 1).get_slice("/", 0)
		if read in ["cat", "ls", "stat", "head", "tail", "grep", "find", "less", "file", "strings"]:
			return "folder"
		if read in ["docker", "podman", "ctr", "crictl"]:
			return "container"
		return "topic"
	return "topic"


static func fmt_t(v: Variant) -> String:
	## unix seconds -> UTC stamp; "" when missing or zero.
	if v == null or float(v) <= 0.0:
		return ""
	return Time.get_datetime_string_from_unix_time(int(v), true)


func _ctx_arr(k: String) -> Array:
	var v: Variant = ctx.get(k, null)
	return v if typeof(v) == TYPE_ARRAY else []


func show_profile(kind_str: String, key_str: String, title_str: String, context := {}) -> void:
	kind = kind_str
	key = key_str
	title = title_str
	ctx = context
	visible = true
	queue_redraw()


func _draw() -> void:
	if title == "":
		return
	begin_draw()
	var vs := size
	draw_rect(Rect2(Vector2.ZERO, vs), Palette.SHADE)
	var pw := minf(560.0, vs.x - 32.0)
	var h_full := _render(Vector2.ZERO, pw, false)
	var h := minf(h_full, vs.y - 24.0)
	_panel = Rect2(Vector2(round((vs.x - pw) * 0.5), round(maxf(12.0, (vs.y - h) * 0.5))), Vector2(pw, h))
	# H41: the body scrolls inside the panel when it is taller than the screen.
	scroll_setup(h_full, h)
	var band := Rect2()
	if scroll_max() > 0.0:
		band = Rect2(_panel.position.x + 6.0, _panel.position.y + 6.0, _panel.size.x - 12.0, _panel.size.y - 20.0)
	_band = band
	frame(_panel, Palette.CYAN)
	_render(_panel.position, pw, true, scroll, band)
	if scroll_max() > 0.0:
		scroll_draw_bar(self, band, Palette.CYAN)


func _render(o: Vector2, pw: float, do_draw: bool, scr := 0.0, band := Rect2()) -> float:
	var pad := 22.0
	var x := o.x + pad
	var cw := pw - pad * 2.0
	var y := o.y + 22.0 - scr
	var facts := _ctx_arr("facts")
	var members := _ctx_arr("members")
	var asks := _ctx_arr("asks")
	# head
	if do_draw and _vis(band, y, 44.0):
		g.text(Vector2(x, y + 6), Rail._fit_static(g, title, cw, 16), 16, Palette.CYAN_BRIGHT)
		var sub := str(KIND_LABELS.get(kind, kind)).to_upper()
		if key != "":
			sub += "   " + key
		g.text(Vector2(x, y + 26), Rail._fit_static(g, sub, cw, 10), 10, Palette.TEXT_DIM)
	y += 40.0
	if not facts.is_empty():
		y = _section(x, y, cw, "FACTS", do_draw and _vis(band, y, 18.0 + facts.size() * 16.0))
		for f in facts:
			y = _line(x, y, str(f), do_draw and _vis(band, y, 16.0), 11, Palette.TEXT)
		y += 4.0
	if not members.is_empty():
		y = _section(x, y, cw, "CHESTS", do_draw and _vis(band, y, 18.0 + members.size() * 17.0))
		for v in members:
			var m: Dictionary = v
			var sev := str(m.get("severity", "info"))
			var col := Palette.AMBER if sev in ["critical", "high"] else Palette.TEXT
			var st := str(m.get("status", ""))
			var line := "[%s] %s%s" % [sev.to_upper(), str(m.get("title", "")), "  " + st if st != "" else ""]
			if do_draw and _vis(band, y, 17.0):
				button(Rect2(x, y + 2.0, cw, 17.0), Rail._fit_static(g, line, cw - 8.0, 11),
					   col, "chest:" + str(m.get("id", "")), true, 11)
			y += 17.0
		y += 4.0
	if not asks.is_empty():
		y = _section(x, y, cw, "ASKS", do_draw and _vis(band, y, 18.0 + asks.size() * 17.0))
		for v in asks:
			var q: Dictionary = v
			var tier := str(q.get("tier", ""))
			var line := "%s  %s" % [tier if tier != "" else "?", str(q.get("title", ""))]
			if do_draw and _vis(band, y, 17.0):
				button(Rect2(x, y + 2.0, cw, 17.0), Rail._fit_static(g, line, cw - 8.0, 11),
					   Palette.AMBER, "ask:" + str(q.get("id", "")), true, 11)
			y += 17.0
		y += 4.0
	# last checked
	var last := fmt_t(ctx.get("last", null))
	y = _section(x, y, cw, "LAST CHECKED", do_draw and _vis(band, y, 18.0))
	y = _line(x, y, "never" if last == "" else last, do_draw and _vis(band, y, 16.0), 11,
				Palette.TEXT if last != "" else Palette.TEXT_DIM)
	y += 8.0
	if do_draw and _vis(band, y, 34.0):
		var bw := button_w("CLOSE", 12) + 18.0
		button(Rect2(x + cw - bw, y + 8.0, bw, 24.0), "CLOSE", Palette.CYAN, "close", true, 12)
	return y + 40.0


func _vis(band: Rect2, y: float, h := 80.0) -> bool:
	return band.get_area() <= 0.0 or BlueprintOverlay.band_vis(band, y, h)


func _section(x: float, y: float, cw: float, t: String, dd: bool) -> float:
	y += 16.0
	if dd:
		g.text(Vector2(x, y), t, 12, Palette.AMBER)
		var tw := g.text_w(t, 12) + 8
		draw_line(Vector2(x + tw, y - 4), Vector2(x + cw, y - 4), Palette.with_alpha(Palette.AMBER, 0.25), 1.0)
	return y + 2.0


func _line(x: float, y: float, txt: String, dd: bool, fs := 11, col: Color = Palette.TEXT) -> float:
	if dd:
		g.text(Vector2(x, y + 12), Rail._fit_static(g, txt, cw_max(x), fs), fs, col)
	return y + float(fs + 5)


func cw_max(x: float) -> float:
	return maxf(20.0, _panel.end.x - 22.0 - x)


func _on_button(id: String) -> void:
	if id == "close":
		closed.emit()
	elif id.begins_with("chest:"):
		chest_clicked.emit(id.substr(6))
	elif id.begins_with("ask:"):
		question_clicked.emit(id.substr(4))


func _gui_input(event: InputEvent) -> void:
	if event is InputEventKey and (event as InputEventKey).pressed:
		if (event as InputEventKey).keycode == KEY_ESCAPE:
			closed.emit()
			accept_event()
			return
	if scroll_handle(event, _band):
		accept_event()
		return
	super._gui_input(event)