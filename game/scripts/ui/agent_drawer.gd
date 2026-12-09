class_name AgentDrawer
extends BlueprintOverlay
## Non-modal log drawer for one agent's reasoning (`thought`). Sits at the
## bottom-left of the map; this Control is sized to the drawer itself.

var agent: Dictionary = {}
var tools_known := 0  # H46 item 7: snapshot toolbox count - "knows N tools" in the header
var _open_t := 0.0
var _plate: Control = null
var _portrait := Rect2()
var _band_rect := Rect2()  # H41 item 4b: body band the scroll wheel/drag is gated to


func _ready() -> void:
	super._ready()
	visible = false
	clip_contents = true  # H41 item 4: scrolled-out body never spills on the map
	_plate = Control.new()
	_plate.mouse_filter = Control.MOUSE_FILTER_IGNORE
	_plate.texture_filter = CanvasItem.TEXTURE_FILTER_NEAREST
	_plate.draw.connect(func() -> void:
		if not agent.is_empty():
			_plate.draw_texture_rect(Sprites.texture(str(agent.get("persona", ""))), _portrait, false))
	add_child(_plate)


func show_agent(a: Dictionary) -> void:
	agent = a
	visible = true
	_open_t = t
	scroll = 0.0  # H41 item 4: a new agent starts at the top


func refresh(a: Dictionary) -> void:
	if not agent.is_empty() and str(a.get("id", "")) == str(agent.get("id", "")):
		agent = a
		queue_redraw()


## H38 item 2: only the 0.22 s slide-in open animation needs per-frame redraws.
func wants_anim() -> bool:
	return t - _open_t < 0.22


## Height needed for `width` (the owner sizes us explicitly).
func wanted_height(width: float) -> float:
	if g == null or agent.is_empty():
		return 160.0
	var lines := wrap_rich(str(agent.get("thought", "")), width - 44, 15)
	var said := g.wrap_plain(_said(), width - 60, 14)  # H41 item 4: match _draw's wrap width
	var nb := 0
	for n in _notebook():
		nb += g.wrap_plain("- " + str(n), width - 60, 13).size()
	return 120.0 + lines.size() * 21.0 + said.size() * 19.0 + 30.0 + (nb * 17.0 + 34.0 if nb > 0 else 0.0)


func _notebook() -> Array:
	var v: Variant = agent.get("notebook", [])
	if typeof(v) != TYPE_ARRAY:
		return []
	var out: Array = []
	for n in v as Array:
		out.append(str((n as Dictionary).get("text", n)) if typeof(n) == TYPE_DICTIONARY else str(n))
	return out


func _said() -> String:
	var v: Variant = agent.get("said", null)
	return (v as String).strip_edges() if typeof(v) == TYPE_STRING else ""


func _draw() -> void:
	if agent.is_empty():
		return
	begin_draw()
	var u := clampf((t - _open_t) / 0.22, 0.0, 1.0)
	var r := Rect2(Vector2(0, (1.0 - u) * 30.0), size)
	var persona := str(agent.get("persona", ""))
	var col := Sprites.sig(persona)
	frame(r.grow(-4), col)
	var ts := Sprites.texture(persona).get_size() * 2.0
	var pbox := Rect2(r.position + Vector2(20, 18), ts + Vector2(8, 8))
	draw_rect(pbox, Palette.with_alpha(col, 0.12))
	draw_rect(pbox, col, false, 1.2)
	_portrait = Rect2((pbox.position + Vector2(4, 4)).round(), ts)
	_plate.size = size
	_plate.queue_redraw()
	var x := pbox.end.x + 14
	var y := r.position.y + 40
	# H41 item 3a: reserve the close-button column (the X sits at r.end.x-52,
	# 34 wide) and fit every header-right value so nothing runs into it.
	var rx := r.end.x - 58.0
	var tag := WorldModel.role_tag(str(agent.get("role", "")))
	var who := "%s / %s" % [Sprites.display_name(persona, str(agent.get("name", ""))), tag]
	g.text(Vector2(x, y), Rail._fit_static(g, who, rx - x, 18), 18, col)
	y += 18
	g.text(Vector2(x, y), "THOUGHT LOG", 12, Palette.TEXT_DIM)
	var lt := ""
	if agent.has("xp"):
		lt = Rail._fit_static(g, "LEVEL %d  /  %d XP" % [int(agent.get("level", 0)), int(agent.get("xp", 0))], maxf(40.0, (rx - x) * 0.5), 11)
	var st := str(agent.get("state", "")).to_upper()
	var ltw := g.text_w(lt, 11) + (10.0 if lt != "" else 0.0)
	st = Rail._fit_static(g, st, maxf(20.0, rx - x - ltw), 12)
	g.text(Vector2(rx - ltw - g.text_w(st, 12), y), st, 12, Palette.AMBER)
	if lt != "":
		g.text(Vector2(rx - g.text_w(lt, 11), y), lt, 11, Color("#fff6a0"))
	y += 22
	var dist := str(agent.get("district", ""))
	var meta := "MAPPING %d%%" % int(round(float(agent.get("mapping", 0.0)) * 100.0))
	if dist.find(":") >= 0:
		meta += "   ZONE: " + dist.get_slice(":", 1).to_upper()
	if tools_known > 0:  # H46 item 7: the crew knows what is installed
		meta += "   KNOWS %d TOOLS" % tools_known
	g.text(Vector2(x, y), Rail._fit_static(g, meta, rx - x, 12), 12, Palette.TEXT_DIM)
	x = r.position.x + 22
	var body_y0 := maxf(y, pbox.end.y) + 8
	# H41 item 4: the body scrolls inside a clipped band; header/close stay put.
	var ch := wanted_height(size.x)
	scroll_setup(ch, size.y)
	var clip_top := body_y0 - 2.0
	var clip_bot := r.end.y - 6.0
	var band := Rect2(r.position.x, clip_top, r.size.x, clip_bot - clip_top)
	_band_rect = band
	y = body_y0
	var bub: Variant = agent.get("bubble", null)
	if typeof(bub) == TYPE_STRING and (bub as String) != "" and (bub as String) != "???":
		y += 18
		var by := y - scroll
		if by > clip_top and by < clip_bot:
			g.text(Vector2(x, by), "> " + (bub as String), 14, Palette.TEAL)
	var said := _said()
	if said != "":
		y += 8
		var sl := g.wrap_plain(said, size.x - 60, 14)
		var sr := Rect2(x - 6, y - scroll, size.x - 32, sl.size() * 19.0 + 10)
		var sic := sr.intersection(band)
		if sic.get_area() > 0.0:
			draw_rect(sic, Palette.with_alpha(col, 0.08))
			draw_rect(Rect2(sic.position, Vector2(3, sic.size.y)), col)
		for ln in sl:
			y += 19
			var ly := y - scroll
			if ly > clip_top and ly < clip_bot:
				g.text(Vector2(x + 6, ly), str(ln), 14, col)
		y += 12
	y += 6
	# thought: uniform 21px pitch - draw only the visible window, keeping pitch
	var th_lines: Array = wrap_rich(str(agent.get("thought", "")), size.x - 44, 15)
	var th_top := y
	var win := scroll_window(th_lines.size(), 21.0, scroll, th_top, clip_top - 4.0, clip_bot + 4.0)
	if not win.is_empty():
		draw_rich(th_lines.slice(win[0], int(win[1]) + 1), Vector2(x, th_top + float(win[0]) * 21.0 - scroll), 15, Palette.TEXT, Palette.CYAN_BRIGHT, 21.0)
	y = th_top + float(th_lines.size()) * 21.0
	var nb := _notebook()
	if not nb.is_empty():
		y += 22
		var ny := y - scroll
		if ny > clip_top and ny < clip_bot:
			g.text(Vector2(x, ny), "NOTEBOOK", 12, Palette.AMBER)
			draw_line(Vector2(x + 70, ny - 4), Vector2(size.x - 24, ny - 4), Palette.with_alpha(Palette.AMBER, 0.25), 1.0)
		y += 4
		for n in nb:
			for ln in g.wrap_plain("- " + str(n), size.x - 60, 13):
				y += 17
				var lny := y - scroll
				if lny > clip_top and lny < clip_bot:
					g.text(Vector2(x + 4, lny), str(ln), 13, Palette.TEXT_DIM)
	# H41 item 4b: shared scrollbar (wheel + thumb/track/touch drag) when the log overflows
	scroll_draw_bar(self, r, Palette.CYAN)
	button(Rect2(r.end.x - 52, r.position.y + 14, 34, 26), "X", Palette.CYAN, "close")


func _on_button(id: String) -> void:
	if id == "close":
		visible = false


## H41 item 4b: wheel + thumb/track drag scroll the body (shared component).
func _gui_input(event: InputEvent) -> void:
	if scroll_handle(event, _band_rect):
		accept_event()
		return
	super._gui_input(event)
