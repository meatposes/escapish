class_name ConnectPanel
extends BlueprintOverlay
## Native-only boot screens: "WAKING THE CREW..." while a bundled server
## starts, and the CONNECT form (address, trust self-signed, CONNECT,
## RUN LOCAL SERVER, OFFLINE DEMO).

signal connect_requested(url: String, trust: bool)
signal local_requested
signal demo_requested
signal cancelled
signal token_entered(token: String)
signal servers_requested()  # H36: open the menu's SERVERS page

var mode := "connect"  # "connect" | "waking" | "connecting"
var message := ""
var has_local := false
var can_cancel := false  # true when a world is already showing behind us
var _trust := true
var _edit: LineEdit = null
var _tok: LineEdit = null
var _panel := Rect2()
var _check_rect := Rect2()
var _plate: Control = null
var _sprites: Array = []


func _ready() -> void:
	super._ready()
	visible = false
	_edit = LineEdit.new()
	_edit.placeholder_text = WorldClient.DEFAULT_SERVER
	_edit.add_theme_font_override("font", Palette.font())
	_edit.add_theme_font_size_override("font_size", 16)
	_edit.add_theme_color_override("font_color", Palette.WHITE)
	_edit.add_theme_color_override("font_placeholder_color", Palette.TEXT_DIM)
	_edit.add_theme_color_override("caret_color", Palette.CYAN_BRIGHT)
	var empty := StyleBoxEmpty.new()
	empty.content_margin_left = 10
	for st in ["normal", "focus", "read_only"]:
		_edit.add_theme_stylebox_override(st, empty)
	_edit.text_changed.connect(func(s: String) -> void:
		_trust = WorldClient.is_private_url(WorldClient.normalize_url(s))
		queue_redraw())
	_edit.text_submitted.connect(func(_s: String) -> void: _on_button("connect"))
	add_child(_edit)
	_tok = LineEdit.new()
	_tok.placeholder_text = "admin token (optional, from the server's admin link)"
	_tok.secret = true
	_tok.add_theme_font_override("font", Palette.font())
	_tok.add_theme_font_size_override("font_size", 13)
	_tok.add_theme_color_override("font_color", Palette.WHITE)
	_tok.add_theme_color_override("font_placeholder_color", Palette.TEXT_DIM)
	var empty2 := StyleBoxEmpty.new()
	empty2.content_margin_left = 10
	for st in ["normal", "focus", "read_only"]:
		_tok.add_theme_stylebox_override(st, empty2)
	_tok.visible = false
	add_child(_tok)
	_plate = Control.new()
	_plate.mouse_filter = Control.MOUSE_FILTER_IGNORE
	_plate.texture_filter = CanvasItem.TEXTURE_FILTER_NEAREST
	_plate.draw.connect(func() -> void:
		for sv in _sprites:
			_plate.draw_texture_rect(sv[0], sv[1], false))
	add_child(_plate)


## H38 item 2: the crew hop-in only animates during the waking/connecting
## phases; wants_anim() self-starts the redraws when the mode flips.
func wants_anim() -> bool:
	return mode != "connect"


func show_connect(msg: String, local_available: bool, cancel_ok: bool) -> void:
	mode = "connect"
	message = msg
	has_local = local_available
	can_cancel = cancel_ok
	var s := WorldClient.saved_settings()
	if _edit.text == "":
		_edit.text = str(s["url"])
	_trust = bool(s["trust"])
	visible = true
	_edit.visible = true
	_edit.grab_focus.call_deferred()


func show_waking(msg: String, m: String = "waking") -> void:
	mode = m
	message = msg
	visible = true
	_edit.visible = false
	if _tok != null:
		_tok.visible = false


func _draw() -> void:
	begin_draw()
	_sprites.clear()
	_plate.size = size
	_plate.queue_redraw()
	var vs := size
	draw_rect(Rect2(Vector2.ZERO, vs), Palette.with_alpha(Palette.BG_BOTTOM, 0.9 if can_cancel else 1.0))
	# blueprint grid behind
	var x := 0.0
	while x < vs.x:
		draw_line(Vector2(x, 0), Vector2(x, vs.y), Palette.GRID, 1.0)
		x += 26.0
	var y := 0.0
	while y < vs.y:
		draw_line(Vector2(0, y), Vector2(vs.x, y), Palette.GRID, 1.0)
		y += 26.0
	var pw := minf(560.0, vs.x - 40.0)
	var ph := 350.0 if mode == "connect" else 230.0
	_panel = Rect2(Vector2(round((vs.x - pw) * 0.5), round((vs.y - ph) * 0.5)), Vector2(pw, ph))
	frame(_panel, Palette.CYAN)
	var px := _panel.position.x + 26
	var py := _panel.position.y + 42
	g.text(Vector2(px, py), "ESCAPISH", 26, Palette.CYAN)
	g.text(Vector2(px + g.text_w("ESCAPISH", 26) + 12, py), "MULTI-SYS OVERVIEW", 12, Palette.TEXT_DIM)
	if mode != "connect":
		var title := "WAKING THE CREW..." if mode == "waking" else "CONNECTING..."
		g.text(Vector2(px, py + 40), title, 20, Palette.WHITE)
		var sub := "STARTING THE BUNDLED WORLD SERVER" if mode == "waking" else message
		g.text(Vector2(px, py + 62), sub, 12, Palette.TEXT_DIM)
		# the crew hopping in a line
		var sx := px
		for i in range(Sprites.CREW.size()):
			var persona: String = Sprites.CREW[i]
			var tex := Sprites.texture(persona)
			var ts := tex.get_size() * 2.0
			var hop: float = round(absf(sin(t * 5.0 + i * 0.7)) * 4.0) * 2.0
			var r := Rect2(Vector2(sx, _panel.end.y - 36 - ts.y - hop).round(), ts)
			if r.end.x > _panel.end.x - 20:
				break
			_sprites.append([tex, r])
			sx += ts.x + 6
		if mode == "waking" and message != "":
			g.text(Vector2(_panel.end.x - 26 - g.text_w("TRY " + message, 11), py + 62), "TRY " + message, 11, Palette.TEXT_DIM)
		if mode == "waking":
			button(Rect2(_panel.end.x - 26 - button_w("CANCEL", 12), _panel.position.y + 18, button_w("CANCEL", 12), 26), "CANCEL", Palette.CYAN, "cancel_wake", true, 12)
		return
	g.text(Vector2(px, py + 36), "CONNECT TO A WORLD SERVER", 16, Palette.WHITE)
	var er := Rect2(px, py + 50, pw - 52, 36)
	draw_rect(er, Palette.with_alpha(Palette.INK, 0.95))
	draw_rect(er, Palette.CYAN if _edit.has_focus() else Palette.with_alpha(Palette.CYAN, 0.6), false, 1.0)
	_edit.position = er.position
	_edit.size = er.size
	# trust checkbox
	_check_rect = Rect2(px, er.end.y + 14, 18, 18)
	draw_rect(_check_rect, Palette.with_alpha(Palette.INK, 0.95))
	draw_rect(_check_rect, Palette.CYAN, false, 1.0)
	if _trust:
		draw_polyline(PackedVector2Array([_check_rect.position + Vector2(4, 9), _check_rect.position + Vector2(8, 13), _check_rect.position + Vector2(14, 5)]), Palette.CYAN_BRIGHT, 2.0)
	g.text(_check_rect.position + Vector2(28, 14), "TRUST SELF-SIGNED CERTIFICATE", 13, Palette.TEXT)
	g.text(_check_rect.position + Vector2(28, 30), "for servers on your own network only", 11, Palette.TEXT_DIM)
	var tr := Rect2(px, _check_rect.end.y + 26, pw - 52, 30)
	draw_rect(tr, Palette.with_alpha(Palette.INK, 0.95))
	draw_rect(tr, Palette.with_alpha(Palette.CYAN, 0.4), false, 1.0)
	_tok.visible = true
	_tok.position = tr.position
	_tok.size = tr.size
	if message != "":
		g.text(Vector2(px, tr.end.y + 18), message.to_upper(), 12, Palette.AMBER)
	var by := _panel.end.y - 56
	var bx := px
	button(Rect2(bx, by, button_w("CONNECT", 15), 36), "CONNECT", Palette.CYAN, "connect", true, 15)
	bx += button_w("CONNECT", 15) + 10
	if has_local:
		button(Rect2(bx, by, button_w("RUN LOCAL SERVER", 13), 36), "RUN LOCAL SERVER", Palette.TEAL, "local", true, 13)
		bx += button_w("RUN LOCAL SERVER", 13) + 10
	button(Rect2(bx, by, button_w("OFFLINE DEMO", 13), 36), "OFFLINE DEMO", Palette.AMBER, "demo", true, 13)
	# H36: SERVERS shortcut - the page lists every server, not just this one.
	# Skipped when BACK is up (that state already offers navigation).
	if mode == "connect" and not can_cancel:
		button(Rect2(_panel.end.x - 26 - button_w("SERVERS", 11), _panel.position.y + 16,
				button_w("SERVERS", 11), 24), "SERVERS", Palette.TEAL, "servers", true, 11)
	if can_cancel:
		button(Rect2(_panel.end.x - 26 - button_w("BACK", 12), _panel.position.y + 18, button_w("BACK", 12), 26), "BACK", Palette.CYAN, "back", true, 12)


func _on_button(id: String) -> void:
	match id:
		"connect":
			var u := WorldClient.normalize_url(_edit.text if _edit.text.strip_edges() != "" else WorldClient.DEFAULT_SERVER)
			_edit.text = u
			show_waking(u, "connecting")
			connect_requested.emit(u, _trust)  # first: switch server (loads that server's own token)
			if _tok.text.strip_edges() != "":
				token_entered.emit(_tok.text.strip_edges())  # then: store the typed token for THIS server
		"local":
			show_waking("", "waking")
			local_requested.emit()
		"demo":
			visible = false
			_edit.visible = false
			_tok.visible = false
			demo_requested.emit()
		"servers":
			servers_requested.emit()
		"back":
			visible = false
			_edit.visible = false
			_tok.visible = false
			cancelled.emit()
		"cancel_wake":
			show_connect("", has_local, can_cancel)
	queue_redraw()


func _on_click_empty(pos: Vector2) -> void:
	if mode == "connect" and _check_rect.grow(4).has_point(pos):
		_trust = not _trust
		queue_redraw()
