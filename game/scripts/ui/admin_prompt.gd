class_name AdminPrompt
extends BlueprintOverlay
## Approvals, settings and pairing are admin-gated on the server. When a
## write comes back 403 "admin ...", this card explains how to get the
## admin link, takes a pasted token, and retries the action.

signal token_saved(token: String, retry: Callable)

var message := ""
var server := ""
var retry: Callable = Callable()
var _edit: LineEdit = null
var _panel := Rect2()


func _ready() -> void:
	super._ready()
	visible = false
	_edit = LineEdit.new()
	_edit.placeholder_text = "paste the admin token"
	_edit.secret = true
	_edit.add_theme_font_override("font", Palette.font())
	_edit.add_theme_font_size_override("font_size", 15)
	_edit.add_theme_color_override("font_color", Palette.WHITE)
	_edit.add_theme_color_override("font_placeholder_color", Palette.TEXT_DIM)
	_edit.add_theme_color_override("caret_color", Palette.CYAN_BRIGHT)
	var empty := StyleBoxEmpty.new()
	empty.content_margin_left = 10
	for st in ["normal", "focus", "read_only"]:
		_edit.add_theme_stylebox_override(st, empty)
	_edit.visible = false
	_edit.text_changed.connect(func(_t: String) -> void: queue_redraw())
	_edit.text_submitted.connect(func(_t: String) -> void: _on_button("save"))
	add_child(_edit)


func show_prompt(msg: String, server_url: String, retry_cb: Callable) -> void:
	message = msg
	server = server_url
	retry = retry_cb
	_edit.text = ""
	visible = true
	_edit.visible = true
	_edit.grab_focus.call_deferred()


func _draw() -> void:
	begin_draw()
	var vs := size
	draw_rect(Rect2(Vector2.ZERO, vs), Palette.SHADE)
	var pw := minf(620.0, vs.x - 28.0)
	var ph := 360.0
	_panel = Rect2(Vector2(round((vs.x - pw) * 0.5), round((vs.y - ph) * 0.5)), Vector2(pw, ph))
	frame(_panel, Palette.AMBER)
	var x := _panel.position.x + 26
	var w := pw - 52
	var y := _panel.position.y + 40
	# padlock
	var lc := Vector2(x + 12, y - 8)
	draw_arc(lc + Vector2(0, -2), 7, PI, TAU, 12, Palette.AMBER, 2.5, true)
	draw_rect(Rect2(lc + Vector2(-10, -2), Vector2(20, 15)), Palette.AMBER)
	g.text(Vector2(x + 34, y), "THIS NEEDS THE ADMIN LINK", 20, Palette.AMBER)
	y += 10
	if message != "":
		y += 18
		g.text(Vector2(x, y), Rail._fit_static(g, "Server said: " + message, w, 12), 12, Palette.TEXT_DIM)
	var origin := server if server != "" else "https://<this server>:8099"
	var text := "Approvals, settings and pairing need the admin link. On the server run:"
	for ln in g.wrap_plain(text, w, 14):
		y += 20
		g.text(Vector2(x, y), str(ln), 14, Palette.TEXT)
	y += 10
	var cr := Rect2(x, y, w, 26)
	draw_rect(cr, Palette.with_alpha(Palette.INK, 0.95))
	draw_rect(Rect2(cr.position, Vector2(3, 26)), Palette.CYAN)
	g.text(cr.position + Vector2(12, 18), "escapish-server --show-admin-link", 14, Palette.CYAN_BRIGHT)
	y += 30
	for ln in g.wrap_plain("then open %s/#admin=<token> once in this browser (it's remembered) - or paste the token here:" % origin, w, 13):
		y += 18
		g.text(Vector2(x, y), str(ln), 13, Palette.TEXT)
	y += 12
	var er := Rect2(x, y, w, 32)
	draw_rect(er, Palette.with_alpha(Palette.INK, 0.95))
	draw_rect(er, Palette.AMBER if _edit.has_focus() else Palette.with_alpha(Palette.AMBER, 0.6), false, 1.2)
	_edit.position = er.position
	_edit.size = er.size
	var by := _panel.end.y - 52
	var lab := "SAVE TOKEN & RETRY" if retry.is_valid() else "SAVE TOKEN"
	button(Rect2(x, by, button_w(lab, 14), 36), lab, Palette.AMBER, "save", _edit.text.strip_edges() != "", 14)
	button(Rect2(_panel.end.x - 26 - button_w("CANCEL", 13), by, button_w("CANCEL", 13), 36), "CANCEL", Palette.CYAN, "cancel", true, 13)


func _on_button(id: String) -> void:
	match id:
		"save":
			var tok := _edit.text.strip_edges()
			if tok == "":
				return
			visible = false
			_edit.visible = false
			token_saved.emit(tok, retry)
		"cancel":
			visible = false
			_edit.visible = false


func _unhandled_key_input(event: InputEvent) -> void:
	if visible and event is InputEventKey and (event as InputEventKey).pressed and (event as InputEventKey).keycode == KEY_ESCAPE:
		_on_button("cancel")
		get_viewport().set_input_as_handled()
