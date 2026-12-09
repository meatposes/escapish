class_name AwayPanel
extends BlueprintOverlay
## "While you were away" digest (modal). SHOW ME acknowledges it.

signal seen

var away: Dictionary = {}
var now := 0.0
var _panel := Rect2()


func _ready() -> void:
	super._ready()
	visible = false


func show_away(a: Dictionary, server_now: float) -> void:
	away = a
	now = server_now
	visible = true
	t = 0.0


## H38 item 2: the digest counts up over ~1.4 s after show, then the panel
## is static; the hidden->visible transition covers the first frame.
func wants_anim() -> bool:
	return t < 1.5


func _draw() -> void:
	if away.is_empty():
		return
	begin_draw()
	var vs := size
	draw_rect(Rect2(Vector2.ZERO, vs), Palette.SHADE)
	var pw := minf(460.0, vs.x - 32.0)
	var ph := 300.0
	_panel = Rect2(Vector2(round((vs.x - pw) * 0.5), round((vs.y - ph) * 0.5)), Vector2(pw, ph))
	var u := clampf(t / 0.3, 0.0, 1.0)
	var cc := _panel.get_center()
	var sc := 0.94 + 0.06 * u
	draw_set_transform(cc - cc * sc, 0.0, Vector2(sc, sc))
	frame(_panel, Palette.CYAN)
	var x := _panel.position.x + 26
	var y := _panel.position.y + 40
	g.text(Vector2(x, y), "WHILE YOU WERE AWAY", 22, Palette.WHITE)
	y += 24
	var since := float(away.get("since", now))
	g.text(Vector2(x, y), "LAST %s  -  THE AGENTS KEPT DIGGING" % WorldModel.human_duration(now - since).to_upper(), 12, Palette.TEXT_DIM)
	y += 26
	var items := [
		["FACTS LEARNED", int(away.get("facts", 0)), Palette.TEAL],
		["BUILDINGS RAISED", int(away.get("buildings", 0)), Palette.CYAN],
		["CHESTS FOUND", int(away.get("chests", 0)), Palette.AMBER],
	]
	for i in range(items.size()):
		var it: Array = items[i]
		var r := Rect2(x, y, pw - 52, 38)
		var col: Color = it[2]
		var shown := int(round(float(it[1]) * clampf((t - 0.15 - i * 0.12) / 0.6, 0.0, 1.0)))
		draw_rect(r, Palette.with_alpha(col, 0.07))
		draw_rect(Rect2(r.position, Vector2(3, r.size.y)), col)
		g.text(Vector2(r.position.x + 14, r.position.y + 25), str(it[0]), 14, Palette.TEXT)
		var vs2 := "+%d" % shown
		g.text(Vector2(r.end.x - 12 - g.text_w(vs2, 22), r.position.y + 28), vs2, 22, col)
		y += 46
	y += 10
	var bw := button_w("SHOW ME", 16) + 20
	button(Rect2(_panel.position.x + (pw - bw) * 0.5, y, bw, 38), "SHOW ME", Palette.CYAN, "seen", true, 16)
	draw_set_transform(Vector2.ZERO, 0.0, Vector2.ONE)


func _on_button(id: String) -> void:
	if id == "seen":
		visible = false
		seen.emit()


func _unhandled_key_input(event: InputEvent) -> void:
	if visible and event is InputEventKey and (event as InputEventKey).pressed and (event as InputEventKey).keycode in [KEY_ENTER, KEY_ESCAPE, KEY_SPACE]:
		_on_button("seen")
		get_viewport().set_input_as_handled()
