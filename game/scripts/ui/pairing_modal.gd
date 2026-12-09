class_name PairingModal
extends BlueprintOverlay
## Pairing with a nearby game: both humans compare the 6-digit code and
## approve (docs/PEERS.md). Pops automatically for incoming requests.

signal peer_command(peer_id: String, action: String)
signal dismissed(peer_id: String)

var peer: Dictionary = {}
var _panel := Rect2()
var _busy := false
var _spin := false  # H38 item 2: set while any progress ring is pending


func _ready() -> void:
	super._ready()
	visible = false


func show_peer(p: Dictionary) -> void:
	peer = p
	_busy = false
	visible = true


## H38 item 2: per-frame redraws only while the spinner is live or the
## entrance (t < 0.25 s) is playing.
func wants_anim() -> bool:
	return _spin or t < 0.25


func refresh(p: Dictionary) -> void:
	if not peer.is_empty() and str(p.get("id", "")) == str(peer.get("id", "")):
		peer = p
		_busy = false
		queue_redraw()


static func format_code(code: Variant) -> String:
	var s := str(code) if code != null else ""
	s = s.strip_edges()
	if s.length() == 6 and s.is_valid_int():
		return s.substr(0, 3) + " " + s.substr(3, 3)
	return s if s != "" else "--- ---"


func _draw() -> void:
	_spin = false
	if peer.is_empty():
		return
	begin_draw()
	var vs := size
	draw_rect(Rect2(Vector2.ZERO, vs), Palette.SHADE)
	var pw := minf(560.0, vs.x - 32.0)
	var ph := 380.0
	_panel = Rect2(Vector2(round((vs.x - pw) * 0.5), round((vs.y - ph) * 0.5)), Vector2(pw, ph))
	var u := clampf(t / 0.25, 0.0, 1.0)
	var cc := _panel.get_center()
	var sc := 0.94 + 0.06 * u
	draw_set_transform(cc - cc * sc, 0.0, Vector2(sc, sc))
	frame(_panel, Palette.ALLY)
	var name := str(peer.get("name", "another game"))
	var stt := str(peer.get("state", ""))
	var x := _panel.position.x + 28
	var y := _panel.position.y + 42
	var title := "%s WANTS TO PAIR" % name.to_upper() if stt == "incoming" else "PAIRING WITH %s" % name.to_upper()
	if stt == "paired":
		title = "PAIRED WITH %s" % name.to_upper()
	g.text(Vector2(x, y), title, 20, Palette.ALLY)
	g.text(Vector2(x, y + 20), "%s  -  ANOTHER ESCAPISH GAME ON YOUR NETWORK" % str(peer.get("addr", "")), 11, Palette.TEXT_DIM)
	# the code
	var code := format_code(peer.get("code", null))
	var cfs := 58
	var cw := g.text_w(code, cfs)
	var cr := Rect2(_panel.position.x + (pw - cw - 60) * 0.5, y + 40, cw + 60, 84)
	draw_rect(cr, Palette.with_alpha(Palette.INK, 0.95))
	draw_rect(cr, Palette.with_alpha(Palette.ALLY, 0.8), false, 1.5)
	g.text(Vector2(cr.position.x + 30, cr.end.y - 20), code, cfs, Palette.WHITE)
	y = cr.end.y + 24
	g.text(Vector2(x, y), "Check that %s's screen shows the same code." % name, 14, Palette.TEXT)
	g.text(Vector2(x, y + 18), "Different code? Press REJECT - someone may be in the middle.", 12, Palette.TEXT_DIM)
	y += 40
	# progress
	var me := bool(peer.get("i_approved", false))
	var them := bool(peer.get("they_approved", false))
	_progress(Vector2(x, y), "YOU", me, "approved", "not yet")
	_progress(Vector2(x + (pw - 56) * 0.5, y), name.to_upper(), them, "approved", "waiting for %s to approve" % name)
	y += 30
	g.text(Vector2(x, y + 4), "Pairing shares both whole maps, evidence included.", 11, Palette.TEXT_DIM)
	# buttons
	var by := _panel.end.y - 54
	var bx := x
	if stt in ["outgoing", "incoming"]:
		var la := "APPROVED" if me else ("APPROVING..." if _busy else "APPROVE")
		button(Rect2(bx, by, button_w(la, 15), 36), la, Palette.ALLY, "approve", not me and not _busy, 15)
		bx += button_w(la, 15) + 10
		button(Rect2(bx, by, button_w("REJECT", 15), 36), "REJECT", Palette.RED, "reject", true, 15)
	var ll := "CLOSE" if stt == "paired" else "LATER"
	button(Rect2(_panel.end.x - 28 - button_w(ll, 13), by, button_w(ll, 13), 36), ll, Palette.CYAN, "later", true, 13)
	draw_set_transform(Vector2.ZERO, 0.0, Vector2.ONE)


func _progress(at: Vector2, who: String, ok: bool, yes: String, no: String) -> void:
	_spin = _spin or not ok
	var c := at + Vector2(8, 0)
	if ok:
		g.check(c, 7.0)
	else:
		var a := fposmod(t * 3.0, TAU)
		draw_arc(c, 7.0, a, a + 4.2, 14, Palette.AMBER, 1.6, true)
	g.text(at + Vector2(22, 5), who, 12, Palette.WHITE)
	g.text(at + Vector2(22, 20), (yes if ok else no).to_upper(), 10, Palette.GREEN if ok else Palette.AMBER)


func _on_button(id: String) -> void:
	var pid := str(peer.get("id", ""))
	match id:
		"approve":
			_busy = true
			peer_command.emit(pid, "approve")
		"reject":
			peer_command.emit(pid, "reject")
			visible = false
		"later":
			visible = false
			dismissed.emit(pid)
	queue_redraw()


func _unhandled_key_input(event: InputEvent) -> void:
	if visible and event is InputEventKey and (event as InputEventKey).pressed and (event as InputEventKey).keycode == KEY_ESCAPE:
		_on_button("later")
		get_viewport().set_input_as_handled()
