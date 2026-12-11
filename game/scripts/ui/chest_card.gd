class_name ChestCard
extends BlueprintOverlay
## Loot chest card (modal). Opening a `new` chest plays a quick loot pop.
## Buttons: I FIXED IT / ACCEPT RISK (needs a justification) / CLOSE.

signal action_requested(chest_id: String, action: String, justification: String)
signal closed
signal ask_requested(chest_id: String, question: String)
## A read-only (can_edit=false) client clicked a gated write (fix/accept):
## the main scene opens the admin prompt; the click runs after the token is saved.
signal admin_locked_click(action: String)

const ASK_PLACEHOLDER := "How do I fix this here?"

var answerer: Dictionary = {}  # agent guessed to answer (from the chest district)
var _ask_state := ""  # "" | input | wait | answer | error
var _ask_edit: LineEdit = null
var _ask_t0 := 0.0
var _answer_blocks: Array = []
var _answer_persona := ""
var _ask_error := ""
var _ans_scroll := 0.0
var _ans_max := 0.0
var _ans_rect := Rect2()
var _plate: Control = null
var _sprites: Array = []  # [tex, rect] for the nearest-filtered child

var chest: Dictionary = {}
var building: Dictionary = {}
var district_label := ""
## True when the server says this client is read-only (settings_meta.can_edit=false):
## the fix/accept buttons draw a lock and their clicks open the admin prompt first.
var locked := false
var _pop_t := -1.0  # time the loot pop started (-1 = no pop)
var _accept_mode := false
var _toast := ""
var _toast_col := Palette.TEAL
var _edit: LineEdit = null
var _panel := Rect2()
var _band := Rect2()  # H41 item 4c: scroll band (empty = body fits, no scroll)
var _edit_rect := Rect2()  # H41 item 4c: justification field screen rect
var _ask_rect := Rect2()  # H41 item 4c: ask field screen rect


func _ready() -> void:
	super._ready()
	visible = false
	_edit = _make_edit("why is this risk acceptable?", "confirm_accept")
	_ask_edit = _make_edit(ASK_PLACEHOLDER, "send_ask")
	_plate = Control.new()
	_plate.mouse_filter = Control.MOUSE_FILTER_IGNORE
	_plate.texture_filter = CanvasItem.TEXTURE_FILTER_NEAREST
	_plate.draw.connect(func() -> void:
		for sv in _sprites:
			_plate.draw_texture_rect(sv[0], sv[1], false))
	add_child(_plate)


func _make_edit(placeholder: String, submit_id: String) -> LineEdit:
	var e := LineEdit.new()
	e.placeholder_text = placeholder
	e.max_length = 400
	e.add_theme_font_override("font", Palette.font())
	e.add_theme_font_size_override("font_size", 14)
	e.add_theme_color_override("font_color", Palette.WHITE)
	e.add_theme_color_override("font_placeholder_color", Palette.TEXT_DIM)
	e.add_theme_color_override("caret_color", Palette.CYAN_BRIGHT)
	var empty := StyleBoxEmpty.new()
	empty.content_margin_left = 8
	empty.content_margin_right = 8
	for st in ["normal", "focus", "read_only"]:
		e.add_theme_stylebox_override(st, empty)
	e.visible = false
	e.text_changed.connect(func(_s: String) -> void: queue_redraw())
	e.text_submitted.connect(func(_s: String) -> void: _on_button(submit_id))
	add_child(e)
	return e


func _asker_persona() -> String:
	if _answer_persona != "":
		return _answer_persona
	return str(answerer.get("persona", ""))


func _asker_name() -> String:
	var p := _asker_persona()
	return Sprites.display_name(p, str(answerer.get("name", "THE CREW"))).to_upper()


## Reply from POST /api/chests/<id>/ask.
func set_answer(ok: bool, answer: String, persona: String, err: String) -> void:
	if persona != "":
		_answer_persona = persona
	if ok and answer.strip_edges() != "":
		_ask_state = "answer"
		_answer_blocks = Markdown.parse(answer)
		_ans_scroll = 0.0
	else:
		_ask_state = "error"
		_ask_error = err if err != "" else "no answer"
	queue_redraw()


func show_chest(c: Dictionary, b: Dictionary, dist_label: String, pop: bool) -> void:
	chest = c
	building = b
	district_label = dist_label
	_accept_mode = false
	_toast = ""
	_edit.visible = false
	_edit.text = ""
	_ask_state = ""
	_ask_edit.visible = false
	_ask_edit.text = ""
	_answer_persona = ""
	_answer_blocks = []
	_pop_t = t if pop else -1.0
	visible = true
	queue_redraw()


func refresh(c: Dictionary) -> void:
	if not chest.is_empty() and str(c.get("id", "")) == str(chest.get("id", "")):
		chest = c
		queue_redraw()


## H38 item 2: the portrait bob only runs while the card waits on an answer.
func wants_anim() -> bool:
	return _ask_state == "wait"


func hide_card() -> void:
	visible = false
	_edit.visible = false
	_ask_edit.visible = false
	_edit.release_focus()
	_ask_edit.release_focus()
	closed.emit()


func set_result(ok: bool, action: String, message: String = "") -> void:
	if not ok:
		_toast = (message if message != "" else "the server did not take it - try again").to_upper()
		_toast_col = Palette.RED
		return
	_toast_col = Palette.TEAL
	match action:
		"fix":
			_toast = "MARKED FIXED - AN AGENT WILL RE-VERIFY"
		"accept":
			_toast = "RISK ACCEPTED - JUSTIFICATION STORED"
			_accept_mode = false
			_edit.visible = false
		"reverify":
			pass  # the verdict toast arrives via reverify_toast() once the reply lands
		_:
			_toast = ""


func reverify_toast(sealed: bool, why: String = "") -> void:
	if sealed:
		_toast = "RE-VERIFY: SEALED FOR GOOD - A STRUCTURE NOW STANDS THERE"
		_toast_col = Palette.TEAL
	else:
		var w := why.replace("\n", " ").strip_edges().left(70)
		_toast = ("RE-VERIFY: STILL OPEN" + (" - " + w if w != "" else "")).to_upper()
		_toast_col = Palette.AMBER


func _unhandled_key_input(event: InputEvent) -> void:
	if visible and event is InputEventKey and (event as InputEventKey).pressed and (event as InputEventKey).keycode == KEY_ESCAPE:
		if _ask_state == "input":
			_on_button("cancel_ask")
		elif _accept_mode:
			_on_button("cancel_accept")
		else:
			hide_card()
		get_viewport().set_input_as_handled()


func _draw() -> void:
	if chest.is_empty():
		return
	begin_draw()
	_sprites.clear()
	_plate.size = size
	_plate.queue_redraw()
	var vs := size
	draw_rect(Rect2(Vector2.ZERO, vs), Palette.SHADE)
	var pw := minf(640.0, vs.x - 32.0)
	var h_full := _render(Vector2.ZERO, pw, false)
	var h := minf(h_full, vs.y - 24.0)
	_panel = Rect2(Vector2(round((vs.x - pw) * 0.5), round(maxf(12.0, (vs.y - h) * 0.5))), Vector2(pw, h))
	# H41 item 4c: when the body is taller than the screen it scrolls inside
	# the panel (shared component) and the action row pins to the panel bottom.
	scroll_setup(h_full, h)
	var band := Rect2()
	var foot := -1.0
	if scroll_max() > 0.0:
		band = Rect2(_panel.position.x + 6.0, _panel.position.y + 6.0, _panel.size.x - 12.0, _panel.size.y - 56.0)
		foot = _panel.end.y - 50.0
	_band = band
	var sev := str(chest.get("severity", "info"))
	var col := Palette.sev_color(sev)
	# loot pop
	var pe := (t - _pop_t) if _pop_t >= 0.0 else 99.0
	var sc := 1.0
	if pe < 0.35:
		var u := pe / 0.35
		sc = 0.82 + 0.18 * (1.0 + 2.2 * pow(u - 1.0, 3) + 1.2 * pow(u - 1.0, 2))
	if pe < 0.9:
		var u2 := pe / 0.9
		var c := _panel.get_center()
		for i in range(18):
			var a := TAU * i / 18.0 + 0.2
			var r0 := 60.0 + u2 * 260.0
			var r1 := r0 + 40.0 * (1.0 - u2)
			draw_line(c + Vector2(cos(a), sin(a)) * r0, c + Vector2(cos(a), sin(a)) * r1, Palette.with_alpha(col, 0.9 * (1.0 - u2)), 3.0, true)
		draw_circle(c, 40.0 + 320.0 * u2, Palette.with_alpha(col, 0.18 * (1.0 - u2)))
	var cc := _panel.get_center()
	draw_set_transform(cc - cc * sc, 0.0, Vector2(sc, sc))
	frame(_panel, col)
	_render(_panel.position, pw, true, scroll, band, foot)
	if pe < 0.5:
		draw_rect(_panel, Palette.with_alpha(Palette.WHITE, 0.25 * (1.0 - pe / 0.5)))
	# chest badge straddling the top edge
	var open_amt := clampf(pe / 0.4, 0.0, 1.0) if _pop_t >= 0.0 else 1.0
	g.chest_icon(Vector2(_panel.end.x - 40, _panel.position.y + 2), 14.0, col, open_amt)
	draw_set_transform(Vector2.ZERO, 0.0, Vector2.ONE)
	if scroll_max() > 0.0:
		scroll_draw_bar(self, band, col)
	if _accept_mode:
		_edit.visible = BlueprintOverlay.band_vis(band, _edit_rect.position.y, _edit_rect.size.y)
	_ask_edit.visible = _ask_state == "input" and BlueprintOverlay.band_vis(band, _ask_rect.position.y, _ask_rect.size.y)


## Lays out (and optionally draws) the card body. Returns its height.
func _render(o: Vector2, pw: float, do_draw: bool, scr := 0.0, band := Rect2(), foot := -1.0) -> float:
	var pad := 22.0
	var x := o.x + pad
	var cw := pw - pad * 2.0
	var y := o.y + 22.0 - scr
	var sev := str(chest.get("severity", "info"))
	var status := str(chest.get("status", ""))
	var col := Palette.sev_color(sev)
	# severity badge + status
	var badge := sev.to_upper()
	var bw := g.text_w(badge, 13) + 16
	if do_draw and BlueprintOverlay.band_vis(band, y, 21.0):
		draw_rect(Rect2(x, y, bw, 21), col)
		g.text(Vector2(x + 8, y + 15), badge, 13, Palette.INK)
		# H41 item 3a: fit the status + ally chip so neither runs off the card
		var at0 := "ON " + str(chest.get("ally", "")).to_upper() if WorldModel.is_ally_chest(chest) else ""
		var aw := (Rail._fit_static(g, at0, cw * 0.30, 12)) if at0 != "" else ""
		var awid := (g.text_w(aw, 12) + 24.0) if aw != "" else 0.0
		var stx := Rail._fit_static(g, "STATUS: " + status.replace("_", " ").to_upper(), maxf(40.0, cw - bw - 22.0 - awid), 13)
		g.text(Vector2(x + bw + 12, y + 15), stx, 13, Palette.status_color(status))
		var ax := x + bw + 12 + g.text_w(stx, 13) + 12
		if aw != "":
			var ar := Rect2(ax, y, g.text_w(aw, 12) + 14, 21)
			draw_rect(ar, Palette.with_alpha(Palette.ALLY, 0.18))
			draw_rect(ar, Palette.ALLY, false, 1.2)
			g.text(ar.position + Vector2(7, 15), aw, 12, Palette.ALLY)
	y += 30
	if bool(chest.get("hypothesis", false)):
		# rubber-stamp look: tilted amber box
		if do_draw and BlueprintOverlay.band_vis(band, y - 6.0, 26.0):
			var st := "UNCONFIRMED HYPOTHESIS"
			var sw := g.text_w(st, 14) + 18
			var c := Vector2(x + cw - sw * 0.5 - 8, y - 6)
			draw_set_transform(c, -0.06, Vector2.ONE)
			draw_rect(Rect2(-sw * 0.5, -13, sw, 26), Palette.with_alpha(Palette.AMBER, 0.12))
			draw_rect(Rect2(-sw * 0.5, -13, sw, 26), Palette.AMBER, false, 2.0)
			g.text(Vector2(-sw * 0.5 + 9, 6), st, 14, Palette.AMBER)
			draw_set_transform(Vector2.ZERO, 0.0, Vector2.ONE)
		y += 22
	# title
	var tl := wrap_rich(str(chest.get("title", "")), cw, 21)
	y = draw_rich(tl, Vector2(x, y), 21, Palette.WHITE, Palette.CYAN_BRIGHT, 25.0, do_draw and BlueprintOverlay.band_vis(band, y, float(tl.size()) * 25.0))
	# location
	var loc := district_label
	if not building.is_empty():
		loc += "  /  " + str(building.get("label", ""))
	if loc != "":
		y += 18
		if do_draw and BlueprintOverlay.band_vis(band, y, 14.0):
			# H41 item 3a: fit the location line to the card width
			g.text(Vector2(x, y), Rail._fit_static(g, loc.to_upper(), cw, 12), 12, Palette.TEXT_DIM)
	y += 10
	if WorldModel.is_ally_chest(chest):
		y += 2
		if do_draw and BlueprintOverlay.band_vis(band, y, 14.0):
			g.text(Vector2(x, y + 12), Rail._fit_static(g, "READ-ONLY: TRIAGE HAPPENS ON %s'S GAME. YOU CAN STILL ASK THE CREW." % str(chest.get("ally", "")).to_upper(), cw, 11), 11, Palette.ALLY)
		y += 18
	# CVE exposure verdict strip
	var ex: Variant = chest.get("exposure", null)
	if typeof(ex) == TYPE_DICTIONARY:
		var ed: Dictionary = ex
		var es := Palette.exposure_style(str(ed.get("exposure", "")))
		var why := g.wrap_plain(str(ed.get("why", "")), cw - 24, 13)
		var srcs: Array = ed.get("sources", []) if typeof(ed.get("sources", [])) == TYPE_ARRAY else []
		var eh2 := 30.0 + why.size() * 17.0 + (16.0 if not srcs.is_empty() else 0.0)
		if do_draw and BlueprintOverlay.band_vis(band, y, eh2 + 8.0):
			var er := Rect2(x, y + 4, cw, eh2)
			var ec: Color = es[1]
			draw_rect(er, Palette.with_alpha(ec, 0.10))
			draw_rect(Rect2(er.position, Vector2(4, er.size.y)), ec)
			g.text(er.position + Vector2(12, 18), Palette.exposure_header(ed), 13, ec)
			var yy := er.position.y + 22
			for ln in why:
				yy += 17
				g.text(Vector2(er.position.x + 12, yy), str(ln), 13, Palette.TEXT)
			if not srcs.is_empty():
				var titles: PackedStringArray = []
				for sv in srcs:
					titles.append(str((sv as Dictionary).get("title", sv)) if typeof(sv) == TYPE_DICTIONARY else str(sv))
				g.text(Vector2(er.position.x + 12, yy + 15), Rail._fit_static(g, "SOURCES: " + ", ".join(titles), cw - 24, 10), 10, Palette.TEXT_DIM)
		y += eh2 + 8
	# evidence block
	y = _section(x, y, cw, "EVIDENCE", do_draw and BlueprintOverlay.band_vis(band, y, 18.0))
	var ev_lines := wrap_rich(str(chest.get("evidence", "")).replace("`", "'"), cw - 20, 13)
	var eh := ev_lines.size() * 18.0 + 14.0
	# H41 item 4c: the body scrolls - only draw what is inside the band
	var ev_vis := do_draw and BlueprintOverlay.band_vis(band, y + 4.0, eh)
	if ev_vis:
		var er := Rect2(x, y + 4, cw, eh)
		draw_rect(er, Palette.with_alpha(Palette.INK, 0.95))
		draw_rect(er, Palette.with_alpha(Palette.CYAN, 0.35), false, 1.0)
		draw_rect(Rect2(er.position, Vector2(3, er.size.y)), Palette.with_alpha(Palette.CYAN, 0.7))
	draw_rich(ev_lines, Vector2(x + 12, y + 4), 13, Palette.CYAN_BRIGHT, Palette.CYAN_BRIGHT, 18.0, ev_vis)
	y += eh + 8
	# H48 item 3: near-duplicate learned chests folded into this one - their evidence shows here
	var exv: Variant = chest.get("extra_evidence", null)
	if typeof(exv) == TYPE_ARRAY and not (exv as Array).is_empty():
		y = _section(x, y, cw, "ALSO FOUND (FOLDED IN)", do_draw and BlueprintOverlay.band_vis(band, y, 18.0))
		for exrow in exv as Array:
			var exd: Dictionary = exrow if typeof(exrow) == TYPE_DICTIONARY else {}
			var exl := wrap_rich(str(exd.get("title", "")) + " - " + str(exd.get("evidence", "")), cw - 20, 12)
			y = draw_rich(exl, Vector2(x + 8, y), 12, Palette.TEXT_DIM, Palette.AMBER, 16.0,
						  do_draw and BlueprintOverlay.band_vis(band, y, exl.size() * 16.0))
		y += 6
	if _ask_state == "":
		var xl := wrap_rich(str(chest.get("explain", "")), cw, 15)
		y = _section(x, y, cw, "WHAT IT MEANS", do_draw and BlueprintOverlay.band_vis(band, y, 18.0))
		y = draw_rich(xl, Vector2(x, y), 15, Palette.TEXT, Palette.CYAN_BRIGHT, 20.0, do_draw and BlueprintOverlay.band_vis(band, y, xl.size() * 20.0))
		y += 10
		var fl := wrap_rich(str(chest.get("fix", "")), cw, 15)
		y = _section(x, y, cw, "HOW TO FIX", do_draw and BlueprintOverlay.band_vis(band, y, 18.0))
		y = draw_rich(fl, Vector2(x, y), 15, Palette.TEXT, Palette.CYAN_BRIGHT, 20.0, do_draw and BlueprintOverlay.band_vis(band, y, fl.size() * 20.0))
	else:
		# H41 item 4c: the ask UI scrolls with the body; its answer area keeps
		# its own inner scroll.
		var ask_vis := do_draw and BlueprintOverlay.band_vis(band, y, 100.0)
		y = _render_ask(x, y, cw, ask_vis)
		if not ask_vis and _ask_state == "answer":
			_ans_rect = Rect2()  # scrolled out - stop the wheel targeting it
	var cve: Variant = chest.get("cve", null)
	if typeof(cve) == TYPE_STRING and (cve as String) != "":
		y += 22
		if do_draw and BlueprintOverlay.band_vis(band, y, 18.0):
			g.text(Vector2(x, y), "CVE", 12, Palette.TEXT_DIM)
			g.text(Vector2(x + 40, y), cve as String, 15, Palette.AMBER)
	var just: Variant = chest.get("justification", null)
	if typeof(just) == TYPE_STRING and (just as String) != "":
		y += 8
		var jl := wrap_rich(just as String, cw, 14)
		y = _section(x, y, cw, "ACCEPTED BECAUSE", do_draw and BlueprintOverlay.band_vis(band, y, 18.0))
		y = draw_rich(jl, Vector2(x, y), 14, Palette.TEXT_DIM, Palette.TEXT_DIM, 19.0, do_draw and BlueprintOverlay.band_vis(band, y, jl.size() * 19.0))
	y += 18
	if _toast != "":
		y += 4
		if do_draw and BlueprintOverlay.band_vis(band, y, 16.0):
			g.text(Vector2(x, y + 10), _toast, 13, _toast_col)
		y += 20
	# accept-risk entry
	if _accept_mode:
		if do_draw and BlueprintOverlay.band_vis(band, y, 20.0):
			g.text(Vector2(x, y + 12), "JUSTIFICATION (REQUIRED)", 12, Palette.AMBER)
		y += 20
		var er2 := Rect2(x, y, cw, 32)
		_edit_rect = er2
		if do_draw and BlueprintOverlay.band_vis(band, y, 32.0):
			draw_rect(er2, Palette.with_alpha(Palette.INK, 0.95))
			draw_rect(er2, Palette.AMBER if _edit.has_focus() else Palette.with_alpha(Palette.AMBER, 0.6), false, 1.0)
			_edit.position = er2.position
			_edit.size = er2.size
		y += 42
	# buttons
	var bh := 34.0
	if foot >= 0.0:
		y = foot  # H41 item 4c: pin the action row to the panel bottom while scrolling
	if do_draw:
		var bx := x
		if _accept_mode:
			var ok := _edit.text.strip_edges() != ""
			var l1 := "CONFIRM ACCEPT"
			button(Rect2(bx, y, button_w(l1), bh), l1, Palette.AMBER, "confirm_accept", ok)
			bx += button_w(l1) + 10
			button(Rect2(bx, y, button_w("CANCEL"), bh), "CANCEL", Palette.CYAN, "cancel_accept")
		elif _ask_state == "input":
			button(Rect2(bx, y, button_w("SEND"), bh), "SEND", Sprites.sig(_asker_persona()), "send_ask", true)
			bx += button_w("SEND") + 10
			button(Rect2(bx, y, button_w("CANCEL"), bh), "CANCEL", Palette.CYAN, "cancel_ask")
		else:
			var ro := WorldModel.is_ally_chest(chest)
			var can_fix := not status in ["fix_pending", "verified", "accepted"]
			var lf := "I FIXED IT" if status != "fix_pending" else "AWAITING RE-VERIFY"
			if not ro:
				var fw := button_w(lf) + (16.0 if locked else 0.0)
				button(Rect2(bx, y, fw, bh), lf, Palette.TEAL, "fix", can_fix)
				if locked:
					_lock_glyph(Rect2(bx, y, fw, bh))
				bx += fw + 10
			var can_acc := not status in ["accepted", "verified"]
			if not ro:
				var aw := button_w("ACCEPT RISK") + (16.0 if locked else 0.0)
				button(Rect2(bx, y, aw, bh), "ACCEPT RISK", Palette.AMBER, "accept", can_acc)
				if locked:
					_lock_glyph(Rect2(bx, y, aw, bh))
				bx += aw + 10
			# H30 item 4: admin re-verify -- re-runs the raising probes on the real
			# host (server-side, T1 jail). Hidden once the chest is sealed/resolved.
			var can_rev := not status in ["verified", "accepted", "sealed"]
			if not ro and can_rev:
				var rw := button_w("RE-VERIFY") + (16.0 if locked else 0.0)
				if bx + rw + 10 < x + cw - button_w("CLOSE") - 10:
					button(Rect2(bx, y, rw, bh), "RE-VERIFY", Palette.CYAN_BRIGHT, "reverify", not locked)
					if locked:
						_lock_glyph(Rect2(bx, y, rw, bh))
					bx += rw + 10
			var la := "ASK " + _asker_name()
			if bx + button_w(la) < x + cw - button_w("CLOSE") - 10:
				button(Rect2(bx, y, button_w(la), bh), la, Sprites.sig(_asker_persona()), "ask", _ask_state != "wait")
			var lc := "CLOSE"
			button(Rect2(x + cw - button_w(lc), y, button_w(lc), bh), lc, Palette.CYAN, "close")
			if locked and not ro:
				g.text(Vector2(x, y + bh + 14), "READ-ONLY: FIXES AND ACCEPTED RISKS NEED THE ADMIN LINK - CLICK ONE TO SEE HOW", 11, Palette.AMBER)
	y += bh + 20
	return y - o.y


func _render_ask(x: float, y: float, cw: float, do_draw: bool) -> float:
	var persona := _asker_persona()
	var col := Sprites.sig(persona)
	var nm := _asker_name()
	y = _section(x, y, cw, "ASK " + nm, do_draw)
	if _ask_state == "input":
		var er := Rect2(x, y + 6, cw, 32)
		_ask_rect = er  # H41 item 4c: band gate for the ask field (draw pass wins)
		if do_draw:
			draw_rect(er, Palette.with_alpha(Palette.INK, 0.95))
			draw_rect(er, col if _ask_edit.has_focus() else Palette.with_alpha(col, 0.6), false, 1.0)
			_ask_edit.position = er.position
			_ask_edit.size = er.size
		return y + 44
	# character portrait (2x) on the left
	var tex := Sprites.texture(persona)
	var ts := tex.get_size() * 2.0
	var pbox := Rect2(Vector2(x, y + 8), ts + Vector2(8, 8))
	if do_draw:
		draw_rect(pbox, Palette.with_alpha(col, 0.12))
		draw_rect(pbox, col, false, 1.2)
		var bobv: float = (round(sin(t * 6.0)) * 2.0) if _ask_state == "wait" else 0.0
		_sprites.append([tex, Rect2((pbox.position + Vector2(4, 4 + bobv)).round(), ts)])
	var tx := pbox.end.x + 14
	var tw := x + cw - tx
	if _ask_state == "wait":
		if do_draw:
			var r := Rect2(tx, y + 10, g.text_w("???", 18) + 18, 30)
			draw_rect(r, Palette.with_alpha(Palette.INK, 0.95))
			draw_rect(r, col, false, 1.4)
			g.text(r.position + Vector2(9, 22), "?".repeat(1 + int(t * 3.0) % 3), 18, Palette.WHITE)
			g.text(Vector2(tx, y + 62), "%s IS THINKING...  %ds" % [nm, int(t - _ask_t0)], 14, col)
			g.text(Vector2(tx, y + 80), "ANSWERS CAN TAKE UP TO A MINUTE", 11, Palette.TEXT_DIM)
		return maxf(pbox.end.y, y + 84) + 6
	if _ask_state == "error":
		if do_draw:
			g.text(Vector2(tx, y + 26), "NO ANSWER FROM THE BRAIN", 14, Palette.RED)
			var ly := y + 26.0
			for ln in g.wrap_plain(_ask_error, tw, 12).slice(0, 3):
				ly += 17
				g.text(Vector2(tx, ly), str(ln), 12, Palette.TEXT_DIM)
		return maxf(pbox.end.y, y + 84) + 6
	# answer
	var lines := md_layout(_answer_blocks, tw - 12, 14)
	var full := md_height(lines)
	var max_h := clampf(size.y - 430.0, 120.0, 340.0)
	var ah := minf(full, max_h)
	_ans_max = maxf(0.0, full - ah)
	_ans_scroll = clampf(_ans_scroll, 0.0, _ans_max)
	_ans_rect = Rect2(tx, y + 10, tw, ah)
	if do_draw:
		md_draw(lines, Rect2(tx, y + 14, tw - 12, ah), 14, _ans_scroll)
		if _ans_max > 0.0:
			var tr := Rect2(x + cw - 4, y + 14, 3, ah)
			draw_rect(tr, Palette.with_alpha(col, 0.15))
			var th := ah * ah / full
			draw_rect(Rect2(tr.position.x, tr.position.y + (ah - th) * (_ans_scroll / _ans_max), 3, th), col)
	return maxf(pbox.end.y, y + 18 + ah) + 6


func _gui_input(event: InputEvent) -> void:
	if event is InputEventMouseButton and (event as InputEventMouseButton).pressed and _ask_state == "answer":
		var mb := event as InputEventMouseButton
		if _ans_rect.grow(20).has_point(mb.position) and mb.button_index in [MOUSE_BUTTON_WHEEL_UP, MOUSE_BUTTON_WHEEL_DOWN]:
			_ans_scroll = clampf(_ans_scroll + (40.0 if mb.button_index == MOUSE_BUTTON_WHEEL_DOWN else -40.0), 0.0, _ans_max)
			accept_event()
			return
	# H41 item 4c: body scroll via the shared component (wheel + thumb drag)
	if scroll_handle(event, _band):
		accept_event()
		return
	super._gui_input(event)


func _section(x: float, y: float, cw: float, title: String, do_draw: bool) -> float:
	y += 16
	if do_draw:
		g.text(Vector2(x, y), title, 12, Palette.AMBER)
		var tw := g.text_w(title, 12) + 8
		draw_line(Vector2(x + tw, y - 4), Vector2(x + cw, y - 4), Palette.with_alpha(Palette.AMBER, 0.25), 1.0)
	return y + 2


func _on_button(id: String) -> void:
	var cid := str(chest.get("id", ""))
	match id:
		"close":
			hide_card()
		"fix":
			if locked:
				admin_locked_click.emit("fix")
			else:
				action_requested.emit(cid, "fix", "")
		"reverify":
			if locked:
				admin_locked_click.emit("reverify")
			else:
				action_requested.emit(cid, "reverify", "")
		"accept":
			if locked:
				admin_locked_click.emit("accept")
			else:
				_accept_mode = true
				_toast = ""
				_edit.visible = true
				_edit.text = ""
				_edit.grab_focus.call_deferred()
		"cancel_accept":
			_accept_mode = false
			_edit.visible = false
		"ask":
			_ask_state = "input"
			_accept_mode = false
			_edit.visible = false
			_ask_edit.visible = true
			_ask_edit.text = ""
			_ask_edit.grab_focus.call_deferred()
		"cancel_ask":
			_ask_state = ""
			_ask_edit.visible = false
		"send_ask":
			var q := _ask_edit.text.strip_edges()
			if q == "":
				q = ASK_PLACEHOLDER
			_ask_state = "wait"
			_ask_t0 = t
			_ask_edit.visible = false
			ask_requested.emit(cid, q)
		"confirm_accept":
			var j := _edit.text.strip_edges()
			if j == "":
				_toast = "A JUSTIFICATION IS REQUIRED"
				_toast_col = Palette.AMBER
				return
			action_requested.emit(cid, "accept", j)
	queue_redraw()


## A small padlock on a locked (read-only) button (same idiom as ProposalCard).
func _lock_glyph(r: Rect2) -> void:
	var lc := Vector2(r.position.x + 12, r.position.y + r.size.y * 0.5)
	draw_arc(lc, 4, PI, TAU, 8, Palette.AMBER, 1.6, true)
	draw_rect(Rect2(lc + Vector2(-6, 0), Vector2(12, 9)), Palette.AMBER)


## After the admin prompt saved the token (the card is now unlocked), re-run the click
## so the normal flow continues: fix posts, accept opens the justification step.
func replay_click(action: String) -> void:
	if locked:
		return
	match action:
		"fix":
			_on_button("fix")
		"accept":
			_on_button("accept")


func _on_click_empty(pos: Vector2) -> void:
	if not _panel.has_point(pos):
		hide_card()
