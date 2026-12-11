class_name ProposalCard
extends BlueprintOverlay
## A crew proposal and the Referee's ruling (docs/AGENTIC.md §4, §6).
## When it waits on you (a `question`), it offers RUN ONCE / ALWAYS ALLOW /
## DENY. Long content scrolls with the wheel.

signal decided(proposal_id: String, choice: String)
signal rerule_requested(proposal_id: String)  # H42 item 2: ask the Referee to rule again

var prop: Dictionary = {}
var is_question := false
var _model: WorldModel = null
## H38 item 2: the owner assigns this on every world update; queue the redraw
## here so the card no longer needs the base class's per-frame redraw.
var model: WorldModel:
	set(v):
		_model = v
		queue_redraw()
	get:
		return _model
var _panel := Rect2()
var _body := Rect2()
var _plate: Control = null
var _sprites: Array = []
var _busy := ""
var _err := ""
var _client: WorldClient = null  # H48 item 1: resolved lazily for the shape-forget call
var locked := false  # this screen isn't admin: decisions show a lock + hint


func _ready() -> void:
	super._ready()
	visible = false
	_plate = Control.new()
	_plate.mouse_filter = Control.MOUSE_FILTER_IGNORE
	_plate.texture_filter = CanvasItem.TEXTURE_FILTER_NEAREST
	_plate.draw.connect(func() -> void:
		for sv in _sprites:
			_plate.draw_texture_rect(sv[0], sv[1], false))
	add_child(_plate)


func show_proposal(p: Dictionary, question: bool) -> void:
	prop = p
	is_question = question
	scroll = 0.0
	_busy = ""
	_err = ""
	visible = true
	t = 0.0


func set_result(ok: bool, err: String = "", code: int = 0) -> void:
	_busy = ""
	if ok:
		visible = false
	elif WorldClient.needs_admin(code, err):
		_err = "NEEDS THE ADMIN LINK: " + err.to_upper()
	else:
		_err = (err if err != "" else "no answer from the server - try again").to_upper()


## H42 item 2: did this proposal's ruling FAIL in a retryable way? Mirrors the server gate
## (Proposals.rerule): awaiting you + valid == false + fail in backend/auth/malformed. A
## "disabled" brain is not retryable from here - re-asking would just fail again.
static func ruling_failed(prop: Dictionary) -> bool:
	if str(prop.get("status", "")) != "awaiting_you":
		return false
	var rv: Variant = prop.get("referee", null)
	if typeof(rv) != TYPE_DICTIONARY:
		return false
	var ref: Dictionary = rv
	if bool(ref.get("valid", true)):
		return false
	if str(ref.get("fail", "")) in ["backend", "auth", "malformed"]:
		return true
	# failed before H42 tagged failures: same text, no `fail` key
	var txt := str(ref.get("what_it_does", ""))
	return not ref.has("fail") and txt.begins_with("The Referee couldn't produce a ruling (") and not txt.contains("brain disabled")


## H46 item 7: a missing tool is a fact, not a block. True when the proposal
## died because the binary is not installed here (or is a cmd built-in the
## game can never run) - the card then says so instead of showing a lift.
static func not_installed(prop: Dictionary) -> bool:
	var pre: Variant = prop.get("prescreen", null)
	if typeof(pre) == TYPE_DICTIONARY and bool((pre as Dictionary).get("not_installed", false)):
		return true
	return str(prop.get("status", "")) == "not_installed"


func _persona(agent_id: String) -> String:
	if model == null:
		return ""
	var a: Dictionary = model.agents.get(agent_id, {})
	if not a.is_empty():
		return str(a.get("persona", ""))
	for rv in model.roster():
		if str((rv as Dictionary).get("id", "")) == agent_id:
			return str((rv as Dictionary).get("persona", ""))
	return ""


## Build the body as a list of ops: [kind, height, data...].
func _ops(width: float) -> Array:
	var ops: Array = []
	var ref: Dictionary = prop.get("referee", {}) if typeof(prop.get("referee", {})) == TYPE_DICTIONARY else {}
	var by := str(prop.get("by", ""))
	var persona := _persona(by)
	var who := Sprites.display_name(persona, by).to_upper()
	ops.append(["who", 52.0, persona, "%s WANTS TO RUN" % who, str(prop.get("title", ""))])
	var argv := Rail._argv_text(prop.get("argv", []))
	for ln in _hard_wrap("$ " + argv, width - 24, 14):
		ops.append(["mono", 20.0, ln])
	ops.append(["gap", 8.0])
	var tier := str(prop.get("tier", (prop.get("prescreen", {}) as Dictionary).get("tier", "") if typeof(prop.get("prescreen", {})) == TYPE_DICTIONARY else ""))
	ops.append(["chips", 22.0, tier, str(prop.get("kind", "")), str(prop.get("status", "awaiting_you" if is_question else ""))])
	if tier == "T3":
		_para(ops, "This would run on your real machine, outside the sandbox. Only allow it if the Referee's explanation makes sense to you.", width, 13, Palette.AMBER)
	elif tier == "T2":
		_para(ops, "This runs in the sandbox: read-only, no network, nothing changes on your machine.", width, 13, Palette.TEAL)
	var purpose := str(prop.get("purpose", ""))
	if purpose != "" and purpose != "<null>":
		_section(ops, "WHY")
		_para(ops, purpose, width, 14, Palette.TEXT)
	if not ref.is_empty():
		ops.append(["gap", 6.0])
		# H42 item 2: a FAILED ruling must not wear a verdict chip - pass the failure flag.
		ops.append(["ref", 40.0, str(ref.get("verdict", "")), not bool(ref.get("valid", true))])
		_para(ops, str(ref.get("what_it_does", "")), width, 14, Palette.TEXT)
		var risks: Variant = ref.get("risks", [])
		if typeof(risks) == TYPE_ARRAY and not (risks as Array).is_empty():
			_section(ops, "RISKS")
			for rv in risks as Array:
				_para(ops, "- " + str(rv), width - 10, 13, Palette.TEXT, 10.0)
		var src: Variant = ref.get("sources", [])
		if typeof(src) == TYPE_ARRAY and not (src as Array).is_empty():
			_section(ops, "SOURCES")
			for sv in src as Array:
				var sd: Dictionary = sv if typeof(sv) == TYPE_DICTIONARY else {"title": str(sv)}
				_para(ops, str(sd.get("title", "")), width - 10, 13, Palette.WHITE, 10.0)
				if str(sd.get("url", "")) != "":
					for ln in _hard_wrap(str(sd.get("url", "")), width - 20, 11):
						ops.append(["url", 15.0, ln])
		var q: Variant = ref.get("question", null)
		if typeof(q) == TYPE_DICTIONARY and str((q as Dictionary).get("text", "")) != "":
			ops.append(["gap", 6.0])
			var lines := g.wrap_plain(str((q as Dictionary).get("text", "")), width - 24, 15)
			ops.append(["question", lines.size() * 20.0 + 30.0, lines])
	var pre: Variant = prop.get("prescreen", null)
	# H46 item 7: a missing tool is a fact, not a block - say so plainly, with the
	# suggestion, instead of the old PRE-BLOCK LIFTED / "Would have been blocked" text.
	var ni := not_installed(prop)
	if ni:
		_section(ops, "NOT INSTALLED ON THIS MACHINE")
		var nsrc: Variant = (pre as Dictionary).get("reasons", []) if typeof(pre) == TYPE_DICTIONARY else null
		if typeof(nsrc) == TYPE_ARRAY:
			for rv in nsrc as Array:
				_para(ops, "- " + str(rv), width - 10, 12, Palette.AMBER, 10.0)
		elif prop.get("outcome", null) != null and str(prop.get("outcome", "")) != "":
			_para(ops, "- " + str(prop.get("outcome", "")), width - 10, 12, Palette.AMBER, 10.0)
	elif typeof(pre) == TYPE_DICTIONARY and typeof((pre as Dictionary).get("reasons", [])) == TYPE_ARRAY and not ((pre as Dictionary).get("reasons", []) as Array).is_empty():
		_section(ops, "PRESCREEN")
		for rv in (pre as Dictionary)["reasons"]:
			_para(ops, "- " + str(rv), width - 10, 12, Palette.TEXT_DIM, 10.0)
	# H31: with pre-blocks OFF, safety rules that would have dropped this item put
	# it here as T3 instead - show the lifted reasons in red.
	var lifted_v: Variant = prop.get("lifted", null)
	if lifted_v == null and typeof(pre) == TYPE_DICTIONARY:
		lifted_v = (pre as Dictionary).get("lifted", null)
	if typeof(lifted_v) == TYPE_ARRAY and not ni:
		for lv in lifted_v as Array:
			_para(ops, "Would have been blocked: " + str(lv), width - 10, 12, Palette.RED, 10.0)
	var dec: Variant = prop.get("decision", null)
	if typeof(dec) == TYPE_DICTIONARY:
		_section(ops, "DECISION")
		_para(ops, "%s by %s" % [str((dec as Dictionary).get("choice", "")).to_upper(), str((dec as Dictionary).get("by", ""))], width, 13, Palette.TEXT)
	var sk := ("" if prop.get("shape_key") == null else str(prop.get("shape_key")))
	if sk != "" and sk != "<null>":
		# H48 item 1: approved once = approved for that kind of command.
		_section(ops, "APPROVED SHAPE")
		_para(ops, "The same kind of command is approved automatically from now on. FORGET SHAPE cancels that.", width, 13, Palette.AMBER)
	var res: Variant = prop.get("result", null)
	if typeof(res) == TYPE_DICTIONARY:
		var rd: Dictionary = res
		_section(ops, "RESULT  (rc %s%s)" % [str(rd.get("rc", "?")), ", SANDBOXED" if bool(rd.get("sandboxed", false)) else ""])
		for raw in str(rd.get("out_excerpt", "")).split("\n"):
			for ln in _hard_wrap(raw, width - 24, 12):
				ops.append(["mono_s", 16.0, ln])
	var outc: Variant = prop.get("outcome", null)
	if outc != null and str(outc) != "":
		_section(ops, "OUTCOME")
		_para(ops, str(outc), width, 13, Palette.GREEN)
	return ops


func _section(ops: Array, title: String) -> void:
	ops.append(["section", 24.0, title])


func _para(ops: Array, s: String, width: float, fs: int, col: Color, indent: float = 0.0) -> void:
	for ln in g.wrap_plain(s, width - indent, fs):
		ops.append(["text", fs + 6.0, ln, fs, col, indent])


func _hard_wrap(s: String, width: float, fs: int) -> Array:
	var out: Array = []
	var cpl := maxi(8, int(width / maxf(1.0, g.text_w("M", fs))))
	while s.length() > cpl:
		out.append(s.substr(0, cpl))
		s = s.substr(cpl)
	out.append(s)
	return out


func _draw() -> void:
	if prop.is_empty():
		return
	begin_draw()
	_sprites.clear()
	_plate.size = size
	_plate.queue_redraw()
	var vs := size
	draw_rect(Rect2(Vector2.ZERO, vs), Palette.SHADE)
	var pw := minf(660.0, vs.x - 32.0)
	var inner_w := pw - 48.0
	var ops := _ops(inner_w)
	var content := 0.0
	for o in ops:
		content += float(o[1])
	var head := 58.0
	var foot := 64.0 if is_question else 58.0
	var ph := minf(vs.y - 24.0, head + content + foot + 10.0)
	_panel = Rect2(Vector2(round((vs.x - pw) * 0.5), round((vs.y - ph) * 0.5)), Vector2(pw, ph))
	var col := Palette.AMBER if is_question else Palette.CYAN
	frame(_panel, col)
	var x := _panel.position.x + 24
	# header
	var hdr := "REF HOUND HAS A QUESTION" if is_question else "PROPOSAL  " + str(prop.get("id", "")).to_upper()
	var tex := Sprites.texture("ref_hound")
	_sprites.append([tex, Rect2((_panel.position + Vector2(22, 12)).round(), tex.get_size() * 1.0)])
	# H41 item 3a: fit the header so a long proposal id stays on the panel
	g.text(Vector2(x + 34, _panel.position.y + 34), Rail._fit_static(g, hdr, _panel.end.x - 16.0 - (x + 34.0), 18), 18, col)
	# body
	_body = Rect2(x, _panel.position.y + head, inner_w, ph - head - foot)
	# H41 item 4c: shared scroll component (wheel + thumb/track/touch drag)
	scroll_setup(content, _body.size.y)
	var y := _body.position.y - scroll
	for o in ops:
		var h: float = o[1]
		if y >= _body.position.y - 1.0 and y + h <= _body.end.y + 1.0:
			_draw_op(o, Vector2(x, y), inner_w)
		y += h
	if scroll_max() > 0.0:
		scroll_draw_bar(self, _body, col)
		if scroll < scroll_max() - 2.0:
			g.text(Vector2(_panel.end.x - 120, _body.end.y + 12), "SCROLL FOR MORE", 10, Palette.TEXT_DIM)
	# buttons
	var by := _panel.end.y - 50
	if _err != "":
		g.text(Vector2(x, by - 8), _err, 11, Palette.RED)
	if is_question:
		var bx := x
		var btns: Array = [["RUN ONCE", "once", Palette.TEAL], ["ALWAYS ALLOW", "always", Palette.CYAN], ["DENY", "deny", Palette.RED]]
		if ruling_failed(prop):  # H42 item 2: a failed ruling can be re-asked
			btns.append(["ASK REF AGAIN", "rerule", Palette.AMBER])
		for bv in btns:
			var lab: String = bv[0]
			if _busy == str(bv[1]):
				lab = "SENDING..."
			var bfs := 12 if str(bv[1]) == "rerule" else 14  # the 4th button fits at 12
			var bw := button_w(lab, bfs) + (16.0 if locked else 0.0)
			button(Rect2(bx, by, bw, 36), lab, bv[2], str(bv[1]), _busy == "", bfs)
			if locked:
				# small padlock: this screen isn't admin yet
				var lc := Vector2(bx + bw - 14, by + 12)
				draw_arc(lc, 4, PI, TAU, 8, Palette.AMBER, 1.6, true)
				draw_rect(Rect2(lc + Vector2(-6, 0), Vector2(12, 9)), Palette.AMBER)
			bx += bw + 10
		if locked and _err == "":
			g.text(Vector2(x, by - 8), "DECISIONS NEED THE ADMIN LINK - CLICK ONE TO SEE HOW", 11, Palette.AMBER)
		var sk := ("" if prop.get("shape_key") == null else str(prop.get("shape_key")))
		if sk != "" and sk != "<null>":
			# H48 item 1: a small forget next to CLOSE - the shape lives in data["agentic"]["shapes"].
			var fw := button_w("FORGET SHAPE", 12)
			button(Rect2(_panel.end.x - 24.0 - button_w("CLOSE", 13) - 8.0 - fw, by, fw, 36),
				   "FORGET SHAPE", Palette.AMBER, "forget_shape", _busy == "", 12)
		button(Rect2(_panel.end.x - 24 - button_w("CLOSE", 13), by, button_w("CLOSE", 13), 36), "CLOSE", Palette.CYAN, "close", true, 13)


func _draw_op(o: Array, at: Vector2, w: float) -> void:
	match str(o[0]):
		"who":
			var persona := str(o[2])
			var tex := Sprites.texture(persona)
			var ts := tex.get_size() * 2.0 if tex.get_size().y * 2.0 <= 46.0 else tex.get_size()
			_sprites.append([tex, Rect2(at.round(), ts)])
			g.text(at + Vector2(ts.x + 12, 16), Rail._fit_static(g, str(o[3]), w - ts.x - 12.0, 11), 11, Sprites.sig(persona))
			g.text(at + Vector2(ts.x + 12, 38), Rail._fit_static(g, str(o[4]), w - ts.x - 12, 17), 17, Palette.WHITE)
		"mono":
			draw_rect(Rect2(at, Vector2(w, 20)), Palette.with_alpha(Palette.INK, 0.95))
			draw_rect(Rect2(at, Vector2(3, 20)), Palette.CYAN)
			g.text(at + Vector2(12, 15), str(o[2]), 14, Palette.CYAN_BRIGHT)
		"mono_s":
			draw_rect(Rect2(at, Vector2(w, 16)), Palette.with_alpha(Palette.INK, 0.9))
			g.text(at + Vector2(12, 12), str(o[2]), 12, Palette.TEXT)
		"chips":
			var cx := at.x
			var tier := str(o[2])
			if tier != "":
				cx = _chip(Vector2(cx, at.y + 3), Rail._tier_text(tier), Palette.AMBER if tier == "T3" else Palette.TEAL, tier == "T3").end.x + 6
			if str(o[3]) != "":
				cx = _chip(Vector2(cx, at.y + 3), str(o[3]).to_upper(), Palette.CYAN).end.x + 6
			if str(o[4]) != "":
				var stc := Color(str(Rail.STATUS_COLORS.get(str(o[4]), "#8aa0b8")))
				_chip(Vector2(cx, at.y + 3), str(o[4]).replace("_", " ").to_upper(), stc, str(o[4]) == "awaiting_you")
		"section":
			g.text(at + Vector2(0, 18), str(o[2]), 12, Palette.AMBER)
			draw_line(at + Vector2(g.text_w(str(o[2]), 12) + 8, 14), at + Vector2(w, 14), Palette.with_alpha(Palette.AMBER, 0.25), 1.0)
		"text":
			g.text(at + Vector2(float(o[5]), float(o[3]) + 2), str(o[2]), int(o[3]), o[4])
		"url":
			g.text(at + Vector2(10, 12), str(o[2]), 11, Palette.with_alpha(Palette.CYAN, 0.8))
		"ref":
			var tex := Sprites.texture("ref_hound")
			_sprites.append([tex, Rect2(at.round() + Vector2(0, 4), tex.get_size())])
			var failed := bool(o[3])  # H42 item 2
			g.text(at + Vector2(32, 16), "REF HOUND COULDN'T RULE:" if failed else "REF HOUND SNIFFED IT OUT:", 12, Palette.WHITE)
			var v := str(o[2])
			var vc := Palette.GREEN if v == "approve" else (Palette.RED if v == "reject" else Palette.AMBER)
			if failed:
				_chip(at + Vector2(32, 21), "RULING FAILED", Palette.RED, true)
			else:
				_chip(at + Vector2(32, 21), "VERDICT: " + v.to_upper(), vc, true)
		"question":
			var lines: Array = o[2]
			var r := Rect2(at, Vector2(w, float(o[1]) - 6))
			draw_rect(r, Palette.with_alpha(Palette.AMBER, 0.10))
			draw_rect(r, Palette.AMBER, false, 1.2)
			g.text(at + Vector2(12, 18), "THE REFEREE ASKS YOU:", 11, Palette.AMBER)
			var yy := at.y + 22
			for ln in lines:
				yy += 20
				g.text(Vector2(at.x + 12, yy - 4), str(ln), 15, Palette.WHITE)


func _chip(at: Vector2, text: String, col: Color, filled: bool = false) -> Rect2:
	var w := g.text_w(text, 11) + 10
	var r := Rect2(at.round(), Vector2(w, 16))
	draw_rect(r, Palette.with_alpha(col, 0.9 if filled else 0.15))
	draw_rect(r, col, false, 1.0)
	g.text(r.position + Vector2(5, 12), text, 11, Palette.INK if filled else col)
	return r


func _gui_input(event: InputEvent) -> void:
	# H41 item 4c: shared scroll component (wheel + thumb/track/touch drag)
	if scroll_handle(event, _body):
		accept_event()
		return
	super._gui_input(event)


func _on_button(id: String) -> void:
	match id:
		"close":
			visible = false
		"once", "always", "deny":
			_busy = id
			_err = ""
			decided.emit(str(prop.get("id", "")), id)
		"rerule":  # H42 item 2
			_busy = id
			_err = ""
			rerule_requested.emit(str(prop.get("id", "")))
		"forget_shape":  # H48 item 1
			_forget_shape()
	queue_redraw()


## H48 item 1: forget the approved shape this proposal earned - POST
## /api/agentic/shapes/forget {"shape": key}. The WorldClient node is resolved
## by name (the rail's H28c pattern): blueprint_main.gd is outside this
## brief's file list, so the wiring stays inside the card.
func _forget_shape() -> void:
	var key := ("" if prop.get("shape_key") == null else str(prop.get("shape_key")))
	if key == "" or key == "<null>":
		return
	if _client == null or not is_instance_valid(_client):
		_client = get_tree().root.find_child("WorldClient", true, false) as WorldClient
	if _client == null:
		_err = "NO SERVER CONNECTION - TRY AGAIN"
		queue_redraw()
		return
	_busy = "forget_shape"
	_err = ""
	queue_redraw()
	var req := {"ok": true, "error": "", "method": "POST",
				"url": "%s/api/agentic/shapes/forget" % str(_client.base_url),
				"body": JSON.stringify({"shape": key})}
	_client.call_api(req, func(ok: bool, d: Dictionary, _code: int) -> void:
		_busy = ""
		if ok:
			prop["shape_key"] = ""
			_client._get_world(false)
		else:
			_err = str(d.get("error", "forget failed")).to_upper()
		queue_redraw())


func _on_click_empty(pos: Vector2) -> void:
	if not _panel.has_point(pos):
		visible = false


func _unhandled_key_input(event: InputEvent) -> void:
	if visible and event is InputEventKey and (event as InputEventKey).pressed and (event as InputEventKey).keycode == KEY_ESCAPE:
		visible = false
		get_viewport().set_input_as_handled()
