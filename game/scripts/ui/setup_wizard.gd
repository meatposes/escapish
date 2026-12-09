class_name SetupWizard
extends BlueprintOverlay
## First-run setup (docs/GAME_SYSTEMS.md §1) when the server reports
## setup_needed: world name -> LLM brain -> exploration -> autonomy -> done.
## Every step is skippable; defaults work.

signal finished

const STEPS := [
	{"title": "NAME YOUR WORLD", "text": "Paired games see this name.", "keys": ["name"]},
	{"title": "LLM BRAIN", "text": "Any OpenAI-compatible endpoint. The brain gives the crew voices, answers ASK and drives the agentic layer. Without one, the crew still maps and finds chests.", "keys": ["llm.enabled", "llm.url", "llm.model", "llm.api_key"]},
	{"title": "WHAT TO EXPLORE", "text": "The crew only looks inside these subnets. Empty = the private LANs this machine is on.", "keys": ["subnets", "neighbors", "active_scan"]},
	{"title": "AUTONOMY", "text": "Who approves the new probes the crew invents. 'Ask me' sends every new idea to you; the Referee can approve safe, sourced read-only ones itself.", "keys": ["agentic.autonomy"]},
	{"title": "ALL SET", "text": "Your choices are saved on the server (settings.json); change them any time in MENU > SETTINGS. The crew starts exploring now.", "keys": []},
]

var client: WorldClient = null
var form: SettingsForm = null
var step := 0
var _panel := Rect2()
var _msg := ""
var _busy := false
var _plate: Control = null
var _sprites: Array = []


func _ready() -> void:
	super._ready()
	visible = false
	form = SettingsForm.new()
	form.visible = false
	form.test_llm.connect(func() -> void:
		client.llm_test(func(ok: bool, d: Dictionary, code: int) -> void:
			form.llm_result = ("OK: %s in %d ms" % [str(d.get("model", "")), int(d.get("latency_ms", 0))]) if ok and bool(d.get("ok", false)) else "FAILED: %s" % str(d.get("error", "HTTP %d" % code))
			form.llm_result_ok = ok and bool(d.get("ok", false))))
	add_child(form)
	_plate = Control.new()
	_plate.mouse_filter = Control.MOUSE_FILTER_IGNORE
	_plate.texture_filter = CanvasItem.TEXTURE_FILTER_NEAREST
	_plate.draw.connect(func() -> void:
		for sv in _sprites:
			_plate.draw_texture_rect(sv[0], sv[1], false))
	add_child(_plate)


func start(settings: Dictionary) -> void:
	form.load_data(settings)
	step = 0
	_msg = ""
	visible = true
	_apply_step()


func _apply_step() -> void:
	var keys: Array = STEPS[step]["keys"]
	form.only_keys = keys.filter(func(k: Variant) -> bool: return not form.field(str(k)).is_empty())
	form.visible = not form.only_keys.is_empty()
	form.scroll = 0.0
	queue_redraw()


func _draw() -> void:
	begin_draw()
	_sprites.clear()
	_plate.size = size
	_plate.queue_redraw()
	var vs := size
	draw_rect(Rect2(Vector2.ZERO, vs), Palette.with_alpha(Palette.BG_BOTTOM, 0.94))
	var pw := minf(720.0, vs.x - 28.0)
	var ph := minf(600.0, vs.y - 24.0)
	_panel = Rect2(Vector2(round((vs.x - pw) * 0.5), round((vs.y - ph) * 0.5)), Vector2(pw, ph))
	frame(_panel, Palette.CYAN)
	var x := _panel.position.x + 28
	var w := pw - 56
	var y := _panel.position.y + 40
	g.text(Vector2(x, y), "FIRST-RUN SETUP", 12, Palette.TEXT_DIM)
	# step dots
	for i in range(STEPS.size()):
		var c := Vector2(_panel.end.x - 40 - (STEPS.size() - 1 - i) * 22, y - 4)
		draw_circle(c, 6.0, Palette.CYAN if i <= step else Palette.with_alpha(Palette.CYAN, 0.2))
		if i == step:
			draw_arc(c, 9.0, 0, TAU, 18, Palette.CYAN_BRIGHT, 1.2, true)
	y += 30
	var st: Dictionary = STEPS[step]
	g.text(Vector2(x, y), str(st["title"]), 24, Palette.WHITE)
	y += 8
	for ln in g.wrap_plain(str(st["text"]), w, 13):
		y += 18
		g.text(Vector2(x, y), str(ln), 13, Palette.TEXT)
	y += 18
	if step == STEPS.size() - 1:
		y += 10
		var tex := Sprites.CREW
		var sx := x
		for persona in tex:
			if sx > _panel.end.x - 60:
				break
			var tx := Sprites.texture(str(persona))
			_sprites.append([tx, Rect2(Vector2(sx, y).round(), tx.get_size() * 2.0)])
			sx += tx.get_size().x * 2.0 + 8
		y += 60
		if not form.dirty.is_empty():
			g.text(Vector2(x, y + 14), "%d SETTING(S) WILL BE SAVED." % form.dirty.size(), 13, Palette.TEAL)
	var by := _panel.end.y - 58
	form.position = Vector2(x, y)
	form.size = Vector2(w, by - y - 16)
	if _msg != "":
		g.text(Vector2(x, by - 6), Rail._fit_static(g, _msg, w, 12), 12, Palette.RED)
	if step > 0:
		button(Rect2(x, by, button_w("BACK", 14), 36), "BACK", Palette.CYAN, "back", not _busy, 14)
	var nl := "FINISH" if step == STEPS.size() - 1 else "NEXT"
	if _busy:
		nl = "SAVING..."
	button(Rect2(_panel.end.x - 28 - button_w(nl, 15), by, button_w(nl, 15), 36), nl, Palette.TEAL, "next", not _busy, 15)
	var sk := "SKIP SETUP"
	button(Rect2(_panel.end.x - 28 - button_w(nl, 15) - 12 - button_w(sk, 12), by + 4, button_w(sk, 12), 28), sk, Palette.TEXT_DIM, "skip", not _busy, 12)


func _on_button(id: String) -> void:
	match id:
		"back":
			step = maxi(0, step - 1)
			_apply_step()
		"next":
			if step < STEPS.size() - 1:
				step += 1
				_apply_step()
			else:
				_finish(form.dirty.duplicate())
		"skip":
			_finish({})


func _finish(values: Dictionary) -> void:
	values["setup_done"] = true
	_busy = true
	_msg = ""
	client.put_settings(values, func(ok: bool, d: Dictionary, code: int) -> void:
		_busy = false
		if ok and bool(d.get("ok", true)):
			visible = false
			form.visible = false
			finished.emit()
			return
		var errs: Dictionary = d.get("errors", {}) if typeof(d.get("errors", {})) == TYPE_DICTIONARY else {}
		form.errors = errs.duplicate()
		_msg = "NOT SAVED: " + (", ".join(PackedStringArray(errs.keys().map(func(k: Variant) -> String: return "%s (%s)" % [str(k), str(errs[k])]))) if not errs.is_empty() else "HTTP %d" % code)
		# jump to the first step holding a bad field
		for i in range(STEPS.size()):
			for k in STEPS[i]["keys"]:
				if errs.has(k):
					step = i
					_apply_step()
					return)


func _unhandled_key_input(event: InputEvent) -> void:
	if visible and event is InputEventKey and (event as InputEventKey).pressed and (event as InputEventKey).keycode == KEY_ESCAPE:
		get_viewport().set_input_as_handled()  # Esc doesn't open the menu over setup
