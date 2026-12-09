class_name BlueprintOverlay
extends Control
## Base for blueprint-styled panels drawn in _draw: drawn buttons with
## manual hit-testing, word wrap with `code` spans, framed panels.

var g: Glyphs = null
var t := 0.0
var _buttons: Array = []  # [{rect, id, enabled}]
var _hover := Vector2(-1, -1)
var _was_visible := false  # H38 item 2: hidden->visible transition redraw


func _ready() -> void:
	g = Glyphs.new(self)
	mouse_filter = Control.MOUSE_FILTER_STOP
	resized.connect(func() -> void: queue_redraw())


func _process(delta: float) -> void:
	# H38 item 2: no unconditional per-frame redraw. The clock only advances
	# while visible; a redraw is queued on the hidden->visible transition, on
	# resize, on hover change, and every frame only while wants_anim().
	if visible:
		t += delta
		if not _was_visible or wants_anim():
			queue_redraw()
	else:
		t = 0.0
	_was_visible = visible


## Subclasses whose _draw reads `t` (bob, hop, spinner, entrance) override
## this to keep the base re-recording while the effect is live. Default:
## static panels redraw only on events.
func wants_anim() -> bool:
	return false


# ------------------------------------------------- H41 item 4b: scroll
## Shared scroll component: one scrollable region per overlay panel. Pure
## helpers are static and tested (test_blueprint.gd); instance state is set
## from _draw via scroll_setup()/scroll_draw_bar() and driven by
## scroll_handle() from _gui_input - wheel, thumb drag, track click and
## touch drag (on web, touch arrives as emulated mouse events).
var scroll := 0.0
var scroll_content := 0.0
var scroll_view := 0.0
var _scroll_track := Rect2()
var _scroll_drag := false
var _scroll_grab := 0.0


## H41 item 4: pure - clamp a scroll offset into [0, max_scroll].
static func scroll_clamp(s: float, max_scroll: float) -> float:
	return clampf(s, 0.0, maxf(0.0, max_scroll))


## H41 item 4: pure - the scrollbar thumb rect for a track, given the scroll
## offset, the max offset and the content/view heights. Empty when it fits.
static func scroll_thumb(track: Rect2, scroll: float, max_scroll: float, content_h: float, view_h: float) -> Rect2:
	if content_h <= view_h or max_scroll <= 0.0:
		return Rect2()
	var thumb_h := track.size.y * clampf(view_h / maxf(content_h, 1.0), 0.05, 1.0)
	var ty := track.position.y + (track.size.y - thumb_h) * clampf(scroll / max_scroll, 0.0, 1.0)
	return Rect2(track.position.x, ty, track.size.x, thumb_h)


## H41 item 4b: pure - the scroll offset a thumb drag maps pointer y onto
## (y is where the thumb's top should sit).
static func scroll_drag_to(track: Rect2, thumb_h: float, max_scroll: float, y: float) -> float:
	var travel := track.size.y - thumb_h
	if travel <= 0.0 or max_scroll <= 0.0:
		return 0.0
	return clampf((y - track.position.y) / travel, 0.0, 1.0) * max_scroll


## H41 item 4c: pure - the [first, last] line indices of an n-line block whose
## baselines (pos_y + (i+1)*pitch - scroll) fall inside [top, bot]. Empty
## array when the whole block is scrolled out of the band.
static func scroll_window(n: int, pitch: float, scroll: float, pos_y: float, top: float, bot: float) -> Array:
	var k := -1
	var m := -1
	for i in range(n):
		var b := pos_y + float(i + 1) * pitch - scroll
		if b >= top and b <= bot:
			if k < 0:
				k = i
			m = i
	return [k, m] if k >= 0 else []


func scroll_max() -> float:
	return maxf(0.0, scroll_content - scroll_view)


## H41 item 4c: pure - is a section spanning [y, y+h) visible inside band?
## An empty band means "no clipping".
static func band_vis(band: Rect2, y: float, h: float) -> bool:
	return band.get_area() <= 0.0 or (y + h > band.position.y and y < band.end.y)


## Call from _draw: sets the region sizes and clamps the offset.
func scroll_setup(content_h: float, view_h: float) -> void:
	scroll_content = content_h
	scroll_view = view_h
	scroll = scroll_clamp(scroll, scroll_max())


## Call from _draw: draws the track + thumb along r's right edge and records
## the track rect for hit-testing. No-op (and clears the track) when it fits.
func scroll_draw_bar(ci: CanvasItem, r: Rect2, col: Color) -> void:
	if scroll_max() <= 0.0:
		_scroll_track = Rect2()
		return
	var track := Rect2(r.end.x - 10.0, r.position.y + 10.0, 4.0, maxf(20.0, r.size.y - 20.0))
	_scroll_track = track
	ci.draw_rect(track, Palette.with_alpha(col, 0.10))
	var th := scroll_thumb(track, scroll, scroll_max(), scroll_content, scroll_view)
	if th.get_area() > 0.0:
		ci.draw_rect(th, Palette.with_alpha(col, 0.5))


## H41 item 4b: wheel + thumb drag + track click + touch drag. When `area`
## is given, wheel/press only scroll while the pointer is inside it. Returns
## true when the event was consumed by scrolling.
func scroll_handle(event: InputEvent, area := Rect2()) -> bool:
	var gated := area.get_area() > 0.0
	if event is InputEventMouseMotion and _scroll_drag:
		var thm := scroll_thumb(_scroll_track, scroll, scroll_max(), scroll_content, scroll_view)
		scroll = scroll_drag_to(_scroll_track, thm.size.y, scroll_max(), (event as InputEventMouseMotion).position.y - _scroll_grab)
		queue_redraw()
		return true
	if event is InputEventMouseButton:
		var mb := event as InputEventMouseButton
		var inside := not gated or area.has_point(mb.position)
		if mb.button_index == MOUSE_BUTTON_WHEEL_UP or mb.button_index == MOUSE_BUTTON_WHEEL_DOWN:
			if scroll_max() <= 0.0 or not inside:
				return false
			scroll = scroll_clamp(scroll + (-42.0 if mb.button_index == MOUSE_BUTTON_WHEEL_UP else 42.0), scroll_max())
			queue_redraw()
			return true
		if mb.button_index == MOUSE_BUTTON_LEFT:
			if mb.pressed:
				if scroll_max() <= 0.0 or not inside or not _scroll_track.has_point(mb.position):
					return false
				_scroll_drag = true
				var th := scroll_thumb(_scroll_track, scroll, scroll_max(), scroll_content, scroll_view)
				_scroll_grab = (mb.position.y - th.position.y) if th.has_point(mb.position) else th.size.y * 0.5
				scroll = scroll_drag_to(_scroll_track, th.size.y, scroll_max(), mb.position.y - _scroll_grab)
				queue_redraw()
				return true
			_scroll_drag = false
			return false
	if event is InputEventScreenDrag and _scroll_drag:
		var thd := scroll_thumb(_scroll_track, scroll, scroll_max(), scroll_content, scroll_view)
		scroll = scroll_drag_to(_scroll_track, thd.size.y, scroll_max(), (event as InputEventScreenDrag).position.y - _scroll_grab)
		queue_redraw()
		return true
	if event is InputEventScreenTouch:
		var st := event as InputEventScreenTouch
		if st.pressed:
			if scroll_max() <= 0.0 or not (not gated or area.has_point(st.position)) or not _scroll_track.has_point(st.position):
				return false
			_scroll_drag = true
			var ths := scroll_thumb(_scroll_track, scroll, scroll_max(), scroll_content, scroll_view)
			_scroll_grab = ths.size.y * 0.5
			scroll = scroll_drag_to(_scroll_track, ths.size.y, scroll_max(), st.position.y - _scroll_grab)
			queue_redraw()
			return true
		_scroll_drag = false
	return false


func begin_draw() -> void:
	g.ci = self
	g.t = t
	g.zoom = 1.0
	_buttons.clear()


## Blueprint panel frame with corner brackets.
func frame(r: Rect2, col: Color) -> void:
	draw_rect(r.grow(10), Palette.with_alpha(col, 0.03))
	draw_rect(r.grow(4), Palette.with_alpha(col, 0.06))
	draw_rect(r, Palette.PANEL)
	draw_rect(r, Palette.with_alpha(Palette.CYAN, 0.03))
	# faint inner grid
	var x := r.position.x + 24.0
	while x < r.end.x:
		draw_line(Vector2(x, r.position.y + 1), Vector2(x, r.end.y - 1), Palette.with_alpha(Palette.CYAN, 0.035), 1.0)
		x += 24.0
	var y := r.position.y + 24.0
	while y < r.end.y:
		draw_line(Vector2(r.position.x + 1, y), Vector2(r.end.x - 1, y), Palette.with_alpha(Palette.CYAN, 0.035), 1.0)
		y += 24.0
	draw_rect(r, Palette.with_alpha(col, 0.7), false, 1.0)
	var L := 16.0
	for c in [[r.position, 1, 1], [Vector2(r.end.x, r.position.y), -1, 1], [r.end, -1, -1], [Vector2(r.position.x, r.end.y), 1, -1]]:
		var p0: Vector2 = c[0]
		var sx: float = c[1]
		var sy: float = c[2]
		draw_polyline(PackedVector2Array([p0 + Vector2(sx * L, -sy * 3), p0 + Vector2(-sx * 3, -sy * 3), p0 + Vector2(-sx * 3, sy * L)]), col, 2.0)


func button(r: Rect2, label: String, col: Color, id: String, enabled: bool = true, fs: int = 14) -> void:
	var hov := enabled and r.has_point(_hover)
	var c := col if enabled else Palette.with_alpha(Palette.TEXT_DIM, 0.45)
	draw_rect(r, Palette.with_alpha(c, 0.22 if hov else 0.08))
	draw_rect(r, c, false, 1.5 if hov else 1.0)
	if hov:
		draw_rect(r.grow(3), Palette.with_alpha(c, 0.15), false, 2.0)
	var tw := g.text_w(label, fs)
	g.text(Vector2(r.position.x + (r.size.x - tw) * 0.5, r.position.y + (r.size.y + fs * 0.7) * 0.5), label, fs, Palette.WHITE if (enabled and hov) else c)
	_buttons.append({"rect": r, "id": id, "enabled": enabled})


func button_w(label: String, fs: int = 14) -> float:
	return g.text_w(label, fs) + 30.0


## Word-wrap `s` (honouring \n) to `width`. Each line = Array of
## [text, is_code] runs; backtick spans become code runs (ticks dropped).
func wrap_rich(s: String, width: float, fs: int) -> Array:
	var lines: Array = []
	for para in s.split("\n"):
		var words: Array = []  # [word, code]
		var code := false
		for part in (para as String).split("`"):
			for wv in (part as String).split(" ", false):
				words.append([wv, code])
			code = not code
		var line: Array = []
		var lw := 0.0
		var sp := g.text_w(" ", fs)
		for wv in words:
			var ww := g.text_w(str(wv[0]), fs)
			if not line.is_empty() and lw + sp + ww > width:
				lines.append(line)
				line = []
				lw = 0.0
			if not line.is_empty():
				lw += sp
			line.append(wv)
			lw += ww
		lines.append(line)
	return lines


## Draw wrapped rich lines; returns the y after the last line.
func draw_rich(lines: Array, pos: Vector2, fs: int, col: Color, code_col: Color, lh: float, do_draw: bool = true) -> float:
	var y := pos.y
	var sp := g.text_w(" ", fs)
	for ln in lines:
		y += lh
		if not do_draw:
			continue
		var x := pos.x
		for run in ln:
			var s := str(run[0])
			var is_code: bool = run[1]
			if is_code:
				draw_rect(Rect2(x - 2, y - fs + 1, g.text_w(s, fs) + 4, fs + 3), Palette.with_alpha(Palette.CYAN, 0.12))
			g.text(Vector2(x, y), s, fs, code_col if is_code else col)
			x += g.text_w(s, fs) + sp
	return y


func _gui_input(event: InputEvent) -> void:
	if event is InputEventMouseMotion:
		var old_hover := _hover
		_hover = (event as InputEventMouseMotion).position
		if _hover != old_hover:
			queue_redraw()
		var over := false
		for b in _buttons:
			if bool(b["enabled"]) and (b["rect"] as Rect2).has_point(_hover):
				over = true
		mouse_default_cursor_shape = Control.CURSOR_POINTING_HAND if over else Control.CURSOR_ARROW
	elif event is InputEventMouseButton:
		var mb := event as InputEventMouseButton
		if mb.pressed and mb.button_index == MOUSE_BUTTON_LEFT:
			for b in _buttons:
				if bool(b["enabled"]) and (b["rect"] as Rect2).has_point(mb.position):
					_on_button(str(b["id"]))
					queue_redraw()  # the chrome (tabs, highlights, hit rects) must follow the click
					accept_event()
					return
			_on_click_empty(mb.position)
		accept_event()


func _on_button(_id: String) -> void:
	pass


func _on_click_empty(_pos: Vector2) -> void:
	pass


## Lay out parsed markdown (Markdown.parse) into visual lines for `width`.
## Each line: {"kind", "indent", "tokens": [[word, style]], "text", "bullet", "h"}.
func md_layout(blocks: Array, width: float, fs: int) -> Array:
	var out: Array = []
	var lh := float(fs) + 6.0
	var sp := g.text_w(" ", fs)
	for bv in blocks:
		var b: Dictionary = bv
		var kind := str(b["kind"])
		if kind == "gap":
			out.append({"kind": "gap", "h": lh * 0.5})
			continue
		if kind == "code":
			var cfs := fs - 1
			var txt := str(b["text"])
			var maxc := maxi(8, int((width - 16) / maxf(g.text_w("M", cfs), 1.0)))
			while txt.length() > maxc:
				out.append({"kind": "code", "text": txt.substr(0, maxc), "h": float(cfs) + 5.0})
				txt = txt.substr(maxc)
			out.append({"kind": "code", "text": txt, "h": float(cfs) + 5.0})
			continue
		var indent := 16.0 if kind == "li" else 0.0
		var words: Array = []
		for r in b["runs"]:
			for wv in str(r[0]).split(" ", false):
				words.append([wv, int(r[1])])
		var line: Array = []
		var lw := 0.0
		var first := true
		for wv in words:
			var ww := g.text_w(str(wv[0]), fs)
			if not line.is_empty() and lw + sp + ww > width - indent:
				out.append({"kind": kind, "indent": indent, "tokens": line, "bullet": str(b.get("bullet", "")) if first else "", "h": lh})
				first = false
				line = []
				lw = 0.0
			if not line.is_empty():
				lw += sp
			line.append(wv)
			lw += ww
		out.append({"kind": kind, "indent": indent, "tokens": line, "bullet": str(b.get("bullet", "")) if first else "", "h": lh})
	return out


func md_height(lines: Array) -> float:
	var h := 0.0
	for ln in lines:
		h += float((ln as Dictionary)["h"])
	return h


## Draw laid-out markdown inside `r`, scrolled by `scroll` px (clipped by line).
func md_draw(lines: Array, r: Rect2, fs: int, scroll: float) -> void:
	var y := r.position.y - scroll
	var sp := g.text_w(" ", fs)
	for lv in lines:
		var ln: Dictionary = lv
		var h: float = ln["h"]
		var top := y
		y += h
		if top < r.position.y - 0.5 or y > r.end.y + 0.5:
			continue
		var kind := str(ln["kind"])
		if kind == "gap":
			continue
		if kind == "code":
			draw_rect(Rect2(r.position.x, top, r.size.x, h), Palette.with_alpha(Palette.INK, 0.95))
			draw_line(Vector2(r.position.x, top), Vector2(r.position.x, y), Palette.with_alpha(Palette.CYAN, 0.6), 2.0)
			g.text(Vector2(r.position.x + 10, y - 5), str(ln["text"]), fs - 1, Palette.CYAN_BRIGHT)
			continue
		var x := r.position.x + float(ln["indent"])
		var base := y - 6.0
		var bullet := str(ln["bullet"])
		if bullet == "-":
			draw_rect(Rect2(r.position.x + 4, base - fs * 0.45, 5, 5), Palette.CYAN)
		elif bullet != "":
			g.text(Vector2(r.position.x, base), bullet, fs, Palette.CYAN)
			x += maxf(0.0, g.text_w(bullet, fs) + 4 - float(ln["indent"]))
		for tv in ln["tokens"]:
			var s := str(tv[0])
			var st := int(tv[1])
			var w := g.text_w(s, fs)
			var col := Palette.TEXT
			if kind == "h":
				col = Palette.AMBER
			if st == Markdown.CODE:
				draw_rect(Rect2(x - 2, base - fs + 1, w + 4, fs + 3), Palette.with_alpha(Palette.CYAN, 0.12))
				col = Palette.CYAN_BRIGHT
			elif st == Markdown.BOLD:
				col = Palette.WHITE
				g.text(Vector2(x + 0.7, base), s, fs, col)  # faux bold
			g.text(Vector2(x, base), s, fs, col)
			x += w + sp
