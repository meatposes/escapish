class_name Glyphs
extends RefCounted
## Blueprint drawing vocabulary: glowing line primitives, iso boxes and
## cylinders, and one procedural glyph per building kind (see KIND_DRAWERS).
## Instance holds the CanvasItem being drawn and the camera transform, so
## every coordinate passed in is a CELL coordinate (x, y, z).

const KIND_DRAWERS := {
	"rack": "_k_rack", "disk": "_k_disk", "container": "_k_container",
	"folder": "_k_folder", "file": "_k_file", "port": "_k_port",
	"switch": "_k_switch", "process": "_k_process", "user": "_k_user",
	"terminal": "_k_terminal", "tower": "_k_tower",
	"ring_segment": "_k_ring_segment", "gateway": "_k_gateway",
	"clock": "_k_clock", "log": "_k_log", "cert": "_k_cert", "booth": "_k_booth",
	"watchtower": "_k_watchtower", "signal": "_k_signal", "sensor": "_k_beacon", "beacon": "_k_beacon",
	# H26 item 1: per-object crew kinds reuse the closest existing glyph
	"config": "_k_file", "daemon": "_k_tower", "binary": "_k_process",
	"vault": "_k_folder", "package": "_k_disk",
	# H30 item 4: a sealed breach raises a monument; reuse the tower glyph
	"seal": "_k_tower",
	# H30 review gap 1: the one city-wide Wall of Sealed monument
	"wall": "_k_watchtower",
}

## H38 step 3b: the browser build bills every antialiased primitive and
## every glow pass separately. `web` gates the cheap paths; desktop
## keeps the original look.
static var web := OS.has_feature("web")

## Sub-pixel transparent bridge offset for batched strips (invisible).
const _BRIDGE_EPS := 0.01
var ci: CanvasItem = null
var origin := Vector2.ZERO  # screen position of cell (0,0,0)
var zoom := 1.0
var t := 0.0  # seconds, for animation
var font: Font = null


func _init(canvas: CanvasItem = null) -> void:
	ci = canvas
	font = Palette.font()


## Dispatch name for a building kind ("" = unknown -> generic box).
static func drawer_for(kind: String) -> String:
	return str(KIND_DRAWERS.get(kind, ""))


func p(x: float, y: float, z: float = 0.0) -> Vector2:
	return origin + Iso.to_world(Vector2(x, y), z) * zoom


func lw() -> float:
	return clampf(0.55 + zoom * 0.6, 0.8, 1.8)


# --------------------------------------------------------------- styles

## Visual style for a building/district state; `a` = appear factor 0..1;
## `ghost` = H41 item 2b offline-ally look (desaturated + translucent).
static func style(state: String, a: float = 1.0, ghost := false) -> Dictionary:
	var col := Palette.CYAN
	var fill := 0.11
	var dash := false
	var glow := true
	match state:
		"ghost":
			col = Palette.with_alpha(Palette.CYAN, 0.42)
			fill = 0.0
			dash = true
			glow = false
		"warn":
			col = Palette.AMBER
			fill = 0.12
		"threat":
			col = Palette.RED
			fill = 0.14
		"mapping":
			col = Palette.CYAN
			fill = 0.07
	if ghost:
		col = ghost_col(col)
		fill = minf(fill, 0.05)
		dash = true
		glow = false
	return {"col": Palette.with_alpha(col, col.a * a), "fill": fill * a, "dash": dash, "glow": glow, "a": a, "state": state}


## H41 item 2b: pure - the "ghost" look for an offline ally's city:
## desaturate toward the colour's own grey and clamp alpha into the
## translucent band (~30-40%), so it reads as an ethereal husk.
static func ghost_col(col: Color, alpha := 0.35) -> Color:
	var l := col.get_luminance()
	var out := col.lerp(Color(l, l, l, col.a), 0.72)
	out.a = minf(out.a, alpha)
	return out


# --------------------------------------------------------------- primitives

func gline(pts: PackedVector2Array, col: Color, w: float = -1.0, glow: bool = true) -> void:
	if pts.size() < 2:
		return
	if w < 0.0:
		w = lw()
	if glow:
		if web:
			# H38 step 3b: one glow pass, no AA on web.
			ci.draw_polyline(pts, Palette.with_alpha(col, col.a * 0.16), w * 2.6, false)
		else:
			ci.draw_polyline(pts, Palette.with_alpha(col, col.a * 0.06), w * 6.0, true)
			ci.draw_polyline(pts, Palette.with_alpha(col, col.a * 0.16), w * 2.6, true)
	ci.draw_polyline(pts, col, w, not web)


func seg(a: Vector2, b: Vector2, st: Dictionary, w: float = -1.0) -> void:
	var col: Color = st["col"]
	if bool(st["dash"]):
		dashed(PackedVector2Array([a, b]), col, maxf(1.0, (lw() if w < 0.0 else w) * 0.9), 5.0, 4.0, 0.0)
	else:
		gline(PackedVector2Array([a, b]), col, w, bool(st["glow"]))


func path(pts: PackedVector2Array, st: Dictionary, w: float = -1.0) -> void:
	var col: Color = st["col"]
	if bool(st["dash"]):
		dashed(pts, col, maxf(1.0, (lw() if w < 0.0 else w) * 0.9), 5.0, 4.0, 0.0)
	else:
		gline(pts, col, w, bool(st["glow"]))


## Dashed polyline with a moving phase (px).
## H38 step 3b: batched - the whole marching-dash pattern is ONE
## draw_multiline_colors call. That call draws DISCONNECTED segments from
## point PAIRS with ONE colour per segment (colors.size() * 2 ==
## points.size()); any other layout is rejected by Godot (error + nothing
## drawn), which is what the old bridged layout did from H38 until 2026-12-09.
func dashed(pts: PackedVector2Array, col: Color, w: float, dash: float, gap: float, phase: float) -> void:
	var period := dash + gap
	var acc := -fposmod(phase, period)
	var p := PackedVector2Array()
	var cs := PackedColorArray()
	for i in range(pts.size() - 1):
		var a := pts[i]
		var b := pts[i + 1]
		var L := a.distance_to(b)
		if L <= 0.001:
			continue
		var d := (b - a) / L
		var s := acc
		while s < L:
			var s0 := maxf(s, 0.0)
			var s1 := minf(s + dash, L)
			if s1 > s0:
				p.append(a + d * s0)
				p.append(a + d * s1)
				cs.append(col)
			s += period
		acc = s - L
		acc -= period if acc > 0.0 else 0.0
	if p.size() >= 2:
		ci.draw_multiline_colors(p, cs, w)


## H38 step 3b: N disconnected strips as segment PAIRS with one colour per
## segment, so ONE draw_multiline_colors call renders them all (see dashed()).
## Returns [PackedVector2Array points, PackedColorArray colors].
func _bridged(strips: Array, col: Color) -> Array:
	return segment_pairs(strips, col)


## Pure: strips -> [points as pairs, one colour per pair].
static func segment_pairs(strips: Array, col: Color) -> Array:
	var p := PackedVector2Array()
	var cs := PackedColorArray()
	for sv in strips:
		var pts: PackedVector2Array = sv
		for i in range(pts.size() - 1):
			p.append(pts[i])
			p.append(pts[i + 1])
			cs.append(col)
	return [p, cs]


## One draw call for many disconnected strips (batched, never AA).
func multiline(strips: Array, col: Color, w: float) -> void:
	var b := _bridged(strips, col)
	if (b[0] as PackedVector2Array).size() < 2:
		return
	ci.draw_multiline_colors(b[0], b[1], w)


## gline for many disconnected strips at once: one batched glow pass +
## one batched core = two draw calls total.
func gline_multi(strips: Array, col: Color, w: float = -1.0, glow: bool = true) -> void:
	if w < 0.0:
		w = lw()
	if glow:
		multiline(strips, Palette.with_alpha(col, col.a * 0.16), w * 2.6)
	multiline(strips, col, w)


func fill(pts: PackedVector2Array, col: Color) -> void:
	if pts.size() < 3 or col.a <= 0.002:
		return
	if pts[0].distance_squared_to(pts[pts.size() - 1]) < 0.01:
		pts = pts.slice(0, pts.size() - 1)  # closed outline -> polygon
	# degenerate / self-intersecting polygons (e.g. mid draw-in) make the
	# renderer log "triangulation failed" - skip them instead.
	var idx := Geometry2D.triangulate_polygon(pts)
	if idx.is_empty():
		return
	ci.draw_colored_polygon(pts, col)


## Solid-ish face: dark ink underlay (occludes what is behind) + tint.
func face(pts: PackedVector2Array, st: Dictionary, k: float) -> void:
	var a: float = st["a"]
	if float(st["fill"]) <= 0.0:
		fill(pts, Palette.with_alpha(Palette.INK, 0.35 * a))
		return
	fill(pts, Palette.with_alpha(Palette.INK, 0.86 * a))
	fill(pts, Palette.with_alpha(st["col"], float(st["fill"]) * k))


func text(pos: Vector2, s: String, size: int, col: Color, align: int = HORIZONTAL_ALIGNMENT_LEFT, width: float = -1.0) -> void:
	ci.draw_string(font, pos, s, align, width, size, col)


## Greedy word wrap of plain text to `width` px.
func wrap_plain(s: String, width: float, size: int) -> Array:
	var out: Array = []
	var line := ""
	for wv in s.replace("\n", " ").split(" ", false):
		var cand := wv if line == "" else line + " " + wv
		if line != "" and text_w(cand, size) > width:
			out.append(line)
			line = wv
		else:
			line = cand
	if line != "":
		out.append(line)
	return out


func text_w(s: String, size: int) -> float:
	return font.get_string_size(s, HORIZONTAL_ALIGNMENT_LEFT, -1, size).x


## Boxed caps label; `pos` = top-left. Returns the box rect.
func boxed_label(pos: Vector2, s: String, size: int, col: Color, bg_alpha: float = 0.85) -> Rect2:
	var w := text_w(s, size) + 12.0
	var h := float(size) + 9.0
	var r := Rect2(pos.round(), Vector2(w, h).round())
	ci.draw_rect(r, Palette.with_alpha(Palette.INK, bg_alpha))
	ci.draw_rect(r.grow(1.5), Palette.with_alpha(col, 0.10), false, 3.0)
	ci.draw_rect(r, col, false, 1.0)
	text(r.position + Vector2(6, h - 5.5), s, size, col)
	return r


# --------------------------------------------------------------- solids

## Iso box. Returns its 8 screen corners [T00,T10,T11,T01,B00,B10,B11,B01].
func box(x: float, y: float, w: float, h: float, z0: float, z1: float, st: Dictionary, inner: bool = true) -> PackedVector2Array:
	var c := PackedVector2Array([
		p(x, y, z1), p(x + w, y, z1), p(x + w, y + h, z1), p(x, y + h, z1),
		p(x, y, z0), p(x + w, y, z0), p(x + w, y + h, z0), p(x, y + h, z0),
	])
	face(PackedVector2Array([c[1], c[2], c[6], c[5]]), st, 0.75)  # +x face
	face(PackedVector2Array([c[3], c[2], c[6], c[7]]), st, 0.45)  # +y face
	face(PackedVector2Array([c[0], c[1], c[2], c[3]]), st, 1.25)  # top
	path(PackedVector2Array([c[0], c[1], c[5], c[6], c[7], c[3], c[0]]), st)
	if inner:
		var thin := lw() * 0.75
		seg(c[2], c[1], st, thin)
		seg(c[2], c[3], st, thin)
		seg(c[2], c[6], st, thin)
	return c


## Point on the +x face (u along y, v along z), the +y face (u along x)
## or the top (u along x, v along y) of a box.
func fx(x: float, y: float, w: float, h: float, z0: float, z1: float, u: float, v: float) -> Vector2:
	return p(x + w, y + u * h, lerpf(z0, z1, v))


func fy(x: float, y: float, w: float, h: float, z0: float, z1: float, u: float, v: float) -> Vector2:
	return p(x + u * w, y + h, lerpf(z0, z1, v))


func ftop(x: float, y: float, w: float, h: float, z1: float, u: float, v: float) -> Vector2:
	return p(x + u * w, y + v * h, z1)


func ellipse(cx: float, cy: float, r: float, z: float, a0: float = 0.0, a1: float = TAU, n: int = 40) -> PackedVector2Array:
	var out := PackedVector2Array()
	for i in range(n + 1):
		var th := lerpf(a0, a1, float(i) / float(n))
		out.append(p(cx + cos(th) * r, cy + sin(th) * r, z))
	return out


## Vertical cylinder with iso-correct silhouette.
func cylinder(cx: float, cy: float, r: float, z0: float, z1: float, st: Dictionary) -> void:
	var front_b := ellipse(cx, cy, r, z0, -PI * 0.25, PI * 0.75, 24)
	var back_t := ellipse(cx, cy, r, z1, PI * 0.75, PI * 1.75, 24)
	var sil := PackedVector2Array(front_b)
	sil.append_array(back_t)
	face(sil, st, 0.6)
	var top := ellipse(cx, cy, r, z1, 0.0, TAU, 40)
	face(top, st, 1.3)
	path(top, st)
	path(front_b, st)
	seg(front_b[0], p(cx + cos(-PI * 0.25) * r, cy + sin(-PI * 0.25) * r, z1), st)
	seg(front_b[front_b.size() - 1], p(cx + cos(PI * 0.75) * r, cy + sin(PI * 0.75) * r, z1), st)


# --------------------------------------------------------------- icons (screen space)

func bug(c: Vector2, s: float, col: Color) -> void:
	var g := Palette.with_alpha(col, col.a * 0.18)
	ci.draw_circle(c, s * 1.5, Palette.with_alpha(col, col.a * 0.08))
	for i in range(3):
		var yy := c.y - s * 0.35 + s * 0.4 * i
		ci.draw_line(Vector2(c.x - s * 0.95, yy - s * 0.15), Vector2(c.x - s * 0.3, yy), col, 1.2, true)
		ci.draw_line(Vector2(c.x + s * 0.3, yy), Vector2(c.x + s * 0.95, yy - s * 0.15), col, 1.2, true)
	ci.draw_circle(c + Vector2(0, s * 0.15), s * 0.48, g)
	_ellipse_fill(c + Vector2(0, s * 0.18), Vector2(s * 0.42, s * 0.55), col)
	ci.draw_circle(c + Vector2(0, -s * 0.5), s * 0.24, col)
	ci.draw_line(c + Vector2(-s * 0.1, -s * 0.68), c + Vector2(-s * 0.35, -s * 0.98), col, 1.1, true)
	ci.draw_line(c + Vector2(s * 0.1, -s * 0.68), c + Vector2(s * 0.35, -s * 0.98), col, 1.1, true)
	ci.draw_line(c + Vector2(0, -s * 0.2), c + Vector2(0, s * 0.7), Palette.with_alpha(Palette.INK, 0.8), 1.0)


func _ellipse_fill(c: Vector2, r: Vector2, col: Color) -> void:
	var pts := PackedVector2Array()
	for i in range(18):
		var a := TAU * i / 18.0
		pts.append(c + Vector2(cos(a) * r.x, sin(a) * r.y))
	ci.draw_colored_polygon(pts, col)


func check(c: Vector2, s: float) -> void:
	ci.draw_circle(c, s * 1.6, Palette.with_alpha(Palette.GREEN, 0.12))
	ci.draw_circle(c, s, Palette.with_alpha(Palette.INK, 0.9))
	ci.draw_arc(c, s, 0, TAU, 20, Palette.GREEN, 1.3, true)
	ci.draw_polyline(PackedVector2Array([c + Vector2(-s * 0.5, 0), c + Vector2(-s * 0.1, s * 0.42), c + Vector2(s * 0.55, -s * 0.45)]), Palette.GREEN, 1.6, true)


## Loot chest icon; `open` 0..1 lifts the lid.
func chest_icon(c: Vector2, s: float, col: Color, open: float = 0.0) -> void:
	ci.draw_circle(c, s * 1.5, Palette.with_alpha(col, 0.10))
	var body := Rect2(c + Vector2(-s, -s * 0.15), Vector2(s * 2.0, s * 1.05))
	ci.draw_rect(body, Palette.with_alpha(Palette.INK, 0.9))
	ci.draw_rect(body, Palette.with_alpha(col, 0.25))
	ci.draw_rect(body, col, false, 1.2)
	var lift := open * s * 0.7
	var lid := PackedVector2Array([
		c + Vector2(-s, -s * 0.15 - lift), c + Vector2(-s * 0.8, -s * 0.75 - lift),
		c + Vector2(s * 0.8, -s * 0.75 - lift), c + Vector2(s, -s * 0.15 - lift),
	])
	ci.draw_colored_polygon(lid, Palette.with_alpha(Palette.INK, 0.9))
	ci.draw_colored_polygon(lid, Palette.with_alpha(col, 0.35))
	lid.append(lid[0])
	ci.draw_polyline(lid, col, 1.2, true)
	ci.draw_rect(Rect2(c + Vector2(-s * 0.18, -s * 0.3), Vector2(s * 0.36, s * 0.45)), col)
	if open > 0.05:
		ci.draw_rect(Rect2(c + Vector2(-s * 0.85, -s * 0.2 - lift * 0.5), Vector2(s * 1.7, lift * 0.5)), Palette.with_alpha(Palette.WHITE, 0.6 * open))


func bubble(anchor: Vector2, s: String, size: int, col: Color) -> Rect2:
	var w := text_w(s, size) + 14.0
	var h := float(size) + 10.0
	var r := Rect2(anchor + Vector2(-w * 0.5, -h - 7.0), Vector2(w, h))
	r.position = r.position.round()
	ci.draw_rect(r, Palette.with_alpha(Palette.INK, 0.92))
	ci.draw_rect(r.grow(2.0), Palette.with_alpha(col, 0.12), false, 3.0)
	ci.draw_rect(r, col, false, 1.2)
	var tail := PackedVector2Array([anchor + Vector2(-5, -7.5), anchor + Vector2(0, -1), anchor + Vector2(5, -7.5)])
	ci.draw_colored_polygon(tail, Palette.with_alpha(Palette.INK, 0.92))
	ci.draw_polyline(PackedVector2Array([tail[0], tail[1], tail[2]]), col, 1.2, true)
	text(r.position + Vector2(7, h - 6.0), s, size, Palette.WHITE)
	return r


# --------------------------------------------------------------- building kinds

## Draw one building. `base_z` = top of the plate it stands on.
## `appear` 0..1 animates the draw-in (rise + fade).
func building(b: Dictionary, base_z: float, appear: float, ghost := false) -> PackedVector2Array:
	var kind := str(b.get("kind", ""))
	var st := style(str(b.get("state", "built")), clampf(appear * 1.4, 0.0, 1.0), ghost)
	var x := float(b.get("x", 0))
	var y := float(b.get("y", 0))
	var w := maxf(0.4, float(b.get("w", 1)))
	var h := maxf(0.4, float(b.get("h", 1)))
	var zt := maxf(0.3, float(b.get("z", 1))) * ease(clampf(appear, 0.0, 1.0), 0.4)
	var fn := drawer_for(kind)
	if fn == "":
		box(x + 0.1, y + 0.1, w - 0.2, h - 0.2, base_z, base_z + zt, st)
	else:
		call(fn, x, y, w, h, base_z, zt, st)
	if appear < 1.0:
		# draw-in scan line sweeping up the footprint
		var zz := base_z + zt
		gline(PackedVector2Array([p(x, y + h, zz), p(x + w, y + h, zz), p(x + w, y, zz)]), Palette.with_alpha(Palette.CYAN_BRIGHT, 1.0 - appear), lw() * 1.6)
	# silhouette hull for hit-testing
	var zz2 := base_z + zt + (0.6 if kind in ["folder", "file"] else 0.0)
	return PackedVector2Array([p(x, y, zz2), p(x + w, y, zz2), p(x + w, y, base_z), p(x + w, y + h, base_z), p(x, y + h, base_z), p(x, y + h, zz2)])


func _k_rack(x: float, y: float, w: float, h: float, z0: float, zt: float, st: Dictionary) -> void:
	var ix := x + 0.12
	var iy := y + 0.12
	var iw := w - 0.24
	var ih := h - 0.24
	# split wide racks into separate cabinets
	var n := maxi(1, int(round(maxf(iw, ih) / 0.9)))
	for i in range(n):
		var cx := ix + (iw / n) * i if iw >= ih else ix
		var cy := iy if iw >= ih else iy + (ih / n) * i
		var cw := (iw / n) - 0.08 if iw >= ih else iw
		var ch := ih if iw >= ih else (ih / n) - 0.08
		var z1 := z0 + zt
		box(cx, cy, cw, ch, z0, z1, st)
		var slats := maxi(3, int(zt * 3.0))
		var col: Color = st["col"]
		var thin := Palette.with_alpha(col, col.a * 0.55)
		for k in range(1, slats):
			var v := float(k) / slats
			ci.draw_line(fx(cx, cy, cw, ch, z0, z1, 0.12, v), fx(cx, cy, cw, ch, z0, z1, 0.88, v), thin, 1.0, true)
			ci.draw_line(fy(cx, cy, cw, ch, z0, z1, 0.12, v), fy(cx, cy, cw, ch, z0, z1, 0.88, v), thin, 1.0, true)
			if st["state"] != "ghost" and (k + i) % 2 == 0:
				var led := fy(cx, cy, cw, ch, z0, z1, 0.2, v + 0.5 / slats)
				ci.draw_circle(led, 1.3 * zoom + 0.4, Palette.with_alpha(Palette.CYAN_BRIGHT, 0.5 + 0.5 * sin(t * 3.0 + k + i)))


func _k_disk(x: float, y: float, w: float, h: float, z0: float, zt: float, st: Dictionary) -> void:
	var cx := x + w * 0.5
	var cy := y + h * 0.5
	var r := minf(w, h) * 0.38
	var n := maxi(2, int(round(zt * 1.4)))
	var hh := zt / n
	for i in range(n):
		cylinder(cx, cy, r, z0 + hh * i + 0.04, z0 + hh * (i + 1) - 0.04, st)
	var col: Color = st["col"]
	ci.draw_polyline(ellipse(cx, cy, r * 0.35, z0 + zt - 0.04), Palette.with_alpha(col, col.a * 0.7), 1.0, true)


func _k_container(x: float, y: float, w: float, h: float, z0: float, zt: float, st: Dictionary) -> void:
	var ix := x + 0.08
	var iy := y + 0.12
	var iw := w - 0.16
	var ih := h - 0.24
	var z1 := z0 + maxf(zt, 0.7) * 0.85
	box(ix, iy, iw, ih, z0, z1, st)
	var col: Color = st["col"]
	var rib := Palette.with_alpha(col, col.a * 0.5)
	var nx := maxi(4, int(iw * 9.0))
	for k in range(1, nx):
		var u := float(k) / nx
		ci.draw_line(fy(ix, iy, iw, ih, z0, z1, u, 0.08), fy(ix, iy, iw, ih, z0, z1, u, 0.92), rib, 1.0, true)
	var ny := maxi(4, int(ih * 9.0))
	for k in range(1, ny):
		var u := float(k) / ny
		ci.draw_line(fx(ix, iy, iw, ih, z0, z1, u, 0.08), fx(ix, iy, iw, ih, z0, z1, u, 0.92), rib, 1.0, true)
	# top rails
	ci.draw_line(ftop(ix, iy, iw, ih, z1, 0.05, 0.5), ftop(ix, iy, iw, ih, z1, 0.95, 0.5), rib, 1.0, true)


func _icon_floor(x: float, y: float, w: float, h: float, z0: float, st: Dictionary) -> void:
	var col: Color = st["col"]
	var d := PackedVector2Array([p(x + 0.15, y + 0.15, z0), p(x + w - 0.15, y + 0.15, z0), p(x + w - 0.15, y + h - 0.15, z0), p(x + 0.15, y + h - 0.15, z0)])
	fill(d, Palette.with_alpha(col, col.a * 0.08))
	d.append(d[0])
	ci.draw_polyline(d, Palette.with_alpha(col, col.a * 0.45), 1.0, true)


func _k_folder(x: float, y: float, w: float, h: float, z0: float, _zt: float, st: Dictionary) -> void:
	_icon_floor(x, y, w, h, z0, st)
	var c := p(x + w * 0.5, y + h * 0.5, z0 + 0.9)
	var s := 13.0 * zoom
	var col: Color = st["col"]
	ci.draw_line(c + Vector2(0, s * 0.7), p(x + w * 0.5, y + h * 0.5, z0), Palette.with_alpha(col, col.a * 0.5), 1.0, true)
	var shape := PackedVector2Array([
		c + Vector2(-s, -s * 0.7), c + Vector2(-s * 0.25, -s * 0.7), c + Vector2(-s * 0.05, -s * 0.45),
		c + Vector2(s, -s * 0.45), c + Vector2(s, s * 0.7), c + Vector2(-s, s * 0.7),
	])
	face(shape, st, 1.6)
	shape.append(shape[0])
	path(shape, st)
	ci.draw_line(c + Vector2(-s, -s * 0.2), c + Vector2(s, -s * 0.2), Palette.with_alpha(col, col.a * 0.6), 1.0, true)


func _k_file(x: float, y: float, w: float, h: float, z0: float, _zt: float, st: Dictionary) -> void:
	_icon_floor(x, y, w, h, z0, st)
	var c := p(x + w * 0.5, y + h * 0.5, z0 + 0.9)
	var s := 12.0 * zoom
	var col: Color = st["col"]
	ci.draw_line(c + Vector2(0, s), p(x + w * 0.5, y + h * 0.5, z0), Palette.with_alpha(col, col.a * 0.5), 1.0, true)
	var shape := PackedVector2Array([
		c + Vector2(-s * 0.75, -s), c + Vector2(s * 0.35, -s), c + Vector2(s * 0.75, -s * 0.6),
		c + Vector2(s * 0.75, s), c + Vector2(-s * 0.75, s),
	])
	face(shape, st, 1.6)
	shape.append(shape[0])
	path(shape, st)
	for k in range(4):
		var yy := -s * 0.45 + k * s * 0.35
		ci.draw_line(c + Vector2(-s * 0.5, yy), c + Vector2(s * (0.5 if k % 2 == 0 else 0.2), yy), Palette.with_alpha(col, col.a * 0.7), 1.0, true)


func _k_port(x: float, y: float, w: float, h: float, z0: float, zt: float, st: Dictionary) -> void:
	var cx := x + w * 0.5
	var cy := y + h * 0.5
	box(cx - 0.32, cy - 0.32, 0.64, 0.64, z0, z0 + 0.18, st, false)
	cylinder(cx, cy, 0.17, z0 + 0.18, z0 + zt * 0.75, st)
	var col: Color = st["col"]
	var top := p(cx, cy, z0 + zt * 0.75)
	var pulse := 0.6 + 0.4 * sin(t * 2.4 + x * 1.7 + y)
	ci.draw_circle(top, 6.0 * zoom, Palette.with_alpha(col, 0.15 * pulse * float(st["a"])))
	ci.draw_circle(top, 2.2 * zoom + 0.6, Palette.with_alpha(col.lightened(0.4), pulse * col.a))
	for k in range(2):
		var zz := z0 + 0.18 + (zt * 0.57) * (0.3 + 0.35 * k)
		ci.draw_polyline(ellipse(cx, cy, 0.17, zz, -PI * 0.25, PI * 0.75, 12), Palette.with_alpha(col, col.a * 0.5), 1.0, true)


func _k_switch(x: float, y: float, w: float, h: float, z0: float, zt: float, st: Dictionary) -> void:
	var ix := x + 0.08
	var iy := y + 0.2
	var iw := w - 0.16
	var ih := h - 0.4
	var z1 := z0 + maxf(0.35, zt * 0.45)
	box(ix, iy, iw, ih, z0, z1, st)
	var col: Color = st["col"]
	var n := maxi(4, int(iw * 6.0))
	for row in range(2):
		for k in range(n):
			var u := (k + 0.5) / n
			var v := 0.3 + 0.35 * row
			var q := fy(ix, iy, iw, ih, z0, z1, u, v)
			var on: bool = st["state"] != "ghost" and int(t * 4.0 + k * 3 + row) % 5 != 0
			ci.draw_rect(Rect2(q - Vector2(1.6, 1.2) * zoom, Vector2(3.2, 2.4) * zoom), Palette.with_alpha(Palette.CYAN_BRIGHT if on else col, col.a * (0.9 if on else 0.4)))


func _k_process(x: float, y: float, w: float, h: float, z0: float, zt: float, st: Dictionary) -> void:
	var ix := x + 0.22
	var iy := y + 0.22
	var iw := w - 0.44
	var ih := h - 0.44
	var col: Color = st["col"]
	var pin := Palette.with_alpha(col, col.a * 0.7)
	# pins out of the chip on the two front faces
	var npx := maxi(3, int(iw * 5.0))
	for k in range(npx):
		var u := (k + 0.5) / npx
		ci.draw_line(p(ix + u * iw, iy + ih, z0 + 0.05), p(ix + u * iw, iy + ih + 0.16, z0 + 0.05), pin, 1.2, true)
	var npy := maxi(3, int(ih * 5.0))
	for k in range(npy):
		var u := (k + 0.5) / npy
		ci.draw_line(p(ix + iw, iy + u * ih, z0 + 0.05), p(ix + iw + 0.16, iy + u * ih, z0 + 0.05), pin, 1.2, true)
	var z1 := z0 + 0.3
	box(ix, iy, iw, ih, z0, z1, st)
	if zt > 1.2:
		box(ix + 0.15, iy + 0.15, iw - 0.3, ih - 0.3, z1, z0 + zt * 0.6, st)
		z1 = z0 + zt * 0.6
	var die := PackedVector2Array([ftop(ix, iy, iw, ih, z1, 0.3, 0.3), ftop(ix, iy, iw, ih, z1, 0.7, 0.3), ftop(ix, iy, iw, ih, z1, 0.7, 0.7), ftop(ix, iy, iw, ih, z1, 0.3, 0.7)])
	fill(die, Palette.with_alpha(col, col.a * (0.25 + 0.15 * sin(t * 2.0 + x))))
	die.append(die[0])
	ci.draw_polyline(die, col, 1.0, true)


func _k_user(x: float, y: float, w: float, h: float, z0: float, zt: float, st: Dictionary) -> void:
	var cx := x + w * 0.5
	var cy := y + h * 0.5
	cylinder(cx, cy, 0.2, z0, z0 + zt * 0.55, st)
	var head := p(cx, cy, z0 + zt * 0.55 + 0.35)
	var col: Color = st["col"]
	ci.draw_circle(head, 6.5 * zoom, Palette.with_alpha(Palette.INK, 0.9 * float(st["a"])))
	ci.draw_circle(head, 6.5 * zoom, Palette.with_alpha(col, float(st["fill"]) * 1.5))
	ci.draw_arc(head, 6.5 * zoom, 0, TAU, 20, col, lw(), true)


func _k_terminal(x: float, y: float, w: float, h: float, z0: float, zt: float, st: Dictionary) -> void:
	var ix := x + 0.15
	var iy := y + 0.15
	var iw := w - 0.3
	var ih := h - 0.3
	var z1 := z0 + 0.45
	box(ix, iy, iw, ih, z0, z1, st)
	# upright screen standing on the back half
	var sy := iy + ih * 0.35
	var zt2 := z1 + maxf(0.8, zt * 0.9)
	var scr := PackedVector2Array([p(ix, sy, z1 + 0.1), p(ix + iw, sy, z1 + 0.1), p(ix + iw, sy, zt2), p(ix, sy, zt2)])
	face(scr, st, 1.4)
	scr.append(scr[0])
	path(scr, st)
	var col: Color = st["col"]
	for k in range(4):
		var v := 0.25 + 0.17 * k
		var u1 := 0.8 if k % 2 == 0 else 0.55
		ci.draw_line(p(ix + iw * 0.12, sy, lerpf(zt2, z1 + 0.1, v)), p(ix + iw * u1, sy, lerpf(zt2, z1 + 0.1, v)), Palette.with_alpha(col, col.a * 0.7), 1.0, true)


func _k_tower(x: float, y: float, w: float, h: float, z0: float, zt: float, st: Dictionary) -> void:
	var cx := x + w * 0.5
	var cy := y + h * 0.5
	var s := minf(w, h) * 0.26
	var z1 := z0 + zt
	box(cx - s - 0.12, cy - s - 0.12, (s + 0.12) * 2.0, (s + 0.12) * 2.0, z0, z0 + 0.25, st, false)
	box(cx - s, cy - s, s * 2.0, s * 2.0, z0 + 0.25, z1, st)
	var col: Color = st["col"]
	var band := Palette.with_alpha(col, col.a * 0.55)
	var n := maxi(2, int(zt * 2.0))
	for k in range(1, n):
		var v := float(k) / n
		ci.draw_line(fx(cx - s, cy - s, s * 2, s * 2, z0 + 0.25, z1, 0.0, v), fx(cx - s, cy - s, s * 2, s * 2, z0 + 0.25, z1, 1.0, v), band, 1.0, true)
		ci.draw_line(fy(cx - s, cy - s, s * 2, s * 2, z0 + 0.25, z1, 0.0, v), fy(cx - s, cy - s, s * 2, s * 2, z0 + 0.25, z1, 1.0, v), band, 1.0, true)
	var top := p(cx, cy, z1)
	var tip := p(cx, cy, z1 + 0.9)
	gline(PackedVector2Array([top, tip]), col, lw() * 0.9, bool(st["glow"]))
	var blink := 0.5 + 0.5 * sin(t * 3.3 + x)
	ci.draw_circle(tip, 5.0 * zoom, Palette.with_alpha(col, 0.18 * blink * float(st["a"])))
	ci.draw_circle(tip, 1.8 * zoom + 0.5, Palette.with_alpha(col.lightened(0.5), col.a * (0.4 + 0.6 * blink)))


func _k_ring_segment(x: float, y: float, w: float, h: float, z0: float, zt: float, st: Dictionary) -> void:
	# Outside a ring hub: a low slatted bank.
	var z1 := z0 + maxf(0.3, zt * 0.4)
	box(x + 0.1, y + 0.1, w - 0.2, h - 0.2, z0, z1, st)
	var col: Color = st["col"]
	for k in range(1, 4):
		var v := k / 4.0
		ci.draw_line(fy(x + 0.1, y + 0.1, w - 0.2, h - 0.2, z0, z1, 0.08, v), fy(x + 0.1, y + 0.1, w - 0.2, h - 0.2, z0, z1, 0.92, v), Palette.with_alpha(col, col.a * 0.5), 1.0, true)


func _k_gateway(x: float, y: float, w: float, h: float, z0: float, zt: float, st: Dictionary) -> void:
	var z1 := z0 + zt
	var pw := 0.24
	box(x + 0.1, y + h * 0.5 - pw * 0.5, pw, pw, z0, z1 - 0.25, st)
	box(x + w - 0.1 - pw, y + h * 0.5 - pw * 0.5, pw, pw, z0, z1 - 0.25, st)
	box(x + 0.02, y + h * 0.5 - pw * 0.7, w - 0.04, pw * 1.4, z1 - 0.25, z1, st)
	var col: Color = st["col"]
	var a := p(x + w * 0.5, y + h * 0.5, z1)
	ci.draw_circle(a, 2.0 * zoom + 0.5, Palette.with_alpha(col.lightened(0.4), col.a))


func _k_clock(x: float, y: float, w: float, h: float, z0: float, zt: float, st: Dictionary) -> void:
	# clock tower: plinth, shaft, pitched cap, a face whose hands keep time
	var cx := x + w * 0.5
	var cy := y + h * 0.5
	var s := minf(w, h) * 0.3
	var z1 := z0 + maxf(zt, 1.2)
	box(cx - s - 0.1, cy - s - 0.1, (s + 0.1) * 2.0, (s + 0.1) * 2.0, z0, z0 + 0.2, st, false)
	box(cx - s, cy - s, s * 2.0, s * 2.0, z0 + 0.2, z1, st)
	var apex := p(cx, cy, z1 + 0.6)
	var cap := [p(cx - s, cy + s, z1), p(cx + s, cy + s, z1), p(cx + s, cy - s, z1)]
	face(PackedVector2Array([cap[0], cap[1], apex]), st, 0.6)
	face(PackedVector2Array([cap[1], cap[2], apex]), st, 0.9)
	path(PackedVector2Array([cap[0], apex, cap[2]]), st)
	seg(cap[1], apex, st, lw() * 0.8)
	var col: Color = st["col"]
	var fc := p(cx, cy + s, z1 - 0.45)
	var r := 5.5 * zoom + 1.0
	ci.draw_circle(fc, r, Palette.with_alpha(Palette.INK, 0.9 * float(st["a"])))
	ci.draw_arc(fc, r, 0, TAU, 18, col, 1.2, true)
	var ang := t * 0.8 + x
	ci.draw_line(fc, fc + Vector2(cos(ang), sin(ang)) * r * 0.8, col.lightened(0.4), 1.2, true)
	ci.draw_line(fc, fc + Vector2(cos(ang * 0.08), sin(ang * 0.08)) * r * 0.5, col.lightened(0.4), 1.4, true)


func _k_log(x: float, y: float, w: float, h: float, z0: float, zt: float, st: Dictionary) -> void:
	# log archive: a drawer cabinet with scroll rolls on top
	var ix := x + 0.15
	var iy := y + 0.15
	var iw := w - 0.3
	var ih := h - 0.3
	var z1 := z0 + maxf(zt * 0.8, 0.8)
	box(ix, iy, iw, ih, z0, z1, st)
	var col: Color = st["col"]
	var n := maxi(2, int(zt * 2.0))
	for k in range(1, n):
		var v := float(k) / n
		ci.draw_line(fy(ix, iy, iw, ih, z0, z1, 0.06, v), fy(ix, iy, iw, ih, z0, z1, 0.94, v), Palette.with_alpha(col, col.a * 0.6), 1.0, true)
		ci.draw_line(fx(ix, iy, iw, ih, z0, z1, 0.06, v), fx(ix, iy, iw, ih, z0, z1, 0.94, v), Palette.with_alpha(col, col.a * 0.6), 1.0, true)
	for k in range(n):
		var v := (k + 0.5) / n
		var hd := fy(ix, iy, iw, ih, z0, z1, 0.5, v)
		ci.draw_line(hd - Vector2(3, 0) * zoom, hd + Vector2(3, 0) * zoom, col.lightened(0.3), 1.6, true)
	for k in range(2):
		var u := 0.3 + 0.4 * k
		cylinder(ix + iw * u, iy + ih * 0.5, 0.12, z1, z1 + 0.22, st)


func _k_cert(x: float, y: float, w: float, h: float, z0: float, zt: float, st: Dictionary) -> void:
	# certificate: a pillar carrying a padlock badge
	var cx := x + w * 0.5
	var cy := y + h * 0.5
	var z1 := z0 + maxf(zt * 0.7, 0.8)
	box(cx - 0.2, cy - 0.2, 0.4, 0.4, z0, z1, st)
	var col: Color = st["col"]
	var c := p(cx, cy, z1 + 0.55)
	var s := 7.0 * zoom + 2.0
	ci.draw_arc(c + Vector2(0, -s * 0.3), s * 0.55, PI, TAU, 14, col, maxf(1.5, s * 0.22), true)
	var body := Rect2(c + Vector2(-s * 0.8, -s * 0.3), Vector2(s * 1.6, s * 1.2))
	ci.draw_rect(body, Palette.with_alpha(Palette.INK, 0.9 * float(st["a"])))
	ci.draw_rect(body, Palette.with_alpha(col, float(st["fill"]) * 2.0))
	ci.draw_rect(body, col, false, 1.2)
	ci.draw_circle(body.get_center() + Vector2(0, -s * 0.1), s * 0.16, col.lightened(0.4))
	ci.draw_line(body.get_center(), body.get_center() + Vector2(0, s * 0.35), col.lightened(0.4), 1.4)


func _k_booth(x: float, y: float, w: float, h: float, z0: float, zt: float, st: Dictionary) -> void:
	# referee booth: a striped kiosk with a canopy and a serving window
	var ix := x + 0.15
	var iy := y + 0.15
	var iw := w - 0.3
	var ih := h - 0.3
	var z1 := z0 + maxf(zt, 1.0)
	box(ix, iy, iw, ih, z0, z1, st)
	var a: float = st["a"]
	var n := 6
	for k in range(n):
		if k % 2 == 1:
			continue
		var u0 := float(k) / n
		var u1 := float(k + 1) / n
		fill(PackedVector2Array([fy(ix, iy, iw, ih, z0, z1, u0, 0.05), fy(ix, iy, iw, ih, z0, z1, u1, 0.05), fy(ix, iy, iw, ih, z0, z1, u1, 0.6), fy(ix, iy, iw, ih, z0, z1, u0, 0.6)]), Color(0.95, 0.95, 0.95, 0.55 * a))
		fill(PackedVector2Array([fx(ix, iy, iw, ih, z0, z1, u0, 0.05), fx(ix, iy, iw, ih, z0, z1, u1, 0.05), fx(ix, iy, iw, ih, z0, z1, u1, 0.6), fx(ix, iy, iw, ih, z0, z1, u0, 0.6)]), Color(0.95, 0.95, 0.95, 0.4 * a))
	# window
	var win := PackedVector2Array([fy(ix, iy, iw, ih, z0, z1, 0.25, 0.68), fy(ix, iy, iw, ih, z0, z1, 0.75, 0.68), fy(ix, iy, iw, ih, z0, z1, 0.75, 0.9), fy(ix, iy, iw, ih, z0, z1, 0.25, 0.9)])
	fill(win, Color(1.0, 0.95, 0.8, 0.35 * a))
	# canopy
	box(ix - 0.12, iy - 0.12, iw + 0.24, ih + 0.24, z1, z1 + 0.12, st, false)


func _k_watchtower(x: float, y: float, w: float, h: float, z0: float, zt: float, st: Dictionary) -> void:
	# growth watchtower: a slim mast on a slab with a blinking survey lamp
	var cx := x + w * 0.5
	var cy := y + h * 0.5
	var s := minf(w, h) * 0.2
	var z1 := z0 + maxf(zt, 1.1)
	box(cx - s - 0.1, cy - s - 0.1, (s + 0.1) * 2.0, (s + 0.1) * 2.0, z0, z0 + 0.18, st, false)
	cylinder(cx, cy, s * 0.55, z0 + 0.18, z1, st)
	var col: Color = st["col"]
	var band := Palette.with_alpha(col, col.a * 0.5)
	for k in range(1, 3):
		var v := float(k) / 3.0
		ci.draw_polyline(ellipse(cx, cy, s * 0.55, lerpf(z0 + 0.18, z1, v), -PI * 0.25, PI * 0.75, 12), band, 1.0, true)
	box(cx - s * 0.7, cy - s * 0.7, s * 1.4, s * 1.4, z1, z1 + 0.28, st)
	var tip := p(cx, cy, z1 + 0.62)
	var blink := 0.5 + 0.5 * sin(t * 3.3 + x * 1.7 + y)
	ci.draw_circle(tip, 5.0 * zoom, Palette.with_alpha(col, 0.18 * blink * float(st["a"])))
	ci.draw_circle(tip, 1.8 * zoom + 0.5, Palette.with_alpha(col.lightened(0.5), col.a * (0.4 + 0.6 * blink)))


func _k_signal(x: float, y: float, w: float, h: float, z0: float, zt: float, st: Dictionary) -> void:
	# district signal mast: low base, tall antenna, expanding signal rings
	var cx := x + w * 0.5
	var cy := y + h * 0.5
	var z1 := z0 + maxf(zt * 0.5, 0.5)
	box(cx - 0.3, cy - 0.3, 0.6, 0.6, z0, z1, st, false)
	var col: Color = st["col"]
	var top := z1 + maxf(0.9, zt * 0.6)
	gline(PackedVector2Array([p(cx, cy, z1), p(cx, cy, top)]), col, lw() * 0.9, bool(st["glow"]))
	for k in range(2):
		var zz := lerpf(z1, top, 0.45 + 0.3 * k)
		var bw := 0.22 - 0.06 * k
		ci.draw_line(p(cx - bw, cy, zz), p(cx + bw, cy, zz), col, 1.2, true)
	var tip := p(cx, cy, top)
	var blink := 0.5 + 0.5 * sin(t * 4.0 + y)
	ci.draw_circle(tip, 1.6 * zoom + 0.5, Palette.with_alpha(col.lightened(0.4), col.a * (0.5 + 0.5 * blink)))
	for k in range(2):
		var ph := fposmod(t * 0.5 + float(k) * 0.5, 1.0)
		var al := (1.0 - ph) * 0.5 * float(st["a"])
		ci.draw_polyline(ellipse(cx, cy, 0.25 + ph * 0.5, top, -PI * 0.25, PI * 0.75, 16), Palette.with_alpha(col, col.a * al), 1.0, true)


func _k_beacon(x: float, y: float, w: float, h: float, z0: float, zt: float, st: Dictionary) -> void:
	# learned-test beacon: a stone brazier with a pulsing flame
	var cx := x + w * 0.5
	var cy := y + h * 0.5
	var z1 := z0 + maxf(zt * 0.6, 0.55)
	cylinder(cx, cy, minf(w, h) * 0.32, z0, z1, st)
	var col: Color = st["col"]
	var a: float = float(st["a"])
	var fc := p(cx, cy, z1 + 0.12)
	var pulse := 0.7 + 0.3 * sin(t * 5.0 + x * 2.3)
	ci.draw_circle(fc, 7.0 * zoom * pulse, Palette.with_alpha(col, 0.14 * a))
	ci.draw_circle(fc, 3.6 * zoom * pulse, Palette.with_alpha(col.lightened(0.25), 0.55 * a))
	ci.draw_circle(fc, 1.6 * zoom, Palette.with_alpha(Palette.WHITE, 0.8 * a * pulse))
	for k in range(3):
		var ph := fposmod(t * 0.7 + float(k) / 3.0, 1.0)
		var sp := fc + Vector2(sin(t * 2.0 + k * 2.1) * 3.0 * zoom, -ph * 10.0 * zoom)
		ci.draw_circle(sp, (1.0 - ph) * 1.3 * zoom + 0.3, Palette.with_alpha(col.lightened(0.4), (1.0 - ph) * 0.7 * a))
