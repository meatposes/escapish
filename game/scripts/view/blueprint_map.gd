class_name BlueprintMap
extends Node2D
## The blueprint map: draws the whole snapshot in screen space with its own
## camera (pan/zoom) so lines and text stay crisp at every zoom level.
## Rendering is a pure function of (model, camera, time, hover).

signal building_clicked(building_id: String)
signal agent_clicked(agent_id: String)
signal district_clicked(district_id: String)  # H43 3d: a plate click resolves to an address

const PLATE_Z := 0.5
const RING_Z := 0.45
const DRAW_IN_SEC := 1.3
const RECENT_SEC := 10.0
const ZOOM_MIN := 0.12  # low enough to frame allied cities ~95 cells out
const ZOOM_MAX := 2.6
# H47 item 3: on the CITY side of the zoom scale (the CITY<->DETAIL slider
# at the top) a district draws its rolled-up city blocks; past it - or with
# a block focused - the individual buildings (members) show.
const BLOCK_ZOOM_MAX := 0.8

var model: WorldModel = null
var source := "fixture"
var map_rect := Rect2(0, 0, 1280, 720)
var cam := Vector2.ZERO  # world px at the centre of map_rect
var zoom := 0.7
var _cam_target := Vector2.ZERO
var _zoom_target := 0.7
var _framed := false

var g: Glyphs = null
var rt := 0.0  # real time (timers: banners, bubbles, draw-in)
var anim_speed := 1.0
var labels_mode := "all"  # all | hover | none
var _toasts: Array = []  # [{t, text, col}]
var _mapped: Array = []  # H26 item 5: [{bid, text, col, t}] building-mapped pulses
var _handoffs: Array = []  # [{t, from, to, col}]
var _xp_bursts: Dictionary = {}  # agent id -> {t, text}
var _top: Node2D = null
var _framed_allies := false
var _levelups: Dictionary = {}  # agent id -> {t, level}
var _whistles: Dictionary = {}  # agent id -> t
const SAID_SEC := 8.0
const MAPPED_SEC := 6.0
const BANNER_SEC := 3.6
var _said: Dictionary = {}  # agent id -> {text, t}
var _last_said: Dictionary = {}
var _arrivals: Dictionary = {}  # agent id -> local t of its arrival
var _banners: Array = []
var t := 0.0
var _born_local: Dictionary = {}  # building id -> local time its draw-in starts
var _drawin_end := 0.0  # latest draw-in finish (max born + DRAW_IN_SEC), so _needs_static_now() need not walk every id
var _idle_since := 0.0  # H40 (d5): time the camera/user last did something (web idle frame cap)
var _agent_pos: Dictionary = {}  # agent id -> Vector2 displayed cell pos
var _ghost_city: Array = []  # [Rect2 cell footprint, height]
var _building_hits: Array = []  # [{poly, id, kind:"building"}] hit polys - STATIC layer (H22b)
var _agent_hits: Array = []  # [{poly, id, kind:"agent"|"agent_far"}] hit polys - ANIMATED layer (H22b)
var _district_hits: Array = []  # [{poly, id}] hit polys - STATIC layer
var _block_hits: Array = []  # H47 item 3: [{poly, id, kind:"block"}] block hit polys - STATIC layer
var _block_index: Dictionary = {}  # H47 item 3: block id -> {blk, threats, worst} (rebuilt with the static layer)
var _focus_block := ""  # H47 item 3: block id whose floors list is open
var _floor_rows: Array = []  # H47 item 3: [{rect, bid}] floors-panel click rows (HUD layer)
var _link_offsets := {}  # H47 item 4: link id -> sideways offset (links sharing a trunk run side by side)
var _hover_id := ""
var _hover_kind := ""
var _mouse := Vector2.ZERO
var _dragging := false
var _drag_moved := 0.0
# H41 item 5: top-centre zoom scale + "?" help card (fixed HUD layer).
var _ruler_track := Rect2()
var _ruler_rect := Rect2()
var _help_rect := Rect2()
var _help_open := false
var _legend_folded := false  # H42 item 5: legend folded to its title line
var _legend_fold_loaded := false  # lazy-read from settings.cfg on first draw
var _legend_rect := Rect2()  # H42 item 5: clickable title strip (fixed HUD layer)
var _ruler_drag := false
var _hud_zoom := -1.0
var _labels: Array = []
var _threat_tags: Array = []
var _blabels: Array = []  # small building labels, placed after district labels
var _district_boxes: Array = []  # screen bounds of each district (label avoidance)
var _overlay_boxes: Array = []  # H41 item 3: ally banner rects - hard obstacles for building labels + threat tags
var _placed: Array = []
# H22 render perf: F3-toggled debug overlay (off by default) + benchmark hooks.
var _debug := false
var _dbg_draw_ms := 0.0
var _dbg_top_ms := 0.0
# H41 item 1: F3 overlay stats - frame ring (2s window) + per-second rate marks.
var world_stats: Dictionary = {}  # pushed by blueprint_main from WorldClient
var render_scale := 1.0  # effective render scale reported by blueprint_main
var _frame_ring: Array = []  # [t_ms, frame_ms], pruned to a 2s window
var _ft_prev_us := 0
var _static_marks: Array = []  # t_ms of static re-renders, 1s window
var _static_last := -1
var _world_marks: Array = []  # t_ms of world updates, 1s window
var _world_last_count := -1
var bench := false  # when true, _draw_static()/_draw_top() time each section into _bench*
var _bench: Dictionary = {}
var _bench_top: Dictionary = {}
var _b0 := 0
var top_redraws := 0  # H38 acceptance: animated-layer (_draw_top) redraw counter
# H38 render split: the static layer (grid, districts, links, labels, HUD) used
# to draw on THIS node's canvas and re-submit thousands of draw commands to
# WebGL every frame on the browser build (~40k draw calls steady state,
# measured by Claude). It now renders into _sv (a SubViewport) armed
# UPDATE_ONCE only while _needs_static_now() is true; the engine resets the
# mode to DISABLED after each render (servers/rendering/renderer_viewport.cpp).
# The main canvas blits _sv's texture through _sv_blit (one quad) instead.
var _sv: SubViewport = null
var _sv_layer: Control = null
var _sv_blit: TextureRect = null
var _sv_size := Vector2.ZERO
# H38 fix: frames the static viewport keeps rendering after its last change
const SV_HOLD_FRAMES := 4
var _sv_hold := 0
# Pan/zoom without re-rendering: the static image covers the view plus a margin
# and is moved/scaled with the camera; it re-renders sharp once the camera
# settles, or when the camera leaves the margin. Background and HUD are fixed
# layers outside the image so they don't slide with it.
const SV_MARGIN_FRAC := 0.4
var _sv_margin := Vector2.ZERO
var _sv_cam := Vector2.ZERO  # camera the static image was rendered with
var _sv_zoom := 1.0
var _sv_rendered := false
var _zoom_input_t := -100.0  # rt of the last zoom input (wheel / pinch / keys)
const ZOOM_QUIET := 0.4      # re-render this long after zooming stops
var _cull_rect := Rect2()
var _bg_layer: Control = null
var _hud_layer: Control = null
var _fx: CanvasItem = null  # target of _draw_background/_draw_hud
# H22b render split: _last_static gates the static layer; per-frame animated
# fragments queue their (time-independent) geometry into these and are redrawn
# on the _top child every frame (see _needs_static_now).
var _plate_anims: Array = []
var _ring_anims: Array = []
var _mark_anims: Array = []
var _unknown_anims: Array = []
var _link_anims: Array = []
var _threat_link_anims: Array = []
var _threat_tag_placed: Array = []
var _last_static: Dictionary = {}  # empty = force the first static draw
var bench_static := 0  # H22b bench: count of real static-layer redraws


func _ready() -> void:
	g = Glyphs.new(self)
	_top = Node2D.new()
	_top.name = "Characters"
	_top.texture_filter = CanvasItem.TEXTURE_FILTER_NEAREST
	_top.draw.connect(_draw_top)
	add_child(_top)
	_build_static_layer()


# H38: build the static-layer SubViewport + blit. Guarded: _ready can run
# twice in script-mode SceneTree tests (forced + engine-deferred).
func _build_static_layer() -> void:
	if _sv != null:
		return
	_sv = SubViewport.new()
	_sv.name = "StaticLayer"
	_sv.transparent_bg = true
	_sv.gui_disable_input = true
	_sv.render_target_update_mode = SubViewport.UPDATE_DISABLED
	_sv_layer = Control.new()
	_sv_layer.name = "StaticDraw"
	_sv_layer.draw.connect(_draw_static)
	_sv.add_child(_sv_layer)
	add_child(_sv)
	_sv_blit = TextureRect.new()
	_sv_blit.name = "StaticBlit"
	_sv_blit.texture = _sv.get_texture()
	_sv_blit.texture_filter = CanvasItem.TEXTURE_FILTER_NEAREST
	# STOP would swallow every click before the map's _unhandled_input sees it.
	_sv_blit.mouse_filter = Control.MOUSE_FILTER_IGNORE
	# tree order: background, blit, HUD, then _top so characters stay on top
	add_child(_sv_blit)
	move_child(_sv_blit, _top.get_index())
	_bg_layer = Control.new()
	_bg_layer.name = "Background"
	_bg_layer.mouse_filter = Control.MOUSE_FILTER_IGNORE
	_bg_layer.draw.connect(func() -> void:
		_fx = _bg_layer
		_draw_background())
	add_child(_bg_layer)
	move_child(_bg_layer, _sv_blit.get_index())
	_hud_layer = Control.new()
	_hud_layer.name = "Hud"
	_hud_layer.mouse_filter = Control.MOUSE_FILTER_IGNORE
	_hud_layer.draw.connect(func() -> void:
		if model == null:
			return
		_fx = _hud_layer
		g.ci = _hud_layer
		g.zoom = zoom
		g.origin = world_to_screen(Vector2.ZERO)
		_draw_hud())
	add_child(_hud_layer)
	move_child(_hud_layer, _top.get_index())
	_sync_static_sizes()


# H38: keep the static viewport + blit at the viewport's visible size (the
# same rect the static layer always drew into). A change re-arms the gate via
# the "vp" key in _static_state().
func _sync_static_sizes() -> void:
	if _sv == null:
		return
	var vp := get_viewport()
	if vp == null or not is_inside_tree():
		return
	var vsz := vp.get_visible_rect().size
	if vsz == _sv_size:
		return
	_sv_size = vsz
	_sv_margin = (vsz * SV_MARGIN_FRAC).floor()
	var full := vsz + _sv_margin * 2.0
	_sv.size = full
	_sv.canvas_transform = Transform2D(0.0, _sv_margin)  # draw screen coords at +margin
	_sv_layer.size = full
	_sv_blit.size = full
	_bg_layer.size = vsz
	_hud_layer.size = vsz
	_bg_layer.queue_redraw()
	_hud_layer.queue_redraw()


func set_map_rect(r: Rect2) -> void:
	map_rect = r
	if model != null and not _framed:
		frame_all(true)


func set_model(m: WorldModel, d: Dictionary) -> void:
	var first := model == null
	model = m
	if m == null:
		return
	var now := m.now()
	var idx := 0
	for dv in m.district_list():
		var dist: Dictionary = dv
		var bl: Array = WorldModel._arr(dist, "buildings")
		for bv in bl:
			var b: Dictionary = bv
			var id := str(b.get("id", ""))
			if _born_local.has(id):
				continue
			var age := now - float(b.get("born", 0.0))
			if not first:
				# arrived via events: draw in now. Not in the browser: the draw-in
				# lives in the cached static image, so it re-rendered the whole map
				# every frame while buildings kept arriving (~450k WebGL calls per
				# frame with a busy crew). The one-time boot reveal below stays.
				if not Glyphs.web:
					_note_born(id, rt)
			elif age >= 0.0 and age < RECENT_SEC:
				_note_born(id, rt - age + 0.3)
			else:
				# boot reveal: staggered by distance from the kernel hub
				var c := Vector2(float(b.get("x", 0)), float(b.get("y", 0)))
				_note_born(id, rt + 0.15 + minf(c.length() * 0.045, 1.2) + (idx % 5) * 0.02)
			idx += 1
	for id in (d.get("new_buildings", []) as Array):
		if not first and not Glyphs.web:  # no live draw-in in the browser (see above)
			_note_born(id, rt)
	for av in m.agent_list():
		var a: Dictionary = av
		var id := str(a.get("id", ""))
		if not _agent_pos.has(id):
			_agent_pos[id] = Vector2(float(a.get("x", 0)), float(a.get("y", 0)))
	for av in m.agent_list():
		var a: Dictionary = av
		var id := str(a.get("id", ""))
		var sv: Variant = a.get("said", null)
		var said := (sv as String).strip_edges() if typeof(sv) == TYPE_STRING else ""
		if said != "" and said != str(_last_said.get(id, "")) and not first:
			_said[id] = {"text": said, "t": rt}
		_last_said[id] = said
	if not first:
		for id in (d.get("new_agents", []) as Array):
			celebrate(str(id))
	_build_ghost_city()
	if first:
		frame_all(true)
	_mark_static_changed()  # H22b: a model change can alter static geometry


# ------------------------------------------------------------------ camera

## Frame the home city, or (include_allies) every city incl. allied ones.
func frame_all(instant: bool = false, include_allies: bool = false) -> void:
	if model == null:
		return
	_framed_allies = include_allies
	var first := true
	var b := Rect2()
	for dv in model.district_list():
		if not include_allies and WorldModel.is_ally_district(dv as Dictionary):
			continue
		var r := Iso.rect_bounds(WorldModel.rect_of(dv as Dictionary), 0.0, 3.0)
		b = r if first else b.merge(r)
		first = false
	if first:
		return
	_frame_world(b.grow_individual(30, 40, 30, 40), instant)
	_framed = true


func _has_allies() -> bool:
	for dv in model.district_list():
		if WorldModel.is_ally_district(dv as Dictionary):
			return true
	return false


## Fly the camera to an ally's city (its kernel ring if any).
func focus_ally(peer_id: String) -> void:
	if model == null:
		return
	var best := ""
	for dv in model.district_list():
		var d: Dictionary = dv
		if WorldModel.district_ally(d) == peer_id:
			if best == "" or str(d.get("shape", "")) == "ring":
				best = str(d.get("id", ""))
	if best != "":
		focus_district(best)


func focus_district(id: String) -> void:
	if model == null or not model.districts.has(id):
		return
	var r := Iso.rect_bounds(WorldModel.rect_of(model.districts[id]), 0.0, 3.0)
	_frame_world(r.grow(40), false)


func _frame_world(b: Rect2, instant: bool) -> void:
	var avail := map_rect.grow_individual(-30, -64, -30, -56)
	var z := minf(avail.size.x / maxf(b.size.x, 1.0), avail.size.y / maxf(b.size.y, 1.0))
	_zoom_target = clampf(z, ZOOM_MIN, ZOOM_MAX)
	# offset so the framed box centres in `avail`, not the whole map rect
	var off := (avail.get_center() - map_rect.get_center()) / _zoom_target
	_cam_target = b.get_center() - off
	if instant:
		zoom = _zoom_target
		cam = _cam_target


func world_to_screen(w: Vector2) -> Vector2:
	return map_rect.get_center() + (w - cam) * zoom


## H41 item 5: pure - log-spaced mapping between a zoom value and its place
## u (0..1) on the top-centre zoom scale (ZOOM_MIN .. ZOOM_MAX).
static func zoom_to_u(z: float) -> float:
	return clampf(log(maxf(z, 1e-6) / ZOOM_MIN) / log(ZOOM_MAX / ZOOM_MIN), 0.0, 1.0)


## H41 item 5: pure - the inverse of zoom_to_u.
static func u_to_zoom(u: float) -> float:
	return ZOOM_MIN * exp(clampf(u, 0.0, 1.0) * log(ZOOM_MAX / ZOOM_MIN))


## H41 item 5: map a pointer x on the zoom scale to a zoom target.
func _ruler_set_zoom(x: float) -> void:
	_zoom_input_t = rt  # defer the sharp re-render until the drag stops
	var u := clampf((x - _ruler_track.position.x) / maxf(_ruler_track.size.x, 1.0), 0.0, 1.0)
	_zoom_target = u_to_zoom(u)


func screen_to_world(s: Vector2) -> Vector2:
	return cam + (s - map_rect.get_center()) / zoom


# ------------------------------------------------------------------ loop

## H40 (d5): browser-only frame cap. 60 fps while the camera is gliding, the
## user is dragging, or buildings are still drawing in; ~20 fps when idle.
## Any map input wakes it (_unhandled_input). Native never enters this path.
func _idle_check() -> void:
	if not OS.has_feature("web"):
		return
	var moving := _dragging or (anim_speed > 0.0 and rt < _drawin_end) \
			or absf(cam.x - _cam_target.x) > 0.5 or absf(cam.y - _cam_target.y) > 0.5 \
			or absf(zoom - _zoom_target) > 0.001
	if moving:
		_idle_since = rt
	var want := 20.0 if rt - _idle_since > 2.0 else 60.0
	if Engine.max_fps != want:
		Engine.max_fps = want


func _process(delta: float) -> void:
	rt += delta
	_idle_check()  # H40 (d5): web idle frame cap
	# H41 item 1: F3 stats - frame times (2s window) and per-second rates.
	var _ft_now_ms := Time.get_ticks_msec()
	var _ft_now_us := Time.get_ticks_usec()
	if _ft_prev_us > 0:
		_frame_ring.append([_ft_now_ms, float(_ft_now_us - _ft_prev_us) / 1000.0])
	_ft_prev_us = _ft_now_us
	while not _frame_ring.is_empty() and _ft_now_ms - int((_frame_ring[0] as Array)[0]) > 2000:
		_frame_ring.pop_front()
	if bench_static != _static_last:
		_static_marks.append(_ft_now_ms)
		_static_last = bench_static
	while not _static_marks.is_empty() and _ft_now_ms - int(_static_marks[0]) > 1000:
		_static_marks.pop_front()
	var _ws_count := int(world_stats.get("count", 0))
	if _world_last_count >= 0 and _ws_count > _world_last_count:
		_world_marks.append(_ft_now_ms)
	_world_last_count = _ws_count
	while not _world_marks.is_empty() and _ft_now_ms - int(_world_marks[0]) > 1000:
		_world_marks.pop_front()
	t += delta * anim_speed  # cosmetic animation clock (DISPLAY: intensity / reduce motion)
	var k := 1.0 - exp(-delta * 7.0)
	if anim_speed <= 0.0:
		k = 1.0  # reduce motion: no camera glides
	cam = cam.lerp(_cam_target, k)
	zoom = lerpf(zoom, _zoom_target, k)
	# H41 item 5: the zoom-scale marker rides the live zoom - repaint the
	# fixed HUD layer only while the zoom actually moves.
	if _hud_layer != null and absf(zoom - _hud_zoom) > 0.0004:
		_hud_zoom = zoom
		_hud_layer.queue_redraw()
	if model != null:
		var ka := 1.0 - exp(-delta * 3.0)
		for av in model.agent_list():
			var a: Dictionary = av
			var id := str(a.get("id", ""))
			var tgt := Vector2(float(a.get("x", 0)), float(a.get("y", 0)))
			var spd: float = float(Sprites.trait_of(str(a.get("persona", "")), "speed", 1.0))
			_agent_pos[id] = (_agent_pos.get(id, tgt) as Vector2).lerp(tgt, 1.0 - pow(1.0 - ka, spd))
	_sync_static_sizes()  # H38: static viewport follows the window size
	_top.queue_redraw()  # H22b: animated layer redraws every frame
	if _sv == null:
		pass  # H38: _ready not run yet (script-mode tests force it); gate re-checks next frame
	elif _needs_static_now():
		# H38 fix: a change must RE-RECORD the layer (queue_redraw) AND render
		# the viewport. Only arming the viewport re-rendered the stale first
		# recording ("ACQUIRING WORLD..." from before the model arrived) - the
		# map was blank in real browsers (2026-12-07). Keep rendering
		# for a couple of frames after the last change, then stop.
		_sv_layer.queue_redraw()
		_hud_layer.queue_redraw()
		_sv.render_target_update_mode = SubViewport.UPDATE_ALWAYS
		_sv_hold = SV_HOLD_FRAMES
		_sv_cam = cam  # the image re-records this frame with the current camera
		_sv_zoom = zoom
		_sv_rendered = true
	elif _sv_hold > 0:
		_sv_hold -= 1
		if _sv_hold == 0:
			# nothing changed - steady state is one blit quad, no viewport render
			_sv.render_target_update_mode = SubViewport.UPDATE_DISABLED
	if _sv != null:
		var xf := _image_xf()
		_sv_blit.scale = Vector2(xf.z, xf.z)
		_sv_blit.position = Vector2(xf.x, xf.y) - _sv_margin * xf.z


func appear_of(id: String) -> float:
	if anim_speed <= 0.0 or not _born_local.has(id):
		return 1.0
	return clampf((rt - float(_born_local[id])) / DRAW_IN_SEC, 0.0, 1.0)


## H40: record a draw-in start AND the running latest finish time, so the
## per-frame "is anything still drawing in?" check is one compare instead of
## a walk over every building id (482 on a large test world).
func _note_born(id: String, when: float) -> void:
	_born_local[id] = when
	_drawin_end = maxf(_drawin_end, when + DRAW_IN_SEC)


# ================================================================ H22b render split
# The map is a GATED static layer (rendered into the _sv SubViewport by
# _draw_static, blitted through _sv_blit) plus a per-frame ANIMATED layer (the
# _top child's _draw_top). The static viewport is armed UPDATE_ONCE only while
# its _static_state() changes; animated fragments keep moving on _top every
# frame. See the _sv vars at the top of this file.

## Pure: does the static layer need a redraw? (unit-tested, no node access)
static func needs_static_redraw(last: Dictionary, cur: Dictionary) -> bool:
	if last.is_empty():
		return true
	if cur.get("seq", -1) != last.get("seq", -1):
		return true
	var lc: Vector2 = last.get("cam", Vector2.ZERO)
	var cc: Vector2 = cur.get("cam", Vector2.ZERO)
	if (cc - lc).length() > 1.0:
		return true
	var lz := maxf(float(last.get("zoom", 1.0)), 0.0001)
	var cz := float(cur.get("zoom", 1.0))
	if absf(cz - lz) / lz > 0.001:
		return true
	if last.get("vp", Vector2.ZERO) != cur.get("vp", Vector2.ZERO):
		return true
	if last.get("prefs", []) != cur.get("prefs", []):
		return true
	return false


## Snapshot of everything the static layer depends on.
func _static_state() -> Dictionary:
	var vp := Vector2.ZERO
	if is_inside_tree():
		vp = get_viewport().get_visible_rect().size
	return {
		# the map content version, not seq: most world updates only move agents
		# or change counters, which the cached static image does not draw
		"seq": (int(model.get_instance_id()) * 1000003 + model.map_rev) if model != null else -1,
		"vp": vp,
		"prefs": [labels_mode, anim_speed, _focus_block],
	}


## Per-frame decision: redraw the static layer now? True while the camera is
## gliding toward its target or a building is drawing in (per-frame), otherwise
## only when needs_static_redraw() says the state changed.
func _needs_static_now() -> bool:
	if _mark_static_changed() or not _sv_rendered:
		return true
	if anim_speed > 0.0 and rt < _drawin_end:  # H40: was a per-frame walk over _born_local
		return true
	# camera: move/scale the existing image; re-render only past the margin or once settled
	var xf := _image_xf()
	var off := Vector2(xf.x, xf.y)
	# While zooming, keep scaling the existing image; re-render once zooming has
	# stopped for ZOOM_QUIET, or mid-zoom only when the image gets too blurry or
	# too small (2026-12-08).
	var zooming := rt - _zoom_input_t < ZOOM_QUIET or absf(zoom - _zoom_target) >= 0.0005
	if xf.z < 0.5 or xf.z > 2.0:
		return true
	if not zooming and (xf.z < 0.75 or xf.z > 1.33):
		return true
	if absf(off.x) > _sv_margin.x * 0.75 or absf(off.y) > _sv_margin.y * 0.75:
		return not zooming or absf(off.x) > _sv_margin.x * 1.5 or absf(off.y) > _sv_margin.y * 1.5
	var settled := not _dragging and not zooming and cam.distance_to(_cam_target) < 0.05
	return settled and (cam.distance_to(_sv_cam) > 0.05 or absf(zoom - _sv_zoom) > 0.0005)


## Where the cached static image sits on screen for the current camera:
## x, y = screen offset of the image's view origin, z = scale. Identity when the
## camera is where the image was rendered.
func _image_xf() -> Vector3:
	if _sv_zoom <= 0.0:
		return Vector3(0, 0, 1)
	var s := zoom / _sv_zoom
	var c := map_rect.get_center()
	var p := c * (1.0 - s) + (_sv_cam - cam) * zoom
	return Vector3(p.x, p.y, s)


## needs_static_redraw() with bookkeeping; returns true iff we must redraw.
func _mark_static_changed() -> bool:
	var changed := needs_static_redraw(_last_static, _static_state())
	if changed:
		_last_static = _static_state()
	return changed


# ------------------------------------------------------------------ draw

func _draw_static() -> void:
	bench_static += 1  # H22b: a real static-layer redraw
	var _t0 := Time.get_ticks_usec()
	g.ci = _sv_layer
	g.t = 0.0  # H22b: static layer frozen (building micro-anim reads g.t)
	g.zoom = zoom
	g.origin = world_to_screen(Vector2.ZERO)
	_building_hits.clear()
	_agent_hits.clear()
	_district_hits.clear()
	_block_hits.clear()
	_block_index.clear()
	_labels.clear()
	_blabels.clear()
	_threat_tags.clear()
	_district_boxes.clear()
	_overlay_boxes.clear()
	_plate_anims.clear()
	_ring_anims.clear()
	_mark_anims.clear()
	_mapped.clear()
	_unknown_anims.clear()
	_link_anims.clear()
	_threat_link_anims.clear()
	_threat_tag_placed.clear()
	if bench:
		_bench = {}
		_b0 = Time.get_ticks_usec()
	_cull_rect = map_rect.grow_individual(_sv_margin.x, _sv_margin.y, _sv_margin.x, _sv_margin.y)
	if model == null:
		g.text(map_rect.get_center() - Vector2(90, 0), "ACQUIRING WORLD...", 16, Palette.TEXT_DIM)
		_dbg_draw_ms = float(Time.get_ticks_usec() - _t0) / 1000.0
		return
	_draw_ghost_city()
	if bench:
		_bench["ghost_city"] = Time.get_ticks_usec() - _b0
		_b0 = Time.get_ticks_usec()
	# H47 item 4: links that share a trunk (they leave the same station)
	# run side by side with a small offset, like a subway map.
	_link_offsets.clear()
	var trunks := {}
	for lv in model.link_list():
		var l: Dictionary = lv
		if str(l.get("kind", "")) == "threat":
			continue
		var pts := _link_pts(l)
		if pts.size() < 2:
			continue
		var q0: Vector2 = pts[0]
		var key := "%d:%d" % [int(round(q0.x * 4.0)), int(round(q0.y * 4.0))]
		var grp: Array = trunks.get(key, [])
		grp.append(l)
		trunks[key] = grp
	for key in trunks:
		_link_offsets.merge(trunk_lanes(trunks[key]))
	for lv in model.link_list():
		var l: Dictionary = lv
		if str(l.get("kind", "")) != "threat":
			_draw_link(l)
	if bench:
		_bench["links"] = Time.get_ticks_usec() - _b0
		_b0 = Time.get_ticks_usec()
	var ds := model.district_list().duplicate()
	ds.sort_custom(func(a: Dictionary, b: Dictionary) -> bool:
		var ra := WorldModel.rect_of(a)
		var rb := WorldModel.rect_of(b)
		return ra.end.x + ra.end.y < rb.end.x + rb.end.y)
	for dv in ds:
		_draw_district(dv as Dictionary)
	if bench:
		_bench["districts"] = Time.get_ticks_usec() - _b0
		_b0 = Time.get_ticks_usec()
	for lv in model.link_list():
		var l: Dictionary = lv
		if str(l.get("kind", "")) == "threat":
			_draw_threat_link(l)
	if bench:
		_bench["threat_links"] = Time.get_ticks_usec() - _b0
		_b0 = Time.get_ticks_usec()
	_draw_labels()
	if bench:
		_bench["labels"] = Time.get_ticks_usec() - _b0
		_b0 = Time.get_ticks_usec()
	_dbg_draw_ms = float(Time.get_ticks_usec() - _t0) / 1000.0


func _draw_background() -> void:
	var r := Rect2(Vector2.ZERO, get_viewport_rect().size)
	_fx.draw_polygon(PackedVector2Array([r.position, Vector2(r.end.x, 0), r.end, Vector2(0, r.end.y)]),
		PackedColorArray([Palette.BG_TOP, Palette.BG_TOP, Palette.BG_BOTTOM, Palette.BG_BOTTOM]))
	# soft light pool behind the city
	var c := map_rect.get_center()
	for i in range(6):
		_fx.draw_circle(c, map_rect.size.x * (0.55 - i * 0.07), Palette.with_alpha(Palette.CYAN, 0.012))
	var step := 26.0
	var ox := fposmod(-cam.x * zoom * 0.0, step)
	var x := ox
	var n := 0
	while x < r.end.x:
		_fx.draw_line(Vector2(x, 0), Vector2(x, r.end.y), Palette.GRID_MAJOR if n % 5 == 0 else Palette.GRID, 1.0)
		x += step
		n += 1
	var y := 0.0
	n = 0
	while y < r.end.y:
		_fx.draw_line(Vector2(0, y), Vector2(r.end.x, y), Palette.GRID_MAJOR if n % 5 == 0 else Palette.GRID, 1.0)
		y += step
		n += 1


func _build_ghost_city() -> void:
	_ghost_city.clear()
	if model == null:
		return
	var rects: Array = []
	for dv in model.district_list():
		rects.append(WorldModel.rect_of(dv as Dictionary).grow(1.5))
	var b := model.world_cells_bounds().grow(14.0)
	var gx := int(floor(b.position.x / 3.0)) * 3
	while gx < b.end.x:
		var gy := int(floor(b.position.y / 3.0)) * 3
		while gy < b.end.y:
			var rng := RandomNumberGenerator.new()
			rng.seed = hash(Vector2i(gx, gy)) + 7
			if rng.randf() < 0.32:
				var w := float(rng.randi_range(1, 2))
				var h := float(rng.randi_range(1, 2))
				var fp := Rect2(gx + rng.randf_range(0.0, 0.8), gy + rng.randf_range(0.0, 0.8), w, h)
				var clear := true
				for rv in rects:
					if (rv as Rect2).intersects(fp):
						clear = false
						break
				if clear:
					_ghost_city.append([fp, rng.randf_range(0.4, 3.2)])
			gy += 3
		gx += 3


func _draw_ghost_city() -> void:
	var col := Palette.GHOST_CITY
	var b := model.world_cells_bounds().grow(14.0)
	# ghost street grid
	var road := Palette.with_alpha(col, 0.05)
	var xx := floorf(b.position.x / 6.0) * 6.0
	while xx < b.end.x:
		_sv_layer.draw_line(g.p(xx, b.position.y), g.p(xx, b.end.y), road, 1.0)
		xx += 6.0
	var yy := floorf(b.position.y / 6.0) * 6.0
	while yy < b.end.y:
		_sv_layer.draw_line(g.p(b.position.x, yy), g.p(b.end.x, yy), road, 1.0)
		yy += 6.0
	for e in _ghost_city:
		var fp: Rect2 = e[0]
		var hz: float = e[1]
		var x := fp.position.x
		var y := fp.position.y
		var w := fp.size.x
		var h := fp.size.y
		var c := PackedVector2Array([
			g.p(x, y, hz), g.p(x + w, y, hz), g.p(x + w, y + h, hz), g.p(x, y + h, hz),
			g.p(x + w, y, 0), g.p(x + w, y + h, 0), g.p(x, y + h, 0),
		])
		var vis := Rect2(c[0], Vector2.ZERO)
		for q in c:
			vis = vis.expand(q)
		if not vis.intersects(_cull_rect):
			continue
		_sv_layer.draw_polyline(PackedVector2Array([c[0], c[1], c[4], c[5], c[6], c[3], c[0]]), col, 1.0, true)
		_sv_layer.draw_line(c[2], c[1], col, 1.0, true)
		_sv_layer.draw_line(c[2], c[3], col, 1.0, true)
		_sv_layer.draw_line(c[2], c[5], col, 1.0, true)


# ------------------------------------------------------------------ districts

func _district_top_z(d: Dictionary) -> float:
	return RING_Z if str(d.get("shape", "plate")) == "ring" else PLATE_Z


func _draw_district(d: Dictionary) -> void:
	var r := WorldModel.rect_of(d)
	var state := str(d.get("state", "mapped"))
	var id := str(d.get("id", ""))
	var ring := str(d.get("shape", "plate")) == "ring"
	# H41 item 2: an offline ally's city must not look alive - suppress its
	# scanner/sweep anims (the label carries the OFFLINE tag instead).
	var ally_off := false
	if WorldModel.is_ally_district(d) and model != null:
		ally_off = model.ally_offline(WorldModel.district_ally(d))
	# H47 item 3: on the CITY side of the slider a district draws its
	# rolled-up blocks instead of hundreds of individual buildings; at DETAIL
	# zoom - or with a block focused - the members show.
	var blocks: Array = WorldModel._arr(d, "blocks")
	var city := (not ring) and (not blocks.is_empty()) and zoom <= BLOCK_ZOOM_MAX and not ally_off
	var pr := r
	var members := {}
	if city:
		if _focus_block == "":
			pr = blocks_bounds(blocks).grow(0.8)  # H47 item 2: the plate shrinks to fit the blocks
		else:
			for bv in blocks:
				var blk: Dictionary = bv
				if str(blk.get("id", "")) == _focus_block:
					for mv in WorldModel._arr(blk, "members"):
						members[str(mv)] = true
					pr = r  # the focused block's members stand on the original plate
	if ring:
		_draw_ring(d, r, state, ally_off)
	else:
		_draw_plate(pr, state, id, ally_off)
	var top := _district_top_z(d)
	var bl: Array = WorldModel._arr(d, "buildings").duplicate()
	bl.sort_custom(func(a: Dictionary, b: Dictionary) -> bool:
		return Iso.depth(float(a.get("x", 0)), float(a.get("y", 0)), float(a.get("w", 1)), float(a.get("h", 1))) < Iso.depth(float(b.get("x", 0)), float(b.get("y", 0)), float(b.get("w", 1)), float(b.get("h", 1))))
	if not city:
		_draw_fs_tree(bl, top, ally_off)
	if city and _focus_block == "":
		for bv in blocks:
			_draw_block(d, bv as Dictionary, top)
	else:
		for bv in bl:
			var b: Dictionary = bv
			if ring and _ring_handles(b, r):
				continue
			var bid := str(b.get("id", ""))
			if city and not members.has(bid):
				continue  # focused block: only its floors (members) show
			var hull := g.building(b, top, appear_of(bid), ally_off)
			_building_hits.append({"poly": hull, "id": bid, "kind": "building"})
			_draw_building_marks(b, top)
	if not city:
		for uv in WorldModel._arr(d, "unknowns"):
			var u: Dictionary = uv
			_draw_unknown(float(u.get("x", 0)), float(u.get("y", 0)), top)
	if WorldModel.is_ally_district(d):
		_draw_ally_overlay(d, r, ring)
	_queue_district_label(d, r, ring)


## H47 item 3: draw one city block - a group of buildings rolled up by the
## server. Art family from the district root (item 2), height grows with
## floors, threat/warn/secure marks roll up (worst wins + count badge).
func _draw_block(d: Dictionary, blk: Dictionary, top: float) -> void:
	var bid := str(blk.get("id", ""))
	var tier := str(blk.get("tier", "hut"))
	var family := art_family(str(d.get("kind", "")), tier)
	var mv0: Array = WorldModel._arr(blk, "members")
	var ap := appear_of(str(mv0[0])) if not mv0.is_empty() else 1.0
	# roll the marks up: worst member state wins, chest ids feed the badge
	var worst := "built"
	var threats := 0
	var chest_ids: Array = []
	for mv in mv0:
		var b: Dictionary = model.buildings.get(str(mv), {}) if model != null else {}
		var st := str(b.get("state", "built"))
		if st == "threat":
			worst = "threat"
			threats += 1
		elif worst != "threat" and st == "warn":
			worst = "warn"
		elif worst == "built" and st == "secure":
			worst = "secure"
		for cid in WorldModel._arr(b, "chests"):
			chest_ids.append(cid)
	_block_index[bid] = {"blk": blk, "threats": threats, "worst": worst}
	# The TIER is the silhouette - a shack, a house, an office block, a
	# skyscraper - so growth reads at a glance; the district only tints it.
	var x := float(blk.get("x", 0))
	var y := float(blk.get("y", 0))
	var floors := int(blk.get("floors", 1))
	var fw := block_footprint(tier)
	var pad := (1.0 - fw) * 0.5
	var x0 := x + pad
	var y0 := y + pad
	var grow := ease(clampf(ap, 0.0, 1.0), 0.4)
	var hgt := tier_height(tier, floors) * grow
	var tint: Color = Glyphs.style(worst, clampf(ap * 1.4, 0.0, 1.0), false)["col"]
	if worst == "threat":
		tint = Palette.RED
	elif worst == "warn":
		tint = Palette.AMBER
	else:
		match family:
			"highrise":
				tint = Palette.CYAN_BRIGHT
			"apartment":
				tint = Palette.AMBER
			"house", "mansion":
				tint = Palette.GREEN
			"office":
				tint = Palette.TEAL
	var fst := {"col": Palette.with_alpha(tint, tint.a * clampf(ap * 1.4, 0.0, 1.0)), "fill": 0.12,
				"dash": false, "glow": true, "a": ap, "state": worst}
	var thin := Palette.with_alpha(tint, 0.38)
	var roof_top := top + hgt
	match tier:
		"hut", "house":
			# walls + a pitched roof; a house also gets a door
			g.box(x0, y0, fw, fw, top, top + hgt, fst)
			var rise := (0.16 if tier == "hut" else 0.26) * grow
			var apex_a := g.p(x0 + fw * 0.5, y0, top + hgt + rise)
			var apex_b := g.p(x0 + fw * 0.5, y0 + fw, top + hgt + rise)
			var rc := Palette.with_alpha(tint.darkened(0.3), 0.92)
			g.fill(PackedVector2Array([g.p(x0 + fw, y0, top + hgt), g.p(x0 + fw, y0 + fw, top + hgt), apex_b, apex_a]), rc)
			_sv_layer.draw_line(apex_a, apex_b, Palette.with_alpha(tint, 0.9), 1.0)
			_sv_layer.draw_line(apex_b, g.p(x0 + fw, y0 + fw, top + hgt), Palette.with_alpha(tint, 0.7), 1.0)
			_sv_layer.draw_line(apex_b, g.p(x0, y0 + fw, top + hgt), Palette.with_alpha(tint, 0.7), 1.0)
			if tier == "house":
				_sv_layer.draw_line(g.fy(x0, y0, fw, fw, top, top + hgt, 0.45, 0.0), g.fy(x0, y0, fw, fw, top, top + hgt, 0.45, 0.6), thin, 1.0)
				_sv_layer.draw_line(g.fy(x0, y0, fw, fw, top, top + hgt, 0.45, 0.6), g.fy(x0, y0, fw, fw, top, top + hgt, 0.6, 0.6), thin, 1.0)
				_sv_layer.draw_line(g.fy(x0, y0, fw, fw, top, top + hgt, 0.6, 0.6), g.fy(x0, y0, fw, fw, top, top + hgt, 0.6, 0.0), thin, 1.0)
			roof_top = top + hgt + rise
		"office":
			# a wide flat-roofed block: one window band per two floors
			g.box(x0, y0, fw, fw, top, top + hgt, fst)
			var bands := clampi(floors / 2, 2, 7)
			for i in bands:
				var v := (float(i) + 0.6) / (float(bands) + 0.4)
				_sv_layer.draw_line(g.fx(x0, y0, fw, fw, top, top + hgt, 0.1, v), g.fx(x0, y0, fw, fw, top, top + hgt, 0.9, v), thin, 1.0)
				_sv_layer.draw_line(g.fy(x0, y0, fw, fw, top, top + hgt, 0.1, v), g.fy(x0, y0, fw, fw, top, top + hgt, 0.9, v), thin, 1.0)
			# rooftop plant
			var ru := fw * 0.3
			g.box(x0 + fw * 0.15, y0 + fw * 0.15, ru, ru, top + hgt, top + hgt + 0.12 * grow, fst, false)
		"skyscraper":
			# a tower with a setback crown and a mast: the tallest thing in town
			var h1 := hgt * 0.72
			g.box(x0, y0, fw, fw, top, top + h1, fst)
			var cw := fw * 0.66
			var cx := x0 + (fw - cw) * 0.5
			g.box(cx, cx - x0 + y0, cw, cw, top + h1, top + hgt, fst)
			var bands := clampi(floors / 6, 4, 10)
			for i in bands:
				var v := (float(i) + 0.5) / float(bands)
				_sv_layer.draw_line(g.fx(x0, y0, fw, fw, top, top + h1, 0.12, v), g.fx(x0, y0, fw, fw, top, top + h1, 0.88, v), thin, 1.0)
				_sv_layer.draw_line(g.fy(x0, y0, fw, fw, top, top + h1, 0.12, v), g.fy(x0, y0, fw, fw, top, top + h1, 0.88, v), thin, 1.0)
			var mast := g.p(x + 0.5, y + 0.5, top + hgt)
			roof_top = top + hgt + 0.45 * grow
			_sv_layer.draw_line(mast, g.p(x + 0.5, y + 0.5, roof_top), Palette.with_alpha(tint, 0.8), 1.0)
	# hit poly: the silhouette (top face + the two visible corners)
	var hull := PackedVector2Array([
		g.p(x0, y0, roof_top), g.p(x0 + fw, y0, roof_top),
		g.p(x0 + fw, y0, top), g.p(x0 + fw, y0 + fw, top),
		g.p(x0, y0 + fw, top), g.p(x0, y0 + fw, roof_top)])
	_block_hits.append({"poly": hull, "id": bid, "kind": "block"})
	# marks roll up to the block (worst wins, count badge)
	_draw_marks_at({"state": worst, "chests": chest_ids}, g.p(x + 0.5, y + 0.5, roof_top))
	# small label: the parent name when flagged or near the DETAIL end
	var parent := str(blk.get("parent", ""))
	if threats > 0 or worst != "built" or zoom > 0.62:
		var q := g.p(x + 1.0, y + 0.5, top) + Vector2(4, 8)
		_blabels.append({"pos": q, "text": _clip(parent, 14),
				"col": Palette.state_color(worst) if worst != "built" else Palette.TEXT_DIM,
				"prio": 1 if threats > 0 else 2})


func _draw_ally_overlay(d: Dictionary, r: Rect2, ring: bool) -> void:
	var ally := WorldModel.district_ally(d)
	var off := model.ally_offline(ally)
	var col := Palette.with_alpha(Palette.ALLY, 0.45 if off else 0.9)
	if off:
		col = Glyphs.ghost_col(Palette.ALLY)  # H41 item 2b: ethereal husk
	var z := RING_Z if ring else PLATE_Z
	var pts := PackedVector2Array()
	if ring:
		var c := r.get_center()
		pts = _ring_pts(c, minf(r.size.x, r.size.y) * 0.5 + 0.35, z)
	else:
		var x := r.position.x - 0.25
		var y := r.position.y - 0.25
		var w := r.size.x + 0.5
		var h := r.size.y + 0.5
		pts = PackedVector2Array([g.p(x, y, z), g.p(x + w, y, z), g.p(x + w, y + h, z), g.p(x, y + h, z), g.p(x, y, z)])
	if off:
		# offline ally: light veil + dashed outline; the ghosted buildings
		# (H41 item 2b) show through the translucent cover.
		var cover := PackedVector2Array(pts)
		g.fill(cover, Palette.with_alpha(Palette.INK, 0.34))
		g.dashed(pts, col, 1.6, 7.0, 6.0, 0.0)
	else:
		g.gline(pts, col, 1.8)
	if ring:
		var c2 := r.get_center()
		var R := minf(r.size.x, r.size.y) * 0.5
		var top := g.p(c2.x - R, c2.y - R, RING_Z) + Vector2(0, -28)
		var txt := "ALLY: %s%s" % [model.ally_name(ally).to_upper(), "  (OFFLINE)" if off else ""]
		var fs := 15
		var w2 := g.text_w(txt, fs) + 40
		var br := Rect2(Vector2(top.x - w2 * 0.5, top.y - 26).round(), Vector2(w2, 26))
		_sv_layer.draw_line(top, Vector2(top.x, br.end.y), col, 1.0)
		_district_boxes.append(br.grow(6))  # labels steer clear of the banner
		_overlay_boxes.append(br.grow(6))  # H41 item 3: hard obstacle for tags/labels
		_sv_layer.draw_rect(br.grow(4), Palette.with_alpha(Palette.ALLY, 0.08))
		_sv_layer.draw_rect(br, Palette.with_alpha(Palette.INK, 0.92))
		_sv_layer.draw_rect(br, col, false, 1.6)
		# little handshake mark: two interlocked rings
		_sv_layer.draw_arc(br.position + Vector2(14, 13), 5, 0, TAU, 14, col, 1.4, true)
		_sv_layer.draw_arc(br.position + Vector2(21, 13), 5, 0, TAU, 14, col, 1.4, true)
		g.text(br.position + Vector2(32, 19), txt, fs, col)


func _draw_plate(r: Rect2, state: String, id: String, ally_off := false) -> void:
	var x := r.position.x
	var y := r.position.y
	var w := r.size.x
	var h := r.size.y
	var ghost := state == "ghost"
	var st := Glyphs.style("ghost" if ghost else "mapping", 1.0, ally_off)
	var zt := PLATE_Z
	var c := PackedVector2Array([g.p(x, y, zt), g.p(x + w, y, zt), g.p(x + w, y + h, zt), g.p(x, y + h, zt), g.p(x + w, y, 0), g.p(x + w, y + h, 0), g.p(x, y + h, 0)])
	var top := PackedVector2Array([c[0], c[1], c[2], c[3]])
	_district_hits.append({"poly": top, "id": id})
	var col: Color = st["col"]
	if not ghost and not ally_off:
		# glow halo under the slab
		_sv_layer.draw_colored_polygon(PackedVector2Array([g.p(x - 0.4, y - 0.4), g.p(x + w + 0.4, y - 0.4), g.p(x + w + 0.4, y + h + 0.4), g.p(x - 0.4, y + h + 0.4)]), Palette.with_alpha(Palette.CYAN, 0.035))
	g.fill(PackedVector2Array([c[1], c[2], c[5], c[4]]), Palette.with_alpha(Palette.INK, 0.85))
	g.fill(PackedVector2Array([c[3], c[2], c[5], c[6]]), Palette.with_alpha(Palette.INK, 0.85))
	g.fill(PackedVector2Array([c[1], c[2], c[5], c[4]]), Palette.with_alpha(col, 0.16 if not ghost else 0.03))
	g.fill(PackedVector2Array([c[3], c[2], c[5], c[6]]), Palette.with_alpha(col, 0.09 if not ghost else 0.02))
	g.fill(top, Palette.with_alpha(Palette.INK, 0.7))
	g.fill(top, Palette.with_alpha(col, 0.11 if not ghost else 0.02))
	# deck grid
	var gc := Palette.with_alpha(col, 0.07 if not ghost else 0.05)
	for i in range(1, int(w)):
		_sv_layer.draw_line(g.p(x + i, y, zt), g.p(x + i, y + h, zt), gc, 1.0)
	for j in range(1, int(h)):
		_sv_layer.draw_line(g.p(x, y + j, zt), g.p(x + w, y + j, zt), gc, 1.0)
	# inset border
	var ins := 0.3
	var inner := PackedVector2Array([g.p(x + ins, y + ins, zt), g.p(x + w - ins, y + ins, zt), g.p(x + w - ins, y + h - ins, zt), g.p(x + ins, y + h - ins, zt), g.p(x + ins, y + ins, zt)])
	if ghost or ally_off:
		g.dashed(inner, Palette.with_alpha(col, 0.25), 1.0, 3.0, 5.0, 0.0)
	else:
		_sv_layer.draw_polyline(inner, Palette.with_alpha(col, 0.28), 1.0, true)
	g.path(PackedVector2Array([c[0], c[1], c[4], c[5], c[6], c[3], c[0]]), st, g.lw() * 1.15)
	g.seg(c[2], c[1], st)
	g.seg(c[2], c[3], st)
	g.seg(c[2], c[5], st)
	# side ribs (the slab "panels")
	if not ghost and not ally_off:
		var rib := Palette.with_alpha(col, 0.22)
		for i in range(1, int(w * 2)):
			var u := float(i) / (w * 2)
			_sv_layer.draw_line(g.p(x + u * w, y + h, zt * 0.85), g.p(x + u * w, y + h, zt * 0.15), rib, 1.0)
		for j in range(1, int(h * 2)):
			var v := float(j) / (h * 2)
			_sv_layer.draw_line(g.p(x + w, y + v * h, zt * 0.85), g.p(x + w, y + v * h, zt * 0.15), rib, 1.0)
	if state == "mapping" and not ally_off:
		# H22b: the scanner sweep is time-animated -> drawn on the _top layer
		_plate_anims.append({"x": x, "y": y, "w": w, "h": h, "zt": zt, "id": id})
	# corner brackets
	var bc := Palette.with_alpha(Palette.CYAN_BRIGHT, 0.5 if (not ghost and not ally_off) else 0.2)
	for cc in [[x, y, 1, 1], [x + w, y, -1, 1], [x + w, y + h, -1, -1], [x, y + h, 1, -1]]:
		var px: float = cc[0]
		var py: float = cc[1]
		var sx2: float = cc[2]
		var sy2: float = cc[3]
		_sv_layer.draw_polyline(PackedVector2Array([g.p(px + sx2 * 0.7, py, zt), g.p(px, py, zt), g.p(px, py + sy2 * 0.7, zt)]), bc, 1.6, true)


## True when the ring hub draws this building itself (segment or core).
func _ring_handles(b: Dictionary, r: Rect2) -> bool:
	var k := str(b.get("kind", ""))
	if k == "ring_segment":
		return true
	var c := r.get_center()
	var bc := Vector2(float(b.get("x", 0)) + float(b.get("w", 1)) * 0.5, float(b.get("y", 0)) + float(b.get("h", 1)) * 0.5)
	return bc.distance_to(c) < minf(r.size.x, r.size.y) * 0.2


func _ring_pts(c: Vector2, rad: float, z: float, a0: float = 0.0, a1: float = TAU, n: int = 64) -> PackedVector2Array:
	return g.ellipse(c.x, c.y, rad, z, a0, a1, n)


func _draw_ring(d: Dictionary, r: Rect2, state: String, ally_off := false) -> void:
	var c := r.get_center()
	var R := minf(r.size.x, r.size.y) * 0.5
	var zt := RING_Z
	var id := str(d.get("id", ""))
	var cyan := Palette.CYAN
	# H41 item 2b: an offline ally's ring city is a grey, translucent husk.
	var ka := 1.0
	if ally_off:
		cyan = Glyphs.ghost_col(cyan)
		ka = 0.55
	# halo
	for i in range(4):
		g.fill(_ring_pts(c, R + 0.9 - i * 0.2, 0.0), Palette.with_alpha(cyan, 0.025 * ka))
	# raised disc: side band then top
	var side := _ring_pts(c, R, 0.0, -PI * 0.25, PI * 0.75, 48)
	side.append_array(_ring_pts(c, R, zt, PI * 0.75, -PI * 0.25, 48))
	g.fill(side, Palette.with_alpha(Palette.INK, 0.9))
	g.fill(side, Palette.with_alpha(cyan, 0.14 * ka))
	var top := _ring_pts(c, R, zt)
	_district_hits.append({"poly": top, "id": id})
	g.fill(top, Palette.with_alpha(Palette.INK, 0.8))
	g.fill(top, Palette.with_alpha(cyan, 0.06 * ka))
	# side ribs
	for i in range(0, 48, 2):
		var a := lerpf(-PI * 0.25, PI * 0.75, i / 48.0)
		_sv_layer.draw_line(g.p(c.x + cos(a) * R, c.y + sin(a) * R, zt * 0.85), g.p(c.x + cos(a) * R, c.y + sin(a) * R, zt * 0.15), Palette.with_alpha(cyan, 0.25 * ka), 1.0)
	g.gline(_ring_pts(c, R, 0.0, -PI * 0.25, PI * 0.75, 48), cyan, g.lw())
	g.gline(top, cyan, g.lw() * 1.2)
	# concentric rings
	g.gline(_ring_pts(c, R * 0.92, zt), Palette.with_alpha(cyan, 0.6 * ka), 1.0, false)
	g.gline(_ring_pts(c, R * 0.86, zt), Palette.with_alpha(cyan, 0.35 * ka), 1.0, false)
	g.gline(_ring_pts(c, R * 0.42, zt), Palette.with_alpha(cyan, 0.7 * ka), 1.0)
	# tick marks around the rim
	for i in range(72):
		var a := TAU * i / 72.0
		var r0 := R * 0.92
		var r1 := R * (0.96 if i % 6 else 1.0)
		_sv_layer.draw_line(g.p(c.x + cos(a) * r0, c.y + sin(a) * r0, zt), g.p(c.x + cos(a) * r1, c.y + sin(a) * r1, zt), Palette.with_alpha(cyan, 0.45 * ka), 1.0)
	# 8 sector spokes across the band
	for i in range(8):
		var a := TAU * i / 8.0 + PI / 8.0
		_sv_layer.draw_line(g.p(c.x + cos(a) * R * 0.45, c.y + sin(a) * R * 0.45, zt), g.p(c.x + cos(a) * R * 0.86, c.y + sin(a) * R * 0.86, zt), Palette.with_alpha(cyan, 0.35 * ka), 1.0, true)
	# segments
	var core_b: Dictionary = {}
	for bv in WorldModel._arr(d, "buildings"):
		var b: Dictionary = bv
		if str(b.get("kind", "")) == "ring_segment":
			_draw_ring_segment(b, c, R, zt, ally_off)
		elif _ring_handles(b, r):
			core_b = b
	# H22b: rotating scanner + core pulse are time-animated -> drawn on _top
	# H41 item 2: an offline ally's scanner must not keep sweeping.
	if not ally_off:
		_ring_anims.append({"c": c, "R": R, "zt": zt})
	# core pedestal
	var pst := Glyphs.style(str(core_b.get("state", "built")) if not core_b.is_empty() else "built", appear_of(str(core_b.get("id", ""))) if not core_b.is_empty() else 1.0, ally_off)
	g.cylinder(c.x, c.y, R * 0.24, zt, zt + 0.25, pst)
	# H22b: the core pulse (sin of t) is drawn on the _top layer
	if not core_b.is_empty():
		_building_hits.append({"poly": _ring_pts(c, R * 0.26, zt + 0.25, 0.0, TAU, 16), "id": str(core_b.get("id", "")), "kind": "building"})
		_draw_building_marks(core_b, zt)


func _draw_ring_segment(b: Dictionary, c: Vector2, R: float, zt: float, ghost := false) -> void:
	var bid := str(b.get("id", ""))
	var ap := appear_of(bid)
	var st := Glyphs.style(str(b.get("state", "built")), ap, ghost)
	var bc := Vector2(float(b.get("x", 0)) + float(b.get("w", 1)) * 0.5, float(b.get("y", 0)) + float(b.get("h", 1)) * 0.5) - c
	var ang := atan2(bc.y, bc.x)
	var span := clampf(maxf(float(b.get("w", 1)), float(b.get("h", 1))) * 0.32, 0.45, 1.1) * ap
	var r0 := R * 0.47
	var r1 := R * 0.82
	var h := 0.12 + 0.18 * ap
	var outer := _ring_pts(c, r1, zt + h, ang - span * 0.5, ang + span * 0.5, 14)
	var inner := _ring_pts(c, r0, zt + h, ang + span * 0.5, ang - span * 0.5, 10)
	var poly := PackedVector2Array(outer)
	poly.append_array(inner)
	# front wall of the raised sector
	var wall := _ring_pts(c, r1, zt, ang - span * 0.5, ang + span * 0.5, 14)
	var wall_poly := PackedVector2Array(wall)
	var wt := PackedVector2Array(outer)
	wt.reverse()
	wall_poly.append_array(wt)
	g.face(wall_poly, st, 0.7)
	g.face(poly, st, 1.4)
	var closed := PackedVector2Array(poly)
	closed.append(poly[0])
	g.path(closed, st)
	g.path(wall, st, g.lw() * 0.8)
	var col: Color = st["col"]
	for k in range(1, 4):
		var rr := lerpf(r0, r1, k / 4.0)
		_sv_layer.draw_polyline(_ring_pts(c, rr, zt + h, ang - span * 0.42, ang + span * 0.42, 10), Palette.with_alpha(col, col.a * 0.45), 1.0, true)
	_building_hits.append({"poly": poly, "id": bid, "kind": "building"})
	# label on the band
	var lp := g.p(c.x + cos(ang) * (r1 + R * 0.06), c.y + sin(ang) * (r1 + R * 0.06), zt + h)
	var s := _clip(str(b.get("label", "")).to_upper(), 22)
	var fs := _small_font()
	var tw := g.text_w(s, fs)
	var off := Vector2(-tw * 0.5, 4.0)
	if cos(ang) - sin(ang) > 0.6:
		off.x = 6.0
	elif cos(ang) - sin(ang) < -0.6:
		off.x = -tw - 6.0
	_blabels.append({"pos": lp + off, "text": s, "col": Palette.with_alpha(col, 0.95), "prio": 0})
	var top_mid := g.p(c.x + cos(ang) * (r0 + r1) * 0.5, c.y + sin(ang) * (r0 + r1) * 0.5, zt + h)
	_draw_marks_at(b, top_mid)


func _clip(s: String, n: int) -> String:
	return s if s.length() <= n else s.substr(0, n - 1) + "~"


func _small_font() -> int:
	return int(clampf(9.0 + zoom * 4.0, 10.0, 14.0))


## Filesystem: draw tree leader lines between path-like labels.
func _draw_fs_tree(bl: Array, top: float, ghost := false) -> void:
	var by_path := {}
	for bv in bl:
		var b: Dictionary = bv
		var k := str(b.get("kind", ""))
		var lab := str(b.get("label", ""))
		if (k == "folder" or k == "file") and lab.begins_with("/"):
			by_path[lab] = b
	for lab in by_path.keys():
		if lab == "/":
			continue
		var parent: String = (lab as String).get_base_dir()
		if parent == "":
			parent = "/"
		if not by_path.has(parent):
			continue
		var a: Dictionary = by_path[parent]
		var b: Dictionary = by_path[lab]
		var pa := Vector2(float(a.get("x", 0)) + 0.5, float(a.get("y", 0)) + 0.5)
		var pb := Vector2(float(b.get("x", 0)) + 0.5, float(b.get("y", 0)) + 0.5)
		var col := Palette.with_alpha(Palette.CYAN, 0.55 * minf(appear_of(str(b.get("id", ""))), 1.0))
		if ghost:
			col = Glyphs.ghost_col(col)
		var zz := top + 0.02
		_sv_layer.draw_polyline(PackedVector2Array([g.p(pa.x, pa.y, zz), g.p(pa.x, pb.y, zz), g.p(pb.x, pb.y, zz)]), col, 1.2, true)


func _draw_building_marks(b: Dictionary, base_z: float) -> void:
	var x := float(b.get("x", 0))
	var y := float(b.get("y", 0))
	var w := float(b.get("w", 1))
	var h := float(b.get("h", 1))
	var z := float(b.get("z", 1))
	var kind := str(b.get("kind", ""))
	var zt := base_z + z + (0.9 if kind in ["folder", "file"] else 0.0) + (0.9 if kind in ["tower", "watchtower"] else 0.0)
	_draw_marks_at(b, g.p(x + w * 0.5, y + h * 0.5, zt))
	# small labels for flagged buildings
	var state := str(b.get("state", ""))
	var lab := str(b.get("label", ""))
	var show := zoom >= 1.25 or ((state == "threat" or state == "warn") and zoom >= 0.5)
	if show and lab != "" and lab != "?" and appear_of(str(b.get("id", ""))) >= 1.0:
		var q := g.p(x + w, y + h * 0.5, base_z) + Vector2(4, 10)
		_blabels.append({"pos": q, "text": _clip(lab, 24), "col": Palette.state_color(state), "prio": 1 if state == "threat" else 2})


func _draw_marks_at(b: Dictionary, top: Vector2) -> void:
	var state := str(b.get("state", ""))
	var s := clampf(6.0 * zoom + 2.0, 5.0, 11.0)
	var ox := 0.0
	if state == "threat":
		g.bug(top + Vector2(0, -s * 2.0), s, Palette.RED)
		ox = s * 2.6
	elif state == "secure":
		g.check(top + Vector2(0, -s * 1.6), s * 0.8)
		ox = s * 2.2
	var cl: Array = WorldModel._arr(b, "chests")
	if cl.is_empty() or model == null:
		return
	var worst := "info"
	var any_new := false
	for cid in cl:
		var c: Dictionary = model.chests.get(str(cid), {})
		var sv := str(c.get("severity", "info"))
		if WorldModel.SEVERITIES.find(sv) < WorldModel.SEVERITIES.find(worst):
			worst = sv
		if str(c.get("status", "")) in ["new", "reopened"]:
			any_new = true
	var col := Palette.sev_color(worst)
	# H22b: the chest bob + rays are time-animated -> drawn on the _top layer
	_mark_anims.append({"top": top, "ox": ox, "s": s, "col": col, "count": cl.size(), "any_new": any_new})


func _draw_unknown(x: float, y: float, top: float) -> void:
	# H22b: the "?" pulse is time-animated -> drawn on the _top layer
	_unknown_anims.append({"x": x, "y": y, "top": top})


# ------------------------------------------------------------------ links

func _link_pts(l: Dictionary) -> Array:
	var out: Array = []
	for pv in WorldModel._arr(l, "points"):
		var pd: Dictionary = pv
		out.append(Vector2(float(pd.get("x", 0)), float(pd.get("y", 0))))
	return out


## Polyline offset sideways in CELL space (keeps bundles iso-aligned).
## Every offset point lies exactly on its legs' offset lines: a mitre at
## gentle corners, a bevel (two points) at sharp ones. A clamped mitre put
## the corner off the shared leg, so links sharing a trunk but turning
## different ways at the hub fanned out into a band of near-parallel lines.
static func offset_cells(pts: Array, off: float) -> Array:
	var n := pts.size()
	if n < 2 or absf(off) < 0.0001:
		return pts.duplicate()
	# per-leg normals from the leg's CANONICAL direction, so two links running
	# the same leg in opposite directions still land on the same side
	var legs: Array = []
	for i in range(n - 1):
		var d := ((pts[i + 1] as Vector2) - (pts[i] as Vector2)).normalized()
		var c := d if (d.x > 0.0001 or (absf(d.x) <= 0.0001 and d.y > 0.0)) else -d
		legs.append({"d": d, "o": Vector2(-c.y, c.x) * off})
	var out: Array = [(pts[0] as Vector2) + (legs[0]["o"] as Vector2)]
	for i in range(1, n - 1):
		var p: Vector2 = pts[i]
		var a0: Vector2 = p + (legs[i - 1]["o"] as Vector2)
		var a1: Vector2 = p + (legs[i]["o"] as Vector2)
		var d0: Vector2 = legs[i - 1]["d"]
		var d1: Vector2 = legs[i]["d"]
		var den := d0.x * d1.y - d0.y * d1.x
		var hit := Vector2.INF
		if absf(den) > 0.0001:
			var t := ((a1 - a0).x * d1.y - (a1 - a0).y * d1.x) / den
			hit = a0 + d0 * t
		if hit != Vector2.INF and hit.distance_to(p) <= absf(off) * 2.0:
			out.append(hit)
		else:  # sharp turn or a side switch: bevel - each point on its own leg's line
			out.append(a0)
			out.append(a1)
	out.append((pts[n - 1] as Vector2) + (legs[n - 2]["o"] as Vector2))
	return out


func _offset_cells(pts: Array, off: float) -> Array:
	return offset_cells(pts, off)


func _proj(pts: Array, z: float) -> PackedVector2Array:
	var out := PackedVector2Array()
	for v in pts:
		out.append(g.p((v as Vector2).x, (v as Vector2).y, z))
	return out


func _cells_len(pts: Array) -> float:
	var L := 0.0
	for i in range(pts.size() - 1):
		L += (pts[i] as Vector2).distance_to(pts[i + 1])
	return L


func _at_cells(pts: Array, s: float) -> Vector2:
	for i in range(pts.size() - 1):
		var a: Vector2 = pts[i]
		var b: Vector2 = pts[i + 1]
		var L := a.distance_to(b)
		if s <= L or i == pts.size() - 2:
			return a.lerp(b, clampf(s / maxf(L, 0.0001), 0.0, 1.0))
		s -= L
	return pts[0] if not pts.is_empty() else Vector2.ZERO


## H47 item 2: district style picks the art family. The SAME tier table the
## server grows by (layout.GROWTH_TIERS) rendered per root: filesystem ->
## high-rise towers; containers -> apartment complex; users/home -> houses
## then mansions; services/network -> offices; everything else -> city
## blocks (neighbors: one block per host, growing by ports/services).
## Pure, for tests.
static func art_family(district_kind: String, tier: String) -> String:
	match district_kind:
		"filesystem":
			return "highrise"
		"containers":
			return "apartment"
		"users":
			return "mansion" if tier in ["office", "skyscraper"] else "house"
		"services", "network":
			return "office"
	return "city"


## H47 item 3: block helpers - the client mirror of the server's ONE table
## (layout.GROWTH_TIERS: hut cap 1, house cap 4, office cap 16, skyscraper
## cap 64; a group shows at most 3 of a tier before the next takes over).
## Pure, for tests.
static func block_tier_for(n: int) -> String:
	n = maxi(1, n)
	if n <= 3:
		return "hut"
	if n <= 12:
		return "house"
	if n <= 48:
		return "office"
	return "skyscraper"


## H47 item 3: how a group of n members splits into structures: the
## per-structure member counts (= floors). 12 -> [4, 4, 4]; 300 -> five 60s.
static func block_structures(n: int) -> Array:
	n = maxi(1, n)
	var cap := 1
	var shown := 3
	match block_tier_for(n):
		"hut":
			cap = 1
			shown = 3
		"house":
			cap = 4
			shown = 3
		"office":
			cap = 16
			shown = 3
		"skyscraper":
			cap = 64
			shown = -1
	var k := int(ceil(float(n) / float(cap)))
	if shown > 0:
		k = mini(shown, k)
	k = maxi(1, k)
	var base := int(floor(float(n) / float(k)))
	var rem := n - base * k
	var out: Array = []
	for i in k:
		out.append(base + (1 if i < rem else 0))
	return out


## Subway lanes: ONE fixed lane per link kind across the whole map, so
## links of a kind overlap exactly wherever their routes share a trunk (one
## line, splitting at the hubs) and kinds never sit on top of each other.
## Before, every link leaving a station got its own half-cell lane - 60 LAN
## links made a 30-cell band of parallel lines. -> {link id: offset}. Pure.
const KIND_LANES := {"conduit": 0.0, "wire": 0.62, "ally": -0.75}


static func trunk_lanes(grp: Array) -> Dictionary:
	var out := {}
	for lv in grp:
		var l: Dictionary = lv
		out[str(l.get("id", ""))] = float(KIND_LANES.get(str(l.get("kind", "conduit")), 0.0))
	return out


## H47 item 3: the hover label - "OFFICE  /etc  23 floors  (3 threats)".
static func block_label(tier: String, parent: String, floors: int, threats: int) -> String:
	var s := "%s  %s  %d floors" % [tier.to_upper(), parent, floors]
	if threats > 0:
		s += "  (%d threat%s)" % [threats, "" if threats == 1 else "s"]
	return s


## H47 item 3: block height grows with floors (the city grows UP).
static func tier_height(tier: String, floors: int) -> float:
	var f := float(maxi(1, floors))
	match tier:
		"hut":
			return 0.22
		"house":
			return 0.38 + minf(f, 4.0) * 0.04
		"office":
			return 0.95 + minf(f, 16.0) * 0.065
		"skyscraper":
			return 3.0 + minf(f, 64.0) * 0.05
	return 0.5


## The footprint each tier fills in its slot (cells): a shack is small, an
## office block is wide, a tower is slimmer than the office it outgrew.
static func block_footprint(tier: String) -> float:
	match tier:
		"hut":
			return 0.4
		"house":
			return 0.56
		"office":
			return 0.8
		"skyscraper":
			return 0.66
	return 0.5


## H47 item 2: the plate shrinks to fit the blocks - the cell-space bounds
## of a district's block list.
static func blocks_bounds(blocks: Array) -> Rect2:
	var first := true
	var out := Rect2()
	for bv in blocks:
		var blk: Dictionary = bv
		var br := Rect2(float(blk.get("x", 0)), float(blk.get("y", 0)),
				maxf(1.0, float(blk.get("w", 1))), maxf(1.0, float(blk.get("h", 1))))
		out = br if first else out.merge(br)
		first = false
	return out


## H41 item 2: pure - the ally id a link belongs to (ally links carry the
## id "ally:<pid>"), or "" for links that do not belong to an ally.
static func link_ally_id(l: Dictionary) -> String:
	var lid := str(l.get("id", ""))
	return lid.get_slice(":", 1) if lid.begins_with("ally:") else ""


## H41 item 2b: pure - the ally a link belongs to: ally links carry
## "ally:<pid>"; other links belong to the ally of their target district.
static func link_owner_ally(l: Dictionary, districts: Dictionary) -> String:
	var aid := link_ally_id(l)
	if aid != "":
		return aid
	var to_id := str(l.get("to", ""))
	if to_id != "" and districts.has(to_id):
		var d: Dictionary = districts[to_id]
		if WorldModel.is_ally_district(d):
			return WorldModel.district_ally(d)
	return ""


func _draw_link(l: Dictionary) -> void:
	var pts := _link_pts(l)
	if pts.size() < 2:
		return
	var kind := str(l.get("kind", "conduit"))
	var active := str(l.get("state", "")) == "active"
	# H41 item 2/2b: a link belonging to an offline ally goes dead and
	# ghostly - no pulses, dashed faint wire, desaturated translucent
	# colours - even when the last snapshot still says active (peer-lost
	# is detected client-side).
	var ally_off := false
	if model != null:
		var aid := link_owner_ally(l, model.districts)
		ally_off = aid != "" and model.ally_offline(aid)
	if ally_off:
		active = false
	var z := 0.08
	# H47 item 4: station dots where lines meet - the district stations at
	# each end and the hub vertices in between.
	var scol: Color = Palette.CYAN_BRIGHT
	if kind == "ally":
		scol = Palette.ALLY
	elif kind == "wire":
		scol = Palette.CYAN
	var da := 0.75 if active else 0.3
	if ally_off:
		da = 0.18
	for q in pts:
		var qq: Vector2 = q
		_sv_layer.draw_circle(g.p(qq.x, qq.y, z), 1.3 + 0.9 * zoom, Palette.with_alpha(scol, da), true)
	# H47 item 4: links sharing a trunk run side by side (subway map).
	var base := float(_link_offsets.get(str(l.get("id", "")), 0.0))
	if kind == "ally":
		# thick double wire to an allied city, gold pulses
		var wcol := Palette.with_alpha(Palette.ALLY, 0.85)
		var dcol := Palette.with_alpha(Palette.ALLY, 0.45)
		if ally_off:
			wcol = Glyphs.ghost_col(Palette.ALLY)
			dcol = Glyphs.ghost_col(Palette.ALLY)
		for off in [0.0]:
			var pp := _proj(_offset_cells(pts, off + base), z)
			if active:
				g.gline(pp, wcol, 2.6)
			else:
				g.dashed(pp, dcol, 2.0, 9.0, 7.0, 0.0)
		if active:
			# H41 item 6: no travelling dots - a breathing glow rides the
			# animated layer instead (batched in _draw_link_anims).
			_link_anims.append({"pts": _offset_cells(pts, base), "z": z, "col": Palette.ALLY, "ph": link_phase(str(l.get("id", "")))})
		return
	if kind == "wire":
		for off in [-0.08, 0.08]:
			var pp := _proj(_offset_cells(pts, off + base), z)
			if active:
				g.gline(pp, Palette.with_alpha(Palette.CYAN, 0.7), 1.0)
			else:
				g.dashed(pp, Palette.with_alpha(Palette.CYAN, 0.35), 1.0, 6.0, 5.0, 0.0)
		if active:
			# H41 item 6: breathing glow on the animated layer (batched).
			_link_anims.append({"pts": _offset_cells(pts, base), "z": z, "col": Palette.CYAN_BRIGHT, "ph": link_phase(str(l.get("id", "")))})
		return
	# conduit: cable tray + 5 cables
	var half := 0.42
	var left := _proj(_offset_cells(pts, -half + base), z)
	var right := _proj(_offset_cells(pts, half + base), z)
	var tray := PackedVector2Array(left)
	var rr := PackedVector2Array(right)
	rr.reverse()
	tray.append_array(rr)
	# H41 item 2b: a conduit into an offline ally's city is ghosted too.
	var tint: Color
	var edge: Color
	var cab: Color
	if ally_off:
		tint = Glyphs.ghost_col(Palette.CYAN)
		edge = Glyphs.ghost_col(Palette.CYAN, 0.3)
		cab = Glyphs.ghost_col(Palette.CYAN, 0.18)
	else:
		tint = Palette.with_alpha(Palette.CYAN, 0.06 if active else 0.02)
		edge = Palette.with_alpha(Palette.CYAN, 0.75 if active else 0.3)
		cab = Palette.with_alpha(Palette.CYAN, 0.42 if active else 0.15)
	g.fill(tray, Palette.with_alpha(Palette.INK, 0.75))
	g.fill(tray, tint)
	if active:
		g.gline(left, edge, 1.1)
		g.gline(right, edge, 1.1)
	else:
		g.dashed(left, edge, 1.0, 6.0, 5.0, 0.0)
		g.dashed(right, edge, 1.0, 6.0, 5.0, 0.0)
	for off in [-0.24, -0.08, 0.08, 0.24]:
		_sv_layer.draw_polyline(_proj(_offset_cells(pts, off + base), z), cab, 1.0, true)
	# tray cross-ties
	var L := _cells_len(pts)
	var s := 0.5
	while s < L:
		var q := _at_cells(pts, s)
		var i := 0
		var acc := 0.0
		while i < pts.size() - 2 and acc + (pts[i] as Vector2).distance_to(pts[i + 1]) < s:
			acc += (pts[i] as Vector2).distance_to(pts[i + 1])
			i += 1
		var d := ((pts[i + 1] as Vector2) - (pts[i] as Vector2)).normalized()
		var n := Vector2(-d.y, d.x)
		_sv_layer.draw_line(g.p(q.x + n.x * half, q.y + n.y * half, z), g.p(q.x - n.x * half, q.y - n.y * half, z), Palette.with_alpha(Palette.CYAN, 0.14), 1.0)
		s += 0.75
	if active:
		# H41 item 6: breathing glow on the animated layer (batched).
		_link_anims.append({"pts": _offset_cells(pts, base), "z": z, "col": Palette.CYAN, "ph": link_phase(str(l.get("id", "")))})


func _draw_threat_link(l: Dictionary) -> void:
	var pts := _link_pts(l)
	if pts.size() < 2:
		return
	var pp := _proj(pts, 0.6)
	# H22b: the marching dashes + pulsing endpoint arcs are time-animated
	# -> drawn on the _top layer
	_threat_link_anims.append({"pp": pp})
	# one THREAT DETECTED tag per source (several links can share a source
	# or converge on the same target)
	var mq := pp[0]
	for prev in _threat_tags:
		if (prev as Vector2).distance_to(mq) < 90.0:
			return
	_threat_tags.append(mq)
	_blabels.append({"pos": mq, "text": "THREAT DETECTED", "col": Palette.RED, "prio": -1, "threat": true})


# ------------------------------------------------------------------ agents

func _agent_base_z(a: Dictionary) -> float:
	var did := str(a.get("district", ""))
	if model.districts.has(did):
		var d: Dictionary = model.districts[did]
		var z := _district_top_z(d)
		if str(d.get("shape", "")) == "ring":
			z += 0.25
		return z
	return 0.0


func _draw_top() -> void:
	# Top layer (nearest-filtered child): time-animated map fragments (link
	# pulses, scanner sweeps, chest bob, "?" pulses, threat tags) plus
	# characters, off-screen pointers and the tooltip. Redrawn every frame.
	var _t0 := Time.get_ticks_usec()
	top_redraws += 1  # H38 acceptance: counts animated-layer re-records
	if model == null:
		return
	if bench:
		_bench_top = {}
		_b0 = Time.get_ticks_usec()
	g.ci = _top
	g.t = t
	_agent_hits.clear()  # H22b: rebuilt every frame by the agent draws
	# Map-attached animations ride with the cached static image: draw them in the
	# camera the image was rendered with, under the same move/scale as the image.
	var xf := _image_xf()
	_top.draw_set_transform(Vector2(xf.x, xf.y), 0.0, Vector2(xf.z, xf.z))
	g.zoom = _sv_zoom
	g.origin = map_rect.get_center() - _sv_cam * _sv_zoom
	_draw_link_anims(_top)
	_draw_threat_link_anims(_top)
	_draw_plate_anims(_top)
	_draw_ring_anims(_top)
	_draw_mark_anims(_top)
	_draw_unknown_anims(_top)
	_draw_threat_tag_anims(_top)
	_top.draw_set_transform(Vector2.ZERO, 0.0, Vector2.ONE)
	g.zoom = zoom
	g.origin = world_to_screen(Vector2.ZERO)
	_draw_handoffs(_top)
	if bench:
		_bench_top["handoffs"] = Time.get_ticks_usec() - _b0
		_b0 = Time.get_ticks_usec()
	_draw_agents(_top)
	if bench:
		_bench_top["agents"] = Time.get_ticks_usec() - _b0
		_b0 = Time.get_ticks_usec()
	_draw_banners(_top)
	if bench:
		_bench_top["banners"] = Time.get_ticks_usec() - _b0
		_b0 = Time.get_ticks_usec()
	_draw_toasts(_top)
	_draw_mapped_pulses(_top)
	if bench:
		_bench_top["toasts"] = Time.get_ticks_usec() - _b0
		_b0 = Time.get_ticks_usec()
	_draw_tooltip(_top)
	if bench:
		_bench_top["tooltip"] = Time.get_ticks_usec() - _b0
	if _debug:
		_draw_debug()
	g.ci = self
	_dbg_top_ms = float(Time.get_ticks_usec() - _t0) / 1000.0


# ================================================================ H22b animated layer
# Per-frame fragments extracted out of the static draw helpers. Each reads its
# (time-independent) geometry from a queue built during the static _draw and
# animates it with the live clock `t` onto the _top child (ci / g.ci = _top).


## H41 item 6: pure - a stable per-link phase (radians) derived from the
## link id, so neighbouring links breathe out of sync.
static func link_phase(id: String) -> float:
	var h := 0
	for i in range(id.length()):
		h = (h * 31 + int(id.unicode_at(i))) & 0x7fffffff
	return float(h % 10000) / 10000.0 * TAU


## H41 item 6: pure - the breathing factor 0..1: the glow's alpha rises and
## falls over ~3 s with the link's phase offset.
static func link_breathe(tt: float, ph: float) -> float:
	return 0.5 + 0.5 * sin(TAU * tt / 3.0 + ph)


## H41 item 6: the travelling pulse dots are GONE. Every active link queues
## one entry; this draws a soft glow whose alpha breathes, in TWO batched
## draw_multiline_colors calls for the whole map (wide soft pass + thin
## core). draw_multiline_colors takes SEGMENT PAIRS with ONE colour per
## segment (colors.size() == points.size() / 2); a strip with per-point
## colours is rejected by Godot and draws nothing (H41 shipped that: a player
## saw no glow at all).
func _draw_link_anims(ci: CanvasItem) -> void:
	if _link_anims.is_empty():
		return
	var gp := PackedVector2Array()
	var gc := PackedColorArray()
	var cp := PackedVector2Array()
	var cc := PackedColorArray()
	for av in _link_anims:
		var d: Dictionary = av
		var pp := _proj(d["pts"], float(d["z"]))
		if pp.size() < 2:
			continue
		var br := link_breathe(t, float(d["ph"]))
		var col: Color = d["col"]
		var wcol := Color(col.r, col.g, col.b, col.a * (0.10 + 0.16 * br))
		var ccol := Color(col.r, col.g, col.b, col.a * (0.30 + 0.45 * br))
		link_segments(pp, wcol, gp, gc)
		link_segments(pp, ccol, cp, cc)
	if gp.size() >= 2:
		ci.draw_multiline_colors(gp, gc, 5.0)
	if cp.size() >= 2:
		ci.draw_multiline_colors(cp, cc, 1.8)


## Pure: append a polyline as disconnected segment pairs, one colour per
## segment, in the layout draw_multiline_colors requires.
static func link_segments(pp: PackedVector2Array, col: Color, pts: PackedVector2Array, cols: PackedColorArray) -> void:
	for i in pp.size() - 1:
		pts.append(pp[i])
		pts.append(pp[i + 1])
		cols.append(col)


func _draw_threat_link_anims(ci: CanvasItem) -> void:
	for av in _threat_link_anims:
		var pp: PackedVector2Array = (av as Dictionary)["pp"]
		if pp.size() < 2:
			continue
		g.dashed(pp, Palette.with_alpha(Palette.RED, 0.25), 4.0, 7.0, 5.0, -t * 24.0)
		g.dashed(pp, Palette.RED, 1.4, 7.0, 5.0, -t * 24.0)
		for q in [pp[0], pp[pp.size() - 1]]:
			ci.draw_circle(q, 3.0, Palette.RED)
			ci.draw_arc(q, 6.0 + 2.0 * sin(t * 4.0), 0, TAU, 16, Palette.with_alpha(Palette.RED, 0.5), 1.0, not Glyphs.web)


func _draw_plate_anims(ci: CanvasItem) -> void:
	for av in _plate_anims:
		var a: Dictionary = av
		var x: float = float(a["x"])
		var y: float = float(a["y"])
		var w: float = float(a["w"])
		var h: float = float(a["h"])
		var zt: float = float(a["zt"])
		var ph := fposmod(t * 0.22 + float(hash(str(a["id"])) % 100) / 100.0, 1.0)
		var sx := x + ph * w
		var aa := sin(ph * PI)
		g.gline(PackedVector2Array([g.p(sx, y + 0.1, zt), g.p(sx, y + h - 0.1, zt)]), Palette.with_alpha(Palette.CYAN_BRIGHT, 0.35 * aa), 1.2)
		ci.draw_colored_polygon(PackedVector2Array([g.p(maxf(x, sx - 0.8), y + 0.1, zt), g.p(sx, y + 0.1, zt), g.p(sx, y + h - 0.1, zt), g.p(maxf(x, sx - 0.8), y + h - 0.1, zt)]), Palette.with_alpha(Palette.CYAN, 0.05 * aa))


func _draw_ring_anims(ci: CanvasItem) -> void:
	for av in _ring_anims:
		var a: Dictionary = av
		var c: Vector2 = a["c"]
		var R: float = float(a["R"])
		var zt: float = float(a["zt"])
		var rot := t * 0.35
		# H38 step 3b: the 3 arcs batch into one glow + one core call
		# (was 3 x gline = 9 antialiased polylines per ring).
		var arcs: Array = []
		for i in range(3):
			var a0 := rot + TAU * i / 3.0
			arcs.append(_ring_pts(c, R * 0.36, zt, a0, a0 + 1.4, 18))
		g.gline_multi(arcs, Palette.with_alpha(Palette.CYAN_BRIGHT, 0.7), 1.4)
		var pulse := 0.5 + 0.5 * sin(t * 1.6)
		g.fill(_ring_pts(c, R * 0.2, zt + 0.25), Palette.with_alpha(Palette.CYAN, 0.10 + 0.08 * pulse))
		ci.draw_polyline(_ring_pts(c, R * 0.14, zt + 0.25), Palette.with_alpha(Palette.CYAN_BRIGHT, 0.6), 1.0, not Glyphs.web)


func _draw_mark_anims(ci: CanvasItem) -> void:
	for av in _mark_anims:
		var a: Dictionary = av
		var top: Vector2 = a["top"]
		var ox: float = float(a["ox"])
		var s: float = float(a["s"])
		var col: Color = a["col"]
		var any_new: bool = a["any_new"]
		var count: int = int(a["count"])
		var bob := (sin(t * 4.0) * 2.5) if any_new else 0.0
		var pos := top + Vector2(ox, -s * 1.9 - bob)
		if any_new:
			# H38 step 3b: the 6 rays batch into one call.
			var rays := 6
			var rsegs: Array = []
			for i in range(rays):
				var a2 := TAU * i / rays + t * 0.8
				rsegs.append(PackedVector2Array([pos + Vector2(cos(a2), sin(a2)) * s * 1.5,
						pos + Vector2(cos(a2), sin(a2)) * s * 2.3]))
			g.gline_multi(rsegs, Palette.with_alpha(col, 0.5), 1.0, false)
		g.chest_icon(pos, s * 0.85, col, 0.0)
		if count > 1:
			g.text(pos + Vector2(s * 1.1, -s * 0.4), "x%d" % count, 11, col)


func _draw_unknown_anims(ci: CanvasItem) -> void:
	for av in _unknown_anims:
		var a: Dictionary = av
		var x: float = float(a["x"])
		var y: float = float(a["y"])
		var top: float = float(a["top"])
		var q := g.p(x + 0.5, y + 0.5, top + 0.35)
		var aa := 0.65 + 0.35 * sin(t * 2.2 + x * 0.7 + y)
		var fs := int(clampf(13.0 + zoom * 7.0, 14.0, 26.0))
		ci.draw_circle(q + Vector2(0, -fs * 0.35), fs * 0.75, Palette.with_alpha(Palette.AMBER, 0.06 * aa))
		ci.draw_line(q + Vector2(0, 2), g.p(x + 0.5, y + 0.5, top), Palette.with_alpha(Palette.AMBER, 0.35 * aa), 1.0, not Glyphs.web)
		g.text(q - Vector2(fs * 0.27, 0), "?", fs, Palette.with_alpha(Palette.AMBER, aa))


func _draw_threat_tag_anims(ci: CanvasItem) -> void:
	for av in _threat_tag_placed:
		var a: Dictionary = av
		var src: Vector2 = a["src"]
		var best: Rect2 = a["best"]
		var s: float = float(a["s"])
		var fs: int = int(a["fs"])
		var h := float(best.size.y)
		var blink := 0.75 + 0.25 * sin(t * 5.0)
		var col := Palette.with_alpha(Palette.RED, blink)
		var near := Vector2(clampf(src.x, best.position.x, best.end.x), clampf(src.y, best.position.y, best.end.y))
		ci.draw_line(src, near, Palette.with_alpha(Palette.RED, 0.7), 1.0, not Glyphs.web)
		ci.draw_circle(src, 2.5, Palette.RED)
		ci.draw_rect(best, Palette.with_alpha(Palette.INK, 0.85))
		ci.draw_rect(best, Palette.with_alpha(Palette.RED, 0.8), false, 1.0)
		g.bug(best.position + Vector2(s * 1.3, h * 0.55), s * 0.8, Palette.RED)
		g.text(best.position + Vector2(s * 2.6 + 4, h - 5.0), "THREAT DETECTED", fs, col)


## H41 item 1: F3 frame-time overlay. The line list is built by the pure
## static debug_lines() so the headless test can assert on it. The box is
## sized from the measured text (so it always fits, at any UI scale) and
## sits BELOW the top-right HUD status lines (LINK / SCAN) so it covers
## nothing important (playtest: it used to sit on top of them).
func _draw_debug() -> void:
	var lines := debug_lines(_debug_stats())
	var fs := 12
	var w := 0.0
	for s in lines:
		w = maxf(w, g.text_w(s, fs))
	var bw := clampf(w + 16.0, 40.0, map_rect.size.x - 24.0)
	var lh := float(fs) + 4.0
	var bh := lh * float(lines.size()) + 10.0
	var r := Rect2(map_rect.end.x - bw - 12.0, map_rect.position.y + 64.0, bw, bh)
	_top.draw_rect(r, Palette.PANEL)
	_top.draw_rect(r, Palette.with_alpha(Palette.CYAN_BRIGHT, 0.7), false, 1.0)
	# draw_string positions the BASELINE: the first baseline sits one
	# font-size below the box top, so the text draws INSIDE the box.
	var y := r.position.y + 5.0 + float(fs)
	for s in lines:
		_top.draw_string(Palette.font(), Vector2(r.position.x + 8.0, y), s, HORIZONTAL_ALIGNMENT_LEFT, -1, fs, Palette.CYAN_BRIGHT)
		y += lh


## H41 item 1: assemble the stats dict the F3 overlay draws from.
func _debug_stats() -> Dictionary:
	var avg := 0.0
	var worst := 0.0
	var n := 0
	var now := Time.get_ticks_msec()
	for f in _frame_ring:
		var ft: Array = f
		if now - int(ft[0]) <= 2000:
			var ms := float(ft[1])
			avg += ms
			n += 1
			worst = maxf(worst, ms)
	return {
		"fps": Engine.get_frames_per_second(),
		"frame_avg_ms": avg / maxf(1.0, float(n)),
		"frame_worst_ms": worst,
		"map_ms": _dbg_draw_ms,
		"top_ms": _dbg_top_ms,
		"static_per_s": float(_static_marks.size()),
		"world_per_s": float(_world_marks.size()),
		"world_kind": str(world_stats.get("kind", "")),
		"world_bytes": int(world_stats.get("bytes", 0)),
		"render_scale": render_scale,
		"fps_cap": Engine.max_fps if Engine.max_fps > 0 else 0,
	}


## H41 item 1: pure - the F3 overlay line list from a stats dict (see
## _debug_stats). Tested headlessly in test_blueprint.gd.
static func debug_lines(s: Dictionary) -> Array:
	var cap := int(s.get("fps_cap", 0))
	var kind := str(s.get("world_kind", ""))
	return [
		"PERF  [F3]",
		"fps  %.0f" % float(s.get("fps", 0.0)),
		"frame  avg %.1f ms  worst %.1f ms (2s)" % [float(s.get("frame_avg_ms", 0.0)), float(s.get("frame_worst_ms", 0.0))],
		"map  %.2f ms" % float(s.get("map_ms", 0.0)),
		"top  %.2f ms" % float(s.get("top_ms", 0.0)),
		"static re-render  %.0f /s" % float(s.get("static_per_s", 0.0)),
		"world update  %.0f /s" % float(s.get("world_per_s", 0.0)),
		"last world  %s  %s" % [kind if kind != "" else "none", fmt_kb(int(s.get("world_bytes", 0)))],
		"render scale  %.0f%%" % (float(s.get("render_scale", 1.0)) * 100.0),
		"fps cap  %s" % ("unlimited" if cap <= 0 else str(cap)),
	]


## H41 item 1: pure - human-readable byte size for the F3 overlay.
static func fmt_kb(bytes: int) -> String:
	if bytes < 1024:
		return "%d B" % bytes
	if bytes < 1024 * 1024:
		return "%.1f KB" % (float(bytes) / 1024.0)
	return "%.1f MB" % (float(bytes) / 1048576.0)


## Integer pixel scale for sprites; never below 2 so characters stay findable.
func sprite_scale() -> int:
	return clampi(int(round(zoom * 3.2)), 2, 5)


func _draw_agents(L: CanvasItem) -> void:
	var list := model.agent_list().duplicate()
	list.sort_custom(func(a: Dictionary, b: Dictionary) -> bool:
		return float(a.get("x", 0)) + float(a.get("y", 0)) < float(b.get("x", 0)) + float(b.get("y", 0)))
	var sc := sprite_scale()
	var inner := map_rect.grow(-18)
	var pills: Array = []
	var far: Array = []  # H42 item 4: off-screen characters; pointers spread after the loop
	for av in list:
		var a: Dictionary = av
		var id := str(a.get("id", ""))
		var persona := str(a.get("persona", ""))
		var col := Sprites.sig(persona)
		var cp: Vector2 = _agent_pos.get(id, Vector2(float(a.get("x", 0)), float(a.get("y", 0))))
		var tgt := Vector2(float(a.get("x", 0)), float(a.get("y", 0)))
		var moving := cp.distance_to(tgt) > 0.05
		var bz := _agent_base_z(a)
		var foot := g.p(cp.x, cp.y, bz).round()
		var facing := str(a.get("facing", "se"))
		var dir := Iso.facing_dir(facing)
		if moving:
			var vd := g.p(tgt.x, tgt.y, bz) - g.p(cp.x, cp.y, bz)
			if vd.length() > 0.5:
				dir = vd.normalized()
		var state := str(a.get("state", "idle"))
		if not inner.has_point(foot):
			far.append({"a": a, "foot": foot, "col": col, "persona": persona})  # H42 item 4
			continue
		var phase := float(hash(id) % 628) / 100.0
		var tex := Sprites.texture(persona, dir.x < 0.0)
		var ts := tex.get_size() * sc
		var hop: float = round(absf(sin(t * 9.0 + phase)) * 3.0) * sc if (moving or state == "walking") else 0.0
		var breathe := sin(t * 2.2 + phase) * 0.8 * sc
		var arr_age := rt - float(_arrivals.get(id, -99.0))
		var drop := 0.0
		if arr_age >= 0.0 and arr_age < 0.6:
			var u := arr_age / 0.6
			drop = -(1.0 - u * u) * 320.0  # falls in from above
		if bool(Sprites.trait_of(persona, "flutter", false)):
			hop += round((6.0 + sin(t * 5.3 + phase) * 4.0) / 1.0) * sc * 0.5
			foot += Vector2(round(sin(t * 3.1 + phase) * 3.0) * sc, 0)
		var body_c := foot + Vector2(0, -ts.y * 0.5 - hop + drop)
		# view cone in the signature colour
		var Lc := 140.0 * zoom + 40.0
		var spread := 0.42
		var apex := foot + Vector2(0, -ts.y * 0.45)
		var c1 := apex + dir.rotated(-spread) * Lc
		var c2 := apex + dir.rotated(spread) * Lc
		var ca := 0.30 if state in ["probing", "verifying"] else 0.2
		L.draw_polygon(PackedVector2Array([apex, c1, c2]), PackedColorArray([Palette.with_alpha(col, ca), Palette.with_alpha(col, 0.0), Palette.with_alpha(col, 0.0)]))
		# ground ring + shadow
		var gr := g.ellipse(cp.x, cp.y, 0.62, bz, 0.0, TAU, 28)
		g.fill(gr, Palette.with_alpha(Palette.INK, 0.6))
		g.fill(gr, Palette.with_alpha(col, 0.22))
		if WorldModel.is_guest(a):
			g.dashed(gr, col, 1.8, 5.0, 4.0, -t * 12.0)
		else:
			L.draw_polyline(gr, col, 1.6, true)
		if state in ["probing", "verifying"] or moving:
			var ph := fposmod(t * 0.9 + phase, 1.0)
			L.draw_polyline(g.ellipse(cp.x, cp.y, 0.62 + ph * 1.3, bz, 0.0, TAU, 32), Palette.with_alpha(col, 0.7 * (1.0 - ph)), 1.4, true)
		# glow halo
		for i in range(3):
			L.draw_circle(body_c, ts.x * (0.95 - i * 0.2), Palette.with_alpha(col, 0.07))
		# noodle's cable tail trails behind its motion
		if bool(Sprites.info(persona).get("tail", false)):
			_draw_tail(L, foot + Vector2(-dir.x * ts.x * 0.25, -ts.y * 0.18 - hop), -dir, sc, col)
		var rect := Rect2((body_c - ts * 0.5 + Vector2(0, round(breathe / sc) * sc)).round(), ts)
		if bool(Sprites.trait_of(persona, "flutter", false)):
			_draw_lamp(L, foot + Vector2((-1.0 if dir.x < 0.0 else 1.0) * (ts.x * 0.5 + 6.0 * sc), 0), sc, col)
		var bird := str(Sprites.trait_of(persona, "bird", ""))
		if bool(Sprites.trait_of(persona, "tilt", false)):
			# zombie shamble: lurching tilt around the feet
			var ang := sin(t * 2.6 + phase) * (0.16 if (moving or state == "walking") else 0.07)
			L.draw_set_transform(foot, ang, Vector2.ONE)
			L.draw_texture_rect(tex, Rect2(rect.position - foot, rect.size), false)
			L.draw_set_transform(Vector2.ZERO, 0.0, Vector2.ONE)
		else:
			L.draw_texture_rect(tex, rect, false)
		if bird != "":
			_draw_cuckoo_bird(L, rect, sc, dir.x < 0.0, state, phase, bird)
		if arr_age >= 0.0 and arr_age < 1.6:
			_draw_arrival_burst(L, foot, col, arr_age)
		_agent_hits.append({"poly": PackedVector2Array([rect.position, Vector2(rect.end.x, rect.position.y), rect.end, Vector2(rect.position.x, rect.end.y)]), "id": id, "kind": "agent"})
		# state accents
		if persona == "ref_hound":
			_draw_referee_fx(L, a, rect, sc, col)
		var lu: Dictionary = _levelups.get(id, {})
		if not lu.is_empty() and rt - float(lu["t"]) < 2.8:
			_draw_levelup(L, rect, int(lu["level"]), rt - float(lu["t"]), col)
		var xb: Dictionary = _xp_bursts.get(id, {})
		if not xb.is_empty() and rt - float(xb["t"]) < 2.6:
			var age2 := rt - float(xb["t"])
			var a2 := clampf((2.6 - age2) / 0.6, 0.0, 1.0)
			for k2 in range(12):
				var an2 := TAU * k2 / 12.0
				var p2 := rect.get_center() + Vector2(cos(an2), sin(an2)) * (16.0 + age2 * 50.0)
				L.draw_circle(p2, 2.5, Palette.with_alpha(Color("#fff6a0"), a2))
			g.text(Vector2(rect.get_center().x - 24, rect.position.y - 30 - age2 * 16.0), str(xb["text"]), 16, Palette.with_alpha(Color("#fff6a0"), a2))
		if state == "verifying" and bool(Sprites.trait_of(persona, "tilt", false)):
			_draw_reverify(L, rect, foot, col)
		if state == "verifying":
			var sp := rect.position + Vector2(rect.size.x + 4, 6)
			g.check(sp, 6.0)
			for k in range(4):
				var an := t * 3.0 + k * PI * 0.5
				L.draw_line(sp + Vector2(cos(an), sin(an)) * 10.0, sp + Vector2(cos(an), sin(an)) * 14.0, Palette.GREEN, 1.4, true)
		# name pill + bubble
		var name := Sprites.display_name(persona, str(a.get("name", "")))
		if WorldModel.is_guest(a):
			name = "VISITOR / %s" % str((a.get("guest", {}) as Dictionary).get("from", "?")).to_upper()
		var nfs := 12 if sc <= 2 else 14
		var nw := g.text_w(name, nfs) + 14.0
		var pill := Rect2(Vector2(foot.x - nw * 0.5, rect.position.y - nfs - 14).round(), Vector2(nw, nfs + 8))
		# characters standing close: stack their name pills instead of overlapping
		for _k in range(6):
			var clash := false
			for pr in pills:
				if (pr as Rect2).grow(2).intersects(pill):
					clash = true
					break
			if not clash:
				break
			pill.position.y -= pill.size.y + 4
		if pill.end.y < rect.position.y - 6:
			L.draw_line(Vector2(pill.get_center().x, pill.end.y), Vector2(foot.x, rect.position.y - 2), Palette.with_alpha(col, 0.6), 1.0)
		pills.append(pill)
		L.draw_rect(pill, Palette.with_alpha(Palette.INK, 0.92))
		L.draw_rect(pill.grow(2), Palette.with_alpha(col, 0.18), false, 3.0)
		L.draw_rect(pill, col, false, 1.4)
		g.text(pill.position + Vector2(7, nfs + 3), name, nfs, col)
		var said: Dictionary = _said.get(id, {})
		var bub: Variant = a.get("bubble", null)
		if not said.is_empty() and rt - float(said["t"]) < SAID_SEC:
			_said_bubble(L, Vector2(pill.end.x + 6, pill.position.y + 4), str(said["text"]), col, rt - float(said["t"]))
		elif typeof(bub) == TYPE_STRING and (bub as String) != "":
			var s := bub as String
			if s.length() > 24:
				s = s.substr(0, 23) + "~"
			var anchor := Vector2(pill.end.x + 6, pill.position.y + 4)
			_bubble_side(L, anchor, s, int(clampf(11.0 + zoom * 3.0, 12.0, 16.0)), col)

	# H42 item 4: project off-screen characters onto the pointer ring, then stack each
	# edge's pointers so their name labels never overlap (the left edge was the report).
	if not far.is_empty():
		var ring := map_rect.grow_individual(-40, -70, -40, -50)
		var sides := {"left": [], "right": [], "top": [], "bottom": []}
		for e in far:
			var pr: Dictionary = _offscreen_point(e["foot"])
			var p: Vector2 = pr["p"]
			e["p"] = p
			e["dn"] = pr["dn"]
			var side := "left"
			if p.x >= ring.end.x - 2.0:
				side = "right"
			elif p.y <= ring.position.y + 2.0:
				side = "top"
			elif p.y >= ring.end.y - 2.0:
				side = "bottom"
			sides[side].append(e)
		for side in sides:
			var grp: Array = sides[side]
			if grp.is_empty():
				continue
			var vertical: bool = (side == "left") or (side == "right")
			var coords: Array = []
			for e in grp:
				var pp: Vector2 = e["p"]
				coords.append(pp.y if vertical else pp.x)
			var gap := 64.0  # pointer circle (44) + the label box under it (15) + margin
			if not vertical:
				for e in grp:
					var nm := Sprites.display_name(e["persona"], str(e["a"].get("name", "")))
					gap = maxf(gap, float(g.text_w(nm, 11)) + 12.0)
			var lo := (ring.position.y if vertical else ring.position.x) + 8.0
			var hi := (ring.end.y if vertical else ring.end.x) - 8.0
			if side == "left" and _legend_rect.size.y > 0.0:
				# keep the stack (circle + name under it) above the bottom-left legend
				hi = minf(hi, _legend_rect.position.y - 44.0)
			var spread := spread_along_edge(coords, gap, lo, hi)
			for i in range(grp.size()):
				var e: Dictionary = grp[i]
				var np: Vector2 = e["p"]
				if vertical:
					np.y = float(spread[i])
				else:
					np.x = float(spread[i])
				_draw_offscreen(L, e["a"], np, e["dn"], e["col"], e["persona"])


func _said_bubble(L: CanvasItem, anchor: Vector2, s: String, col: Color, age: float) -> void:
	var fs := 13
	var lines := g.wrap_plain(s, 250.0, fs)
	if lines.size() > 4:
		lines = lines.slice(0, 4)
		lines[3] = (lines[3] as String).substr(0, maxi(0, (lines[3] as String).length() - 2)) + ".."
	var w := 0.0
	for ln in lines:
		w = maxf(w, g.text_w(ln, fs))
	w += 16.0
	var h := lines.size() * (fs + 4.0) + 10.0
	var a := clampf(age / 0.2, 0.0, 1.0) * clampf((SAID_SEC - age) / 0.5, 0.0, 1.0)
	var r := Rect2((anchor + Vector2(8, -h)).round(), Vector2(w, h))
	if r.end.x > map_rect.end.x - 8:
		r.position.x = anchor.x - w - 60
	r.position.y = maxf(r.position.y, map_rect.position.y + 64)
	L.draw_rect(r, Palette.with_alpha(Palette.INK, 0.95 * a))
	L.draw_rect(r.grow(2), Palette.with_alpha(col, 0.18 * a), false, 3.0)
	L.draw_rect(r, Palette.with_alpha(col, a), false, 1.5)
	var tail_to := Vector2(clampf(anchor.x, r.position.x - 6, r.end.x + 6), anchor.y + 4)
	var tb := Vector2(clampf(tail_to.x, r.position.x + 4, r.end.x - 4), r.end.y)
	L.draw_colored_polygon(PackedVector2Array([tb + Vector2(-5, 0), tail_to, tb + Vector2(5, 0)]), Palette.with_alpha(col, a))
	var y := r.position.y + 5.0
	for ln in lines:
		y += fs + 2.0
		g.text(Vector2(r.position.x + 8, y), ln, fs, Palette.with_alpha(Palette.WHITE, a))
		y += 2.0


func _draw_lamp(L: CanvasItem, base: Vector2, sc: int, col: Color) -> void:
	var top := base + Vector2(0, -14.0 * sc)
	L.draw_line(base, top, Color("#6a7088"), float(sc), false)
	L.draw_rect(_rr(Rect2(base + Vector2(-2.5 * sc, -sc), Vector2(5 * sc, sc))), Color("#6a7088"))
	var fl := 0.8 + 0.2 * sin(t * 13.0) * sin(t * 7.0)
	L.draw_circle(top, 9.0 * sc * fl, Color(1.0, 0.93, 0.7, 0.10))
	L.draw_circle(top, 4.0 * sc, Color(1.0, 0.93, 0.7, 0.25 * fl))
	L.draw_rect(_rr(Rect2(top - Vector2(1.5, 1.5) * sc, Vector2(3, 3) * sc)), Color("#fff4c8"))


func _referee_researching() -> bool:
	for pv in model.proposals():
		if str((pv as Dictionary).get("status", "")) in ["researching", "prescreen"]:
			return true
	return false


func _draw_referee_fx(L: CanvasItem, a: Dictionary, rect: Rect2, sc: int, col: Color) -> void:
	var id := str(a.get("id", ""))
	if _referee_researching() or str(a.get("state", "")) in ["probing", "thinking"]:
		# magnifier sweeping the ground in front of the hound
		var sw := sin(t * 2.2) * 18.0
		var c := Vector2(rect.end.x + 10 + sw, rect.end.y - 6)
		L.draw_circle(c, 9.0, Palette.with_alpha(Color("#d8f0ff"), 0.18))
		L.draw_arc(c, 9.0, 0, TAU, 20, Color("#e8e8f0"), 2.0, true)
		L.draw_line(c + Vector2(-6, 6), c + Vector2(-13, 13), Color("#8a5a30"), 3.0)
		if not _said.has(id) or rt - float((_said[id] as Dictionary)["t"]) > SAID_SEC:
			var tag := "researching" + ".".repeat(1 + int(t * 2.0) % 3)
			var tw := g.text_w(tag, 12) + 12
			var r := Rect2(Vector2(rect.end.x + 6, rect.position.y - 4).round(), Vector2(tw, 18))
			L.draw_rect(r, Palette.with_alpha(Palette.INK, 0.92))
			L.draw_rect(r, col, false, 1.0)
			g.text(r.position + Vector2(6, 13), tag, 12, Palette.WHITE)
	var wt := rt - float(_whistles.get(id, -99.0))
	if wt >= 0.0 and wt < 1.4:
		# whistle burst: sound arcs + FWEET!
		var src := rect.position + Vector2(rect.size.x * 0.4, rect.size.y * 0.5)
		for k in range(3):
			var rr := 8.0 + (wt * 40.0 + k * 9.0)
			L.draw_arc(src, rr, -0.9, 0.3, 10, Palette.with_alpha(Palette.WHITE, maxf(0.0, 1.0 - wt / 1.4)), 2.0, true)
		g.text(src + Vector2(26, -22 - wt * 10.0), "FWEET!", 15, Palette.with_alpha(Palette.WHITE, maxf(0.0, 1.0 - wt / 1.4)))


func _draw_levelup(L: CanvasItem, rect: Rect2, level: int, age: float, col: Color) -> void:
	var a := clampf((2.8 - age) / 0.6, 0.0, 1.0)
	var c := rect.get_center()
	for i in range(10):
		var an := TAU * i / 10.0 + age * 2.0
		var r0 := 14.0 + age * 30.0
		var p := c + Vector2(cos(an), sin(an)) * r0
		L.draw_line(p - Vector2(3, 0), p + Vector2(3, 0), Palette.with_alpha(Color("#fff6a0"), a), 2.0)
		L.draw_line(p - Vector2(0, 3), p + Vector2(0, 3), Palette.with_alpha(Color("#fff6a0"), a), 2.0)
	var txt := "LEVEL %d" % level
	var tw := g.text_w(txt, 16)
	var y := rect.position.y - 50.0 - age * 12.0
	L.draw_rect(Rect2(c.x - tw * 0.5 - 8, y - 17, tw + 16, 23), Palette.with_alpha(Palette.INK, 0.9 * a))
	L.draw_rect(Rect2(c.x - tw * 0.5 - 8, y - 17, tw + 16, 23), Palette.with_alpha(col, a), false, 1.5)
	g.text(Vector2(c.x - tw * 0.5, y), txt, 16, Palette.with_alpha(Color("#fff6a0"), a))


func levelup(agent_id: String, level: int) -> void:
	_levelups[agent_id] = {"t": rt, "level": level}


func whistle(agent_id: String) -> void:
	_whistles[agent_id] = rt


func _draw_cuckoo_bird(L: CanvasItem, clock: Rect2, sc: int, flip: bool, state: String, phase: float, bird: String) -> void:
	var gs := Sprites.grid_size("cron_cuckoo")
	var door_x := 7.5 if not flip else float(gs.x + 2) - 7.5
	var door := clock.position + Vector2(door_x, 8.0) * sc
	var pop := (0.65 + 0.35 * absf(sin(t * 3.2 + phase))) if state in ["probing", "verifying"] else (0.12 + 0.12 * absf(sin(t * 0.9 + phase)))
	var out := Vector2(-1.0 if flip else 1.0, -0.35).normalized() * pop * 12.0 * sc
	var head := (door + out).round()
	# spring
	var n := 7
	var perp := out.normalized().orthogonal() * 2.0 * sc
	var pts := PackedVector2Array()
	for i in range(n + 1):
		var wig := Vector2.ZERO
		if i > 0 and i < n:
			wig = perp if i % 2 == 1 else -perp
		pts.append(door.lerp(head, float(i) / n) + wig)
	L.draw_polyline(pts, Sprites.OUTLINE, float(sc) + 2.0)
	L.draw_polyline(pts, Color("#d8dce8"), float(sc))
	var bt := Sprites.texture(bird, flip)
	var bs := bt.get_size() * sc
	L.draw_texture_rect(bt, Rect2((head - bs * 0.5).round(), bs), false)


func _draw_reverify(L: CanvasItem, rect: Rect2, foot: Vector2, col: Color) -> void:
	# the reaper re-verifying a human fix: scan beam + rotating reticle + tag
	var src := rect.position + Vector2(rect.size.x * 0.45, rect.size.y * 0.45)
	var sweep := sin(t * 2.4) * 40.0
	var tgt := foot + Vector2(sweep, 26)
	L.draw_polygon(PackedVector2Array([src, tgt + Vector2(-22, 0), tgt + Vector2(22, 0)]), PackedColorArray([Palette.with_alpha(col, 0.55), Palette.with_alpha(col, 0.05), Palette.with_alpha(col, 0.05)]))
	for i in range(4):
		var a0 := t * 2.0 + i * PI * 0.5
		L.draw_arc(tgt, 16.0, a0, a0 + 0.9, 8, col, 2.0, true)
	var tag := "RE-VERIFYING FIX"
	var tw := g.text_w(tag, 12) + 12
	var tr := Rect2(Vector2(rect.get_center().x - tw * 0.5, rect.end.y + 10).round(), Vector2(tw, 18))
	L.draw_rect(tr, Palette.with_alpha(col, 0.85 + 0.15 * sin(t * 8.0)))
	g.text(tr.position + Vector2(6, 14), tag, 12, Palette.INK)


func _draw_arrival_burst(L: CanvasItem, foot: Vector2, col: Color, age: float) -> void:
	if age < 0.5:
		# teleport column while dropping in
		L.draw_rect(Rect2(foot.x - 10, foot.y - 400, 20, 400), Palette.with_alpha(col, 0.18 * (1.0 - age / 0.5)))
		return
	var u := (age - 0.5) / 1.1
	for i in range(16):
		var an := TAU * i / 16.0
		var r0 := 10.0 + u * 90.0
		L.draw_line(foot + Vector2(cos(an), sin(an) * 0.5) * r0, foot + Vector2(cos(an), sin(an) * 0.5) * (r0 + 18.0 * (1.0 - u)), Palette.with_alpha(col, 1.0 - u), 3.0, true)
	L.draw_arc(foot, 20.0 + u * 70.0, 0, TAU, 32, Palette.with_alpha(col, 0.8 * (1.0 - u)), 2.0, true)


## NEW CREW banner(s) at the top of the map.
func _draw_banners(L: CanvasItem) -> void:
	var y := map_rect.position.y + 74.0
	for bv in _banners:
		var b: Dictionary = bv
		var lim := BANNER_SEC if float(b.get("dur", -1.0)) < 0.0 else float(b["dur"])
		var age := rt - float(b["t"])
		if age < 0.0 or age > lim:
			continue
		var col: Color = b["col"]
		var a := clampf(age / 0.25, 0.0, 1.0) * clampf((lim - age) / 0.5, 0.0, 1.0)
		var txt := str(b.get("text", "NEW CREW: " + str(b.get("name", ""))))
		var fs := 22
		var w := g.text_w(txt, fs) + 90.0
		var x := map_rect.get_center().x - w * 0.5
		var slide := (1.0 - clampf(age / 0.3, 0.0, 1.0)) * -40.0
		var r := Rect2(Vector2(x, y + slide).round(), Vector2(w, 46))
		L.draw_rect(r.grow(8), Palette.with_alpha(col, 0.10 * a))
		L.draw_rect(r, Palette.with_alpha(Palette.INK, 0.94 * a))
		L.draw_rect(r, Palette.with_alpha(col, a), false, 2.0)
		if str(b["persona"]) != "":
			var tex := Sprites.texture(str(b["persona"]))
			var ts := tex.get_size() * 1.0
			L.draw_texture_rect(tex, Rect2((r.position + Vector2(14, (46.0 - ts.y) * 0.5)).round(), ts), false, Color(1, 1, 1, a))
		else:
			# star mark for non-character banners
			var sc2 := r.position + Vector2(30, 23)
			for k in range(4):
				var an := k * PI * 0.25 + t * 1.5
				L.draw_line(sc2 - Vector2(cos(an), sin(an)) * 10.0, sc2 + Vector2(cos(an), sin(an)) * 10.0, Palette.with_alpha(col, a), 2.0)
		g.text(r.position + Vector2(60, 31), txt, fs, Palette.with_alpha(col, a))
		y += 56.0


## Small fading notice at the bottom of the map (rulebook, quests...).
func toast(text: String, col: Color = Palette.CYAN) -> void:
	_toasts.append({"t": rt, "text": text, "col": col})
	while _toasts.size() > 4:
		_toasts.pop_front()


func _draw_toasts(L: CanvasItem) -> void:
	var y := map_rect.end.y - 46.0
	for i in range(_toasts.size() - 1, -1, -1):
		var tt: Dictionary = _toasts[i]
		var age := rt - float(tt["t"])
		if age > 4.5:
			continue
		var a := clampf(age / 0.2, 0.0, 1.0) * clampf((4.5 - age) / 0.6, 0.0, 1.0)
		var txt := Rail._fit_static(g, str(tt["text"]), map_rect.size.x * 0.6, 13)
		var w := g.text_w(txt, 13) + 24
		var r := Rect2(Vector2(map_rect.get_center().x - w * 0.5, y - 26).round(), Vector2(w, 26))
		var col: Color = tt["col"]
		L.draw_rect(r, Palette.with_alpha(Palette.INK, 0.92 * a))
		L.draw_rect(r, Palette.with_alpha(col, a), false, 1.2)
		L.draw_rect(Rect2(r.position, Vector2(3, r.size.y)), Palette.with_alpha(col, a))
		g.text(r.position + Vector2(12, 18), txt, 13, Palette.with_alpha(Palette.WHITE, a))
		y -= 32


## H26 item 5: a building the crew just mapped pulses with "<character> mapped <object>".
func pulse_mapped(bid: String, text: String, col: Color = Palette.CYAN_BRIGHT) -> void:
	_mapped.append({"bid": bid, "text": text, "col": col, "t": rt})
	while _mapped.size() > 6:
		_mapped.pop_front()


func _draw_mapped_pulses(ci: CanvasItem) -> void:
	if model == null:
		return
	var keep: Array = []
	for mpv in _mapped:
		var mp: Dictionary = mpv
		var age := rt - float(mp["t"])
		if age < 0.0 or age >= MAPPED_SEC:
			continue
		var b: Dictionary = model.buildings.get(str(mp["bid"]), {})
		if b.is_empty():
			continue
		keep.append(mp)
		var a := clampf(age / 0.25, 0.0, 1.0) * clampf((MAPPED_SEC - age) / 0.8, 0.0, 1.0)
		var col: Color = mp["col"]
		var c := g.p(float(b.get("x", 0)) + float(b.get("w", 1)) * 0.5,
				float(b.get("y", 0)) + float(b.get("h", 1)) * 0.5, float(b.get("z", 1)))
		var rad := (12.0 + age * 12.0) * clampf(zoom, 0.6, 1.8)
		var pts := PackedVector2Array()
		for i in range(25):
			var an := TAU * float(i) / 24.0
			pts.append(c + Vector2(cos(an), sin(an)) * rad)
		ci.draw_polyline(pts, Palette.with_alpha(col, 0.85 * a), 1.6, not Glyphs.web)
		var txt := str(mp["text"])
		var fs := 12
		g.text(c + Vector2(-g.text_w(txt, fs) * 0.5, -rad - 8.0), txt, fs,
				Palette.with_alpha(Palette.WHITE, a))
	_mapped = keep


## A lead handed from one character to another: an arc with a travelling note.
func handoff(from_id: String, to_id: String) -> void:
	if model == null or not model.agents.has(from_id) or not model.agents.has(to_id):
		return
	var col := Sprites.sig(str((model.agents[from_id] as Dictionary).get("persona", "")))
	_handoffs.append({"t": rt, "from": from_id, "to": to_id, "col": col})
	while _handoffs.size() > 4:
		_handoffs.pop_front()


func _agent_screen(id: String) -> Vector2:
	var a: Dictionary = model.agents.get(id, {})
	if a.is_empty():
		return Vector2.ZERO
	var cp: Vector2 = _agent_pos.get(id, Vector2(float(a.get("x", 0)), float(a.get("y", 0))))
	return g.p(cp.x, cp.y, _agent_base_z(a)) + Vector2(0, -24.0 * sprite_scale() * 0.5)


func _draw_handoffs(L: CanvasItem) -> void:
	for hv in _handoffs:
		var h: Dictionary = hv
		var age := rt - float(h["t"])
		if age > 3.2:
			continue
		var a0 := _agent_screen(str(h["from"]))
		var a1 := _agent_screen(str(h["to"]))
		if a0 == Vector2.ZERO or a1 == Vector2.ZERO:
			continue
		var col: Color = h["col"]
		var fade := clampf((3.2 - age) / 0.6, 0.0, 1.0)
		var mid := (a0 + a1) * 0.5 + Vector2(0, -minf(160.0, a0.distance_to(a1) * 0.35))
		var pts := PackedVector2Array()
		for i in range(25):
			var u := i / 24.0
			pts.append(a0.lerp(mid, u).lerp(mid.lerp(a1, u), u))
		g.dashed(pts, Palette.with_alpha(col, 0.8 * fade), 2.0, 8.0, 6.0, -rt * 40.0)
		# arrow head at the receiver
		var d := (pts[24] - pts[22]).normalized()
		L.draw_colored_polygon(PackedVector2Array([a1, a1 - d * 12 + d.orthogonal() * 6, a1 - d * 12 - d.orthogonal() * 6]), Palette.with_alpha(col, fade))
		# the lead (a little scroll) travelling along
		var u2 := clampf(age / 1.6, 0.0, 1.0)
		var q := a0.lerp(mid, u2).lerp(mid.lerp(a1, u2), u2)
		L.draw_rect(Rect2(q - Vector2(8, 5), Vector2(16, 10)), Palette.with_alpha(Color("#f4e3c1"), fade))
		L.draw_rect(Rect2(q - Vector2(8, 5), Vector2(16, 10)), Palette.with_alpha(Palette.INK, fade), false, 1.0)
		L.draw_line(q + Vector2(-5, -1), q + Vector2(5, -1), Palette.with_alpha(Palette.INK, fade), 1.0, not Glyphs.web)
		L.draw_line(q + Vector2(-5, 2), q + Vector2(3, 2), Palette.with_alpha(Palette.INK, fade), 1.0, not Glyphs.web)
		if age < 2.4:
			g.text(mid + Vector2(-20, -6), "LEAD", 11, Palette.with_alpha(col, fade))


## "+N XP" burst over a character (quest rewards).
func xp_burst(agent_id: String, text: String) -> void:
	_xp_bursts[agent_id] = {"t": rt, "text": text}


## Generic top-of-map banner (learned test, novel vector, ...).
func banner(text: String, col: Color, persona: String = "", dur: float = -1.0) -> void:
	# dur < 0 means "use BANNER_SEC" (the default lifetime); >= 0 overrides it for this banner only.
	_banners.append({"t": rt, "text": text, "persona": persona, "col": col, "dur": dur})
	while _banners.size() > 3:
		_banners.pop_front()


## Called when a recruit event (or a brand-new agent) arrives.
func celebrate(agent_id: String) -> void:
	if model == null or _arrivals.has(agent_id):
		return
	_arrivals[agent_id] = rt
	var a: Dictionary = model.agents.get(agent_id, {})
	var persona := str(a.get("persona", ""))
	_banners.append({"t": rt, "name": Sprites.display_name(persona, str(a.get("name", "NEW CREW"))), "persona": persona, "col": Sprites.sig(persona)})
	while _banners.size() > 3:
		_banners.pop_front()


func _bubble_side(L: CanvasItem, anchor: Vector2, s: String, fs: int, col: Color) -> void:
	var w := g.text_w(s, fs) + 14.0
	var h := float(fs) + 10.0
	var r := Rect2((anchor + Vector2(8, -h)).round(), Vector2(w, h))
	if r.end.x > map_rect.end.x - 8:
		r.position.x = anchor.x - w - 30 - (anchor.x - r.position.x)
	L.draw_rect(r, Palette.with_alpha(Palette.INK, 0.94))
	L.draw_rect(r.grow(2), Palette.with_alpha(col, 0.15), false, 3.0)
	L.draw_rect(r, col, false, 1.4)
	var tail_to := Vector2(clampf(anchor.x, r.position.x - 6, r.end.x + 6), anchor.y + 4)
	var tb := Vector2(clampf(tail_to.x, r.position.x + 4, r.end.x - 4), r.end.y)
	L.draw_colored_polygon(PackedVector2Array([tb + Vector2(-5, 0), tail_to, tb + Vector2(5, 0)]), col)
	g.text(r.position + Vector2(7, h - 6), s, fs, Palette.WHITE)


func _rr(r: Rect2) -> Rect2:
	return Rect2(r.position.round(), r.size.round())


func _draw_tail(L: CanvasItem, base: Vector2, back: Vector2, sc: int, col: Color) -> void:
	var perp := Vector2(-back.y, back.x)
	var pts := PackedVector2Array()
	var n := 10
	for i in range(n + 1):
		var u := float(i) / n
		var wob := sin(t * 5.0 - u * 6.0) * 2.0 * sc * u
		pts.append(base + back * u * 13.0 * sc + perp * wob + Vector2(0, u * 2.0 * sc))
	L.draw_polyline(pts, Sprites.OUTLINE, float(sc) * 1.6 + 2.0)
	L.draw_polyline(pts, Color("#f4f8ff"), float(sc) * 1.6)
	var tip := pts[pts.size() - 1]
	var pr := _rr(Rect2(tip - Vector2(2.5, 2.0) * sc, Vector2(5, 4) * sc))
	L.draw_rect(pr.grow(1), Sprites.OUTLINE)
	L.draw_rect(pr, col)
	L.draw_rect(_rr(Rect2(pr.position + Vector2(pr.size.x, sc), Vector2(sc * 1.5, sc))), Color("#d0d8e8"))
	L.draw_rect(_rr(Rect2(pr.position + Vector2(pr.size.x, sc * 2.5), Vector2(sc * 1.5, sc))), Color("#d0d8e8"))


## H42 item 4: where a character's screen foot projects onto the pointer ring
## (the edge point p, the outward direction dn, and the ring itself).
func _offscreen_point(foot: Vector2) -> Dictionary:
	var inner := map_rect.grow_individual(-40, -70, -40, -50)
	var c := inner.get_center()
	var d := foot - c
	var k := 1.0
	if absf(d.x) > 0.001:
		k = minf(k, (inner.size.x * 0.5) / absf(d.x))
	if absf(d.y) > 0.001:
		k = minf(k, (inner.size.y * 0.5) / absf(d.y))
	return {"p": (c + d * k).round(), "dn": d.normalized(), "inner": inner}


## H42 item 4 (pure, tested): coordinates of pointers stacked along one edge of the
## ring. Sorts them, pushes each at least min_gap past the previous, pulls the whole
## stack back if it overflows hi, and clamps to [lo, hi]. Returns adjusted coords in
## the INPUT order.
static func spread_along_edge(coords: Array, min_gap: float, lo: float, hi: float) -> Array:
	var n: int = coords.size()
	var out: Array = []
	out.resize(n)
	if n == 0:
		return out
	var order: Array = range(n)
	order.sort_custom(func(i, j): return float(coords[i]) < float(coords[j]))
	var prev := -INF
	for i in order:
		var v := maxf(float(coords[i]), prev + min_gap)
		out[i] = v
		prev = v
	var over := float(out[order[n - 1]]) - hi
	if over > 0.0:
		for i in range(n):
			out[i] = float(out[i]) - over
	for i in range(n):
		out[i] = clampf(float(out[i]), lo, hi)
	return out


## Edge pointer for a character outside the map view (click to fly there).
## H42 item 4: p/dn come from the caller (_offscreen_point + spread_along_edge) so
## pointers stacked on one edge never overlap their labels. Clicks still fly to the
## character: the hit box below is built from the (spread) p.
func _draw_offscreen(L: CanvasItem, a: Dictionary, p: Vector2, dn: Vector2, col: Color, persona: String) -> void:
	L.draw_circle(p, 22.0, Palette.with_alpha(Palette.INK, 0.9))
	L.draw_circle(p, 26.0, Palette.with_alpha(col, 0.12))
	L.draw_arc(p, 22.0, 0, TAU, 28, col, 1.6, true)
	var tip := p + dn * 34.0
	L.draw_colored_polygon(PackedVector2Array([tip, p + dn * 24.0 + dn.orthogonal() * 7.0, p + dn * 24.0 - dn.orthogonal() * 7.0]), col)
	var tex := Sprites.texture(persona, dn.x < 0.0)
	var ts := tex.get_size()
	L.draw_texture_rect(tex, Rect2((p - ts * 0.5).round(), ts), false)
	var name := Sprites.display_name(persona, str(a.get("name", "")))
	var tw := g.text_w(name, 11)
	var ly := p.y + 36.0 if dn.y < 0.5 else p.y - 30.0
	# keep the whole name on screen (left-edge stacks cut "DAEMON FAMILIAR" to "AEMON ...")
	var nx := clampf(p.x - tw * 0.5, map_rect.position.x + 6.0, map_rect.end.x - tw - 6.0)
	L.draw_rect(Rect2(nx - 4, ly - 11, tw + 8, 15), Palette.with_alpha(Palette.INK, 0.85))
	g.text(Vector2(nx, ly), name, 11, col)
	_agent_hits.append({"poly": PackedVector2Array([p + Vector2(-24, -24), p + Vector2(24, -24), p + Vector2(24, 24), p + Vector2(-24, 24)]), "id": str(a.get("id", "")), "kind": "agent_far"})


func focus_agent(id: String) -> void:
	if model == null or not model.agents.has(id):
		return
	var a: Dictionary = model.agents[id]
	var cp: Vector2 = _agent_pos.get(id, Vector2(float(a.get("x", 0)), float(a.get("y", 0))))
	_cam_target = Iso.to_world(cp, _agent_base_z(a))


# ------------------------------------------------------------------ labels & HUD

func _queue_district_label(d: Dictionary, r: Rect2, ring: bool) -> void:
	var label := _clip(str(d.get("label", "")).to_upper(), 30)
	var sub := _clip(str(d.get("sub", "")).to_upper(), 32)
	var state := str(d.get("state", ""))
	var col := Palette.CYAN if state != "ghost" else Palette.with_alpha(Palette.CYAN, 0.7)
	if WorldModel.is_ally_district(d):
		var off := model != null and model.ally_offline(WorldModel.district_ally(d))
		# H41 item 2b: offline ally labels are desaturated + translucent.
		col = Glyphs.ghost_col(Palette.ALLY) if off else Palette.with_alpha(Palette.ALLY, 0.95)
		# H41 item 2: ring cities carry the ALLY banner with (OFFLINE); plate
		# cities get the tag right on the label so nothing looks alive.
		if off and not ring:
			label += " (OFFLINE)"
	var cands: Array = []  # [anchor, dir]
	var x := r.position.x
	var y := r.position.y
	var w := r.size.x
	var h := r.size.y
	if ring:
		var c := r.get_center()
		var R := minf(w, h) * 0.5
		cands.append([g.p(c.x - R * 0.72, c.y - R * 0.72, RING_Z), Vector2(-0.3, -1.0)])
		cands.append([g.p(c.x - R * 0.72, c.y + R * 0.72, RING_Z), Vector2(-1.0, 0.2)])
		cands.append([g.p(c.x + R * 0.72, c.y + R * 0.72, 0.0), Vector2(0.0, 1.0)])
		cands.append([g.p(c.x + R * 0.72, c.y - R * 0.72, RING_Z), Vector2(1.0, -0.3)])
	else:
		cands.append([g.p(x + w, y + h, 0.0), Vector2(0.15, 1.0)])
		cands.append([g.p(x, y + h, 0.0), Vector2(-0.8, 0.8)])
		cands.append([g.p(x + w, y, 0.0), Vector2(0.8, 0.8)])
		cands.append([g.p(x, y, PLATE_Z), Vector2(0.0, -1.0)])
	var own := Rect2(g.p(x, y, 3.0), Vector2.ZERO)
	for q in [g.p(x + w, y), g.p(x, y + h), g.p(x + w, y + h)]:
		own = own.expand(q)
	_district_boxes.append(own)
	_labels.append({"id": str(d.get("id", "")), "cands": cands, "own": own, "text": label, "sub": sub, "col": col, "progress": float(d.get("progress", 0.0))})


func _overlap(a: Rect2, b: Rect2) -> float:
	var i := a.intersection(b)
	return i.get_area() if a.intersects(b) else 0.0


## H41 item 3: pure - true when rect r intersects any rect in rects
## (each optionally grown by pad).
static func rects_hit(rects: Array, r: Rect2, pad := 0.0) -> bool:
	for h in rects:
		if (h as Rect2).grow(pad).intersects(r):
			return true
	return false


func _draw_labels() -> void:
	_placed.clear()
	if labels_mode == "none":
		return
	if labels_mode == "hover":
		var hd := pick_district(_mouse)
		var keep: Array = []
		for lv in _labels:
			if str((lv as Dictionary).get("id", "")) == hd:
				keep.append(lv)
		_labels = keep
		var tags: Array = []
		for bv in _blabels:
			if (bv as Dictionary).has("threat"):
				tags.append(bv)
		_blabels = tags
	var fs := int(clampf(10.0 + zoom * 5.0, 12.0, 17.0))
	var inner := map_rect.grow_individual(-10, -64, -10, -40)
	for lv in _labels:
		var L: Dictionary = lv
		var text: String = L["text"]
		var col: Color = L["col"]
		var sub: String = L["sub"]
		var w := g.text_w(text, fs) + 12.0
		var h := float(fs) + 9.0
		var sw := g.text_w(sub, fs - 2) if sub != "" else 0.0
		var best_score := INF
		var best_rect := Rect2()
		var best_anchor := Vector2.ZERO
		for cv in L["cands"]:
			var anchor: Vector2 = cv[0]
			var dir: Vector2 = (cv[1] as Vector2).normalized()
			var tip := anchor + dir * (26.0 + 10.0 * zoom)
			var bw := maxf(w, sw)
			var bh := h + (float(fs) + 2.0 if sub != "" else 0.0)
			var pos := tip + Vector2(-bw * 0.5 + dir.x * bw * 0.45, 0.0 if dir.y > 0.1 else (-bh if dir.y < -0.1 else -bh * 0.5))
			var rect := Rect2(pos.round(), Vector2(bw, bh))
			var score := 0.0
			for pr in _placed:
				score += _overlap((pr as Rect2).grow(6), rect) * 4.0
			for db in _district_boxes:
				score += _overlap(db as Rect2, rect) * (0.4 if db == L["own"] else 1.0)
			if not inner.encloses(rect):
				score += 1.0e6 - _overlap(inner, rect)
			if score < best_score - 1.0:
				best_score = score
				best_rect = rect
				best_anchor = anchor
		_placed.append(best_rect)
		var above := best_anchor.y > best_rect.get_center().y
		var box_pos := Vector2(best_rect.position.x + (best_rect.size.x - w) * 0.5, best_rect.end.y - h if (above and sub != "") else best_rect.position.y)
		var lead_to := Vector2(clampf(best_anchor.x, box_pos.x, box_pos.x + w), clampf(best_anchor.y, box_pos.y, box_pos.y + h))
		_sv_layer.draw_line(best_anchor, lead_to, Palette.with_alpha(col, 0.7), 1.0, true)
		_sv_layer.draw_circle(best_anchor, 2.5, col)
		var box := g.boxed_label(box_pos, text, fs, col)
		var prog: float = L["progress"]
		if prog > 0.0 and prog < 1.0:
			_sv_layer.draw_line(box.position + Vector2(0, box.size.y + 2), box.position + Vector2(box.size.x * prog, box.size.y + 2), Palette.with_alpha(Palette.CYAN_BRIGHT, 0.9), 2.0)
		if sub != "":
			var sfs := fs - 2
			var sy := (box.position.y - 6) if above else (box.end.y + sfs + 4)
			g.text(Vector2(best_rect.position.x + (best_rect.size.x - sw) * 0.5, sy), sub, sfs, Palette.AMBER)
	# small building / segment labels: skip any that would collide
	_blabels.sort_custom(func(a: Dictionary, b: Dictionary) -> bool: return int(a["prio"]) < int(b["prio"]))
	var sfs2 := _small_font()
	for bv in _blabels:
		var B: Dictionary = bv
		var txt: String = B["text"]
		var tw := g.text_w(txt, sfs2)
		var base: Vector2 = B["pos"]
		if B.has("threat"):
			# H22b: placement stays in the static pass; the blink is drawn on _top
			_place_threat_tag(base, tw, sfs2)
			continue
		for dy in [0.0, float(sfs2) + 3.0, -float(sfs2) - 3.0]:
			var q: Vector2 = base + Vector2(0, dy)
			var rect := Rect2(q - Vector2(3, sfs2), Vector2(tw + 6, sfs2 + 5))
			# H41 item 3: building labels also dodge ally banners (hard).
			if rects_hit(_placed, rect) or rects_hit(_overlay_boxes, rect, 2.0):
				continue
			_placed.append(rect)
			_sv_layer.draw_rect(rect, Palette.with_alpha(Palette.INK, 0.7))
			g.text(q, txt, sfs2, B["col"])
			break


func _place_threat_tag(src: Vector2, tw: float, fs: int) -> void:
	# H22b: placement is static (label avoidance); only the blink is animated,
	# and the blinking glyph is drawn on the _top layer from this stored entry.
	var s := clampf(6.0 * zoom + 2.0, 6.0, 10.0)
	var w := tw + s * 2.6 + 10.0
	var h := float(fs) + 8.0
	var best := Rect2()
	var best_score := INF
	for off in [Vector2(30, -56), Vector2(-30 - w, -56), Vector2(40, -20), Vector2(-40 - w, -20), Vector2(30, 30), Vector2(-30 - w, 30), Vector2(-w * 0.5, -80)]:
		var r := Rect2(src + (off as Vector2), Vector2(w, h))
		var sc := 0.0
		for pr in _placed:
			sc += _overlap((pr as Rect2).grow(4), r)
		# H41 item 3: threat tags steer clear of ally banners too.
		for ob in _overlay_boxes:
			sc += _overlap((ob as Rect2).grow(4), r)
		if not map_rect.grow(-8).encloses(r):
			sc += 1.0e6
		if sc < best_score - 1.0:
			best_score = sc
			best = r
	_placed.append(best)
	_threat_tag_placed.append({"src": src, "best": best, "s": s, "fs": fs})


func _draw_hud() -> void:
	var m := map_rect
	var col := Palette.CYAN
	# top-left caption with bracket
	g.text(m.position + Vector2(30, 32), "MULTI-SYS OVERVIEW", 16, col)
	_fx.draw_line(m.position + Vector2(18, 16), m.position + Vector2(18, m.size.y * 0.38), Palette.with_alpha(col, 0.55), 1.0)
	_fx.draw_line(m.position + Vector2(18, 16), m.position + Vector2(26, 16), Palette.with_alpha(col, 0.55), 1.0)
	_fx.draw_line(m.position + Vector2(18, m.size.y * 0.38), m.position + Vector2(24, m.size.y * 0.38), Palette.with_alpha(col, 0.55), 1.0)
	# top-centre zoom scale (H41 item 5): log-spaced ticks ZOOM_MIN..ZOOM_MAX
	# with an amber marker riding the live zoom; click/drag sets the zoom and
	# "?" opens the controls card. Fixed HUD layer only - never the static one.
	var rx0 := m.position.x + m.size.x * 0.36
	var rx1 := m.position.x + m.size.x * 0.56
	var ry := m.position.y + 26.0
	var rw := rx1 - rx0
	_ruler_track = Rect2(rx0, ry - 10.0, rw, 20.0)
	_ruler_rect = Rect2(rx0 - 8.0, ry - 15.0, rw + 16.0, 30.0)
	_help_rect = Rect2(rx1 + 6.0, ry - 13.0, 26.0, 26.0)
	_fx.draw_line(Vector2(rx0, ry), Vector2(rx1, ry), Palette.with_alpha(col, 0.6), 1.0)
	for ti in range(13):
		var tx := rx0 + rw * (float(ti) / 12.0)
		_fx.draw_line(Vector2(tx, ry), Vector2(tx, ry - (7.0 if ti % 4 == 0 else 4.0)), Palette.with_alpha(col, 0.6), 1.0)
	g.text(Vector2(rx0 - 2.0, ry + 18.0), "CITY", 10, Palette.TEXT_DIM)
	g.text(Vector2(rx1 + 2.0 - g.text_w("DETAIL", 10), ry + 18.0), "DETAIL", 10, Palette.TEXT_DIM)
	var mz := rx0 + rw * zoom_to_u(zoom)
	_fx.draw_line(Vector2(mz, ry - 12.0), Vector2(mz, ry + 5.0), Palette.AMBER, 1.6)
	_fx.draw_colored_polygon(PackedVector2Array([Vector2(mz - 4.5, ry - 16.0), Vector2(mz + 4.5, ry - 16.0), Vector2(mz, ry - 9.0)]), Palette.AMBER)
	g.text(Vector2(rx1 + 12.0, ry + 6.0), "?", 15, Palette.CYAN_BRIGHT if _help_open else Palette.AMBER)
	if _help_open:
		_draw_help_card(m, rx1)
	# top-right status
	var hosts: Array = []
	for hv in model.host_list():
		hosts.append(str((hv as Dictionary).get("label", "")).to_upper())
	var st1 := "SCAN ACTIVE: " + ", ".join(hosts)
	if g.text_w(st1, 14) > m.size.x * 0.42:
		st1 = "SCAN ACTIVE: %d HOSTS" % hosts.size()
	var st0 := "LINK: LIVE" if source == "live" else "LINK: OFFLINE (FIXTURE)"
	var fs := 14
	var right := m.end.x - 18.0
	g.text(Vector2(right - g.text_w(st0, fs), m.position.y + 30), st0, fs, Palette.TEXT if source == "live" else Palette.AMBER)
	g.text(Vector2(right - g.text_w(st1, fs), m.position.y + 50), st1, fs, Palette.TEAL)
	# H43 item 1: a confirmed public range is active on the host (rides the world snapshot).
	if bool(model.snap.get("public_scan", false)):
		var st2 := "PUBLIC SCAN ON"
		g.text(Vector2(right - g.text_w(st2, fs), m.position.y + 70), st2, fs, Palette.AMBER)
	# bottom-left legend (H42 item 5: opaque panel so map labels pass under it;
	# click the title to fold it to one line - the state persists in settings.cfg)
	if not _legend_fold_loaded:
		_legend_folded = WorldClient.saved_legend_folded()
		_legend_fold_loaded = true
	var lx := m.position.x + 22.0
	var ly := m.end.y - 22.0
	var items := [["BUILT", Palette.CYAN], ["WARN", Palette.AMBER], ["THREAT", Palette.RED], ["SECURE", Palette.GREEN], ["GHOST", Palette.with_alpha(Palette.CYAN, 0.45)], ["?", Palette.AMBER]]
	var title := "LEGEND"
	var row_w := 0.0
	for it in items:
		var rl: String = it[0]
		row_w += 14.0 + g.text_w("UNKNOWN" if rl == "?" else rl, 12) + 16.0
	row_w -= 16.0  # trailing gap after the last label
	var panel_w := maxf(g.text_w(title, 12), row_w) + 20.0
	var panel_h := 28.0 if _legend_folded else 52.0
	var panel := Rect2(Vector2(lx - 10.0, ly + 12.0 - panel_h).round(), Vector2(panel_w, panel_h))
	_fx.draw_rect(panel, Palette.PANEL)
	_fx.draw_rect(panel, Palette.with_alpha(Palette.CYAN_DIM, 0.55), false, 1.0)
	_legend_rect = Rect2(panel.position.x, panel.position.y, panel_w, 18.0)
	var title_col := Palette.CYAN_BRIGHT if _legend_rect.has_point(_mouse) else Palette.TEXT_DIM
	g.text(Vector2(lx, (ly - 4.0) if _legend_folded else (ly - 26.0)), title, 12, title_col)
	if not _legend_folded:
		for it in items:
			var c: Color = it[1]
			_fx.draw_rect(Rect2(lx, ly - 9, 9, 9), Palette.with_alpha(c, 0.25))
			_fx.draw_rect(Rect2(lx, ly - 9, 9, 9), c, false, 1.0)
			var lab: String = it[0]
			g.text(Vector2(lx + 14, ly), "UNKNOWN" if lab == "?" else lab, 12, Palette.TEXT_DIM)
			lx += 14.0 + g.text_w("UNKNOWN" if lab == "?" else lab, 12) + 16.0
	var hint := "DRAG: PAN   WHEEL: ZOOM   DOUBLE-CLICK: FOCUS   F: FRAME ALL"
	if m.size.x > 900:
		g.text(Vector2(m.end.x - 18 - g.text_w(hint, 11), ly), hint, 11, Palette.with_alpha(Palette.TEXT_DIM, 0.6))
	_draw_floors_panel(m)


## H47 item 3: the floors panel - a focused block lists its floors
## (members); clicking a row opens the existing building card via
## building_clicked. Drawn on the fixed HUD layer, rows are click targets.
func _draw_floors_panel(m: Rect2) -> void:
	_floor_rows.clear()
	if _focus_block == "" or model == null or not _block_index.has(_focus_block):
		return
	var e: Dictionary = _block_index[_focus_block]
	var blk: Dictionary = e["blk"]
	var title := block_label(str(blk.get("tier", "")), str(blk.get("parent", "")),
			int(blk.get("floors", 0)), int(e.get("threats", 0)))
	var rows: Array = WorldModel._arr(blk, "members")
	var w := g.text_w(title, 12) + 28.0
	for mv in rows:
		var b: Dictionary = model.buildings.get(str(mv), {})
		w = maxf(w, g.text_w(_clip(str(b.get("label", str(mv))), 40), 11) + 40.0)
	var ph := 40.0 + float(rows.size()) * 18.0
	var r := Rect2(Vector2(m.position.x + 24.0, m.position.y + 52.0).round(), Vector2(w, ph))
	r.position.x = clampf(r.position.x, m.position.x + 8.0, m.end.x - r.size.x - 8.0)
	r.position.y = clampf(r.position.y, m.position.y + 8.0, m.end.y - r.size.y - 8.0)
	_fx.draw_rect(r, Palette.PANEL)
	_fx.draw_rect(r, Palette.with_alpha(Palette.CYAN, 0.7), false, 1.2)
	g.text(r.position + Vector2(12, 22), title, 12, Palette.CYAN_BRIGHT)
	var yy := r.position.y + 36.0
	for mv in rows:
		var b: Dictionary = model.buildings.get(str(mv), {})
		var st := str(b.get("state", "built"))
		var rr := Rect2(r.position + Vector2(6, yy - 12), Vector2(r.size.x - 12, 17.0))
		_floor_rows.append({"rect": rr, "bid": str(mv)})
		var col: Color = Palette.state_color(st) if st != "built" else Palette.TEXT
		g.text(rr.position + Vector2(8, 12), _clip(str(b.get("label", str(mv))), 40), 11, col)
		yy += 18.0


## H41 item 5: the "?" controls card - drawn on the fixed HUD layer, below
## the zoom scale. Toggled by clicking the "?".
func _draw_help_card(m: Rect2, rx1: float) -> void:
	var lines := ["DRAG: PAN", "WHEEL: ZOOM", "DOUBLE-CLICK: FOCUS", "F: FRAME ALL", "F3: PERFORMANCE"]
	var w := 0.0
	for s in lines:
		w = maxf(w, g.text_w(s, 12))
	w += 28.0
	var h := float(lines.size()) * 19.0 + 16.0
	var r := Rect2(Vector2(rx1 - w * 0.5 - 20.0, m.position.y + 44.0).round(), Vector2(w, h))
	r.position.x = clampf(r.position.x, m.position.x + 8.0, m.end.x - r.size.x - 8.0)
	_fx.draw_rect(r, Palette.with_alpha(Palette.INK, 0.93))
	_fx.draw_rect(r, Palette.with_alpha(Palette.AMBER, 0.8), false, 1.2)
	var yy := r.position.y + 22.0
	for s in lines:
		g.text(Vector2(r.position.x + 14.0, yy), s, 12, Palette.TEXT)  # yy already includes r.position.y
		yy += 19.0


func _draw_tooltip(L: CanvasItem) -> void:
	if _hover_id == "" or _dragging:
		return
	var lines: Array = []  # [text, color, size]
	var edge := Palette.CYAN_BRIGHT
	if _hover_kind == "building" and model.buildings.has(_hover_id):
		var b: Dictionary = model.buildings[_hover_id]
		lines.append([str(b.get("label", "")), Palette.WHITE, 15])
		var st := str(b.get("state", ""))
		lines.append(["%s  /  %s" % [str(b.get("kind", "")).replace("_", " ").to_upper(), st.to_upper()], Palette.state_color(st) if st != "secure" else Palette.GREEN, 12])
		var det: Variant = b.get("detail", {})
		if typeof(det) == TYPE_DICTIONARY:
			for k in (det as Dictionary).keys():
				lines.append(["%s: %s" % [str(k), str((det as Dictionary)[k])], Palette.TEXT, 12])
		var cl: Array = WorldModel._arr(b, "chests")
		if not cl.is_empty():
			var worst := "info"
			for cid in cl:
				var c: Dictionary = model.chests.get(str(cid), {})
				var sv := str(c.get("severity", "info"))
				if WorldModel.SEVERITIES.find(sv) < WorldModel.SEVERITIES.find(worst):
					worst = sv
			lines.append(["LOOT: %d CHEST%s (%s)  - CLICK TO OPEN" % [cl.size(), "" if cl.size() == 1 else "S", worst.to_upper()], Palette.sev_color(worst), 12])
	elif _hover_kind == "block" and _block_index.has(_hover_id):
		# H47 item 3: "OFFICE  /etc  23 floors  (3 threats)"
		var e: Dictionary = _block_index[_hover_id]
		var blk: Dictionary = e["blk"]
		var did := str(blk.get("district", ""))
		var dk := str((model.districts.get(did, {}) as Dictionary).get("kind", ""))
		lines.append([block_label(str(blk.get("tier", "")), str(blk.get("parent", "")),
				int(blk.get("floors", 0)), int(e.get("threats", 0))), Palette.WHITE, 15])
		lines.append([art_family(dk, str(blk.get("tier", ""))).to_upper() + "  -  CLICK FOR THE FLOORS LIST",
				Palette.TEXT_DIM, 11])
	elif _hover_kind.begins_with("agent") and model.agents.has(_hover_id):
		var a: Dictionary = model.agents[_hover_id]
		var persona := str(a.get("persona", ""))
		edge = Sprites.sig(persona)
		lines.append(["%s / %s" % [Sprites.display_name(persona, str(a.get("name", ""))), WorldModel.role_tag(str(a.get("role", "")))], edge, 15])
		lines.append([str(a.get("state", "")).to_upper() + "  /  MAPPING %d%%" % int(round(float(a.get("mapping", 0.0)) * 100.0)), Palette.TEXT, 12])
		lines.append(["CLICK FOR THOUGHT LOG", Palette.TEXT_DIM, 12])
	else:
		return
	var w := 0.0
	var h := 10.0
	for ln in lines:
		w = maxf(w, g.text_w(str(ln[0]), int(ln[2])))
		h += float(ln[2]) + 6.0
	var r := Rect2(_mouse + Vector2(18, 16), Vector2(w + 20, h))
	if r.end.x > map_rect.end.x - 6:
		r.position.x = _mouse.x - r.size.x - 14
	if r.end.y > map_rect.end.y - 6:
		r.position.y = _mouse.y - r.size.y - 10
	L.draw_rect(r, Palette.PANEL)
	L.draw_rect(r, Palette.with_alpha(edge, 0.8), false, 1.0)
	L.draw_line(r.position + Vector2(0, 2), r.position + Vector2(0, r.size.y - 2), edge, 3.0)
	var y := r.position.y + 6.0
	for ln in lines:
		y += float(ln[2]) + 2.0
		g.text(Vector2(r.position.x + 12, y), str(ln[0]), int(ln[2]), ln[1])
		y += 4.0


# ------------------------------------------------------------------ input

func pick(pos: Vector2) -> Dictionary:
	# H22b: agents live in the animated layer, buildings in the static layer;
	# check agents first to preserve the old agent-first pick semantics.
	for i in range(_agent_hits.size() - 1, -1, -1):
		var h: Dictionary = _agent_hits[i]
		if Geometry2D.is_point_in_polygon(pos, h["poly"]):
			return h
	for i in range(_block_hits.size() - 1, -1, -1):
		# H47 item 3: city blocks sit where the buildings used to be drawn
		var h: Dictionary = _block_hits[i]
		if Geometry2D.is_point_in_polygon(pos, h["poly"]):
			return h
	for i in range(_building_hits.size() - 1, -1, -1):
		var h: Dictionary = _building_hits[i]
		if Geometry2D.is_point_in_polygon(pos, h["poly"]):
			return h
	return {}


func pick_district(pos: Vector2) -> String:
	for i in range(_district_hits.size() - 1, -1, -1):
		var h: Dictionary = _district_hits[i]
		if Geometry2D.is_point_in_polygon(pos, h["poly"]):
			return str(h["id"])
	return ""


func _unhandled_input(event: InputEvent) -> void:
	_idle_since = rt  # H40 (d5): any input wakes the frame cap
	if event is InputEventMouseMotion:
		var mm := event as InputEventMouseMotion
		_mouse = mm.position
		if _ruler_drag:
			# H41 item 5: dragging the zoom scale sets the zoom.
			_ruler_set_zoom(mm.position.x)
		elif _dragging:
			_drag_moved += mm.relative.length()
			_cam_target -= mm.relative / zoom
			cam = _cam_target
		elif map_rect.has_point(mm.position):
			var h := pick(mm.position)
			_hover_id = str(h.get("id", ""))
			_hover_kind = str(h.get("kind", ""))
			Input.set_default_cursor_shape(Input.CURSOR_POINTING_HAND if _hover_id != "" else Input.CURSOR_ARROW)
		else:
			_hover_id = ""
	elif event is InputEventMouseButton:
		var mb := event as InputEventMouseButton
		if not map_rect.has_point(mb.position) and not _dragging:
			return
		if mb.button_index == MOUSE_BUTTON_WHEEL_UP or mb.button_index == MOUSE_BUTTON_WHEEL_DOWN:
			if mb.pressed:
				var f := 1.12 if mb.button_index == MOUSE_BUTTON_WHEEL_UP else 1.0 / 1.12
				_zoom_at(mb.position, f)
			get_viewport().set_input_as_handled()
		elif mb.button_index == MOUSE_BUTTON_LEFT:
			# H41 item 5: the zoom scale + "?" live on the fixed HUD layer and
			# take the click before the map does.
			if _help_rect.has_point(mb.position):
				if mb.pressed:
					_help_open = not _help_open
					_hud_layer.queue_redraw()
				get_viewport().set_input_as_handled()
				return
			if _legend_rect.has_point(mb.position):
				# H42 item 5: clicking the legend title folds/unfolds it.
				if mb.pressed:
					_legend_folded = not _legend_folded
					WorldClient.save_legend_folded(_legend_folded)
					_hud_layer.queue_redraw()
				get_viewport().set_input_as_handled()
				return
			if _ruler_rect.has_point(mb.position):
				if mb.pressed:
					_ruler_drag = true
					_ruler_set_zoom(mb.position.x)
				else:
					_ruler_drag = false
				get_viewport().set_input_as_handled()
				return
			if mb.double_click:
				var did := pick_district(mb.position)
				if did != "":
					focus_district(did)
				_dragging = false
			elif mb.pressed:
				_dragging = true
				_drag_moved = 0.0
			else:
				if _ruler_drag:
					# released off the scale after a drag - swallow, no pick
					_ruler_drag = false
					get_viewport().set_input_as_handled()
					return
				_dragging = false
				if _drag_moved < 5.0:
					# H47 item 3: a floors-panel row click opens the building
					# card (the existing building_clicked signal does that).
					for row in _floor_rows:
						if (row["rect"] as Rect2).has_point(mb.position):
							building_clicked.emit(str(row["bid"]))
							_focus_block = ""
							_mark_static_changed()
							get_viewport().set_input_as_handled()
							return
					var h := pick(mb.position)
					if str(h.get("kind", "")) == "agent_far":
						focus_agent(str(h["id"]))
						agent_clicked.emit(str(h["id"]))
					elif str(h.get("kind", "")) == "agent":
						agent_clicked.emit(str(h["id"]))
					elif str(h.get("kind", "")) == "building":
						building_clicked.emit(str(h["id"]))
					elif str(h.get("kind", "")) == "block":
						# H47 item 3: a block click opens its floors list;
						# clicking the same block again closes it.
						_focus_block = "" if _focus_block == str(h["id"]) else str(h["id"])
						_mark_static_changed()
					else:
						# H43 3d: a district plate click opens its address card
						var did := pick_district(mb.position)
						if did != "":
							district_clicked.emit(did)
					get_viewport().set_input_as_handled()
	elif event is InputEventMagnifyGesture:
		_zoom_at((event as InputEventMagnifyGesture).position, (event as InputEventMagnifyGesture).factor)
	elif event is InputEventPanGesture:
		_cam_target += (event as InputEventPanGesture).delta * 12.0 / zoom
	elif event is InputEventKey and (event as InputEventKey).pressed:
		var k := (event as InputEventKey).keycode
		if k == KEY_F or k == KEY_HOME:
			# F toggles: home city <-> everything (allied cities too)
			frame_all(false, not _framed_allies and _has_allies())
		elif k == KEY_F3:
			_debug = not _debug
			_top.queue_redraw()
			get_viewport().set_input_as_handled()
		elif k == KEY_EQUAL or k == KEY_KP_ADD:
			_zoom_at(map_rect.get_center(), 1.15)
		elif k == KEY_MINUS or k == KEY_KP_SUBTRACT:
			_zoom_at(map_rect.get_center(), 1.0 / 1.15)


func _zoom_at(screen_pos: Vector2, f: float) -> void:
	_zoom_input_t = rt  # defer the sharp re-render until zooming stops
	var before := _cam_target + (screen_pos - map_rect.get_center()) / _zoom_target
	_zoom_target = clampf(_zoom_target * f, ZOOM_MIN, ZOOM_MAX)
	_cam_target = before - (screen_pos - map_rect.get_center()) / _zoom_target
