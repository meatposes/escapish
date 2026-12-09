extends SceneTree
# H22 render-perf benchmark.
# Run:  godot --headless --import && godot --headless -s res://tests/bench_map.gd
#
# Loads world_fixture.json and a 3x scaled copy into the REAL BlueprintMap,
# warms it up, then drives real engine draw passes (pumping frames) and reads
# the per-category timers the map records when bench=true. Numbers are
# recorded with the H22 results.
#
# Why pump frames instead of calling _draw() by hand: Godot only permits
# draw_*() inside the engine's draw callback (NOTIFICATION_DRAW). Calling
# _draw() directly runs every primitive down the "drawing not allowed" error
# path, which is far slower than the real thing and would misstate the cost.
# queue_redraw() + one pumped frame reproduces the production draw path.

const FIXTURE := "res://content/world_fixture.json"
const SAMPLES := 5  # averaged real-frame draws per metric (per suite)


func _initialize() -> void:
	var text := FileAccess.get_file_as_string(FIXTURE)
	if text == "":
		print("bench_map: could not read " + FIXTURE)
		quit(1)
		return
	var src: Dictionary = JSON.parse_string(text)
	if src == null:
		print("bench_map: fixture JSON parse failed")
		quit(1)
		return
	print("bench_map: Escapish map render benchmark (%d real-frame samples, %s)" % [
		SAMPLES, Engine.get_version_info()["string"]
	])
	await _run_suite("fixture (%d districts, %d buildings, %d agents)" % [
		int(src["districts"].size()), _count_buildings(src), int(src["agents"].size())
	], src)
	var big := _scale(src, 3)
	await _run_suite("big 3x  (%d districts, %d buildings, %d agents)" % [
		int(big["districts"].size()), _count_buildings(big), int(big["agents"].size())
	], big)
	quit(0)


func _run_suite(label: String, d: Dictionary) -> void:
	print("")
	print("== " + label + " ==")
	var m := WorldModel.from_dict(d)
	if m == null:
		print("  model parse failed")
		return
	var map := BlueprintMap.new()
	root.add_child(map)
	# script-mode SceneTree fires _ready on a later frame; force it now so
	# g + _top exist before the first pumped draw.
	if map.g == null:
		map._ready()
	map.set_map_rect(Rect2(0, 0, 1280, 720))
	map.set_model(m, m.snap)
	# H22b "after": measure STEADY STATE. anim_speed=0 snaps the camera and
	# completes the 1.3s draw-in instantly, so after a short warm-up the static
	# layer has nothing left to redraw (the gate stays closed) and only the
	# animated _top layer costs anything per frame.
	map.anim_speed = 0.0
	map.frame_all(true, false)
	# Warm up with a forced full redraw (bench armed) so the static layer's cost
	# is measured once for reference and the map (fonts, camera, agents) settles.
	map.bench = true
	for i in 6:
		map.queue_redraw()
		map._top.queue_redraw()
		await process_frame
	var static_ref_ms := _sum(map._bench) / 1000.0
	var static_ref := map._bench.duplicate(true)
	# Steady state: the H22b gate decides; force ONLY the animated layer and
	# count how often the static layer actually redraws (expected: never).
	map.bench_static = 0
	var cat_top := {}
	var acc_top := 0.0
	for i in SAMPLES:
		map._top.queue_redraw()
		await process_frame
		for k in map._bench_top:
			cat_top[k] = float(cat_top.get(k, 0.0)) + float(map._bench_top[k])
		acc_top += _sum(map._bench_top)
	map.bench = false
	for k in cat_top:
		cat_top[k] = float(cat_top[k]) / float(SAMPLES)
	var top_ms := acc_top / float(SAMPLES) / 1000.0
	print("  static (last draw, ref) us  " + _fmt(static_ref))
	print("    -> %.3f ms  (the full frame pre-split)" % static_ref_ms)
	print("  _top  us  " + _fmt(cat_top))
	print("  avg _top (steady-state frame) : %6.3f ms" % top_ms)
	print("  static redraws in steady state : %d   (expect 0)" % map.bench_static)
	print("  frame total (steady) : %6.3f ms   (60 fps budget 16.67 ms: %s)" % [
		top_ms, "OK" if top_ms < 16.67 else "OVER"
	])
	root.remove_child(map)
	map.queue_free()
	await process_frame


func _sum(d: Dictionary) -> float:
	var s := 0.0
	for v in d.values():
		s += float(v)
	return s


func _fmt(d: Dictionary) -> String:
	var parts: Array[String] = []
	for k in d.keys():
		parts.append("%s:%.1f" % [k, float(d[k])])
	return ", ".join(parts)


func _count_buildings(d: Dictionary) -> int:
	var n := 0
	for dv in d["districts"]:
		n += int((dv as Dictionary).get("buildings", []).size())
	return n


# Replicate the district set `factor`x with spatial offsets + re-id (so the
# model's id-keyed dicts stay consistent), and multiply the chests.
func _scale(src: Dictionary, factor: int) -> Dictionary:
	var d: Dictionary = src.duplicate(true)
	var orig: Array = src["districts"]
	var out: Array = []
	var chests: Array = []
	for rep in factor:
		var suffix := "x%d" % rep
		var off := Vector2(float(rep) * 28.0, float(rep) * 6.0)
		for od in orig:
			out.append(_scale_district(od as Dictionary, suffix, off))
		for oc in (src["chests"] as Array):
			var cc: Dictionary = (oc as Dictionary).duplicate(true)
			cc["id"] = "%s%s" % [cc["id"], suffix]
			cc["district"] = "%s%s" % [cc["district"], suffix]
			cc["building"] = "%s%s" % [cc["building"], suffix]
			chests.append(cc)
	d["districts"] = out
	d["chests"] = chests
	return d


func _scale_district(od: Dictionary, suffix: String, off: Vector2) -> Dictionary:
	var dd: Dictionary = od.duplicate(true)
	dd["id"] = "%s%s" % [od["id"], suffix]
	var nr: Dictionary = (dd["rect"] as Dictionary).duplicate(true)
	nr["x"] = float(nr["x"]) + off.x
	nr["y"] = float(nr["y"]) + off.y
	dd["rect"] = nr
	var blds: Array = []
	for b in (dd["buildings"] as Array):
		var bb: Dictionary = (b as Dictionary).duplicate(true)
		bb["id"] = "%s%s" % [bb["id"], suffix]
		bb["x"] = float(bb["x"]) + off.x
		bb["y"] = float(bb["y"]) + off.y
		var cl: Array = []
		for c in (bb["chests"] as Array):
			cl.append("%s%s" % [c, suffix])
		bb["chests"] = cl
		blds.append(bb)
	dd["buildings"] = blds
	var us: Array = []
	for u in (dd.get("unknowns", []) as Array):
		var uu: Dictionary = (u as Dictionary).duplicate(true)
		uu["x"] = float(u["x"]) + off.x
		uu["y"] = float(u["y"]) + off.y
		us.append(uu)
	dd["unknowns"] = us
	return dd
