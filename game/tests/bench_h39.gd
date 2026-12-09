extends SceneTree
# H39 item 1: what one full world refresh costs the web client, measured.
# Run:  godot --headless --import && godot --headless -s res://tests/bench_h39.gd -- [world.json]
# With a path argument it benches that capture (a ~2 MB captured world);
# without one, the shipped fixture. The capture itself is never committed.
#
# Stages (best of N, ms):
#   JSON.parse_string        raw text -> Dictionary on the main thread
#   WorldModel.parse_text    JSON + model build (what the web client does per refresh today)
#   set_model + one frame    first build incl. the real draw pass (pumped, like bench_map.gd)
#   set_model + one frame    same model again: the H22b static gate must keep this cheap

const N := 5


func _initialize() -> void:
	var args := OS.get_cmdline_user_args()
	var path := str(args[0]) if args.size() > 0 else ""
	var label := path if path != "" else "res://content/world_fixture.json"
	var text := FileAccess.get_file_as_string(label)
	if text == "":
		print("bench_h39: could not read ", label)
		quit(1)
		return
	print("bench_h39: %s  (%.2f MB)" % [label, text.length() / 1048576.0])
	print("bench_h39: engine %s" % Engine.get_version_info()["string"])

	var t_json := _best(func(): return JSON.parse_string(text))
	var t_model := _best(func(): return WorldModel.parse_text(text))
	var m: WorldModel = WorldModel.parse_text(text)
	if m == null:
		print("bench_h39: parse_text returned null")
		quit(1)
		return

	var map := BlueprintMap.new()
	root.add_child(map)
	# script-mode SceneTree fires _ready on a later frame; force it now (bench_map.gd).
	if map.g == null:
		map._ready()
	map.set_map_rect(Rect2(0, 0, 1280, 720))

	# First build: set_model + one pumped frame so the static layer really draws.
	var t0 := Time.get_ticks_usec()
	map.set_model(m, m.snap)
	map.queue_redraw()
	map._top.queue_redraw()
	await process_frame
	var t_set := float(Time.get_ticks_usec() - t0) / 1000.0

	# Again with the same model and diff: nothing structural changed.
	t0 = Time.get_ticks_usec()
	map.set_model(m, m.snap)
	map.queue_redraw()
	await process_frame
	var t_set2 := float(Time.get_ticks_usec() - t0) / 1000.0

	root.remove_child(map)
	map.queue_free()

	print("")
	print("  JSON.parse_string      : %8.1f ms" % t_json)
	print("  WorldModel.parse_text   : %8.1f ms   (one web refresh today)" % t_model)
	print("  set_model + frame       : %8.1f ms   (first build)" % t_set)
	print("  set_model + frame again : %8.1f ms   (same model; gate should hold)" % t_set2)
	quit(0)


func _best(fn: Callable) -> float:
	var best := 1e18
	for i in N:
		var t0 := Time.get_ticks_usec()
		fn.call()
		best = minf(best, float(Time.get_ticks_usec() - t0))
	return best / 1000.0