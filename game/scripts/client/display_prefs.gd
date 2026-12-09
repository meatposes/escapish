class_name DisplayPrefs
extends RefCounted
## Client-only display settings (docs/GAME_SYSTEMS.md §2): stored in
## user://settings.cfg (native) or localStorage (web), applied live.

const DEFAULTS := {"ui_scale": 1.0, "render_scale": 1.0, "anim": 1.0, "labels": "all", "reduce_motion": false, "cb_palette": false}
const STORE_KEY := "escapish.display"

## UI scale 1.0 draws 15% bigger than the raw canvas: the old 1.0 was too small to read
## (9 Dec playtest). The boost backs off on narrow windows so the layout keeps >= MIN_LOGICAL_W
## logical pixels; a user scale above the boost always wins.
const UI_BASE := 1.15
const MIN_LOGICAL_W := 1000.0

static func effective_ui_scale(s: float, win_w: float) -> float:
	var boosted := minf(s * UI_BASE, maxf(1.0, win_w / MIN_LOGICAL_W))
	return maxf(s, boosted)


## The settings-form section for these (rendered like a server section).
static func section() -> Dictionary:
	var fields := [
		{"key": "display.ui_scale", "label": "UI scale", "type": "float", "min": 0.75, "max": 1.5, "step": 0.05, "help": "Bigger text and panels. Applies when you let go.", "apply": "live", "on_release": true},
		{"key": "display.anim", "label": "Animation intensity", "type": "float", "min": 0.0, "max": 1.0, "step": 0.1, "help": "0 = still map, 1 = full life.", "apply": "live"},
		{"key": "display.labels", "label": "Map labels", "type": "enum", "options": [{"value": "all", "label": "All"}, {"value": "hover", "label": "On hover"}, {"value": "none", "label": "None"}], "apply": "live"},
		{"key": "display.reduce_motion", "label": "Reduce motion", "type": "bool", "help": "No bobbing, pulses or camera glides.", "apply": "live"},
		{"key": "display.cb_palette", "label": "Color-blind-safe severities", "type": "bool", "help": "Okabe-Ito colours for critical/high/medium/low/info.", "apply": "live"},
	]
	if OS.has_feature("web"):
		fields.append({"key": "display.render_scale", "label": "Render scale", "type": "float", "min": 0.5, "max": 1.0, "step": 0.25, "help": "Browser only: render at lower resolution - faster, slightly softer. 100% / 75% / 50%.", "apply": "live", "on_release": true})
	return {"id": "display", "title": "DISPLAY", "help": "Only on this screen; saved in this browser / app.", "local": true, "fields": fields}


static func load_prefs() -> Dictionary:
	var out := DEFAULTS.duplicate()
	if OS.has_feature("web"):
		var v: Variant = JavaScriptBridge.eval("(function(){try{return localStorage.getItem('%s')||''}catch(e){return ''}})()" % STORE_KEY)
		var d: Variant = JSON.parse_string(str(v)) if typeof(v) == TYPE_STRING and str(v) != "" else null
		if typeof(d) == TYPE_DICTIONARY:
			for k in DEFAULTS.keys():
				if (d as Dictionary).has(k):
					out[k] = d[k]
	else:
		var cf := ConfigFile.new()
		if cf.load(WorldClient.SETTINGS_PATH) == OK:
			for k in DEFAULTS.keys():
				out[k] = cf.get_value("display", k, DEFAULTS[k])
	return sanitize(out)


static func sanitize(p: Dictionary) -> Dictionary:
	var out := DEFAULTS.duplicate()
	out["ui_scale"] = clampf(float(p.get("ui_scale", 1.0)), 0.75, 1.5)
	out["render_scale"] = clampf(float(p.get("render_scale", 1.0)), 0.5, 1.0)
	out["anim"] = clampf(float(p.get("anim", 1.0)), 0.0, 1.0)
	out["labels"] = str(p.get("labels", "all")) if str(p.get("labels", "all")) in ["all", "hover", "none"] else "all"
	out["reduce_motion"] = bool(p.get("reduce_motion", false))
	out["cb_palette"] = bool(p.get("cb_palette", false))
	return out


static func save_prefs(p: Dictionary) -> void:
	var s := sanitize(p)
	if OS.has_feature("web"):
		JavaScriptBridge.eval("try{localStorage.setItem('%s', %s)}catch(e){}" % [STORE_KEY, JSON.stringify(JSON.stringify(s))])
	else:
		var cf := ConfigFile.new()
		cf.load(WorldClient.SETTINGS_PATH)
		for k in s.keys():
			cf.set_value("display", k, s[k])
		cf.save(WorldClient.SETTINGS_PATH)


## Form values ("display.<k>") <-> prefs.
static func as_values(p: Dictionary) -> Dictionary:
	var v := {}
	for k in p.keys():
		v["display." + str(k)] = p[k]
	return v


## Effective animation speed (0 = frozen).
static func anim_speed(p: Dictionary) -> float:
	return 0.0 if bool(p.get("reduce_motion", false)) else float(p.get("anim", 1.0))
