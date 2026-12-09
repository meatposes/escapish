class_name Palette
extends RefCounted
## The single blueprint palette + the one UI font. Every colour the client
## draws comes from here (no inline colour literals elsewhere).

const BG_TOP := Color("#081626")
const BG_BOTTOM := Color("#050f1b")
const GRID := Color(0.22, 0.55, 0.80, 0.075)
const GRID_MAJOR := Color(0.22, 0.55, 0.80, 0.13)
const GHOST_CITY := Color(0.30, 0.62, 0.85, 0.10)

const CYAN := Color("#38c8f0")
const CYAN_BRIGHT := Color("#9ae8ff")
const CYAN_DIM := Color(0.22, 0.62, 0.82, 0.55)
const CYAN_FAINT := Color(0.22, 0.62, 0.82, 0.22)
const AMBER := Color("#f0a030")
const RED := Color("#e04030")
const GREEN := Color("#3ce08a")
const TEAL := Color("#4fe0c0")
const ALLY := Color("#ffe7a8")  # allied cities: soft gold-white
const WHITE := Color("#d8eef8")
const TEXT := Color("#bfe6f5")
const TEXT_DIM := Color(0.62, 0.78, 0.86, 0.70)
const INK := Color("#06121f")
const PANEL := Color(0.03, 0.09, 0.16, 0.92)
const PANEL_SOFT := Color(0.06, 0.16, 0.26, 0.55)
const SHADE := Color(0.01, 0.04, 0.08, 0.72)

const FONT_PATH := "res://assets/fonts/ShareTechMono-Regular.ttf"
const FONT_FALLBACK := "res://assets/fonts/FiraCode-Regular.ttf"

static var _font: Font = null


static func font() -> Font:
	if _font != null:
		return _font
	for p in [FONT_PATH, FONT_FALLBACK]:
		if ResourceLoader.exists(p):
			var f: Font = load(p) as Font
			if f != null:
				_font = f
				return _font
	_font = ThemeDB.fallback_font
	return _font


## Line colour for a building / district state.
static func state_color(state: String) -> Color:
	match state:
		"ghost":
			return Color(CYAN.r, CYAN.g, CYAN.b, 0.38)
		"warn":
			return AMBER
		"threat":
			return RED
		"mapping":
			return CYAN
		_:
			return CYAN


## Color-blind-safe severity palette (Okabe-Ito), toggled in DISPLAY.
static var cb_safe := false
const CB_SEV := {"critical": Color("#d55e00"), "high": Color("#e69f00"), "medium": Color("#f0e442"), "low": Color("#56b4e9"), "info": Color("#009e73")}


static func sev_color(sev: String) -> Color:
	if cb_safe:
		return CB_SEV.get(sev, CB_SEV["info"])
	match sev:
		"critical":
			return Color("#ff3048")
		"high":
			return RED
		"medium":
			return AMBER
		"low":
			return Color("#e8d050")
		_:
			return TEAL  # info = friendly "good news" loot


static func status_color(status: String) -> Color:
	match status:
		"new", "reopened":
			return AMBER
		"fix_pending":
			return TEAL
		"sealed":
			return CYAN_BRIGHT
		"verified":
			return GREEN
		"accepted":
			return TEXT_DIM
		_:
			return TEXT


## CVE exposure verdict (chests[].exposure.exposure) -> [label, colour].
static func exposure_style(e: String) -> Array:
	match e:
		"likely":
			return ["LIKELY EXPOSED", RED]
		"mitigated":
			return ["MITIGATED", TEAL]
		"not_applicable":
			return ["NOT APPLICABLE", GREEN]
		"unknown":
			return ["EXPOSURE UNKNOWN", TEXT_DIM]
	return ["", TEXT_DIM]


## H45 item 5: the exposure header on a chest; an unknown verdict names the
## missing evidence ("unknown - needs X") instead of dead-ending.
static func exposure_header(ed: Dictionary) -> String:
	var lbl := "CVE EXPOSURE: " + str(exposure_style(str(ed.get("exposure", "")))[0])
	if str(ed.get("exposure", "")) == "unknown":
		var needs := str(ed.get("needs", ""))
		if needs != "":
			lbl += " - NEEDS " + needs.to_upper()
	return lbl


static func with_alpha(c: Color, a: float) -> Color:
	return Color(c.r, c.g, c.b, a)
