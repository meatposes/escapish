class_name AddressCard
extends BlueprintOverlay
## H43 item 3: everything known about one address - identity, ports and
## banners, who saw it and when, history, plus any extra profile keys the
## server stored. Rendered from data["addresses"][ip]; keys outside
## KNOWN_KEYS are shown generically so new server fields need no client
## change. Scrolling uses the shared H41 component.

signal closed
signal chest_clicked(chest_id: String)  # H43 3c: a chest row opens the chest card

const KNOWN_KEYS := [
	"first_seen", "last_seen", "sources", "profiled_at", "profile_runs",
	"profile_sources", "ports", "rdns", "mac", "vendor", "http", "tls",
	"refused", "cve", "device",
]

var ip := ""
var rec: Dictionary = {}
var ctx: Dictionary = {}  # H43 3c: precomputed rows - buildings, chests, related
var _panel := Rect2()
var _band := Rect2()
var _rx := 0.0


static func extra_keys(rec: Dictionary) -> Array:
	## Profile keys the card does not render specially - listed in EXTRA.
	var out: Array = []
	for k in rec.keys():
		if not KNOWN_KEYS.has(str(k)):
			out.append(str(k))
	out.sort()
	return out


static func fmt_val(v: Variant) -> String:
	if v == null:
		return "-"
	if typeof(v) == TYPE_BOOL:
		return "yes" if v else "no"
	if typeof(v) == TYPE_INT:
		return str(v)
	if typeof(v) == TYPE_FLOAT:
		return str(v)
	if typeof(v) == TYPE_STRING:
		return v
	return JSON.stringify(v)


static func fmt_t(v: Variant) -> String:
	## unix seconds -> UTC stamp; "" when missing or zero.
	if v == null or float(v) <= 0.0:
		return ""
	return Time.get_datetime_string_from_unix_time(int(v), true)


static func _d(v: Variant) -> Dictionary:
	return v if typeof(v) == TYPE_DICTIONARY else {}


static func cve_lines(rec: Dictionary) -> Array:
	## H43 item 5: data["addresses"][ip]["cve"] candidates -> one display line each.
	var out: Array = []
	var cve: Variant = rec.get("cve", [])
	if typeof(cve) != TYPE_ARRAY:
		return out
	for c in cve:
		if typeof(c) != TYPE_DICTIONARY:
			continue
		var cd: Dictionary = c
		var line := str(cd.get("product", ""))
		var ver := str(cd.get("version", ""))
		if ver != "":
			line += " " + ver
		var port := str(cd.get("port", ""))
		if port != "":
			line += " port " + port
		var pkg := str(cd.get("package", ""))
		if pkg != "":
			line += " -> " + pkg
		var st := str(cd.get("status", ""))
		if st != "":
			line += "  (" + st + ")"
		out.append(line)
	return out


static func device_lines(rec: Dictionary) -> Array:
	## H49 item 2: rec["device"] (the server's identify() guess) -> display lines.
	## First line is "guess, confidence"; the rest are the clues. [] when there
	## is no guess (we never show an invented device).
	var dev: Dictionary = _d(rec.get("device", {}))
	var guess := str(dev.get("guess", ""))
	if guess == "":
		return []
	var conf := str(dev.get("confidence", ""))
	var out: Array = [guess + (", " + conf if conf != "" else "")]
	var clues: Variant = dev.get("clues", [])
	if typeof(clues) == TYPE_ARRAY:
		for c in clues:
			out.append(str(c))
	return out


func show_address(ip_str: String, record: Dictionary, context := {}) -> void:
	ip = ip_str
	rec = record
	ctx = context
	visible = true
	queue_redraw()


func _draw() -> void:
	if ip.is_empty():
		return
	begin_draw()
	var vs := size
	draw_rect(Rect2(Vector2.ZERO, vs), Palette.SHADE)
	var pw := minf(560.0, vs.x - 32.0)
	var h_full := _render(Vector2.ZERO, pw, false)
	var h := minf(h_full, vs.y - 24.0)
	_panel = Rect2(Vector2(round((vs.x - pw) * 0.5), round(maxf(12.0, (vs.y - h) * 0.5))), Vector2(pw, h))
	# H41: the body scrolls inside the panel when it is taller than the screen.
	scroll_setup(h_full, h)
	var band := Rect2()
	if scroll_max() > 0.0:
		band = Rect2(_panel.position.x + 6.0, _panel.position.y + 6.0, _panel.size.x - 12.0, _panel.size.y - 20.0)
	_band = band
	frame(_panel, Palette.CYAN)
	_render(_panel.position, pw, true, scroll, band)
	if scroll_max() > 0.0:
		scroll_draw_bar(self, band, Palette.CYAN)


func _render(o: Vector2, pw: float, do_draw: bool, scr := 0.0, band := Rect2()) -> float:
	var pad := 22.0
	var x := o.x + pad
	var cw := pw - pad * 2.0
	_rx = o.x + pw - pad
	var y := o.y + 22.0 - scr
	# each section gates its draw calls on band visibility (WebGL call cost)
	y = _head(x, y, cw, do_draw and _vis(band, y, 90.0))
	y = _device(x, y, cw, do_draw and _vis(band, y, 80.0))
	y = _ports(x, y, cw, do_draw and _vis(band, y, 140.0))
	y = _cves(x, y, cw, do_draw and _vis(band, y, 80.0))
	y = _buildings(x, y, cw, do_draw and _vis(band, y, 110.0))
	y = _chests(x, y, cw, do_draw and _vis(band, y, 90.0))
	y = _related(x, y, cw, do_draw and _vis(band, y, 70.0))
	y = _seen(x, y, cw, do_draw and _vis(band, y, 80.0))
	y = _hist(x, y, cw, do_draw and _vis(band, y, 80.0))
	y = _extra(x, y, cw, do_draw and _vis(band, y, 120.0))
	if do_draw and _vis(band, y, 34.0):
		var bw := button_w("CLOSE", 12) + 18.0
		button(Rect2(x + cw - bw, y + 8.0, bw, 24.0), "CLOSE", Palette.CYAN, "close", true, 12)
	return y + 40.0


func _vis(band: Rect2, y: float, h := 80.0) -> bool:
	return band.get_area() <= 0.0 or BlueprintOverlay.band_vis(band, y, h)


func _section(x: float, y: float, cw: float, title: String, dd: bool) -> float:
	y += 16.0
	if dd:
		g.text(Vector2(x, y), title, 12, Palette.AMBER)
		var tw := g.text_w(title, 12) + 8
		draw_line(Vector2(x + tw, y - 4), Vector2(x + cw, y - 4), Palette.with_alpha(Palette.AMBER, 0.25), 1.0)
	return y + 2.0


func _line(x: float, y: float, txt: String, dd: bool, fs := 11, col: Color = Palette.TEXT) -> float:
	if dd:
		var mw := maxf(20.0, _rx - x - 4.0)
		g.text(Vector2(x, y + 12), Rail._fit_static(g, txt, mw, fs), fs, col)
	return y + float(fs + 5)


func _head(x: float, y: float, cw: float, dd: bool) -> float:
	if dd:
		g.text(Vector2(x, y + 6), ip, 16, Palette.CYAN_BRIGHT)
		var nm := str(ctx.get("label", ""))
		if nm != "":
			g.text(Vector2(x + g.text_w(ip, 16) + 14.0, y + 6), nm.to_upper(), 13, Palette.TEXT_DIM)
	y += 26
	var rdns := str(rec.get("rdns", ""))
	if rdns != "":
		y = _line(x, y, "names: " + rdns, dd)
	var mac := str(rec.get("mac", ""))
	var vend := str(rec.get("vendor", ""))
	if mac != "":
		y = _line(x, y, "mac: " + mac + ("  (%s)" % vend if vend != "" else ""), dd)
	if refused_line() != "":
		y = _line(x, y, refused_line(), dd, 11, Palette.AMBER)
	return y + 6.0


func refused_line() -> String:
	var rf := str(rec.get("refused", ""))
	return "" if rf == "" else "scan refused: " + rf


func _device(x: float, y: float, cw: float, dd: bool) -> float:
	## H49 item 2: what the profile thinks this device is - a "guess, confidence"
	## summary line followed by the clues that produced it.
	var lines := device_lines(rec)
	if lines.is_empty():
		return y
	y = _section(x, y, cw, "DEVICE", dd)
	for i in range(lines.size()):
		var head := i == 0
		y = _line(x if head else x + 10.0, y, lines[i], dd,
				12 if head else 10, Palette.CYAN if head else Palette.TEXT_DIM)
	return y + 4.0


func _ports(x: float, y: float, cw: float, dd: bool) -> float:
	y = _section(x, y, cw, "PORTS", dd)
	var ports: Dictionary = _d(rec.get("ports", {}))
	if ports.is_empty():
		return _line(x, y, "no open ports recorded", dd, 11, Palette.TEXT_DIM) + 4.0
	var keys: Array = []
	for k in ports.keys():
		if str(k).is_valid_int():
			keys.append(int(k))
	keys.sort()
	var http: Dictionary = _d(rec.get("http", {}))
	var tls: Dictionary = _d(rec.get("tls", {}))
	for kk in keys:
		var p := str(int(kk))
		var pd: Dictionary = _d(ports.get(p, {}))
		var banner := str(pd.get("banner", ""))
		y = _line(x, y, "%d  open%s" % [int(kk), "   " + banner if banner != "" else ""], dd, 11, Palette.CYAN)
		var hd: Dictionary = _d(http.get(p, {}))
		if not hd.is_empty():
			var hs := ""
			for hk in hd.keys():
				hs += ("" if hs == "" else ", ") + "%s: %s" % [str(hk), fmt_val(hd[hk])]
			y = _line(x + 10.0, y, "http  " + hs, dd, 10, Palette.TEXT_DIM)
		var td: Dictionary = _d(tls.get(p, {}))
		for tk in td.keys():
			y = _line(x + 10.0, y, "tls   %s: %s" % [str(tk), fmt_val(td[tk])], dd, 10, Palette.TEXT_DIM)
	return y + 4.0


func _cves(x: float, y: float, cw: float, dd: bool) -> float:
	## H43 item 5: CVE candidates parsed from banners - flagged, never invented.
	var lines := cve_lines(rec)
	if lines.is_empty():
		return y
	y = _section(x, y, cw, "CVE CANDIDATES", dd)
	for ln in lines:
		y = _line(x, y, ln, dd, 11, Palette.CYAN)
	return y + 4.0


func _buildings(x: float, y: float, cw: float, dd: bool) -> float:
	## H43 3c: buildings on the address's district - label, kind, detail.
	var rows: Array = ctx.get("buildings", [])
	if rows.is_empty():
		return y
	y = _section(x, y, cw, "BUILDINGS", dd)
	for r in rows:
		var rd: Dictionary = r
		var det := str(rd.get("detail", ""))
		y = _line(x, y, "%s  %s%s" % [str(rd.get("kind", "")), str(rd.get("label", "")),
				"   " + det if det != "" else ""], dd)
	return y + 4.0


func _chests(x: float, y: float, cw: float, dd: bool) -> float:
	## H43 3c: chests on the address's district - a row click opens the chest card.
	var rows: Array = ctx.get("chests", [])
	if rows.is_empty():
		return y
	y = _section(x, y, cw, "CHESTS", dd)
	for r in rows:
		var rd: Dictionary = r
		var st := str(rd.get("status", ""))
		var sev := str(rd.get("severity", "info"))
		var col := Palette.AMBER if sev in ["critical", "high"] else Palette.TEXT
		var line := "%s  [%s]%s" % [str(rd.get("title", "")), sev, "  " + st if st != "" else ""]
		if dd:
			button(Rect2(x, y + 2.0, cw, 17.0), Rail._fit_static(g, line, cw - 8.0, 11),
					col, "chest:" + str(rd.get("id", "")), true, 11)
		y += 17.0
	return y + 4.0


func _related(x: float, y: float, cw: float, dd: bool) -> float:
	## H43 3c: other addresses linked to this one.
	var rows: Array = ctx.get("related", [])
	if rows.is_empty():
		return y
	y = _section(x, y, cw, "RELATED ADDRESSES", dd)
	for r in rows:
		var rd: Dictionary = r
		y = _line(x, y, "%s   (%s)" % [str(rd.get("ip", "")), str(rd.get("why", ""))], dd, 11, Palette.CYAN)
	return y + 4.0


func _seen(x: float, y: float, cw: float, dd: bool) -> float:
	y = _section(x, y, cw, "SEEN BY", dd)
	var srcs: Dictionary = _d(rec.get("sources", {}))
	if srcs.is_empty():
		return _line(x, y, "no sightings recorded", dd, 11, Palette.TEXT_DIM) + 4.0
	for sk in srcs.keys():
		var st := fmt_t(srcs[sk])
		y = _line(x, y, "%s%s" % [str(sk), ("  " + st) if st != "" else ""], dd)
	return y + 4.0


func _hist(x: float, y: float, cw: float, dd: bool) -> float:
	y = _section(x, y, cw, "HISTORY", dd)
	var fs := fmt_t(rec.get("first_seen", 0.0))
	var ls := fmt_t(rec.get("last_seen", 0.0))
	var pa := fmt_t(rec.get("profiled_at", 0.0))
	var runs := int(rec.get("profile_runs", 0))
	y = _line(x, y, "first seen: " + ("unknown" if fs == "" else fs), dd)
	y = _line(x, y, "last seen: " + ("unknown" if ls == "" else ls), dd)
	y = _line(x, y, "profiled: " + ("never" if pa == "" else pa), dd)
	y = _line(x, y, "profile runs: %d" % runs, dd)
	return y + 4.0


func _extra(x: float, y: float, cw: float, dd: bool) -> float:
	y = _section(x, y, cw, "EXTRA", dd)
	var ek := extra_keys(rec)
	if ek.is_empty():
		return _line(x, y, "nothing extra", dd, 11, Palette.TEXT_DIM) + 4.0
	for k in ek:
		var kv: Variant = rec.get(k, null)
		if dd:
			g.text(Vector2(x, y + 12), Rail._fit_static(g, str(k).to_upper() + ":", cw, 12), 12, Palette.AMBER)
		y += 16.0
		if typeof(kv) == TYPE_DICTIONARY:
			for sk in _d(kv).keys():
				y = _line(x + 10.0, y, "%s: %s" % [str(sk), fmt_val(_d(kv)[sk])], dd, 10, Palette.TEXT_DIM)
		elif typeof(kv) == TYPE_ARRAY:
			y = _line(x + 10.0, y, fmt_val(kv), dd, 10, Palette.TEXT_DIM)
		else:
			y = _line(x + 10.0, y, fmt_val(kv), dd, 10, Palette.TEXT_DIM)
	return y + 4.0


func _on_button(id: String) -> void:
	if id == "close":
		closed.emit()
	elif id.begins_with("chest:"):
		chest_clicked.emit(id.substr(6))


func _gui_input(event: InputEvent) -> void:
	if event is InputEventKey and (event as InputEventKey).pressed:
		if (event as InputEventKey).keycode == KEY_ESCAPE:
			closed.emit()
			accept_event()
			return
	if scroll_handle(event, _band):
		accept_event()
		return
	super._gui_input(event)