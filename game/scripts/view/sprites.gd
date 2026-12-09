class_name Sprites
extends RefCounted
## The companion cast as crisp pixel sprites. Each persona is a char-grid
## bitmap + a per-char colour map, baked once into an ImageTexture with a
## 1px dark outline (draw with TEXTURE_FILTER_NEAREST and integer scales).
## Every character has a SIGNATURE colour deliberately outside the map
## palette (cyan = built, amber = warn, red = threat) so it always pops.

const OUTLINE := Color("#05030c")
const SILHOUETTE := Color("#14283c")
## The recruitable crew, in roster order (bird parts are not crew).
const CREW := ["cve_gremlin", "noodle", "daemon_familiar", "env_var_hoarder", "tls_tortoise", "cron_cuckoo", "patch_owl", "log_moth", "zombie_process", "ref_hound"]

const CAST := {
	"noodle": {
		"name": "NOODLE", "sig": Color("#8dff3a"), "tail": true,
		"colors": {"W": Color("#f4f8ff"), "S": Color("#aebfe0"), "K": Color("#10131c"), "H": Color("#ffffff"), "L": Color("#8dff3a")},
		"rows": [
			"........WWWWWW",
			"......WWWWWWWWWW",
			".....WWWWWWWWWWWW",
			"....WWWWWWWWWWWWWW",
			"...WWWWWWWWWWWWWWWW",
			"...WWKKKWWWWWKKKWWW",
			"..WWKKKKKWWWKKKKKWWW",
			"..WWKKHKKWWWKKHKKWWW",
			"..WWKKKKKWWWKKKKKWWW",
			"..WWWKKKWWWWWKKKWWWW",
			"..WLLWWWWKWKWWWWLLWW",
			".WWWWWWWWWKWWWWWWWWWW",
			"WWWWWWWWWWWWWWWWWWWWWW",
			"WWWWWWWWWWWWWWWWWWWWWW",
			".WWWWWWWWWWWWWWWWWWWWS",
			"..WSWWWWWWWWWWWWWWWWSS",
			"...SSWWSSWWWWSSWWSSS",
			"....SS..SS..SS..SS",
		],
	},
	"cve_gremlin": {
		"name": "CVE GREMLIN", "sig": Color("#ff3df0"),
		"colors": {"W": Color("#f6f2ff"), "P": Color("#c070ff"), "V": Color("#8a3cff"), "R": Color("#e0306e"), "Y": Color("#ffe23a"), "K": Color("#12081c"), "M": Color("#ff3df0"), "m": Color("#ffffff")},
		"rows": [
			"..W..................W",
			"..WW................WW",
			"..WPW..............WPW",
			"..WPPW............WPPW",
			"..WPPWW..........WWPPW",
			"...WPWWWWWWWWWWWWWWPW",
			"...WWWWWWWWWWWWWWWWWW",
			"...WWKYYWWWWWWWWYYKWW",
			"...WWKYKWWWWWWWWKYKWW",
			"...WWWWWWWWWWWWWWWWWW",
			"....WWWKWKWKWKWKWWWW",
			".RR..WWWWKKKKKKWWWW..RR",
			"RRRV..WWWWWWWWWWWW..VRRR",
			"RRRRV.WWWMMMMMMWWW.VRRRR",
			".RRRRVWWWMmmmmMWWWVRRRR",
			"..RRRRVWWMMMMMMWWVRRRR",
			"...RRR.WWWWWWWWWW.RRR",
			"....R..VWWWWWWWWV..R",
			".......VV.WWWW.VV",
			"......VVV..VV..VVV",
		],
	},
	"daemon_familiar": {
		"name": "DAEMON FAMILIAR", "sig": Color("#b06bff"),
		"colors": {"H": Color("#ffffff"), "V": Color("#8a3cf0"), "L": Color("#b98cff"), "D": Color("#4b1d8f"), "K": Color("#07040f"), "E": Color("#d9c8ff"), "G": Color("#ff9cf5")},
		"rows": [
			"....HHHHHHHHHHHHHH",
			"..HH..............HH",
			".H.......VVV........H",
			".H......VVVVV.......H",
			"..H....VVVVVVV.....H",
			"......VVVVVVVVV",
			".....VVVVVVVVVVV",
			"....VVVLKKKKKKVVV",
			"....VVLKKKKKKKKVVV",
			"...VVVKKKKKKKKKKVV",
			"...VVVKEEEKKEEEKVVV",
			"...VVVKKKKKKKKKKVVV",
			"..VVVVVKKKKKKKKVVVVV",
			"..VVVVVVVKKKKVVVVVVV",
			"..VVVVVVVVVVVVVVVVVVV",
			".VVVVVVVVVGGVVVVVVVDV",
			".VVVVVVVVGGGGVVVVVVDDV",
			".VVVVVVVVVGGVVVVVVVDDV",
			".VVVVVVVVVVVVVVVVVVDDDV",
			"VVVVVVVVVVVVVVVVVVVDDDDV",
			"VDDVVVDDVVVVDDVVVDDDDDDV",
		],
	},
	"env_var_hoarder": {
		"name": "ENV VAR HOARDER", "sig": Color("#ffd0e8"), "accent": Color("#c8ff3a"),
		"colors": {"W": Color("#fffaf6"), "P": Color("#ff9ec8"), "K": Color("#1a1420"), "H": Color("#ffffff"), "B": Color("#c2306a"), "b": Color("#7a1a40"), "S": Color("#e8ff6a"), "s": Color("#9acc2a"), "F": Color("#ffd0e8")},
		"rows": [
			"..PPP.......PPP",
			".PPPPP.....PPPPP",
			".PPWPP.....PPWPP...S",
			"..PWWWWWWWWWWWP...SSs",
			"...WWWWWWWWWWW...SSs",
			"..WKKKWWWWWKKKW.SSs.S",
			"..KWWWKWWWKWWWKSSs.SS",
			"..KWHWKKKKKWHWK.Ss.SSs",
			"..KWWWKWWWKWWWK.s.SSs",
			"..WKKKWWWWWKKKW..SSs",
			"...WWWWWPPWWWWW.SSs",
			".BBWWBBBBBBBBWWBBBBBB",
			".BBBBBBBBFFFBBBBBBBBBb",
			".BBBBBBBBFKFBBBBBBBBBbb",
			".BBBBBBBBFFFBBBBBBBBBb.b",
			".bBBBBBBBBBBBBBBBBBBBb.b",
			".bBBBBBBBBBBBBBBBBBBBbb",
			".bbBBBBBBBBBBBBBBBBBBb",
			"..bbbbbbbbbbbbbbbbbbb",
		],
	},
	"zombie_process": {
		"name": "ZOMBIE PROCESS", "sig": Color("#7dffb0"), "tilt": true,
		"colors": {"G": Color("#7dffb0"), "g": Color("#3aa070"), "K": Color("#06140c"), "Z": Color("#d8ffe6"), "A": Color("#7dffb0"), "W": Color("#f0f0f0")},
		"rows": [
			"..........A",
			".........A",
			"........A",
			"..GGGGGGGGGGGGGGGG",
			"..GKKKKKKKKKKKKKKGg",
			"..GKKKKKKKKKKKKKKGgg",
			"..GKKZZZZZZZZZKKKGgg",
			"..GKKKKKKKKZZKKKKGgg",
			"..GKKKKKKZZKKKKKKGgg",
			"..GKKKKZZKKKKKKKKGgg",
			"..GKKKZZZZZZZZZKKGgg",
			"..GKKKKKKKKKKKKKKGg",
			"..GGGGGGGGGGGGGGGG",
			".......GGGGG.....WWW",
			".....GGGGGGGGG..WKWKW",
			"................WWWWW",
			".................W.W",
		],
	},
	"tls_tortoise": {
		"name": "TLS TORTOISE", "sig": Color("#ffe066"), "speed": 0.45,
		"colors": {"B": Color("#ffd23a"), "b": Color("#9a7414"), "h": Color("#fff7c8"), "S": Color("#9fd08a"), "s": Color("#5f8f4e"), "K": Color("#1a1206")},
		"rows": [
			".......bbbbbb",
			"......bb....bb",
			"......b......b",
			"......b......b",
			"....BBBBBBBBBBBB",
			"...BhhBBBBBBBBBBb",
			"...BhBBBBBBBBBBBb",
			"SSS.BBBBBKKBBBBBBb",
			"SKSSBBBBBKKBBBBBBb",
			"SSSSBBBBBBKBBBBBBb",
			".SS.BBBBBBKBBBBBBb",
			"....bBBBBBBBBBBBbb",
			".....bbbbbbbbbbbb",
			"......Ss......Ss",
			".....SSs.....SSs",
		],
	},
	"cron_cuckoo": {
		"name": "CRON CUCKOO", "sig": Color("#8fb8ff"), "bird": "cron_cuckoo_bird",
		"colors": {"W": Color("#9a6440"), "w": Color("#5a3620"), "R": Color("#c8784a"), "F": Color("#fff8f0"), "K": Color("#201010"), "D": Color("#1a0c06")},
		"rows": [
			"......ww",
			".....wRRw",
			"....wRRRRw",
			"...wRRRRRRw",
			"..wRRRRRRRRw",
			".wwwwwwwwwwww",
			"..WWWDDDDWWW",
			"..WWWDDDDWWW",
			"..WWWWWWWWWW",
			"..WWFFFFFFWW",
			"..WFFFKFFFFW",
			"..WFFFKFFFFW",
			"..WFFFKKKFFW",
			"..WFFFFFFFFW",
			"..WWFFFFFFWW",
			"..WWWWWWWWWW",
			"....w....w",
			"....w....w",
			"...www..www",
		],
	},
	"cron_cuckoo_bird": {
		"name": "", "sig": Color("#8fb8ff"),
		"colors": {"B": Color("#8fb8ff"), "b": Color("#4f78c8"), "K": Color("#0a1020"), "Y": Color("#ffe066"), "W": Color("#ffffff")},
		"rows": [
			"...BBB",
			"..BBWKYY",
			".BBBBBYY",
			"bBBBBBB",
			".bBBBB",
			"..bb",
		],
	},
	"patch_owl": {
		"name": "PATCH OWL", "sig": Color("#f4e3c1"),
		"colors": {"C": Color("#f4e3c1"), "c": Color("#b89c70"), "E": Color("#ffffff"), "K": Color("#140c04"), "O": Color("#ff9a3c"), "P": Color("#e8d0a8"), "X": Color("#8a6a48")},
		"rows": [
			"..C..........C",
			"..CC........CC",
			"..CCCCCCCCCCCC",
			".CCCCCCCCCCCCCC",
			".CCPPPPCCEEEECC",
			".CPPXPXPCEEEEEC",
			".CPPPPPPEEKKEEC",
			".CPXPXPPEEKKEEC",
			".CCPPPPCCEEEECC",
			".CCCCCCOOCCCCCC",
			".cCCCCCOOCCCCCc",
			".ccCCCCCCCCCCcc",
			"..cCCcCCcCCcCc",
			"..ccCCCCCCCCcc",
			"...ccccccccc",
			"....OO...OO",
		],
	},
	"log_moth": {
		"name": "LOG MOTH", "sig": Color("#c9b8ff"), "flutter": true,
		"colors": {"L": Color("#b8a8e8"), "l": Color("#7a6aa8"), "W": Color("#e6dcff"), "K": Color("#140a24"), "B": Color("#9a8ab0")},
		"rows": [
			"...l.........l",
			"....l.......l",
			".l..l.......l..l",
			"..ll.l.....l.ll",
			".....l.BB.l",
			"WWW...BKKB...WWW",
			"WLLWW.BBBB.WWLLW",
			"WLlLLWBBBBWLLlLW",
			"WLLlLLBBBBLLlLLW",
			".WLLLLBBBBLLLLW",
			"..WLLLBBBBLLLW",
			"..WLLlBBBBlLLW",
			".WLLLLLBBLLLLLW",
			".WLlLLW.BB.WLlLW",
			"..WWWW..B..WWWW",
		],
	},
	"ref_hound": {
		"name": "REF HOUND", "sig": Color("#f0f0f0"), "stripes": true,
		"colors": {"B": Color("#c08a58"), "b": Color("#6e4a2a"), "E": Color("#ffffff"), "K": Color("#141414"), "N": Color("#1a1010"), "W": Color("#f2f2f2"), "R": Color("#ff4a4a"), "G": Color("#d8f0ff"), "g": Color("#b8b8c8")},
		"rows": [
			"......bbbbbbbb",
			".....bBBBBBBBBb",
			"....bBBBBBBBBBBb",
			"...bbBEEBBBBEEBbb",
			"..bbbBEKBBBBEKBbbb",
			"..bbbBBBBBBBBBBbbb",
			"..bbbBBBBNNBBBBbbb",
			"..bbb.BBBNNBBB.bbb",
			"..bb...BBBBBB...bb",
			"..b....RBBBB.....b",
			"......WKWKWKWK..ggg",
			".....WWKWKWKWKW.gGGg",
			"....WWWKWKWKWKWWgGGg",
			"....BWWKWKWKWKWB.ggg",
			"....BWWKWKWKWKWB.b",
			".....WWKWKWKWKW.b",
			".....WWKWKWKWKW",
			"......KK....KK",
			".....bbb....bbb",
		],
	},
	"_generic": {
		"name": "AGENT", "sig": Color("#ffffff"),
		"colors": {"W": Color("#e8eef8"), "K": Color("#10131c"), "Y": Color("#ffe23a"), "S": Color("#9aa8c0")},
		"rows": [
			"......Y",
			"......W",
			"...WWWWWWW",
			"..WWWWWWWWW",
			"..WKKWWWKKW",
			"..WKYWWWKYW",
			"..WWWWWWWWW",
			"...WWKKKWW",
			"....WWWWW",
			"..SWWWWWWWS",
			".SSWWWWWWWSS",
			"..SWWWWWWWS",
			"...WW...WW",
			"...WW...WW",
		],
	},
}

static var _tex: Dictionary = {}  # "persona|flip" -> ImageTexture


static func key_for(persona: String) -> String:
	return persona if CAST.has(persona) else "_generic"


static func info(persona: String) -> Dictionary:
	return CAST[key_for(persona)]


static func sig(persona: String) -> Color:
	return info(persona)["sig"]


## Motion trait lookup ("speed", "tilt", "flutter", "tail", "bird").
static func trait_of(persona: String, key: String, default: Variant) -> Variant:
	return info(persona).get(key, default)


static func display_name(persona: String, fallback: String) -> String:
	var k := key_for(persona)
	return fallback if k == "_generic" else str(CAST[k]["name"])


static func grid_size(persona: String) -> Vector2i:
	var rows: Array = info(persona)["rows"]
	var w := 0
	for r in rows:
		w = maxi(w, (r as String).length())
	return Vector2i(w, rows.size())


## Build the bitmap (with 1px outline) as an Image. Pure - testable headless.
static func build_image(persona: String) -> Image:
	var inf := info(persona)
	var rows: Array = inf["rows"]
	var cols: Dictionary = inf["colors"]
	var gs := grid_size(persona)
	var img := Image.create(gs.x + 2, gs.y + 2, false, Image.FORMAT_RGBA8)
	img.fill(Color(0, 0, 0, 0))
	var solid := {}
	for y in range(rows.size()):
		var r: String = rows[y]
		for x in range(r.length()):
			var ch := r[x]
			if ch != "." and cols.has(ch):
				solid[Vector2i(x + 1, y + 1)] = cols[ch]
	for p in solid.keys():
		for d in [Vector2i(-1, 0), Vector2i(1, 0), Vector2i(0, -1), Vector2i(0, 1)]:
			var q: Vector2i = p + d
			if not solid.has(q):
				img.set_pixelv(q, OUTLINE)
	for p in solid.keys():
		img.set_pixelv(p, solid[p])
	return img


## `silhouette` = a flat dark-slate shape (not-yet-recruited crew).
static func texture(persona: String, flip: bool = false, silhouette: bool = false) -> Texture2D:
	var k := "%s|%s|%s" % [key_for(persona), flip, silhouette]
	if _tex.has(k):
		return _tex[k]
	var img := build_image(persona)
	if silhouette:
		for y in range(img.get_height()):
			for x in range(img.get_width()):
				var c := img.get_pixel(x, y)
				if c.a > 0.0:
					img.set_pixel(x, y, SILHOUETTE if c != OUTLINE else Color("#3a5a78"))
	if flip:
		img.flip_x()
	var tex := ImageTexture.create_from_image(img)
	_tex[k] = tex
	return tex
