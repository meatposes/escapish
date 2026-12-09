class_name WorldClient
extends Node
## HTTP + fixture transport for the World Contract.
##
## Web: the page origin is the server (window.location.origin, so https and
## LAN IPs carry through). If /api/world fails (or `?fixture`), it loads the
## baked res://content/world_fixture.json.
##
## Native (Linux/Windows):
##   1. `--server=URL`            -> connect there.
##   2. bundled server next to the executable (server/world_server.py and,
##      on Windows, python/python.exe; Linux uses python3 from PATH)
##                               -> spawn it on 127.0.0.1:8099 (8100..8105 if
##                                  busy; --dir <exe>/web when that exists) and
##                                  wait for it ("WAKING THE CREW..."); the
##                                  child is killed on quit.
##   3. otherwise                 -> CONNECT screen (address remembered in
##                                  user://settings.cfg).
## `--fixture` always loads the offline fixture.
##
## Live mode polls /api/events?since=<seq> every POLL_SEC and re-GETs the
## world when events arrive. Human actions POST to the chest/away endpoints;
## in fixture mode they are applied locally so the triage UI still works.

signal world_changed(model: WorldModel, events: Array)
signal action_failed(message: String)
signal reverify_verdict(chest_id: String, sealed: bool, why: String)
## state: "connecting" | "waking" | "need_connect" | "live" | "fixture"
signal status_changed(state: String, message: String)
## H28c item 7: flipped between "live" and "lost" when POLL_FAIL_LIMIT
## consecutive /api/events polls fail / recover. The rail draws the
## CONNECTION LOST - RETRYING band while "lost".
signal connection_state_changed(state: String)

const FIXTURE_PATH := "res://content/world_fixture.json"
const SETTINGS_PATH := "user://settings.cfg"
const POLL_SEC := 1.0
## H28c item 7: consecutive failed polls before the HUD reports CONNECTION LOST.
const POLL_FAIL_LIMIT := 3
## Background world refreshes are coalesced to at most one per WORLD_MIN_SEC: the crew emits events
## every second, and re-GETting + parsing the ~250 KB snapshot each time stuttered the web build.
## Your own actions still refresh at once.
const WORLD_MIN_SEC := 3.0
const LOCAL_PORT := 8099
const LOCAL_PORT_MAX := 8105
const DEFAULT_SERVER := "https://127.0.0.1:8099"
const WAKE_TRIES := 60

var base_url := ""
var source := "none"  # "live" | "fixture"
var state := "connecting"
var trust_unsafe := false  # accept self-signed TLS (native only)
var model: WorldModel = null
var feed: Array = []  # recent events, newest last
var server_pid := -1
var lan_address := ""  # H35 2b: address the bundled server reports from its default-route trick (GET /api/lan-address) - MUST win over local adapter ranking
var _scheme_retried := false  # H35 2c: the wake ladder's one-shot http<->https retry
var _local_port := LOCAL_PORT
var _lan_bind := ""  # LAN IP the bundled server is bound to ("" = loopback)
var admin_token := ""  # X-Escapish-Admin on writes (web: #admin=..., native: CONNECT screen)
## Native: the base_url whose token came from our own bundled server's config dir. Tokens are kept
## PER SERVER (ConfigFile [tokens] url=token), so connecting elsewhere never sends this one along.
var _local_token_url := ""
var settings: Dictionary = {}  # last GET /api/settings
signal settings_loaded(data: Dictionary)
## A write was refused for lack of the admin token. `retry` re-sends it.
signal admin_required(message: String, retry: Callable)
signal restarted(ok: bool)

var _poll_timer: Timer = null
var _busy_poll := false
## H28c item 7: "live" | "lost" - lost after POLL_FAIL_LIMIT failed polls,
## cleared on the next good one (see poll_outcome / _note_poll_result).
var connection_state := "live"
var _poll_fails := 0  # consecutive failed /api/events polls
var _busy_world := false
var _gen := 0
var _pending_ev: Array = []  # events waiting for the next coalesced world refresh
var _last_world_ms := -100000
var _flush_armed := false
var _full_next := false  # H39: a rejected delta forces one full fetch instead
# H41 item 1: F3 overlay accounting - world update count, last kind
# ("full"/"delta") and last response size in bytes.
var world_update_stats := {"count": 0, "kind": "", "bytes": 0}
var _seen_seq := 0  # highest event seq already delivered  # bumps on every (re)connect so stale replies are ignored


func _ready() -> void:
	_poll_timer = Timer.new()
	_poll_timer.wait_time = POLL_SEC
	_poll_timer.one_shot = false
	_poll_timer.timeout.connect(_poll)
	add_child(_poll_timer)
	boot.call_deferred()


func boot() -> void:
	admin_token = load_admin_token() if is_web() else ""  # native: per-server, set on connect / local wake
	if wants_fixture():
		load_fixture()
		return
	if is_web():
		base_url = _web_origin()
		_get_world(true)
		return
	var arg := cmdline_server()
	if arg != "":
		connect_to(arg, is_private_url(arg) or saved_trust(arg))
	elif bundled_server() != "":
		start_local_server()
	else:
		_set_state("need_connect", "")


static func is_web() -> bool:
	return OS.has_feature("web")


## Command line `--fixture` / `fixture`, or `?fixture` in the web URL.
static func wants_fixture() -> bool:
	for a in OS.get_cmdline_args() + OS.get_cmdline_user_args():
		if str(a).trim_prefix("--") == "fixture":
			return true
	if is_web():
		var q: Variant = JavaScriptBridge.eval("window.location.search + window.location.hash")
		if typeof(q) == TYPE_STRING and (q as String).find("fixture") >= 0:
			return true
	return false


static func cmdline_server() -> String:
	for a in OS.get_cmdline_args() + OS.get_cmdline_user_args():
		var s := str(a)
		if s.begins_with("--server="):
			return normalize_url(s.trim_prefix("--server="))
	return ""


static func _web_origin() -> String:
	# 4.7 web: HTTPRequest rejects bare paths - use the page origin.
	var o: Variant = JavaScriptBridge.eval("window.location.origin")
	if typeof(o) == TYPE_STRING and (o as String) != "" and (o as String) != "null":
		return o as String
	return ""


## "192.0.2.20:8099" -> "https://192.0.2.20:8099"; trims trailing "/".
static func normalize_url(u: String) -> String:
	var s := u.strip_edges().trim_suffix("/")
	if s != "" and not (s.begins_with("http://") or s.begins_with("https://")):
		s = "https://" + s
	return s


static func host_of(u: String) -> String:
	var s := u.trim_prefix("https://").trim_prefix("http://")
	s = s.get_slice("/", 0)
	if s.begins_with("["):
		return s.get_slice("]", 0).trim_prefix("[")
	return s.get_slice(":", 0)


## Private / loopback hosts default to trusting a self-signed certificate.
static func is_private_url(u: String) -> bool:
	var h := host_of(u)
	if h == "localhost" or h.begins_with("127.") or h.begins_with("10.") or h.begins_with("192.168.") or h == "::1":
		return true
	if h.begins_with("172."):
		var b := int(h.get_slice(".", 1))
		return b >= 16 and b <= 31
	return h.ends_with(".local") or h.ends_with(".lan")


## Path of world_server.py bundled next to the executable ("" if none).
static func bundled_server() -> String:
	if is_web() or OS.has_feature("editor"):
		return ""
	var dir := OS.get_executable_path().get_base_dir()
	var py := dir.path_join("server").path_join("world_server.py")
	if not FileAccess.file_exists(py):
		return ""
	if OS.get_name() == "Windows" and not FileAccess.file_exists(dir.path_join("python").path_join("python.exe")):
		return ""
	return py


static func bundled_python() -> String:
	if OS.get_name() == "Windows":
		return OS.get_executable_path().get_base_dir().path_join("python").path_join("python.exe")
	return "python3"


# ------------------------------------------------------------------ settings

static func saved_settings() -> Dictionary:
	var cf := ConfigFile.new()
	if cf.load(SETTINGS_PATH) != OK:
		# No settings file yet -> the loopback default. Trust follows the
		# default itself: a loopback (private) default is trusted; a
		# non-loopback default never would be (brief H34).
		return {"url": DEFAULT_SERVER, "trust": is_private_url(DEFAULT_SERVER)}
	var url := str(cf.get_value("server", "url", DEFAULT_SERVER))
	return {"url": url, "trust": bool(cf.get_value("server", "trust", is_private_url(url)))}


static func saved_trust(url: String) -> bool:
	var s := saved_settings()
	return str(s["url"]) == url and bool(s["trust"])


static func save_settings(url: String, trust: bool) -> void:
	var cf := ConfigFile.new()
	cf.load(SETTINGS_PATH)
	cf.set_value("server", "url", url)
	cf.set_value("server", "trust", trust)
	cf.save(SETTINGS_PATH)


## H42 item 5: the legend fold flag rides in settings.cfg [ui]. The pure
## helpers carry the rules so tests exercise them without touching
## user://settings.cfg (same pattern as the H36 recent list).

static func legend_fold_get(section: Dictionary) -> bool:
	return bool(section.get("legend_folded", false))


static func legend_fold_set(section: Dictionary, folded: bool) -> Dictionary:
	var s := section.duplicate()
	s["legend_folded"] = folded
	return s


static func saved_legend_folded() -> bool:
	var cf := ConfigFile.new()
	if cf.load(SETTINGS_PATH) != OK:
		return false
	var section: Dictionary = {}
	for k in cf.get_section_keys("ui"):
		section[k] = cf.get_value("ui", k)
	return legend_fold_get(section)


static func save_legend_folded(folded: bool) -> void:
	var cf := ConfigFile.new()
	cf.load(SETTINGS_PATH)  # keeps the [server] keys; a missing file starts empty
	var section: Dictionary = {}
	for k in cf.get_section_keys("ui"):
		section[k] = cf.get_value("ui", k)
	section = legend_fold_set(section, folded)
	cf.set_value("ui", "legend_folded", bool(section.get("legend_folded", false)))
	cf.save(SETTINGS_PATH)


# ------------------------------------------------------------------ connect

## H36: recently connected servers - newest first, max 5, stored in
## settings.cfg [recent] as one "|"-joined key. The pure helpers carry the
## rules so tests exercise them without touching user://settings.cfg.

const RECENT_MAX := 5


static func recent_add(list: Array, url: String) -> Array:
	if url.strip_edges() == "":
		return list
	var u := normalize_url(url)
	var out: Array = [u]
	for e in list:
		var s := String(e)
		if s != "" and s != u and not out.has(s):
			out.append(s)
	return out.slice(0, RECENT_MAX)


static func recent_remove(list: Array, url: String) -> Array:
	var u := normalize_url(url)
	var out: Array = []
	for e in list:
		if String(e) != u:
			out.append(String(e))
	return out


static func recent_servers() -> Array:
	if is_web():
		return []
	var cf := ConfigFile.new()
	if cf.load(SETTINGS_PATH) != OK:
		return []
	var out: Array = []
	for part in String(cf.get_value("recent", "urls", "")).split("|"):
		if part != "":
			out.append(part)
	return out


static func remember_server(url: String) -> void:
	if is_web() or url.strip_edges() == "":
		return
	var cf := ConfigFile.new()
	cf.load(SETTINGS_PATH)  # a missing file is fine: we are about to write one
	cf.set_value("recent", "urls", "|".join(recent_add(recent_servers(), url)))
	cf.save(SETTINGS_PATH)


static func forget_server(url: String) -> void:
	if is_web():
		return
	var cf := ConfigFile.new()
	cf.load(SETTINGS_PATH)
	cf.set_value("recent", "urls", "|".join(recent_remove(recent_servers(), url)))
	cf.save(SETTINGS_PATH)


func _set_state(s: String, msg: String) -> void:
	if s != state or msg != "":
		print("escapish client: %s %s" % [s, msg])  # stdout log for native/headless runs
	state = s
	status_changed.emit(s, msg)


func connect_to(url: String, trust: bool) -> void:
	_gen += 1
	_poll_timer.stop()
	base_url = normalize_url(url)
	admin_token = token_for(base_url)  # never carry another server's token across
	trust_unsafe = trust
	_busy_world = false
	_busy_poll = false
	_set_state("connecting", base_url)
	_get_world(true)


## The server's config dir (admin.token, settings.json, certs/), resolving the
## SAME dir the server picks (H37 item 2, mirrors settings.config_dir()):
## $ESCAPISH_CONFIG_DIR wins; else $XDG_CONFIG_HOME (or ~/.config)/escapish;
## if that is not usable (a root-owned ~/.config is the clean-machine case)
## fall back to $XDG_DATA_HOME (or ~/.local/share)/escapish/config.
## Windows is unchanged unless the dir is unwritable.
static func server_config_dir() -> String:
	var env := OS.get_environment("ESCAPISH_CONFIG_DIR")
	if env != "":
		return env
	var cfg_home := OS.get_environment("XDG_CONFIG_HOME")
	if cfg_home == "":
		cfg_home = _user_home().path_join(".config")
	var primary := cfg_home.path_join("escapish")
	if _config_dir_usable(primary):
		return primary
	var data_home := OS.get_environment("XDG_DATA_HOME")
	if data_home == "":
		data_home = _user_home().path_join(".local/share")
	return data_home.path_join("escapish").path_join("config")


static func _user_home() -> String:
	return OS.get_environment("USERPROFILE") if OS.get_name() == "Windows" else OS.get_environment("HOME")


## Mirrors settings._dir_usable: exists and probe-writable, or creatable.
static func _config_dir_usable(d: String) -> bool:
	if DirAccess.open(d) == null:
		return DirAccess.make_dir_recursive_absolute(d) == OK
	var probe := d.path_join(".escapish-write-probe")
	var f := FileAccess.open(probe, FileAccess.WRITE)
	if f == null:
		return false
	f.close()
	DirAccess.remove_absolute(probe)
	return true


## Native + bundled server: read the admin token the server wrote.
static func local_admin_token() -> String:
	var p := server_config_dir().path_join("admin.token")
	if not FileAccess.file_exists(p):
		return ""
	var f := FileAccess.open(p, FileAccess.READ)
	return f.get_as_text().strip_edges() if f != null else ""


## The address other PCs should use to reach this one (for LAN sharing), ""
## if nothing private exists. RANKED, not adapter order: on a test PC the
## first private IPv4 is the Hyper-V/WSL NAT adapter (172.19.80.1) which
## nobody else can reach; the real LAN address is 192.168.77.9. The bundled
## server also answers GET /api/lan-address with its default-route address
## (UDP connect trick) as a cross-check.
static func lan_ip() -> String:
	return pick_lan_ip(IP.get_local_addresses())


## Rank a local IPv4 for advertising - the FALLBACK only (the bundled
## server's default-route address wins; see chosen_lan_ip). 192.168.x =
## home LAN (0), except 192.168.122.x = libvirt virbr0 (9); 10.x =
## corporate/VPN LAN (1); 172.16-31.x = docker/WSL/Hyper-V NAT (9 -
## reachable from THIS box only, never what a peer should dial); loopback,
## link-local, IPv6, public and everything else = 9, never advertise.
## Lower wins; ties keep list order.
static func lan_ip_rank(addr: String) -> int:
	if addr.find(":") >= 0:
		return 9
	if addr.begins_with("127.") or addr.begins_with("169.254."):
		return 9
	if addr.begins_with("192.168."):
		return 9 if addr.get_slice(".", 2) == "122" else 0
	if addr.begins_with("10."):
		return 1
	return 9


## Best shareable IPv4 among addrs (Array or PackedStringArray), "" when
## nothing is private. Pure and host-independent: tests feed adapter lists
## like ["172.19.80.1", "192.168.77.9"] and pin the winner.
static func pick_lan_ip(addrs) -> String:
	var best := ""
	var best_rank := 99
	for a in addrs:
		var s := str(a)
		var r := lan_ip_rank(s)
		if r < best_rank:
			best_rank = r
			best = s
	return best if best_rank < 9 else ""


## H35 2b (steer): the address the bundled server reports from its
## default-route trick (GET /api/lan-address) MUST win whenever it is a
## usable IPv4 - local adapter ranking is only the fallback for when the
## server is unreachable or says nothing. Counter-examples that motivated
## this: libvirt virbr0 192.168.122.1 while the real LAN is 10.x; a
## corporate 10.x LAN with a home-router-style 192.168.x VPN adapter.
static func chosen_lan_ip(server_address: String, local_addrs) -> String:
	var s := server_address.strip_edges()
	if s.find(":") < 0 and _is_ipv4(s) \
			and not s.begins_with("127.") and not s.begins_with("169.254."):
		return s
	return pick_lan_ip(local_addrs)


static func _is_ipv4(s: String) -> bool:
	var parts := s.split(".")
	if parts.size() != 4:
		return false
	for p in parts:
		if not p.is_valid_int() or int(p) < 0 or int(p) > 255:
			return false
	return true


## H35 wake ladder (brief item b): one step of the boot wait, so the client
## never spins on a scheme mismatch or a dead process. Returns:
##   "exit" - the bundled process died: the caller moves to the next port
##   "wait" - still booting (TCP not up), attempts remain: keep waiting
##   "https" - TCP is up but HTTP is silent: retry ONCE with https
##   "THE LOCAL SERVER DID NOT ANSWER" - attempts exhausted, nothing listening
##   "THE LOCAL SERVER IS LISTENING BUT ANSWERED NEITHER HTTP NOR HTTPS (STALE BUNDLED SERVER?)"
##     - TCP up, both schemes silent: a definite reason for the connect screen
static func wake_step(process_alive: bool, tcp_up: bool, scheme: String, attempt: int, max_attempts: int) -> String:
	if not process_alive:
		return "exit"
	if attempt >= max_attempts - 1:
		return "THE LOCAL SERVER DID NOT ANSWER"
	if tcp_up:
		if scheme == "http":
			return "https"
		return "THE LOCAL SERVER IS LISTENING BUT ANSWERED NEITHER HTTP NOR HTTPS (STALE BUNDLED SERVER?)"
	return "wait"


## The server.running marker the bundled server writes into the config dir
## (pid, port, scheme, bind). Garbage or a marker without a pid is NEVER
## trusted -> {}.
static func parse_server_info(text: String) -> Dictionary:
	var parsed: Variant = JSON.parse_string(text)
	if parsed is Dictionary:
		var d: Dictionary = parsed
		if d.has("pid"):
			# Godot's JSON turns every number into a float; pid/port are
			# integers - normalise so callers (and tests) see ints.
			if d.has("port"):
				d["port"] = int(d["port"])
			d["pid"] = int(d["pid"])
			return d
	return {}


## The URL the client itself uses for a server: the marker's scheme is
## authoritative; a wildcard bind means the server is on this machine, so
## talk to it over loopback.
static func server_url(scheme: String, bind: String, port: int) -> String:
	var host := bind
	if host == "0.0.0.0" or host == "":
		host = "127.0.0.1"
	elif host == "::":
		host = "[::1]"
	return scheme + "://" + host + ":" + str(port)


## Pids to stop when quitting: the pid we started (if we have one), plus the
## marker's pid - a Windows restart self-restart detached a COPY of the
## server, so both can be alive and both must die. current_pid <= 0 = we
## lost our own record (restart case): only the marker is known.
static func server_stop_pids(current_pid: int, info: Dictionary) -> Array:
	var pids: Array = []
	if current_pid > 0:
		pids.append(current_pid)
	var marker_pid := int(info.get("pid", 0))
	if marker_pid > 0 and not pids.has(marker_pid):
		pids.append(marker_pid)
	return pids


## Brief item d: the MULTIPLAYER share section may only act on OUR OWN
## bundled server. Returns "" when it may act, else the reason (shown on the
## page). has_bundled_server = this client actually started the local server;
## is_local = the world we are talking to is that same local server.
static func lan_share_gate(has_bundled_server: bool, is_local: bool) -> String:
	if not has_bundled_server:
		return "NO BUNDLED SERVER on this machine - LAN share would change nothing here (you are on someone else's server)."
	if not is_local:
		return "ANOTHER SERVER: you are connected to a different machine's Escapish, not the one bundled with this client."
	return ""


## Host part of a base_url (no scheme, port or path) - pure so the item-d
## gate is testable headless.
static func url_host(url: String) -> String:
	var rest := url.strip_edges()
	if rest.find("://") >= 0:
		rest = rest.get_slice("://", 1)
	var end := rest.length()
	for c in ["/", "?", "#", ":"]:
		var j := rest.find(c)
		if j >= 0 and j < end:
			end = j
	return rest.substr(0, end)


## Brief item d: is this URL one of OUR OWN servers? Loopback always is
## (that is the bundled server on this machine); a LAN host only when it is
## one of the addresses this PC actually holds.
static func url_is_own(url: String, own_addrs: Array) -> bool:
	var host := url_host(url)
	return host == "127.0.0.1" or host == "localhost" or host == "::1" or own_addrs.has(host)


static func cert_paths() -> Array:
	var d := server_config_dir().path_join("certs")
	return [d.path_join("escapish.crt"), d.path_join("escapish.pem")]


## Seconds -> ASN.1 UTC time "YYYYMMDDHHMMSS" (what generate_self_signed_certificate takes).
static func _asn1_time(t: int) -> String:
	return Time.get_datetime_string_from_unix_time(t, true).replace("-", "").replace(":", "").replace(" ", "")


## Mint a self-signed cert + key for LAN HTTPS. The CN is this PC's LAN
## address and the cert is valid 2 years from now. Godot's API cannot add
## subjectAltNames, so browsers show the usual self-signed warning (accept
## once). -> "" or an error.
static func mint_lan_cert(cn_override: String = "") -> String:
	var paths := cert_paths()
	DirAccess.make_dir_recursive_absolute(str(paths[0]).get_base_dir())
	var c := Crypto.new()
	var key := c.generate_rsa(2048)
	# H35 2b: share picks the bind address first (the server-reported answer
	# wins); the cert CN must be that same address, not whatever local
	# ranking finds at mint time.
	var cn := cn_override if cn_override != "" else (lan_ip() if lan_ip() != "" else "escapish")
	var now := Time.get_unix_time_from_system()
	var cert := c.generate_self_signed_certificate(key, "CN=%s,O=Escapish,C=XX" % cn, _asn1_time(now), _asn1_time(now + 2 * 365 * 86400))
	if cert.save(str(paths[0])) != OK or key.save(str(paths[1])) != OK:
		return "could not write the certificate to " + str(paths[0]).get_base_dir()
	return ""


func lan_share_enabled() -> bool:
	var cf := ConfigFile.new()
	return cf.load(SETTINGS_PATH) == OK and bool(cf.get_value("server", "lan_share", false))


## Native + bundled: restart the bundled server bound to the LAN with HTTPS
## (on=true) or back on loopback (on=false). Remembered for next launch.
func set_lan_share(on: bool) -> String:
	if bundled_server() == "":
		return "only for the bundled local server"
	# H35 2b (steer): the address the bundled server reports from its
	# default-route trick wins; local ranking is only the fallback. Bind AND
	# cert CN follow it, so the OPEN line and the listener never disagree.
	var target := chosen_lan_ip(lan_address, [lan_ip()])
	if on:
		if target == "":
			return "no private LAN address found on this PC"
		var paths := cert_paths()
		if not (FileAccess.file_exists(str(paths[0])) and FileAccess.file_exists(str(paths[1]))):
			var err := mint_lan_cert(target)
			if err != "":
				return err
	var cf := ConfigFile.new()
	cf.load(SETTINGS_PATH)
	cf.set_value("server", "lan_share", on)
	cf.save(SETTINGS_PATH)
	stop_local_server()
	start_local_server(_local_port, target if on else "")
	return ""


## Argv for the bundled server on `port` (adds --dir <exe>/web if present).
static func local_server_args(py: String, port: int, lan: String = "") -> PackedStringArray:
	var args := PackedStringArray([py, str(port), "--bind", lan if lan != "" else "127.0.0.1"])
	if lan != "":
		var paths := cert_paths()
		args.append_array(["--tls-cert", str(paths[0]), "--tls-key", str(paths[1])])
	var web := OS.get_executable_path().get_base_dir().path_join("web")
	if DirAccess.dir_exists_absolute(web):
		args.append_array(["--dir", web])
	return args


func start_local_server(port: int = LOCAL_PORT, lan_bind_override: String = "") -> void:
	var py := bundled_server()
	if py == "":
		_set_state("need_connect", "NO BUNDLED SERVER NEXT TO THE GAME")
		return
	if server_pid >= 0 and OS.is_process_running(server_pid):
		port = _local_port
	else:
		# H35 2b: set_lan_share passes the chosen address (server-reported
		# answer wins); without an override the old ranking still applies.
		_lan_bind = lan_bind_override if lan_bind_override != "" else (lan_ip() if lan_share_enabled() else "")
		server_pid = OS.create_process(bundled_python(), local_server_args(py, port, _lan_bind))
		_local_port = port
	if server_pid < 0:
		_set_state("need_connect", "COULD NOT START THE LOCAL SERVER (%s)" % bundled_python())
		return
	_gen += 1
	_scheme_retried = false  # H35 2c: fresh ladder for a fresh server
	_poll_timer.stop()
	base_url = ("https://%s:%d" % [_lan_bind, port]) if _lan_bind != "" else "http://127.0.0.1:%d" % port
	trust_unsafe = _lan_bind != ""
	_set_state("waking", "")
	_wake(0, _gen)


func _wake(attempt: int, gen: int) -> void:
	if gen != _gen:
		return
	_request(base_url + "/api/world", HTTPClient.METHOD_GET, "", func(ok: bool, text: String, _c: int) -> void:
		if gen != _gen:
			return
		var m: WorldModel = WorldModel.parse_text(text) if ok else null
		if m != null:
			var tok := local_admin_token()
			if tok != "":
				admin_token = tok  # our own bundled server: we are its admin
				_local_token_url = base_url
			if server_pid >= 0:
				fetch_lan_address()  # H35 2b: the server's default-route answer wins
			_go_live(m)
			return
		_h35_wake_step(attempt, gen))


## H35 2c: the wake ladder's failure path. wake_step() decides (pure,
## tested): we own a dead process -> next port; nothing listening -> keep
## waiting; listening but silent -> flip the scheme ONCE and retry; else a
## definite reason for the connect screen.
func _h35_wake_step(attempt: int, gen: int) -> void:
	if server_pid >= 0 and not OS.is_process_running(server_pid):
		# exited early (port taken?) - try the next port
		server_pid = -1
		if _local_port < LOCAL_PORT_MAX:
			start_local_server(_local_port + 1)
		else:
			_set_state("need_connect", "THE LOCAL SERVER EXITED (PORTS %d-%d BUSY?)" % [LOCAL_PORT, LOCAL_PORT_MAX])
		return
	var scheme := "https" if base_url.begins_with("https://") else "http"
	_probe_liveness(base_url + "/api/world", scheme, attempt, gen)


## H35 2c: does the port answer at all? CANT_CONNECT/CANT_RESOLVE = nothing
## listening (still booting) -> the ladder keeps waiting; anything else =
## TCP up but our HTTP exchange failed -> a scheme question.
func _probe_liveness(url: String, scheme: String, attempt: int, gen: int) -> void:
	var h := HTTPRequest.new()
	h.timeout = 3.0
	h.accept_gzip = not is_web()
	if trust_unsafe and url.begins_with("https://"):
		h.set_tls_options(TLSOptions.client_unsafe())
	add_child(h)
	# GDScript 4.7 pitfall: a match whose last branch closes the enclosing
	# call's paren will not parse - the decision lives in _probe_done instead.
	h.request_completed.connect(func(result: int, _code: int, _hd: PackedStringArray, _b: PackedByteArray) -> void:
		_probe_done(result, h, scheme, attempt, gen))
	var err := h.request(url)
	if err != OK:
		h.queue_free()
		status_changed.emit("waking", "%d" % (attempt + 1))
		get_tree().create_timer(1.0).timeout.connect(func() -> void: _wake(attempt + 1, gen))


## H35 2c: the probe's verdict, fed to the (pure, tested) wake_step ladder.
func _probe_done(result: int, h: HTTPRequest, scheme: String, attempt: int, gen: int) -> void:
	h.queue_free()
	if gen != _gen:
		return
	# CANT_CONNECT/CANT_RESOLVE = nothing listening (still booting) -> keep
	# waiting; anything else = TCP up but our HTTP exchange failed.
	var tcp_up := result != HTTPRequest.RESULT_CANT_CONNECT and result != HTTPRequest.RESULT_CANT_RESOLVE
	var step := wake_step(true, tcp_up, scheme, attempt, WAKE_TRIES)
	match step:
		"wait":
			status_changed.emit("waking", "%d" % (attempt + 1))
			get_tree().create_timer(1.0).timeout.connect(func() -> void: _wake(attempt + 1, gen))
		"https":
			if _scheme_retried:
				_set_state("need_connect", step)
			else:
				_scheme_retried = true
				base_url = flip_scheme(base_url)
				status_changed.emit("waking", "RETRYING ON THE OTHER SCHEME")
				_wake(attempt, gen)
		_:
			_set_state("need_connect", step)


## H35 2c: http:// <-> https:// with the host:port untouched.
static func flip_scheme(url: String) -> String:
	if url.begins_with("https://"):
		return "http://" + url.substr(8)
	return "https://" + url.substr(7)


## H35 2b (steer): ask the bundled server which address it would use (the
## default-route trick behind GET /api/lan-address). That answer MUST win
## over local adapter ranking; ranking is only the fallback when the server
## is unreachable or says nothing (see chosen_lan_ip).
func fetch_lan_address() -> void:
	if base_url == "":
		return
	var gen := _gen
	_request(base_url.trim_suffix("/") + "/api/lan-address", HTTPClient.METHOD_GET, "", func(ok: bool, text: String, _c: int) -> void:
		if gen != _gen or not ok:
			return
		var d: Variant = JSON.parse_string(text)
		if typeof(d) == TYPE_DICTIONARY:
			lan_address = str((d as Dictionary).get("address", "")))


func stop_local_server() -> void:
	# H35 item c: a Windows restart re-spawns the server as a detached COPY,
	# so server_pid can name a dead process while the real server lives on
	# under the pid in the server.running marker. Kill every pid we can
	# account for (ours first, the marker's second; deduped by the pure
	# function). The marker is only consulted when WE started a server: a
	# manual ./start.sh shares the config dir and its record stays untouched.
	if server_pid < 0:
		return
	var info := parse_server_info(read_server_marker())
	for pid: int in server_stop_pids(server_pid, info):
		OS.kill(pid)
	server_pid = -1


## The server.running marker's text (config dir), or "" when absent.
static func read_server_marker() -> String:
	var p := server_config_dir().path_join("server.running")
	if not FileAccess.file_exists(p):
		return ""
	var f := FileAccess.open(p, FileAccess.READ)
	if f == null:
		return ""
	return f.get_as_text()


func _notification(what: int) -> void:
	if what == NOTIFICATION_WM_CLOSE_REQUEST or what == NOTIFICATION_PREDELETE:
		stop_local_server()


func _exit_tree() -> void:
	stop_local_server()


func _go_live(m: WorldModel) -> void:
	print("escapish client: world seq %d, %d districts, %d agents" % [m.seq(), m.districts.size(), m.agents.size()])
	source = "live"
	_seen_seq = m.seq()
	# H28c item 7: a world fetch that just succeeded proves the link is up -
	# clear any CONNECTION LOST left over from an earlier session (a world
	# GET counts as a good poll).
	_note_poll_result(true)
	_poll_timer.start()
	if not is_web() and server_pid < 0:
		save_settings(base_url, trust_unsafe)
	remember_server(base_url)  # H36: a server we actually reached is a recent server
	_set_state("live", base_url)
	_set_model(m, [])


func load_fixture() -> void:
	source = "fixture"
	_poll_timer.stop()
	var f := FileAccess.open(FIXTURE_PATH, FileAccess.READ)
	if f == null:
		push_warning("world fixture missing")
		return
	var m := WorldModel.parse_text(f.get_as_text())
	if m != null:
		_set_state("fixture", "")
		_set_model(m, [])


func _set_model(m: WorldModel, events: Array) -> void:
	model = m
	world_changed.emit(m, events)


## H41 item 1: record one world update for the F3 overlay.
func _note_world_update(kind: String, bytes: int) -> void:
	world_update_stats["count"] = int(world_update_stats["count"]) + 1
	world_update_stats["kind"] = kind
	world_update_stats["bytes"] = bytes


## cb(ok: bool, body: String, code: int)
func _request(url: String, method: int, body: String, cb: Callable, timeout: float = 20.0) -> void:
	var h := HTTPRequest.new()
	h.timeout = timeout
	# Web: the browser's fetch already un-gzips the body but Godot still sees
	# Content-Encoding: gzip and decompresses again -> RESULT_BODY_DECOMPRESS_FAILED
	# -> silent fallback to the offline fixture. Let the browser do it alone.
	h.accept_gzip = not is_web()
	add_child(h)
	if trust_unsafe and url.begins_with("https://"):
		h.set_tls_options(TLSOptions.client_unsafe())
	h.request_completed.connect(func(result: int, code: int, _hd: PackedStringArray, data: PackedByteArray) -> void:
		h.queue_free()
		# web fetch bodies can carry trailing NULs - cut at the first one
		var nul := data.find(0)
		var raw := data.slice(0, nul) if nul >= 0 else data
		if not (result == HTTPRequest.RESULT_SUCCESS and code >= 200 and code < 300):
			print("escapish http: %s -> result=%d code=%d bytes=%d" % [url, result, code, data.size()])
		cb.call(result == HTTPRequest.RESULT_SUCCESS and code >= 200 and code < 300, raw.get_string_from_utf8(), code))
	var headers := request_headers(admin_token)
	var err := h.request(url, headers, method, body)
	if err != OK:
		h.queue_free()
		cb.call(false, "", 0)


func _get_world(first: bool, events: Array = []) -> void:
	if _busy_world:
		return
	_busy_world = true
	var gen := _gen
	# H39: background refreshes ride /api/world?since=<seq> deltas - a full
	# snapshot is only fetched on first load, after a rejected delta, or when
	# the server's ring no longer holds our base (it answers without "full":
	# false, i.e. a whole snapshot).
	var delta := not first and not _full_next and model != null
	if not delta:
		_full_next = false
	var url := WorldModel.world_delta_url(base_url, model.seq()) if delta else base_url + "/api/world"
	_request(url, HTTPClient.METHOD_GET, "", func(ok: bool, text: String, _c: int) -> void:
		if gen != _gen:
			return
		_busy_world = false
		var d: Variant = JSON.parse_string(text) if ok else null
		if delta and typeof(d) == TYPE_DICTIONARY and (d as Dictionary).get("full", true) == false:
			if model != null and model.apply_delta(d as Dictionary):
				_note_world_update("delta", text.length())
				_set_model(model, events)
				return
			# H39: delta rejected (garbled or stale): one full fetch instead.
			_full_next = true
			_get_world(false, events)
			return
		var m: WorldModel = WorldModel.parse_text(text) if ok else null
		if m == null:
			if first:
				# H28c item 8: a different-version snapshot is not "server down" -
				# say the client needs an update instead of the offline fallback.
				var skew := WorldModel.reject_reason(text) if ok else ""
				if skew != "":
					_set_state("need_connect", skew)
				elif is_web():
					load_fixture()
				else:
					_set_state("need_connect", "NO WORLD SERVER ANSWERED AT %s" % base_url)
			return
		if first:
			_note_world_update("full", text.length())
			_go_live(m)
			return
		_note_world_update("full", text.length())
		_set_model(m, events))


func _poll() -> void:
	if source != "live" or _busy_poll or model == null:
		return
	_busy_poll = true
	var gen := _gen
	_request(WorldModel.events_url(base_url, maxi(model.seq(), _seen_seq)), HTTPClient.METHOD_GET, "", func(ok: bool, text: String, _c: int) -> void:
		if gen != _gen:
			return
		_busy_poll = false
		# H28c item 7: record every outcome - a silently-failing poll used to
		# look exactly like a healthy one with nothing to report.
		var d: Variant = JSON.parse_string(text) if ok else null
		var good := typeof(d) == TYPE_DICTIONARY
		_note_poll_result(good)
		if not good:
			return
		var ev: Variant = (d as Dictionary).get("events", [])
		if typeof(ev) == TYPE_ARRAY and not (ev as Array).is_empty():
			# a poll can race the world re-GET: keep only events not seen yet
			var fresh: Array = []
			for e in ev as Array:
				var sq := int((e as Dictionary).get("seq", 0))
				if sq > _seen_seq:
					fresh.append(e)
					_seen_seq = sq
			if fresh.is_empty():
				return
			feed.append_array(fresh)
			while feed.size() > 40:
				feed.pop_front()
			_queue_world(fresh))


## H28c item 7: record one poll outcome. POLL_FAIL_LIMIT consecutive failures
## flip connection_state to "lost" (the rail shows CONNECTION LOST - RETRYING);
## the first good poll flips it back. The counting itself is the pure
## poll_outcome() so it can be unit-tested headlessly (test_blueprint.gd).
func _note_poll_result(good: bool) -> void:
	var r: Dictionary = poll_outcome(good, _poll_fails)
	_poll_fails = int(r["fails"])
	var st := str(r["state"])
	if st == connection_state:
		return
	connection_state = st
	connection_state_changed.emit(st)


## Coalesce background refreshes (see WORLD_MIN_SEC).
func _queue_world(fresh: Array) -> void:
	_pending_ev.append_array(fresh)
	var wait := refresh_wait(Time.get_ticks_msec(), _last_world_ms)
	if wait <= 0.0:
		_flush_world(_gen)
	elif not _flush_armed and is_inside_tree():
		_flush_armed = true
		var gen := _gen
		get_tree().create_timer(wait).timeout.connect(func() -> void: _flush_world(gen))


func _flush_world(gen: int) -> void:
	_flush_armed = false
	if gen != _gen or _pending_ev.is_empty():
		_pending_ev.clear()
		return
	var ev := _pending_ev
	_pending_ev = []
	_last_world_ms = Time.get_ticks_msec()
	_get_world(false, ev)


## H28c item 7: pure consecutive-failure counter for the event poll. A good
## poll resets the counter; each failed poll adds one. `limit` consecutive
## failures flip the connection to "lost". Pure, for tests.
static func poll_outcome(ok: bool, prev_fails: int, limit: int = POLL_FAIL_LIMIT) -> Dictionary:
	var fails := 0 if ok else (prev_fails + 1)
	return {"fails": fails, "state": "lost" if fails >= limit else "live"}


## Seconds until the next background refresh may run (<= 0: now). Pure, for tests.
static func refresh_wait(now_ms: int, last_ms: int) -> float:
	return WORLD_MIN_SEC - float(now_ms - last_ms) / 1000.0


## Human chest action. `on_done(ok: bool)`.
func chest_action(chest_id: String, action: String, justification: String = "", on_done: Callable = Callable()) -> void:
	var chest: Dictionary = model.chests.get(chest_id, {"id": chest_id}) if model != null else {"id": chest_id}
	var req := WorldModel.chest_request_for(base_url, chest, action, justification)
	if not bool(req.get("ok", false)):
		action_failed.emit(str(req.get("error", "")))
		if on_done.is_valid():
			on_done.call(false, str(req.get("error", "")), 0)
		return
	if source != "live":
		var ok := model != null and model.apply_chest_action_locally(chest_id, action, justification)
		if ok:
			_set_model(model, [])
		if on_done.is_valid():
			on_done.call(ok, "", 0)
		return
	# Optimistic local update so the UI reacts instantly; the re-GET settles it.
	if model != null:
		model.apply_chest_action_locally(chest_id, action, justification)
	_request(str(req["url"]), HTTPClient.METHOD_POST, str(req["body"]), func(ok: bool, text: String, code: int) -> void:
		# H30 item 4: reverify's verdict (sealed / still_open + why) lives in the
		# POST body; the status re-GET below cannot see it, so capture it here.
		var verdict: Dictionary = {}
		if ok and action == "reverify":
			var vd: Variant = JSON.parse_string(text) if text != "" else null
			verdict = vd as Dictionary if typeof(vd) == TYPE_DICTIONARY else {}
		if ok or code >= 400:
			var err := error_text(ok, code, text)
			if not ok:
				action_failed.emit(err)
				# H28c item 5: hand the parsed body over so the structured
				# "code": "admin_required" is checked first (prose is the fallback).
				var reply: Dictionary = {}
				var rd: Variant = JSON.parse_string(text) if text.strip_edges().begins_with("{") else null
				if typeof(rd) == TYPE_DICTIONARY:
					reply = rd as Dictionary
				if needs_admin(code, err, reply):
					admin_required.emit(err, func() -> void: chest_action(chest_id, action, justification, on_done))
			_get_world(false)
			if on_done.is_valid():
				on_done.call(ok, err, code)
			return
		# No answer (timeout / dropped): the server may still have applied it.
		# Re-read the world and only report a failure if the chest didn't change.
		_request(base_url + "/api/world", HTTPClient.METHOD_GET, "", func(ok2: bool, text: String, _c2: int) -> void:
			var m: WorldModel = WorldModel.parse_text(text) if ok2 else null
			var applied := false
			if m != null:
				for c in m.chest_list():
					var cd: Dictionary = c
					if str(cd.get("id", "")) == chest_id:
						if action == "reverify":
							# H30 item 4: a verdict in the POST body IS the answer.
							applied = not verdict.is_empty()
						else:
							applied = WorldModel.status_after(action) == str(cd.get("status", ""))
			_set_model(m, [])
			if not applied:
				action_failed.emit("no answer from the server - try again")
			if on_done.is_valid():
				on_done.call(applied, "" if applied else "no answer from the server - try again", 0)
			if action == "reverify" and not verdict.is_empty():
				reverify_verdict.emit(chest_id, str(verdict.get("outcome", "")) == "sealed", str(verdict.get("why", "")))))


## Ask the crew about a chest. on_done(ok, answer, persona, error). Slow
## (LLM): 10-40 s is normal, so the timeout is generous.
func ask(chest_id: String, question: String, on_done: Callable) -> void:
	var req := WorldModel.ask_request(base_url, chest_id, question)
	if not bool(req.get("ok", false)):
		on_done.call(false, "", "", str(req.get("error", "")))
		return
	if source != "live":
		var c: Dictionary = model.chests.get(chest_id, {}) if model != null else {}
		var who: Dictionary = model.guess_answerer(c) if model != null else {}
		var ans := "**Offline demo** - the brain is not connected, so here is the field manual:\n\n- %s\n- Then press `I FIXED IT` and the crew will re-verify." % str(c.get("fix", "No fix recorded."))
		get_tree().create_timer(1.6).timeout.connect(func() -> void:
			on_done.call(true, ans, str(who.get("persona", "")), ""))
		return
	_request(str(req["url"]), HTTPClient.METHOD_POST, str(req["body"]), func(ok: bool, text: String, code: int) -> void:
		var d: Variant = JSON.parse_string(text) if text != "" else null
		var dd: Dictionary = d as Dictionary if typeof(d) == TYPE_DICTIONARY else {}
		if ok and dd.has("answer"):
			on_done.call(true, str(dd.get("answer", "")), str(dd.get("persona", "")), "")
		else:
			var err := str(dd.get("error", ""))
			if err == "":
				err = "HTTP %d" % code if code > 0 else "no reply (timeout or connection lost)"
			on_done.call(false, "", str(dd.get("persona", "")), err), 90.0)


## POST /api/peers/<id>/<pair|approve|reject|unpair>. on_done(ok).
func peer_action(peer_id: String, action: String, on_done: Callable = Callable()) -> void:
	var req := WorldModel.peer_request(base_url, peer_id, action)
	if not bool(req.get("ok", false)):
		if on_done.is_valid():
			on_done.call(false)
		return
	if source != "live":
		_apply_peer_locally(peer_id, action)
		if on_done.is_valid():
			on_done.call(true)
		return
	call_api(req, func(ok: bool, d: Dictionary, code: int) -> void:
		if not ok and not needs_admin(code, str(d.get("error", "")), d):
			action_failed.emit(str(d.get("error", "")))
		_get_world(false)
		if on_done.is_valid():
			on_done.call(ok))


func _apply_peer_locally(peer_id: String, action: String) -> void:
	var p := model.peer_by_id(peer_id) if model != null else {}
	if p.is_empty():
		return
	match action:
		"pair":
			p["state"] = "outgoing"
			p["code"] = "%06d" % (abs(hash(peer_id)) % 1000000)
		"approve":
			p["i_approved"] = true
			if bool(p.get("they_approved", false)):
				p["state"] = "paired"
				p["code"] = null
		"reject", "unpair":
			p["state"] = "seen"
			p["code"] = null
			p["i_approved"] = false
			p["they_approved"] = false
	_set_model(model, [])


## POST /api/proposals/<id>/decide {choice}. on_done(ok).
func decide(proposal_id: String, choice: String, on_done: Callable = Callable()) -> void:
	var req := WorldModel.decide_request(base_url, proposal_id, choice)
	if not bool(req.get("ok", false)):
		if on_done.is_valid():
			on_done.call(false, str(req.get("error", "")), 0)
		return
	if source != "live":
		if model != null:
			var qs := model.questions()
			for i in range(qs.size() - 1, -1, -1):
				if str((qs[i] as Dictionary).get("id", "")) == proposal_id:
					qs.remove_at(i)
			var pr := model.proposal(proposal_id)
			if not pr.is_empty():
				pr["status"] = "denied" if choice == "deny" else "approved"
				pr["decision"] = {"by": "you", "choice": choice, "t": model.now()}
			_set_model(model, [])
		if on_done.is_valid():
			on_done.call(true, "", 200)
		return
	call_api(req, func(ok: bool, d: Dictionary, code: int) -> void:
		var err := str(d.get("error", ""))
		if ok or code > 0:
			_get_world(false)
			if on_done.is_valid():
				on_done.call(ok, err, code)
			return
		# No answer: it may still have been applied - re-read before reporting.
		_request(base_url + "/api/world", HTTPClient.METHOD_GET, "", func(ok2: bool, text: String, _c2: int) -> void:
			var m: WorldModel = WorldModel.parse_text(text) if ok2 else null
			var applied := false
			if m != null:
				applied = str(m.proposal(proposal_id).get("status", "awaiting_you")) != "awaiting_you"
				_set_model(m, [])
			if on_done.is_valid():
				on_done.call(applied, "" if applied else err, 200 if applied else 0)))


## H42 item 2: re-ask the Referee after a failed ruling (server: Proposals.rerule).
func rerule(proposal_id: String, on_done: Callable = Callable()) -> void:
	var req := WorldModel.rerule_request(base_url, proposal_id)
	if not bool(req.get("ok", false)):
		if on_done.is_valid():
			on_done.call(false, str(req.get("error", "")), 0)
		return
	if source != "live":
		if model != null:
			var pr := model.proposal(proposal_id)
			if not pr.is_empty():
				pr["status"] = "researching"
				_set_model(model, [])
		if on_done.is_valid():
			on_done.call(true, "", 200)
		return
	call_api(req, func(ok: bool, d: Dictionary, code: int) -> void:
		var err := str(d.get("error", ""))
		if ok or code > 0:
			_get_world(false)
			if on_done.is_valid():
				on_done.call(ok, err, code)
			return
		# No answer: it may still have been re-queued - re-read before reporting.
		_request(base_url + "/api/world", HTTPClient.METHOD_GET, "", func(ok2: bool, text: String, _c2: int) -> void:
			var m: WorldModel = WorldModel.parse_text(text) if ok2 else null
			var moved := false
			if m != null:
				moved = str(m.proposal(proposal_id).get("status", "awaiting_you")) != "awaiting_you"
				_set_model(m, [])
			if on_done.is_valid():
				on_done.call(moved, "" if moved else err, 200 if moved else 0)))


# ------------------------------------------------------------------ errors & headers

## Headers for every request. The admin token rides on all of them: writes
## need it, and GET /api/world reports settings_meta.can_edit per request.
static func request_headers(token: String) -> PackedStringArray:
	var h := PackedStringArray(["Content-Type: application/json", "Accept: application/json"])
	if token.strip_edges() != "":
		h.append("X-Escapish-Admin: " + token.strip_edges())
	return h


## The server's own words for a failed call ("" when it succeeded).
## Parses the JSON body even on 4xx/5xx; a generic retry message only for
## real timeouts / dropped connections (code 0).
static func error_text(ok: bool, code: int, body: String) -> String:
	if ok:
		return ""
	var d: Variant = JSON.parse_string(body) if body.strip_edges().begins_with("{") else null
	if typeof(d) == TYPE_DICTIONARY:
		var dd: Dictionary = d
		if str(dd.get("error", "")) != "":
			return str(dd["error"])
		if typeof(dd.get("errors", null)) == TYPE_DICTIONARY and not (dd["errors"] as Dictionary).is_empty():
			var parts: PackedStringArray = []
			for k in (dd["errors"] as Dictionary).keys():
				parts.append(("%s: %s" % [k, dd["errors"][k]]) if str(k) != "_" else str(dd["errors"][k]))
			return "; ".join(parts)
	if code == 0:
		return "no answer from the server - try again"
	return "the server answered HTTP %d" % code


## True when the refusal means "an admin token is needed". Servers tag those
## with the structured "code": "admin_required" (H28 item 5) - that wins. The
## 403 + "admin" prose match stays as the fallback for older servers that only
## send prose. `reply` is the parsed JSON body when the caller has one; the
## default {} keeps existing two-argument calls working.
static func needs_admin(code: int, message: String, reply: Dictionary = {}) -> bool:
	if str(reply.get("code", "")) == "admin_required":
		return true
	return code == 403 and message.to_lower().find("admin") >= 0

## Chest actions that write to the world (the admin-lock gate, WS-1): fix/accept change
## shared state, so a read-only (can_edit=false) client locks them and offers the admin
## prompt. "open" and "ask" are triage reads - they stay open to everyone.
static func chest_writes(action: String) -> bool:
	return action in ["fix", "accept"]


# ------------------------------------------------------------------ admin token

## Web: take #admin=<token> from the URL (then strip it from the address
## bar) and keep it in localStorage. Native: user://settings.cfg.
static func load_admin_token() -> String:
	if is_web():
		var h: Variant = JavaScriptBridge.eval("window.location.hash")
		if typeof(h) == TYPE_STRING and (h as String).find("admin=") >= 0:
			var tok := (h as String).get_slice("admin=", 1).get_slice("&", 0).uri_decode().strip_edges()
			if tok != "":
				JavaScriptBridge.eval("try{localStorage.setItem('escapish.admin', %s)}catch(e){}" % JSON.stringify(tok))
				JavaScriptBridge.eval("history.replaceState(null, '', window.location.pathname + window.location.search)")
				return tok
		var v: Variant = JavaScriptBridge.eval("(function(){try{return localStorage.getItem('escapish.admin')||''}catch(e){return ''}})()")
		return str(v) if typeof(v) == TYPE_STRING else ""
	var cf := ConfigFile.new()
	if cf.load(SETTINGS_PATH) == OK:
		return str(cf.get_value("server", "admin_token", ""))
	return ""


func set_admin_token(tok: String) -> void:
	admin_token = tok.strip_edges()
	if is_web():
		JavaScriptBridge.eval("try{localStorage.setItem('escapish.admin', %s)}catch(e){}" % JSON.stringify(admin_token))
	else:
		var cf := ConfigFile.new()
		cf.load(SETTINGS_PATH)
		cf.set_value("tokens", base_url, admin_token)  # per server: never sent to a different one
		cf.save(SETTINGS_PATH)


## H36: store the admin token for exactly `url` - tokens stay per server, so
## a switch never carries one server's token to another (same [tokens] map).
static func store_token(url: String, tok: String) -> void:
	if url == "" or tok.strip_edges() == "":
		return
	var cf := ConfigFile.new()
	cf.load(SETTINGS_PATH)
	cf.set_value("tokens", url, tok.strip_edges())
	cf.save(SETTINGS_PATH)


## The admin token to use for `url`: web = this origin's; native = our bundled server's own token,
## or the one you entered for exactly that server, else none.
func token_for(url: String) -> String:
	if is_web():
		return load_admin_token()
	if url != "" and url == _local_token_url:
		return local_admin_token()
	var cf := ConfigFile.new()
	if cf.load(SETTINGS_PATH) == OK:
		return str(cf.get_value("tokens", url, ""))
	return ""


# ------------------------------------------------------------------ settings & game systems

## Generic JSON call. cb(ok: bool, reply: Dictionary, code: int)
func call_api(req: Dictionary, cb: Callable, timeout: float = 15.0) -> void:
	if not bool(req.get("ok", false)):
		cb.call(false, {"error": str(req.get("error", ""))}, 0)
		return
	var m := HTTPClient.METHOD_PUT if str(req.get("method", "")) == "PUT" else HTTPClient.METHOD_POST
	_request(str(req["url"]), m, str(req.get("body", "{}")), func(ok: bool, text: String, code: int) -> void:
		var d: Variant = JSON.parse_string(text) if text != "" else null
		var dd: Dictionary = (d as Dictionary).duplicate() if typeof(d) == TYPE_DICTIONARY else {}
		var err := error_text(ok, code, text)
		if not ok:
			dd["error"] = err
		if needs_admin(code, err, dd):
			admin_required.emit(err, func() -> void: call_api(req, cb, timeout))
		cb.call(ok, dd, code), timeout)


func fetch_settings(cb: Callable = Callable()) -> void:
	if source != "live":
		var d := FixtureGame.settings()
		settings = d
		settings_loaded.emit(d)
		if cb.is_valid():
			cb.call(true)
		return
	_request(base_url + "/api/settings", HTTPClient.METHOD_GET, "", func(ok: bool, text: String, _c: int) -> void:
		var d: Variant = JSON.parse_string(text) if ok and text != "" else null
		if typeof(d) == TYPE_DICTIONARY:
			settings = d
			settings_loaded.emit(d)
		if cb.is_valid():
			cb.call(typeof(d) == TYPE_DICTIONARY))


## PUT /api/settings. cb(ok, reply{values, restart_required, errors}, code)
func put_settings(values: Dictionary, cb: Callable) -> void:
	if source != "live":
		var r := FixtureGame.put(settings, values)
		settings_loaded.emit(settings)
		cb.call(bool(r["ok"]), r, 200 if bool(r["ok"]) else 400)
		return
	# H43 item 1: public address space rides with the explicit confirm flag.
	call_api(WorldModel.settings_put_request(base_url, values, WorldModel.subnets_public(values)), func(ok: bool, d: Dictionary, code: int) -> void:
		if ok:
			fetch_settings()
			_get_world(false)
		cb.call(ok, d, code))


func llm_test(cb: Callable) -> void:
	if source != "live":
		get_tree().create_timer(0.8).timeout.connect(func() -> void: cb.call(true, {"ok": false, "model": "", "latency_ms": 0, "error": "offline demo: no server"}, 200))
		return
	call_api(WorldModel.llm_test_request(base_url), cb, 90.0)


## POST /api/server/restart, then poll until the server answers again.
func restart_server(cb: Callable = Callable()) -> void:
	if source != "live":
		if cb.is_valid():
			cb.call(false)
		return
	call_api(WorldModel.restart_request(base_url), func(ok: bool, _d: Dictionary, _c: int) -> void:
		if not ok:
			if cb.is_valid():
				cb.call(false)
			return
		_gen += 1
		_poll_timer.stop()
		_set_state("restarting", base_url)
		_await_restart(0, _gen, cb))


func _await_restart(attempt: int, gen: int, cb: Callable) -> void:
	if gen != _gen:
		return
	get_tree().create_timer(1.0).timeout.connect(func() -> void:
		_request(base_url + "/api/world", HTTPClient.METHOD_GET, "", func(ok: bool, text: String, _c: int) -> void:
			if gen != _gen:
				return
			var m: WorldModel = WorldModel.parse_text(text) if ok else null
			if m != null and attempt >= 1:
				_go_live(m)
				fetch_settings()
				restarted.emit(true)
				if cb.is_valid():
					cb.call(true)
			elif attempt > 90:
				_set_state("need_connect", "THE SERVER DID NOT COME BACK AFTER RESTART")
				restarted.emit(false)
				if cb.is_valid():
					cb.call(false)
			else:
				_await_restart(attempt + 1, gen, cb)))


## Rulebook / quest actions. cb(ok, reply, code)
func game_action(req: Dictionary, cb: Callable = Callable()) -> void:
	if source != "live":
		if model != null:
			FixtureGame.apply(model, req)
			_set_model(model, [])
		if cb.is_valid():
			cb.call(true, {}, 200)
		return
	call_api(req, func(ok: bool, d: Dictionary, code: int) -> void:
		if not ok and not needs_admin(code, str(d.get("error", "")), d):
			action_failed.emit(str(d.get("error", "request failed")))
		_get_world(false)
		if cb.is_valid():
			cb.call(ok, d, code))


func away_seen() -> void:
	if model != null:
		model.snap["away"] = null
	if source != "live":
		return
	var req := WorldModel.away_seen_request(base_url)
	_request(str(req["url"]), HTTPClient.METHOD_POST, str(req["body"]), func(_ok: bool, _t: String, _c: int) -> void:
		pass)
