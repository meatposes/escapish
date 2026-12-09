class_name FixtureGame
extends RefCounted
## Offline (fixture / demo) stand-ins for the server's game systems so the
## menus stay usable without a server. Mirrors docs/GAME_SYSTEMS.md shapes;
## the real server is the authority when connected.

static func _f(key: String, label: String, typ: String, extra: Dictionary = {}) -> Dictionary:
	var d := {"key": key, "label": label, "type": typ, "help": "", "apply": "live", "advanced": false}
	d.merge(extra, true)
	return d


static func settings() -> Dictionary:
	var schema := [
		{"id": "general", "title": "GENERAL", "help": "Your world.", "fields": [
			_f("name", "World name", "string", {"help": "Shown to paired games."}),
			_f("pace", "Pace", "float", {"min": 0.2, "max": 3.0, "step": 0.1, "apply": "restart", "help": "Agent speed: 1.0 idle-game, 0.3 brisk, 3.0 lazy."}),
		]},
		{"id": "brain", "title": "LLM BRAIN", "help": "Any OpenAI-compatible chat endpoint.", "fields": [
			_f("llm.enabled", "Brain on", "bool", {"help": "Voices, ASK and the agentic layer."}),
			_f("llm.url", "Endpoint URL", "url", {"help": "OpenAI-compatible base URL"}),
			_f("llm.model", "Model", "string"),
			_f("llm.api_key", "API key", "secret", {"help": "Stored in the key file (chmod 600). Never shown again."}),
		]},
	]
	return {"schema": schema, "values": {"name": "demo", "pace": 1.0, "llm.enabled": false, "llm.url": "", "llm.model": "", "llm.api_key": {"set": false}},
		"restart_required": [], "can_edit": false, "locked": {}, "setup_needed": false, "offline": true,
		"load_errors": {}}


static func put(_s: Dictionary, _values: Dictionary) -> Dictionary:
	return {"ok": false, "errors": {"_": "offline demo: connect to a server to change settings"}}


## Apply a rulebook/quest request locally (fixture mode).
static func apply(m: WorldModel, req: Dictionary) -> void:
	var url := str(req.get("url", ""))
	var body: Variant = JSON.parse_string(str(req.get("body", "{}")))
	var rb := m.rulebook()
	if url.find("/api/rulebook/") >= 0 and url.ends_with("/decide") and not rb.is_empty():
		var aid := url.get_slice("/api/rulebook/", 1).get_slice("/", 0)
		var pend: Array = rb.get("pending", [])
		for i in range(pend.size() - 1, -1, -1):
			var a: Dictionary = pend[i]
			if str(a.get("id", "")) == aid:
				pend.remove_at(i)
				if str((body as Dictionary).get("choice", "")) == "approve":
					rb["version"] = int(rb.get("version", 0)) + 1
					(rb.get("history", []) as Array).append({"version": rb["version"], "action": "apply", "amendment": aid, "kind": a.get("kind", ""), "summary": a.get("summary", ""), "by": "you"})
	elif url.find("/api/quests/") >= 0 and url.ends_with("/abandon"):
		var qid := url.get_slice("/api/quests/", 1).get_slice("/", 0)
		for qv in m.quests():
			if str((qv as Dictionary).get("id", "")) == qid:
				(qv as Dictionary)["status"] = "abandoned"
