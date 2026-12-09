class_name Markdown
extends RefCounted
## Light markdown for character answers: paragraphs, `# headings`,
## `- / * / 1.` list items, ``` fenced code blocks, inline **bold** and
## `code`. Markers are consumed - raw asterisks/backticks never render.

const NORMAL := 0
const CODE := 1
const BOLD := 2


## -> Array of blocks: {"kind": "p"|"h"|"li"|"code"|"gap", "runs": [[text, style]], "text": String, "bullet": String}
static func parse(src: String) -> Array:
	var out: Array = []
	var in_fence := false
	for raw in src.replace("\r", "").split("\n"):
		var line: String = raw
		var trimmed := line.strip_edges()
		if trimmed.begins_with("```"):
			in_fence = not in_fence
			continue
		if in_fence:
			out.append({"kind": "code", "text": line.replace("\t", "    ")})
			continue
		if trimmed == "":
			if not out.is_empty() and str((out[out.size() - 1] as Dictionary)["kind"]) != "gap":
				out.append({"kind": "gap"})
			continue
		if trimmed.begins_with("#"):
			out.append({"kind": "h", "runs": inline(trimmed.lstrip("#").strip_edges())})
			continue
		var bullet := ""
		var body := trimmed
		if trimmed.begins_with("- ") or trimmed.begins_with("* ") or trimmed.begins_with("+ "):
			bullet = "-"
			body = trimmed.substr(2)
		else:
			var dot := trimmed.find(". ")
			if dot > 0 and dot <= 3 and trimmed.substr(0, dot).is_valid_int():
				bullet = trimmed.substr(0, dot + 1)
				body = trimmed.substr(dot + 2)
		if bullet != "":
			out.append({"kind": "li", "bullet": bullet, "runs": inline(body)})
		else:
			out.append({"kind": "p", "runs": inline(body)})
	while not out.is_empty() and str((out[out.size() - 1] as Dictionary)["kind"]) == "gap":
		out.pop_back()
	return out


## Inline runs: `code` spans, **bold** / __bold__ / *em* (rendered bold).
static func inline(s: String) -> Array:
	var runs: Array = []
	var cur := ""
	var style := NORMAL
	var bold := false
	var i := 0
	while i < s.length():
		var ch := s[i]
		if ch == "`":
			_flush(runs, cur, CODE if style == CODE else (BOLD if bold else NORMAL))
			cur = ""
			style = NORMAL if style == CODE else CODE
			i += 1
			continue
		if style != CODE and (ch == "*" or ch == "_"):
			var dbl := i + 1 < s.length() and s[i + 1] == ch
			# a lone "_" inside a word (snake_case) is literal
			if ch == "_" and not dbl:
				cur += ch
				i += 1
				continue
			_flush(runs, cur, BOLD if bold else NORMAL)
			cur = ""
			bold = not bold
			i += 2 if dbl else 1
			continue
		cur += ch
		i += 1
	_flush(runs, cur, CODE if style == CODE else (BOLD if bold else NORMAL))
	return runs


static func _flush(runs: Array, text: String, style: int) -> void:
	if text != "":
		runs.append([text, style])


## Plain text of a parse (for tests / accessibility).
static func plain(blocks: Array) -> String:
	var parts: PackedStringArray = []
	for bv in blocks:
		var b: Dictionary = bv
		match str(b["kind"]):
			"code":
				parts.append(str(b["text"]))
			"gap":
				parts.append("")
			_:
				var s := str(b.get("bullet", ""))
				for r in b["runs"]:
					s += str(r[0])
				parts.append(s.strip_edges())
	return "\n".join(parts)
