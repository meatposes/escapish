"""Structured read-only Windows tools (WS-2b item 1).

Nine fixed PowerShell templates with strictly validated parameters. They turn
agent intent into an exact argv the jail accepts byte-for-byte (T1) - no free
shell, no metacharacters. A tool is a (name, template, field-validators) tuple;
``render`` validates the params and emits the script, ``match`` does the reverse
so the jail can recognise an existing argv.

Every parameter is checked against a shape whitelist BEFORE it reaches
PowerShell; anything that does not fit is rejected. The checks are pure string
tests (no subprocess), so the whole surface is unit-testable on any OS by
patching ``os.name``.

Path rules (item 1): local drive paths only. Denied: UNC (``\\\\host``),
device paths (``\\\\.`` / ``\\\\?``), ADS (``name:stream``), 8.3 short names
(``~1``), ``..`` traversal, and anything matching vetting's secret patterns or
``%SystemRoot%\\System32\\config`` (the SAM/SECURITY/LSA hives).

Registry rules: only HKLM\\SOFTWARE, HKLM\\SYSTEM\\CurrentControlSet\\Services,
HKLM\\SYSTEM\\CurrentControlSet\\Control and HKCU\\Software - never SAM,
SECURITY, LSA, credential providers or the like.
"""
import re

from . import vetting

# The fixed prefix the jail expects (identical to recipes_win.PS).
PS = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command"]

# PowerShell metacharacters that must never appear in a single-quoted parameter.
# Space is allowed (the param is one argv element - there is no shell to split it).
_NO = set("`$;|<>\"\n\r\t&(){}[]!^%*?")


def _bad(ch):
    return ch in _NO or ch == "'"


# --------------------------------------------------------------------------- paths
def _check_path(p):
    if not p:
        return "empty path"
    for ch in p:
        if _bad(ch):
            return "path contains %r" % ch
    if ".." in p.split("\\"):
        return "'..' traversal is not allowed"
    if p.startswith("\\\\"):
        return "UNC/device paths (\\\\...) are not allowed"
    if not re.match(r"^[A-Za-z]:\\", p):
        return "path must be a local drive path (X:\\...)"
    if p.count(":") > 1:
        return "ADS streams (name:stream) are not allowed"
    if re.search(r"~[0-9]", p):
        return "8.3 short names (~1) are not allowed"
    low = p.lower()
    if re.search(r"[a-z]:\\windows\\(system32|syswow64)\\config", low) or "systemroot\\system32\\config" in low:
        return "System32\\config is a secret store (registry hives)"
    if vetting.is_secret_path(p):
        return "path matches a secret pattern"
    return None


# --------------------------------------------------------------------------- registry
_REG_ROOTS = (
    "HKLM\\SOFTWARE",
    "HKLM\\SYSTEM\\CurrentControlSet\\Services",
    "HKLM\\SYSTEM\\CurrentControlSet\\Control",
    "HKCU\\Software",
)


def _check_reg(p):
    if not p:
        return "empty registry path"
    for ch in p:
        if _bad(ch):
            return "registry path contains %r" % ch
    up = p.upper()
    for r in _REG_ROOTS:
        if up == r or up.startswith(r + "\\"):
            return None
    return "registry path outside the allowed roots (HKLM\\SOFTWARE, " \
           "HKLM\\SYSTEM\\CurrentControlSet\\{Services,Control}, HKCU\\Software)"


def _check_svc(p):
    if not p or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", p):
        return "service name must be [A-Za-z0-9_.-]{1,64}"
    return None


def _check_port(p):
    if not p.isdigit() or not (1 <= int(p) <= 65535):
        return "port must be 1..65535"
    return None


def _check_pid(p):
    if not p.isdigit() or not (1 <= int(p) <= 2**31 - 1):
        return "pid must be a positive integer"
    return None


def _check_kb(p):
    if not re.fullmatch(r"KB[0-9]{5,}", p, re.IGNORECASE):
        return "hotfix id must look like KB12345"
    return None


# --------------------------------------------------------------------------- templates
def _rx(s):
    return re.compile("^" + s + "$", re.IGNORECASE)


# name -> {tmpl: script with {0}..{n} slots, rx: fullmatch with capture groups,
#          fields: (param-name, validator) per capture group}
TOOLS = {
    "read_file": {
        "tmpl": "Get-Content -LiteralPath '{0}' -TotalCount 400",
        "rx": _rx(r"Get-Content -LiteralPath '([^']+)' -TotalCount 400"),
        "fields": [("path", _check_path)],
    },
    "list_dir": {
        "tmpl": "Get-ChildItem -LiteralPath '{0}' | Select-Object Name,Length,Mode | ConvertTo-Json -Compress -Depth 3",
        "rx": _rx(r"Get-ChildItem -LiteralPath '([^']+)' \| Select-Object Name,Length,Mode \| ConvertTo-Json -Compress -Depth 3"),
        "fields": [("path", _check_path)],
    },
    "reg_read": {
        "tmpl": "Get-ItemProperty -Path '{0}' | ConvertTo-Json -Compress -Depth 5",
        "rx": _rx(r"Get-ItemProperty -Path '([^']+)' \| ConvertTo-Json -Compress -Depth 5"),
        "fields": [("reg", _check_reg)],
    },
    "service_info": {
        "tmpl": 'Get-CimInstance Win32_Service -Filter "Name=\'{0}\'" | Select-Object Name,State,StartMode,StartName | ConvertTo-Json -Compress',
        "rx": _rx(r'Get-CimInstance Win32_Service -Filter "Name=\'([^\']+)\'" \| Select-Object Name,State,StartMode,StartName \| ConvertTo-Json -Compress'),
        "fields": [("service", _check_svc)],
    },
    "net_conn": {
        "tmpl": "Get-NetTCPConnection -LocalPort {0} -State Established | Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess | ConvertTo-Json -Compress",
        "rx": _rx(r"Get-NetTCPConnection -LocalPort ([0-9]{1,5}) -State Established \| Select-Object LocalAddress,LocalPort,RemoteAddress,RemotePort,OwningProcess \| ConvertTo-Json -Compress"),
        "fields": [("port", _check_port)],
    },
    "proc_info": {
        "tmpl": "Get-Process -Id {0} | Select-Object Id,ProcessName,Path,StartTime | ConvertTo-Json -Compress",
        "rx": _rx(r"Get-Process -Id ([0-9]+) \| Select-Object Id,ProcessName,Path,StartTime \| ConvertTo-Json -Compress"),
        "fields": [("pid", _check_pid)],
    },
    "file_version": {
        "tmpl": "Get-Item -LiteralPath '{0}' | Select-Object Name,VersionInfo | ConvertTo-Json -Compress -Depth 4",
        "rx": _rx(r"Get-Item -LiteralPath '([^']+)' \| Select-Object Name,VersionInfo \| ConvertTo-Json -Compress -Depth 4"),
        "fields": [("path", _check_path)],
    },
    "firewall_rules": {
        "tmpl": "Get-NetFirewallRule -Direction Inbound | Where-Object { $_.Enabled -eq 'True' } | Select-Object DisplayName,DisplayGroup | ConvertTo-Json -Compress -Depth 3",
        "rx": _rx(r"Get-NetFirewallRule -Direction Inbound \| Where-Object \{ \$\_.Enabled -eq 'True' \} \| Select-Object DisplayName,DisplayGroup \| ConvertTo-Json -Compress -Depth 3"),
        "fields": [],
    },
    "hotfix_search": {
        "tmpl": "Get-HotFix | Select-Object HotFixID,InstalledBy,Description,InstalledOn | ConvertTo-Json -Compress",
        "tmpl_kw": "Get-HotFix -Id '{0}' | Select-Object HotFixID,InstalledBy,Description,InstalledOn | ConvertTo-Json -Compress",
        "rx": _rx(r"Get-HotFix \| Select-Object HotFixID,InstalledBy,Description,InstalledOn \| ConvertTo-Json -Compress"),
        "rx_kw": _rx(r"Get-HotFix -Id '([^']+)' \| Select-Object HotFixID,InstalledBy,Description,InstalledOn \| ConvertTo-Json -Compress"),
        "fields": [],
        "fields_kw": [("id", _check_kb)],
    },
}

NAMES = list(TOOLS)


def render(name, params=None):
    """Validate params and return the full argv (PS + [script]), or (None, reason)."""
    params = params or {}
    spec = TOOLS.get(name)
    if spec is None:
        return None, "unknown tool '%s'" % name
    # optional keyword-argument variant (hotfix_search -Id)
    if params and "tmpl_kw" in spec:
        fields = spec["fields_kw"]
    else:
        fields = spec["fields"]
    if len(params) != len(fields):
        return None, "tool '%s' expects params %s" % (name, [f[0] for f in fields])
    vals = []
    for (pname, fn), v in zip(fields, params.values()):
        if not isinstance(v, str):
            return None, "param '%s' must be a string" % pname
        why = fn(v)
        if why:
            return None, "%s: %s" % (pname, why)
        vals.append(v)
    tmpl = spec["tmpl_kw"] if (params and "tmpl_kw" in spec) else spec["tmpl"]
    script = tmpl.format(*vals) if vals else tmpl
    return PS + [script], None


def match(script):
    """Inverse of render: return the tool name if ``script`` is one of our
    templates with valid params, else None. Used by the jail to accept a T1 argv."""
    if not isinstance(script, str):
        return None
    for name, spec in TOOLS.items():
        patterns = [spec["rx"]]
        if "rx_kw" in spec:
            patterns.append(spec["rx_kw"])
        for rx in patterns:
            m = rx.match(script)
            if not m:
                continue
            fields = spec["fields_kw"] if (len(m.groups()) and "fields_kw" in spec) else spec["fields"]
            ok = True
            for (pname, fn), g in zip(fields, m.groups()):
                if fn(g):
                    ok = False
                    break
            if ok:
                return name
    return None


def list_tools():
    """Stable description of the tool surface (for docs / the client)."""
    out = []
    for name in NAMES:
        spec = TOOLS[name]
        params = [f[0] for f in spec["fields"]]
        if "fields_kw" in spec:
            params.append("id(optional)")
        out.append({"name": name, "params": params})
    return out
