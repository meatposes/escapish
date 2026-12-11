"""The prescreen: a deterministic gate every agent-proposed command must pass.

prescreen(argv, purpose, nets) -> {"ok", "tier", "reasons", "argv"}
  T1  passes jail.validate (and the secret/write rules below): runs now.
  T2  novel but plausibly read-only and local: sandbox only, after the Referee.
  T3  touches the network (or no sandbox exists): always needs the human.
  ok=False  blocked. FINAL: no model and no human can approve it.

Deny-by-shape, then deny-by-name, then the binary must exist in a system
directory. Pure except for the binary lookup (injectable `which`) and
realpath. No model output is ever trusted here; see docs/AGENTIC.md §1-2.
"""
import ipaddress
import os
import re

from . import jail

MAX_ARGS = 16
MAX_ARG_LEN = 256

POSIX_BIN_DIRS = ["/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin"]


def win_bin_dirs():
    root = os.environ.get("SystemRoot", r"C:\Windows")
    return [os.path.join(root, "System32"), os.environ.get("ProgramFiles", r"C:\Program Files"),
            os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")]


# Shell metacharacters: even with no shell, they have no business in a probe.
METACHARS = set(";|&$`><(){}\n\r\t\\")
WIN_METACHARS = set("^%!")

# ---------------------------------------------------------------- argv[0] deny
PRIVILEGE = {"sudo", "su", "doas", "pkexec", "runuser", "sudoedit", "newgrp", "sg", "login", "setpriv", "capsh"}
SHELLS = {"sh", "bash", "zsh", "dash", "fish", "ksh", "mksh", "csh", "tcsh", "ash", "rbash", "yash", "busybox",
          "toybox", "nu", "elvish", "xonsh", "pwsh", "powershell", "cmd"}
INTERPRETER_PREFIXES = ("python", "perl", "ruby", "node", "nodejs", "php", "lua", "luajit", "tclsh", "wish",
                        "java", "jshell", "irb", "rscript", "julia", "guile", "deno", "bun", "awk", "gawk", "mawk",
                        "nawk", "sed", "ssed", "osascript", "wscript", "cscript", "mshta", "expect", "gdb", "lldb")
EDITORS = {"vi", "vim", "nvim", "view", "vimdiff", "rvim", "ex", "ed", "red", "nano", "pico", "emacs", "emacsclient",
           "joe", "jed", "micro", "mcedit", "kate", "gedit", "code", "subl", "sensible-editor", "editor", "helix", "hx"}
WRITERS = {"rm", "mv", "cp", "dd", "tee", "install", "truncate", "shred", "ln", "link", "unlink", "mkdir", "rmdir",
           "touch", "chmod", "chown", "chgrp", "chattr", "setfacl", "mount", "umount", "mknod", "mkfifo", "mktemp",
           "rename", "fallocate", "split", "csplit", "sponge", "patch", "tar", "zip", "unzip", "gzip", "gunzip",
           "bzip2", "xz", "unxz", "zstd", "7z", "cpio", "rsync", "uniq", "sqlite3", "objcopy", "strip", "ar",
           "gio", "trash", "trash-put", "sync", "wipefs", "mkfs", "fdisk", "parted", "sgdisk", "losetup", "swapon",
           "swapoff", "hwclock", "debugfs", "tune2fs", "e2fsck", "fsck", "setcap", "update-alternatives", "ldconfig"}
PROCESS = {"kill", "pkill", "killall", "skill", "snice", "renice", "fuser", "xkill"}
POWER = {"reboot", "shutdown", "poweroff", "halt", "suspend", "hibernate", "init", "telinit", "rtcwake"}
PACKAGES = {"apt", "apt-get", "apt-cache", "aptitude", "dpkg", "dpkg-query", "rpm", "dnf", "yum", "zypper", "pacman",
            "snap", "flatpak", "pip", "pip3", "pipx", "npm", "npx", "yarn", "pnpm", "gem", "cargo", "go", "brew",
            "conda", "mamba", "uv", "apk", "nix", "nix-env", "winget", "choco", "scoop", "msiexec"}
SCHEDULERS = {"crontab", "at", "atq", "atrm", "batch", "systemctl", "service", "systemd-run", "run-parts",
              "start-stop-daemon", "update-rc.d", "chkconfig", "schtasks", "sc"}
CONTAINERS = {"docker", "podman", "kubectl", "nerdctl", "crictl", "ctr", "lxc", "lxd", "incus", "machinectl",
              "virsh", "vagrant", "helm", "k3s", "minikube", "kind", "docker-compose"}
FIREWALL = {"iptables", "ip6tables", "iptables-save", "iptables-restore", "nft", "ufw", "firewall-cmd", "ebtables",
            "arptables", "netsh", "tc"}
ACCOUNTS = {"useradd", "usermod", "userdel", "groupadd", "groupmod", "groupdel", "passwd", "chpasswd", "chage",
            "adduser", "deluser", "gpasswd", "vipw", "vigr", "chsh", "chfn", "net", "net1"}
REMOTE = {"ssh", "scp", "sftp", "rsync", "nc", "ncat", "netcat", "socat", "telnet", "ftp", "tftp", "lftp", "wget",
          "aria2c", "smbclient", "rpcclient", "mysql", "psql", "redis-cli", "mongo", "mongosh", "ldapsearch",
          "ldapmodify", "snmpwalk", "snmpset", "hydra", "medusa", "sqlmap", "msfconsole", "ssh-keyscan", "whois",
          "mosquitto_pub", "mosquitto_sub", "tcpdump", "tshark", "wireshark", "ettercap", "arpspoof", "hping3",
          "masscan", "zmap", "bitsadmin", "certutil", "curl.exe"}
# Anything that runs ANOTHER command given as arguments.
RUNNERS = {"env", "xargs", "find", "fd", "fdfind", "nohup", "nice", "ionice", "timeout", "time", "stdbuf", "setsid",
           "chrt", "taskset", "flock", "strace", "ltrace", "valgrind", "watch", "unbuffer", "firejail", "bwrap",
           "proot", "chroot", "unshare", "nsenter", "cgexec", "numactl", "prlimit", "torsocks", "proxychains",
           "proxychains4", "script", "screen", "tmux", "parallel", "make", "cmake", "ninja", "git", "svn", "hg",
           "daemonize", "su-exec", "gosu", "rundll32", "regsvr32", "wmic", "start", "explorer", "xdg-open",
           "sensible-browser", "x-www-browser", "open", "rg", "ag", "ack", "less", "more", "most", "pager", "man",
           "info", "zless", "zmore", "xdotool", "ydotool", "wtype", "xclip", "xsel", "wl-copy", "wl-paste",
           "gcc", "cc", "g++", "clang", "ld", "as", "tcc", "rustc", "javac"}
# Talk to user/session daemons that could act outside the sandbox.
DAEMON_CLIENTS = {"busctl", "dbus-send", "gdbus", "qdbus", "dbus-monitor", "gsettings", "dconf", "nmcli", "loginctl",
                  "ssh-add", "ssh-agent", "gpg", "gpg2", "gpg-agent", "gpg-connect-agent", "pass", "secret-tool",
                  "keyctl", "pactl", "notify-send", "kwriteconfig5", "kwriteconfig6", "qdbus6", "systemd-ask-password",
                  "systemd-tty-ask-password-agent", "wall", "write", "mesg", "dmsetup", "cryptsetup", "modprobe",
                  "insmod", "rmmod", "kexec", "sysrq", "reg", "regedit", "bcdedit", "diskpart", "vssadmin", "wevtutil",
                  "takeown", "icacls", "cipher", "format", "del", "erase", "taskkill", "tskill"}
DENY_NAMES = (PRIVILEGE | SHELLS | EDITORS | WRITERS | PROCESS | POWER | PACKAGES | SCHEDULERS | CONTAINERS |
              FIREWALL | ACCOUNTS | REMOTE | RUNNERS | DAEMON_CLIENTS)

# `*ctl` tools that only READ when given one of these verbs (or none).
CTL_READ_VERBS = {"status", "show", "list", "list-units", "list-sessions", "list-users", "list-links", "list-timezones",
                  "list-locales", "list-keymaps", "query", "get", "statistics", "dns", "domain", "lldp", "cat",
                  "info", "-h", "--help", "--version"}
CTL_FREE_ARGS = {"journalctl", "sysctl"}  # read-only by default; their flags are policed by TOOL_DENY_FLAGS
CTL_ALLOWED = {"hostnamectl", "timedatectl", "localectl", "resolvectl", "networkctl", "bootctl", "coredumpctl",
               "journalctl", "sysctl", "udevadm", "portablectl", "homectl", "userdbctl", "oomctl", "powerprofilesctl"}

# Per-tool flags that write, kill, execute or exfiltrate. Matched exactly or as `flag=...`/`-oFILE`.
TOOL_DENY_FLAGS = {
    "curl": {"-o", "-O", "--output", "--remote-name", "--remote-name-all", "-T", "--upload-file", "-d", "--data",
             "--data-binary", "--data-raw", "--data-urlencode", "--data-ascii", "--json", "-F", "--form",
             "--form-string", "-K", "--config", "-u", "--user", "-c", "--cookie-jar", "-D", "--dump-header",
             "--trace", "--trace-ascii", "-x", "--proxy", "--preproxy", "-L", "--location", "--location-trusted",
             "--unix-socket", "--abstract-unix-socket", "--create-dirs", "-E", "--cert", "--key", "--netrc",
             "-n", "--netrc-file", "--stderr", "--libcurl", "--etag-save", "--hsts", "--alt-svc", "-Z", "--parallel",
             "-q", "--disable"},
    "nmap": {"-oN", "-oX", "-oS", "-oG", "-oA", "-oM", "--script", "--script-args", "--script-args-file", "-sC", "-A",
             "-iL", "-iR", "--resume", "--datadir", "--servicedb", "--versiondb", "-D", "-S", "--spoof-mac",
             "--data", "--data-string", "--data-length", "--proxies", "--badsum", "--stylesheet", "--excludefile",
             "--script-updatedb", "--privileged", "-e"},
    "openssl": {"-out", "-keyout", "-sess_out", "-msgfile", "-keylogfile", "-writerand", "-rand", "-pass", "-passin",
                "-passout", "-key", "-cert", "-engine", "-provider", "-provider-path", "-ssl_config", "-config",
                "-reconnect"},
    "sort": {"-o", "--output", "--compress-program", "-T", "--temporary-directory"},
    "ss": {"-K", "--kill", "-D", "--diag", "-F", "--filter"},
    "journalctl": {"--vacuum-size", "--vacuum-time", "--vacuum-files", "--rotate", "--flush", "--sync",
                   "--relinquish-var", "--smart-relinquish-var", "--setup-keys", "--update-catalog", "-D",
                   "--directory", "--file", "--root", "--image", "--output-fields"},
    "dmesg": {"-c", "--read-clear", "-C", "--clear", "-D", "--console-off", "-E", "--console-on", "-n",
              "--console-level"},
    "sysctl": {"-w", "--write", "-p", "--load", "--system", "-f"},
    "date": {"-s", "--set", "-f", "--file"},
    "file": {"-C", "--compile", "-m", "--magic-file"},
    "nginx": {"-s", "-g", "-c", "-p"},
    "ping": {"-f", "-p", "-s", "-l", "-i", "-c0"},
    "ping6": {"-f", "-p", "-s", "-l", "-i"},
    "hostname": {"-F", "--file", "-b", "--boot"},
    "grep": {"-r", "-R", "--recursive", "--dereference-recursive", "-d", "--directories", "-f", "--file"},
    "egrep": {"-r", "-R", "--recursive", "-f", "--file"},
    "fgrep": {"-r", "-R", "--recursive", "-f", "--file"},
    "zgrep": {"-r", "-R", "--recursive", "-f", "--file"},
    "ip": {"-b", "-batch", "-force", "-n", "-netns", "-all"},
    "md5sum": {"-c", "--check"}, "sha256sum": {"-c", "--check"}, "sha1sum": {"-c", "--check"},
    "lsof": {"-K"},
    "dig": {"-f", "-k", "-y"},
    "nslookup": {"-port"},
    "traceroute": {"-i", "-s", "--sport"},
    "avahi-browse": {"-f", "--file"},
}
# Short single-letter flags like `-o` must also be caught when glued: `-oFILE`.
GLUE_SHORT = {"curl": "oOTdFKucDxLEnZq", "sort": "oT", "ss": "KDF", "grep": "rRdf", "egrep": "rRf", "fgrep": "rRf",
              "zgrep": "rRf", "dmesg": "cCDEn", "sysctl": "wpf", "date": "sf", "file": "Cm", "nginx": "sgcp",
              "ping": "fpsli", "hostname": "Fb", "nmap": "DSe"}
# Write/exec flags denied for EVERY tool.
# Matched exactly, as `flag=...`, or as `flag-<more>` (e.g. --exec-batch, --script-args).
GLOBAL_DENY_FLAGS = ("-exec", "-execdir", "-ok", "-okdir", "-delete", "-fprint", "-fprint0", "-fprintf", "-fls",
                     "--exec", "--execute", "--pre", "--pre-glob", "--compress-program", "--use-compress-program",
                     "--to-command", "--checkpoint-action", "--command", "--eval", "--rcfile", "--init-file",
                     "--output-file", "--out-file", "--log-file", "--logfile", "--write", "--in-place",
                     "--interactive", "--editor", "--pager", "--shell", "--script", "--exec-batch", "--kill",
                     "--signal", "--delete", "--remove", "--overwrite", "--upload", "--post", "--put")
# `-w` / `-o` write for these tools (the spec's "when the tool is known to write with them").
WRITE_W_O = {"tcpdump", "tshark", "sqlite3", "sort", "cut", "wget", "nmap", "objdump", "readelf", "uniq", "tee",
             "coredumpctl", "dumpe2fs", "lshw", "smartctl"}
SUBCOMMAND_DENY = {
    "ip": {"add", "del", "delete", "set", "change", "replace", "flush", "append", "prepend", "exec", "up", "down",
           "save", "restore", "monitor", "test", "attach", "detach", "reset", "flushall"},
    "hostname": set(),  # any positional sets the name
    "openssl": None,    # positional allowlist below
}
OPENSSL_OK = {"s_client", "version", "x509", "ciphers", "list"}

NETWORK_TOOLS = {"nmap", "ping", "ping6", "traceroute", "traceroute6", "tracepath", "mtr", "dig", "nslookup", "host",
                 "curl", "openssl", "arp-scan", "avahi-browse", "fping", "nmblookup", "showmount", "rpcinfo",
                 "arping", "drill", "kdig", "test-connection", "tnc", "pathping", "tracert"}

# Paths whose CONTENT is a secret (applied to raw and canonical forms; '*' = any segment chars).
_H = re.escape(os.path.expanduser("~"))
SECRET_PATTERNS = [re.compile(p) for p in [
    r"(^|/)\.ssh/(?!.*\.pub$)(?!known_hosts$)(?!config$)(?!authorized_keys$)[^/]+$",  # private keys and the like
    r"(^|/)id_[A-Za-z0-9_-]+$",                       # id_rsa, id_ed25519 ... (but not .pub)
    r"^/etc/g?shadow-?$", r"^/etc/(sudoers(\.d)?|security/opasswd)(/|$)",
    r"\.(pem|key|p12|pfx|jks|keystore|kdbx|ppk|asc|gpg|age)$",
    r"(^|/)ssh_host_[a-z0-9]+_key$",
    r"(^|/)\.config/escapish(/|$)", r"(^|/)llm\.key$",
    r"(^|/)\.(gnupg|password-store|aws|azure|kube|docker|gcloud|config/gcloud|config/gh|vault-token|netrc|pgpass|"
    r"my\.cnf|git-credentials|npmrc|pypirc|claude|claude\.json|hf-cli|huggingface|cache/huggingface)(/|$)",
    r"(^|/)\.(mozilla|thunderbird|config/(google-chrome|chromium|BraveSoftware|microsoft-edge|vivaldi|opera|"
    r"Code|Signal|discord|Slack|keybase))(/|$)",
    r"(^|/)\.config/rclone(/|$)", r"(^|/)\.hermes/(profiles/[^/]+/)?(config\.ya?ml[^/]*|auth[^/]*|\.env|pairing|platforms|memories)(/|$)", r"(^|/)\.(codex|gemini|cursor|continue|aider)[^/]*(/|$)",
    r"(^|/)snap/(firefox|chromium)(/|$)", r"(^|/)\.local/share/(keyrings|kwalletd)(/|$)",
    r"(^|/)\.[a-z]*_history$", r"(^|/)\.(lesshst|viminfo|wget-hsts)$",
    r"(^|/)[^/]*(credential|secret|token|password|apikey|api_key|htpasswd)[^/]*$",
    r"(^|/)\.env(\.[^/]*)?$", r"(^|/)[^/]+\.env$",
    r"^/proc/(self|thread-self|[0-9]+)(/task/[0-9]+)?/(environ|mem|auxv|pagemap|stack|syscall|fd|fdinfo|map_files|"
    r"cwd|root)(/|$)",
    r"^/proc/(kcore|kmem|kallsyms|keys|key-users)$", r"^/dev/(mem|kmem|port|sd|nvme|hd|mmcblk|disk)",
    r"^/sys/firmware/efi/efivars(/|$)", r"^/var/lib/(docker|containerd|kubelet|sss|polkit-1|NetworkManager)(/|$)",
    r"^/etc/(NetworkManager/system-connections|wpa_supplicant|ssl/private|letsencrypt)(/|$)",
    r"^/run/secrets(/|$)", r"^/root(/|$)",
    r"(^|/)(tailscale|tailscaled|wireguard|wg|openvpn|zerotier-one|netbird|headscale)(/|$)",
    r"(^|/)[^/]*(key|keys|keyring|wallet|vault|state)\.(json|db|conf|yaml|yml|txt)$",
    r"(?i)^[a-z]:\\(windows\\(system32|syswow64)\\config|users\\[^\\]+\\appdata\\(roaming|local)\\"
    r"(microsoft\\(credentials|protect|vault)|mozilla|google\\chrome))",
]]

_IP_PORT = re.compile(r"^\[?([0-9a-fA-F:.]+?)\]?(?::(\d{1,5}))?$")
_URL = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)(.*)$")
_HOSTPORT = re.compile(r"^([A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9]):(\d{1,5})$")
_HOSTNAME = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9-]{1,63}\.)*[A-Za-z0-9-]{1,63}$")
LOOPBACK_NAMES = {"localhost", "localhost.localdomain", "ip6-localhost"}


METADATA_TOOLS = {"ls", "stat", "lsattr", "getfacl", "namei", "du", "readlink", "realpath"}


def tool_name(path):
    """'/usr/bin/Python3.12' or 'C:\\x\\NMAP.EXE' -> 'python3.12' / 'nmap'."""
    base = re.split(r"[\\/]", path)[-1].lower()
    for ext in (".exe", ".com", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".msc"):
        if base.endswith(ext):
            base = base[: -len(ext)]
    return base


def denied_name(name):
    """-> reason or None. Checks the exact name and its version-stripped form (python3.13 -> python)."""
    stem = re.sub(r"[0-9.\-_]+$", "", name)
    for n in {name, stem}:
        if n in DENY_NAMES:
            return "'%s' is never allowed (privilege, shell, writer, runner, remote or package tool)" % name
        if n.startswith(INTERPRETER_PREFIXES) and n not in ("awkward",):
            return "'%s' is an interpreter or editor-capable tool" % name
    if name.startswith("mkfs") or name.startswith("fsck") or name.startswith("vim"):
        return "'%s' is never allowed" % name
    if name.endswith("ctl") and name not in CTL_ALLOWED:
        return "'%s' is a control tool (only fixed jail forms may run those)" % name
    return None


def default_which(name, dirs):
    """First executable file named `name` directly under one of dirs -> path, else None."""
    for d in dirs:
        p = os.path.join(d, name)
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p
        if os.name == "nt" and os.path.isfile(p + ".exe"):
            return p + ".exe"
    return None


def _under(path, dirs, nt):
    if nt:
        p = path.lower().replace("/", "\\")
        return any(p.startswith(d.lower().rstrip("\\") + "\\") for d in dirs)
    return any(path.startswith(d.rstrip("/") + "/") for d in dirs)


def resolve_binary(cmd, nt=None, which=None, realpath=None):
    """-> (absolute path, [names to deny-check], None) or (None, None, reason)."""
    nt = (os.name == "nt") if nt is None else nt
    dirs = win_bin_dirs() if nt else POSIX_BIN_DIRS
    which = which or default_which
    realpath = realpath or os.path.realpath
    sep_in = ("/" in cmd) or ("\\" in cmd)
    if sep_in:
        if ".." in re.split(r"[\\/]", cmd):
            return None, None, "'..' in the binary path"
        absolute = re.match(r"^[A-Za-z]:\\", cmd) if nt else cmd.startswith("/")
        if not absolute:
            return None, None, "relative binary paths are not allowed"
        if not _under(cmd, dirs, nt):
            return None, None, "'%s' is outside the system binary directories" % cmd
        path = cmd
        base = re.split(r"[\\/]", cmd)[-1]
        if not which(base, [cmd[: len(cmd) - len(base)].rstrip("\\/")]):
            return None, None, "binary '%s' does not exist" % cmd
    else:
        path = which(cmd, dirs)
        if not path:
            return None, None, "binary '%s' not found in %s" % (cmd, " ".join(dirs))
    real = realpath(path)
    if not nt and not _under(real, dirs + ["/etc/alternatives", "/usr/lib", "/usr/libexec", "/usr/share",
                                           "/usr/local/lib", "/opt"], nt):
        return None, None, "'%s' resolves outside the system directories (%s)" % (cmd, real)
    return path, sorted({tool_name(cmd), tool_name(path), tool_name(real)}), None


def is_secret_path(arg):
    """Does an argument name (or contain, after '=' or ':') a secret path?"""
    cands = {arg}
    for sep in ("=", ":", ","):
        if sep in arg:
            cands.update(x for x in arg.split(sep) if x)
    out = set()
    for c in cands:
        if not c or c.startswith("-") or not (c.startswith(("/", "~", ".")) or "/" in c or "\\" in c or "." in c):
            continue
        out.add(c)
        e = os.path.expanduser(c)
        out.add(e)
        try:
            out.add(os.path.realpath(e))
        except (OSError, ValueError):
            pass
    for c in out:
        n = c.replace("\\", "/") if re.match(r"^[A-Za-z]:\\", c) is None else c
        for pat in SECRET_PATTERNS:
            if pat.search(n):
                return c
    return None


def _flag_hits(tool, arg):
    """Is `arg` a denied flag for `tool`? -> the flag or None."""
    flags = TOOL_DENY_FLAGS.get(tool, set())
    head = arg.split("=", 1)[0]
    if head in flags:
        return head
    if arg.startswith("-") and not arg.startswith("--") and len(arg) > 2:
        glue = GLUE_SHORT.get(tool, "")
        if tool in ("nmap", "openssl"):  # multi-letter single-dash flags: prefix match (-oN, -oXfile)
            for f in flags:
                if not f.startswith("--") and arg.startswith(f):
                    return f
        elif any(ch in glue for ch in arg[1:]) and re.match(r"^-[A-Za-z]+", arg):
            return "-" + next(ch for ch in arg[1:] if ch in glue)
    if tool in WRITE_W_O and (head in ("-w", "-o") or re.match(r"^-[ow].", arg)):
        return arg[:2]
    for p in GLOBAL_DENY_FLAGS:
        if head == p or head.startswith(p + "-"):
            return p
    return None


def _ip_in(addr, nets):
    try:
        a = ipaddress.ip_address(addr)
    except ValueError:
        return None
    return a.is_loopback or any(a in n for n in nets)


def _net_in(text, nets):
    try:
        n = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None
    return n.is_loopback or any(n.version == m.version and n.subnet_of(m) for m in nets)


def _targets(tool, args):
    """-> (list of (kind, value) network targets named in args, list of reasons)."""
    out, bad = [], []
    positional_is_target = tool in NETWORK_TOOLS
    skip_next = False
    for i, a in enumerate(args):
        if skip_next:
            skip_next = False
            continue
        m = _URL.match(a)
        if m:
            scheme, netloc = m.group(1).lower(), m.group(2)
            if scheme not in ("http", "https"):
                bad.append("URL scheme '%s' not allowed (http/https only)" % scheme)
                continue
            if "@" in netloc:
                bad.append("credentials in URLs are not allowed")
                continue
            host = netloc.rsplit(":", 1)[0] if not netloc.startswith("[") else netloc[1:].split("]")[0]
            out.append(("host", host))
            continue
        if a.startswith("@"):  # dig @server
            out.append(("host", a[1:]))
            continue
        if "@" in a and not a.startswith("-"):
            bad.append("user@host targets are not allowed")
            continue
        if a in ("-connect", "--connect") and tool == "openssl" and i + 1 < len(args):
            hp = args[i + 1]
            out.append(("host", hp.rsplit(":", 1)[0].strip("[]")))
            skip_next = True
            continue
        if a.startswith("-"):
            continue
        if _ip_in(a, []) is not None:  # any literal IPv4/IPv6 address
            out.append(("host", a))
            continue
        if positional_is_target and re.match(r"^(0x[0-9a-fA-F]+|[0-9]+)$", a) and \
                not (i > 0 and args[i - 1].startswith("-")) and tool in ("ping", "ping6", "traceroute", "traceroute6",
                                                                      "tracepath", "mtr", "fping", "arping", "curl",
                                                                      "nmap", "host", "nslookup", "dig"):
            bad.append("numeric host form %r is not allowed (write a dotted IP)" % a)
            continue
        if positional_is_target and ":" in a and not _URL.match(a) and _IP_PORT.match(a) is None and \
                _HOSTPORT.match(a) is None:
            bad.append("unrecognized network target %r" % a)
            continue
        if "/" in a and not re.match(r"^[0-9a-fA-F:.]+/\d{1,3}$", a):
            continue  # a path
        mp = _IP_PORT.match(a)
        if mp and _ip_in(mp.group(1), []) is not None:
            out.append(("host", mp.group(1)))
            continue
        if re.match(r"^[0-9a-fA-F:.]+/\d{1,3}$", a):
            out.append(("net", a))
            continue
        mh = _HOSTPORT.match(a)
        if mh and positional_is_target:
            out.append(("host", mh.group(1)))
            continue
        if positional_is_target and _HOSTNAME.match(a) and not a.isdigit() and not (
                tool == "openssl" and a in OPENSSL_OK) and not (tool == "avahi-browse"):
            if "." in a or a.lower() in LOOPBACK_NAMES:
                out.append(("host", a))
    return out, bad


# PowerShell script prescreen (WS-2b item 2; H12 review). On Windows the POSIX
# metachar set is the wrong gate for a .ps1, so the script body gets its own
# gate: a novel script (not a byte-for-byte catalog recipe, those are T1 above)
# must be ONE pipeline of exact read cmdlets. The old verb whitelist (H4)
# let through `;`-chained writers, `$(...)` subexpressions, .NET member calls,
# -OutFile/-Credential/-ComputerName and secret paths; it is replaced by an
# exact-cmdlet allowlist plus a quote-aware scan:
#   * statements split on `;` / newlines, stages on `|` - tracked OUTSIDE
#     single/double quotes, so `;` `<` `>` inside a -Filter string are fine
#     ('' is a literal quote inside '...' strings);
#   * `{} () [] < > $ @ & ^ % !` are denied anywhere outside quotes
#     (control flow, subexpressions, member access, redirect, call operator,
#     expansion); a backtick is denied outright, so a `"` can never be
#     escaped and the quote state cannot be fooled;
#   * every stage head must be on PS_READ_CMDLETS (ConvertTo-Json is the only
#     non-read cmdlet, and only as the final stage) - aliases and Get-*
#     cmdlets not listed (Get-Module, Get-FormatList, ...) are blocked,
#     which is the direction the Referee is allowed to move (tighten);
#   * PS_DENY_PARAMS are denied on any stage (-OutFile writes,
#     -Credential/-AsJob prompt, -ComputerName/-CimSession/... reach out);
#   * every token is run through is_secret_path - a Get-Content of
#     C:\Windows\System32\config\SAM reads a secret, so it is blocked here.
# A script that passes is "vetted": prescreen() then waives the shell deny
# name for the powershell/pwsh binary itself (the script, not the shell, is
# the probe) and it lands on T3 - a novel probe on Windows, human approves.
PS_READ_CMDLETS = {
    # filesystem / registry
    "Get-Acl", "Get-ChildItem", "Get-Content", "Get-FileHash",
    "Get-Item", "Get-ItemProperty",
    # system state
    "Get-ComputerInfo", "Get-Counter", "Get-Date", "Get-ExecutionPolicy",
    "Get-HotFix", "Get-Host", "Get-PSDrive", "Get-Process", "Get-Service",
    # WMI / CIM, local only (-ComputerName & friends are denied params)
    "Get-CimInstance", "Get-WmiObject",
    # accounts / software / metatools
    "Get-LocalGroup", "Get-LocalGroupMember", "Get-LocalUser",
    "Get-AppxPackage", "Get-Command",
    # network, local state (an IP target still promotes the tier to T3)
    "Get-DnsClientServerAddress", "Get-NetAdapter", "Get-NetConnection",
    "Get-NetFirewallProfile", "Get-NetFirewallRule", "Get-NetIPAddress",
    "Get-NetNeighbor", "Get-NetRoute", "Get-NetTCPConnection",
    "Get-NetUDPEndpoint", "Test-Connection", "Test-NetConnection", "Test-Path",
    # logs / scheduling / defender / smb / storage
    "Get-EventLog", "Get-MpComputerStatus", "Get-MpScanStatus", "Get-MpThreat",
    "Get-ScheduledTask", "Get-WinEvent",
    "Get-SmbClientConnection", "Get-SmbClientShare", "Get-SmbConnection",
    "Get-SmbShare", "Get-SmbServerConfiguration",
    "Get-Volume", "Get-Disk", "Get-Partition", "Get-PhysicalDisk",
    # resolvers / formatters (filter form only; `{` is denied, so no
    # scriptblocks)
    "Resolve-Object", "Resolve-Path",
    "Select-Object", "Select-String", "Measure-Object",
    "Where-Object", "Sort-Object", "Group-Object",
}
# The one non-read cmdlet allowed, and only as the final pipeline stage.
PS_FINAL_CMDLETS = {"ConvertTo-Json"}
# Reason-message only: a stage head whose verb is here gets the clearer
# "denied cmdlet" message; anything else gets "not on the read allow-list".
PS_DENY_VERBS = {"Set", "Add", "Remove", "Clear", "Stop", "Start", "Restart",
                 "Resume", "Disable", "Enable", "Export", "Import", "New",
                 "Register", "Unregister", "Update", "Write", "Invoke",
                 "Exit", "iex"}
# Parameter aliases that mean one of the above (e.g. -CN is -ComputerName).
PS_DENY_PARAM_ALIASES = {"cn", "cred", "cs"}
# The only powershell.exe switches allowed before the script; the script must
# be the argument right after -Command. -EncodedCommand / -File / -e would run a
# payload the script prescreen never sees.
PS_EXE_SWITCHES = {"-noprofile", "-noninteractive", "-nologo", "-executionpolicy"}  # only as "-ExecutionPolicy Bypass"
# PowerShell is case-insensitive; the lookups compare against these.
PS_READ_CMDLETS_LOWER = {c.lower() for c in PS_READ_CMDLETS}
PS_FINAL_CMDLETS_LOWER = {c.lower() for c in PS_FINAL_CMDLETS}
PS_DENY_VERBS_LOWER = {v.lower() for v in PS_DENY_VERBS}
# Characters denied outside quoted strings (see the comment above).
PS_DENIED_CHARS = set("{}()[]<>$@&^%`")
# Parameters that turn a read cmdlet into a write, a remote, or an
# interactive session. Matched case-insensitively on the token before '='.
PS_DENY_PARAMS = {
    "out-file", "outfile",                  # writes a file
    "credential", "pscredential",           # interactive prompt / remote auth
    "asjob", "jobname",                     # async job
    "computername", "cimsession", "cimsessionoption", "sessionoption",
    "server", "uri", "remotehost", "instance", "domaincontroller",
    "configurationname", "nsroot",          # PSRemoting / remote WMI
}


def ps_prescreen(script):
    """Return a list of deny reasons for a novel PowerShell script
    (empty == plausibly read-only). One pipeline of allowlisted read
    cmdlets, no control flow, no denied params, no secret paths."""
    if not isinstance(script, str) or not script.strip():
        return ["empty PowerShell script"]
    if any(ord(c) > 0x7E for c in script):
        return ["non-ASCII characters are not allowed in a PowerShell script"]
    if "`" in script:
        return ["backtick (escape) is not allowed in a PowerShell script"]
    reasons = []
    stages = []          # (stage text, is_last_stage)
    cur = []
    quote = None
    i, n = 0, len(script)
    while i < n:
        c = script[i]
        if quote == "'":
            cur.append(c)
            if c == "'":
                if i + 1 < n and script[i + 1] == "'":
                    cur.append("'")
                    i += 2
                    continue
                quote = None
            i += 1
            continue
        if quote == '"':
            cur.append(c)
            if c == '"':
                quote = None
            i += 1
            continue
        if c in "'\"":
            quote = c
            cur.append(c)
            i += 1
            continue
        if c in PS_DENIED_CHARS:
            reasons.append("PowerShell %r is not allowed in a novel script" % c)
        if c == ";":
            stages.append((" ".join("".join(cur).split()), True))
            cur = []
        elif c == "|":
            stages.append((" ".join("".join(cur).split()), False))
            cur = []
        elif c in "\r\n":
            stages.append((" ".join("".join(cur).split()), True))
            cur = []
        else:
            cur.append(c)
        i += 1
    if quote:
        reasons.append("unterminated quote in PowerShell script")
    stages.append((" ".join("".join(cur).split()), True))
    stages = [t for t in stages if t[0]]
    if not stages:
        return ["empty PowerShell script"]
    for text, is_last in stages:
        toks = text.split()
        head = toks[0]
        allowed = PS_READ_CMDLETS_LOWER | (PS_FINAL_CMDLETS_LOWER if is_last else set())
        if head.lower() not in allowed:
            verb = head.split("-", 1)[0] if "-" in head else head
            if verb.lower() in PS_DENY_VERBS_LOWER:
                reasons.append("denied cmdlet '%s' (write/remote/run) in a novel PowerShell script" % head)
            else:
                reasons.append("cmdlet '%s' is not on the PowerShell read allow-list" % head)
        for tok in toks[1:]:
            if tok.startswith("-") and len(tok) > 1:
                p = re.split(r"[=:]", tok[1:].lower(), 1)[0]
                # PowerShell accepts any unambiguous prefix (-Comp) and
                # aliases (-CN) for a parameter name, so match prefixes too
                if p in PS_DENY_PARAM_ALIASES or (len(p) >= 2 and any(d.startswith(p) for d in PS_DENY_PARAMS)):
                    reasons.append("PowerShell parameter -%s is not allowed (write/remote/interactive)" % p)
        for tok in toks:
            t = tok.strip("'\"")
            if t.startswith("\\\\") or t.startswith("//"):
                reasons.append("UNC/network path is not allowed (it reaches another machine): %s" % t[:80])
                break
            if re.match(r"(?i)^(-\w+:)?(env|variable|cert|wsman):", t):
                reasons.append("PowerShell provider drive %s is not allowed (environment, variables, certificates, remoting)" % t[:40])
                break
            if is_secret_path(tok):
                reasons.append("PowerShell script reads a secret path: %s" % tok[:80])
                break
    return reasons[:5]


class _Lifted(Exception):
    """Internal (H31): a safety pre-block fired while the pre-blocks switch is OFF."""


def prescreen(argv, purpose="", nets=None, nt=None, which=None, realpath=None, jail_validate=None, preblocks=True):
    """The gate. -> {"ok": bool, "tier": "T1|T2|T3"|None, "reasons": [str], "argv": canonical argv|None}.

    preblocks is the admin-only "safety pre-blocks" switch (H31, default ON = blocks active).
    With preblocks=False a safety block is NOT dropped: it becomes a T3 proposal that waits
    for a human click (every autonomy mode) and runs on the host like any approved T3:
    {"ok": True, "tier": "T3", "reasons": ["PRE-BLOCK LIFTED: <why>", ...], "lifted": [<why>, ...],
    "argv": <argv>}. Malformed input (shape, control/non-ASCII characters, bad purpose) still
    blocks either way. Callers that must stay strict (learned.py, sealing.py, referee.py
    help-reads) simply never pass preblocks=False.
    """
    if not preblocks:
        try:
            return _prescreen(argv, purpose, nets, nt, which, realpath, jail_validate, False)
        except _Lifted as e:
            why = list(e.args[0])
            return {"ok": True, "tier": "T3", "reasons": ["PRE-BLOCK LIFTED: " + w for w in why],
                    "lifted": why, "argv": list(argv)}
    return _prescreen(argv, purpose, nets, nt, which, realpath, jail_validate, True)


def _container_which(name, dirs):
    """docker exec inner binary: lives in the container's /usr/bin as far as the host can tell."""
    return "/usr/bin/" + name


def _container_realpath(path):
    return path


NOT_FOUND_RE = re.compile(r"^binary '[^']*' not found in ")


def is_not_found(reason):
    """A resolve failure for a bare command name: a fact about this machine, never a question."""
    return bool(NOT_FOUND_RE.match(str(reason or "")))


def _prescreen(argv, purpose, nets, nt, which, realpath, jail_validate, preblocks):
    nt = (os.name == "nt") if nt is None else nt
    nets = nets or []
    jail_validate = jail_validate or jail.validate
    reasons = []

    def block(*why):
        if not preblocks:
            raise _Lifted(list(why))  # H31: a safety block waits for your click as T3
        return {"ok": False, "tier": None, "reasons": list(why), "argv": None}

    def shape(*why):
        # Malformed input: blocked with the pre-blocks switch ON or OFF (H31).
        return {"ok": False, "tier": None, "reasons": list(why), "argv": None}

    # 1. shape
    if not isinstance(argv, list) or not argv:
        return shape("argv must be a non-empty list")
    if len(argv) > MAX_ARGS:
        return block("argv has %d elements (max %d)" % (len(argv), MAX_ARGS))
    cmd0 = os.path.basename(str(argv[0])).lower().replace(".exe", "")
    ps_shell = nt and cmd0 in ("powershell", "pwsh")
    for idx, a in enumerate(argv):
        if not isinstance(a, str):
            return shape("argv elements must be strings")
        if len(a) > MAX_ARG_LEN:
            return shape("an argument is longer than %d chars" % MAX_ARG_LEN)
        if any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in a):
            return shape("non-ASCII or control characters in %r (lookalike/smuggling guard)" % a[:40])
        # A PowerShell script is not a POSIX-shell argument: pipes/braces/$ are
        # normal there, so it is gated only by the expansion guard (^ % !). The
        # verb prescreen (step 4.5) is the real gate for the script body.
        if ps_shell and idx == len(argv) - 1:
            bad = set(a) & WIN_METACHARS
        else:
            bad = (set(a) & METACHARS) | ((set(a) & WIN_METACHARS) if nt else set())
            if nt:
                bad.discard("\\")
        if bad:
            return block("shell metacharacter(s) %s in %r" % ("".join(sorted(bad)), a[:40]))
    if not argv[0] or argv[0].startswith("-") or argv[0].strip() != argv[0] or " " in argv[0]:
        return shape("bad command name %r" % argv[0][:40])
    if not isinstance(purpose, str) or not purpose.strip():
        return shape("a purpose is required")
    if len(purpose) > 500:
        return shape("purpose too long (max 500 chars)")

    # 2. secrets and traversal, for every tier (the jail allows $HOME; secrets inside it stay out).
    #    Metadata-only tools (ls/stat...) may NAME a secret path: they show permissions, never content.
    meta = tool_name(argv[0]) in METADATA_TOOLS
    for a in argv[1:]:
        segs = re.split(r"[\\/]", a.split("=", 1)[-1])
        if ".." in segs:
            return block("'..' path traversal in %r" % a[:60])
        s = None if meta else is_secret_path(a)
        if s:
            return block("%r names a secret (keys, credentials, shadow, browser profiles, history, process env); "
                         "check its permissions with `ls -l` or `stat` instead of reading it" % s[:80])

    # H49 item 4: `docker exec <container> <read-only cmd>` - the ONE exception
    # the CONTAINERS deny makes. The inner command must pass the SAME host
    # prescreen (recursively, so it is held to the identical read-only allowlist);
    # the wrapper is ALWAYS T3 - your decision every time, one container per ask -
    # never auto-approved and never "always". Any other docker form stays denied.
    if tool_name(argv[0]) == "docker" and len(argv) >= 4 and argv[1] == "exec":
        container, inner = argv[2], argv[3:]
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}", container):
            return shape("docker exec: bad container name %r" % container[:40])
        # The inner command runs INSIDE the (Linux) container, not on this host: judge it
        # as POSIX, and its binary is the container's (the host - Windows or a host that
        # lacks the tool - cannot say it is "not installed" there). Every name/flag/path
        # rule still applies.
        ps_inner = _prescreen(inner, purpose, nets, False, _container_which, _container_realpath,
                              jail_validate, preblocks)
        if not ps_inner["ok"]:
            return block("docker exec: the inner command does not pass the prescreen: "
                         + "; ".join(ps_inner["reasons"]))
        return {"ok": True, "tier": "T3",
                "reasons": ["docker exec into '%s' runs a prescreened read-only command inside it; "
                            "you approve every time, one container at a time" % container],
                "argv": list(argv)}

    tool = tool_name(argv[0])
    # 3. write/kill/exec flags - even in shapes the jail would allow (ss -K, ss -D FILE)
    for a in argv[1:]:
        f = _flag_hits(tool, a)
        if f:
            return block("'%s %s' can write, kill, execute or leak" % (tool, f))
    if tool == "hostnamectl" and [a for a in argv[1:] if not a.startswith("-")] not in ([], ["status"]):
        return block("hostnamectl: only status")

    # 4. T1: the jail itself is the proof
    canon, why_not = jail_validate(list(argv))
    if canon is not None:
        return {"ok": True, "tier": "T1", "reasons": ["passes the probe jail"], "argv": canon}
    reasons.append("not a jail form (%s)" % why_not)

    # 4.5. Windows: a PowerShell script that is not a fixed recipe / structured
    # tool is gated by the script prescreen (exact read-cmdlet allowlist,
    # quote-aware scan, denied params, secret paths - see ps_prescreen).
    # A passing script is VETTED: the powershell/pwsh name is then waived in
    # the shell deny list below (the script, not the shell, is the probe) and
    # the tier logic lands it on T3 - a novel probe on Windows, human approves.
    # Anything else is a final block. The Referee may tighten further.
    # AGENTIC.md §1.
    ps_vetted = False
    if ps_shell:
        pre = " ".join(a.lower() for a in argv[1:-1]).replace("-executionpolicy bypass", "-executionpolicy").split()
        if len(argv) < 3 or pre[-1:] != ["-command"] or any(a not in PS_EXE_SWITCHES for a in pre[:-1]):
            return block("powershell: a novel script must be `powershell [-NoProfile -NonInteractive -NoLogo -ExecutionPolicy Bypass] -Command <script>` "
                         "(-EncodedCommand, -File and other switches run code the prescreen cannot see)")
        psr = ps_prescreen(argv[-1])
        if psr:
            return block(*["powershell: " + r for r in psr])
        ps_vetted = True

    # 5. argv[0] deny list (name as given, before resolution)
    r = denied_name(tool)
    if r and not ps_vetted:
        return block(r)
    pos = [a for a in argv[1:] if not a.startswith("-")]
    if tool.endswith("ctl") and tool not in CTL_FREE_ARGS and pos and pos[0] not in CTL_READ_VERBS and \
            not pos[0].startswith("list-") and not pos[0].startswith("show"):
        return block("%s: only read verbs (status/show/list...)" % tool)
    for i, a in enumerate(argv[1:], 1):  # curl -X/--request: GET or HEAD only
        if tool == "curl" and (a in ("-X", "--request") or a.startswith(("-X", "--request="))):
            m = a[2:] if a.startswith("-X") and len(a) > 2 else a.split("=", 1)[1] if "=" in a else \
                (argv[i + 1] if i + 1 < len(argv) else "")
            if m.upper() not in ("GET", "HEAD"):
                return block("curl: only GET/HEAD requests")
    if tool == "sysctl" and any("=" in a for a in argv[1:]):
        return block("sysctl: setting values is not allowed")
    if tool == "ip" and set(pos) & SUBCOMMAND_DENY["ip"]:
        return block("ip: only show/list")
    if tool == "hostname" and pos:
        return block("hostname: positional arguments set the name")
    if tool == "openssl" and (not pos or pos[0] not in OPENSSL_OK):
        return block("openssl: only %s" % ", ".join(sorted(OPENSSL_OK)))
    if tool == "date" and any(not a.startswith(("+", "-")) for a in argv[1:]):
        return block("date: only display formats")

    # 6. the binary must exist in a system directory; re-check every name it goes by
    path, names, why = resolve_binary(argv[0], nt=nt, which=which, realpath=realpath)
    if why:
        return block(why)
    for n in names:
        r = denied_name(n)
        if r and not ps_vetted:
            return block(r + " (resolves to %s)" % n)
    run_argv = [path] + list(argv[1:])

    # 7. network targets: inside the subnet jail (or loopback), never a bare hostname
    targets, bad = _targets(tool, argv[1:])
    if bad:
        return block(*bad)
    network = tool in NETWORK_TOOLS or any(n in NETWORK_TOOLS for n in names)
    # openssl is a network tool only for s_client; version/ciphers/list/x509 read local state
    # (targets from -connect still force network below). Keeps `openssl version` off T3.
    if network and tool == "openssl" and pos and pos[0] in OPENSSL_OK - {"s_client"}:
        network = False
    for kind, v in targets:
        network = True
        if kind == "net":
            ok = _net_in(v, nets)
        else:
            ok = _ip_in(v, nets)
            if ok is None:
                ok = v.lower() in LOOPBACK_NAMES or None
                if ok is None:
                    return block("hostname '%s' can't be checked against the subnet jail; use an IP" % v)
        if not ok:
            return block("%s is outside the allowed subnets (%s)" % (v, ", ".join(str(n) for n in nets) or "none"))
    if network:
        reasons.append("touches the network: always needs your approval")
        return {"ok": True, "tier": "T3", "reasons": reasons, "argv": run_argv}
    if nt:
        # WS-2b item 2: on Windows there is no read-only sandbox (T2) - anything
        # that is not a fixed recipe (T1) always needs the human.
        reasons.append("Windows: no T2 sandbox - everything novel needs your approval")
        return {"ok": True, "tier": "T3", "reasons": reasons, "argv": run_argv}
    reasons.append("novel local probe: read-only sandbox only")
    return {"ok": True, "tier": "T2", "reasons": reasons, "argv": run_argv}


# ---------------------------------------------------------------- output hygiene
_REDACT = [
    (re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?(-----END [A-Z0-9 ]*PRIVATE KEY-----|$)", re.S),
     "[REDACTED PRIVATE KEY]"),
    (re.compile(r"(?i)\b(authorization|bearer)\s*[:=]?\s*[A-Za-z0-9._~+/=-]{12,}"), r"\1 [REDACTED]"),
    (re.compile(r"(?i)((?:api[_-]?key|secret|token|passw(?:or)?d|passwd|pwd|credential|private[_-]?key)"
                r"[A-Za-z0-9_]*\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|\S+)"), r"\1[REDACTED]"),
    (re.compile(r"(?i)(\"[A-Za-z0-9_]*(key|secret|token)[A-Za-z0-9_]*\"\s*:\s*)\"[^\"]{16,}\""), r'\1"[REDACTED]"'),
    (re.compile(r"\b(privkey|nodekey|mkey|discokey|nlpriv):[0-9a-f]{32,}"), r"\1:[REDACTED]"),
    (re.compile(r"\b(sk-[A-Za-z0-9_-]{16,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|xox[abpr]-[A-Za-z0-9-]{10,}|"
                r"hf_[A-Za-z0-9]{30,}|glpat-[A-Za-z0-9_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+)"),
     "[REDACTED TOKEN]"),
]


def redact(text):
    """Scrub obvious secrets from probe output before it is stored or shown to a model."""
    for pat, rep in _REDACT:
        text = pat.sub(rep, text)
    return text
