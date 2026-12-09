"""Windows catalog: parsers + checks against captured-shape PowerShell JSON (runs on any OS)."""
import json
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from escapish import checks, jail, recipes_win as w  # noqa: E402


def R(obj, ok=True):
    return {"argv": [], "ok": ok, "rc": 0 if ok else 1, "out": json.dumps(obj) if not isinstance(obj, str) else obj,
            "ms": 1, "error": None}


def data_of(*updates):
    d = {}
    for u in updates:
        d.update(u["data"])
    return d


class WinJail(unittest.TestCase):
    def test_only_fixed_scripts(self):
        for name in w.SCRIPTS:
            self.assertIsNone(jail.validate(w.ps(name))[1], name)
        self.assertIsNotNone(jail.validate(w.PS + ["Remove-Item C:\\ -Recurse"])[1])
        self.assertIsNotNone(jail.validate(w.PS + [w.SCRIPTS["os"] + "; Stop-Computer"])[1])
        self.assertIsNotNone(jail.validate(["powershell", "-Command", w.SCRIPTS["os"]])[1])

    def test_every_recipe_argv_is_allowed(self):
        for r in w.RECIPES:
            if callable(r["argv"]):
                continue
            for a in r["argv"]:
                self.assertIsNone(jail.validate(a)[1], r["id"])

    def test_scripts_are_read_only(self):
        bad = ("Set-", "Remove-", "New-", "Stop-", "Start-", "Invoke-", "Enable-", "Disable-", "Add-", "Clear-",
               "Restart-", "Out-File", "Invoke-WebRequest", "iex", "Register-", "Unregister-")
        for name, script in w.SCRIPTS.items():
            for b in bad:
                self.assertNotIn(b, script, name)


class WinParsers(unittest.TestCase):
    def test_os_and_listen(self):
        u = w.parse_os([R({"Caption": "Microsoft Windows 11 Pro", "Version": "10.0.26100", "BuildNumber": "26100",
                           "Boot": "2026-11-20T08:00:00.0000000+00:00", "TotalVisibleMemorySize": 33554432,
                           "FreePhysicalMemory": 16777216})])
        self.assertEqual(u["data"]["os"]["id"], "windows")
        self.assertEqual(u["data"]["mem"]["used_pct"], 50)
        lu = w.parse_listen([R([{"LocalAddress": "0.0.0.0", "LocalPort": 3389, "Proc": "svchost"},
                                {"LocalAddress": "127.0.0.1", "LocalPort": 5939, "Proc": "TeamViewer"},
                                {"LocalAddress": "::", "LocalPort": 445, "Proc": "System"}]),
                             R({"LocalAddress": "0.0.0.0", "LocalPort": 137})])
        ports = {p["port"]: p["exposure"] for p in lu["data"]["listening"]}
        self.assertEqual(ports[3389], "any")
        self.assertEqual(ports[5939], "local")
        ids = {b["id"] for b in lu["buildings"]}
        self.assertIn("self:net:port:tcp:445", ids)
        f = {x["key"] for x in checks.check_ports(lu["data"])}
        self.assertIn("risky-port:445", f)

    def test_single_object_json_is_wrapped(self):
        self.assertEqual(w.jarr(R({"a": 1})), [{"a": 1}])
        self.assertEqual(w.jarr(R("", ok=False)), [])

    def test_network_parsers(self):
        a = w.parse_addr([R([{"InterfaceAlias": "Ethernet", "IPAddress": "10.44.0.42", "PrefixLength": 24},
                             {"InterfaceAlias": "vEthernet (WSL)", "IPAddress": "172.20.0.1", "PrefixLength": 20},
                             {"InterfaceAlias": "Loopback Pseudo-Interface 1", "IPAddress": "127.0.0.1", "PrefixLength": 8}])])
        self.assertEqual([i["name"] for i in a["data"]["ifaces"]], ["Ethernet"])
        r = w.parse_routes([R([{"DestinationPrefix": "0.0.0.0/0", "NextHop": "10.44.0.1", "InterfaceAlias": "Ethernet"},
                              {"DestinationPrefix": "10.44.0.0/24", "NextHop": "0.0.0.0", "InterfaceAlias": "Ethernet"},
                              {"DestinationPrefix": "224.0.0.0/4", "NextHop": "0.0.0.0", "InterfaceAlias": "Ethernet"}])])
        self.assertEqual(r["data"]["gateway"], {"ip": "10.44.0.1", "dev": "Ethernet"})
        self.assertEqual(r["data"]["lans"], ["10.44.0.0/24"])
        n = w.parse_arp([R([{"IPAddress": "10.44.0.20", "LinkLayerAddress": "AA-BB-CC-DD-EE-FF", "InterfaceAlias": "Ethernet"},
                            {"IPAddress": "10.44.0.255", "LinkLayerAddress": "FF-FF-FF-FF-FF-FF", "InterfaceAlias": "Ethernet"}])])
        self.assertEqual([x["ip"] for x in n["data"]["lan_neighbors"]], ["10.44.0.20"])


class WinChecks(unittest.TestCase):
    def test_stopped_auto_parser(self):
        # 0 results: the script prints "[]" when the WMI filter matches nothing
        u = w.parse_stopped_auto([R("[]")])
        self.assertEqual(u["data"]["stopped_auto"], [])
        self.assertEqual(u["buildings"], [])
        self.assertEqual(u["say"], "No auto-start services stopped")
        # 1 result: ConvertTo-Json returns a bare object, jarr must wrap it
        u = w.parse_stopped_auto([R({"Name": "WinRM", "DisplayName": "Remote Service Management",
                                     "State": "Stopped", "ExitCode": 1, "DelayedAutoStart": False})])
        self.assertEqual(u["data"]["stopped_auto"], [{"unit": "WinRM", "desc": "Remote Service Management",
                                                       "state": "Stopped", "exit": 1}])
        self.assertEqual([b["id"] for b in u["buildings"]], ["self:svc:autostop"])
        self.assertEqual(u["say"], "1 auto-start services stopped")
        # many, mixed with benign delayed/trigger-start services: only the rest are flagged
        rows = [{"Name": n, "DisplayName": n + " display", "State": "Stopped", "ExitCode": 0,
                 "DelayedAutoStart": n in ("gupdate", "edgeupdate")}
                for n in ("gupdate", "MapsBroker", "sppsvc", "RemoteRegistry", "edgeupdate",
                          "GoogleUpdaterService", "WbioSrvc", "WinRM", "Spooler", "TermService")]
        u = w.parse_stopped_auto([R(rows)])
        self.assertEqual([s["unit"] for s in u["data"]["stopped_auto"]], ["WinRM", "Spooler", "TermService"])
        self.assertEqual(u["say"], "3 auto-start services stopped")
        # benign-only: every stopped auto service is a known delayed/trigger-start one
        u = w.parse_stopped_auto([R([{"Name": n, "DisplayName": n, "State": "Stopped", "ExitCode": 0,
                                      "DelayedAutoStart": False} for n in
                                     ("gupdate", "MapsBroker", "sppsvc", "RemoteRegistry", "edgeupdate",
                                      "GoogleUpdaterService", "WbioSrvc")])])
        self.assertEqual(u["data"]["stopped_auto"], [])
        self.assertEqual(u["buildings"], [])

    def test_stopped_auto_check(self):
        d = {"platform": "windows", "stopped_auto": [{"unit": "WinRM", "desc": "Remote Service Management",
                                                       "state": "Stopped", "exit": 1},
                                                      {"unit": "Spooler", "desc": "Print Spooler",
                                                       "state": "Stopped", "exit": 0}]}
        f = {x["key"]: x for x in checks.check_hygiene(d)}
        self.assertEqual(f["win-stopped-auto"]["severity"], "low")
        self.assertIn("WinRM, Spooler", f["win-stopped-auto"]["evidence"])
        self.assertIn("Start-Service", f["win-stopped-auto"]["fix"])
        self.assertEqual(checks.check_hygiene({"platform": "windows", "stopped_auto": []}), [])

    def test_hardening_findings(self):
        d = data_of(
            {"data": {"platform": "windows"}},
            w.parse_defender([R({"AntivirusEnabled": True, "RealTimeProtectionEnabled": False, "AntivirusSignatureAge": 1})]),
            w.parse_firewall([R([{"Name": "Domain", "Enabled": True, "DefaultInboundAction": "Block"},
                                 {"Name": "Public", "Enabled": False, "DefaultInboundAction": "Block"}])]),
            w.parse_smb([R({"EnableSMB1Protocol": True, "RequireSecuritySignature": False})]),
            w.parse_rdp([R({"Deny": 0, "NLA": 0, "Port": 3389})]),
            w.parse_uac([R({"EnableLUA": 0})]),
            w.parse_users([R([{"Name": "Administrator", "Enabled": True, "PasswordRequired": True,
                               "SID": "S-1-5-21-1-2-3-500"},
                              {"Name": "Guest", "Enabled": True, "PasswordRequired": False, "SID": "S-1-5-21-1-2-3-501"},
                              {"Name": "alex", "Enabled": True, "PasswordRequired": True, "SID": "S-1-5-21-1-2-3-1001"}]),
                           R([{"Name": "PC\\Administrator"}, {"Name": "PC\\alex"}]), R("PC\\alex\nTrue\n")]),
        )
        keys = {f["key"]: f["severity"] for f in checks.run_all(d)}
        for k, sev in {"defender-off": "high", "winfw-off": "high", "smb1": "high", "rdp-nla": "high",
                       "uac-off": "high", "guest-on": "high", "builtin-admin": "medium", "nopw:Guest": "critical",
                       "win-admins": "info"}.items():
            self.assertEqual(keys.get(k), sev, k)
        self.assertNotIn("no-firewall", keys)  # Linux firewall check stays out of Windows
        self.assertTrue(d["me_admin"])

    def test_patch_age(self):
        d = w.parse_hotfix([R([{"HotFixID": "KB5040000", "On": "2026-01-01"}])])["data"]
        f = {x["key"]: x for x in checks.check_updates(d)}
        self.assertEqual(f["win-patch-stale"]["severity"], "high")


if __name__ == "__main__":
    unittest.main()


class PsPrescreenBypassReview(unittest.TestCase):
    """Bypasses found reviewing H12 (2026-12-01): only the last argv element was screened."""

    def _ps(self, argv):
        from escapish import vetting
        return vetting.prescreen(argv, "t", nt=True,
                                 which=lambda n, d=None: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\%s.exe" % n,
                                 realpath=lambda p: p)

    def test_exe_switches_that_hide_a_payload_block(self):
        for argv in (["powershell", "-EncodedCommand", "SQBFAFgA", "Get-Date"],
                     ["powershell", "-File", "C:\\x.ps1", "Get-Date"],
                     ["powershell", "-e", "SQBFAFgA", "-Command", "Get-Date"],
                     ["powershell", "Get-Date"]):
            self.assertFalse(self._ps(argv)["ok"], argv)

    def test_plain_command_form_still_reaches_t3(self):
        r = self._ps(["powershell", "-NoProfile", "-NonInteractive", "-Command", "Get-Service | ConvertTo-Json"])
        self.assertTrue(r["ok"], r)
        self.assertEqual(r["tier"], "T3")

    def test_abbreviated_and_aliased_remote_params_block(self):
        for s in ("Get-WmiObject Win32_OperatingSystem -Comp evil",
                  "Get-WmiObject Win32_OperatingSystem -CN evil",
                  "Get-CimInstance Win32_Service -CimS x",
                  "Get-Process -ComputerName:evil"):
            self.assertFalse(self._ps(["powershell", "-Command", s])["ok"], s)

    def test_unc_paths_and_provider_drives_block(self):
        for s in ("Get-Content \\\\10.9.9.9\\share\\x",
                  "Get-ChildItem '//host/share'",
                  "Get-ChildItem Env:",
                  "Get-Item env:ESCAPISH_LLM_KEY",
                  "Get-ChildItem Cert:\\CurrentUser\\My",
                  "Get-ChildItem -Path:Variable:"):
            self.assertFalse(self._ps(["powershell", "-Command", s])["ok"], s)
