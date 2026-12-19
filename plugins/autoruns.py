# Autoruns for Volatility 3: registry persistence sweep with triage heuristics
# and live-process cross-reference.  Licensed under the Volatility Software
# License 1.0 (https://www.volatilityfoundation.org/license/vsl-v1.0) so that it
# can be merged upstream unchanged.
#
# Copyright 2026 Mick Paja
"""windows.registry.autoruns (loaded as ``autoruns.Autoruns`` from a plugin dir).

Walks every registry hive that is resident in a Windows memory image and
reports the ~45 well known auto-start extensibility points (ASEPs): Run keys,
Winlogon, AppInit_DLLs, Image File Execution Options, Active Setup, services,
LSA packages, print monitors, Netsh helpers, BHOs, boot-execute, ...

On top of the raw list it adds three things Volatility 3 does not offer today:

* Triage flags per entry (temp/user-writable path, script host, encoded
  command, URL, masquerading system name, tampered Winlogon values, unknown LSA
  package, IFEO debugger hijack, double extension, unquoted service path, ...)
  and a HIGH/MEDIUM/INFO score.
* A "Running" column: PIDs of live processes whose image name matches the
  persisted executable, so "persisted AND running" is visible at a glance.
* Memory-only view: values come from the in-memory hive copy, so
  changes that were never flushed to disk are included (`Volatile`/dirty
  data that a disk-based Autoruns run cannot see).
"""

import datetime
import logging
import re
from typing import Dict, Iterator, List, Optional, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.layers import registry as registry_layer
from volatility3.framework.renderers import conversion, format_hints
from volatility3.framework.symbols.windows.extensions import registry as reg_ext
from volatility3.plugins.windows import pslist
from volatility3.plugins.windows.registry import hivelist

vollog = logging.getLogger(__name__)

# --------------------------------------------------------------------------
# Location table
#   kinds: "software", "system", "user" (NTUSER.DAT / DEFAULT)
#   mode : "all"   -> every value under the key is a command
#          "names" -> only the named values
#          "sub"   -> for each subkey, read the named values
#          "subkeys" -> each subkey name is the item (BHO style)
#   {CCS} is replaced with the resolved control set.
# --------------------------------------------------------------------------
_CV = r"Microsoft\Windows\CurrentVersion"
_NT = r"Microsoft\Windows NT\CurrentVersion"
_U = r"Software"

# (kind, category, mitre, path, mode, names, wow64)
LOCATIONS: List[tuple] = [
    ("software", "Run", "T1547.001", _CV + r"\Run", "all", (), True),
    ("software", "RunOnce", "T1547.001", _CV + r"\RunOnce", "all", (), True),
    ("software", "RunOnceEx", "T1547.001", _CV + r"\RunOnceEx", "all", (), False),
    ("software", "RunServices", "T1547.001", _CV + r"\RunServices", "all", (), False),
    ("software", "RunServicesOnce", "T1547.001", _CV + r"\RunServicesOnce", "all", (), False),
    ("software", "PoliciesRun", "T1547.001", _CV + r"\Policies\Explorer\Run", "all", (), True),
    ("user", "Run", "T1547.001", _U + "\\" + _CV + r"\Run", "all", (), False),
    ("user", "RunOnce", "T1547.001", _U + "\\" + _CV + r"\RunOnce", "all", (), False),
    ("user", "PoliciesRun", "T1547.001", _U + "\\" + _CV + r"\Policies\Explorer\Run", "all", (), False),
    ("user", "WindowsLoadRun", "T1547.004", _U + "\\" + _NT + r"\Windows", "names", ("Load", "Run"), False),
    ("user", "Winlogon(user)", "T1547.004", _U + "\\" + _NT + r"\Winlogon", "names", ("Shell", "Userinit"), False),
    ("user", "LogonScript", "T1037.001", r"Environment", "names", ("UserInitMprLogonScript",), False),
    ("user", "CmdAutoRun", "T1546", _U + r"\Microsoft\Command Processor", "names", ("AutoRun",), False),
    ("software", "CmdAutoRun", "T1546", r"Microsoft\Command Processor", "names", ("AutoRun",), True),
    ("software", "Winlogon", "T1547.004", _NT + r"\Winlogon", "names",
     ("Shell", "Userinit", "Taskman", "AppSetup", "VmApplet", "GinaDLL", "System", "UIHost", "SaveDumpStart"), False),
    ("software", "WinlogonNotify", "T1547.004", _NT + r"\Winlogon\Notify", "sub", ("DllName",), False),
    ("software", "AppInit_DLLs", "T1546.010", _NT + r"\Windows", "names", ("AppInit_DLLs",), True),
    ("software", "IFEO-Debugger", "T1546.012", _NT + r"\Image File Execution Options", "sub", ("Debugger",), True),
    ("software", "SilentProcessExit", "T1546.012", _NT + r"\SilentProcessExit", "sub", ("MonitorProcess",), False),
    ("software", "ActiveSetup", "T1547.014", r"Microsoft\Active Setup\Installed Components", "sub", ("StubPath",), True),
    ("software", "ShellExecuteHook", "T1546", _CV + r"\Explorer\ShellExecuteHooks", "all", (), False),
    ("software", "ShellServiceObject", "T1546", _CV + r"\ShellServiceObjectDelayLoad", "all", (), False),
    ("software", "SharedTaskScheduler", "T1546", _CV + r"\Explorer\SharedTaskScheduler", "all", (), False),
    ("software", "BHO", "T1176", _CV + r"\Explorer\Browser Helper Objects", "subkeys", (), True),
    ("software", "Drivers32", "T1546", _NT + r"\Drivers32", "all", (), True),
    ("software", "NetshHelper", "T1546.007", r"Microsoft\NetSh", "all", (), False),
    ("software", "ExeHijack", "T1546.001", r"Classes\exefile\shell\open\command", "names", ("",), False),
    ("software", "ExeHijack", "T1546.001", r"Classes\batfile\shell\open\command", "names", ("",), False),
    ("software", "ExeHijack", "T1546.001", r"Classes\cmdfile\shell\open\command", "names", ("",), False),
    ("software", "ExeHijack", "T1546.001", r"Classes\comfile\shell\open\command", "names", ("",), False),
    ("system", "BootExecute", "T1547", r"{CCS}\Control\Session Manager", "names",
     ("BootExecute", "SetupExecute", "PlatformExecute", "Execute", "S0InitialCommand"), False),
    ("system", "LSA", "T1547.002", r"{CCS}\Control\Lsa", "names",
     ("Authentication Packages", "Notification Packages", "Security Packages"), False),
    ("system", "LSA-OSConfig", "T1547.002", r"{CCS}\Control\Lsa\OSConfig", "names", ("Security Packages",), False),
    ("system", "AppCertDLLs", "T1546.009", r"{CCS}\Control\Session Manager\AppCertDlls", "all", (), False),
    ("system", "SecurityProviders", "T1547.005", r"{CCS}\Control\SecurityProviders", "names", ("SecurityProviders",), False),
    ("system", "PrintMonitor", "T1547.010", r"{CCS}\Control\Print\Monitors", "sub", ("Driver",), False),
    ("system", "TerminalServerWds", "T1547", r"{CCS}\Control\Terminal Server\Wds\rdpwd", "names", ("StartupPrograms",), False),
    ("system", "TerminalServerInit", "T1547", r"{CCS}\Control\Terminal Server\WinStations\RDP-Tcp", "names", ("InitialProgram",), False),
    ("system", "TimeProvider", "T1547.003", r"{CCS}\Services\W32Time\TimeProviders", "sub", ("DllName",), False),
    ("system", "NetworkProvider", "T1556", r"{CCS}\Control\NetworkProvider\Order", "names", ("ProviderOrder",), False),
]

# --------------------------------------------------------------------------
# Heuristics (pure Python: unit-testable without a memory image)
# --------------------------------------------------------------------------
RE_USER_WRITABLE = re.compile(
    r"\\(temp|tmp|appdata|programdata|users\\public|recycler|\$recycle\.bin|"
    r"windows\\debug|windows\\tasks|windows\\temp|downloads|local settings\\temp|"
    r"intel\\logs|perflogs)\\", re.I)
RE_SCRIPT_HOST = re.compile(
    r"\b(powershell|pwsh|wscript|cscript|mshta|certutil|bitsadmin|installutil|"
    r"regasm|regsvcs|msbuild)(\.exe)?\b|cmd(\.exe)?\s+/[ckq]\b|"
    r"rundll32(\.exe)?[^|]*(javascript|vbscript|mshtml)|regsvr32(\.exe)?[^|]*(scrobj|/i:\s*https?)|"
    r"\.(vbs|vbe|js|jse|wsf|hta|ps1|bat|cmd)\b", re.I)
RE_ENCODED = re.compile(r"(-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{20,})|([A-Za-z0-9+/]{80,}={0,2})", re.I)
RE_URL = re.compile(r"\b(https?|ftp)://|\\\\[\w.\-]+\\", re.I)
RE_DOUBLE_EXT = re.compile(r"\.(pdf|docx?|xlsx?|jpe?g|png|txt|zip|rar)\.(exe|scr|bat|com|pif|cmd|vbs|js)\b", re.I)
RE_FIRST_EXE = re.compile(r'^\s*"([^"]+)"|^\s*([^\s"]+\.(?:exe|dll|sys|scr|com|bat|cmd))', re.I)

SYSTEM_NAMES = {
    "svchost.exe": r"\windows\system32\\", "lsass.exe": r"\windows\system32\\",
    "csrss.exe": r"\windows\system32\\", "services.exe": r"\windows\system32\\",
    "winlogon.exe": r"\windows\system32\\", "smss.exe": r"\windows\system32\\",
    "spoolsv.exe": r"\windows\system32\\", "taskhost.exe": r"\windows\system32\\",
    "taskhostw.exe": r"\windows\system32\\", "explorer.exe": r"\windows\\",
    "wininit.exe": r"\windows\system32\\", "dllhost.exe": r"\windows\system32\\",
}
KNOWN_LSA_AUTH = {"msv1_0", "kerberos"}
KNOWN_LSA_NOTIFY = {"scecli", "rassfm", "kdcsvc", "cryptsvc", "wdigest"}
KNOWN_LSA_SECURITY = {"kerberos", "msv1_0", "schannel", "wdigest", "tspkg", "pku2u", "cloudap", "negoexts", "", '""'}
KNOWN_NOTIFY_DLLS = {"wlnotify.dll", "crypt32.dll", "cryptnet.dll", "cscdll.dll", "sclgntfy.dll",
                     "dimsntfy.dll", "igfxsrvc.dll", "wzcdlg.dll"}
# Windows 10/11 default VmApplet is "SystemPropertiesPerformance.exe /pagefile"
KNOWN_VMAPPLET = re.compile(r'^"?(?:[a-z]:\\windows\\system32\\)?systempropertiesperformance\.exe"?\s+/pagefile$')
# Per-user vendor auto-starts that live under %LOCALAPPDATA% by design.  Matching is
# exact (user profile + vendor path + exe name) so a dropper in a look-alike folder is still flagged.
RE_KNOWN_USER_APPS = re.compile(
    r'^"?[a-z]:\\users\\[^\\]+\\appdata\\local\\microsoft\\'
    r'(?:onedrive\\onedrive\.exe|onedrive\\\d[\d.]*\\filesyncconfig\.exe|teams\\update\.exe)"?'
    r'(?:\s+/[a-z]+)*\s*$', re.I)
KNOWN_IFEO_DEBUGGER_OK = ("vsjitdebugger.exe", "ntsd -d", "drwtsn32")
HIGH_FLAGS = {"APPCERT", "ENCODED", "URL", "MASQUERADE", "WINLOGON_TAMPER", "LSA_UNKNOWN", "IFEO_DEBUGGER",
              "APPINIT", "DOUBLE_EXT", "BOOTEXEC_TAMPER", "SILENTEXIT", "EXE_HIJACK", "TEMP_PATH+SCRIPT"}
MED_FLAGS = {"NOTIFY_DLL", "TEMP_PATH", "SCRIPT_HOST", "UNQUOTED_PATH", "TERMSRV_INIT", "LOGON_SCRIPT", "CMD_AUTORUN"}


def first_executable(command: str) -> Optional[str]:
    """Return the executable path/name a command line starts with."""
    if not command:
        return None
    m = RE_FIRST_EXE.match(command)
    if m:
        return (m.group(1) or m.group(2)).strip()
    tok = command.strip().split(None, 1)
    return tok[0] if tok else None


def basename(path: str) -> str:
    return re.split(r"[\\/]", path.strip().strip('"'))[-1].lower()


def assess(category: str, name: str, data: str, extra: str = "") -> List[str]:
    """Return the list of triage flags for one persistence entry."""
    flags: List[str] = []
    d = (data or "").strip()
    low = d.lower()
    full = (d + " " + extra).strip()

    if category == "AppInit_DLLs" and d.strip('" '):
        flags.append("APPINIT")
    if category == "IFEO-Debugger" and d and not any(ok in low for ok in KNOWN_IFEO_DEBUGGER_OK):
        flags.append("IFEO_DEBUGGER")
    if category == "SilentProcessExit" and d:
        flags.append("SILENTEXIT")
    if category == "ExeHijack":
        # default handler must be '"%1" %*' (or the legacy "%1" %*)
        if d and not re.fullmatch(r'"?%1"?\s*%\*', d):
            flags.append("EXE_HIJACK")
    if category in ("Winlogon", "Winlogon(user)"):
        n = name.lower()
        if n == "shell" and low.strip('" ,') not in ("explorer.exe", "explorer"):
            flags.append("WINLOGON_TAMPER")
        elif n == "userinit" and not re.fullmatch(
                r'(?:[a-z]:)?[\\a-z0-9_ ]*\\system32\\userinit\.exe,?|userinit\.exe,?', low.strip()):
            flags.append("WINLOGON_TAMPER")
        elif n in ("taskman", "appsetup", "vmapplet", "ginadll") and d and \
                not (n == "vmapplet" and ("sysdm.cpl" in low or KNOWN_VMAPPLET.match(low))) and \
                not (n == "ginadll" and low == "msgina.dll"):
            flags.append("WINLOGON_TAMPER")
    if category == "WinlogonNotify" and d:
        nb = basename(d)
        in_sys = "\\" not in d or "\\system32\\" in low
        if nb not in KNOWN_NOTIFY_DLLS or not in_sys:
            flags.append("NOTIFY_DLL")
    if category == "BootExecute":
        n = name.lower()
        if n == "bootexecute":
            if low.replace("\x00", "\n").split("\n")[0:1] != ["autocheck autochk *"] or \
                    len([x for x in re.split(r"[\x00\n]", d) if x.strip()]) > 1:
                flags.append("BOOTEXEC_TAMPER")
        elif d.strip():
            flags.append("BOOTEXEC_TAMPER")
    if category == "AppCertDLLs" and d:
        flags.append("APPCERT")
    if category in ("LSA", "LSA-OSConfig"):
        items = [x.strip().lower() for x in re.split(r"[\x00\n,]", d) if x.strip()]
        known = {"authentication packages": KNOWN_LSA_AUTH, "notification packages": KNOWN_LSA_NOTIFY,
                 "security packages": KNOWN_LSA_SECURITY}.get(name.lower(), set())
        if any(i.replace(".dll", "") not in known for i in items):
            flags.append("LSA_UNKNOWN")
    if category == "SecurityProviders":
        if any(i.strip().lower().replace(".dll", "") not in KNOWN_LSA_SECURITY | {"credssp", "digest", "negotiate", "ntlm", "msapsspc", "msnsspc", "saslprofile"}
               for i in d.split(",") if i.strip()):
            flags.append("LSA_UNKNOWN")
    if category == "TerminalServerInit" and d:
        flags.append("TERMSRV_INIT")
    if category == "LogonScript" and d:
        flags.append("LOGON_SCRIPT")
    if category == "CmdAutoRun" and d:
        flags.append("CMD_AUTORUN")

    exe = first_executable(d) or ""
    if RE_ENCODED.search(full):
        flags.append("ENCODED")
    if RE_URL.search(full):
        flags.append("URL")
    if RE_DOUBLE_EXT.search(full):
        flags.append("DOUBLE_EXT")
    tmp = bool(RE_USER_WRITABLE.search("\\" + full.replace("/", "\\").lstrip("\\")))
    if tmp and RE_KNOWN_USER_APPS.match(d) and category in ("Run", "RunOnce"):
        tmp = False
    scr = bool(RE_SCRIPT_HOST.search(full))
    if tmp and scr:
        flags.append("TEMP_PATH+SCRIPT")
    elif tmp:
        flags.append("TEMP_PATH")
    elif scr and category not in ("Winlogon", "BootExecute", "LSA", "SecurityProviders") and "SCRIPT_HOST" not in flags:
        flags.append("SCRIPT_HOST")
    b = basename(exe) if exe else ""
    if b in SYSTEM_NAMES and "\\" in exe:
        expect = SYSTEM_NAMES[b].replace("\\\\", "\\")
        if expect not in exe.lower().replace("%systemroot%", "\\windows").replace("%windir%", "\\windows").replace("\\\\", "\\") \
                and not exe.lower().startswith(("system32", "\\systemroot\\system32")):
            flags.append("MASQUERADE")
    if category == "Service":
        raw = d.strip()
        m = re.match(r"^(?:\\\?\?\\)?([a-z]:\\[^\"]*?\.(?:exe|sys))(?:\s|$)", raw, re.I)
        if m and not raw.startswith('"') and " " in m.group(1):
            flags.append("UNQUOTED_PATH")
    return sorted(set(flags))


def score(flags: List[str]) -> str:
    if any(f in HIGH_FLAGS for f in flags):
        return "HIGH"
    if any(f in MED_FLAGS for f in flags):
        return "MEDIUM"
    return "INFO"


# --------------------------------------------------------------------------
# Plugin
# --------------------------------------------------------------------------
class Autoruns(interfaces.plugins.PluginInterface):
    """Registry persistence sweep (Run keys, Winlogon, IFEO, AppInit, services,
    LSA, ...) with triage flags and a live-process cross-reference."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.ModuleRequirement(
                name="kernel", description="Windows kernel", architectures=["Intel32", "Intel64"]),
            requirements.VersionRequirement(name="hivelist", component=hivelist.HiveList, version=(2, 0, 0)),
            requirements.VersionRequirement(name="pslist", component=pslist.PsList, version=(3, 0, 0)),
            requirements.BooleanRequirement(
                name="suspicious", description="Only show entries with MEDIUM/HIGH score",
                default=False, optional=True),
            requirements.BooleanRequirement(
                name="all-services", description="Include demand-start/disabled services (default: boot/system/auto only)",
                default=False, optional=True),
        ]

    # ---- registry helpers -------------------------------------------------
    @staticmethod
    def _hive_kind(hive_name: str) -> Optional[str]:
        n = hive_name.lower().replace("/", "\\")
        leaf = n.rsplit("\\", 1)[-1]
        if leaf == "software":
            return "software"
        if leaf == "system":
            return "system"
        if leaf in ("ntuser.dat", "default"):
            return "user"
        return None

    @staticmethod
    def _decode(value) -> str:
        try:
            raw = value.decode_data()
            vtype = reg_ext.RegValueTypes(value.Type)
        except (ValueError, exceptions.InvalidAddressException, registry_layer.RegistryException):
            return ""
        if isinstance(raw, int):
            return str(raw)
        if not isinstance(raw, (bytes, bytearray)):
            return str(raw)
        try:
            if vtype == reg_ext.RegValueTypes.REG_MULTI_SZ:
                return "\n".join(s for s in raw.decode("utf-16-le", "replace").split("\x00") if s)
            if vtype in (reg_ext.RegValueTypes.REG_SZ, reg_ext.RegValueTypes.REG_EXPAND_SZ):
                return raw.decode("utf-16-le", "replace").split("\x00")[0]
            return raw[:64].hex()
        except Exception:  # pragma: no cover - defensive
            return ""

    @staticmethod
    def _vname(node) -> str:
        try:
            return str(node.get_name())
        except (exceptions.InvalidAddressException, registry_layer.RegistryException):
            return ""

    def _values(self, keynode) -> Dict[str, str]:
        out = {}
        try:
            for v in keynode.get_values():
                out[self._vname(v)] = self._decode(v)
        except (exceptions.InvalidAddressException, registry_layer.RegistryException):
            pass
        return out

    def _subkeys(self, keynode):
        try:
            for k in keynode.get_subkeys():
                yield k
        except (exceptions.InvalidAddressException, registry_layer.RegistryException):
            return

    @staticmethod
    def _lw(keynode) -> datetime.datetime:
        try:
            return conversion.wintime_to_datetime(keynode.LastWriteTime.QuadPart)
        except Exception:
            return renderers.UnreadableValue()

    @staticmethod
    def _get_key(hive, path: str):
        try:
            return hive.get_key(path)
        except (KeyError, exceptions.InvalidAddressException, registry_layer.RegistryException):
            return None

    def _resolve_ccs(self, hive) -> List[str]:
        """Return the control set key names to walk (current one first)."""
        sel = self._get_key(hive, "Select")
        names = []
        if sel is not None:
            cur = self._values(sel).get("Current")
            if cur and cur.isdigit():
                names.append("ControlSet%03d" % int(cur))
        for cand in ("CurrentControlSet", "ControlSet001"):
            if cand not in names:
                names.append(cand)
        for n in names:
            if self._get_key(hive, n) is not None:
                return [n]
        return []

    # ---- walking ----------------------------------------------------------
    def _walk_hive(self, hive, kind: str, hname: str) -> Iterator[tuple]:
        ccs = self._resolve_ccs(hive) if kind == "system" else [None]
        if kind == "system" and not ccs:
            return
        for (k, category, mitre, path, mode, names, wow) in LOCATIONS:
            if k != kind:
                continue
            paths = [path.replace("{CCS}", ccs[0] or "")]
            if wow and kind == "software":
                paths.append(path.replace("Microsoft\\", "Wow6432Node\\Microsoft\\", 1)
                             if path.startswith("Microsoft\\") else path)
            for p in dict.fromkeys(paths):
                node = self._get_key(hive, p)
                if node is None:
                    continue
                lw = self._lw(node)
                if mode == "all":
                    for n, v in self._values(node).items():
                        yield category, mitre, hname, p, n or "(Default)", v, lw, ""
                elif mode == "names":
                    vals = self._values(node)
                    lowmap = {a.lower(): a for a in vals}
                    for want in names:
                        if want.lower() in lowmap:
                            real = lowmap[want.lower()]
                            yield category, mitre, hname, p, real or "(Default)", vals[real], lw, ""
                else:  # sub / subkeys
                    for sk in self._subkeys(node):
                        sname = self._vname(sk)
                        slw = self._lw(sk)
                        if mode == "subkeys":
                            yield category, mitre, hname, p + "\\" + sname, sname, self._bho_dll(hive, sname), slw, ""
                            continue
                        vals = self._values(sk)
                        lowmap = {a.lower(): a for a in vals}
                        for want in names:
                            if want.lower() in lowmap and vals[lowmap[want.lower()]]:
                                yield (category, mitre, hname, p + "\\" + sname, sname,
                                       vals[lowmap[want.lower()]], slw, "")
        if kind == "system":
            yield from self._walk_services(hive, ccs[0], hname)

    def _bho_dll(self, hive, clsid: str) -> str:
        for base in ("Classes\\CLSID\\", "Classes\\Wow6432Node\\CLSID\\"):
            n = self._get_key(hive, base + clsid + "\\InprocServer32")
            if n is not None:
                return self._values(n).get("", "")
        return ""

    def _walk_services(self, hive, ccs: str, hname: str) -> Iterator[tuple]:
        svc = self._get_key(hive, ccs + "\\Services")
        if svc is None:
            return
        allsvc = self.config.get("all-services", False)
        for sk in self._subkeys(svc):
            vals = self._values(sk)
            start = vals.get("Start", "")
            if not allsvc and start not in ("0", "1", "2"):
                continue
            image = vals.get("ImagePath", "")
            dll = ""
            par = self._get_key(hive, f"{ccs}\\Services\\{self._vname(sk)}\\Parameters")
            if par is not None:
                dll = self._values(par).get("ServiceDll", "")
            if not image and not dll:
                continue
            extra = f"ServiceDll={dll}" if dll else ""
            data = image + (f"  [ServiceDll={dll}]" if dll else "")
            yield ("Service", "T1543.003", hname, f"{ccs}\\Services\\{self._vname(sk)}",
                   self._vname(sk), image, self._lw(sk), f"Start={start} {extra}".strip(), data)

    # ---- running processes ----------------------------------------------
    def _running(self) -> Dict[str, List[int]]:
        out: Dict[str, List[int]] = {}
        try:
            for proc in pslist.PsList.list_processes(self.context, self.config["kernel"]):
                try:
                    name = proc.ImageFileName.cast(
                        "string", max_length=proc.ImageFileName.vol.count, errors="replace").lower()
                    out.setdefault(name, []).append(int(proc.UniqueProcessId))
                except exceptions.InvalidAddressException:
                    continue
        except Exception as exc:  # processes are optional context
            vollog.debug("process listing failed: %s", exc)
        return out

    def _pids_for(self, running: Dict[str, List[int]], data: str) -> str:
        exe = first_executable(data)
        if not exe:
            return ""
        b = basename(exe)[:14]
        if b == "svchost.exe":  # shared host: PID match says nothing about one service
            return ""
        for name, pids in running.items():
            if name[:14] == b:
                return ",".join(str(p) for p in sorted(pids))
        return ""

    # ---- generator --------------------------------------------------------
    def _generator(self):
        only_susp = self.config.get("suspicious", False)
        running = self._running()
        rows = []
        for hive in hivelist.HiveList.list_hives(
                context=self.context, base_config_path=self.config_path,
                kernel_module_name=self.config["kernel"]):
            try:
                hname = hive.get_name()
            except (exceptions.InvalidAddressException, registry_layer.RegistryException):
                continue
            kind = self._hive_kind(hname)
            if not kind:
                continue
            short = hname.replace("\\Device\\HarddiskVolume1\\", "").replace("\\", "/")
            try:
                for item in self._walk_hive(hive, kind, short):
                    if len(item) == 9:
                        category, mitre, hn, key, name, cmd, lw, extra, shown = item
                    else:
                        category, mitre, hn, key, name, cmd, lw, extra = item
                        shown = cmd
                    flags = assess(category, name, cmd, extra)
                    sc = score(flags)
                    if only_susp and sc == "INFO":
                        continue
                    rows.append((sc, category, mitre, hn, key, name, shown, lw, flags,
                                 self._pids_for(running, cmd) if category not in ("LSA", "LSA-OSConfig") else ""))
            except (exceptions.InvalidAddressException, registry_layer.RegistryException) as exc:
                vollog.debug("hive %s: %s", hname, exc)
        order = {"HIGH": 0, "MEDIUM": 1, "INFO": 2}
        rows.sort(key=lambda r: (order[r[0]], r[1], r[3], r[4], r[5]))
        for sc, category, mitre, hn, key, name, shown, lw, flags, pids in rows:
            shown = shown.replace("\n", " | ")
            yield (0, (sc, category, mitre, hn, key, name, shown, lw, ",".join(flags), pids))

    def run(self):
        return renderers.TreeGrid(
            [
                ("Score", str), ("Category", str), ("ATT&CK", str), ("Hive", str),
                ("Key", str), ("Name", str), ("Data", str),
                ("Last Write Time", datetime.datetime), ("Flags", str), ("Running PIDs", str),
            ],
            self._generator(),
        )
