# vol3-autoruns: registry persistence sweep for Volatility 3

A Volatility 3 plugin that enumerates ~45 Windows auto-start extensibility points (ASEPs)
straight from the registry hives resident in a memory image, scores each entry, and shows
which persisted programs are actually running.

Volatility 3 has `windows.registry.printkey`, `userassist`, `scheduled_tasks` and `svcscan`,
but no one-shot "what survives a reboot on this machine" view. Analysts today run `printkey`
on a dozen keys by hand. This plugin does that sweep in one command, like Sysinternals
Autoruns, but on the memory image, so it also sees registry changes that were never flushed to disk.

## What it covers

Run / RunOnce / RunOnceEx / RunServices / Policies\Explorer\Run (HKLM, HKCU/NTUSER, Wow6432Node),
Winlogon (Shell, Userinit, Taskman, GinaDLL, Notify), AppInit_DLLs, Image File Execution Options
(Debugger), SilentProcessExit (MonitorProcess), Active Setup StubPath, ShellExecuteHooks,
ShellServiceObjectDelayLoad, SharedTaskScheduler, Browser Helper Objects (CLSID resolved to DLL),
Drivers32, Netsh helper DLLs, exe/bat/cmd/com open-command hijacks, Command Processor AutoRun,
user logon scripts, BootExecute/SetupExecute, LSA Authentication/Notification/Security packages,
SecurityProviders, print monitors, Terminal Server startup programs, W32Time providers,
network provider order, and auto/boot/system-start services and drivers (ImagePath + ServiceDll).
Every row carries a MITRE ATT&CK technique id.

## Triage flags and score

`HIGH`: encoded command, URL / UNC path, masquerading system binary name outside its home directory,
tampered Winlogon Shell/Userinit, non-default BootExecute, unknown LSA / security package,
IFEO debugger, AppInit_DLLs set, SilentProcessExit monitor, double extension, hijacked exe handler,
user-writable path combined with a script host.
`MEDIUM`: user-writable path, script host (wscript, mshta, powershell, ...), unquoted service path,
third-party Winlogon notify DLL, TS InitialProgram, logon script, cmd AutoRun. Everything else `INFO`.

**Running PIDs** column: PIDs of live processes whose image name matches the persisted executable
(from the process list), so "persisted and running" is visible at a glance.

## Install and run

```
pip install volatility3
git clone https://github.com/agebreakco-prog/vol3-autoruns
vol -p vol3-autoruns/plugins -f memory.img autoruns.Autoruns
vol -p vol3-autoruns/plugins -f memory.img autoruns.Autoruns --suspicious    # only MEDIUM/HIGH
vol -p vol3-autoruns/plugins -f memory.img autoruns.Autoruns --all-services   # include demand-start services
vol -r json -p vol3-autoruns/plugins -f memory.img autoruns.Autoruns
```

Or copy `plugins/autoruns.py` into `volatility3/plugins/windows/registry/` to get
`windows.registry.autoruns`. Works with 32 and 64 bit Windows images that Volatility 3 can analyse.
Tested with Volatility 3 2.28.2. See `docs/TESTING.md` and `docs/WRITEUP.md`.

## Tests

`python -m pytest tests -q` runs the unit tests for the heuristics (no image needed).

## License

Volatility Software License 1.0 (same as Volatility 3), so it can be merged upstream as is.
Copyright 2026 Mick Paja. Written with AI assistance (disclosed in the contest write-up).
