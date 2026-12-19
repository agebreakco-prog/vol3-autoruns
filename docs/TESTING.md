# Test notes

Environment: Python 3.14, volatility3 2.28.2 (pip, in a venv), symbols fetched automatically from the
Microsoft symbol server.

## Unit tests
`python -m pytest tests -q` -> 14 passed (heuristics: temp path, script host, encoded PowerShell, URL,
Winlogon tamper, AppInit, IFEO, SilentProcessExit, LSA packages, BootExecute, masquerade, double extension,
unquoted service path, exe handler hijack, command parsing).

## Image test
Public Volatility test image `win-xp-laptop-2005-06-25.img` (Windows XP SP2 x86, 512 MB), from
https://downloads.volatilityfoundation.org/volatility3/images/win-xp-laptop-2005-06-25.img.gz

    vol -p plugins -f win-xp-laptop-2005-06-25.img autoruns.Autoruns

See `docs/sample-output.txt` for the real output. Observations on this image: 
Symantec/Norton `NavLogon` Winlogon notify DLL and `NAVAPEL.SYS` / Sygate `smc.exe` services
with unquoted paths, `Pictometry` Run entry launching a `.vbs`, four BHOs resolved to their DLLs, 
default Windows ASEPs reported as INFO.

## Known limits
* Only hives resident in memory are read (same limit as `printkey`); paged-out keys are skipped quietly.
* "Running PIDs" matches on the 15-character image name from the process list, not the full path.
* Scheduled tasks are covered by the existing `windows.registry.scheduled_tasks`; WMI and COM
  hijacks are not covered yet.
* Runtime on a 4 GB Windows 11 dump is ~6.5 minutes (registry walking over the crash-dump layer).

## Modern Windows image test (v1.1)
Image: 13Cubed "Windows Memory Forensics Challenge" (public download, https://cdn.13cubed.com/downloads/windows_challenge.zip),
Windows 11 24H2 build 26100 x64, 4 GB crash dump, user `Robert Paulson`, VMware guest, captured 2025-03-07.

    vol -q -p plugins -f memory.dmp autoruns.Autoruns          # text, 6m23s
    vol -q -r json -p plugins -f memory.dmp autoruns.Autoruns   # json renderer works too

First run: no crash, 287 rows, but two false positives that unit tests on XP-era values could not reveal:
1. `Winlogon\VMApplet = SystemPropertiesPerformance.exe /pagefile` (the Windows 10/11 default) scored HIGH (WINLOGON_TAMPER).
2. The user's `OneDrive.exe /background` Run entry scored MEDIUM (path under AppData).
Both fixed (exact allow-list), regression tests added (`test_win11_*`), and two ASEPs added
(`Session Manager\AppCertDlls`, `Lsa\OSConfig\Security Packages`). Second run: 283 rows, 0 HIGH / 0 MEDIUM / 283 INFO,
which is correct for this clean machine. PIDs cross-check verified by hand against `windows.pslist`
(OneDrive 1300, vmtoolsd 3112, MsMpEng 3088, spoolsv 2792, Explorer shell 4744). See `docs/sample-output-win11.txt`.
Only 14-15 character process names are matched, so `VGAuthService.` style truncated names are handled.
