# Test notes

Environment: Python 3.14, volatility3 2.28.2 (pip, in a venv), symbols fetched automatically from the
Microsoft symbol server.

## Unit tests
`python -m pytest tests -q` -> 10 passed (heuristics: temp path, script host, encoded PowerShell, URL,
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
* Tested on a Windows XP image only because no other small public Windows image was available;
  the registry layout for Vista and later is handled (Wow6432Node, Services, Winlogon) but
  was verified through unit tests, not an image.
