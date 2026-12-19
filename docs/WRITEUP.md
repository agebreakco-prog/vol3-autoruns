# Why "autoruns" should win: write-up

## Motivation
Persistence is the first thing an incident responder asks about: "what will come back after a reboot?"
On disk, Sysinternals Autoruns answers that in one click. In Volatility 3 the answer today is a dozen
hand-typed `printkey --key ...` calls across SOFTWARE, SYSTEM and every NTUSER.DAT, with no checking
of what the values mean. Analysts under time pressure skip most of them, and attackers know it
(AppInit_DLLs, IFEO debuggers, SilentProcessExit monitors, Winlogon notify DLLs, LSA packages, print monitors,
exe-handler hijacks, AppCertDLLs are all live techniques). A community port of tomchop's Vol2 autoruns exists
(PXS-LU-CSIRT/volatility3-autoruns) and lists the classic keys without scoring; it does not cover most of these.

## What is new
1. One command for ~40 ASEPs from every resident hive, 32/64-bit (Wow6432Node) aware, current control set resolved.
2. Each row carries a MITRE ATT&CK technique ID and triage flags (encoded commands, URLs, masquerading
   system names, tampered Winlogon values, unknown LSA packages, IFEO debuggers, unquoted service paths, user-writable
   paths, script hosts, double extensions...) rolled into a HIGH / MEDIUM / INFO score; the output is sorted worst first.
3. Cross-reference with the live process list ("Running PIDs"): persisted AND running stands out.
4. Memory-only advantage: values come from the in-memory hive, including changes not yet flushed to disk.
5. BHO CLSIDs are resolved to the DLL path through Classes\CLSID, services show ServiceDll as well as ImagePath.
6. `--suspicious` and `--all-services` switches; works with all Volatility renderers (`-r json`, csv, ...).

## Engineering
* Pure Python, uses only the public Volatility 3 API (hivelist, registry layer, pslist), no new dependencies.
* Heuristics are plain functions with 14 unit tests that need no memory image.
* Runs as `autoruns.Autoruns` from any plugin directory, or installs as `windows.registry.autoruns`.
* Volatility Software License 1.0, so it can be merged upstream unchanged.

## Evidence
Validated on a Windows 11 24H2 x64 4 GB image (13Cubed challenge): 283 rows, 0 HIGH/0 MEDIUM on a clean machine after fixing two
false positives the test found; see `docs/TESTING.md` and `docs/sample-output-win11.txt`.
Real output on the public `win-xp-laptop-2005-06-25.img` is in `docs/sample-output.txt`: it surfaces third-party
Winlogon notify DLL, unquoted service paths (Symantec, Sygate), a VBS Run entry, resolved BHOs, and
reports all default Windows entries as INFO.

## Honest disclosure
Written with AI assistance (Claude) by Mick Paja, who reviewed, tested and owns the submission.
Single author; submitted as one entry.
