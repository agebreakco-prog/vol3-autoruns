# Design notes

## Goal
One command that answers "what will start again after a reboot, and is any of it suspicious?" from a memory
image, without hand-typing a dozen `printkey --key` calls.

## Pipeline
1. `hivelist.HiveList.list_hives` gives every resident hive. Each is classified by file name:
   SOFTWARE, SYSTEM, NTUSER.DAT/DEFAULT (anything else is ignored).
2. A declarative table (`LOCATIONS`) lists ~40 ASEPs as (hive kind, category, ATT&CK id, key path, read mode,
   value names, check-Wow6432Node). Read modes: `all` values, named `names`, per-`sub`key values, `subkeys`
   (BHO: the subkey name is the item, CLSID is resolved to its DLL via `Classes\CLSID\...\InprocServer32`).
   Adding an ASEP is one line.
3. SYSTEM hive: the current control set is resolved through `Select\Current` (fallback `CurrentControlSet`,
   `ControlSet001`). Services are walked separately so `Parameters\ServiceDll` (svchost-hosted services) is shown
   next to `ImagePath`. By default only Start = boot/system/auto services are reported (`--all-services` for all).
4. Each (category, name, data) goes through `assess()`, a pure function returning flags; `score()` maps flags to
   HIGH / MEDIUM / INFO. No Volatility objects are involved, so the logic is unit-tested without an image.
5. Running PIDs: `pslist` is read once; the persisted executable's image name is matched (15-char EPROCESS name) to
   live processes. `svchost.exe` is deliberately not matched (a shared host says nothing about one service).
6. Rows are sorted worst-first and returned as a normal `TreeGrid`, so every renderer (text, json, csv, jsonl) works.

## Design decisions
* Read from the in-memory hive, not the disk files: includes keys changed but not yet flushed, and works when
  the disk is unavailable. Limit: paged-out cells are skipped silently, like `printkey`.
* Score = worst flag. HIGH is reserved for things that are rarely legitimate (encoded command, URL/UNC,
  IFEO debugger, AppInit DLL, tampered Winlogon, unknown LSA package, AppCertDLLs, masquerading system names).
  User-writable path alone is only MEDIUM.
* Allow-lists are exact, not fuzzy: the Windows 10/11 default `VmApplet` and the per-user OneDrive/Teams Run
  entries are recognised only for the full expected path, so a look-alike in another folder is still flagged.
  These two were false positives found on the Windows 11 test image (see TESTING.md) and have regression tests.
* No file hashing / signature checks: a memory plugin cannot verify files on disk, so it stays heuristic and says so.

## Not covered (by design, for now)
Scheduled tasks (use `windows.registry.scheduled_tasks`), WMI event subscriptions, COM hijacks, startup folder
files, Winsock LSPs, services' failure commands. These are listed so the scope is honest.
