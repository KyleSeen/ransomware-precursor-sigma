# Ransomware precursor detections (Sigma)

[![ci](https://github.com/KyleSeen/ransomware-precursor-sigma/actions/workflows/ci.yml/badge.svg)](https://github.com/KyleSeen/ransomware-precursor-sigma/actions/workflows/ci.yml)

Detection-only [Sigma](https://sigmahq.io) rules for what ransomware does on Windows just before and during encryption: deleting shadow copies and backups, disabling boot recovery, and dropping ransom notes.

Each rule ships with its own test events, checked by CI on every push: attack examples it must match, and look-alike admin commands it must ignore (for example `vssadmin list shadows` and `bcdedit /enum`). CI also replays 8,471 real Sysmon events captured from everyday work in Windows Sandbox, and fails on any hit ([False-positive run](#false-positive-run)). The rules are also converted with pySigma to Splunk SPL and to KQL for Microsoft Defender XDR ([`queries/`](queries)). See [What is and isn't tested](#what-is-and-isnt-tested).

## Rules

| Rule | ATT&CK | Fires on | Stays silent on (tested) |
|---|---|---|---|
| [Shadow copies deleted via vssadmin or WMIC](rules/process_creation/proc_creation_win_shadow_copy_delete_vssadmin_wmic.yml) | [T1490](https://attack.mitre.org/techniques/T1490/) | `vssadmin delete shadows /all /quiet`, `wmic shadowcopy delete`, a renamed vssadmin | `vssadmin list shadows`, `vssadmin create shadow`, `wmic shadowcopy list brief`, `wmic printjob … delete` |
| [Shadow copies deleted via PowerShell](rules/process_creation/proc_creation_win_shadow_copy_delete_powershell.yml) | T1490, T1059.001 | `Get-WmiObject Win32_ShadowCopy \| % { $_.Delete() }`, `\| Remove-CimInstance`, the `rcim` / `rwmi` aliases | `Get-CimInstance Win32_ShadowCopy \| Select-Object …`, `(…).Count`, a `$ServerCimSession` variable |
| [Boot recovery disabled via bcdedit](rules/process_creation/proc_creation_win_bcdedit_recovery_disabled.yml) | T1490 | `recoveryenabled no` / `off` / `"no"`, `bootstatuspolicy ignoreallfailures` / `ignorebootfailures` | `bcdedit /enum`, `recoveryenabled yes` / `on` (also on a BCD store whose path contains "no"), `bootstatuspolicy displayallfailures` / `ignoreshutdownfailures` |
| [Backups deleted via wbadmin](rules/process_creation/proc_creation_win_wbadmin_backup_delete.yml) | T1490 | `wbadmin delete catalog`, `delete systemstatebackup`, `delete backup` | `wbadmin get versions`, `wbadmin start backup` (even with "delete" inside an `-include` path) |
| [Known ransom note file name created](rules/file_event/file_event_win_ransom_note_names.yml) | [T1486](https://attack.mitre.org/techniques/T1486/) | `HOW_TO_DECRYPT`, `RyukReadMe`, `@Please_Read_Me@`, `ClopReadMe`, `Restore-My-Files`, `akira_readme` | `README.md`, `spreadsheet.xlsx`, an installer's `readme.txt`, `decrypt_tool_manual.pdf`, a runbook inside a `RESTORE_FILES` folder |

## Why the benign tests matter

The easy version of these rules is a substring match: any command containing `bcdedit` or `shadowcopy`, or any new file whose name contains `read`. That version fires on read-only admin commands and on ordinary documents. Wired to an automatic response, it would cut a healthy machine off the network.

The tests pin each rule. Loosening a rule back to the easy version makes the benign test fail, and narrowing it too far makes the attack test fail.

## How this relates to SigmaHQ

[SigmaHQ](https://github.com/SigmaHQ/sigma) already has broader rules for most of these behaviours, and it tests them against real event samples and against baseline logs from clean Windows installs. Use SigmaHQ for production coverage.

This pack is smaller and built around one idea: each rule carries its own look-alike admin commands, the read-only twin of each attack (`vssadmin list shadows`, `bcdedit /enum`, `recoveryenabled yes`), and CI fails if the rule fires on any of them. The tests run offline in seconds with `pytest`, with no Windows machine or SIEM. Each rule lists its closest SigmaHQ rule under `related:`.

SigmaHQ's closest rules at commit [`06c6890`](https://github.com/SigmaHQ/sigma/tree/06c6890432a01ba6112b448642308ac0e52696d9) (8 Dec 2026), run through this repo's harness, on this repo's test events only:

- **4 look-alike events, across 3 rules, where SigmaHQ matches and this pack does not:**
  - two PowerShell queries that only read shadow copies through a variable (`$ServerCimSession`, `$ServerWmi`): [proc_creation_win_powershell_shadowcopy_deletion](https://github.com/SigmaHQ/sigma/blob/06c6890432a01ba6112b448642308ac0e52696d9/rules/windows/process_creation/proc_creation_win_powershell_shadowcopy_deletion.yml)
  - re-enabling recovery on an offline BCD store whose path contains "nonprod": [proc_creation_win_bcdedit_boot_conf_tamper](https://github.com/SigmaHQ/sigma/blob/06c6890432a01ba6112b448642308ac0e52696d9/rules/windows/process_creation/proc_creation_win_bcdedit_boot_conf_tamper.yml)
  - a `wbadmin start backup` whose `-include` path contains "to delete later": [proc_creation_win_wbadmin_delete_backups](https://github.com/SigmaHQ/sigma/blob/06c6890432a01ba6112b448642308ac0e52696d9/rules/windows/process_creation/proc_creation_win_wbadmin_delete_backups.yml)
- **2 attack events this pack matches and SigmaHQ does not:** `bcdedit … recoveryenabled off` and `bcdedit … bootstatuspolicy IgnoreBootFailures` (same bcdedit rule as above).
- **2 behaviours SigmaHQ covers and this pack does not:** `vssadmin resize shadowstorage` (Atomic Red Team T1490 #10) and shadow deletion through `diskshadow` (T1490 #13), both matched by [proc_creation_win_susp_shadow_copies_deletion](https://github.com/SigmaHQ/sigma/blob/06c6890432a01ba6112b448642308ac0e52696d9/rules/windows/process_creation/proc_creation_win_susp_shadow_copies_deletion.yml).

These events were written to probe this pack's own false positives, so this is not a benchmark of either rule set.

## Coverage

| ATT&CK technique | Status | Rules, and what is not covered |
|---|---|---|
| [T1490](https://attack.mitre.org/techniques/T1490/) Inhibit System Recovery | Partly covered | 4 rules: vssadmin/WMIC, PowerShell WMI/CIM, bcdedit, wbadmin. Not covered: `vssadmin resize shadowstorage`, `diskshadow`, `reagentc /disable`, deletion through the VSS API |
| [T1486](https://attack.mitre.org/techniques/T1486/) Data Encrypted for Impact | Partly covered | Ransom notes with distinctive names. Not covered: generic names such as `readme.txt`, and mass renames (these need correlation) |
| [T1059.001](https://attack.mitre.org/techniques/T1059/001/) PowerShell | Only inside the PowerShell rule | — |
| [T1489](https://attack.mitre.org/techniques/T1489/) Service Stop | Not covered | Stopping backup and security services before encryption |
| [T1070.001](https://attack.mitre.org/techniques/T1070/001/) Clear Windows Event Logs | Not covered | — |

[Atomic Red Team](https://github.com/redcanaryco/atomic-red-team) atomics the rules match, 6 of the 12 Windows atomics for T1490 plus one for T1486. The command lines were taken from the atomics YAML, not captured from a run:

- T1490 #1 `43819286-91a9-4369-90ed-d31fb4da2c01`, #2 `6a3ff8dd-f49c-4272-a658-11c2fe58bd88`, #3 `263ba6cb-ea2b-41c9-9d4e-b652dadd002c`, #4 `cf21060a-80b3-4238-a595-22525de4ab81`, #5 `39a295ca-7059-4a88-86f6-09556c1211e7`, #7 `584331dd-75bc-4c02-9e0b-17f5fd81c748`
- T1486 #10 `ab3f793f-2dcc-4da5-9c71-34988307263f` (the Akira note)

## False-positive run

The look-alike tests only cover what someone thought to write, so the rules were also run against real activity. [`sandbox/`](sandbox) starts a throwaway Windows Sandbox and installs Sysmon. Its config logs every process creation (Event ID 1) and every file creation (Event ID 11). The script then runs everyday workloads and exports the events. [`sandbox/replay.py`](sandbox/replay.py) runs every rule over them with the same harness as the tests.

First run, 8 Dec 2026, Windows 11 build 26300: **0 hits on 8,471 events.**

| Workload | Process creations | File creations | Hits |
|---|---:|---:|---:|
| Write 500 everyday files, including look-alike names (`README.md`, `Recovery_plan.docx`, `decrypt_tool_manual.pdf` and 3 more) | 0 | 508 | 0 |
| 7-Zip: archive the files, then extract the archive | 2 | 509 | 0 |
| Robocopy mirror | 1 | 508 | 0 |
| ffmpeg: generate and transcode a 30 s video | 4 | 9 | 0 |
| Shallow `git clone` of SigmaHQ (5,603 files) | 8 | 6,819 | 0 |
| The look-alike admin commands, run for real: `vssadmin list shadows` and `list shadowstorage`, `bcdedit /enum` and `/enum all`, `wbadmin get versions`, two PowerShell `Win32_ShadowCopy` queries | 21 | 20 | 0 |
| Setup, and Windows' own activity between workloads | 4 | 58 | 0 |

- **CI replays the capture.** It is committed in [`sandbox/runs/20261208-235354/`](sandbox/runs/20261208-235354) and replayed on every push, so a rule change that would fire on it fails the build.
- **WMIC was skipped.** It is not on this Windows build.
- **This is not a false-positive rate.** One clean machine running a short list of tools is not a real fleet. The [write-up](docs/write-up.md) covers how the run worked and what it doesn't show.

## Run it

```bash
python -m venv .venv
source .venv/Scripts/activate      # Windows Git Bash; on Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
sigma check --fail-on-issues rules # lint
pytest                             # attack + benign tests
bash convert.sh                    # regenerate queries/
python sandbox/replay.py sandbox/runs/20261208-235354   # replay the captured Sandbox run
```

CI runs all four on every push and fails if `queries/` no longer matches the rules. To capture a new run, enable Windows Sandbox, run `powershell -File sandbox\launch.ps1` on the host, then `python sandbox/replay.py sandbox/out/<run>`.

## How the tests work

`tests/test_rules.py` compiles each rule with pySigma's SQLite backend. It loads the test events into an in-memory table and checks which ones match. This exercises real Sigma semantics (modifiers, case-insensitivity, conditions) rather than a hand-written matcher.

- Attack examples: `tests/fixtures/<category>/positive/<rule>.jsonl`
- Benign examples, shared by every rule in the category: `tests/fixtures/<category>/benign.jsonl`

Field names follow Sysmon: Event ID 1 for process creation and Event ID 11 for file creation. Each event carries a `_why` note saying what it tests, and a test fails if one is missing.

## What is and isn't tested

| | How it is checked | Not checked |
|---|---|---|
| Rule logic | `pytest` runs every rule through pySigma's SQLite backend against 48 attack and 42 benign events | The attack events are hand-written, not captured from a real attack |
| Everyday activity | CI replays 8,471 real Sysmon events from the [Windows Sandbox run](#false-positive-run) and fails on any hit | One clean machine and a short list of tools. No backup agents, imaging tools or admin scripts |
| Splunk SPL | CI regenerates it from the rules and fails if the committed file is stale | Never run in Splunk. It assumes `source="WinEventLog:Microsoft-Windows-Sysmon/Operational"`; change the source if you ingest Sysmon as `XmlWinEventLog` |
| KQL | As for SPL | Never run in Defender or Sentinel. It queries Defender for Endpoint tables (`DeviceProcessEvents`, `DeviceFileEvents`), so it works in Defender XDR advanced hunting, or in Microsoft Sentinel where the Defender XDR connector streams those tables. It does not query Sysmon events collected into Sentinel |

The queries are pySigma output, unedited.

## Limitations

- **The attack events are hand-written.** They are built from documented attacker command lines, not captured from real attacks. The benign side also has a real Sysmon capture, but only from one clean Windows Sandbox run.
- **Command-line rules miss what never reaches a command line.** That includes obfuscated or encoded PowerShell (`-EncodedCommand`) and ransomware that deletes shadow copies through the VSS API itself.
- **Quoting inside the command beats these rules.** For example, `wbadmin "delete" catalog` does not match. Every command-line rule here has this weakness.
- **The exemptions can be abused by someone who has read them.** A decoy `wbadmin start ` elsewhere in a wbadmin delete command hides it. A PowerShell alias placed after a character the rule does not list (a tab, `&`, `=`) is missed. Closing these needs regular expressions, which this pack avoids so the rules stay portable and the offline tests stay exact.
- **The bcdedit rule fails closed.** Re-enabling recovery with trailing spaces or unusual quoting still alerts.
- **Not covered:** `diskshadow` (Atomic Red Team T1490 #13), `vssadmin resize shadowstorage` (#10) and `reagentc /disable`. Admins also resize shadow storage legitimately.
- **WMIC is gone from current Windows 11.** Microsoft removed it from 24H2 and 25H2 ([KB5067470](https://support.microsoft.com/help/5067470)). The WMIC part still matters on Windows 10, Windows Server and older builds, and a renamed copy keeps `OriginalFileName: wmic.exe`.
- **The ransom-note rule only knows distinctive names.**
  - Families that drop a plain `readme.txt` need a count-based rule instead.
  - The generic names (`HOW_TO_DECRYPT`, `RESTORE_FILES` and similar) must also end in `.txt`, `.html`, `.htm` or `.hta`. A generic-named note with another extension is missed, and a `.txt` file inside a folder named `RESTORE_FILES` still fires.
  - The rule only sees what Sysmon logs. It needs a config that records file creation (Event ID 11) for `.txt` and `.html` files in user and share folders, which SwiftOnSecurity's sysmon-config does not.
- **KQL details are unverified without a tenant.** The file query matches on `FolderPath` (assumed to include the file name) and has no `ActionType` filter.
- **Versions are pinned on purpose.** Dependencies, GitHub Actions and ATT&CK data are pinned so CI gives the same answer every run, and nothing updates them automatically. pySigma stays on 1.x until the Kusto backend supports 2.x.
- **Detection only.** Nothing here blocks or isolates anything. Tune the `falsepositives` for your own environment. Provided as is, without warranty.

## Possible next steps (not committed)

- Capture attack events with the same Sandbox kit, by running Atomic Red Team tests for T1490 and T1486, and replay them through the harness.
- Check the generated KQL with a Kusto parser.
- A `diskshadow` rule.
- Correlation rules: the same note file name written to many folders, mass file renames, and one host opening SMB connections to many others (T1021.002).

## License

- Rules (`rules/`) and the queries generated from them (`queries/`): [Detection Rule License (DRL) 1.1](rules/LICENSE), the licence SigmaHQ uses.
- Everything else (tests, fixtures, scripts, docs): [MIT](LICENSE).

ATT&CK® is a registered trademark of The MITRE Corporation; technique IDs link to [attack.mitre.org](https://attack.mitre.org/). Test events adapted from Atomic Red Team are credited in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
