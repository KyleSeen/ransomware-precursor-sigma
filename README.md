# Ransomware precursor detections (Sigma)

Detection-only [Sigma](https://sigmahq.io) rules for what ransomware does on Windows just before and during encryption: deleting shadow copies and backups, disabling boot recovery, and dropping ransom notes.

Each rule is tested in two ways. It must fire on every attack example, and it must stay silent on everyday admin activity that looks similar. Every rule is also converted to **Splunk SPL** and **Microsoft Defender XDR / Sentinel KQL** ([`queries/`](queries)).

## Rules

| Rule | ATT&CK | Fires on | Stays silent on (tested) |
|---|---|---|---|
| [Shadow copies deleted via vssadmin or WMIC](rules/process_creation/proc_creation_win_shadow_copy_delete_vssadmin_wmic.yml) | [T1490](https://attack.mitre.org/techniques/T1490/) | `vssadmin delete shadows /all /quiet`, `wmic shadowcopy delete`, a renamed vssadmin | `vssadmin list shadows`, `vssadmin create shadow`, `wmic shadowcopy list brief` |
| [Shadow copies deleted via PowerShell](rules/process_creation/proc_creation_win_shadow_copy_delete_powershell.yml) | T1490, T1059.001 | `Get-WmiObject Win32_ShadowCopy \| % { $_.Delete() }`, `\| Remove-CimInstance`, `gwmi … \| rwmi` | `Get-CimInstance Win32_ShadowCopy \| Select-Object …`, `(…).Count` |
| [Boot recovery disabled via bcdedit](rules/process_creation/proc_creation_win_bcdedit_recovery_disabled.yml) | T1490 | `recoveryenabled no` / `off`, `bootstatuspolicy ignoreallfailures` | `bcdedit /enum`, `recoveryenabled yes`, `bootstatuspolicy displayallfailures` |
| [Backups deleted via wbadmin](rules/process_creation/proc_creation_win_wbadmin_backup_delete.yml) | T1490 | `wbadmin delete catalog`, `delete systemstatebackup`, `delete backup` | `wbadmin get versions`, `wbadmin start backup` (even with "deleted" in a path) |
| [Known ransom note file name created](rules/file_event/file_event_win_ransom_note_names.yml) | [T1486](https://attack.mitre.org/techniques/T1486/) | `HOW_TO_DECRYPT`, `RyukReadMe`, `@Please_Read_Me@`, `ClopReadMe`, `Restore-My-Files`, `akira_readme` | `README.md`, `spreadsheet.xlsx`, an installer's `readme.txt`, `decrypt_tool_manual.pdf` |

## Why the benign tests matter

The easy version of these rules is a substring match: any command containing `bcdedit` or `shadowcopy`, or any new file whose name contains `read`. That version fires on read-only admin commands and on ordinary documents. Wired to an automatic response, it would cut a healthy machine off the network.

The tests pin each rule. Loosening a rule back to the easy version makes the benign test fail, and narrowing it too far makes the attack test fail.

## Run it

```bash
python -m venv .venv
source .venv/Scripts/activate      # Windows Git Bash; on Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
sigma check rules                  # lint
pytest                             # attack + benign tests
bash convert.sh                    # regenerate queries/
```

CI runs all three on every push and fails if `queries/` no longer matches the rules.

## How the tests work

`tests/test_rules.py` compiles each rule with pySigma's SQLite backend. It loads the test events into an in-memory table and checks which ones match. This exercises real Sigma semantics (modifiers, case-insensitivity, conditions) rather than a hand-written matcher.

- Attack examples: `tests/fixtures/<category>/positive/<rule>.jsonl`
- Benign examples, shared by every rule in the category: `tests/fixtures/<category>/benign.jsonl`

Field names follow Sysmon: Event ID 1 for process creation and Event ID 11 for file creation. Each event carries a `_why` note saying what it tests.

## Limitations

- **The test events are hand-written.** They are built from documented attacker and admin command lines, not yet captured from real Sysmon logs.
- **Command-line rules miss what never reaches a command line.** That includes obfuscated or encoded PowerShell (`-EncodedCommand`) and ransomware that deletes shadow copies through the VSS API itself.
- **`vssadmin resize shadowstorage` is not covered.** Shrinking the storage purges copies, but admins also resize legitimately.
- **The ransom-note rule only knows distinctive names.** Families that drop a plain `readme.txt` need a count-based rule instead.
- **Detection only.** Nothing here blocks or isolates anything. Tune the `falsepositives` for your own environment. Provided as is, without warranty.

## Roadmap

- Capture test events from Sysmon inside Windows Sandbox, using Atomic Red Team tests for T1490 and T1486.
- Correlation rules: the same note file name written to many folders, mass file renames, and one host opening SMB connections to many others (T1021.002).

## License

[MIT](LICENSE)
