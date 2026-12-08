# How these rules were built, tuned and tested

This pack has five Sigma rules for what ransomware does on Windows just before and during encryption. This note covers the idea behind them, the false positives found and fixed along the way, and the Windows Sandbox run that checked them against real activity.

## What the rules look for

Before encrypting anything, most ransomware makes recovery hard:

- it deletes Volume Shadow Copies with `vssadmin`, WMIC or PowerShell;
- it deletes Windows Server Backup catalogs with `wbadmin`;
- it switches off the Windows recovery environment with `bcdedit`.

Then it leaves a ransom note. Each step is a short, loud command or file name. Each happens before or during the damage, which makes these steps good places to alert. Four rules cover ATT&CK T1490 (Inhibit System Recovery). The fifth covers ransom notes, for T1486 (Data Encrypted for Impact).

## The problem with the obvious rule

The obvious rule is a substring match. It alerts on any command that contains `shadowcopy` or `bcdedit`, and on any new file whose name contains `readme`. But administrators run the read-only twins of these commands all the time:

- `vssadmin list shadows`, to check that backups exist;
- `bcdedit /enum`, to look at boot entries;
- `wbadmin get versions`, to see which backups are there.

An alert that fires on those gets muted within a week. An alert wired to automatic isolation cuts healthy machines off the network.

So every rule ships with two sets of test events:

- **Attack events** the rule must match: documented attacker command lines, several of them adapted from Atomic Red Team's T1490 and T1486 tests.
- **Look-alike events** the rule must ignore: the read-only twins, plus ordinary files with suspicious-sounding names.

`tests/test_rules.py` compiles each rule with pySigma's SQLite backend. It loads the events into an in-memory table and runs the generated query. The test therefore exercises real Sigma semantics (field modifiers, case-insensitive matching, conditions), not a hand-written imitation of them. Every event carries a `_why` note saying what it tests, and a test fails if one is missing. There are 48 attack events and 42 look-alikes, and CI checks all of them on every push.

## False positives found, and how each fix was tested

The first version passed its own tests. A critical review of it then found four classes of false positive and two misses. Every fix followed the same pattern:

1. write the event that exposes the problem;
2. watch it fail against the old rule;
3. change the rule until that event passes and every other event still does.

The four false positives:

1. **PowerShell aliases inside other words.** The rule looked for `rcim` and `rwmi`, the short forms of `Remove-CimInstance` and `Remove-WmiObject`, anywhere in the command. A variable such as `$ServerCimSession` contains "rcim", so a query that only read shadow copies fired. The aliases now count only after a space, pipe, semicolon, bracket or quote.
2. **bcdedit words in a path.** The rule looked for `recoveryenabled` and `no` anywhere in the command. Re-enabling recovery on a BCD store whose path contains "nonprod" therefore fired. Re-enabling is now exempt only when the command ends with the documented `yes` or `on`. Anything unusual still alerts, so the rule fails closed.
3. **wbadmin "delete" inside a backup path.** A `wbadmin start backup` fired when its include path contained the word "delete". A backup is now exempt only when `start` is the verb, right after the program name.
4. **Ransom-note names on folders and scripts.** Generic note names such as `RESTORE_FILES` matched folder names and scripts. Those names must now end in `.txt`, `.html`, `.htm` or `.hta`.

The two misses:

- bcdedit with the value in quotes (`recoveryenabled "no"`);
- the boot status policy set to `ignorebootfailures`.

Both now have attack events.

A second review, of the fixes themselves, found two new gaps:

- **The extension check was too wide.** It also applied to distinctive family names such as `RyukReadMe`, which should fire whatever the extension. It now applies to the generic names only.
- **A quote wasn't on the alias list.** `powershell -c "rcim ..."` slipped past the alias fix, because a quote wasn't one of the characters an alias may follow. It is now.

Each gap got a test event that fails on the previous version of the rule.

The lesson: **every exemption is an attack surface.** Someone who reads a rule can write a command that hides behind its exemption, for example a decoy `wbadmin start ` placed inside a delete command. Closing those gaps properly needs regular expressions. This pack avoids regular expressions, so the rules stay portable across SIEMs and the offline tests stay exact. The gaps that remain are listed under Limitations in the README.

## The Sandbox false-positive run

Hand-written look-alikes only test what someone thought to write. To check the rules against activity nobody chose, `sandbox/` runs everyday work in Windows Sandbox and records it with Sysmon.

On the host, `launch.ps1` starts a throwaway Sandbox. Inside it, `fp-run.ps1` downloads Sysmon, 7-Zip and ffmpeg. It installs Sysmon with a config that logs every process creation (Event ID 1) and every file creation (Event ID 11), unfiltered. Then it runs seven workloads, one after another:

- write 500 everyday files, six of them with names that sound like ransomware wording: `README.md`, `HOW_TO_RELEASE.md`, `Recovery_plan.docx`, `Restore files checklist.docx`, `decrypt_tool_manual.pdf` and `readme.txt`;
- archive them with 7-Zip;
- extract the archive;
- mirror the files with robocopy;
- generate a 30-second video with ffmpeg and transcode it;
- shallow-clone the SigmaHQ repository, 5,603 files;
- run the look-alike admin commands for real: `vssadmin list shadows` and `list shadowstorage`, `bcdedit /enum` and `/enum all`, `wbadmin get versions`, and two PowerShell queries that read `Win32_ShadowCopy`.

The script then exports the events. `replay.py` runs every rule over them with the same harness as the unit tests. It credits each event to the workload that was running when it happened.

The first run, on 8 December 2026, captured 8,471 events: 40 process creations and 8,431 file creations. **No rule fired on any of them.**

- Each look-alike file name was written three times: in the originals, in the 7-Zip restore and in the robocopy mirror.
- The SigmaHQ clone added 34 more `README.md` files.
- None of them matched the ransom-note rule.
- WMIC was skipped, because the Sandbox's Windows 11 build no longer includes it.

The capture is committed under `sandbox/runs/`, and CI replays it on every push. A future change that would fire on this activity now fails the build, just like a change that fires on a hand-written look-alike.

Three notes for anyone who repeats the run:

- **The first launch hung** on a lost connection to the Sandbox window. Turning off the Sandbox's virtual GPU (`<vGPU>Disable</vGPU>`) fixed it.
- **The script writes a progress log** to the host as it goes, so a run can be watched without the window.
- **The downloads are whatever is latest** at run time, so a later run may use newer tools.

## What the run does not show

One run on a clean machine shows that these rules ignore these particular tools. It is not a false-positive rate. A real estate has backup agents, imaging tools, deployment scripts and administrators who do unusual things, and some of them delete shadow copies on purpose. Before alerting on these rules in production, run them over a few weeks of your own logs and add exclusions for what you find.

The attack events are still hand-written from documented command lines. The next step is to run Atomic Red Team's T1490 and T1486 tests inside the same Sandbox kit, so the attack side is checked against real Sysmon output too.
