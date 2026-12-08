# Security policy

## What this repository is

Detection rules (Sigma YAML), synthetic test events (JSON Lines), a pytest harness,
SIEM queries generated from the rules, and the scripts and Sysmon capture of a false-positive
run in Windows Sandbox. It contains no attack tooling, no malware samples and nothing that
blocks, isolates or changes a system. Nothing in it executes the attack command lines that
appear in the test events. The Sandbox script runs only everyday workloads and read-only admin
commands, inside a throwaway Windows Sandbox.

## Reporting

- **Rule problems** (a false positive, a missed variant, an evasion of these public rules):
  open a normal [issue](https://github.com/KyleSeen/ransomware-precursor-sigma/issues). Include a sanitised example event if you can.
- **Anything sensitive** (personal data or a credential in the repository, or a weakness in
  the CI workflow or its dependencies): use **Report a vulnerability** on the
  [Security tab](https://github.com/KyleSeen/ransomware-precursor-sigma/security/advisories/new). This is GitHub's private vulnerability reporting.

Please don't send malware samples, real victim data, or logs from systems you don't own.

## What to expect

This is a personal, unpaid project, maintained on a best-effort basis. Only the latest commit
on `main` is maintained. No support, consulting or incident-response service is offered, and
there is no response-time commitment. The rules are provided as is, without warranty
(see [LICENSE](https://github.com/KyleSeen/ransomware-precursor-sigma/blob/main/LICENSE) and [rules/LICENSE](https://github.com/KyleSeen/ransomware-precursor-sigma/blob/main/rules/LICENSE)).
