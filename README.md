# Linux Security Posture Audit & Vulnerability Triage

![Bash](https://img.shields.io/badge/Bash-audit-4EAA25?logo=gnubash&logoColor=white)
![Python](https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white)
![Ubuntu](https://img.shields.io/badge/Ubuntu-26.04.1%20LTS-E95420?logo=ubuntu&logoColor=white)
![Trivy](https://img.shields.io/badge/scanner-Trivy-1904DA)
![Controls](https://img.shields.io/badge/controls-13-blue)
![Baseline](https://img.shields.io/badge/baseline-CIS--inspired-informational)

A lab project on an Ubuntu 26.04.1 LTS VM that I own. A Bash script audits the host against 13 hardening controls, Trivy scans its installed packages for known vulnerabilities, and a Python script turns both results into a prioritized, owned remediation queue.

It mirrors a common security-operations workflow: onboard a scanner, audit Unix hardening, and turn raw findings into a prioritized ticket queue with a clear disposition for each item.

```text
audit.sh ──> reports/before.json, after.json ──┐
trivy fs ──> reports/trivy_report.json ────────┴─> scripts/build_queue.py ──> tickets/triage_queue.csv
```

## Results

### 1. Posture audit (before and after hardening)

| Run | Controls | PASS | FAIL | Failing controls |
|---|---|---|---|---|
| Before hardening | 13 | 10 | 3 | CTRL-08, CTRL-11, CTRL-12 |
| After hardening | 13 | 13 | 0 | none |

Remediations applied:

- **CTRL-08:** disabled SSH password authentication after setting up key-based login
- **CTRL-12:** enabled fail2ban and auditd
- **CTRL-11:** removed the SUID bit from `fusermount3` and added the other flagged binaries to the baseline after confirming they are package-owned (`dpkg -S`)

Raw reports: `reports/before.json`, `reports/after.json`.

### 2. Vulnerability scan (Trivy, installed OS packages)

| | Count |
|---|---|
| Raw findings | 21,306 |
| Unique CVEs | 2,450 (31 Critical, 376 High, 1,143 Medium, 900 Low) |
| Packages with findings | 113 |
| Findings with a fixed version available | 0 |
| Trivy status of all findings | `affected` (vulnerable, no fix published) |

- All 407 Critical/High CVEs belong to one family: the Linux kernel packages (`bpftool`, `linux-headers-*`, `linux-libc-dev`, `linux-modules-*`, `linux-perf`, `linux-tools-*`). That family has 2,328 unique CVEs.
- The other 104 packages have 354 findings (122 unique CVEs), all Medium or Low.
- The raw count is inflated: the same CVE list is reported once for every package built from the kernel source (9 packages x 2,328).

Summary: `reports/trivy_summary.md`.

### 3. Triage queue

`scripts/build_queue.py` produces 45 tickets in `tickets/triage_queue.csv`:

- **3 audit tickets** (CTRL-08, CTRL-11, CTRL-12), created from `before.json` and marked *Resolved* using `after.json`.
- **42 vulnerability tickets**, one per family of packages that share an identical CVE set. Findings are deduplicated by CVE ID, and ticket severity is the worst in the family. The disposition comes from Trivy's `FixedVersion` field: with no fix available, tickets are *Risk accepted* with a 30-day review date. The kernel ticket also lists the compensating controls that pass in the audit (CTRL-05, CTRL-08, CTRL-12).

## Design decisions

- **Deduplicate by CVE, group by package family.** Trivy reports the same kernel CVE list once per package built from the kernel source (9 x 2,328). Triaging 21,306 raw findings is noise; 42 family-level tickets is actionable.
- **Disposition driven by `FixedVersion`.** No fix available means *Risk accepted* with a 30-day review date and listed compensating controls. A fix available means status *Open* with a due date from the severity SLA (Critical 7 days, High 14, Medium and Low 30).
- **Critical findings are accepted only with conditions.** The 31 Critical CVEs are all in the kernel family, have no fixed version at scan time, and sit behind passing compensating controls (firewall, key-only SSH, active fail2ban/auditd). The review date forces a re-check.
- **Baseline updates vs. exceptions.** SUID binaries were added to the baseline only after confirming package ownership (`dpkg -S`). Anything unowned would stay a FAIL.

## Quick start

```bash
# 1. Posture audit on the target host (needs root)
sudo bash audit.sh --format markdown --fix-suggestions

# 2. Vulnerability scan (Trivy installed from Aqua's apt repository)
trivy fs / --scanners vuln --skip-dirs /proc,/sys,/dev,/run --format json -o reports/trivy_report.json

# 3. Build the queue (reads reports/before.json, after.json, trivy_report.json)
python3 scripts/build_queue.py
```

The full Trivy JSON (about 75 MB) is not in this repo; run step 2 to regenerate it.

`audit.sh` exit codes: `0` = no FAIL, `1` = at least one FAIL, `2` = not run as root or bad arguments. WARN findings (CTRL-06, CTRL-07) are reported but do not change the exit code.

## Controls

| ID | Control | Severity | Pass condition |
|---|---|---|---|
| CTRL-01 | SSH root login disabled | HIGH | Effective `permitrootlogin=no` |
| CTRL-02 | Unauthorized sudo group members | HIGH | Only the expected admin account in sudo |
| CTRL-03 | Password max age | MEDIUM | Interactive accounts (UID >= 1000) enforce <= 90 days |
| CTRL-04 | World-writable files in /var/tmp | MEDIUM | None found |
| CTRL-05 | UFW firewall enabled | MEDIUM | UFW status is active |
| CTRL-06 | Password min age and inactive lockout | LOW | `PASS_MIN_DAYS` >= 1, `INACTIVE` 0-30 |
| CTRL-07 | Unexpected listening TCP ports | MEDIUM | Ports match baseline (22, 53) |
| CTRL-08 | SSH password authentication disabled | HIGH | Effective `passwordauthentication=no` |
| CTRL-09 | No empty-password accounts | CRITICAL | None in `/etc/shadow` |
| CTRL-10 | No NOPASSWD sudoers rules | HIGH | None in `/etc/sudoers*` |
| CTRL-11 | SUID binaries match baseline | MEDIUM | Only approved, package-owned binaries |
| CTRL-12 | auditd or fail2ban active | MEDIUM | At least one running |
| CTRL-13 | unattended-upgrades enabled | MEDIUM | Installed, active, enabled |

## Sample output

Illustrative output showing a passing control and a drift-test `FAIL` on `CTRL-04`:

```text
[PASS] CTRL-01  | HIGH   | SSH root login disabled
      Evidence: sshd effective setting: permitrootlogin=no

[FAIL] CTRL-04  | MEDIUM | No world-writable files in /var/tmp
      Evidence: World-writable file(s) found: /var/tmp/drift_test/test_drift.txt
      Fix:      sudo chmod 0640 /var/tmp/drift_test/test_drift.txt
```

## Repo layout

```text
audit.sh                     13-control Bash audit
scripts/build_queue.py       builds the ticket queue from audit and Trivy JSON
reports/                     before.json, after.json, trivy_summary.md
tickets/triage_queue.csv     the 45-ticket queue
runbooks/trivy-runbook.md    scanner install, scan and triage steps
docs/ssh-hardening-guide.md  SSH hardening workflow
```

## Scaling beyond one host

This lab covers a single VM. The same design extends to a fleet:

- Run `audit.sh` over SSH or Ansible and collect the JSON output centrally.
- Schedule `trivy fs` per host and diff each result against the previous baseline.
- Import the ticket queue into a tracker such as JIRA, using its CSV import column names.

## Limitations

- CIS-*inspired* baseline, not CIS-certified or compliant. The port and SUID baselines are tuned to this lab host.
- Built and tested on one personal VM. "Risk accepted" is a lab decision; in a real environment it would need an accountable owner and approval.
- Trivy ran with `--scanners vuln` on OS packages only (no misconfiguration, secret or license scanning, and no language-specific files were found).
- Results reflect Ubuntu's security data at scan time (December 2026), including the "no fixed version" status of the kernel CVEs. Three sampled Critical kernel CVEs checked on the Ubuntu Security Tracker had been published on 30 November 2026 and were still being updated, so fix status may change. The 30-day review date and the planned re-scan cover this.

## Roadmap

- Fix the lab VM's network stall and re-run the audit from a clean boot
- Re-scan after the next kernel update and compare against this baseline
- Run the audit and scan on a schedule with cron
- Export tickets with JIRA-compatible column names (Summary, Description, Priority, Labels, Due Date)
- Add a one-page knowledge base article: "How to triage a kernel CVE flood"
- More controls (auditd rules, kernel parameters, mount options)
