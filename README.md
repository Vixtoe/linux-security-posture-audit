# Linux Security Posture Audit & Vulnerability Triage

![Bash](https://img.shields.io/badge/Bash-script-4EAA25?logo=gnubash&logoColor=white)
![Python](https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white)
![Ubuntu](https://img.shields.io/badge/Ubuntu-26.04.1%20LTS-E95420?logo=ubuntu&logoColor=white)
![Controls](https://img.shields.io/badge/controls-13-blue)
![Baseline](https://img.shields.io/badge/baseline-CIS--inspired-informational)
![Status](https://img.shields.io/badge/status-complete-brightgreen)

## Project Goal
Build a version-controlled, evidence-backed Linux security auditing and vulnerability triage workflow on a personal lab VM (`sec-lab`, Ubuntu 26.04.1 LTS) managed over SSH from macOS (`Oudoms-MBP`). The workflow combines a 13-control CIS-inspired Bash audit script (`audit.sh`), filesystem vulnerability scanning with Trivy (`trivy fs`), and a Python triage utility (`triage.py`) that merges findings into a severity-prioritized CSV ticket log.

## Architecture
- **Lab & Host Target:** Managed over SSH from macOS (`Oudoms-MBP`) to an isolated Ubuntu 26.04.1 LTS lab VM (`sec-lab`).
- **Host Posture Audit (`audit.sh`):** Evaluates 13 host security controls (`CTRL-01` through `CTRL-13`), outputs JSON or Markdown reports, supports `--fix-suggestions`, and returns exit code `0` when all controls pass or `1` when any control fails.
- **Vulnerability Scanner (`Trivy`):** Installed via Aqua Security's APT repository on `sec-lab` to run read-only filesystem vulnerability scans (`trivy fs / --scanners vuln`) and export JSON findings.
- **Triage & Ticket Queue (`triage.py`):** Uses Python and `pandas` to merge `audit.sh` JSON and Trivy JSON into a deduplicated, severity-ranked CSV ticket log (`ticket_id, source, severity, finding, recommended_fix, owner, due_date, status`) with SLA due dates (`CRITICAL`: +7 days, `HIGH`: +14 days, `MEDIUM`: +30 days, `LOW`/`UNKNOWN`: +30 days).

## Controls

| ID | Control | Severity | Pass condition |
| :--- | :--- | :--- | :--- |
| CTRL-01 | SSH root login disabled | HIGH | Effective `permitrootlogin=no` |
| CTRL-02 | Unauthorized sudo group members | HIGH | Only the expected admin account in `sudo` |
| CTRL-03 | Password max age | MEDIUM | Interactive accounts (UID >= 1000) enforce <= 90 days |
| CTRL-04 | World-writable files in /var/tmp | MEDIUM | None found |
| CTRL-05 | UFW firewall enabled | MEDIUM | UFW status is `active` |
| CTRL-06 | Password min age and inactive lockout | LOW | `PASS_MIN_DAYS >= 1`, `INACTIVE` 0-30 |
| CTRL-07 | Unexpected listening TCP ports | MEDIUM | Ports match baseline (22, 53) |
| CTRL-08 | SSH password authentication disabled | HIGH | Effective `passwordauthentication=no` |
| CTRL-09 | No empty-password accounts | CRITICAL | None in `/etc/shadow` |
| CTRL-10 | No NOPASSWD sudoers rules | HIGH | None in `/etc/sudoers*` |
| CTRL-11 | SUID binaries match baseline | MEDIUM | Only approved binaries on the host baseline |
| CTRL-12 | auditd or fail2ban active | MEDIUM | At least one running |
| CTRL-13 | unattended-upgrades enabled | MEDIUM | Installed, active, enabled |

## How to Run

### 1. Run the Posture Audit (`sec-lab`)
```bash
sudo ~/sec-audit/audit.sh --fix-suggestions
sudo ~/sec-audit/audit.sh --format markdown --fix-suggestions
```

Exit code `0` = all controls pass; `1` = at least one `FAIL`.

### 2. Run a Trivy Filesystem Scan (`sec-lab`)
```bash
trivy fs / --scanners vuln --skip-dirs /proc,/sys,/dev,/run --format json -o ~/sec-audit/reports/trivy_report.json
```

### 3. Transfer Reports & Generate Prioritized Tickets (`Mac`)
```bash
scp -o IdentitiesOnly=yes -i ~/.ssh/id_ed25519_sec_lab secadmin@192.168.64.2:/home/secadmin/sec-audit/reports/trivy_report.json ~/linux-sec-triage/reports/trivy_report.json

python3 ~/linux-sec-triage/scripts/triage.py \
  --audit-json ~/linux-sec-triage/reports/after.json \
  --trivy-json ~/linux-sec-triage/reports/trivy_report.json \
  --out-csv ~/linux-sec-triage/tickets/remediation_tickets.csv
```

## Sample Output
```text
============================================================
 Linux Security Posture Audit - Host: sec-lab
 Timestamp (UTC): 20261208T054313Z
============================================================
[PASS] CTRL-01  | HIGH     | SSH root login disabled
       Evidence: sshd effective setting: permitrootlogin=no
[FAIL] CTRL-04  | MEDIUM   | No world-writable files in /var/tmp
       Evidence: World-writable file(s) found: /var/tmp/drift_test/test_drift.txt
       Fix:      sudo chmod 0640 /var/tmp/drift_test/test_drift.txt
```

## Results

| Run | Controls | PASS | FAIL | Failing controls |
| :--- | :---: | :---: | :---: | :--- |
| Before hardening (`reports/before.json`) | 13 | 10 | 3 | `CTRL-08`, `CTRL-11`, `CTRL-12` |
| After hardening (`reports/after.json`) | 13 | 13 | 0 | none |

- **Trivy Scan Summary (`trivy_report.json`, 726 packages on `sec-lab` Ubuntu 26.04):** `279` CRITICAL, `3,384` HIGH, `9,635` MEDIUM, and `8,008` LOW findings (`21,310` total rows in `tickets/remediation_tickets.csv` after merging with `after.json`).

Remediations applied:
- **CTRL-08:** Disabled SSH password authentication after setting up key-based login
- **CTRL-12:** Enabled `fail2ban` and `auditd`
- **CTRL-11:** Updated the SUID baseline to include the binaries this host ships

## Limitations & Scope
- CIS-inspired baseline built for a personal lab VM—not a certified CIS compliance assessment.
- Port and SUID baselines are tuned to this lab host and should be reviewed per system.
- Vulnerabilities without an upstream fix (`FixedVersion` empty) require documented risk acceptance or compensating controls rather than guessed patches.
