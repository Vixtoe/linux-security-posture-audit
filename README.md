# Linux Security Posture Audit & Vulnerability Triage

![Bash](https://img.shields.io/badge/Bash-script-4EAA25?logo=gnubash&logoColor=white)
![Python](https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white)
![Ubuntu](https://img.shields.io/badge/Ubuntu-26.04.1%20LTS-E95420?logo=ubuntu&logoColor=white)
![Controls](https://img.shields.io/badge/controls-13-blue)
![Baseline](https://img.shields.io/badge/baseline-CIS--inspired-informational)
![Status](https://img.shields.io/badge/status-complete-brightgreen)

## Overview
A repeatable, version-controlled Linux security posture auditing and vulnerability triage workflow built and tested on an isolated Ubuntu 26.04.1 LTS lab VM (`sec-lab`) managed over SSH from macOS. It pairs a 13-control CIS-inspired host posture audit (`audit.sh`) with Trivy filesystem vulnerability scanning (`trivy fs`) and a Python queue builder (`scripts/build_queue.py`) that deduplicates CVEs by worst severity, groups packages sharing identical CVE sets into families, and merges posture audit tickets.

> **Scope Note:** CIS-inspired lab baseline on an owned VM—not a certified CIS compliance assessment. Baselines and risk-acceptance entries reflect this lab environment.

## Controls (`CTRL-01`–`CTRL-13`)

| ID | Control | Severity | Pass Condition |
| :--- | :--- | :--- | :--- |
| `CTRL-01` | SSH root login disabled | HIGH | Effective `permitrootlogin=no` |
| `CTRL-02` | Unauthorized `sudo` group members | HIGH | Only expected admin account in `sudo` |
| `CTRL-03` | Account password max age | MEDIUM | Interactive accounts (`UID >= 1000`) enforce `<= 90` days |
| `CTRL-04` | World-writable files in `/var/tmp` | MEDIUM | None found |
| `CTRL-05` | UFW host firewall enabled | MEDIUM | UFW status is `active` |
| `CTRL-06` | Password min age & inactive lockout | LOW | `PASS_MIN_DAYS >= 1`, `INACTIVE` `0-30` |
| `CTRL-07` | Unexpected listening TCP ports | MEDIUM | Ports match baseline (`22`, `53`) |
| `CTRL-08` | SSH password authentication disabled | HIGH | Effective `passwordauthentication=no` |
| `CTRL-09` | No empty-password accounts | CRITICAL | None in `/etc/shadow` |
| `CTRL-10` | No `NOPASSWD` sudoers rules | HIGH | None in `/etc/sudoers*` |
| `CTRL-11` | SUID binaries match baseline | MEDIUM | Only approved binaries on host baseline |
| `CTRL-12` | `auditd` or `fail2ban` active | MEDIUM | At least one service active |
| `CTRL-13` | `unattended-upgrades` enabled | MEDIUM | Installed, active, and enabled |

## How to Run

### 1. Posture Audit (`sec-lab`)
```bash
sudo ~/sec-audit/audit.sh --fix-suggestions
sudo ~/sec-audit/audit.sh --format markdown --fix-suggestions
```
Exit code `0` = all controls pass; `1` = at least one `FAIL`.

### 2. Trivy Filesystem Scan (`sec-lab`)
```bash
trivy fs / --scanners vuln --skip-dirs /proc,/sys,/dev,/run --format json -o ~/sec-audit/reports/trivy_report.json
```

### 3. Build Grouped Queue & Summary (`Mac`, in `~/linux-sec-triage`)
```bash
scp -o IdentitiesOnly=yes -i ~/.ssh/id_ed25519_sec_lab secadmin@<VM_IP>:/home/secadmin/sec-audit/reports/trivy_report.json reports/trivy_report.json
python3 scripts/build_queue.py
```

## Results

### Posture Hardening (`reports/before.json` vs. `reports/after.json`)

| Run | Controls | PASS | FAIL | Failing Controls |
| :--- | :---: | :---: | :---: | :--- |
| Before hardening | 13 | 10 | 3 | `CTRL-08`, `CTRL-11`, `CTRL-12` |
| After hardening | 13 | 13 | 0 | none |

- **Remediations applied:** Disabled SSH password authentication (`CTRL-08`), enabled `fail2ban` and `auditd` (`CTRL-12`), and aligned SUID binaries with the host baseline (`CTRL-11`).

### Vulnerability Triage (`reports/trivy_report.json` -> `tickets/triage_queue.csv`)
- **Raw findings:** `21,306` (`279` CRITICAL, `3,384` HIGH, `9,635` MEDIUM, `8,008` LOW)
- **Deduplicated unique CVEs:** `2,450` (by worst severity per CVE)
- **Packages & identical-CVE-set families:** `113` packages grouped into `42` families
- **Final ticket queue (`tickets/triage_queue.csv`):** `45` tickets (`42` `Risk accepted` family tickets + `3` `Resolved` audit tickets for `CTRL-08`, `CTRL-11`, `CTRL-12`)

## What to Publish vs. Leave Out

### Publish
- `audit.sh`, `README.md`, `.gitignore`
- `reports/before.json`, `reports/after.json`, `reports/trivy_summary.md`
- `tickets/triage_queue.csv`
- `scripts/build_queue.py` (plus updated triage scripts/tests)
- `runbooks/trivy-runbook.md`, `docs/ssh-hardening-guide.md`

### Leave Out
- `reports/trivy_report.json` (large raw scan dump, ignored in `.gitignore`)
- `tickets/triage.db`, older ticket CSVs, `scripts/linux_audit.sh`, `scripts/__pycache__/`, and `docs/interview-architecture-guide.md`
