# Linux Security Posture Audit

![Bash](https://img.shields.io/badge/Bash-script-4EAA25?logo=gnubash&logoColor=white)
![Ubuntu](https://img.shields.io/badge/Ubuntu-26.04%20LTS-E95420?logo=ubuntu&logoColor=white)
![Controls](https://img.shields.io/badge/controls-13-blue)
![Baseline](https://img.shields.io/badge/baseline-CIS--inspired-informational)
![Status](https://img.shields.io/badge/status-in%20progress-yellow)

A Bash script (`audit.sh`) that checks 13 host security controls on an Ubuntu lab VM I own. It prints PASS/FAIL with severity and evidence, writes timestamped JSON (and optional Markdown) reports, suggests fixes for failures, and exits `1` on any failure so cron or CI can alert on it. Built and tested on Ubuntu 26.04.1 LTS.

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

## Usage

```bash
sudo bash audit.sh                                   # console output + JSON report
sudo bash audit.sh --format markdown --fix-suggestions
```

Exit code `0` = all controls pass; `1` = at least one FAIL.

## Sample output

```text
[PASS] CTRL-01  | HIGH   | SSH root login disabled
       Evidence: sshd effective setting: permitrootlogin=no
[FAIL] CTRL-04  | MEDIUM | No world-writable files in /var/tmp
       Evidence: World-writable file(s) found: /var/tmp/drift_test/test_drift.txt
       Fix:      sudo chmod 0640 /var/tmp/drift_test/test_drift.txt
```

## Results

| Run | Controls | PASS | FAIL | Failing controls |
| :--- | :---: | :---: | :---: | :--- |
| Before hardening (2026-12-08) | 13 | 10 | 3 | CTRL-08, CTRL-11, CTRL-12 |
| After hardening (2026-12-08) | 13 | 13 | 0 | none |

Raw reports: `reports/before.json`, `reports/after.json`.

Remediations applied:
- **CTRL-08:** disabled SSH password authentication after setting up key-based login
- **CTRL-12:** enabled fail2ban and auditd
- **CTRL-11:** updated the SUID baseline to include the binaries this host ships

## Limitations

- CIS-inspired baseline, not CIS-certified or compliant.
- Port and SUID baselines are tuned to this lab host and should be reviewed per system.
- Built and tested only on a personal VM.

## Roadmap

- Trivy vulnerability scan integration and a runbook
- Python triage script and ticket log
- Knowledge base article on SSH hardening
