# Linux Security Posture Audit & Vulnerability Triage Tool

A hands-on Linux security operations project using a **CIS-inspired** baseline audit script, vulnerability scanning, and a Python triage workflow for an owned Ubuntu lab host.

## Project Structure
- `scripts/` — Bash posture audit script and Python triage/reporting scripts
- `reports/` — Generated CSV and Markdown posture and scan reports
- `runbooks/` — Operational runbooks (scanner install, configuration, scanning, triage, cron)
- `docs/` — Knowledge base articles (including `ssh-hardening-guide.md`)
- `tickets/` — Jira-style CSV ticket log tracking findings to resolution

## How to Run (Planned Workflow)
1. Spin up the isolated Ubuntu lab host (`sec-lab`) and plant test weaknesses.
2. Run the CIS-inspired Bash audit script against the lab host to produce CSV/Markdown reports and `--fix-suggestions`.
3. Run vulnerability scans (such as Trivy) against the lab host and review findings.
4. Run the Python triage script to merge audit and scanner findings into a prioritized remediation queue.
5. Apply fixes, re-run checks, and update ticket statuses to `Resolved`.

## Results

| Run | Controls | PASS | FAIL | Failing controls |
| :--- | :---: | :---: | :---: | :--- |
| Before hardening (2026-12-08) | 13 | 10 | 3 | `CTRL-08`, `CTRL-11`, `CTRL-12` |
| After hardening (2026-12-08) | 13 | 13 | 0 | none |

- **Reports:** `reports/before.json` and `reports/after.json` (plus optional `.md` reports when `--format markdown` is passed).
