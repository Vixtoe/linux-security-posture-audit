# SSH Hardening Guide (Lab & SecOps Reference)

- **Target Host:** Owned Ubuntu lab VM (`sec-lab`)
- **Related Finding:** `SEC-001` / `CIS-01` (`PermitRootLogin`)

## 1. Core Hardening Practices
- **Disable Direct Root Login:** Set `PermitRootLogin no` (or `prohibit-password` where policy permits) so attackers cannot brute-force `root` directly over SSH; authenticate as a standard user and escalate via `sudo`.
- **Check Drop-In Overrides:** Modern SSH setups often include files under `/etc/ssh/sshd_config.d/*.conf`. A later or drop-in directive can override earlier settings—always inspect both `/etc/ssh/sshd_config` and `/etc/ssh/sshd_config.d/`.
- **Prefer Key-Based Authentication:** Use SSH keys instead of passwords where practical and keep authentication logs monitored.

## 2. Safe Change & Verification Workflow
1. Back up or review existing configuration files before editing.
2. Validate syntax first with `sudo sshd -t` so a typo does not break the SSH daemon.
3. Reload the service (`sudo systemctl reload ssh` or `sudo service ssh reload`).
4. Confirm effective runtime configuration with `sshd -T | grep -i permitrootlogin`.
