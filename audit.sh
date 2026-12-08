#!/usr/bin/env bash
set -u

FORMAT_MODE="json"
FIX_SUGGESTIONS=0

shift_next=0
for arg in "$@"; do
  case "$arg" in
    --format=markdown) FORMAT_MODE="markdown" ;;
    --format=json) FORMAT_MODE="json" ;;
    --format) shift_next=1 ;;
    --fix-suggestions) FIX_SUGGESTIONS=1 ;;
    -h|--help)
      echo "Usage: sudo $0 [--format json|markdown] [--fix-suggestions]"
      exit 0
      ;;
    *)
      if [[ "$shift_next" -eq 1 ]]; then
        case "$arg" in
          json|markdown) FORMAT_MODE="$arg"; shift_next=0 ;;
          *) echo "Invalid format: $arg" >&2; exit 2 ;;
        esac
      else
        echo "Unknown option: $arg" >&2
        exit 2
      fi
      ;;
  esac
done

if [[ "$shift_next" -eq 1 ]]; then
  echo "Missing value for --format (expected json or markdown)" >&2
  exit 2
fi

BASE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPORT_DIR="$BASE_DIR/reports"
mkdir -p "$REPORT_DIR"

TIMESTAMP="$(date -u +%Y%m%dT%H%M%SZ)"
HOSTNAME_VAL="$(hostname)"
JSON_REPORT="$REPORT_DIR/audit_${HOSTNAME_VAL}_${TIMESTAMP}.json"
MD_REPORT="$REPORT_DIR/audit_${HOSTNAME_VAL}_${TIMESTAMP}.md"

PASS_COUNT=0
FAIL_COUNT=0
WARN_COUNT=0
FINDINGS_JSON=""
FINDINGS_MD=""

json_escape() {
  printf '%s' "$1" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))'
}

md_escape() {
  printf '%s' "$1" | sed 's/|/\\|/g'
}

record_check() {
  local id="$1" title="$2" severity="$3" status="$4" evidence="$5" remediation="$6"
  case "$status" in
    PASS) ((PASS_COUNT++)) ;;
    FAIL) ((FAIL_COUNT++)) ;;
    WARN) ((WARN_COUNT++)) ;;
  esac

  printf "[%-4s] %-8s | %-8s | %s\n" "$status" "$id" "$severity" "$title"
  printf "       Evidence: %s\n" "$evidence"
  if [[ "$status" != "PASS" && "$FIX_SUGGESTIONS" -eq 1 ]]; then
    printf "       Fix:      %s\n" "$remediation"
  fi

  local entry
  entry=$(printf '{"id":%s,"title":%s,"severity":%s,"status":%s,"evidence":%s,"remediation":%s}' \
    "$(json_escape "$id")" "$(json_escape "$title")" "$(json_escape "$severity")" \
    "$(json_escape "$status")" "$(json_escape "$evidence")" "$(json_escape "$remediation")")
  [[ -z "$FINDINGS_JSON" ]] && FINDINGS_JSON="$entry" || FINDINGS_JSON="$FINDINGS_JSON,$entry"

  local md_row
  md_row=$(printf "| \`%s\` | **%s** | %s | %s | %s |" \
    "$id" "$status" "$severity" "$(md_escape "$title")" "$(md_escape "$evidence")")
  [[ -z "$FINDINGS_MD" ]] && FINDINGS_MD="$md_row" || FINDINGS_MD="${FINDINGS_MD}"$'\n'"${md_row}"
}

check_ctrl_01_ssh_root_login() {
  local val
  val=$(sshd -T 2>/dev/null | awk '/^permitrootlogin / {print $2}')
  if [[ "$val" == "no" ]]; then
    record_check "CTRL-01" "SSH root login disabled" "HIGH" "PASS" \
      "sshd effective setting: permitrootlogin=$val" \
      "Set PermitRootLogin no in /etc/ssh/sshd_config.d/99-hardening.conf and reload ssh."
  else
    record_check "CTRL-01" "SSH root login disabled" "HIGH" "FAIL" \
      "sshd effective setting: permitrootlogin=${val:-unknown}" \
      "Set PermitRootLogin no in /etc/ssh/sshd_config.d/99-hardening.conf and reload ssh."
  fi
}

check_ctrl_02_sudo_members() {
  local members u unauthorized=""
  members=$(getent group sudo | cut -d: -f4)
  IFS=',' read -ra users <<< "$members"
  for u in "${users[@]}"; do
    [[ -z "$u" || "$u" == "secadmin" ]] && continue
    unauthorized="${unauthorized:+$unauthorized,}$u"
  done
  if [[ -z "$unauthorized" ]]; then
    record_check "CTRL-02" "Unauthorized sudo group members" "HIGH" "PASS" \
      "sudo group members: ${members:-none}" \
      "sudo gpasswd -d <user> sudo"
  else
    record_check "CTRL-02" "Unauthorized sudo group members" "HIGH" "FAIL" \
      "Unexpected sudo member(s): $unauthorized (all: $members)" \
      "sudo gpasswd -d ${unauthorized%%,*} sudo"
  fi
}

check_ctrl_03_password_max_age() {
  local offenders="" user uid shell max_days
  while IFS=: read -r user _ uid _ _ _ shell; do
    if [[ "$uid" -ge 1000 && "$user" != "nobody" && "$shell" != "/usr/sbin/nologin" && "$shell" != "/bin/false" ]]; then
      max_days=$(chage -l "$user" 2>/dev/null | awk -F: '/Maximum number of days/ {gsub(/ /,"",$2); print $2}')
      if [[ -z "$max_days" || "$max_days" -gt 90 ]]; then
        offenders="${offenders:+$offenders; }${user}(max=${max_days:-unset})"
      fi
    fi
  done < /etc/passwd
  if [[ -z "$offenders" ]]; then
    record_check "CTRL-03" "Account password max age <= 90 days" "MEDIUM" "PASS" \
      "All interactive UID>=1000 accounts enforce <= 90 day password rotation." \
      "sudo chage -M 90 <user>"
  else
    record_check "CTRL-03" "Account password max age <= 90 days" "MEDIUM" "FAIL" \
      "Accounts exceeding 90-day max password age: $offenders" \
      "sudo chage -M 90 <user>"
  fi
}

check_ctrl_04_world_writable_vartmp() {
  local ww_files
  ww_files=$(find /var/tmp -xdev -type f -perm -0002 2>/dev/null | tr '\n' ',' | sed 's/,$//')
  if [[ -z "$ww_files" ]]; then
    record_check "CTRL-04" "No world-writable files in /var/tmp" "MEDIUM" "PASS" \
      "0 world-writable regular files found under /var/tmp." \
      "sudo chmod 0640 <file>"
  else
    record_check "CTRL-04" "No world-writable files in /var/tmp" "MEDIUM" "FAIL" \
      "World-writable file(s) found: $ww_files" \
      "sudo chmod 0640 ${ww_files%%,*}"
  fi
}

check_ctrl_05_ufw_enabled() {
  local status
  status=$(ufw status 2>/dev/null | awk '/^Status:/ {print $2}')
  if [[ "$status" == "active" ]]; then
    record_check "CTRL-05" "UFW host firewall enabled" "MEDIUM" "PASS" \
      "UFW status: active" \
      "sudo ufw allow OpenSSH && sudo ufw --force enable"
  else
    record_check "CTRL-05" "UFW host firewall enabled" "MEDIUM" "FAIL" \
      "UFW status: ${status:-inactive}" \
      "sudo ufw allow OpenSSH && sudo ufw --force enable"
  fi
}

check_ctrl_06_password_hygiene() {
  local min_days inactive_days issues=""
  min_days=$(awk '/^PASS_MIN_DAYS[[:space:]]+/ {print $2}' /etc/login.defs 2>/dev/null | tail -n1)
  inactive_days=$(useradd -D 2>/dev/null | awk -F= '/^INACTIVE=/ {print $2}')
  [[ -z "$min_days" || "$min_days" -lt 1 ]] && issues="${issues:+$issues; }PASS_MIN_DAYS=${min_days:-unset} (<1)"
  [[ -z "$inactive_days" || "$inactive_days" -lt 0 || "$inactive_days" -gt 30 ]] && issues="${issues:+$issues; }INACTIVE=${inactive_days:-unset} (>30 or unset)"
  if [[ -z "$issues" ]]; then
    record_check "CTRL-06" "Password min age and inactive lockout configured" "LOW" "PASS" \
      "PASS_MIN_DAYS=${min_days}, INACTIVE=${inactive_days}" \
      "sudo sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS 1/' /etc/login.defs && sudo useradd -D -f 30"
  else
    record_check "CTRL-06" "Password min age and inactive lockout configured" "LOW" "WARN" \
      "Policy gaps: $issues" \
      "sudo sed -i 's/^PASS_MIN_DAYS.*/PASS_MIN_DAYS 1/' /etc/login.defs && sudo useradd -D -f 30"
  fi
}

check_ctrl_07_listening_ports() {
  local unexpected
  unexpected=$(ss -tlpn 2>/dev/null | awk 'NR>1 {print $4}' | awk -F: '{print $NF}' | sort -u | grep -vE '^(22|53)$' | tr '\n' ',' | sed 's/,$//')
  if [[ -z "$unexpected" ]]; then
    record_check "CTRL-07" "Only expected TCP ports listening (22, 53)" "MEDIUM" "PASS" \
      "Listening TCP ports match baseline (22, 53)." \
      "ss -tlpn"
  else
    record_check "CTRL-07" "Only expected TCP ports listening (22, 53)" "MEDIUM" "WARN" \
      "Additional listening TCP port(s): $unexpected" \
      "ss -tlpn"
  fi
}

check_ctrl_08_ssh_password_auth() {
  local val
  val=$(sshd -T 2>/dev/null | awk '/^passwordauthentication / {print $2}')
  if [[ "$val" == "no" ]]; then
    record_check "CTRL-08" "SSH PasswordAuthentication disabled" "HIGH" "PASS" \
      "sshd effective setting: passwordauthentication=$val" \
      "echo 'PasswordAuthentication no' | sudo tee /etc/ssh/sshd_config.d/99-hardening.conf && sudo systemctl reload ssh"
  else
    record_check "CTRL-08" "SSH PasswordAuthentication disabled" "HIGH" "FAIL" \
      "sshd effective setting: passwordauthentication=${val:-unknown}" \
      "echo 'PasswordAuthentication no' | sudo tee /etc/ssh/sshd_config.d/99-hardening.conf && sudo systemctl reload ssh"
  fi
}

check_ctrl_09_empty_shadow_passwords() {
  local empty_users
  empty_users=$(awk -F: '($2 == "") {print $1}' /etc/shadow 2>/dev/null | tr '\n' ',' | sed 's/,$//')
  if [[ -z "$empty_users" ]]; then
    record_check "CTRL-09" "No empty-password accounts" "CRITICAL" "PASS" \
      "0 accounts with empty password hash in /etc/shadow." \
      "sudo passwd -l <user>"
  else
    record_check "CTRL-09" "No empty-password accounts" "CRITICAL" "FAIL" \
      "Empty password hash in /etc/shadow: $empty_users" \
      "sudo passwd -l ${empty_users%%,*}"
  fi
}

check_ctrl_10_sudoers_nopasswd() {
  local hits
  hits=$(grep -rnE '^[[:space:]]*[^#].*NOPASSWD' /etc/sudoers /etc/sudoers.d/ 2>/dev/null | tr '\n' ';' | sed 's/;$//')
  if [[ -z "$hits" ]]; then
    record_check "CTRL-10" "No NOPASSWD rules in sudoers" "HIGH" "PASS" \
      "No active NOPASSWD directives found in /etc/sudoers or /etc/sudoers.d." \
      "sudo visudo"
  else
    record_check "CTRL-10" "No NOPASSWD rules in sudoers" "HIGH" "FAIL" \
      "Active NOPASSWD entries found: $hits" \
      "sudo visudo"
  fi
}

check_ctrl_11_suid_files() {
  local suid_list unexpected_suid allowed_pattern
  allowed_pattern='^(/usr/bin/sudo|/usr/bin/sudo\.ws|/usr/bin/su|/usr/bin/mount|/usr/bin/umount|/usr/bin/ntfs-3g|/usr/bin/passwd|/usr/bin/chsh|/usr/bin/chfn|/usr/bin/newgrp|/usr/bin/gpasswd|/usr/lib/openssh/ssh-keysign|/usr/lib/dbus-1.0/dbus-daemon-launch-helper|/usr/lib/cargo/bin/su|/usr/lib/cargo/bin/sudo)$'
  suid_list=$(find / -xdev -type f -perm -4000 2>/dev/null | sort -u)
  unexpected_suid=$(printf '%s\n' "$suid_list" | grep -vE "$allowed_pattern" | tr '\n' ',' | sed 's/,$//')
  if [[ -z "$unexpected_suid" ]]; then
    record_check "CTRL-11" "SUID binaries match baseline" "MEDIUM" "PASS" \
      "All SUID binaries match expected baseline set." \
      "sudo chmod u-s <file>"
  else
    record_check "CTRL-11" "SUID binaries match baseline" "MEDIUM" "FAIL" \
      "Non-baseline SUID file(s): $unexpected_suid" \
      "sudo chmod u-s ${unexpected_suid%%,*}"
  fi
}

check_ctrl_12_audit_or_fail2ban() {
  local auditd_active f2b_active active_services=""
  auditd_active=$(systemctl is-active auditd 2>/dev/null || true)
  f2b_active=$(systemctl is-active fail2ban 2>/dev/null || true)
  [[ "$auditd_active" == "active" ]] && active_services="auditd"
  [[ "$f2b_active" == "active" ]] && active_services="${active_services:+$active_services,}fail2ban"

  if [[ -n "$active_services" ]]; then
    record_check "CTRL-12" "auditd or fail2ban active" "MEDIUM" "PASS" \
      "Active monitoring service(s): $active_services" \
      "sudo systemctl enable --now fail2ban auditd"
  else
    record_check "CTRL-12" "auditd or fail2ban active" "MEDIUM" "FAIL" \
      "Neither auditd nor fail2ban is active." \
      "sudo systemctl enable --now fail2ban auditd"
  fi
}

check_ctrl_13_unattended_upgrades() {
  local pkg_ok svc_active periodic_ok
  pkg_ok=$(dpkg-query -W -f='${Status}' unattended-upgrades 2>/dev/null | grep -q "install ok installed" && echo "yes" || echo "no")
  svc_active=$(systemctl is-active unattended-upgrades 2>/dev/null || true)
  periodic_ok=$(grep -rhE 'APT::Periodic::Unattended-Upgrade[[:space:]]+"1"' /etc/apt/apt.conf.d/ 2>/dev/null | head -n 1 || true)

  if [[ "$pkg_ok" == "yes" && "$svc_active" == "active" && -n "$periodic_ok" ]]; then
    record_check "CTRL-13" "unattended-upgrades enabled" "MEDIUM" "PASS" \
      "unattended-upgrades installed and enabled (service=active, periodic=${periodic_ok};)." \
      "sudo apt-get install -y unattended-upgrades && sudo systemctl enable --now unattended-upgrades"
  else
    record_check "CTRL-13" "unattended-upgrades enabled" "MEDIUM" "FAIL" \
      "pkg=$pkg_ok, service=${svc_active:-inactive}, periodic=${periodic_ok:-missing}" \
      "sudo apt-get install -y unattended-upgrades && sudo systemctl enable --now unattended-upgrades"
  fi
}

run_all_checks() {
  echo "============================================================"
  echo " Linux Security Posture Audit - Host: $HOSTNAME_VAL"
  echo " Timestamp (UTC): $TIMESTAMP"
  echo "============================================================"

  check_ctrl_01_ssh_root_login
  check_ctrl_02_sudo_members
  check_ctrl_03_password_max_age
  check_ctrl_04_world_writable_vartmp
  check_ctrl_05_ufw_enabled
  check_ctrl_06_password_hygiene
  check_ctrl_07_listening_ports
  check_ctrl_08_ssh_password_auth
  check_ctrl_09_empty_shadow_passwords
  check_ctrl_10_sudoers_nopasswd
  check_ctrl_11_suid_files
  check_ctrl_12_audit_or_fail2ban
  check_ctrl_13_unattended_upgrades

  cat << JSON > "$JSON_REPORT"
{
  "host": $(json_escape "$HOSTNAME_VAL"),
  "timestamp_utc": $(json_escape "$TIMESTAMP"),
  "summary": {
    "pass": $PASS_COUNT,
    "fail": $FAIL_COUNT,
    "warn": $WARN_COUNT
  },
  "findings": [$FINDINGS_JSON]
}
JSON

  if [[ "$FORMAT_MODE" == "markdown" ]]; then
    local exit_code_val=0
    [[ "$FAIL_COUNT" -gt 0 ]] && exit_code_val=1

    cat << MD > "$MD_REPORT"
# Linux Security Posture Audit Report

- **Host:** \`${HOSTNAME_VAL}\`
- **Timestamp (UTC):** \`${TIMESTAMP}\`
- **Summary:** PASS=${PASS_COUNT} | FAIL=${FAIL_COUNT} | WARN=${WARN_COUNT}
- **Exit Code:** \`${exit_code_val}\`

## Controls (\`CTRL-01\`–\`CTRL-13\`)

| Control | Status | Severity | Title | Evidence |
| :--- | :---: | :---: | :--- | :--- |
${FINDINGS_MD}

MD
  fi

  echo "============================================================"
  echo " Summary: PASS=${PASS_COUNT} | FAIL=${FAIL_COUNT} | WARN=${WARN_COUNT}"
  echo " JSON Report: ${JSON_REPORT}"
  if [[ "$FORMAT_MODE" == "markdown" ]]; then
    echo " Markdown Report: ${MD_REPORT}"
  fi
  echo "============================================================"
}

run_all_checks

if [[ "$FAIL_COUNT" -gt 0 ]]; then
  exit 1
fi
exit 0
