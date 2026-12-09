# Trivy Vulnerability Scan Runbook (`sec-lab`)

- **Scope:** Authorized host filesystem vulnerability scans (`trivy fs / --scanners vuln`) on owned Ubuntu lab systems (`sec-lab`, Ubuntu 26.04.1 LTS).

## 1. Install Trivy

Install via Aqua Security's APT repository and verify the binary and vulnerability DB:

```bash
sudo apt-get update && sudo apt-get install -y wget gnupg jq
wget -qO - [https://aquasecurity.github.io/trivy-repo/deb/public.key](https://aquasecurity.github.io/trivy-repo/deb/public.key) | gpg --dearmor | sudo tee /usr/share/keyrings/trivy.gpg >/dev/null
echo "deb [signed-by=/usr/share/keyrings/trivy.gpg] [https://aquasecurity.github.io/trivy-repo/deb](https://aquasecurity.github.io/trivy-repo/deb) generic main" | sudo tee /etc/apt/sources.list.d/trivy.list
sudo apt-get update && sudo apt-get install -y trivy
trivy --version
