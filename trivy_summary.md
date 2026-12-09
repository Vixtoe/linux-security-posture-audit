# Trivy scan summary (lab host)

Target: sec-lab (ubuntu 26.04)

| Severity | Raw findings | Unique CVEs |
| --- | ---: | ---: |
| CRITICAL | 279 | 31 |
| HIGH | 3384 | 376 |
| MEDIUM | 9635 | 1143 |
| LOW | 8008 | 900 |
| **Total** | **21306** | **2450** |

Findings with a fixed version available: 0

Critical/High findings outside the kernel package family: 0

## Kernel package family

| Package | Findings |
| --- | ---: |
| bpftool | 2328 |
| linux-headers-7.0.0-48 | 2328 |
| linux-headers-7.0.0-48-generic | 2328 |
| linux-libc-dev | 2328 |
| linux-modules-7.0.0-48-generic | 2328 |
| linux-perf | 2328 |
| linux-tools-7.0.0-48 | 2328 |
| linux-tools-7.0.0-48-generic | 2328 |
| linux-tools-common | 2328 |
| linux-firmware | 5 |

## Non-kernel packages

103 packages, 349 findings. Top 10:

| Package | Findings |
| --- | ---: |
| amd64-microcode | 12 |
| binutils | 10 |
| binutils-common | 10 |
| binutils-x86-64-linux-gnu | 10 |
| libbinutils | 10 |
| libctf-nobfd0 | 10 |
| libctf0 | 10 |
| libgprofng0 | 10 |
| libsframe3 | 10 |
| libgnutls30t64 | 7 |
