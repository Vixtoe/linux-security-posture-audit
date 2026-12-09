#!/usr/bin/env python3
"""Build a prioritized remediation queue from audit JSON reports and a Trivy fs report.

Audit tickets: one per non-PASS finding in the "before" report; Resolved if the "after" report shows PASS.
Vulnerability tickets: Trivy findings are deduplicated by CVE ID, then packages that share an identical
set of CVE IDs are grouped into one "family" ticket.
"""
import argparse
import collections
import csv
import json
from datetime import date, datetime, timedelta

SLA_DAYS = {"CRITICAL": 7, "HIGH": 14, "MEDIUM": 30, "LOW": 30}  # for patch-available tickets
REVIEW_DAYS = 30                                                  # for risk-accepted tickets
ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
FIELDS = ["ticket_id", "source", "severity", "finding", "recommended_fix",
          "owner", "due_or_review_date", "status", "resolved_date"]


def load(path):
    with open(path) as f:
        return json.load(f)


def report_date(report):
    # timestamp_utc looks like 20261208T015656Z
    return datetime.strptime(report["timestamp_utc"][:8], "%Y%m%d").date()


def audit_tickets(before, after):
    after_status = {x["id"]: x["status"] for x in after["findings"]}
    created, closed = report_date(before), report_date(after)
    rows = []
    for x in before["findings"]:
        if x["status"] == "PASS":
            continue
        sev = x["severity"] if x["severity"] in SLA_DAYS else "LOW"
        done = after_status.get(x["id"]) == "PASS"
        rows.append({
            "source": x["id"], "severity": sev,
            "finding": f'{x["title"]}: {x["evidence"]}'[:160],
            "recommended_fix": x["remediation"],
            "owner": "SecOps-Linux",
            "due_or_review_date": created + timedelta(days=SLA_DAYS[sev]),
            "status": "Resolved" if done else "Open",
            "resolved_date": closed if done else "",
        })
    return rows, after_status


def vuln_tickets(trivy, after_status):
    try:
        created = date.fromisoformat(trivy.get("CreatedAt", "")[:10])
    except ValueError:
        created = date.today()
    vulns = [v for r in trivy.get("Results", []) for v in (r.get("Vulnerabilities") or [])]
    worst, pkg_cves, pkg_has_fix = {}, collections.defaultdict(set), set()
    for v in vulns:
        cve = v["VulnerabilityID"]
        sev = v.get("Severity", "LOW")
        sev = sev if sev in ORDER else "LOW"
        if cve not in worst or ORDER[sev] < ORDER[worst[cve]]:
            worst[cve] = sev                      # keep the worst severity per CVE
        pkg_cves[v["PkgName"]].add(cve)
        if v.get("FixedVersion"):
            pkg_has_fix.add(v["PkgName"])
    families = collections.defaultdict(list)      # identical CVE set -> list of packages
    for pkg, cves in pkg_cves.items():
        families[frozenset(cves)].append(pkg)
    rows = []
    for cves, pkgs in families.items():
        counts = collections.Counter(worst[c] for c in cves)
        sev = min(counts, key=lambda s: ORDER[s])
        pkgs = sorted(pkgs)
        kernel = any(p.startswith(("linux-headers", "linux-modules", "linux-tools", "linux-libc-dev")) for p in pkgs)
        name = "Linux kernel family" if kernel else pkgs[0]
        patch = any(p in pkg_has_fix for p in pkgs)
        mix = ", ".join(f"{counts[s]} {s.title()}" for s in ORDER if counts.get(s))
        finding = f"{name}: {len(pkgs)} package(s), {len(cves)} unique CVEs ({mix}); " + ", ".join(pkgs)
        if patch:
            fix = "Fixed versions exist: apt update && apt upgrade, then re-scan."
            when = created + timedelta(days=SLA_DAYS[sev])
        else:
            fix = f"No upstream fix at scan time; risk accepted, review in {REVIEW_DAYS} days."
            when = created + timedelta(days=REVIEW_DAYS)
            if kernel:
                ctl = [c for c in ("CTRL-05", "CTRL-08", "CTRL-12") if after_status.get(c) == "PASS"]
                if ctl:
                    fix += " Compensating controls passing in audit: " + ", ".join(ctl) + "."
        rows.append({"source": "trivy", "severity": sev, "finding": finding[:240],
                     "recommended_fix": fix, "owner": "SecOps-Linux", "due_or_review_date": when,
                     "status": "Open" if patch else "Risk accepted", "resolved_date": "",
                     "_n": len(cves)})
    rows.sort(key=lambda r: (ORDER[r["severity"]], -r["_n"]))
    stats = {"raw_findings": len(vulns), "unique_cves": len(worst),
             "packages": len(pkg_cves), "families": len(families)}
    return rows, stats


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--before", default="reports/before.json")
    ap.add_argument("--after", default="reports/after.json")
    ap.add_argument("--trivy", default="reports/trivy_report.json")
    ap.add_argument("--out", default="tickets/triage_queue.csv")
    a = ap.parse_args()
    before, after, trivy = load(a.before), load(a.after), load(a.trivy)
    audit_rows, after_status = audit_tickets(before, after)
    vuln_rows, stats = vuln_tickets(trivy, after_status)
    rows = audit_rows + vuln_rows
    for i, r in enumerate(rows, 1):
        r["ticket_id"] = f"SEC-{i:03d}"
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, extrasaction="ignore")
        w.writeheader()
        w.writerows(rows)
    print(stats)
    print("tickets:", len(rows), dict(collections.Counter(r["status"] for r in rows)))
    print("wrote", a.out)


if __name__ == "__main__":
    main()
