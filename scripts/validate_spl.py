#!/usr/bin/env python3
"""Validate the Splunk integration pack WITHOUT Splunk.

Checks:
  1. Every .spl file in spl/ exists and is non-empty (at least 15).
  2. Dashboard XML is well-formed (xml.etree).
  3. Conf files (inputs/indexes/props/transforms, savedsearches) have
     section headers and no obviously broken lines.
  4. Equivalent Python logic run against sample_logs/ reproduces the
     EXPECTED counts quoted in spl/queries.md. This validates the query
     LOGIC against the real synthetic data. It does NOT run Splunk, and
     it does NOT prove the SPL syntax is accepted by Splunk — that is
     listed in WHAT_REMAINS_TO_TEST.md.

Usage: python3 scripts/validate_spl.py
Exit code 0 = all checks passed, 1 = a check failed.
"""
import configparser
import csv
import json
import os
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import datetime, timedelta

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE = os.path.join(BASE, "sample_logs")
failures = []


def check(name, ok, detail=""):
    print(f"{'PASS' if ok else 'FAIL'}  {name}  {detail}")
    if not ok:
        failures.append(name)


def expect(name, got, want):
    check(name, got == want, f"got={got} want={want}")


# --- 1. SPL files -------------------------------------------------------
spl_dir = os.path.join(BASE, "spl")
spl_files = sorted(f for f in os.listdir(spl_dir) if f.endswith(".spl"))
check("spl files >= 15", len(spl_files) >= 15, f"count={len(spl_files)}")
for f in spl_files:
    body = open(os.path.join(spl_dir, f)).read().strip()
    check(f"spl non-empty: {f}", len(body) > 20, f"chars={len(body)}")
    check(f"spl mentions sec_lab: {f}", "sec_lab" in body)

# --- 2. Dashboard XML ---------------------------------------------------
for xml_file in ["dashboards/cyber_lab_overview.xml"]:
    try:
        ET.parse(os.path.join(BASE, xml_file))
        check(f"XML well-formed: {xml_file}", True)
    except ET.ParseError as e:
        check(f"XML well-formed: {xml_file}", False, str(e))

# --- 3. Conf files -------------------------------------------------------
for conf in ["conf/inputs.conf", "conf/indexes.conf", "conf/props.conf",
             "conf/transforms.conf", "alerts/savedsearches.conf"]:
    path = os.path.join(BASE, conf)
    text = open(path).read()
    sections = re.findall(r"^\[(.+)\]", text, re.M)
    check(f"conf has sections: {conf}", len(sections) >= 1, f"sections={sections}")

# --- 4. Python-equivalent checks against sample logs ---------------------
# P1 auth log
p1 = open(os.path.join(SAMPLE, "p1_auth.log")).read().splitlines()
failed = [l for l in p1 if "Failed password" in l]
accepted = [l for l in p1 if "Accepted password" in l]
expect("P1 total lines", len(p1), 434)
expect("P1 failed logins", len(failed), 53)
expect("P1 accepted logins", len(accepted), 381)
expect("P1 failed by 203.0.113.45", sum("203.0.113.45" in l for l in failed), 25)
expect("P1 failed at 14:00 hour", sum(l[7:9] == "14" for l in failed), 28)
expect("P1 odd-hour lines (00-04)", sum(int(l[7:9]) < 5 for l in p1), 6)

# P3 SIEM log (attack scenario)
p3 = open(os.path.join(SAMPLE, "p3_siem.log")).read().splitlines()
expect("P3 total lines", len(p3), 180)
expect("P3 failed logins", sum("Failed password" in l for l in p3), 38)
expect("P3 accepted logins", sum("Accepted password" in l for l in p3), 40)

# P2 cloud findings
p2 = [json.loads(l) for l in open(os.path.join(SAMPLE, "p2_cloud.log"))]
expect("P2 total findings", len(p2), 24)
expect("P2 by severity", dict(Counter(e["severity"] for e in p2)),
       {"Critical": 4, "High": 12, "Medium": 5, "Low": 3})
expect("P2 S3_PUBLIC findings", sum(e["check_id"] == "S3_PUBLIC" for e in p2), 2)
expect("P2 DB_PUBLIC findings", sum(e["check_id"] == "DB_PUBLIC" for e in p2), 1)
expect("P2 unencrypted (S3+DB)", sum(e["check_id"] in ("S3_UNENCRYPTED", "DB_UNENCRYPTED") for e in p2), 6)
expect("P2 IAM_NO_MFA findings", sum(e["check_id"] == "IAM_NO_MFA" for e in p2), 2)

# P4 vulnerability findings
p4 = [json.loads(l) for l in open(os.path.join(SAMPLE, "p4_vuln.log"))]
expect("P4 total findings", len(p4), 36)
expect("P4 by severity", dict(Counter(e["severity"] for e in p4)),
       {"Critical": 5, "High": 11, "Medium": 12, "Low": 8})
expect("P4 open Critical+High", sum(e["severity"] in ("Critical", "High") and e["status"] == "Open" for e in p4), 12)
expect("P4 overdue Critical (as of 2026-12-07)",
       sum(e.get("overdue_as_of_2026-12-07") for e in p4), 5)
expect("P4 top CVSS finding", max(p4, key=lambda e: e["cvss"])["finding_id"], "VULN-001")

# P5 network flows
p5 = [json.loads(l) for l in open(os.path.join(SAMPLE, "p5_network.log"))]
expect("P5 total flows", len(p5), 242)
expect("P5 total bytes", sum(e["bytes"] for e in p5), 182775693)
expect("P5 SYN-only flows", sum(e["flags"] == "SYN" for e in p5), 90)
expect("P5 SYN-only from 198.51.100.23", sum(e["flags"] == "SYN" and e["src_ip"] == "198.51.100.23" for e in p5), 60)
expect("P5 distinct ports from 203.0.113.77",
       len(set(e["dst_port"] for e in p5 if e["src_ip"] == "203.0.113.77")), 30)
expect("P5 top talker", max(Counter({e["src_ip"]: 0 for e in p5}).keys(),
       key=lambda ip: sum(e["bytes"] for e in p5 if e["src_ip"] == ip)), "10.0.0.12")
expect("P5 top talker bytes", sum(e["bytes"] for e in p5 if e["src_ip"] == "10.0.0.12"), 180370763)
tunnel = [e for e in p5 if e["dns_query"].endswith(".tunnel.example.com")]
print(f"INFO  P5 DNS tunnelling queries: {len(tunnel)} (src IPs: {sorted(set(e['src_ip'] for e in tunnel))})")
print(f"INFO  P5 flows to TEST-NET dst: {sum(e['dst_ip'].startswith(('203.0.113.', '198.51.100.')) for e in p5)}")
print(f"INFO  Total sample events: {len(p1) + len(p2) + len(p3) + len(p4) + len(p5)}")

print()
if failures:
    print(f"FAILED: {len(failures)} check(s): {failures}")
    sys.exit(1)
print("All validation checks passed. NOTE: this validates file structure and")
print("query logic against the sample data in Python. It does NOT run Splunk,")
print("and no Splunk search, dashboard or alert was executed here.")
