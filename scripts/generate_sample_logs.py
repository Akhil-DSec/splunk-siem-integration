#!/usr/bin/env python3
"""Regenerate sample_logs/ from the five projects' real data.

Copies are verbatim where the source is already a log file (P1, P3);
conversions to one-JSON-event-per-line are done for the structured
sources (P2 reports, P4 findings, P5 traffic CSV). Nothing is invented:
every event in sample_logs/ comes from the source project listed.

Usage: python3 scripts/generate_sample_logs.py
Run from anywhere; paths are resolved relative to the repo root.
"""
import csv
import json
import os
import shutil
from datetime import datetime, timedelta

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WS = os.path.dirname(ROOT)
OUT = os.path.join(ROOT, "sample_logs")
os.makedirs(OUT, exist_ok=True)

# P1: verbatim
shutil.copy(os.path.join(WS, "ai-powered-threat-detection/data/sample_auth.log"),
            os.path.join(OUT, "p1_auth.log"))

# P2: one JSON event per finding, from all three report files
events = []
for env in ["clean_environment", "misconfigured_environment", "mixed_environment"]:
    with open(os.path.join(WS, "cloud-security-misconfiguration-scanner/reports", env + ".json")) as fh:
        data = json.load(fh)
    for f in data["findings"]:
        events.append({"timestamp": "2026-12-07T12:00:00", "sourcetype": "cyber:cloud",
                       "environment": env, "check_id": f["check_id"], "severity": f["severity"],
                       "resource_name": f["resource_name"], "resource_type": f["resource_type"],
                       "framework": f["framework"], "title": f["title"]})
with open(os.path.join(OUT, "p2_cloud.log"), "w") as fh:
    for e in events:
        fh.write(json.dumps(e) + "\n")

# P3: verbatim attack scenario
shutil.copy(os.path.join(WS, "siem-log-analysis-incident-response/data/attack_scenario.log"),
            os.path.join(OUT, "p3_siem.log"))

# P4: one JSON event per finding, severity from CVSS, due date from SLA
def sev(cvss):
    return "Critical" if cvss >= 9 else "High" if cvss >= 7 else "Medium" if cvss >= 4 else "Low"
sla = {"Critical": 7, "High": 14, "Medium": 30, "Low": 90}
with open(os.path.join(WS, "vulnerability-assessment-remediation-tracker/data/findings.json")) as fh:
    findings = json.load(fh)
with open(os.path.join(OUT, "p4_vuln.log"), "w") as fh:
    for x in findings:
        s = sev(x["cvss"])
        due = (datetime.fromisoformat(x["discovered"]) + timedelta(days=sla[s])).date().isoformat()
        fh.write(json.dumps({"timestamp": x["discovered"] + "T09:00:00", "sourcetype": "cyber:vuln",
                             "finding_id": x["finding_id"], "cve_id": x["cve_id"], "title": x["title"],
                             "category": x["category"], "asset": x["asset"], "cvss": x["cvss"],
                             "severity": s, "status": x["status"], "discovered": x["discovered"],
                             "due_date": due,
                             "overdue_as_of_2026-12-07": (s == "Critical" and x["status"] in ("Open", "In Progress") and due < "2026-12-07")}) + "\n")

# P5: traffic CSV -> one JSON event per flow
with open(os.path.join(WS, "network-intrusion-detection-lab/data/traffic.csv")) as fin, \
     open(os.path.join(OUT, "p5_network.log"), "w") as fout:
    for r in csv.DictReader(fin):
        fout.write(json.dumps({"timestamp": r["timestamp"], "sourcetype": "cyber:network",
                               "src_ip": r["src_ip"], "dst_ip": r["dst_ip"],
                               "src_port": int(r["src_port"]), "dst_port": int(r["dst_port"]),
                               "protocol": r["protocol"], "bytes": int(r["bytes"]),
                               "packets": int(r["packets"]), "duration_s": float(r["duration_s"]),
                               "flags": r["flags"], "dns_query": r["dns_query"]}) + "\n")

for name in sorted(os.listdir(OUT)):
    print(name, sum(1 for _ in open(os.path.join(OUT, name))), "lines")
