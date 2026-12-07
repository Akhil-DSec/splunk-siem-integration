# Test Results

> **What was tested, and what was not.** The validation script below
> checks file structure and runs equivalent Python logic against the
> sample logs. It does **NOT** run Splunk. No Splunk search, dashboard,
> or alert was executed, and no Splunk screenshot exists. The real
> Splunk testing is listed in `WHAT_REMAINS_TO_TEST.md`.

## Environment

- Python 3.12.3, no extra dependencies (stdlib only)
- Command: `python3 scripts/validate_spl.py`
- Date run: 7 December 2026

## Validation output (verbatim)

```
PASS  spl files >= 15  count=18
PASS  spl non-empty: q01_failed_logins_by_user_ip.spl  chars=184
PASS  spl mentions sec_lab: q01_failed_logins_by_user_ip.spl  
PASS  spl non-empty: q02_brute_force_detection.spl  chars=324
PASS  spl mentions sec_lab: q02_brute_force_detection.spl  
PASS  spl non-empty: q03_suspicious_ip_activity.spl  chars=217
PASS  spl mentions sec_lab: q03_suspicious_ip_activity.spl  
PASS  spl non-empty: q04_port_scan_detection.spl  chars=224
PASS  spl mentions sec_lab: q04_port_scan_detection.spl  
PASS  spl non-empty: q05_syn_flood_detection.spl  chars=268
PASS  spl mentions sec_lab: q05_syn_flood_detection.spl  
PASS  spl non-empty: q06_dns_tunnelling.spl  chars=230
PASS  spl mentions sec_lab: q06_dns_tunnelling.spl  
PASS  spl non-empty: q07_data_exfiltration.spl  chars=262
PASS  spl mentions sec_lab: q07_data_exfiltration.spl  
PASS  spl non-empty: q08_known_bad_ip_port.spl  chars=242
PASS  spl mentions sec_lab: q08_known_bad_ip_port.spl  
PASS  spl non-empty: q09_cloud_misconfig_by_severity.spl  chars=102
PASS  spl mentions sec_lab: q09_cloud_misconfig_by_severity.spl  
PASS  spl non-empty: q10_cloud_public_unencrypted.spl  chars=222
PASS  spl mentions sec_lab: q10_cloud_public_unencrypted.spl  
PASS  spl non-empty: q11_vuln_prioritisation.spl  chars=142
PASS  spl mentions sec_lab: q11_vuln_prioritisation.spl  
PASS  spl non-empty: q12_overdue_critical_vulns.spl  chars=258
PASS  spl mentions sec_lab: q12_overdue_critical_vulns.spl  
PASS  spl non-empty: q13_privilege_access_events.spl  chars=285
PASS  spl mentions sec_lab: q13_privilege_access_events.spl  
PASS  spl non-empty: q14_top_talkers_by_bytes.spl  chars=157
PASS  spl mentions sec_lab: q14_top_talkers_by_bytes.spl  
PASS  spl non-empty: q15_alert_trend_by_severity.spl  chars=62
PASS  spl mentions sec_lab: q15_alert_trend_by_severity.spl  
PASS  spl non-empty: q16_failed_logins_by_hour.spl  chars=96
PASS  spl mentions sec_lab: q16_failed_logins_by_hour.spl  
PASS  spl non-empty: q17_repeated_failures_across_hosts.spl  chars=259
PASS  spl mentions sec_lab: q17_repeated_failures_across_hosts.spl  
PASS  spl non-empty: q18_odd_hour_logins.spl  chars=294
PASS  spl mentions sec_lab: q18_odd_hour_logins.spl  
PASS  XML well-formed: dashboards/cyber_lab_overview.xml  
PASS  conf has sections: conf/inputs.conf  sections=['monitor:///opt/splunk_lab_logs/p1_auth.log', 'monitor:///opt/splunk_lab_logs/p2_cloud.log', 'monitor:///opt/splunk_lab_logs/p3_siem.log', 'monitor:///opt/splunk_lab_logs/p4_vuln.log', 'monitor:///opt/splunk_lab_logs/p5_network.log']
PASS  conf has sections: conf/indexes.conf  sections=['sec_lab']
PASS  conf has sections: conf/props.conf  sections=['cyber:auth', 'cyber:siem', 'cyber:cloud', 'cyber:vuln', 'cyber:network']
PASS  conf has sections: conf/transforms.conf  sections=['auth_fields', 'auth_action', 'firewall_fields']
PASS  conf has sections: alerts/savedsearches.conf  sections=['Brute force login attempts', 'Suspicious IP activity', 'Port scan detected', 'Critical vulnerability overdue', 'Data exfiltration suspected']
PASS  P1 total lines  got=434 want=434
PASS  P1 failed logins  got=53 want=53
PASS  P1 accepted logins  got=381 want=381
PASS  P1 failed by 203.0.113.45  got=25 want=25
PASS  P1 failed at 14:00 hour  got=28 want=28
PASS  P1 odd-hour lines (00-04)  got=6 want=6
PASS  P3 total lines  got=180 want=180
PASS  P3 failed logins  got=38 want=38
PASS  P3 accepted logins  got=40 want=40
PASS  P2 total findings  got=24 want=24
PASS  P2 by severity  got={'Low': 3, 'Critical': 4, 'High': 12, 'Medium': 5} want={'Critical': 4, 'High': 12, 'Medium': 5, 'Low': 3}
PASS  P2 S3_PUBLIC findings  got=2 want=2
PASS  P2 DB_PUBLIC findings  got=1 want=1
PASS  P2 unencrypted (S3+DB)  got=6 want=6
PASS  P2 IAM_NO_MFA findings  got=2 want=2
PASS  P4 total findings  got=36 want=36
PASS  P4 by severity  got={'Critical': 5, 'High': 11, 'Medium': 12, 'Low': 8} want={'Critical': 5, 'High': 11, 'Medium': 12, 'Low': 8}
PASS  P4 open Critical+High  got=12 want=12
PASS  P4 overdue Critical (as of 2026-12-07)  got=5 want=5
PASS  P4 top CVSS finding  got=VULN-001 want=VULN-001
PASS  P5 total flows  got=242 want=242
PASS  P5 total bytes  got=182775693 want=182775693
PASS  P5 SYN-only flows  got=90 want=90
PASS  P5 SYN-only from 198.51.100.23  got=60 want=60
PASS  P5 distinct ports from 203.0.113.77  got=30 want=30
PASS  P5 top talker  got=10.0.0.12 want=10.0.0.12
PASS  P5 top talker bytes  got=180370763 want=180370763
INFO  P5 DNS tunnelling queries: 25 (src IPs: ['10.0.0.15'])
INFO  P5 flows to TEST-NET dst: 4
INFO  Total sample events: 916

All validation checks passed. NOTE: this validates file structure and
query logic against the sample data in Python. It does NOT run Splunk,
and no Splunk search, dashboard or alert was executed here.
```

## Summary of what the script proved

- 18 `.spl` files, all non-empty, all searching `index=sec_lab`.
- Dashboard XML (`dashboards/cyber_lab_overview.xml`) is well-formed.
- All 5 conf files parse and have sections.
- Python-equivalent logic against the 916 sample events reproduces
  every expected count in `spl/queries.md`, including: 53 failed
  logins in P1 (25 from 203.0.113.45), 24 cloud findings (Critical 4),
  36 vulnerability findings (5 overdue Criticals), 242 network flows
  (top talker 10.0.0.12, 180,370,763 bytes), 90 SYN-only flows.

## What this does NOT prove

- That Splunk accepts the SPL syntax in each `.spl` file.
- That the dashboard renders in Splunk Web.
- That any alert fires.
- That the `props.conf` timestamp parsing is correct for the auth
  logs (they carry no year).

All four are listed as untested in `WHAT_REMAINS_TO_TEST.md`.
