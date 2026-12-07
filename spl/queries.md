# SPL Queries — 18 queries covering all five projects

> **How to read this file.** Each query has a `.spl` file in this
> folder with the same name. **EXPECTED** output is the result of
> running equivalent Python logic against `sample_logs/` (see
> `scripts/validate_spl.py`, all checks pass). It is **NOT OBSERVED**
> in Splunk — no Splunk search was run here. When you run a query in
> Splunk, compare its real output with the EXPECTED output below; if
> they differ, the difference is a finding, not a typo to hide.
>
> Time range for every query: **All time** (or the last 24 hours if
> Splunk's default time picker hides the Dec 2026 sample timestamps).
> The sample logs are dated 2026-12-06 / 2026-12-07 — if you run a
> query with "Last 24 hours" on a later date you will get zero results.
> That is a time-picker mistake, not a broken query.

## Q01 — Failed logins by user and IP
File: `q01_failed_logins_by_user_ip.spl`
Sourcetype: `cyber:auth` (Project 1)
Explanation: Counts every `Failed password` line, grouped by user and
source IP, most failures first. This is the first thing a SOC analyst
asks after an alert: who was targeted, and from where?
EXPECTED: 53 failed logins total. Top rows: `admin / 203.0.113.45` —
25; `alice / 192.168.1.11` — 12; `alice / 192.168.1.12` — 6;
`bob / 10.0.0.5` — 5; `alice / 198.51.100.23` — 4; `alice /
192.168.1.10` — 1.
Test: run it, check the total is 53 and the top row is 25.

## Q02 — Brute-force detection (≥5 failures in 10 minutes)
File: `q02_brute_force_detection.spl`
Sourcetypes: `cyber:auth`, `cyber:siem` (Projects 1 and 3)
Explanation: Buckets failed logins into 10-minute windows per source
IP and keeps windows with 5+ failures; 10+ is Critical, 5–9 is High.
This mirrors the rule in both projects' Python detectors.
EXPECTED: 1 window in the P1 sample — `203.0.113.45`, 25 failures,
Critical. The same IP also appears in the P3 attack log with 25
failures, so searching both sourcetypes returns 2 rows (one per
sourcetype, same IP).
Test: run it, confirm 203.0.113.45 is the only IP and its count is 25.

## Q03 — Suspicious IP activity (all projects)
File: `q03_suspicious_ip_activity.spl`
Sourcetypes: all
Explanation: Any event touching a TEST-NET address
(`203.0.113.*` / `198.51.100.*`) — the stand-ins for attacker IPs in
the synthetic data. This is the cross-project correlation query: one
IP showing up in auth, SIEM, and network data is much more suspicious
than one showing up in one place.
EXPECTED: the busiest TEST-NET IPs are `203.0.113.45` (failed logins,
P1 and P3), `198.51.100.23` (odd-hour logins and SYN flood, P1/P3/P5),
and `203.0.113.77` (port scan, P5). `198.51.100.23` is the only IP
that appears in three projects.
Test: run it, confirm 198.51.100.23 appears with sources from at
least two sourcetypes.

## Q04 — Port scan detection
File: `q04_port_scan_detection.spl`
Sourcetype: `cyber:network` (Project 5)
Explanation: Counts distinct destination ports per source IP over
SYN-only flows; 8+ distinct ports is a scan. 30+ is High.
EXPECTED: 1 source — `203.0.113.77`, 30 distinct ports, High.
Test: run it, confirm the count is 30 and no normal host (10.0.0.x)
appears.

## Q05 — SYN flood detection
File: `q05_syn_flood_detection.spl`
Sourcetype: `cyber:network` (Project 5)
Explanation: Counts SYN-only flows per source per minute; 10+ in a
minute flags, 50+ is Critical. Completed handshakes (SYN,ACK) do not
count.
EXPECTED: 90 SYN-only flows total — 60 from `198.51.100.23`
(Critical) and 30 from `203.0.113.77`. In the per-minute bucketing
both sources exceed the threshold.
Test: run it, confirm 198.51.100.23 is the top row with 60 flows.

## Q06 — DNS tunnelling
File: `q06_dns_tunnelling.spl`
Sourcetype: `cyber:network` (Project 5)
Explanation: Looks for DNS queries to the long, high-entropy
subdomains under `tunnel.example.com` — the tunnelling stand-in in
the synthetic data — and groups by source.
EXPECTED: 25 queries, all from `10.0.0.15`, average query length
well above a normal `www.example.com` query.
Test: run it, confirm 25 queries and a single source IP.

## Q07 — Data exfiltration (large outbound transfers)
File: `q07_data_exfiltration.spl`
Sourcetype: `cyber:network` (Project 5)
Explanation: Sums bytes per source IP and keeps sources over 20 MB
in the sample window; 100 MB+ is Critical.
EXPECTED: 1 source over the threshold — `10.0.0.12`,
180,370,763 bytes (about 172 MB), Critical. The next host is
`10.0.0.16` with 438,340 bytes — far below the threshold.
Test: run it, confirm only 10.0.0.12 appears.

## Q08 — Known-bad IP / port connections
File: `q08_known_bad_ip_port.spl`
Sourcetypes: `cyber:network`, `cyber:siem` (Projects 5 and 3)
Explanation: Connections to TEST-NET destinations or to ports
4444 / 6667 / 1337 / 31337, which the projects treat as known-bad.
EXPECTED: in P5, 4 flows to TEST-NET destinations and 2 flows to
ports 4444/6667/1337/31337; in P3, `10.0.0.9 -> 203.0.113.99:4444`
(6 events) and `10.0.0.11 -> 198.51.100.77:6667` (2 events, mixed
day — not in the ingested attack file, so it will NOT appear in this
sample; the attack file's 4444 connection will).
Test: run it, confirm the 203.0.113.99:4444 row is present.

## Q09 — Cloud misconfigurations by severity
File: `q09_cloud_misconfig_by_severity.spl`
Sourcetype: `cyber:cloud` (Project 2)
Explanation: Counts findings by severity and check, across all three
sample environments (clean, misconfigured, mixed).
EXPECTED: 24 findings total — Critical 4, High 12, Medium 5, Low 3.
Test: run it, check the total is 24 and Critical is 4.

## Q10 — Public and unencrypted cloud resources
File: `q10_cloud_public_unencrypted.spl`
Sourcetype: `cyber:cloud` (Project 2)
Explanation: The highest-risk cloud checks only: public buckets /
databases and unencrypted storage / databases.
EXPECTED: `S3_PUBLIC` 2, `DB_PUBLIC` 1, `S3_UNENCRYPTED` 3,
`DB_UNENCRYPTED` 3 — 9 findings in total.
Test: run it, confirm the public bucket `public-website` and the
public database `prod-db` are both listed.

## Q11 — Vulnerability prioritisation
File: `q11_vuln_prioritisation.spl`
Sourcetype: `cyber:vuln` (Project 4)
Explanation: Open findings sorted by CVSS, highest first — the
remediation worklist, in the order a team would actually work it.
EXPECTED: top row `VULN-001`, Log4Shell, CVE-2021-44228, CVSS 10.0,
`web-app-01`. 12 Open findings are Critical or High (see Q12 note:
the full Critical+High set is 16, of which 12 are Open).
Test: run it, confirm VULN-001 is first and CVSS is descending.

## Q12 — Overdue Critical vulnerabilities
File: `q12_overdue_critical_vulns.spl`
Sourcetype: `cyber:vuln` (Project 4)
Explanation: Critical findings still Open or In Progress whose SLA
due date (discovered + 7 days) is before 2026-12-07, the lab
reference date.
EXPECTED: 5 overdue — VULN-001 to VULN-005, discovered 2026-11-20
to 2026-11-24, due 2026-11-27 to 2026-12-01.
Test: run it, confirm 5 rows. Note: the date `2026-12-07` is
hard-coded because the sample data is fixed; in a live demo replace
it with `now()`-relative logic and say so out loud.

## Q13 — Privilege and access events
File: `q13_privilege_access_events.spl`
Sourcetypes: `cyber:auth`, `cyber:siem` (Projects 1 and 3)
Explanation: Successful (`Accepted password`) logins, grouped by
user and source, with an odd-hour flag (00:00–04:59). Access review
starts here: who logged in, from where, and at what hour?
EXPECTED: P1 has 381 accepted logins; P3 attack file has 40. The
odd-hour logins are `bob` from `10.0.0.6` at 02:14 (P3) and the
`198.51.100.23` logins at 03:05–03:19 (P1).
Test: run it, confirm the odd-hour rows are the only ones flagged.

## Q14 — Top talkers by bytes
File: `q14_top_talkers_by_bytes.spl`
Sourcetype: `cyber:network` (Project 5)
Explanation: Top 10 sources by total bytes, with flow counts and
distinct destinations. A top talker that is also in Q07 is the
exfiltration story.
EXPECTED: top row `10.0.0.12` — 180,370,763 bytes, 14 flows;
second `10.0.0.16` — 438,340 bytes.
Test: run it, confirm the gap between rank 1 and rank 2 is roughly
400× — that gap is the point of the query.

## Q15 — Alert trend by severity over time
File: `q15_alert_trend_by_severity.spl`
Sourcetypes: all
Explanation: Hourly count of events carrying a `severity` field,
split by severity. This is the dashboard's trend panel; it only
works if severity is populated, which it is for the JSON
sourcetypes (`cyber:cloud`, `cyber:vuln`) and for network alerts.
EXPECTED: the shape is dominated by the cloud findings (24) and
vuln findings (36) — both are point-in-time scans, so they cluster
at their ingest time rather than spreading across hours. Say that
in the demo: the trend is flat because the sample data is a
snapshot, not a week of live logs.
Test: run it, confirm the total equals the count of severity-tagged
events (60 from cloud + vuln alone).

## Q16 — Failed logins by hour
File: `q16_failed_logins_by_hour.spl`
Sourcetype: `cyber:auth` (Project 1)
Explanation: Hourly timechart of failed logins — the spike is the
brute-force attack.
EXPECTED: peak at 14:00 with 28 failed logins; a small bar at
03:00 with 4. Total 53.
Test: run it, confirm the 14:00 bar is the tallest by a wide margin.

## Q17 — Repeated failed logins across hosts
File: `q17_repeated_failures_across_hosts.spl`
Sourcetype: `cyber:siem` (Project 3)
Explanation: One user failing on 3+ distinct source IPs/hosts in
10 minutes — credential stuffing or password spraying across hosts,
which a per-IP rule (Q02) would miss.
EXPECTED: 1 row — user `deploy`, 9 failures, 3 sources
(203.0.113.70, .71, .72), in the P3 attack file.
Test: run it, confirm the row is `deploy` with 3 distinct sources.

## Q18 — Odd-hour logins
File: `q18_odd_hour_logins.spl`
Sourcetype: `cyber:auth`, `cyber:siem` (Projects 1 and 3)
Explanation: Successful logins between 00:00 and 04:59. Night
logins are not proof of an attack — but a night login from an IP
never seen before is worth a look.
EXPECTED: P1 has 6 odd-hour log lines (all from 198.51.100.23,
03:05–03:19, a mix of accepted and failed); the accepted odd-hour
logins are `alice` from 198.51.100.23 and `bob` from 10.0.0.6 at
02:14 (P3).
Test: run it, confirm both users appear.
