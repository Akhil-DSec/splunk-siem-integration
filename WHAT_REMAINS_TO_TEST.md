# What Remains To Test (in a real Splunk install)

> Everything in this file is **untested**. Nothing here was run in
> Splunk. Tick each item off only after you have actually done it in
> a real Splunk Enterprise trial, and record the Splunk version and
> date next to it.

## 1. Install and licence

- [ ] Download Splunk Enterprise from splunk.com (version: ______).
- [ ] Install it on Linux / Windows (delete as applicable).
- [ ] Confirm the Enterprise Trial licence: 60 days, 500 MB/day
      (Settings > Licensing). Trial start date: ______.
- [ ] Sign in to Splunk Web at http://localhost:8000.

## 2. App and configs

- [ ] Create the `cyber_lab` app and copy `conf/*.conf` and
      `alerts/savedsearches.conf` into its `local/` directory.
- [ ] Restart Splunk; confirm no config errors in
      `$SPLUNK_HOME/var/log/splunk/splunkd.log`.
- [ ] Confirm the `sec_lab` index exists (Settings > Indexes).

## 3. Ingestion

- [ ] Upload each of the five `sample_logs/` files, one per
      sourcetype, into index `sec_lab`.
- [ ] Run `index=sec_lab | stats count by sourcetype` and confirm:
      434 `cyber:auth`, 24 `cyber:cloud`, 180 `cyber:siem`,
      36 `cyber:vuln`, 242 `cyber:network` — 916 total.
- [ ] If the counts differ, check timestamp parsing first
      (`props.conf` — the auth logs carry no year).

## 4. Queries (one checkbox per query — run each in the Search app)

- [ ] Q01 failed logins by user/IP — expect 53 total, top 25.
- [ ] Q02 brute force — expect 203.0.113.45, 25 failures.
- [ ] Q03 suspicious IPs — expect 198.51.100.23 in ≥2 sourcetypes.
- [ ] Q04 port scan — expect 203.0.113.77, 30 ports.
- [ ] Q05 SYN flood — expect 198.51.100.23, 60 SYN-only flows.
- [ ] Q06 DNS tunnelling — expect 25 queries, 10.0.0.15.
- [ ] Q07 exfiltration — expect 10.0.0.12, ~180 MB.
- [ ] Q08 known-bad IP/port — expect 203.0.113.99:4444.
- [ ] Q09 cloud by severity — expect 24, Critical 4.
- [ ] Q10 public/unencrypted — expect 9 findings.
- [ ] Q11 vuln prioritisation — expect VULN-001 first, CVSS 10.0.
- [ ] Q12 overdue Criticals — expect 5 (VULN-001–005).
- [ ] Q13 privilege/access — expect odd-hour rows for bob / 198.51.100.23.
- [ ] Q14 top talkers — expect 10.0.0.12 first, ~180 MB.
- [ ] Q15 alert trend — confirm the shape and note it is a snapshot,
      not a live trend (see queries.md Q15).
- [ ] Q16 failed logins by hour — expect peak 14:00, 28.
- [ ] Q17 repeated failures across hosts — expect `deploy`, 3 sources.
- [ ] Q18 odd-hour logins — expect bob and alice / 198.51.100.23.
- [ ] For every query that fails or differs: record the exact error
      or output here, do not edit the expected output to match.

## 5. Dashboard

- [ ] Open Dashboards > Cyber Lab — Security Overview.
- [ ] Confirm every panel renders (9 panels: 3 singles, 3 charts,
      3 tables).
- [ ] Save `screenshots/dashboard-overview.png` with version/date.

## 6. Alerts

- [ ] Confirm all 5 saved searches are listed (Settings > Searches,
      reports, and alerts) and scheduled.
- [ ] Trigger at least one (re-upload `p1_auth.log` or wait for the
      15-minute schedule) and screenshot Activity > Triggered Alerts.
- [ ] Note: alerts will NOT fire on Splunk Free. If the trial has
      expired, reinstall or use a Developer licence — do not claim an
      alert fired on Free.

## 7. Incident report

- [ ] Fill in `reports/incident_report_template.md` from the Splunk
      results for the Project 3 attack scenario and compare it with
      the worked example there.
