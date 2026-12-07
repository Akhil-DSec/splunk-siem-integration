# Splunk SIEM Integration — All Five Cybersecurity Projects

> **Honest status, read this first.**
> Splunk was **NOT installed or run** in this workspace. No Splunk search
> was executed, no dashboard was rendered in Splunk, and no alert ever
> fired. There are **no Splunk screenshots** in this folder — the
> `screenshots/` folder contains only a README saying so.
>
> What this folder *does* contain, all verified without Splunk:
> - Index / sourcetype / field-extraction configs for the five projects.
> - 18 SPL queries, each with an explanation and an **EXPECTED** output
>   that was computed by running equivalent Python logic against the
>   real sample logs (`scripts/validate_spl.py` — all checks pass).
> - A Simple XML dashboard, 5 saved-search alerts, sample synthetic logs
>   taken from the five projects' real data, and setup docs.
> - `WHAT_REMAINS_TO_TEST.md` — exactly what to run in a real Splunk
>   trial to verify every query, panel, and alert.

## Scope

| Project | Sourcetype | Sample file | Events |
|---|---|---|---|
| 1 AI-Powered Threat Detection | `cyber:auth` | `sample_logs/p1_auth.log` | 434 |
| 2 Cloud Security Misconfiguration Scanner | `cyber:cloud` | `sample_logs/p2_cloud.log` | 24 |
| 3 SIEM Log Analysis & Incident Response Lab | `cyber:siem` | `sample_logs/p3_siem.log` | 180 |
| 4 Vulnerability Assessment & Remediation Tracker | `cyber:vuln` | `sample_logs/p4_vuln.log` | 36 |
| 5 Network Intrusion Detection Lab | `cyber:network` | `sample_logs/p5_network.log` | 242 |
| **Total** | | | **916** |

All data is synthetic. IPs in `203.0.113.0/24` and `198.51.100.0/24`
are documentation-range TEST-NET addresses used in the projects as
stand-ins for attacker IPs. No real logs, credentials, or systems.

## Layout

```
splunk-siem-integration/
  README.md                  this file
  INSTALLATION.md            install Splunk trial, create the app, ingest logs
  WHAT_REMAINS_TO_TEST.md    everything not yet tested in real Splunk
  TEST_RESULTS.md            real output of scripts/validate_spl.py
  conf/                      inputs.conf, indexes.conf, props.conf, transforms.conf
  sample_logs/               one file per project (916 events total)
  spl/                       18 .spl query files + queries.md (explanations)
  dashboards/                cyber_lab_overview.xml (Simple XML)
  alerts/                    savedsearches.conf (5 alerts)
  reports/                   incident report template + worked example
  screenshots/               README only — no Splunk screenshots exist yet
  scripts/                   generate_sample_logs.py, validate_spl.py
```

## Index and sourcetype design

One index, **`sec_lab`**, for the whole lab. Reason: the trial licence
allows 500 MB/day and all five sample files together are under 1 MB,
so separate indexes buy nothing and make cross-project correlation
harder. The five projects are separated by **sourcetype** instead, and
every query can search across all of them with `index=sec_lab`.

Common normalised field set (see `conf/transforms.conf`):
`src_ip`, `dest_ip`, `user`, `severity`, `rule`, `action`, `asset`,
`cvss`. JSON sourcetypes already carry these field names; the plain-text
auth/SIEM logs are normalised with regex extractions.

## Licensing

Splunk Enterprise starts as a **60-day trial, 500 MB/day, no credit
card**. After 60 days it converts to **Splunk Free** (500 MB/day,
indefinitely) — and **Splunk Free does NOT support alerting**, user
accounts, or distributed search. So:
- Run the install and the alert demo **inside the 60-day trial**, or
- request a free Splunk Developer licence (10 GB/day, 6 months,
  renewable, for building/testing apps).

Download needs a free Splunk account at splunk.com — I do not have
yours, and no account was created here. See `INSTALLATION.md`.

## How to demo this in an interview

1. Install Splunk Enterprise trial on your own machine (see
   `INSTALLATION.md`, steps 1–6).
2. Create the `cyber_lab` app and copy `conf/` into
   `$SPLUNK_HOME/etc/apps/cyber_lab/local/`, restart Splunk.
3. Upload the five files in `sample_logs/` (Settings > Add Data >
   Upload), one per sourcetype, into index `sec_lab`.
4. Run the queries in `spl/queries.md` one by one in the Search app,
   starting with Q02 (brute force — the most visual result).
5. Open the dashboard in `dashboards/cyber_lab_overview.xml` and
   walk through the panels. Take real screenshots then — do not use
   any screenshot you did not take yourself.
6. Show `reports/incident_report_template.md` and the worked example
   for the Project 3 attack scenario, and explain the 5 alerts in
   `alerts/savedsearches.conf` and why they need the trial licence.

## What was validated here (without Splunk)

`python3 scripts/validate_spl.py` — all checks pass:
- 18 `.spl` files, all non-empty, all searching `index=sec_lab`.
- Dashboard XML is well-formed (parsed with Python's XML parser).
- All 5 conf files have sections.
- Python-equivalent logic against the sample logs reproduces every
  expected count in `spl/queries.md` (e.g. 53 failed logins in P1,
  25 from 203.0.113.45; 24 cloud findings; 36 vuln findings with
  5 overdue Criticals; 242 network flows, top talker 10.0.0.12 with
  180,370,763 bytes).

That validates the **logic** against the real data. It does **not**
prove Splunk accepts the SPL syntax, renders the dashboard, or fires
the alerts — that is exactly what `WHAT_REMAINS_TO_TEST.md` lists.
