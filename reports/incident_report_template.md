# Incident Report Template

> Fill one of these in for every alert you investigate. The worked
> example below it is real data from the Project 3 attack scenario —
> it was produced by the Python SIEM lab, not by Splunk.

## Template

| Field | Value |
|---|---|
| Incident ID | INC-YYYY-MM-DD-NNN |
| Date / time detected | |
| Source | Splunk alert name / saved search |
| Severity | Critical / High / Medium / Low |
| Rule | e.g. BRUTE_FORCE, PORT_SCAN |
| Source IP(s) | |
| Target user(s) / host(s) | |
| Evidence (counts, windows) | |
| SPL query used | (file in `spl/`) |
| Triage status | New / Investigating / Resolved / False Positive |
| Containment | |
| Eradication | |
| Recovery | |
| Lessons learned | |

## Worked example — Project 3 attack scenario (real data)

This incident is built from `siem-log-analysis-incident-response/
reports/attack_scenario.json`, produced by running the Python SIEM
lab on `data/attack_scenario.log` (180 events, 5 alerts). It was
**not** produced in Splunk; the Splunk version of this report would
use the same numbers, obtained by running Q02, Q04, Q08, Q17 and
Q18 in Splunk after ingesting `sample_logs/p3_siem.log`.

| Field | Value |
|---|---|
| Incident ID | INC-2026-12-07-001 |
| Date / time detected | 2026-12-07 10:00–10:46 (sample timestamps) |
| Source | SIEM lab, attack_scenario.log — 5 alerts |
| Severity | Critical (1), High (3), Medium (1) |
| Rules | BRUTE_FORCE, PORT_SCAN, REPEATED_FAILED_ACROSS_HOSTS, SUSPICIOUS_OUTBOUND, ODD_HOUR_LOGIN |
| Source IPs | 203.0.113.45, 198.51.100.23, 203.0.113.70/.71/.72, 10.0.0.9, 10.0.0.6 |
| Target users / hosts | admin (web01), deploy (3 hosts), bob (web01) |

### Alerts in this incident

1. **BRUTE_FORCE — Critical.** 25 failed logins from 203.0.113.45
   against `admin` on web01, 10:00:00–10:08:48. Evidence: 25 failed
   logins in 10 minutes.
2. **PORT_SCAN — High.** 198.51.100.23 probed 15 distinct ports on
   10.0.0.8, 10:20:00–10:23:44.
3. **REPEATED_FAILED_ACROSS_HOSTS — High.** User `deploy` failed 9
   times on 3 hosts, 10:40:00–10:46:40, from 203.0.113.70/.71/.72.
4. **SUSPICIOUS_OUTBOUND — High.** 10.0.0.9 connected to
   203.0.113.99:4444, 6 events, 10:30:00–10:31:00.
5. **ODD_HOUR_LOGIN — Medium.** `bob` logged in from 10.0.0.6 at
   02:14:00.

### Assessment

The five alerts share a 46-minute window and three of them use
TEST-NET source addresses, so treat them as one coordinated incident
in the demo, not five unrelated alerts. The brute-force IP and the
port-scan IP are different, which is itself a talking point: either
two actors, or one actor with two addresses.

### Playbook (from Project 3)

1. **Contain:** block 203.0.113.45 and 198.51.100.23 at the firewall;
   disable / force a password reset for `admin` and `deploy`.
2. **Investigate:** check web01 auth logs for any successful login
   from those IPs after the failed attempts (none in the sample —
   say so, do not invent one).
3. **Eradicate:** remove any persistence found; in this sample there
   is none to remove, which is itself a finding to state.
4. **Recover:** re-enable accounts after reset, monitor for 24 hours.
5. **Lessons learned:** the per-IP rule caught the brute force but
   the cross-host rule (Q17) was needed for `deploy`; a per-IP-only
   view would have missed it.
