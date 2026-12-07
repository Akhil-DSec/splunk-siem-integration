# Installation and Setup — Splunk Enterprise Trial

> **Status: NOT TESTED.** Splunk was not installed in this workspace.
> Every step below is marked **TESTED HERE** (done in this workspace
> without Splunk) or **NOT TESTED** (needs a real Splunk install).
> Do not claim a step worked until you have done it yourself.

## 0. What you need

- A machine with at least 4 GB RAM free, 20 GB disk, 64-bit Linux or
  Windows. Splunk Enterprise runs on 64-bit Linux and Windows Server.
- A free Splunk account (splunk.com) — the download page asks you to
  sign in. No credit card is needed for the trial.
- The five sample log files in `sample_logs/` (already in this folder).

## 1. Download Splunk Enterprise — NOT TESTED

1. Go to https://www.splunk.com/en_us/download/splunk-enterprise.html
2. Sign in with your Splunk account (create one free if needed).
3. Download the installer for your OS (Linux `.tgz`/`.rpm`/`.deb`, or
   Windows `.msi`). Current release at time of writing: Splunk
   Enterprise 10.6.
4. Note the version you downloaded — write it in
   `WHAT_REMAINS_TO_TEST.md` when you test it.

## 2. Install — NOT TESTED

**Linux (tgz):**
```bash
tar xvzf splunk-*.tgz -C /opt
cd /opt/splunk/bin
./splunk start --accept-license
```
Splunk asks you to create an admin username and password on first
start. Write them down somewhere safe — do not put them in this repo.

**Windows:** run the `.msi`, accept the licence, set the admin
password when prompted, and let it start Splunk as a service.

On first install Splunk generates an **Enterprise Trial licence**
automatically: 60 days, 500 MB/day, all features. Check it at
Settings > Licensing. The trial clock starts at install, so do not
install it weeks before your demo — install it close to when you
need it.

## 3. First login — NOT TESTED

Open http://localhost:8000 in a browser and sign in as `admin` with
the password you set. You should see Splunk Web / Splunk Home.

## 4. Create the `cyber_lab` app — NOT TESTED

Option A (Splunk Web): Apps > Manage Apps > Create app, name
`cyber_lab`, then upload the files below through the app's UI.

Option B (files, Linux):
```bash
mkdir -p /opt/splunk/etc/apps/cyber_lab/local
cp conf/*.conf /opt/splunk/etc/apps/cyber_lab/local/
cp alerts/savedsearches.conf /opt/splunk/etc/apps/cyber_lab/local/
cp dashboards/cyber_lab_overview.xml /opt/splunk/etc/apps/cyber_lab/local/data/ui/views/
```
Then restart Splunk:
```bash
/opt/splunk/bin/splunk restart
```

## 5. Ingest the sample logs — NOT TESTED

Recommended route — one-shot upload in Splunk Web:
1. Settings > Add Data > Upload.
2. Choose one file from `sample_logs/`, e.g. `p1_auth.log`.
3. Set Sourcetype to the matching one from the table in README.md
   (`cyber:auth` for p1, `cyber:cloud` for p2, `cyber:siem` for p3,
   `cyber:vuln` for p4, `cyber:network` for p5).
4. Set Index to `sec_lab`, Host to `lab` (any value).
5. Review the events, then Submit. Repeat for the other four files.

Alternative route — monitor stanzas in `conf/inputs.conf`: copy the
five sample files to `/opt/splunk_lab_logs/` and let Splunk monitor
that directory. Slower to set up; use it only if the upload route
fails.

Verify ingestion with:
```
index=sec_lab | stats count by sourcetype
```
**EXPECTED (not observed):** 434 `cyber:auth`, 24 `cyber:cloud`,
180 `cyber:siem`, 36 `cyber:vuln`, 242 `cyber:network` — 916 total.
If the counts differ, check `props.conf` timestamp parsing first
(the auth logs have no year in their timestamps).

## 6. Run the queries — NOT TESTED

In the Search & Reporting app, run the queries from `spl/queries.md`
one at a time, in order. Each query lists its expected output. If a
query errors, note the exact error in `WHAT_REMAINS_TO_TEST.md` and
fix the SPL there — do not silently change the expected output to
match a wrong result.

## 7. Open the dashboard — NOT TESTED

Dashboards > Cyber Lab — Security Overview. Check every panel renders.
Take real screenshots and save them in `screenshots/` with the panel
name and the date. Do not reuse anyone else's screenshots.

## 8. Test the alerts — NOT TESTED

Settings > Searches, reports, and alerts — confirm the 5 saved
searches are listed and scheduled. Alerts need the Enterprise trial;
on Splunk Free they will not fire. To trigger one in the demo,
re-upload `p1_auth.log` (or wait for the 15-minute schedule) and
check Activity > Triggered Alerts.

## After the trial

After 60 days Splunk converts to Free: searches and dashboards keep
working, **alerting stops**. If your demo is after the trial, either
reinstall for a fresh trial (and re-ingest the logs), or request a
free Developer licence (10 GB/day, 6 months, renewable).
