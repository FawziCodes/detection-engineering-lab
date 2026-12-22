# Dashboards

Two versions of the same page: a Microsoft Sentinel workbook and a Splunk app. Both are generated from the rules by
[`scripts/build_dashboards.py`](../scripts/build_dashboards.py), so a new rule appears in both after `make dashboards`.

| Panel | Sentinel reads | Splunk reads |
|---|---|---|
| Alerts over time by severity | `SecurityAlert` | index `detections` |
| Top 10 triggered rules | `SecurityAlert` | index `detections` |
| Alerts by ATT&CK tactic | `SecurityAlert` | index `detections` |
| Top accounts, hosts and source IPs | `SecurityAlert` entities | index `detections` |
| AWS remediation events | `AWSCloudTrail` | sourcetype `aws:cloudtrail` |
| Extra | open incidents (`SecurityIncident`), log source health | latest alerts |

Both have a time range and a rule filter.

## Microsoft Sentinel

**1. Create the analytics rules.** The workbook counts alerts, so the rules have to run first. For each file in
[`rules/sentinel`](../rules/sentinel), create a scheduled query rule:

- **Name:** the title in the first line of the file. The workbook finds alerts by this name.
- **Severity and tactics:** from the write-up in [`docs/detections`](../docs/detections).
- **Query:** the whole file.
- **Run every:** 1 hour. **Look up data from the last:** the `lookback` value in the query, `1h` or `1d`. A rule with `1d`
  repeats an alert every hour, so turn on alert grouping for it.
- **Entity mapping:** the `// entities:` line in the header.

**2. Import the workbook.**

1. In Sentinel, open **Workbooks** and select **Add workbook**.
2. Select **Edit**, then the **Advanced Editor** button (`</>`).
3. Choose **Gallery Template**, replace everything with the content of
   [`detection-overview.workbook.json`](sentinel/detection-overview.workbook.json), and select **Apply**.
4. Select **Done Editing**, then **Save**.

If a panel is empty, look at **Log sources behind the rules** at the bottom. A rule without data stays silent.

## Splunk

The app in [`splunk/app`](splunk/app) holds all rules as scheduled searches, a `detections` index and the dashboard.
[`detection_engineering_lab.tgz`](splunk/detection_engineering_lab.tgz) is the same app, ready to install.

### See it with the test events (Windows)

This fills the dashboard in a few minutes on a Splunk Enterprise trial that runs on your own PC.

1. Install [Splunk Enterprise](https://www.splunk.com/en_us/download/splunk-enterprise.html). The installer asks you to
   choose a user name and password. Keep at least 5 GB of disk space free, or Splunk stops searching.
2. Download this repo and open PowerShell in `dashboards\splunk\demo`.
3. Run the loader and sign in with that user name and password:

   ```powershell
   powershell -ExecutionPolicy Bypass -File .\load_test_events.ps1
   ```

4. Open the address it prints at the end.

[`load_test_events.ps1`](splunk/demo/load_test_events.ps1) does the rest:

- It installs the app, restarts Splunk and creates the indexes `windows`, `azure`, `o365` and `aws`.
- It sends the events from [`tests/data`](../tests/data), both the true and the false positives. Their index time is moved
  into the last seven days. The original date stays inside each event.
- It runs every search once with its alert action, so you do not have to wait for the hourly schedule.
- It compares the alerts with the number the test events should raise.

It only talks to Splunk on the same computer. The password is not stored, and the token it creates for sending is
deleted at the end. Running it twice does not double the alerts. If Splunk refuses the app, the loader says how to
install it by hand.

The events carry the host name `detection-lab-replay`, so replayed data is easy to tell from real data.

### What it looks like

These panels come from a Splunk Enterprise trial on Windows after one run of the loader. They show test events, not live
traffic. The names and addresses come from the public datasets and the redacted lab events in
[`tests/data`](../tests/data).

![Top 10 triggered rules and alerts by ATT&CK tactic](../docs/img/splunk-rules-tactics.png)

![Top accounts, hosts and source IPs, and the AWS remediation events](../docs/img/splunk-entities-remediation.png)

### Install it for real data

1. In Splunk, open **Apps > Manage Apps > Install app from file** and upload
   [`detection_engineering_lab.tgz`](splunk/detection_engineering_lab.tgz). On Splunk Cloud, first create an index named
   `detections` in the settings.
2. Restart if Splunk asks, then open **Detection Engineering Lab**.

Each search runs once an hour over the hour that ended five minutes earlier, at its own minute. What it finds goes to
the `detections` index with its level, tactic and technique, and the dashboard reads only that index. The searches expect
the indexes `windows`, `azure`, `o365` and `aws`. If yours have other names, change them in a `local` copy of
`savedsearches.conf`.

To add only the dashboard, paste [`detection-overview.json`](splunk/detection-overview.json) into the source editor of a
new Dashboard Studio dashboard. It still needs the searches and the `detections` macro.

## The AWS remediation panel

It lists changes made by the roles of [`aws-lab`](../aws-lab), which all start with `adr-lab-`. If you change `project` in
the lab's Terraform, change `LAB_ROLE` in the script too.

## What is checked, and what is not

CI checks every workbook query with Microsoft's Kusto parser against the real table schemas. It checks the Splunk
dashboard against the schemas Splunk publishes for Dashboard Studio, and compares every saved search with its rule. No
live Sentinel or Splunk runs in CI.

The loader runs in CI in Windows PowerShell 5.1 and PowerShell 7 against
[a stand-in for Splunk](../tests/fake_splunk.py). [A small SPL runner](../tests/mini_spl.py) executes all 21 searches on
the replayed events and expects exactly one alert per true positive. Both were written for this repo from Splunk's
documentation, so they catch mistakes in the rules and the loader but do not prove how Splunk itself behaves.

That was checked once by hand, in December 2026. On a Splunk Enterprise trial on Windows, the loader installed the app and
sent the 134 test events. All 21 searches ran and raised the expected 47 alerts. The hourly schedule and real log sources
were not part of that run. The Sentinel workbook and the KQL have not run in a live workspace.
