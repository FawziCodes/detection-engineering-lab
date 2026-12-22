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

1. Package it from the root of the repo:

   ```bash
   tar -czf detection_engineering_lab.tgz -C dashboards/splunk/app detection_engineering_lab
   ```

2. In Splunk, open **Apps > Manage Apps > Install app from file** and upload the file. On Splunk Cloud, first create an
   index named `detections` in the settings.
3. Restart if Splunk asks, then open **Detection Engineering Lab**.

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
live Sentinel or Splunk runs in CI, so how the panels look with data has to be seen after import.
