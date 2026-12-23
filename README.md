# detection-engineering-lab

[![CI](https://github.com/FawziCodes/detection-engineering-lab/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/FawziCodes/detection-engineering-lab/actions/workflows/ci.yml)
[![Pages](https://github.com/FawziCodes/detection-engineering-lab/actions/workflows/pages.yml/badge.svg?branch=main)](https://fawzicodes.github.io/detection-engineering-lab/)

Detections as code for Windows, Entra ID, Microsoft 365 and AWS: one tested Sigma rule in, Sentinel KQL and Splunk SPL out.

**[Open the coverage site](https://fawzicodes.github.io/detection-engineering-lab/)** to browse every rule by ATT&CK technique.

- **What is here:** Sigma rules with a KQL and an SPL version each, and a write-up per rule with tuning advice, triage
  steps and response actions. A Sentinel workbook and a Splunk app are generated from the same rules.
- **How it is tested:** every rule must catch attack events and ignore normal ones. CI also checks each KQL query
  against the real Sentinel table schemas, and fails when a query, table or dashboard no longer matches its rule.
  [What this proves, and what it does not](docs/methodology.md#what-the-tests-prove-and-what-they-do-not).
- **AWS auto-remediation lab:** three attack scenarios run with Stratus Red Team, detected by EventBridge and fixed by
  Lambda in 5 to 12 seconds (median per scenario). GuardDuty saw one of the three, about 15 minutes later.
  [Read the write-up](docs/aws-lab/README.md).

## ATT&CK coverage

<!-- counts:start -->
**21 rules, 21 techniques, 10 tactics, 4 platforms.** 96 test cases, 66 of them from real recorded events.
<!-- counts:end -->

<!-- coverage:start -->
| Tactic | Technique | Detection | Sigma | KQL | SPL | Tested |
|---|---|---|---|---|---|---|
| Initial Access<br>Persistence<br>Privilege Escalation<br>Stealth | T1078.004 Cloud Accounts | [AWS Console Login Without MFA](docs/detections/console_login_without_mfa.md) | [yml](rules/sigma/aws/console_login_without_mfa.yml) | [kql](rules/sentinel/aws/console_login_without_mfa.kql) | [spl](rules/splunk/aws/console_login_without_mfa.spl) | ✅ |
| Initial Access<br>Persistence<br>Privilege Escalation<br>Stealth | T1078.004 Cloud Accounts | [AWS Root Account Usage](docs/detections/root_account_usage.md) | [yml](rules/sigma/aws/root_account_usage.yml) | [kql](rules/sentinel/aws/root_account_usage.kql) | [spl](rules/splunk/aws/root_account_usage.spl) | ✅ |
| Initial Access<br>Persistence<br>Privilege Escalation<br>Stealth | T1078.004 Cloud Accounts | [Impossible Travel Sign-In](docs/detections/impossible_travel.md) | [yml](rules/sigma/entra/impossible_travel.yml) | [kql](rules/sentinel/entra/impossible_travel.kql) | [spl](rules/splunk/entra/impossible_travel.spl) | ✅ |
| Initial Access<br>Execution | T1566.001 Spearphishing Attachment<br>T1204.002 Malicious File | [Office Application Spawning a Shell or Script Host](docs/detections/office_spawns_shell.md) | [yml](rules/sigma/windows/office_spawns_shell.yml) | [kql](rules/sentinel/windows/office_spawns_shell.kql) | [spl](rules/splunk/windows/office_spawns_shell.spl) | ✅ |
| Execution<br>Stealth | T1059.001 PowerShell<br>T1027.010 Command Obfuscation | [Encoded or Obfuscated PowerShell Command Line](docs/detections/powershell_encoded_command.md) | [yml](rules/sigma/windows/powershell_encoded_command.yml) | [kql](rules/sentinel/windows/powershell_encoded_command.kql) | [spl](rules/splunk/windows/powershell_encoded_command.spl) | ✅ |
| Execution<br>Command and Control | T1059.001 PowerShell<br>T1105 Ingress Tool Transfer | [PowerShell Download Cradle](docs/detections/powershell_download_cradle.md) | [yml](rules/sigma/windows/powershell_download_cradle.yml) | [kql](rules/sentinel/windows/powershell_download_cradle.kql) | [spl](rules/splunk/windows/powershell_download_cradle.spl) | ✅ |
| Execution<br>Persistence<br>Privilege Escalation | T1053.005 Scheduled Task | [Suspicious Scheduled Task Creation](docs/detections/suspicious_scheduled_task.md) | [yml](rules/sigma/windows/suspicious_scheduled_task.yml) | [kql](rules/sentinel/windows/suspicious_scheduled_task.kql) | [spl](rules/splunk/windows/suspicious_scheduled_task.spl) | ✅ |
| Persistence<br>Privilege Escalation | T1098.003 Additional Cloud Roles | [Administrator Policy Attached to an IAM Identity](docs/detections/iam_admin_policy_attached.md) | [yml](rules/sigma/aws/iam_admin_policy_attached.yml) | [kql](rules/sentinel/aws/iam_admin_policy_attached.kql) | [spl](rules/splunk/aws/iam_admin_policy_attached.spl) | ✅ |
| Persistence<br>Privilege Escalation | T1098.001 Additional Cloud Credentials | [IAM Access Key Created for a Different User](docs/detections/iam_access_key_for_other_user.md) | [yml](rules/sigma/aws/iam_access_key_for_other_user.yml) | [kql](rules/sentinel/aws/iam_access_key_for_other_user.kql) | [spl](rules/splunk/aws/iam_access_key_for_other_user.spl) | ✅ |
| Persistence<br>Privilege Escalation | T1098 Account Manipulation | [IAM Console Password Set for a Different User](docs/detections/iam_console_password_for_other_user.md) | [yml](rules/sigma/aws/iam_console_password_for_other_user.yml) | [kql](rules/sentinel/aws/iam_console_password_for_other_user.kql) | [spl](rules/splunk/aws/iam_console_password_for_other_user.spl) | ✅ |
| Persistence<br>Privilege Escalation | T1136.001 Local Account<br>T1098 Account Manipulation | [New Local User Added to Administrators](docs/detections/local_admin_created.md) | [yml](rules/sigma/windows/local_admin_created.yml) | [kql](rules/sentinel/windows/local_admin_created.kql) | [spl](rules/splunk/windows/local_admin_created.spl) | ✅ |
| Persistence<br>Privilege Escalation | T1543.003 Windows Service | [New Windows Service Installed](docs/detections/new_service_installed.md) | [yml](rules/sigma/windows/new_service_installed.yml) | [kql](rules/sentinel/windows/new_service_installed.kql) | [spl](rules/splunk/windows/new_service_installed.spl) | ✅ |
| Defense Impairment | T1685.002 Disable or Modify Cloud Log | [CloudTrail Logging Stopped, Deleted or Changed](docs/detections/cloudtrail_tampering.md) | [yml](rules/sigma/aws/cloudtrail_tampering.yml) | [kql](rules/sentinel/aws/cloudtrail_tampering.kql) | [spl](rules/splunk/aws/cloudtrail_tampering.spl) | ✅ |
| Defense Impairment | T1685 Disable or Modify Tools | [GuardDuty Detector Disabled or Deleted](docs/detections/guardduty_disabled.md) | [yml](rules/sigma/aws/guardduty_disabled.yml) | [kql](rules/sentinel/aws/guardduty_disabled.kql) | [spl](rules/splunk/aws/guardduty_disabled.spl) | ✅ |
| Defense Impairment | T1685.005 Clear Windows Event Logs | [Security Event Log Cleared](docs/detections/security_log_cleared.md) | [yml](rules/sigma/windows/security_log_cleared.yml) | [kql](rules/sentinel/windows/security_log_cleared.kql) | [spl](rules/splunk/windows/security_log_cleared.spl) | ✅ |
| Credential Access | T1003.001 LSASS Memory | [LSASS Process Memory Access](docs/detections/lsass_memory_access.md) | [yml](rules/sigma/windows/lsass_memory_access.yml) | [kql](rules/sentinel/windows/lsass_memory_access.kql) | [spl](rules/splunk/windows/lsass_memory_access.spl) | ✅ |
| Credential Access | T1621 Multi-Factor Authentication Request Generation | [MFA Fatigue - Repeated Failed MFA Prompts for One User](docs/detections/mfa_fatigue.md) | [yml](rules/sigma/entra/mfa_fatigue.yml) | [kql](rules/sentinel/entra/mfa_fatigue.kql) | [spl](rules/splunk/entra/mfa_fatigue.spl) | ✅ |
| Credential Access | T1110.003 Password Spraying | [Password Spray Against Entra ID](docs/detections/password_spray.md) | [yml](rules/sigma/entra/password_spray.yml) | [kql](rules/sentinel/entra/password_spray.kql) | [spl](rules/splunk/entra/password_spray.spl) | ✅ |
| Collection | T1114.003 Email Forwarding Rule | [Inbox Rule or Mailbox Setting Forwards Mail](docs/detections/inbox_forwarding_rule.md) | [yml](rules/sigma/m365/inbox_forwarding_rule.yml) | [kql](rules/sentinel/m365/inbox_forwarding_rule.kql) | [spl](rules/splunk/m365/inbox_forwarding_rule.spl) | ✅ |
| Collection | T1530 Data from Cloud Storage | [S3 Bucket Made Public](docs/detections/s3_bucket_public.md) | [yml](rules/sigma/aws/s3_bucket_public.yml) | [kql](rules/sentinel/aws/s3_bucket_public.kql) | [spl](rules/splunk/aws/s3_bucket_public.spl) | ✅ |
| Exfiltration | T1537 Transfer Data to Cloud Account | [S3 Bucket Policy Grants Access to an AWS Account](docs/detections/s3_bucket_shared_externally.md) | [yml](rules/sigma/aws/s3_bucket_shared_externally.yml) | [kql](rules/sentinel/aws/s3_bucket_shared_externally.kql) | [spl](rules/splunk/aws/s3_bucket_shared_externally.spl) | ✅ |
<!-- coverage:end -->

To see it on the full matrix, open the
[layer in ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/#layerURL=https%3A%2F%2Fraw.githubusercontent.com%2FFawziCodes%2Fdetection-engineering-lab%2Fmain%2Fcoverage%2Fattack-navigator-layer.json).
If the link does not load it, open the [Navigator](https://mitre-attack.github.io/attack-navigator/), choose
**Open Existing Layer**, then **Upload from local**, and pick
[`coverage/attack-navigator-layer.json`](coverage/attack-navigator-layer.json).

## How a detection is built

```mermaid
flowchart LR
    A["Idea<br/>one ATT&CK technique"] --> B["Sigma rule"]
    B --> C["Convert<br/>KQL and SPL"]
    C --> D["Tune<br/>exclude known noise"]
    D --> E["Test<br/>attack and normal events"]
    E --> F["CI"]
    F --> G["Deploy<br/>Sentinel and Splunk"]
    G -. false positives .-> D
```

Each step is explained in [docs/methodology.md](docs/methodology.md). The judgement calls are in
[docs/decisions.md](docs/decisions.md).

## Quickstart

You need Python 3.12 and Node 22.

```bash
make setup                        # Python tools and the query checkers
make lint convert test coverage   # what you run while working on a rule
make check                        # what CI runs
make site                         # build the coverage site into _site/
```

This creates the files for a new detection:

```bash
python scripts/new_rule.py aws kms_key_deletion --title "KMS Key Scheduled for Deletion" --technique T1485
```

## Dashboards

Both show alerts over time, top rules, ATT&CK tactics, affected accounts, hosts and IPs, and AWS remediation events.
[How to import them](dashboards/README.md).

**Splunk (Dashboard Studio).** Splunk Enterprise on Windows, filled with this repo's test events by the
[demo loader](dashboards/README.md#see-it-with-the-test-events-windows). It shows replayed samples, not live traffic. All
21 searches fired, and the 47 alerts are the 47 that the samples should raise.
[More panels](dashboards/README.md#what-it-looks-like).

![Splunk dashboard with 47 alerts from 21 rules, by day and severity](docs/img/splunk-detection-overview.png)

**Microsoft Sentinel (workbook).** Its queries are checked against the table schemas, but it has not run in a live
workspace yet.

## Skills demonstrated

| What the job asks for | Where to look |
|---|---|
| Write and tune detections in KQL and SPL | [`rules/sentinel`](rules/sentinel), [`rules/splunk`](rules/splunk), the tuning section of each [write-up](docs/detections) |
| Map detections to MITRE ATT&CK | [coverage page](coverage/coverage.md), [Navigator layer](coverage/attack-navigator-layer.json) |
| Triage alerts and write runbooks | triage steps and response actions in each write-up, for example [password spray](docs/detections/password_spray.md) |
| Reduce false positives | samples that must not fire in [`tests/data`](tests/data), [replay over 13,797 recorded events](docs/methodology.md#4-tune) |
| Correlate events over time | [password spray](rules/sigma/entra/password_spray.yml), [MFA fatigue](rules/sigma/entra/mfa_fatigue.yml), [new local administrator](rules/sigma/windows/local_admin_created.yml) |
| Detection as code and CI/CD | [`ci.yml`](.github/workflows/ci.yml), [`scripts`](scripts) |
| Cloud security and automated response | [`aws-lab`](aws-lab): Terraform, EventBridge, Lambda, least-privilege roles |
| Attack simulation | [Stratus Red Team scenarios](docs/aws-lab/README.md) with measured detection and fix times |
| Build SIEM dashboards | [Sentinel workbook](dashboards/sentinel/detection-overview.workbook.json), [Splunk app](dashboards/splunk/app) |

## License

Code is under the [MIT license](LICENSE). Everything in [`rules/`](rules) is under the
[Detection Rule License 1.1](rules/LICENSE.md). Test events keep the [license of their dataset](tests/data/README.md).
