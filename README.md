# detection-engineering-lab

[![CI](https://github.com/FawziCodes/detection-engineering-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/FawziCodes/detection-engineering-lab/actions/workflows/ci.yml)

Detections written, tested and shipped as code: one Sigma rule in, Sentinel KQL and Splunk SPL out.

Work in progress. Rules land phase by phase, and each one has to pass CI first.

## ATT&CK coverage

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

## Quickstart

```bash
make setup                        # Python tools and the KQL checker
make lint convert test coverage   # what you run while working on a rule
make check                        # what CI runs
```

## License

Code is under the [MIT license](LICENSE). Everything in [`rules/`](rules) is under the
[Detection Rule License 1.1](rules/LICENSE.md).
