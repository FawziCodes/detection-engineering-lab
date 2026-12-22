# AWS console login without MFA

An IAM user or the root user signed in to the AWS console with only a password.

<!-- facts:start -->
| | |
|---|---|
| **Platform** | AWS |
| **Level** | medium |
| **ATT&CK** | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Cloud Accounts |
| **Type** | single event, status `test` |
| **Rule** | [Sigma](../../rules/sigma/aws/console_login_without_mfa.yml) · [KQL](../../rules/sentinel/aws/console_login_without_mfa.kql) · [SPL](../../rules/splunk/aws/console_login_without_mfa.spl) |
<!-- facts:end -->

## ATT&CK technique and why it matters

Without MFA, one phished or reused password opens the console. The alert shows either an attacker or an account that
an attacker could take tomorrow. Both need fixing.

Technique: [T1078.004 Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/).

## Data source and required logging

CloudTrail management events, which every account records by default. They have to reach the SIEM:

- **Sentinel:** the Amazon Web Services S3 connector, table `AWSCloudTrail`.
- **Splunk:** the Splunk Add-on for AWS, sourcetype `aws:cloudtrail`.

Sign-in events appear in the region that handled the sign-in, so use a multi-region trail.

## Detection logic in plain English

A `ConsoleLogin` that succeeded, by an IAM user or by root, with `MFAUsed` set to `No`.

Sign-ins through SAML or IAM Identity Center are left out. AWS reports `MFAUsed: No` for all of them, because the
MFA happened at the identity provider. Including them would bury the real cases.

## False positives and tuning

New users who sign in for the first time to register their MFA device. That should happen once per user.

Break-glass accounts belong on a hardware key and not on an exclusion list.

## Triage steps

1. Is it root? Then treat it as [root_account_usage](root_account_usage.md) and escalate.
2. Does the user have an MFA device registered? If they do, find out how the sign-in got around it.
3. Compare the IP address and user agent with earlier sign-ins.
4. Look for failed sign-ins just before, which suggest a guessed password.
5. Read what the user did in the session, starting with IAM changes.
6. Escalate if the address is unknown or the session changed anything in IAM.

## Response actions

- If it was not the user: disable the console password, deactivate their access keys and revoke sessions.
- If it was: have them register MFA today.
- Add an IAM policy that denies everything until MFA is present.
- Move people from IAM users to IAM Identity Center.

## Test evidence

<!-- evidence:start -->
| Sample | Expected | Source |
|---|---|---|
| [Stratus signs in without MFA](../../tests/data/console_login_without_mfa/true_positive.json) | alert | real, [Stratus Red Team detonation logs](https://github.com/DataDog/stratus-red-team/blob/main/docs/detonation-logs/aws.initial-access.console-login-without-mfa.json) |
| [Root without MFA](../../tests/data/console_login_without_mfa/true_positive.json) | alert | vendor example, [AWS CloudTrail User Guide](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html) |
| [IAM user signs in with MFA](../../tests/data/console_login_without_mfa/false_positive.json) | no alert | real, [Invictus IR aws_dataset](https://github.com/invictus-ir/aws_dataset) |
| [Federated role session, MFA is handled by the identity provider](../../tests/data/console_login_without_mfa/false_positive.json) | no alert | synthetic |

**AWS lab:** not yet exercised in lab.
<!-- evidence:end -->
