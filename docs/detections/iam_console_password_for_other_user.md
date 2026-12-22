# IAM console password set for a different user

Someone created or reset the console password of another IAM user.

<!-- facts:start -->
| | |
|---|---|
| **Platform** | AWS |
| **Level** | medium |
| **ATT&CK** | [T1098](https://attack.mitre.org/techniques/T1098/) Account Manipulation |
| **Type** | single event, status `test` |
| **Rule** | [Sigma](../../rules/sigma/aws/iam_console_password_for_other_user.yml) · [KQL](../../rules/sentinel/aws/iam_console_password_for_other_user.kql) · [SPL](../../rules/splunk/aws/iam_console_password_for_other_user.spl) |
<!-- facts:end -->

## ATT&CK technique and why it matters

With the right permission, a low-privileged user can set a new password for an administrator and sign in as them.
Nothing is exploited and no malware is involved. It is a known way to raise privileges in AWS.

Technique: [T1098 Account Manipulation](https://attack.mitre.org/techniques/T1098/).

## Data source and required logging

CloudTrail management events, which every account records by default. They have to reach the SIEM:

- **Sentinel:** the Amazon Web Services S3 connector, table `AWSCloudTrail`.
- **Splunk:** the Splunk Add-on for AWS, sourcetype `aws:cloudtrail`.

IAM is a global service. Its events appear in us-east-1, so the trail has to be multi-region or live there.

## Detection logic in plain English

A `CreateLoginProfile` or `UpdateLoginProfile` call that names a user, where that user is not the caller.

`CreateLoginProfile` gives console access to a user who had none. `UpdateLoginProfile` replaces an existing password.
People who change their own password use `ChangePassword`, which this rule does not read.

## False positives and tuning

Help desk resets and onboarding. Allow the role the help desk uses, and only for `UpdateLoginProfile`.

A service account that suddenly gets a console password is never routine, so do not exclude by actor alone.

## Triage steps

1. Compare `Actor` and `TargetUser`. Is resetting passwords part of the actor's job?
2. Compare their rights. Someone resetting the password of a more powerful user is the attack pattern.
3. Look for a help desk ticket from the target user.
4. Check for a console sign-in as the target shortly after, and from which address.
5. Is the target a service account? Those have no reason for a console password.
6. Escalate if the target signed in from the actor's IP address, or if there is no ticket.

## Response actions

- Delete the login profile, which removes console access at once.
- Revoke the target user's active sessions.
- Disable the actor's credentials if they were misused.
- Limit `iam:UpdateLoginProfile` to a help desk role, with a condition that excludes administrators.

## Test evidence

<!-- evidence:start -->
| Sample | Expected | Source |
|---|---|---|
| [Lab run: Stratus resets another user's password](../../tests/data/iam_console_password_for_other_user/true_positive.json) | alert | real event from this repo's AWS lab, redacted |
| [Lab run: Terraform gives the test user its first password](../../tests/data/iam_console_password_for_other_user/true_positive.json) | alert | real event from this repo's AWS lab, redacted |
| [Stratus resets another user's password](../../tests/data/iam_console_password_for_other_user/true_positive.json) | alert | real, [Stratus Red Team detonation logs](https://github.com/DataDog/stratus-red-team/blob/main/docs/detonation-logs/aws.privilege-escalation.iam-update-user-login-profile.json) |
| [Stratus gives a user a console password](../../tests/data/iam_console_password_for_other_user/true_positive.json) | alert | real, [Stratus Red Team detonation logs](https://github.com/DataDog/stratus-red-team/blob/main/docs/detonation-logs/aws.persistence.iam-create-user-login-profile.json) |
| [Lab run: the playbook removes the password](../../tests/data/iam_console_password_for_other_user/false_positive.json) | no alert | real event from this repo's AWS lab, redacted |
| [Admin resets their own password](../../tests/data/iam_console_password_for_other_user/false_positive.json) | no alert | synthetic |
| [Console password removed](../../tests/data/iam_console_password_for_other_user/false_positive.json) | no alert | real, [Invictus IR aws_dataset](https://github.com/invictus-ir/aws_dataset) |

**AWS lab:** exercised, scenario `iam-privesc`.
<!-- evidence:end -->
