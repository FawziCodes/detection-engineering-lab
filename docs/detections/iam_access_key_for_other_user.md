# IAM access key created for a different user

Someone created an access key for an IAM user other than themselves.

<!-- facts:start -->
| | |
|---|---|
| **Platform** | AWS |
| **Level** | medium |
| **ATT&CK** | [T1098.001](https://attack.mitre.org/techniques/T1098/001/) Additional Cloud Credentials |
| **Type** | single event, status `test` |
| **Rule** | [Sigma](../../rules/sigma/aws/iam_access_key_for_other_user.yml) · [KQL](../../rules/sentinel/aws/iam_access_key_for_other_user.kql) · [SPL](../../rules/splunk/aws/iam_access_key_for_other_user.spl) |
<!-- facts:end -->

## ATT&CK technique and why it matters

An access key does not expire and does not ask for MFA. By making one for another user, an attacker gets a second
way in, under a different name, that survives the clean-up of the first account.

Technique: [T1098.001 Additional Cloud Credentials](https://attack.mitre.org/techniques/T1098/001/).

## Data source and required logging

CloudTrail management events, which every account records by default. They have to reach the SIEM:

- **Sentinel:** the Amazon Web Services S3 connector, table `AWSCloudTrail`.
- **Splunk:** the Splunk Add-on for AWS, sourcetype `aws:cloudtrail`.

IAM is a global service. Its events appear in us-east-1, so the trail has to be multi-region or live there.

## Detection logic in plain English

A `CreateAccessKey` call that names a user, where that user is not the caller.

When people make a key for themselves, CloudTrail either shows their own name or leaves the field empty. Both are
ignored. A role has no user name, so a role creating a key for a user always matches.

The Kusto backend cannot compare two fields, so that part of the KQL is written by hand. The Splunk version is too,
because the compiled comparison silently drops events where the caller is a role.

## False positives and tuning

Provisioning tools and key rotation jobs. Allow the specific role, not the user names it serves.

The better fix is to need fewer keys. Workloads on AWS can use roles, and people can use IAM Identity Center.

## Triage steps

1. Compare `Actor` and `TargetUser`. Would this person normally manage that account?
2. Check what the target user is allowed to do. A key for an administrator is urgent.
3. Look at the source IP address and user agent. Are they usual for the actor?
4. Search for the new key ID. Has it been used, and from where?
5. Look for other changes by the same actor around that time, such as new users or attached policies.
6. Ask the actor whether they made it, and why a role would not do.
7. Escalate if the key was used from an unknown address, or if nobody claims it.

## Response actions

- Deactivate the new key. Do not delete it yet, since its ID is needed to trace its use.
- Disable the actor's own credentials if they did not make the call.
- List all keys created in the last 90 days and check each has an owner.
- Review everything the new key did.

## Test evidence

<!-- evidence:start -->
| Sample | Expected | Source |
|---|---|---|
| [Lab run: Stratus creates a key for its new admin user](../../tests/data/iam_access_key_for_other_user/true_positive.json) | alert | real event from this repo's AWS lab, redacted |
| [Stratus backdoors a user](../../tests/data/iam_access_key_for_other_user/true_positive.json) | alert | real, [Stratus Red Team detonation logs](https://github.com/DataDog/stratus-red-team/blob/main/docs/detonation-logs/aws.persistence.iam-backdoor-user.json) |
| [Key for a brand-new admin user](../../tests/data/iam_access_key_for_other_user/true_positive.json) | alert | real, [Stratus Red Team detonation logs](https://github.com/DataDog/stratus-red-team/blob/main/docs/detonation-logs/aws.persistence.iam-create-admin-user.json) |
| [Lab run: the playbook disables that key](../../tests/data/iam_access_key_for_other_user/false_positive.json) | no alert | real event from this repo's AWS lab, redacted |
| [User rotates their own key](../../tests/data/iam_access_key_for_other_user/false_positive.json) | no alert | synthetic |
| [Own key, no user named](../../tests/data/iam_access_key_for_other_user/false_positive.json) | no alert | synthetic |

**AWS lab:** exercised, scenario `iam-privesc`.
<!-- evidence:end -->
