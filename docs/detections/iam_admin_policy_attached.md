# Administrator policy attached to an IAM identity

A user, role or group was given administrator-level rights.

<!-- facts:start -->
| | |
|---|---|
| **Platform** | AWS |
| **Level** | high |
| **ATT&CK** | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) Additional Cloud Roles |
| **Type** | single event, status `test` |
| **Rule** | [Sigma](../../rules/sigma/aws/iam_admin_policy_attached.yml) · [KQL](../../rules/sentinel/aws/iam_admin_policy_attached.kql) · [SPL](../../rules/splunk/aws/iam_admin_policy_attached.spl) |
<!-- facts:end -->

## ATT&CK technique and why it matters

Attaching `AdministratorAccess` turns any foothold into full control. It is one call, it takes effect in seconds,
and it is the step the lab in this repo undoes automatically.

Technique: [T1098.003 Additional Cloud Roles](https://attack.mitre.org/techniques/T1098/003/).

## Data source and required logging

CloudTrail management events, which every account records by default. They have to reach the SIEM:

- **Sentinel:** the Amazon Web Services S3 connector, table `AWSCloudTrail`.
- **Splunk:** the Splunk Add-on for AWS, sourcetype `aws:cloudtrail`.

IAM is a global service. Its events appear in us-east-1, so the trail has to be multi-region or live there.

## Detection logic in plain English

A call to `AttachUserPolicy`, `AttachRolePolicy` or `AttachGroupPolicy` where the policy is `AdministratorAccess`,
`IAMFullAccess` or `PowerUserAccess`.

`IAMFullAccess` belongs on the list because anyone who controls IAM can make themselves an administrator.

**Blind spots:** a custom policy with `"Action": "*"` under another name, an inline policy (`PutUserPolicy`), or a new
version of an existing policy. Those need the policy text to be evaluated.

## False positives and tuning

Setting up a new administrator or a deployment role. These are rare enough to check by hand.

If infrastructure code creates such roles often, allow the pipeline role for `AttachRolePolicy` only, and keep
alerting on users.

## Triage steps

1. Look at `Target`. Is it a person, a pipeline role, or a user nobody knows?
2. Check when the target was created. A user made seconds earlier is the classic pattern.
3. Check `Actor`, the source IP address and the user agent.
4. Look for a `CreateAccessKey` or `CreateLoginProfile` on the same target right after.
5. Ask the actor for the ticket or approval.
6. Escalate if the target is new, or if the actor does not normally manage IAM.

## Response actions

- Quarantine the target with an inline policy that denies everything. An explicit deny beats every allow, and it also covers keys made a moment later.
- Then detach the policy and deactivate the access keys.
- Disable the actor's credentials if they were misused.
- Use permission boundaries or a service control policy to limit who can attach these policies.

## Test evidence

The lab measured this scenario seven times: detected in a median of 2.4 seconds and fixed in 5.1.

<!-- evidence:start -->
| Sample | Expected | Source |
|---|---|---|
| [Lab run: Stratus makes a new user an administrator](../../tests/data/iam_admin_policy_attached/true_positive.json) | alert | real event from this repo's AWS lab, redacted |
| [Stratus makes a new user an administrator](../../tests/data/iam_admin_policy_attached/true_positive.json) | alert | real, [Stratus Red Team detonation logs](https://github.com/DataDog/stratus-red-team/blob/main/docs/detonation-logs/aws.persistence.iam-create-admin-user.json) |
| [Lab run: the playbook takes the admin policy away again](../../tests/data/iam_admin_policy_attached/false_positive.json) | no alert | real event from this repo's AWS lab, redacted |
| [Read-only policy attached](../../tests/data/iam_admin_policy_attached/false_positive.json) | no alert | synthetic |
| [Role gets a narrow managed policy](../../tests/data/iam_admin_policy_attached/false_positive.json) | no alert | real, [Invictus IR aws_dataset](https://github.com/invictus-ir/aws_dataset) |

**AWS lab:** exercised, scenario `iam-privesc`.
<!-- evidence:end -->
