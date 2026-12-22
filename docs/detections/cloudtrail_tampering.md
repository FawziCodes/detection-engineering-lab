# CloudTrail logging stopped, deleted or changed

Someone stopped, deleted or changed the audit trail of an AWS account.

<!-- facts:start -->
| | |
|---|---|
| **Platform** | AWS |
| **Level** | high |
| **ATT&CK** | [T1685.002](https://attack.mitre.org/techniques/T1685/002/) Disable or Modify Cloud Log (was T1562.008) |
| **Type** | single event, status `test` |
| **Rule** | [Sigma](../../rules/sigma/aws/cloudtrail_tampering.yml) · [KQL](../../rules/sentinel/aws/cloudtrail_tampering.kql) · [SPL](../../rules/splunk/aws/cloudtrail_tampering.spl) |
<!-- facts:end -->

## ATT&CK technique and why it matters

CloudTrail is the record of everything done in the account. Someone who switches it off wants the next steps to go
unseen. It is a short step with a long effect, so speed matters.

Technique: [T1685.002 Disable or Modify Cloud Log](https://attack.mitre.org/techniques/T1685/002/), known as
T1562.008 before ATT&CK v19.

## Data source and required logging

CloudTrail management events, which every account records by default. They have to reach the SIEM:

- **Sentinel:** the Amazon Web Services S3 connector, table `AWSCloudTrail`.
- **Splunk:** the Splunk Add-on for AWS, sourcetype `aws:cloudtrail`.

The call that stops a trail is still recorded by that trail, and by the event history that cannot be turned off.

## Detection logic in plain English

A call to CloudTrail named `StopLogging`, `DeleteTrail` or `UpdateTrail`.

Failed calls are included. An `AccessDenied` here means someone tried, and that is worth knowing. The `Outcome`
column shows which it was.

**Blind spots:** `PutEventSelectors` can silence a trail without stopping it. So can an S3 lifecycle rule that
deletes the log files, or a changed policy on the log bucket.

## False positives and tuning

Infrastructure code. Terraform calls `UpdateTrail` for small changes and `DeleteTrail` when a stack is torn
down, including this repo's own lab. Allow the deployment role for `UpdateTrail` only. Stopping and deleting should
always alert, whoever does it.

## Triage steps

1. Check `Outcome`. Did logging actually stop?
2. See who did it. A deployment role inside a pipeline run is different from a person with an access key.
3. Check whether the trail is logging now (`GetTrailStatus`). If it is not, turn it back on before anything else.
4. Read the same identity's calls in the hour before. How did it get this access?
5. Use the event history to see what happened while the trail was off. It keeps management events for 90 days.
6. Escalate unless a change ticket covers this exact trail.

## Response actions

- Start logging again and confirm it.
- Disable the access key or revoke the role sessions that made the call.
- Look for new users, keys and roles created in the gap.
- Deny these three calls with a service control policy, except for a break-glass role.

## Test evidence

<!-- evidence:start -->
| Sample | Expected | Source |
|---|---|---|
| [Lab run: Stratus stops a trail](../../tests/data/cloudtrail_tampering/true_positive.json) | alert | real event from this repo's AWS lab, redacted |
| [Lab teardown: Terraform deletes the lab's trail, benign but worth an alert](../../tests/data/cloudtrail_tampering/true_positive.json) | alert | real event from this repo's AWS lab, redacted |
| [Stratus stops a trail](../../tests/data/cloudtrail_tampering/true_positive.json) | alert | real, [Stratus Red Team detonation logs](https://github.com/DataDog/stratus-red-team/blob/main/docs/detonation-logs/aws.defense-evasion.cloudtrail-stop.json) |
| [Stratus deletes a trail](../../tests/data/cloudtrail_tampering/true_positive.json) | alert | real, [Stratus Red Team detonation logs](https://github.com/DataDog/stratus-red-team/blob/main/docs/detonation-logs/aws.defense-evasion.cloudtrail-delete.json) |
| [Failed attempt on a trail that is already gone](../../tests/data/cloudtrail_tampering/true_positive.json) | alert | real, [Invictus IR aws_dataset](https://github.com/invictus-ir/aws_dataset) |
| [Lab run: logging switched back on](../../tests/data/cloudtrail_tampering/false_positive.json) | no alert | real event from this repo's AWS lab, redacted |
| [Logging switched on](../../tests/data/cloudtrail_tampering/false_positive.json) | no alert | real, [Invictus IR aws_dataset](https://github.com/invictus-ir/aws_dataset) |
| [Trail listed](../../tests/data/cloudtrail_tampering/false_positive.json) | no alert | real, [Invictus IR aws_dataset](https://github.com/invictus-ir/aws_dataset) |

**AWS lab:** exercised, scenario `cloudtrail-stop`.
<!-- evidence:end -->
