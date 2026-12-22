# GuardDuty detector disabled or deleted

GuardDuty was turned off in an account, or the account was cut off from the one that monitors it.

<!-- facts:start -->
| | |
|---|---|
| **Platform** | AWS |
| **Level** | high |
| **ATT&CK** | [T1685](https://attack.mitre.org/techniques/T1685/) Disable or Modify Tools (was T1054, T1089, T1562, T1562.001, T1562.006) |
| **Type** | single event, status `test` |
| **Rule** | [Sigma](../../rules/sigma/aws/guardduty_disabled.yml) · [KQL](../../rules/sentinel/aws/guardduty_disabled.kql) · [SPL](../../rules/splunk/aws/guardduty_disabled.spl) |
<!-- facts:end -->

## ATT&CK technique and why it matters

GuardDuty is the managed threat detection many AWS accounts rely on. Turning it off blinds the defenders, and
deleting the detector also deletes every finding it holds.

Technique: [T1685 Disable or Modify Tools](https://attack.mitre.org/techniques/T1685/), known as T1562.001 before
ATT&CK v19.

## Data source and required logging

CloudTrail management events, which every account records by default. They have to reach the SIEM:

- **Sentinel:** the Amazon Web Services S3 connector, table `AWSCloudTrail`.
- **Splunk:** the Splunk Add-on for AWS, sourcetype `aws:cloudtrail`.

GuardDuty is regional. The trail has to cover every region where it is on.

## Detection logic in plain English

A call to GuardDuty that is one of these:

- `DeleteDetector`
- `UpdateDetector` with `enable` set to false, which suspends it
- `StopMonitoringMembers`, `DisassociateMembers`, `DisassociateFromAdministratorAccount` or
  `DisassociateFromMasterAccount`, which break the link between a member account and its administrator

Other uses of `UpdateDetector`, such as changing how often findings are published, do not match.

**Blind spot:** an attacker can add their own address to a trusted IP list, or create a filter that archives
findings. GuardDuty then stays on and says nothing.

## False positives and tuning

Tearing down a sandbox, and moving administration to another account. Exclude sandbox accounts by account ID. In
production there should be no exclusions.

The deleted detector in the samples is exactly that case: Terraform tearing down this repo's lab. The rule cannot tell
it from an attack, and should not try.

## Triage steps

1. Check `Outcome` and `EventName`. Was it deleted, suspended or detached?
2. See who did it, and whether a deployment was running.
3. Check whether GuardDuty is on now, in every region.
4. Read the findings from the days before, if they were exported. They may show what someone wanted hidden.
5. Look for the same identity touching CloudTrail, AWS Config or Security Hub.
6. Escalate unless it is a sandbox or a documented change.

## Response actions

- Turn GuardDuty back on. A deleted detector starts again with no history.
- Disable the credentials that made the call.
- Manage GuardDuty from a delegated administrator account, so members cannot turn it off.
- Export findings to S3 or the SIEM, so deleting a detector no longer deletes the evidence.

## Test evidence

<!-- evidence:start -->
| Sample | Expected | Source |
|---|---|---|
| [Lab teardown: Terraform deletes the detector, benign but worth an alert](../../tests/data/guardduty_disabled/true_positive.json) | alert | real event from this repo's AWS lab, redacted |
| [Detector deleted](../../tests/data/guardduty_disabled/true_positive.json) | alert | synthetic |
| [Detector suspended](../../tests/data/guardduty_disabled/true_positive.json) | alert | synthetic |
| [Lab setup: Terraform creates the detector](../../tests/data/guardduty_disabled/false_positive.json) | no alert | real event from this repo's AWS lab, redacted |
| [Publishing frequency changed, detector stays on](../../tests/data/guardduty_disabled/false_positive.json) | no alert | synthetic |
| [Detector read](../../tests/data/guardduty_disabled/false_positive.json) | no alert | real, [Invictus IR aws_dataset](https://github.com/invictus-ir/aws_dataset) |

**AWS lab:** not yet exercised in lab.
<!-- evidence:end -->
