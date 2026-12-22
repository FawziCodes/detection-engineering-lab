# AWS root account usage

Someone used the root user of an AWS account.

<!-- facts:start -->
| | |
|---|---|
| **Platform** | AWS |
| **Level** | high |
| **ATT&CK** | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) Cloud Accounts |
| **Type** | single event, status `test` |
| **Rule** | [Sigma](../../rules/sigma/aws/root_account_usage.yml) · [KQL](../../rules/sentinel/aws/root_account_usage.kql) · [SPL](../../rules/splunk/aws/root_account_usage.spl) |
<!-- facts:end -->

## ATT&CK technique and why it matters

Root can do everything in the account, and no IAM policy can stop it. AWS advises locking it away after setup
and using it for a short list of account tasks. So nearly any root activity is either a mistake to correct or an
emergency. It falls under [T1078.004 Cloud Accounts](https://attack.mitre.org/techniques/T1078/004/).

## Data source and required logging

CloudTrail management events, which every account records by default. For alerting they have to reach the SIEM:

- **Sentinel:** the Amazon Web Services S3 connector, table `AWSCloudTrail`.
- **Splunk:** the Splunk Add-on for AWS, sourcetype `aws:cloudtrail`.

Use a multi-region trail. Root console sign-ins are recorded in us-east-1, us-east-2 or us-west-2, whichever
region served them, so a single-region trail can miss them.

## Detection logic in plain English

The identity type in the event is `Root`, and AWS itself did not make the call.

Two exclusions handle the second half. Events of type `AwsServiceEvent` are things AWS did on its own. Calls
with `invokedBy` set to an AWS service were made by that service on the account's behalf.

Failed sign-ins count as well. A wrong root password deserves the same attention.

## False positives and tuning

There should be very few. Expect them on the first day of a new account and for tasks that need root, such as
closing the account or changing the support plan.

Do not tune this down with an IP allowlist. Agree that root use is announced beforehand, and close announced
alerts with a link to the ticket.

## Triage steps

1. Check `EventName`. `ConsoleLogin` means someone signed in. Anything else means root is already working, or that root access keys exist.
2. Ask the account owner whether they did this, and for what. There are usually only one or two people it could be.
3. Look at `MFAUsed`. A root sign-in without MFA is a finding even when it was legitimate.
4. Compare the source IP address and user agent with earlier root use, or with the owner's usual network.
5. List everything root did in the hour around the event, starting with IAM, billing, CloudTrail and Organizations calls.
6. Escalate at once if nobody claims it. Treat the whole account as compromised until shown otherwise.

## Response actions

- Change the root password, and check the root e-mail address and phone number for changes.
- Delete any root access keys. There is no good reason to have them.
- Turn on MFA for root if it was off, preferably with a hardware key.
- Look for persistence made during the session: new IAM users, access keys, roles that trust other accounts.
- If you cannot get back in, contact AWS Support through the account recovery form.

## Test evidence

<!-- evidence:start -->
| Sample | Expected | Source |
|---|---|---|
| [Root console sign-in](../../tests/data/root_account_usage/true_positive.json) | alert | vendor example, [AWS CloudTrail User Guide](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html) |
| [Root signs in with MFA, which still deserves a look](../../tests/data/root_account_usage/true_positive.json) | alert | vendor example, [AWS CloudTrail User Guide](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-aws-console-sign-in-events.html) |
| [AWS service event that carries the root identity](../../tests/data/root_account_usage/false_positive.json) | no alert | synthetic |
| [Ordinary IAM user call](../../tests/data/root_account_usage/false_positive.json) | no alert | real, [Invictus IR aws_dataset](https://github.com/invictus-ir/aws_dataset) |

**AWS lab:** not yet exercised in lab.
<!-- evidence:end -->
