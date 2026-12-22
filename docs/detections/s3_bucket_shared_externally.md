# S3 bucket policy grants access to an outside AWS account

A bucket was shared with a specific AWS account that is not one of yours.

<!-- facts:start -->
| | |
|---|---|
| **Platform** | AWS |
| **Level** | medium |
| **ATT&CK** | [T1537](https://attack.mitre.org/techniques/T1537/) Transfer Data to Cloud Account |
| **Type** | single event, status `test` |
| **Rule** | [Sigma](../../rules/sigma/aws/s3_bucket_shared_externally.yml) · [KQL](../../rules/sentinel/aws/s3_bucket_shared_externally.kql) · [SPL](../../rules/splunk/aws/s3_bucket_shared_externally.spl) |
<!-- facts:end -->

## ATT&CK technique and why it matters

An attacker who wants the data and not the attention does not make a bucket public. They add one line to its policy
that lets their own AWS account in. The bucket still counts as private, public-access checks stay green, and the copy
happens from the other side.

The lab in this repo shows how quiet that is. GuardDuty never raised a finding for it, because its S3 policy findings
look for public access and not for sharing with one account.

Technique: [T1537 Transfer Data to Cloud Account](https://attack.mitre.org/techniques/T1537/).

## Data source and required logging

CloudTrail management events, which every account records by default. They have to reach the SIEM:

- **Sentinel:** the Amazon Web Services S3 connector, table `AWSCloudTrail`.
- **Splunk:** the Splunk Add-on for AWS, sourcetype `aws:cloudtrail`.

## Detection logic in plain English

A `PutBucketPolicy` call whose policy has an Allow statement for an AWS account, by ID or by ARN.

**Sigma cannot know which accounts are yours**, so the Sigma rule reports every account grant and is rated medium. The
KQL and SPL versions split the policy into statements and principals and compare each account with `trustedAccounts`.
Fill that list in before you turn the rule on.

Grants to AWS services, such as CloudTrail writing its logs, are ignored.

**Blind spot:** access can also be granted through access points, or by replicating the bucket to another account.

## False positives and tuning

Other accounts of your own organization, and vendors with a read-only integration. Both belong in the trusted list,
with a comment that says who they are.

A condition on `aws:PrincipalOrgID` is a better way to share inside an organization and never triggers this rule's
tuned versions.

## Triage steps

1. Look up `SharedWithAccount`. Is it one of yours, or a vendor you know?
2. Read `Actions`. `s3:GetObject` and `s3:ListBucket` together mean someone can copy everything.
3. Check who made the change, and from where.
4. Find out what the bucket holds.
5. If S3 data events are on, look for reads by the outside account.
6. Ask the bucket's owner whether the sharing was planned.
7. Escalate if nobody recognizes the account.

## Response actions

- Remove the statement from the policy. Leave the legitimate ones in place.
- Disable the credentials that made the change.
- Work out what was read, and treat it as leaked.
- Limit cross-account sharing with a resource control policy or an organization condition.

## Test evidence

The lab measured this scenario four times: detected in a median of 8.8 seconds and fixed in 11.5.

<!-- evidence:start -->
| Sample | Expected | Source |
|---|---|---|
| [Lab run: Stratus shares a bucket with an outside account](../../tests/data/s3_bucket_shared_externally/true_positive.json) | alert | real event from this repo's AWS lab, redacted |
| [Stratus shares a bucket with an outside account](../../tests/data/s3_bucket_shared_externally/true_positive.json) | alert | real, [Invictus IR aws_dataset](https://github.com/invictus-ir/aws_dataset) |
| [Lab run: Terraform lets CloudTrail write to its log bucket](../../tests/data/s3_bucket_shared_externally/false_positive.json) | no alert | real event from this repo's AWS lab, redacted |
| [Terraform sets the CloudTrail delivery policy](../../tests/data/s3_bucket_shared_externally/false_positive.json) | no alert | real, [Invictus IR aws_dataset](https://github.com/invictus-ir/aws_dataset) |

**AWS lab:** exercised, scenario `s3-backdoor`.
<!-- evidence:end -->
