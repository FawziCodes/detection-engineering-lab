# S3 bucket made public

A bucket policy or ACL now lets anyone on the internet reach a bucket.

<!-- facts:start -->
| | |
|---|---|
| **Platform** | AWS |
| **Level** | high |
| **ATT&CK** | [T1530](https://attack.mitre.org/techniques/T1530/) Data from Cloud Storage |
| **Type** | single event, status `test` |
| **Rule** | [Sigma](../../rules/sigma/aws/s3_bucket_public.yml) · [KQL](../../rules/sentinel/aws/s3_bucket_public.kql) · [SPL](../../rules/splunk/aws/s3_bucket_public.spl) |
<!-- facts:end -->

## ATT&CK technique and why it matters

Public buckets are behind many of the best-known cloud data leaks. Usually it is a mistake. Sometimes it is an
attacker choosing the simplest way to get data out. The response is the same either way: close it first.

Technique: [T1530 Data from Cloud Storage](https://attack.mitre.org/techniques/T1530/).

## Data source and required logging

CloudTrail management events, which every account records by default. They have to reach the SIEM:

- **Sentinel:** the Amazon Web Services S3 connector, table `AWSCloudTrail`.
- **Splunk:** the Splunk Add-on for AWS, sourcetype `aws:cloudtrail`.

## Detection logic in plain English

Any of these:

- `PutBucketPolicy` with a statement that has `Effect: Allow` and everyone (`*`) as the principal.
- `PutBucketAcl` with a canned ACL of `public-read`, `public-read-write` or `authenticated-read`.
- `PutBucketAcl` with a grant to the `AllUsers` or `AuthenticatedUsers` group.

The first one has a trap. Many good policies contain a statement that **denies** everyone who does not use TLS, with
`*` as the principal. Searching for `"Principal":"*"` flags those. The Sigma rule therefore wants *Allow* and `*`
in the same statement, using a regular expression. The KQL and SPL versions go further and evaluate each statement
by itself.

**Blind spots:** turning off Block Public Access is a separate call that this rule does not read. Objects can also be
shared one by one with object ACLs or presigned URLs.

## False positives and tuning

Buckets that are meant to be public, such as website assets. Allow them by bucket name.

A policy that allows everyone but limits them with a condition (a VPC endpoint, an organization ID) is not public.
The `Condition` column shows it, so an analyst can close those quickly.

## Triage steps

1. Look at `Outcome`. With Block Public Access on, AWS refuses the change with `AccessDenied`.
2. Read `Exposure` and `Condition`. Is it open to everyone, or only through a condition?
3. Check whether the bucket is public right now. AWS shows this in the S3 console and in IAM Access Analyzer.
4. Find out what is in the bucket, and who owns it.
5. If S3 data events or access logs are on, look for downloads from unknown addresses.
6. Ask the person who made the change what they wanted to achieve.
7. Escalate if the bucket holds anything that should not be public.

## Response actions

- Turn on Block Public Access for the bucket. That closes it at once without touching the policy.
- Then correct the policy or ACL.
- Work out how long it was open and what was read. That decides whether anyone has to be notified.
- Turn on Block Public Access for the whole account if nothing in it needs to be public.

## Test evidence

The first two false positives are real events. The third is the policy that this repo's own lab puts on its log
bucket, with the deny-without-TLS statement that trips simpler rules.

<!-- evidence:start -->
| Sample | Expected | Source |
|---|---|---|
| [Policy lets everyone read objects](../../tests/data/s3_bucket_public/true_positive.json) | alert | synthetic |
| [Same, written as AWS: * after the action](../../tests/data/s3_bucket_public/true_positive.json) | alert | synthetic |
| [Canned ACL public-read](../../tests/data/s3_bucket_public/true_positive.json) | alert | synthetic |
| [ACL grant to AllUsers](../../tests/data/s3_bucket_public/true_positive.json) | alert | synthetic |
| [Terraform sets the CloudTrail delivery policy](../../tests/data/s3_bucket_public/false_positive.json) | no alert | real, [Invictus IR aws_dataset](https://github.com/invictus-ir/aws_dataset) |
| [Shared with one outside account, which is a different rule](../../tests/data/s3_bucket_public/false_positive.json) | no alert | real, [Invictus IR aws_dataset](https://github.com/invictus-ir/aws_dataset) |
| [Allow for a service plus a deny-everyone-without-TLS statement](../../tests/data/s3_bucket_public/false_positive.json) | no alert | synthetic |

**AWS lab:** not yet exercised in lab.
<!-- evidence:end -->
