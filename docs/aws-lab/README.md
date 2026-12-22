# Attack, detect, fix: the AWS lab

Three real attacks against a sandbox AWS account. Each one is watched by two detectors and undone by a Lambda
function within seconds. This page follows every scenario from the attacker's call to the result, and links each to
the SIEM detections in this repo.

The code is in [`aws-lab/`](../../aws-lab). What it contained when it was imported is in the
[inventory](inventory.md), and the original narrative is in [WRITEUP.md](../../aws-lab/WRITEUP.md).

## The lab as built

```mermaid
flowchart LR
    SRT["Stratus Red Team<br/>run from CloudShell"] -->|API calls| AWS["AWS account<br/>us-east-1"]
    AWS --> CT["CloudTrail"]
    CT -->|seconds| EB["EventBridge rule<br/>one per scenario"]
    CT -->|minutes| GD["GuardDuty finding"]
    GD --> EB2["EventBridge rule"]
    EB --> L["Lambda playbook<br/>own least-privilege role"]
    EB2 --> L
    L -->|fix| AWS
    L --> DB[("DynamoDB<br/>attack, detect, fix times")]
    L --> SNS["SNS e-mail"]
    EB -.->|undeliverable| DLQ["SQS dead-letter queue"]
    CT -.->|same events| SIEM["Sentinel / Splunk<br/>rules in this repo"]
```

The dashed line to the SIEM is what this repo adds. The lab itself does not deploy a SIEM.

## Results

Medians from the recorded runs. The ranges are in the [lab README](../../aws-lab/README.md#results).

| Scenario | Detected, EventBridge | Detected, GuardDuty | Fixed |
|---|---|---|---|
| S3 bucket backdoor | 8.8 s (n=4) | not detected | 11.5 s |
| CloudTrail stopped | 4.4 s (n=5) | 881.9 s (n=3) | 6.8 s |
| IAM privilege escalation | 2.4 s (n=7) | not detected | 5.1 s |

![Time to detect, EventBridge against GuardDuty](../../aws-lab/docs/ttd_comparison.png)

The samples are small, GuardDuty's most of all, so read these as an indication. The gap between seconds and minutes
is the finding.

> **About the events below.** They are CloudTrail events from this lab's own runs on 20 December 2026, shortened. The
> account ID, user name, source IP and key IDs were replaced before they left the account. The full events are in
> [`tests/data`](../../tests/data), marked `lab`, and CI runs the rules against them.

## 1. S3 bucket backdoor

| Step | What happens |
|---|---|
| **Attack** | `aws.exfiltration.s3-backdoor-bucket-policy` adds a statement to a bucket policy that lets an outside AWS account read everything. The bucket never becomes public. |
| **CloudTrail** | `PutBucketPolicy` |
| **Native detection** | EventBridge matches `PutBucketPolicy`, `PutBucketAcl` and `DeleteBucketPublicAccessBlock`. The Lambda then checks whether a statement allows `*` or an account that is not trusted. |
| **SIEM detection** | [s3_bucket_shared_externally](../detections/s3_bucket_shared_externally.md): [Sigma](../../rules/sigma/aws/s3_bucket_shared_externally.yml) · [KQL](../../rules/sentinel/aws/s3_bucket_shared_externally.kql) · [SPL](../../rules/splunk/aws/s3_bucket_shared_externally.spl) |
| **Alert** | SNS mail with the subject `[adr-lab] s3_public REMEDIATED: <bucket>` |
| **Fix** | Remove only the untrusted statements, turn on Block Public Access, read the policy again to confirm. |
| **Result** | Detected in 8.8 s, fixed in 11.5 s. GuardDuty never fired. |

```json
{
  "eventTime": "2026-12-20T10:32:29Z",
  "eventSource": "s3.amazonaws.com",
  "eventName": "PutBucketPolicy",
  "userIdentity": { "type": "IAMUser", "userName": "lab-operator" },
  "userAgent": "[stratus-red-team_7421e727-...]",
  "requestParameters": {
    "bucketName": "stratus-red-team-bdbp-e4aa878f",
    "bucketPolicy": {
      "Statement": [{
        "Effect": "Allow",
        "Principal": { "AWS": "arn:aws:iam::193672423079:root" },
        "Action": ["s3:GetObject", "s3:GetBucketLocation", "s3:ListBucket"]
      }]
    }
  }
}
```

Eleven seconds later, at 10:32:40, the same trail shows the role `adr-lab-s3-public` calling
`PutBucketPublicAccessBlock` on that bucket.

This is the most useful result of the three. The rule everyone writes first looks for public buckets
([s3_bucket_public](../detections/s3_bucket_public.md)), and it stays silent here because nothing is public.

## 2. CloudTrail stopped

| Step | What happens |
|---|---|
| **Attack** | `aws.defense-evasion.cloudtrail-stop` stops a trail, so later steps leave no record in the log bucket. |
| **CloudTrail** | `StopLogging` |
| **Native detection** | EventBridge matches `StopLogging`. GuardDuty raises `Stealth:IAMUser/CloudTrailLoggingDisabled`. |
| **SIEM detection** | [cloudtrail_tampering](../detections/cloudtrail_tampering.md): [Sigma](../../rules/sigma/aws/cloudtrail_tampering.yml) · [KQL](../../rules/sentinel/aws/cloudtrail_tampering.kql) · [SPL](../../rules/splunk/aws/cloudtrail_tampering.spl) |
| **Alert** | SNS mail with the subject `[adr-lab] cloudtrail_tamper REMEDIATED: <trail>` |
| **Fix** | `StartLogging`, then check that the trail reports it is logging. |
| **Result** | Detected in 4.4 s, fixed in 6.8 s. GuardDuty needed about 15 minutes. |

```json
{
  "eventTime": "2026-12-20T10:34:45Z",
  "eventSource": "cloudtrail.amazonaws.com",
  "eventName": "StopLogging",
  "userIdentity": { "type": "IAMUser", "userName": "lab-operator" },
  "userAgent": "stratus-red-team_33d27e05-...",
  "requestParameters": { "name": "stratus-red-team-ct-stop-7014d1b7-trail" }
}
```

The SIEM rule is wider than the lab's. It also covers `DeleteTrail` and `UpdateTrail`, and it keeps failed attempts.

## 3. IAM privilege escalation

| Step | What happens |
|---|---|
| **Attack** | `aws.persistence.iam-create-admin-user` creates a user, makes it an administrator and creates an access key, all within a second. `aws.privilege-escalation.iam-update-user-login-profile` resets another user's console password. |
| **CloudTrail** | `CreateUser`, `AttachUserPolicy`, `CreateAccessKey`; `UpdateLoginProfile` |
| **Native detection** | EventBridge matches `AttachUserPolicy`, `UpdateLoginProfile` and `CreateLoginProfile`. The Lambda ignores policies that are not administrative. |
| **SIEM detection** | [iam_admin_policy_attached](../detections/iam_admin_policy_attached.md), [iam_access_key_for_other_user](../detections/iam_access_key_for_other_user.md), [iam_console_password_for_other_user](../detections/iam_console_password_for_other_user.md) |
| **Alert** | SNS mail with the subject `[adr-lab] iam_privesc REMEDIATED: <user>` |
| **Fix** | Deny-all inline policy first, then detach policies, deactivate keys and delete the console password. |
| **Result** | Detected in 2.4 s, fixed in 5.1 s. GuardDuty never fired. |

```json
{
  "eventTime": "2026-12-20T10:41:33Z",
  "eventSource": "iam.amazonaws.com",
  "eventName": "AttachUserPolicy",
  "userIdentity": { "type": "IAMUser", "userName": "lab-operator" },
  "userAgent": "stratus-red-team_456e8256-...",
  "requestParameters": {
    "userName": "malicious-iam-user",
    "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"
  }
}
```

The rest of that run, from the same trail:

| Time | Who | Call |
|---|---|---|
| 10:41:33 | Stratus | `CreateUser`, `AttachUserPolicy`, `CreateAccessKey` |
| 10:41:37 | `adr-lab-iam-privesc` | `PutUserPolicy` (deny all), `DetachUserPolicy` |
| 10:41:38 | `adr-lab-iam-privesc` | `UpdateAccessKey` (key set to inactive) |

The order of the fix matters. Deactivating the key you can see loses a race, because the attacker can create another
one a moment later. An explicit deny beats every allow and every key, including keys that do not exist yet.

## Detections the lab does not exercise

Root usage, public buckets, GuardDuty being disabled, and console logins without MFA have rules and tests here, but no
lab scenario. The detector was created and deleted by Terraform during setup and teardown, and both events serve as
test samples, but nobody attacked it. Their write-ups and the [coverage page](../../coverage/coverage.md) say "not yet exercised in lab".

## Why keep both kinds of detection

EventBridge and Lambda live inside the account and act in seconds. They see one event at a time. The SIEM rules are
slower, but they see every account next to the identity and endpoint logs, they keep history, and an analyst can work
with them. The lab limits the damage. The SIEM explains what happened.
