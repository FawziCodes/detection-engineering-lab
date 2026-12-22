# AWS lab inventory

What the existing lab ([FawziCodes/aws-adr-lab](https://github.com/FawziCodes/aws-adr-lab), commit
`c8b9fa4`) contains, read from its code, README and write-up. Nothing was deployed or run in AWS to
write this.

## At a glance

- One sandbox account, `us-east-1`, built with OpenTofu / Terraform.
- Attacks come from [Stratus Red Team](https://stratus-red-team.cloud), run from AWS CloudShell.
- Two detectors watch every attack: a CloudTrail → EventBridge rule and Amazon GuardDuty.
- One Lambda playbook per scenario fixes the problem, each with its own least-privilege role.
- DynamoDB stores attack, detection and fix times. SNS sends an e-mail alert.

## Scenarios

| | 1. S3 bucket backdoor | 2. CloudTrail stopped | 3. IAM privilege escalation |
|---|---|---|---|
| **Stratus technique** | `aws.exfiltration.s3-backdoor-bucket-policy` | `aws.defense-evasion.cloudtrail-stop` | `aws.persistence.iam-create-admin-user`, `aws.privilege-escalation.iam-update-user-login-profile` |
| **CloudTrail events the attack makes** | `PutBucketPolicy` | `StopLogging` | `CreateUser`, `AttachUserPolicy`, `CreateAccessKey`; `UpdateLoginProfile` |
| **EventBridge pattern** | `PutBucketPolicy`, `PutBucketAcl`, `DeleteBucketPublicAccessBlock` | `StopLogging` | `AttachUserPolicy`, `UpdateLoginProfile`, `CreateLoginProfile` |
| **GuardDuty pattern** | type starts with `Policy:S3/` | `Stealth:IAMUser/CloudTrailLoggingDisabled` | type starts with `PrivilegeEscalation:IAMUser/` or `Persistence:IAMUser/` |
| **Extra logic in the Lambda** | Statement allows `*` or an account that is not trusted | Trail is really stopped | Policy is AdministratorAccess, IAMFullAccess or PowerUserAccess |
| **Remediation** | Remove the untrusted statements, turn on Block Public Access, re-read the policy | `StartLogging`, then check the trail status | Deny-all inline policy first, then detach policies, deactivate keys, delete the console password, verify |
| **Time to detect, EventBridge** | 8.8 s median, n=4 | 4.4 s median, n=5 | 2.4 s median, n=7 |
| **Time to detect, GuardDuty** | not detected | 881.9 s median, n=3 | not detected |
| **Time to fix** | 11.5 s median | 6.8 s median | 5.1 s median |

All three EventBridge patterns skip failed calls (`errorCode` present) and anything done by the lab's
own `adr-lab-*` roles, so a fix cannot trigger itself.

## Evidence in the repo

| Evidence | Where | State |
|---|---|---|
| Results table with medians, ranges and run counts | `README.md` | present |
| Chart of detection times | `docs/ttd_comparison.png` | present |
| Narrative | `WRITEUP.md` | present |
| Playbook unit tests on a mocked AWS (moto) | `tests/` | present |
| Raw CloudTrail events from the runs | `tests/data`, cases marked `lab` | added later: 80 events exported and redacted, 14 used as samples |
| GuardDuty findings, SNS mails, console screenshots | none | **missing** |

## How the scenarios map to detections

| Scenario | Listed rule it matches | New rule it needs |
|---|---|---|
| 1. S3 bucket backdoor | None. The attack shares the bucket with one outside account, so rule 16 (made public) rightly stays silent. | S3 bucket policy grants access to an AWS account (T1537) |
| 2. CloudTrail stopped | 14. CloudTrail StopLogging / DeleteTrail / UpdateTrail | None |
| 3. IAM privilege escalation | 15. IAM access key created for a different user | Administrator policy attached (T1098.003); console password set for a different user (T1098) |

Not exercised by the lab: 13 root usage, 16 S3 made public, 17 GuardDuty disabled, 18 console login
without MFA.

## Bugs and mismatches found while reading

1. **The S3 playbook changes buckets it calls benign.** `s3_public.py` turns on Block Public Access
   for every event it handles, also when the policy was clean. The README says it took no action on
   the five benign detections.
2. **A public ACL is fixed but reported as benign.** The rule also fires on `PutBucketAcl` and
   `DeleteBucketPublicAccessBlock`, but the verdict only looks at the bucket policy. A real ACL attack
   would be closed by Block Public Access, with no alert sent and no row in the results.
3. **Any new console password triggers quarantine.** `CreateLoginProfile` has no benign path, so an
   admin onboarding a user would see that user locked out. Fine in a sandbox, worth saying out loud.

The first two are fixed in the imported copy, with tests ([decisions](../decisions.md), entry 8). The third is
documented as a limit in the lab README.

## Open questions

1. ~~Can the real CloudTrail events be exported?~~ Yes, done with `scripts/export_lab_events.py`. It is read-only,
   uses the free 90-day event history and redacts the result.
2. Are there screenshots anywhere of the SNS mail, a GuardDuty finding or the DynamoDB rows?
3. The IAM figures (n=7) combine two Stratus techniques. Is there a split per technique?
