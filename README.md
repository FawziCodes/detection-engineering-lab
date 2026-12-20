# AWS Attack → Detect → Auto-Remediate Lab

Real attacks ([Stratus Red Team](https://stratus-red-team.cloud)) against a sandbox AWS account, caught by two competing detection paths (CloudTrail → EventBridge rules vs. Amazon GuardDuty), fixed automatically by Lambda playbooks, with **time-to-detect** and **time-to-fix** measured for every scenario.

> 🚧 Work in progress. Full write-up and results coming.

## Status

| Slice | What | State |
|---|---|---|
| 1 | Foundation: CloudTrail, metrics table, alerts, secret guards | ✅ |
| 2 | Public S3 scenario, end to end | 🔨 |
| 3 | CloudTrail tampering scenario | ⏳ |
| 4 | IAM privilege escalation scenario | ⏳ |
| 5 | GuardDuty + leaked credentials scenario | ⏳ |
| 6 | Results report and write-up | ⏳ |

## Tooling

Infrastructure is written in HCL and runs with **OpenTofu** (`tofu`), the open-source Terraform fork. The same files also work with Terraform.

## Safety rules for this repo

- Runs only in a **dedicated sandbox account**, region `us-east-1`.
- **No long-term AWS keys.** Authentication uses `aws login` (short-lived, auto-rotated credentials).
- Secrets are blocked twice: a local pre-commit hook (gitleaks + file blocklist) and a CI scan on every push.
- Terraform state and `.tfvars` never leave your machine.
- **Tear down after every session:** `tofu destroy`.
