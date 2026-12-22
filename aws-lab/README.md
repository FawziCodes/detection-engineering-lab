# AWS Attack → Detect → Auto-Remediate Lab

Imported with its history from [FawziCodes/aws-adr-lab](https://github.com/FawziCodes/aws-adr-lab). How each
scenario maps to a detection in this repo: [docs/aws-lab](../docs/aws-lab/README.md).

Real attacks ([Stratus Red Team](https://stratus-red-team.cloud)) against a sandbox AWS account, caught by two competing detection paths (CloudTrail → EventBridge rules vs. Amazon GuardDuty), fixed automatically by Lambda playbooks, with **time-to-detect** and **time-to-fix** measured for every scenario.


## Architecture

```mermaid
flowchart LR
    A["Stratus Red Team<br/>detonates a technique"] --> CT["CloudTrail<br/>logs every API call"]
    CT -->|seconds| FR["EventBridge rule<br/>matches the API call"]
    CT -->|minutes| GD["GuardDuty<br/>behavioural finding"]
    FR --> L["Lambda playbook<br/>(one per scenario)"]
    GD --> L
    L --> FIX["Remediate root cause:<br/>strip policy · restart logging · quarantine user"]
    L --> DB[("DynamoDB<br/>attack · detect · fix timestamps")]
    L --> SNS["SNS email alert"]
    DB --> RPT["report.py →<br/>TTD / TTR table + chart"]
```

A full narrative of the design and findings is in **[WRITEUP.md](WRITEUP.md)**.


## Results

<!-- RESULTS:START -->

Measured in a sandbox account (us-east-1). TTD = time to detect, TTR = time to fix. Each figure is the median of the runs recorded.

| Scenario | Fast path TTD<br>(CloudTrail→EventBridge) | GuardDuty TTD | Auto-remediation TTR |
|---|---|---|---|
| Public S3 bucket backdoor | 8.8s (n=4, 7.4–9.2) | **not detected** | 11.5s (n=4, 10.1–12.1) |
| CloudTrail logging disabled | 4.4s (n=5, 2.0–5.5) | 881.9s (n=3, 859.5–1020.1) | 6.8s (n=5, 2.4–7.9) |
| IAM privilege escalation | 2.4s (n=7, 1.5–2.9) | **not detected** | 5.1s (n=7, 2.0–5.7) |

**False positives:** 5 benign fast-path detection(s) — the rule fired on a legitimate change and the playbook found nothing untrusted to remove (these are excluded from the TTD/TTR figures above).

### What the numbers show

- The **fast path (CloudTrail → EventBridge) detects and fixes in seconds**, closing the window before damage spreads.
- **GuardDuty is far slower** where it fires at all (minutes vs seconds), and for the S3 backdoor it **never fired**: Stratus shares the bucket with a specific external account rather than making it public, so GuardDuty's anonymous-access finding never triggers. Only the fast path caught it.
- Takeaway: signature-style CloudTrail rules and behavioural detection (GuardDuty) are complementary — the fast path bounds your exposure time, GuardDuty widens coverage.

![Time-to-detect: fast path vs GuardDuty](docs/ttd_comparison.png)

<!-- RESULTS:END -->

## How it works

1. **Attack** — [Stratus Red Team](https://stratus-red-team.cloud) detonates a real technique in the sandbox.
2. **Detect** — two paths race: a fast **CloudTrail → EventBridge** rule (seconds) and **GuardDuty** findings (minutes). GuardDuty sees threats a single API call can't; the fast path bounds exposure time.
3. **Remediate** — a per-scenario **Lambda** playbook fixes the root cause (strips the bad bucket policy, restarts logging, quarantines the user), ignoring its own actions so it never loops.
4. **Measure** — every detection writes attack / detect / fix timestamps to DynamoDB; `report.py` turns them into the table and chart above.

Each playbook runs under its own least-privilege IAM role, with an explicit deny protecting your admin user. A scoped `redteam-attacker` role exists for realism (though Stratus's credential handling in CloudShell makes routing detonations through it unreliable, so attacks run as the lab operator).

## Scenarios

| Scenario | Stratus technique | Fast path | GuardDuty | Auto-fix |
|---|---|---|---|---|
| Public S3 | `s3-backdoor-bucket-policy` | `PutBucketPolicy` | blind spot (shared, not public) | strip untrusted statements + Block Public Access |
| Logging tamper | `cloudtrail-stop` | `StopLogging` | `CloudTrailLoggingDisabled` | restart logging |
| IAM privesc | `iam-create-admin-user`, `iam-update-user-login-profile` | `AttachUserPolicy`, `UpdateLoginProfile` | privesc findings | deny-all quarantine, detach policy, kill keys |

## Reproduce

You need an AWS account that holds nothing else, with admin access to it, plus
[OpenTofu](https://opentofu.org) 1.6 or later (Terraform works too). Everything runs in `us-east-1`.
Usage stays inside the AWS free tier for a short session, and GuardDuty is free for the first 30 days in
an account. After that it charges by log volume, so tear the lab down when you finish.

**1. Deploy**, from this folder:

```bash
aws login                                             # short-lived credentials, no access keys
cd terraform
cp terraform.tfvars.example terraform.tfvars          # your e-mail and your own admin ARN
tofu init && tofu apply
```

Confirm the SNS subscription in the mail AWS sends, or no alerts will arrive.

**2. Attack**, from AWS CloudShell in `us-east-1`:

```bash
git clone https://github.com/FawziCodes/detection-engineering-lab && cd detection-engineering-lab/aws-lab
./scripts/cloudshell/install-stratus.sh && source ~/.bashrc
./scripts/cloudshell/attack.sh aws.exfiltration.s3-backdoor-bucket-policy
./scripts/cloudshell/attack.sh aws.defense-evasion.cloudtrail-stop
./scripts/cloudshell/attack.sh aws.persistence.iam-create-admin-user
./scripts/cloudshell/attack.sh aws.privilege-escalation.iam-update-user-login-profile
```

Each run prints when the attack was detected and fixed, then removes what Stratus created.

**3. Measure**

```bash
./scripts/cloudshell/results.sh                        # every detection, including late GuardDuty rows
pip install matplotlib && python3 scripts/report.py README.md   # refresh the results and the chart
```

Run each scenario about five times for a stable median. GuardDuty lags 5 to 20 minutes, so look again later.

## Teardown

```bash
stratus status                    # in CloudShell: every technique should be COLD
cd terraform && tofu destroy      # where you deployed
```

Then check that nothing is left:

- **CloudTrail:** no trail named `adr-lab-trail`.
- **IAM:** no users named `malicious-iam-user` or `stratus-red-team-*`, and no `adr-lab-*` roles.
- **GuardDuty:** off in `us-east-1`.
- **S3:** no `adr-lab-trail-*` or `stratus-red-team-*` buckets.

The CloudTrail event history keeps the management events for 90 days after teardown, at no cost.

## Known limits

- `CreateLoginProfile` always counts as an attack. In a sandbox that is fine. In a real account it would lock
  out new users, so it needs an approval step or an exception for the onboarding role.
- Only `StopLogging` is fixed automatically. `DeleteTrail` and `UpdateTrail` are detected by
  [cloudtrail_tampering](../docs/detections/cloudtrail_tampering.md) but have no playbook.

## Tooling

Infrastructure is written in HCL and runs with **OpenTofu** (`tofu`), the open-source Terraform fork. The same files also work with Terraform.

## Safety rules for this repo

- Runs only in a **dedicated sandbox account**, region `us-east-1`.
- **No long-term AWS keys.** Authentication uses `aws login` (short-lived, auto-rotated credentials).
- Secrets are blocked twice: a local pre-commit hook (`git config core.hooksPath aws-lab/.githooks`) and a CI scan on every push.
- Terraform state and `.tfvars` never leave your machine.
- **Tear down after every session:** `tofu destroy`.


