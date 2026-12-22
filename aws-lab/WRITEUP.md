# Attack → Detect → Auto-Remediate on AWS: build notes and findings

## Why I built this

Most cloud-security tutorials stop at "enable GuardDuty and move on." That skips the question that actually matters during an incident: once something bad happens, how long until it's noticed, and how long until it's fixed? I wanted numbers, not assurances.

So I built a sandbox where I attack my own AWS account with real adversary techniques, catch each attack two different ways, fix it automatically with no human in the loop, and time every step. The result is a pipeline — attack, detect, remediate — with a stopwatch on it.

## How it's put together

The blue-team side is all Terraform (OpenTofu, since HashiCorp's downloads are blocked in Lebanon): one CloudTrail trail, a DynamoDB table that stores timestamps, SNS email alerts, and a Lambda "playbook" per scenario, each under its own least-privilege role. The attacks come from [Stratus Red Team](https://stratus-red-team.cloud), run from CloudShell. A small Python script reads the DynamoDB table afterwards and turns the raw timestamps into the results table and chart.

Three scenarios, each a real Stratus technique: a public-S3 bucket backdoor, CloudTrail logging being switched off, and IAM privilege escalation (create an admin user, and reset a user's console password).

## The two detection paths, raced against each other

This is the core idea. Every attack is watched by two detectors at once:

- **Fast path** — a CloudTrail event flows to an EventBridge rule that matches a specific API call (`PutBucketPolicy`, `StopLogging`, `AttachUserPolicy`). It reacts in seconds, but it only knows what that one event tells it.
- **Smart path** — GuardDuty, which watches behaviour over time and spots things no single API call reveals. Slower, broader.

Running both against the same attacks is where the interesting results came from.

## What I found

**The fast path is fast, and that's the entire point.** IAM privilege escalation was detected in a median of 2.4 seconds and fully remediated in 5.1 (seven runs). Logging-tamper: detected in 4.4s, fixed in 6.8. The public-S3 backdoor: detected in 8.8s, fixed in 11.5. The attacker's window shrinks from "however long until a human happens to look" to a few seconds.

**GuardDuty is slow, and for some attacks it never fires at all.** On the logging-tamper scenario it did eventually produce a finding — but a median of 882 seconds later, roughly 15 minutes. By then the fast path had restarted logging about 200 times over. More striking: for the S3 backdoor, GuardDuty never fired. The reason is specific and worth knowing — Stratus shares the bucket with a particular external AWS account rather than making it public, and GuardDuty's `BucketAnonymousAccessGranted` finding only triggers on genuinely public buckets. A rule that watches `PutBucketPolicy` directly doesn't care about that distinction; it caught every run. This isn't an argument against GuardDuty. It's the argument *for* running both: the fast path bounds your exposure time, GuardDuty widens what you can see.

**The IAM race condition, and why order of operations matters.** The create-admin-user technique does three things at almost the same instant: create the user, attach `AdministratorAccess`, and create an access key. The naive remediation — "deactivate the key you can see" — loses a race, because the attacker can mint another key a moment later. My playbook attaches an inline deny-all policy *first*. An explicit `Deny` beats any attached policy and any access key, whether it already exists or gets created a second later, so the user is neutralised the instant that policy lands. Only then does it detach the managed policy and deactivate keys. Getting that order right is the difference between a fix and a fix with a hole in it.

**Remediation that doesn't shoot itself or the operator.** Two failure modes I had to design against. First, a loop: the Lambda changes a bucket policy, which looks like a new `PutBucketPolicy` event, which would trigger the Lambda again — so the EventBridge rules exclude any action taken by the lab's own roles. Second, self-harm: a bug could quarantine my own admin user. That's blocked twice over, by a protected-principal check in the code and an explicit `Deny` in the IAM role itself.

**False positives are real, and I measured them.** Five fast-path detections across all runs were benign — mostly Stratus's warm-up creating a legitimate bucket policy that tripped the S3 rule. The playbook found nothing untrusted to remove, and a verdict field keeps those out of the timing figures. (During these runs it still switched on Block Public Access for the clean buckets. That has since been fixed: a clean bucket is left alone.) A detection system that never reports its own false positives isn't being honest.

## Things that surprised me

- **GuardDuty deduplicates findings.** Repeating the same attack updates one finding rather than creating new ones, which is why GuardDuty's sample count stays small (n=3) even after five fast-path runs.
- **Stratus's cleanup fought my remediation.** My quarantine policy blocked Stratus's own teardown, and because my playbook had already detached the admin policy, Stratus's "revert" step hit a 404 and gave up — leaking the IAM user so the next run failed with "already exists." I had to make teardown idempotent and strip my own policy before handing back.
- **A regional gotcha cost me an hour:** IAM is a global service, and its CloudTrail events only reach EventBridge in us-east-1. Deploy anywhere else and the IAM detection silently never fires.

## Limitations and what I'd do next

- **Sample sizes are small**, GuardDuty especially (n=3 for the one scenario it caught). The medians are indicative, not statistically tight.
- **No leaked-EC2-credential scenario yet.** That's the one case where GuardDuty is the *only* detector that works (`InstanceCredentialExfiltration`), so it's the most interesting gap. It needs a running EC2 instance, which is why I left it for a second pass.
- **Remediation is fully automatic.** A "propose, then approve via Slack" mode would be closer to how a real team runs this, trading a few seconds of latency for a human checkpoint.
- **Single account.** I deliberately avoided AWS Organizations to stay on the free plan; a real deployment would centralise findings across a multi-account org.

## Running it

See the [README](README.md) for the full deploy, attack, and measure loop. Everything runs inside AWS free-tier limits, and `tofu destroy` tears it all down afterwards.
