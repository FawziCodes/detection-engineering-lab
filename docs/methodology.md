# How a detection is built

Every rule in this repo goes through the same seven steps. This page says what each one produces, and what the checks
prove.

## 1. Idea

Start from a technique, not from a log field. Write down what the attacker has to do, which log records it, and what
normal activity looks like next to it. If normal and hostile look the same in that log, pick another log.

## 2. Sigma

`python scripts/new_rule.py <platform> <name> --title "<title>" --technique <ID>` creates the Sigma file, both queries,
the write-up and the two sample files. The Sigma rule holds the logic. Field names come from the product's own documentation or from a recorded event,
never from memory.

Some detections need more than one event: a password spray, repeated MFA prompts, a new user who becomes an
administrator. Those are Sigma correlation rules.

## 3. Convert

`make convert` compiles the Sigma rule with pySigma and writes the result between the `sigma:begin` and `sigma:end`
markers of the KQL and SPL files. Everything outside the markers is written by hand:

- which index or table, and how far back
- the columns an analyst needs first, renamed the same way in every query
- what Sigma cannot express, such as the speed between two sign-ins

Each query states this in its `hand-tuned:` line.

## 4. Tune

Look for what would fire every day, and exclude it as narrowly as possible: a full path and not a file name, an account
and not a department. Every exclusion is written in the rule, explained in the write-up, and guarded by a sample that
fails if the exclusion disappears.

The Windows rules were also replayed over 13,797 events from the OTRF Security-Datasets recordings
([`scripts/replay.py`](../scripts/replay.py)):

| Rule | Alerts | What they were |
|---|---|---|
| LSASS memory access | 46 | spread over 21 of the recordings, from 6,877 process-access events |
| Security log cleared | 27 | the log being cleared before a recording started |
| New service installed | 24 | 22 from attacks, 2 for one Defender driver |
| Encoded PowerShell | 19 | all from attacks |
| Suspicious scheduled task | 3 | out of 10 tasks created |

These are attack recordings from lab machines. They show that the exclusions hold there. They say little about the
noise in a company with a thousand laptops.

## 5. Test

Each rule has events it must catch and events it must ignore, in [`tests/data`](../tests/data). Real recorded events
come first. Where no public log exists, the event is written by hand and marked `synthetic`. The current split is on
the [coverage page](../coverage/coverage.md).

[`scripts/sigma_eval.py`](../scripts/sigma_eval.py) evaluates the Sigma logic against those events, correlations
included.

## 6. CI

Every push runs:

| Check | Catches |
|---|---|
| `sigma check` | invalid rules, revoked ATT&CK IDs |
| Conversion drift | a query that no longer matches its Sigma rule |
| KQL check | a wrong column, type or syntax, using Microsoft's parser and the real table schemas |
| SPL structure | unbalanced quotes or brackets, unknown commands, a search without an index |
| Rule tests | logic that misses an attack or fires on normal activity |
| SPL on test events | a search that misses its attack samples or alerts on the others |
| Splunk loader | a loader that breaks in PowerShell 7 or Windows PowerShell 5.1 |
| Dashboards | panels or saved searches that no longer match the rules |
| Coverage | a table, matrix or write-up that is out of date |
| AWS lab | Terraform errors, broken playbooks |
| gitleaks | secrets anywhere in the history |

## 7. Deploy

Sentinel analytics rules are created from the KQL files. Splunk gets all rules as one app. Both are described in
[`dashboards/README.md`](../dashboards/README.md). The coverage site is rebuilt on every push to `main`.

## What the tests prove, and what they do not

- They prove that the **Sigma logic** catches the sample attacks and ignores the sample noise.
- They prove that each **KQL query** is valid for the documented table schemas.
- They run each **SPL search** on the test events with a small runner written for this repo, not with Splunk itself. In
  December 2026 the same events were also loaded into a Splunk Enterprise trial on Windows. All 21 searches raised exactly
  the expected alerts, 47 in total. That run used test events, not real log sources.
- They do **not** run KQL against data. The compiled part follows from the tested Sigma logic. The hand-tuned part has been
  reviewed, not executed.
- They do **not** measure the false positive rate in a real environment. Run a new rule silently for two weeks before it
  pages anyone.
- "Tested" on the coverage page means the first point. It does not mean the technique is fully covered. Each write-up
  lists the blind spots.
