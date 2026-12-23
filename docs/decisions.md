# Decisions

Judgement calls made while building this repo, newest last. Each says what was chosen and why.

## 1. The compiled part of a query is generated, the rest is hand-tuned

Every KQL and SPL file needs hand-tuning: time scoping, projected columns, entity mapping. If a
"hand-tuned" mark switched the drift check off, the check would cover nothing. So each query keeps
its compiled core between `sigma:begin` and `sigma:end` markers. `scripts/convert.py` owns that part
and CI fails if it differs from what the Sigma rule compiles to.

Some queries replace the compiled logic, for example to look at each statement of a bucket policy.
They carry a hash of the Sigma logic instead. When the logic changes, CI fails until someone reviews
the query and stamps it again.

## 2. pySigma 1.x

`pySigma-backend-kusto` 1.0.1 requires pySigma below 2.0. An unpinned install picks pySigma 2.x with
an older Kusto backend that does not import. `requirements.txt` pins a set that works together.

## 3. The KQL is checked with Microsoft's parser

`tools/kql/check.js` runs the Kusto language service (the parser behind the Azure portal editor) over
every query with the real table schemas loaded. A misspelled column fails CI. The schemas come from
pySigma-backend-kusto, which generates them from Microsoft's table reference. This proves syntax,
names and types. It does not run the query on data.

SPL has no offline parser, so `scripts/check_spl.py` only checks structure.

## 4. Two Sigma validators are off

- `d3_fendtag` downloads the D3FEND ontology on every run, and no rule here has a D3FEND tag.
- `number_as_string` objects to `ResultType: '50126'`. The column is a string in `SigninLogs`, so the
  value has to be one too.

## 5. ATT&CK IDs follow the current release

ATT&CK v19 split Defense Evasion into Stealth and Defense Impairment, and some techniques were
renumbered. `sigma check` rejects the revoked IDs, so the rules use the new ones.

| Before | Now | Rules |
|---|---|---|
| T1562.008 | T1685.002 Disable or Modify Cloud Log | CloudTrail tampering |
| T1562.001 | T1685 Disable or Modify Tools | GuardDuty disabled |
| T1070.001 | T1685.005 Clear Windows Event Logs | Security log cleared |

The old IDs are shown next to the new ones in the write-ups and on the coverage page.

## 6. Real events first, synthetic ones labelled

Test samples come from public datasets where a real event exists: OTRF Security-Datasets, EVTX-ATTACK-SAMPLES, the
Stratus Red Team detonation logs and two Invictus IR datasets. Some AWS cases are redacted events from this repo's own
lab. Each case names its source, and says what was changed.

No public `SigninLogs` export with a clear license turned up, so the three Entra ID rules use hand-written events.
They are labelled synthetic everywhere they are counted.

## 7. The lab is imported with `git subtree`

A subtree keeps the lab's twelve commits and works with a plain `git clone`. A submodule would leave visitors with an
empty folder. Before the import, the author's private e-mail address and an IAM user name were replaced throughout
the history. No account IDs, keys or real bucket names were in it.

## 8. Two bugs fixed in the S3 playbook

Found while reading the lab, reproduced with failing tests, then fixed. The fix has not been deployed.

- **A public ACL was fixed but labelled benign.** The rule fires on `PutBucketAcl`, but the verdict only looked at the
  bucket policy, so no alert went out. The playbook now reads the ACL. Its role gained `s3:GetBucketAcl`.
- **Clean buckets were changed.** Block Public Access was switched on after every event, also when nothing was wrong.
  The playbook now leaves a clean bucket alone. The lab's README and write-up claimed it already did, and both are
  corrected.

The measured results are not affected. They come from the bucket policy path, which works as before.

## 9. Three detections were added for the lab

The lab's S3 attack shares a bucket with one outside account. The listed "made public" rule should not fire on that,
and does not. The IAM scenario attaches an administrator policy and resets a console password, which no listed rule
covered. So there are 21 detections: the 18 planned and these three.

- `s3_bucket_shared_externally` (T1537)
- `iam_admin_policy_attached` (T1098.003)
- `iam_console_password_for_other_user` (T1098)

## 10. The lab's own CI moved to the root workflow

GitHub only runs workflows from the root `.github/workflows`. The lab's checks (format, validate, playbook tests,
secret scan) now run there, and the copy inside `aws-lab/` was removed.

## 11. The Splunk dashboard reads a summary index

A saved search keeps its results for a day or so, which is not enough for "alerts over time". Each scheduled search
therefore writes what it finds to an index called `detections`, with its level, tactic and technique attached. The
dashboard reads only that index, so it stays fast and can look back as far as the index keeps data.

The searches that look back a whole day run every hour and find the same activity again. The `detections` macro removes
those repeats.

## 12. The site is plain HTML from a Python script

Vite would add a second toolchain to build one table and one matrix. `scripts/build_site.py` reads `coverage.json` and the
write-ups and writes static pages. The pages work without JavaScript. The script only adds filters, tabs and copy buttons.

## 13. The Splunk demo replays test events, and its tests use a stand-in

Splunk cannot run in this repo's CI without accepting its license, so two things take its place there.
`tests/mini_spl.py` runs the searches on the replayed events, and `tests/fake_splunk.py` answers the loader. A manual run
in a real Splunk Enterprise trial gave the same result, 47 alerts from 21 rules.

Running all test events in one index, instead of rule by rule, turned up a bug. `local_admin_created` took the last time
an account joined Administrators. An account that was removed and added again hours later looked slow and raised no alert.
It now takes the first time.

The events are sent as JSON, while real Windows events arrive as XML. The app therefore reads JSON only for the host name
the loader uses. Windows and Entra fields are renamed to what the Splunk add-ons produce, and nothing is added.
