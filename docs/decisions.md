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
