#!/usr/bin/env python3
"""Scaffold a detection: Sigma rule, KQL, SPL, write-up and test samples.

    python scripts/new_rule.py aws kms_key_deletion --title "KMS Key Scheduled for Deletion" \\
        --technique T1485

The files are complete enough to lint and fail loudly where a human has to write something.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import uuid
from datetime import date

from _common import DOCS, PLATFORMS, ROOT, RULES, TEST_DATA, load_attack

LOGSOURCE = {
    "windows": ("product: windows\n  service: security", "SecurityEvent", "native", "windows",
                "XmlWinEventLog", "wineventlog"),
    "entra": ("product: azure\n  service: signinlogs", "SigninLogs", "native", "azure",
              "azure:monitor:aad", "entra_signin"),
    "m365": ("product: m365\n  service: exchange", "OfficeActivity", "native", "o365",
             "o365:management:activity", "native"),
    "aws": ("product: aws\n  service: cloudtrail", "AWSCloudTrail", "awscloudtrail", "aws",
            "aws:cloudtrail", "native"),
}  # fmt: skip

SIGMA = """title: {title}
id: {id}
status: experimental
description: |
  TODO what this detects and why it matters.
references:
  - https://attack.mitre.org/techniques/{url}/
author: Fawzi Rabah
date: {today}
tags:
{tags}
logsource:
  {logsource}
detection:
  selection:
    TODO_field: 'TODO'
  condition: selection
falsepositives:
  - TODO
level: medium
"""
KQL = """// {title}
// sigma: {id}
// hand-tuned: TODO say what the tuning adds and why
// entities: Account -> TODO, IP -> TODO
let lookback = 1h;
{table}
| where TimeGenerated > ago(lookback)
// sigma:begin {kpipe}
// sigma:end
| project TimeGenerated
| sort by TimeGenerated desc
"""
SPL = """```{title}
sigma: {id}
hand-tuned: TODO say what the tuning adds and why```
index={index} sourcetype={sourcetype}
```sigma:begin {spipe}```
```sigma:end```
| table _time
| sort - _time
"""
DOC = """# {title}

TODO one sentence.

## ATT&CK technique and why it matters

## Data source and required logging

## Detection logic in plain English

## False positives and tuning

## Triage steps

1. TODO

## Response actions

## Test evidence
"""


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("platform", choices=PLATFORMS)
    ap.add_argument("slug", help="file name in snake_case")
    ap.add_argument("--title", required=True)
    ap.add_argument("--technique", required=True, action="append", help="ATT&CK ID, repeatable")
    args = ap.parse_args()

    if not re.fullmatch(r"[a-z0-9_]{10,60}", args.slug):
        sys.exit("slug: 10 to 60 characters, lower case, digits and underscores")
    attack = load_attack()
    renamed = {old: new for new, olds in attack["formerly"].items() for old in olds}
    for t in args.technique:
        if t not in attack["techniques"]:
            hint = f", now {renamed[t]}" if t in renamed else ""
            sys.exit(f"{t} is not a current ATT&CK technique{hint}")

    tactics = [x for t in args.technique for x in attack["techniques"][t]["tactics"]]
    tags = [f"attack.{x}" for x in dict.fromkeys(tactics)]
    tags += [f"attack.{t.lower()}" for t in args.technique]
    logsource, table, kpipe, index, sourcetype, spipe = LOGSOURCE[args.platform]
    ctx = {
        "title": args.title, "id": uuid.uuid4(), "today": date.today(), "logsource": logsource,
        "tags": "\n".join(f"  - {t}" for t in tags), "url": args.technique[0].replace(".", "/"),
        "table": table, "kpipe": kpipe, "index": index, "sourcetype": sourcetype, "spipe": spipe,
    }  # fmt: skip
    sample = {
        "rule": args.slug,
        "cases": [
            {
                "name": "TODO",
                "provenance": {"kind": "synthetic", "source": None, "changes": "TODO"},
                "events": [{}],
            }
        ],
    }
    files = {
        RULES / "sigma" / args.platform / f"{args.slug}.yml": SIGMA.format(**ctx),
        RULES / "sentinel" / args.platform / f"{args.slug}.kql": KQL.format(**ctx),
        RULES / "splunk" / args.platform / f"{args.slug}.spl": SPL.format(**ctx),
        DOCS / f"{args.slug}.md": DOC.format(**ctx),
        TEST_DATA / args.slug / "true_positive.json": json.dumps(sample, indent=2) + "\n",
        TEST_DATA / args.slug / "false_positive.json": json.dumps(sample, indent=2) + "\n",
    }
    taken = [p for p in files if p.exists()]
    if taken:
        sys.exit(f"already exists: {taken[0].relative_to(ROOT)}")
    for path, text in files.items():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        print(f"created {path.relative_to(ROOT)}")
    print("Next: fill in every TODO, then run `make convert test coverage`.")


if __name__ == "__main__":
    main()
