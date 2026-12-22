#!/usr/bin/env python3
"""Export the AWS lab's own CloudTrail events, redacted, for use as test samples.

Run it in AWS CloudShell (us-east-1), the same place the attacks were run from:

    python3 export_lab_events.py

It only reads: sts:GetCallerIdentity and cloudtrail:LookupEvents, which serves the free 90-day event
history. That history exists without a trail, so this works after the lab has been torn down. Nothing
leaves your account. The result is a local file, lab-events.json, with account IDs, user names, IP
addresses, key IDs and mail addresses replaced. Read it before you share it.
"""

from __future__ import annotations

import json
import re
import sys
import time
from collections import Counter

LAB_MARKERS = ("stratus", "adr-lab", "malicious-iam-user")
# event name -> keep it only if it mentions the lab
EVENTS = {
    "PutBucketPolicy": True, "DeleteBucketPolicy": True, "PutBucketPublicAccessBlock": True,
    "PutBucketAcl": True, "StopLogging": True, "StartLogging": True, "DeleteTrail": True,
    "UpdateTrail": True, "CreateUser": True, "AttachUserPolicy": True, "DetachUserPolicy": True,
    "PutUserPolicy": True, "CreateAccessKey": True, "UpdateAccessKey": True,
    "CreateLoginProfile": True, "UpdateLoginProfile": True, "DeleteLoginProfile": True,
    "CreateDetector": False, "UpdateDetector": False, "DeleteDetector": False, "ConsoleLogin": False,
}  # fmt: skip
PER_EVENT = 6
OWN_ACCOUNT = "111122223333"
STRATUS_ACCOUNT = "193672423079"  # hard-coded in Stratus Red Team, public, and part of the attack
OTHER_ACCOUNT = "999988887777"


def redact(event: dict, own_account: str) -> dict:
    """Replace everything that identifies the account, the person or the place."""
    names = set()

    def collect(identity: dict) -> None:
        arn = str(identity.get("arn", ""))
        for name in (identity.get("userName"), arn.rsplit("/", 1)[-1] if "/" in arn else None):
            if name and not any(m in name for m in (*LAB_MARKERS, "redteam")):
                names.add(name)

    collect(event.get("userIdentity") or {})
    text = json.dumps(event)
    for name in sorted(names, key=len, reverse=True):
        text = re.sub(rf"(?<![\w-]){re.escape(name)}(?![\w-])", "lab-operator", text)
    text = text.replace(own_account, OWN_ACCOUNT)
    text = re.sub(
        r"(?<![\w-])\d{12}(?![\w-])",
        lambda m: m[0] if m[0] in (OWN_ACCOUNT, STRATUS_ACCOUNT) else OTHER_ACCOUNT,
        text,
    )
    text = re.sub(r"\b(AKIA|ASIA|AIDA|AROA|ANPA)[A-Z0-9]{8,}\b", r"\1-REDACTED", text)
    text = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "203.0.113.10", text)
    text = re.sub(r"\b(?:[0-9a-fA-F]{1,4}:){3,7}[0-9a-fA-F:]{1,}\b", "2001:db8::10", text)
    text = re.sub(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", "user@example.com", text)
    out = json.loads(text)
    out.pop("x-amz-id-2", None)
    if isinstance(out.get("additionalEventData"), dict):
        out["additionalEventData"].pop("x-amz-id-2", None)
    return out


def fetch(client, name: str, lab_only: bool) -> list[dict]:
    found = []
    pages = client.get_paginator("lookup_events").paginate(
        LookupAttributes=[{"AttributeKey": "EventName", "AttributeValue": name}],
        PaginationConfig={"MaxItems": 300},
    )
    for page in pages:
        for item in page["Events"]:
            raw = item["CloudTrailEvent"]
            if not lab_only or any(m in raw for m in LAB_MARKERS):
                found.append(json.loads(raw))
        time.sleep(0.6)  # LookupEvents allows two calls a second
        if len(found) >= PER_EVENT * 4:
            break
    # Prefer the attack itself over Terraform's setup and teardown.
    found.sort(key=lambda e: "stratus-red-team" not in e.get("userAgent", ""))
    return found[:PER_EVENT]


def main() -> None:
    import boto3  # only here, so the redaction can be tested without it

    session = boto3.Session(region_name="us-east-1")
    account = session.client("sts").get_caller_identity()["Account"]
    client = session.client("cloudtrail")
    events = []
    for name, lab_only in EVENTS.items():
        got = fetch(client, name, lab_only)
        events += [redact(e, account) for e in got]
        print(f"{name:28} {len(got)}")
    text = json.dumps(events, indent=1)
    if account in text:
        sys.exit("account ID still present, nothing written")
    with open("lab-events.json", "w", encoding="utf-8") as f:
        f.write(text)
    print(f"\n{len(events)} events in lab-events.json ({len(Counter(e['eventName'] for e in events))} kinds)")


if __name__ == "__main__":
    main()
