#!/usr/bin/env python3
"""Export the AWS lab's own CloudTrail events, redacted, for use as test samples.

Run it in AWS CloudShell (us-east-1), the same place the attacks were run from:

    python3 export_lab_events.py

It only reads: sts:GetCallerIdentity and cloudtrail:LookupEvents, which serves the free 90-day event
history. That history exists without a trail, so this works after the lab has been torn down. Nothing
leaves your account. The result is a local file, lab-events.json, with account IDs, user names, IP
addresses, key IDs, mail addresses, MFA device names and session IDs replaced. Read it before you share it.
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
# Fields that name a device, a session or a resource, and that no rule reads.
OPAQUE = {
    "MFAIdentifier": f"arn:aws:iam::{OWN_ACCOUNT}:mfa/lab-mfa-device",
    "signInSessionArn": f"arn:aws:signin:us-east-1:{OWN_ACCOUNT}:session/redacted",
    "LoginTo": "https://console.aws.amazon.com/console/home",
    "clientToken": "redacted",
    "detectorId": "redacted-detector-id",
}


def people(events: list[dict]) -> set[str]:
    """User names of whoever made the calls. The lab's own roles and test users are not people."""
    names = set()
    for event in events:
        identity = event.get("userIdentity") or {}
        arn = str(identity.get("arn", ""))
        for name in (identity.get("userName"), arn.rsplit("/", 1)[-1] if "/" in arn else None):
            if name and not any(m in name for m in (*LAB_MARKERS, "redteam")):
                names.add(name)
    return names


def blank(node):
    """Replace the opaque fields wherever they sit in the event."""
    if isinstance(node, dict):
        return {k: OPAQUE[k] if k in OPAQUE and v else blank(v) for k, v in node.items()}
    return [blank(v) for v in node] if isinstance(node, list) else node


def redact(event: dict, own_account: str, names: set[str] | None = None) -> dict:
    """Replace everything that identifies the account, the person or the place."""
    text = json.dumps(blank(event))
    for name in sorted(people([event]) | (names or set()), key=len, reverse=True):
        # "jane" also hides in "jane_iphone", so an underscore or hyphen ends a name. The exception is a
        # name that is part of the lab's own names, like "lab", where only the whole word can go.
        part_of_lab = any(name.lower() in m for m in LAB_MARKERS)
        edge = r"[\w-]" if part_of_lab else "[A-Za-z0-9]"
        text = re.sub(rf"(?<!{edge}){re.escape(name)}(?!{edge})", "lab-operator", text, flags=re.I)
    # Devices and certificates are named by people, whatever field the ARN sits in.
    text = re.sub(r"(:iam::\d{12}:(?:mfa|sms-mfa|u2f)/)[^\"\s]+", r"\1lab-mfa-device", text)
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
    return pick(found)


def pick(found: list[dict]) -> list[dict]:
    """The attack itself, then the lab's own fixes, then Terraform's setup and teardown."""

    def is_attack(event: dict) -> bool:
        return "stratus-red-team" in event.get("userAgent", "")

    def is_fix(event: dict) -> bool:
        return ":assumed-role/adr-lab-" in str((event.get("userIdentity") or {}).get("arn"))

    fixes = [e for e in found if is_fix(e)][: PER_EVENT // 2]
    attacks = [e for e in found if is_attack(e)][: PER_EVENT - len(fixes)]
    rest = [e for e in found if e not in attacks and e not in fixes]
    return (attacks + fixes + rest)[:PER_EVENT]


def main() -> None:
    import boto3  # only here, so the redaction can be tested without it

    session = boto3.Session(region_name="us-east-1")
    account = session.client("sts").get_caller_identity()["Account"]
    client = session.client("cloudtrail")
    raw = []
    for name, lab_only in EVENTS.items():
        got = fetch(client, name, lab_only)
        raw += got
        print(f"{name:28} {len(got)}")
    names = people(raw)
    events = [redact(e, account, names) for e in raw]
    text = json.dumps(events, indent=1)
    if account in text:
        sys.exit("account ID still present, nothing written")
    for name in names:
        if len(name) > 3 and name.lower() in text.lower():
            print(f"CHECK: {name!r} still appears inside a longer word. Search the file for it.")
    with open("lab-events.json", "w", encoding="utf-8") as f:
        f.write(text)
    print(f"\n{len(events)} events in lab-events.json ({len(Counter(e['eventName'] for e in events))} kinds)")


if __name__ == "__main__":
    main()
