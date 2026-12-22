"""Playbook: S3 bucket exposed to the public or to an outside AWS account.

Attack it answers: Stratus `aws.exfiltration.s3-backdoor-bucket-policy`, which adds a
bucket-policy statement granting read access to an external account.

Fix (root cause, not just symptoms):
  1. Remove only the policy statements that grant access to "*" or to an untrusted
     account. Legitimate statements (service principals, our own account) stay.
  2. If something was exposed, or the guardrail itself was removed, enforce S3 Block
     Public Access so the bucket can't be made public again. This also neutralises
     public ACLs. A clean bucket is left as it is.
  3. Re-read the policy to verify nothing untrusted is left.
"""

import json
import os
import re

import boto3
from botocore.exceptions import ClientError

from common import run

TRUSTED_ACCOUNTS = {
    a.strip() for a in os.environ.get("TRUSTED_ACCOUNT_IDS", "").split(",") if a.strip()
}
ACCOUNT_RE = re.compile(r"(?<!\d)(\d{12})(?!\d)")


def extract(event: dict, source: str):
    d = event.get("detail", {})
    if source == "cloudtrail":
        if d.get("errorCode"):  # the attacker's call failed: nothing to fix
            return None
        bucket = (d.get("requestParameters") or {}).get("bucketName")
        if not bucket:
            return None
        return {
            "resource": bucket,
            "attack_time": d.get("eventTime"),
            "actor": (d.get("userIdentity") or {}).get("arn", ""),
            "trigger": d.get("eventName"),
            "event_id": d.get("eventID"),
        }
    if source == "guardduty":
        buckets = (d.get("resource") or {}).get("s3BucketDetails") or []
        if not buckets:
            return None
        return {
            "resource": buckets[0].get("name"),
            "attack_time": (d.get("service") or {}).get("eventFirstSeen"),
            "actor": "",
            "trigger": d.get("type"),
            "event_id": d.get("id"),
        }
    return None


def _aws_principals(statement: dict) -> list[str]:
    p = statement.get("Principal")
    if p == "*":
        return ["*"]
    if isinstance(p, dict):
        aws = p.get("AWS", [])
        return [aws] if isinstance(aws, str) else list(aws)
    return []


def is_untrusted(statement: dict) -> bool:
    """An Allow statement that lets "*" or an account outside TRUSTED_ACCOUNTS in."""
    if statement.get("Effect") != "Allow":
        return False
    for principal in _aws_principals(statement):
        if principal == "*":
            return True
        match = ACCOUNT_RE.search(principal)
        if match and match.group(1) not in TRUSTED_ACCOUNTS:
            return True
    return False


PUBLIC_GROUPS = (
    "http://acs.amazonaws.com/groups/global/AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers",
)


def _has_public_acl(s3, bucket: str) -> bool:
    grants = s3.get_bucket_acl(Bucket=bucket).get("Grants", [])
    return any(g.get("Grantee", {}).get("URI") in PUBLIC_GROUPS for g in grants)


def _get_policy(s3, bucket: str):
    try:
        return json.loads(s3.get_bucket_policy(Bucket=bucket)["Policy"])
    except ClientError as e:
        if e.response["Error"]["Code"] == "NoSuchBucketPolicy":
            return None
        raise


def remediate(ctx: dict) -> list[str]:
    s3 = boto3.client("s3")
    bucket = ctx["resource"]
    actions = []
    ctx["verdict"] = "benign"  # until we find something untrusted

    policy = _get_policy(s3, bucket)
    if policy:
        statements = policy.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        keep = [s for s in statements if not is_untrusted(s)]
        removed = len(statements) - len(keep)
        if removed:
            ctx["verdict"] = "malicious"
        if removed and keep:
            policy["Statement"] = keep
            s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps(policy))
            actions.append(f"removed {removed} untrusted policy statement(s), kept {len(keep)}")
        elif removed:
            s3.delete_bucket_policy(Bucket=bucket)
            actions.append(f"deleted bucket policy ({removed} untrusted statement(s), nothing else)")
        else:
            actions.append("bucket policy already clean")

    if ctx.get("trigger") == "PutBucketAcl" and _has_public_acl(s3, bucket):
        ctx["verdict"] = "malicious"
        actions.append("bucket ACL grants public access")

    guardrail_removed = ctx.get("trigger") == "DeleteBucketPublicAccessBlock"
    from_guardduty = str(ctx.get("trigger", "")).startswith("Policy:S3/")
    if ctx["verdict"] == "benign" and not guardrail_removed and not from_guardduty:
        actions.append("nothing exposed, no change made")
        return actions

    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    actions.append("enforced Block Public Access")

    after = _get_policy(s3, bucket)
    leftover = [s for s in (after or {}).get("Statement", []) if is_untrusted(s)]
    if leftover:
        raise RuntimeError(f"verification failed: {len(leftover)} untrusted statement(s) remain")
    actions.append("verified: no untrusted statements remain")
    return actions


def handler(event, context):
    return run(event, extract, remediate)
