"""Playbook: IAM privilege escalation / persistence.

An attacker gave an IAM user admin rights or a console password.

Attacks it answers:
  - aws.persistence.iam-create-admin-user
      (CreateUser + AttachUserPolicy AdministratorAccess + CreateAccessKey, same instant)
  - aws.privilege-escalation.iam-update-user-login-profile
      (UpdateLoginProfile sets a console password on a user)

Root-cause fix, in this order, which closes the key-creation race:
  1. Quarantine the user with an inline DENY-ALL policy FIRST. An explicit deny beats
     every attached policy and every access key, old or new, so the user is dead the
     instant this lands -- even a key created microseconds after the attach is covered.
  2. Detach managed policies (e.g. AdministratorAccess).
  3. Deactivate every access key on the user.
  4. Delete the login profile (console password) if one exists.
  5. Verify: deny policy present, no managed policies left.

Chasing keys one at a time would lose the race (attacker makes key #2 while you kill
key #1). The deny-all is why order matters.
"""

import json
import os

import boto3
from botocore.exceptions import ClientError

from common import run

QUARANTINE_POLICY = "adr-lab-quarantine"
DENY_ALL = {
    "Version": "2012-10-17",
    "Statement": [{"Sid": "Quarantine", "Effect": "Deny", "Action": "*", "Resource": "*"}],
}

# Managed policies that count as privilege escalation when attached to a user.
PRIVILEGED = ("AdministratorAccess", "IAMFullAccess", "PowerUserAccess")

PROTECTED = {p.strip() for p in os.environ.get("PROTECTED_PRINCIPALS", "").split(",") if p.strip()}
ACCOUNT_ID = os.environ.get("ACCOUNT_ID", "")


def extract(event: dict, source: str):
    d = event.get("detail", {})
    if source == "cloudtrail":
        if d.get("errorCode"):  # the attacker's call failed: nothing to fix
            return None
        user = (d.get("requestParameters") or {}).get("userName")
        if not user:
            return None
        return {
            "resource": user,
            "attack_time": d.get("eventTime"),
            "actor": (d.get("userIdentity") or {}).get("arn", ""),
            "trigger": d.get("eventName"),
            "event_id": d.get("eventID"),
            "request": d.get("requestParameters") or {},
        }
    if source == "guardduty":
        rd = d.get("resource") or {}
        user = (rd.get("accessKeyDetails") or {}).get("userName")
        if not user:
            return None
        return {
            "resource": user,
            "attack_time": (d.get("service") or {}).get("eventFirstSeen"),
            "actor": "",
            "trigger": d.get("type"),
            "event_id": d.get("id"),
            "request": {},
        }
    return None


def _is_privileged_attach(request: dict) -> bool:
    arn = request.get("policyArn", "")
    return any(p in arn for p in PRIVILEGED)


def _is_protected(user: str) -> bool:
    return f"arn:aws:iam::{ACCOUNT_ID}:user/{user}" in PROTECTED


def remediate(ctx: dict) -> list[str]:
    iam = boto3.client("iam")
    user = ctx["resource"]
    trigger = ctx.get("trigger", "")
    request = ctx.get("request", {})

    # An AttachUserPolicy of a harmless policy is normal admin activity, not an attack.
    if trigger == "AttachUserPolicy" and not _is_privileged_attach(request):
        ctx["verdict"] = "benign"
        return [f"{user}: attached non-privileged policy, no action"]

    # Safety backstop (the IAM role also denies this at the AWS level): never touch
    # your own admin user, even if an attack targets it. In production: page a human.
    if _is_protected(user):
        ctx["verdict"] = "benign"
        return [f"{user}: protected principal, refusing to modify (alert a human instead)"]

    ctx["verdict"] = "malicious"
    actions = []

    # 1. Quarantine FIRST -- this is the race fix.
    iam.put_user_policy(
        UserName=user, PolicyName=QUARANTINE_POLICY, PolicyDocument=json.dumps(DENY_ALL)
    )
    actions.append("applied deny-all quarantine policy")

    # 2. Detach managed policies.
    attached = iam.list_attached_user_policies(UserName=user).get("AttachedPolicies", [])
    for p in attached:
        iam.detach_user_policy(UserName=user, PolicyArn=p["PolicyArn"])
    if attached:
        names = ", ".join(p["PolicyName"] for p in attached)
        actions.append(f"detached {len(attached)} managed policy(ies): {names}")

    # 3. Deactivate every access key (covers one created alongside the attach).
    keys = iam.list_access_keys(UserName=user).get("AccessKeyMetadata", [])
    for k in keys:
        iam.update_access_key(UserName=user, AccessKeyId=k["AccessKeyId"], Status="Inactive")
    if keys:
        actions.append(f"deactivated {len(keys)} access key(s)")

    # 4. Remove console password if present.
    try:
        iam.delete_login_profile(UserName=user)
        actions.append("deleted login profile (console password)")
    except ClientError as e:
        if e.response["Error"]["Code"] != "NoSuchEntity":
            raise

    # 5. Verify.
    if iam.list_attached_user_policies(UserName=user).get("AttachedPolicies", []):
        raise RuntimeError("verification failed: managed policy still attached")
    if QUARANTINE_POLICY not in iam.list_user_policies(UserName=user).get("PolicyNames", []):
        raise RuntimeError("verification failed: quarantine policy missing")
    actions.append("verified: quarantined, no managed policies remain")
    return actions


def handler(event, context):
    return run(event, extract, remediate)
