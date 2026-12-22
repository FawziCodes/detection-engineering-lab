"""Playbook: someone switched off CloudTrail logging (defense evasion).

Attack it answers: Stratus `aws.defense-evasion.cloudtrail-stop` (cloudtrail:StopLogging).

Fix: turn logging back on and verify the trail is recording again.
Attackers stop logging so later steps leave no trace, so this playbook is about
closing the blind window as fast as possible.
"""

import boto3

from common import run


def extract(event: dict, source: str):
    d = event.get("detail", {})
    if source == "cloudtrail":
        if d.get("errorCode"):
            return None
        trail = (d.get("requestParameters") or {}).get("name")
        if not trail:
            return None
        return {
            "resource": trail,
            "attack_time": d.get("eventTime"),
            "actor": (d.get("userIdentity") or {}).get("arn", ""),
            "trigger": d.get("eventName"),
            "event_id": d.get("eventID"),
        }
    if source == "guardduty":
        # GuardDuty's finding doesn't name the trail, so the fix scans for any stopped trail.
        return {
            "resource": "*",
            "attack_time": (d.get("service") or {}).get("eventFirstSeen"),
            "actor": "",
            "trigger": d.get("type"),
            "event_id": d.get("id"),
        }
    return None


def _client_for(trail: str):
    # A trail ARN carries its home region; StartLogging must be called there.
    region = trail.split(":")[3] if trail.startswith("arn:") else None
    return boto3.client("cloudtrail", region_name=region) if region else boto3.client("cloudtrail")


def _restart(trail: str) -> str:
    ct = _client_for(trail)
    if ct.get_trail_status(Name=trail)["IsLogging"]:
        return f"{trail}: already logging"
    ct.start_logging(Name=trail)
    if not ct.get_trail_status(Name=trail)["IsLogging"]:
        raise RuntimeError(f"verification failed: {trail} still not logging")
    return f"{trail}: logging restarted and verified"


def remediate(ctx: dict) -> list[str]:
    if ctx["resource"] != "*":
        actions = [_restart(ctx["resource"])]
    else:
        trails = boto3.client("cloudtrail").describe_trails(includeShadowTrails=False)["trailList"]
        actions = [_restart(t["TrailARN"]) for t in trails] or ["no trails found"]
    if all("already logging" in a for a in actions):
        ctx["verdict"] = "benign"
    return actions


def handler(event, context):
    return run(event, extract, remediate)
