"""Shared plumbing for every remediation playbook.

Each playbook supplies two functions:
  extract(event, source) -> dict | None   pull the target resource + attack time out of the event
  remediate(ctx)         -> list[str]     fix it, return human-readable actions taken

run() wraps them with: loop prevention, dry-run mode, timing, metrics, alerts.
"""

import datetime as dt
import json
import logging
import os
import uuid
from decimal import Decimal

import boto3

log = logging.getLogger()
log.setLevel(logging.INFO)

PLAYBOOK = os.environ.get("PLAYBOOK", "unknown")
METRICS_TABLE = os.environ.get("METRICS_TABLE", "")
ALERT_TOPIC_ARN = os.environ.get("ALERT_TOPIC_ARN", "")
DRY_RUN = os.environ.get("DRY_RUN", "false").lower() == "true"
# Our own Lambda roles are named "<project>-<playbook>": anything they do is not an attack.
SELF_ROLE_PREFIX = os.environ.get("SELF_ROLE_PREFIX", "")
PROTECTED_PRINCIPALS = {
    p.strip() for p in os.environ.get("PROTECTED_PRINCIPALS", "").split(",") if p.strip()
}


def now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso(t: dt.datetime) -> str:
    return t.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_time(s: str | None) -> dt.datetime | None:
    if not s:
        return None
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


def detection_source(event: dict) -> str:
    if event.get("source") == "aws.guardduty":
        return "guardduty"
    if event.get("detail-type") == "AWS API Call via CloudTrail":
        return "cloudtrail"
    return "unknown"


def is_self(actor_arn: str) -> bool:
    """True when the API call was made by one of our own remediation roles."""
    return bool(SELF_ROLE_PREFIX) and f":assumed-role/{SELF_ROLE_PREFIX}" in actor_arn


def _seconds(later: dt.datetime | None, earlier: dt.datetime | None):
    if later is None or earlier is None:
        return None
    return Decimal(str(round((later - earlier).total_seconds(), 3)))


def record(item: dict) -> None:
    if not METRICS_TABLE:
        return
    clean = {k: v for k, v in item.items() if v is not None}
    boto3.resource("dynamodb").Table(METRICS_TABLE).put_item(Item=clean)


def notify(item: dict) -> None:
    if not ALERT_TOPIC_ARN:
        return
    status = "REMEDIATED" if item.get("remediated_at") else "FAILED"
    subject = f"[adr-lab] {item['playbook']} {status}: {item['resource']}"[:100]
    body = json.dumps(item, indent=2, default=str)
    try:
        boto3.client("sns").publish(TopicArn=ALERT_TOPIC_ARN, Subject=subject, Message=body)
    except Exception:  # alerts must never break remediation
        log.exception("SNS publish failed")


def run(event: dict, extract, remediate) -> dict:
    received = now()
    source = detection_source(event)
    ctx = extract(event, source)

    if ctx is None:
        log.info("Event not actionable for %s; ignoring", PLAYBOOK)
        return {"status": "ignored"}
    if is_self(ctx.get("actor", "")):
        log.info("Change made by our own remediation role; ignoring to avoid a loop")
        return {"status": "ignored-self"}

    error = None
    if DRY_RUN:
        actions = ["DRY_RUN: detected, no changes made"]
    else:
        try:
            actions = remediate(ctx)
        except Exception as exc:  # record the failure, then re-raise so Lambda retries
            log.exception("Remediation failed")
            actions, error = [f"FAILED: {exc}"], exc
    finished = now()

    attack_time = parse_time(ctx.get("attack_time"))
    fixed = None if (error or DRY_RUN) else finished
    item = {
        "pk": "DETECTION",
        "sk": f"{iso(received)}#{source}#{uuid.uuid4().hex[:8]}",
        "playbook": PLAYBOOK,
        "source": source,
        "resource": ctx["resource"],
        "actor": ctx.get("actor"),
        "trigger": ctx.get("trigger"),
        "event_id": ctx.get("event_id"),
        "attack_time": iso(attack_time) if attack_time else None,
        "detected_at": iso(received),
        "remediated_at": iso(fixed) if fixed else None,
        "ttd_seconds": _seconds(received, attack_time),
        "ttr_seconds": _seconds(fixed, attack_time),
        "dry_run": DRY_RUN,
        # "malicious" = something was actually wrong and got fixed;
        # "benign" = the rule fired but nothing untrusted was found (e.g. a legit policy change).
        "verdict": ctx.get("verdict", "malicious"),
        "actions": actions,
    }
    log.info(json.dumps(item, default=str))
    record(item)
    if item["verdict"] != "benign":  # don't page anyone for false positives
        notify(item)

    if error:
        raise error
    return item
