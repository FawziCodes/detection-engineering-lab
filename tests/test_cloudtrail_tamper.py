import importlib
import os
import sys

import boto3
import pytest
from moto import mock_aws

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lambda", "remediator"))

TRAIL = "victim-trail"


@pytest.fixture
def env(monkeypatch):
    for k, v in {
        "AWS_DEFAULT_REGION": "us-east-1", "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing", "PLAYBOOK": "cloudtrail_tamper",
        "METRICS_TABLE": "", "SELF_ROLE_PREFIX": "adr-lab-", "DRY_RUN": "false",
    }.items():
        monkeypatch.setenv(k, v)
    with mock_aws():
        boto3.client("s3").create_bucket(Bucket="trail-logs")
        ct = boto3.client("cloudtrail")
        ct.create_trail(Name=TRAIL, S3BucketName="trail-logs")
        ct.start_logging(Name=TRAIL)
        import common
        importlib.reload(common)
        from playbooks import cloudtrail_tamper
        importlib.reload(cloudtrail_tamper)
        yield cloudtrail_tamper


def stop_event(name=TRAIL, actor="arn:aws:iam::123456789012:user/attacker"):
    return {"source": "aws.cloudtrail", "detail-type": "AWS API Call via CloudTrail",
            "detail": {"eventSource": "cloudtrail.amazonaws.com", "eventName": "StopLogging",
                       "eventTime": "2026-12-20T08:00:00Z", "eventID": "x",
                       "userIdentity": {"arn": actor}, "requestParameters": {"name": name}}}


def is_logging(name=TRAIL):
    return boto3.client("cloudtrail").get_trail_status(Name=name)["IsLogging"]


def test_restarts_a_stopped_trail(env):
    boto3.client("cloudtrail").stop_logging(Name=TRAIL)
    result = env.handler(stop_event(), None)
    assert is_logging()
    assert "logging restarted and verified" in result["actions"][0]


def test_accepts_trail_arn(env):
    arn = boto3.client("cloudtrail").describe_trails()["trailList"][0]["TrailARN"]
    boto3.client("cloudtrail").stop_logging(Name=TRAIL)
    env.handler(stop_event(name=arn), None)
    assert is_logging()


def test_guardduty_path_scans_all_trails(env):
    boto3.client("cloudtrail").stop_logging(Name=TRAIL)
    event = {"source": "aws.guardduty", "detail-type": "GuardDuty Finding",
             "detail": {"type": "Stealth:IAMUser/CloudTrailLoggingDisabled", "id": "f1",
                        "service": {"eventFirstSeen": "2026-12-20T08:00:00Z"}}}
    env.handler(event, None)
    assert is_logging()


def test_already_logging_is_a_no_op(env):
    result = env.handler(stop_event(), None)
    assert result["actions"] == [f"{TRAIL}: already logging"]
