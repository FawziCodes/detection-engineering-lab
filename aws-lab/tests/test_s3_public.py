import importlib
import json
import os
import sys

import boto3
import pytest
from moto import mock_aws

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lambda", "remediator"))

OWN = "123456789012"
ATTACKER = "193672423079"  # the external account Stratus uses
BUCKET = "victim-bucket"


@pytest.fixture
def env(monkeypatch):
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("PLAYBOOK", "s3_public")
    monkeypatch.setenv("METRICS_TABLE", "metrics")
    monkeypatch.setenv("TRUSTED_ACCOUNT_IDS", OWN)
    monkeypatch.setenv("SELF_ROLE_PREFIX", "adr-lab-")
    monkeypatch.setenv("DRY_RUN", "false")
    with mock_aws():
        boto3.client("s3").create_bucket(Bucket=BUCKET)
        boto3.client("dynamodb").create_table(
            TableName="metrics",
            KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"},
                       {"AttributeName": "sk", "KeyType": "RANGE"}],
            AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"},
                                  {"AttributeName": "sk", "AttributeType": "S"}],
            BillingMode="PAY_PER_REQUEST",
        )
        import common
        importlib.reload(common)
        from playbooks import s3_public
        importlib.reload(s3_public)
        yield s3_public


def stmt(sid, principal):
    return {"Sid": sid, "Effect": "Allow", "Principal": principal,
            "Action": "s3:GetObject", "Resource": f"arn:aws:s3:::{BUCKET}/*"}


def put_policy(*statements):
    boto3.client("s3").put_bucket_policy(
        Bucket=BUCKET, Policy=json.dumps({"Version": "2012-10-17", "Statement": list(statements)}))


def event(actor="arn:aws:iam::123456789012:user/attacker", error=None):
    detail = {"eventSource": "s3.amazonaws.com", "eventName": "PutBucketPolicy",
              "eventTime": "2026-12-20T08:00:00Z", "eventID": "abc",
              "userIdentity": {"arn": actor}, "requestParameters": {"bucketName": BUCKET}}
    if error:
        detail["errorCode"] = error
    return {"source": "aws.s3", "detail-type": "AWS API Call via CloudTrail", "detail": detail}


def block_public_access():
    s3 = boto3.client("s3")
    try:
        return s3.get_public_access_block(Bucket=BUCKET)["PublicAccessBlockConfiguration"]
    except s3.exceptions.ClientError:
        return None


def named(name):
    e = event()
    e["detail"]["eventName"] = name
    return e


def policy_sids():
    s3 = boto3.client("s3")
    try:
        return [s["Sid"] for s in json.loads(s3.get_bucket_policy(Bucket=BUCKET)["Policy"])["Statement"]]
    except s3.exceptions.ClientError:
        return None


def test_removes_only_the_backdoor_statement(env):
    put_policy(stmt("Legit", {"AWS": f"arn:aws:iam::{OWN}:root"}),
               stmt("Backdoor", {"AWS": f"arn:aws:iam::{ATTACKER}:root"}))
    result = env.handler(event(), None)
    assert policy_sids() == ["Legit"]
    assert result["verdict"] == "malicious"
    assert result["remediated_at"] and result["ttr_seconds"] is not None
    pab = boto3.client("s3").get_public_access_block(Bucket=BUCKET)["PublicAccessBlockConfiguration"]
    assert all(pab.values())


def test_deletes_policy_when_everything_is_untrusted(env):
    put_policy(stmt("Public", "*"))
    env.handler(event(), None)
    assert policy_sids() is None


def test_service_principals_are_kept(env):
    put_policy(stmt("CloudTrail", {"Service": "cloudtrail.amazonaws.com"}))
    result = env.handler(event(), None)
    assert policy_sids() == ["CloudTrail"]
    assert "bucket policy already clean" in result["actions"]
    assert result["verdict"] == "benign"


def test_ignores_its_own_changes(env):
    put_policy(stmt("Backdoor", {"AWS": f"arn:aws:iam::{ATTACKER}:root"}))
    result = env.handler(event(actor=f"arn:aws:sts::{OWN}:assumed-role/adr-lab-s3-public/x"), None)
    assert result["status"] == "ignored-self"
    assert policy_sids() == ["Backdoor"]


def test_ignores_failed_attack_calls(env):
    assert env.handler(event(error="AccessDenied"), None)["status"] == "ignored"


def test_records_timing_in_dynamodb(env):
    put_policy(stmt("Backdoor", {"AWS": [f"arn:aws:iam::{ATTACKER}:root"]}))
    env.handler(event(), None)
    items = boto3.resource("dynamodb").Table("metrics").scan()["Items"]
    assert len(items) == 1
    assert items[0]["source"] == "cloudtrail" and items[0]["attack_time"] == "2026-12-20T08:00:00.000Z"


def test_clean_policy_leaves_the_bucket_alone(env):
    put_policy(stmt("CloudTrail", {"Service": "cloudtrail.amazonaws.com"}))
    result = env.handler(event(), None)
    assert result["verdict"] == "benign"
    assert block_public_access() is None


def test_public_acl_is_malicious_and_closed(env):
    boto3.client("s3").put_bucket_acl(Bucket=BUCKET, ACL="public-read")
    result = env.handler(named("PutBucketAcl"), None)
    assert result["verdict"] == "malicious"
    assert all(block_public_access().values())


def test_private_acl_is_benign(env):
    result = env.handler(named("PutBucketAcl"), None)
    assert result["verdict"] == "benign"
    assert block_public_access() is None


def test_removed_guardrail_is_restored(env):
    env.handler(named("DeleteBucketPublicAccessBlock"), None)
    assert all(block_public_access().values())
