import importlib
import json
import os
import sys

import boto3
import pytest
from moto import mock_aws

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "lambda", "remediator"))

ACCT = "123456789012"
ADMIN_ARN = f"arn:aws:iam::{ACCT}:policy/AdministratorAccess"
READONLY_ARN = f"arn:aws:iam::{ACCT}:policy/ReadOnlyAccess"
ATTACKER = "malicious-iam-user"
_ADMIN_DOC = '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'


def ensure_policy(name):
    """moto has no AWS-managed policies, so create a customer-managed one to attach."""
    iam = boto3.client("iam")
    try:
        return iam.create_policy(PolicyName=name, PolicyDocument=_ADMIN_DOC)["Policy"]["Arn"]
    except iam.exceptions.EntityAlreadyExistsException:
        return f"arn:aws:iam::{ACCT}:policy/{name}"


@pytest.fixture
def env(monkeypatch):
    for k, v in {
        "AWS_DEFAULT_REGION": "us-east-1", "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing", "PLAYBOOK": "iam_privesc",
        "METRICS_TABLE": "", "SELF_ROLE_PREFIX": "adr-lab-", "DRY_RUN": "false",
        "ACCOUNT_ID": ACCT, "PROTECTED_PRINCIPALS": f"arn:aws:iam::{ACCT}:user/LabAdmin",
    }.items():
        monkeypatch.setenv(k, v)
    with mock_aws():
        import common
        importlib.reload(common)
        from playbooks import iam_privesc
        importlib.reload(iam_privesc)
        yield iam_privesc


def attach_event(user=ATTACKER, policy=ADMIN_ARN,
                 actor="arn:aws:iam::123456789012:user/attacker", error=None):
    detail = {"eventSource": "iam.amazonaws.com", "eventName": "AttachUserPolicy",
              "eventTime": "2026-12-20T08:00:00Z", "eventID": "e1",
              "userIdentity": {"arn": actor},
              "requestParameters": {"userName": user, "policyArn": policy}}
    if error:
        detail["errorCode"] = error
    return {"source": "aws.iam", "detail-type": "AWS API Call via CloudTrail", "detail": detail}


def make_admin_user(name=ATTACKER, with_key=True, with_password=False):
    iam = boto3.client("iam")
    iam.create_user(UserName=name)
    iam.attach_user_policy(UserName=name, PolicyArn=ensure_policy("AdministratorAccess"))
    if with_key:
        iam.create_access_key(UserName=name)
    if with_password:
        iam.create_login_profile(UserName=name, Password="Tmp!Passw0rd123")
    return iam


def test_quarantines_admin_user_and_kills_keys(env):
    iam = make_admin_user()
    result = env.handler(attach_event(), None)

    assert result["verdict"] == "malicious" and result["remediated_at"]
    assert iam.list_attached_user_policies(UserName=ATTACKER)["AttachedPolicies"] == []
    assert "adr-lab-quarantine" in iam.list_user_policies(UserName=ATTACKER)["PolicyNames"]
    keys = iam.list_access_keys(UserName=ATTACKER)["AccessKeyMetadata"]
    assert keys and all(k["Status"] == "Inactive" for k in keys)


def test_deny_all_policy_is_total(env):
    make_admin_user()
    env.handler(attach_event(), None)
    doc = boto3.client("iam").get_user_policy(
        UserName=ATTACKER, PolicyName="adr-lab-quarantine")["PolicyDocument"]
    stmt = doc["Statement"][0]
    assert stmt["Effect"] == "Deny" and stmt["Action"] == "*" and stmt["Resource"] == "*"


def test_non_privileged_attach_is_benign(env):
    iam = boto3.client("iam")
    iam.create_user(UserName=ATTACKER)
    iam.attach_user_policy(UserName=ATTACKER, PolicyArn=ensure_policy("ReadOnlyAccess"))
    result = env.handler(attach_event(policy=READONLY_ARN), None)
    assert result["verdict"] == "benign"
    # untouched
    assert iam.list_user_policies(UserName=ATTACKER)["PolicyNames"] == []


def test_refuses_to_touch_protected_user(env):
    iam = make_admin_user(name="LabAdmin")
    result = env.handler(attach_event(user="LabAdmin"), None)
    assert result["verdict"] == "benign"
    assert "protected principal" in result["actions"][0]
    # LabAdmin keeps admin -- the playbook did not disarm the real user
    assert iam.list_attached_user_policies(UserName="LabAdmin")["AttachedPolicies"]


def test_update_login_profile_is_remediated(env):
    iam = make_admin_user(with_key=False, with_password=True)
    event = {"source": "aws.iam", "detail-type": "AWS API Call via CloudTrail",
             "detail": {"eventSource": "iam.amazonaws.com", "eventName": "UpdateLoginProfile",
                        "eventTime": "2026-12-20T08:00:00Z", "eventID": "e2",
                        "userIdentity": {"arn": "arn:aws:iam::123456789012:user/attacker"},
                        "requestParameters": {"userName": ATTACKER}}}
    result = env.handler(event, None)
    assert result["verdict"] == "malicious"
    with pytest.raises(iam.exceptions.NoSuchEntityException):
        iam.get_login_profile(UserName=ATTACKER)


def test_ignores_its_own_actions(env):
    make_admin_user()
    actor = f"arn:aws:sts::{ACCT}:assumed-role/adr-lab-iam-privesc/x"
    assert env.handler(attach_event(actor=actor), None)["status"] == "ignored-self"


def test_ignores_failed_calls(env):
    assert env.handler(attach_event(error="AccessDenied"), None)["status"] == "ignored"
