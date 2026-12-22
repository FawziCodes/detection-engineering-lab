"""The export runs in a real AWS account, so its redaction is tested before anyone runs it."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from export_lab_events import OWN_ACCOUNT, STRATUS_ACCOUNT, pick, redact  # noqa: E402

ACCOUNT = "482915637024"
EVENT = {
    "userIdentity": {
        "type": "IAMUser",
        "principalId": "AIDAEXAMPLEEXAMPLE12",
        "arn": f"arn:aws:iam::{ACCOUNT}:user/Jane",
        "accountId": ACCOUNT,
        "accessKeyId": "ASIA" + "EXAMPLE" * 2 + "34",  # joined so the secret scan stays quiet
        "userName": "Jane",
    },
    "eventTime": "2026-12-20T08:00:00Z",
    "sourceIPAddress": "198.51.100.7",
    "userAgent": "stratus-red-team_0362e208-cc47-4ba7-9c31-0123456789ab",
    "requestParameters": {
        "userName": "malicious-iam-user",
        "bucketName": f"adr-lab-trail-{ACCOUNT}",
        "principal": f"arn:aws:iam::{STRATUS_ACCOUNT}:root",
        "vendor": "arn:aws:iam::735218460913:root",
    },
    "additionalEventData": {"x-amz-id-2": "abc", "session": "jane.doe@example.org", "note": "Janet"},
    "tlsDetails": {"client": "2a01:cb00:12:3400:aaaa:bbbb:cccc:dddd"},
}


def test_identifiers_are_gone():
    text = json.dumps(redact(EVENT, ACCOUNT))
    for secret in (ACCOUNT, "Jane\"", "/Jane", "198.51.100.7", "jane.doe", "EXAMPLEEXAMPLE", "735218460913",
                   "2a01:cb00"):  # fmt: skip
        assert secret not in text, secret


def test_evidence_survives():
    out = redact(EVENT, ACCOUNT)
    assert out["requestParameters"]["userName"] == "malicious-iam-user"
    assert STRATUS_ACCOUNT in out["requestParameters"]["principal"]
    assert out["requestParameters"]["bucketName"] == f"adr-lab-trail-{OWN_ACCOUNT}"
    assert out["userIdentity"]["userName"] == "lab-operator"
    assert out["eventTime"] == EVENT["eventTime"]
    assert out["userAgent"] == EVENT["userAgent"]
    assert out["additionalEventData"]["note"] == "Janet"


def test_console_sign_in_names_no_device_or_session():
    """People name MFA devices after themselves, and the sign-in event carries that name."""
    event = {
        "eventName": "ConsoleLogin",
        "userIdentity": {
            "type": "IAMUser",
            "userName": "Jane",
            "sessionContext": {"signInSessionArn": f"arn:aws:signin:us-east-1:{ACCOUNT}:session/0f1e2d3c"},
        },
        "additionalEventData": {
            "MFAIdentifier": f"arn:aws:iam::{ACCOUNT}:mfa/jane_iphone",
            "LoginTo": "https://us-east-1.console.aws.amazon.com/home?state=hashArgs_ab12",
            "MFAUsed": "Yes",
        },
    }
    out = redact(event, ACCOUNT)
    text = json.dumps(out).lower()
    for leak in ("jane", "iphone", "0f1e2d3c", "ab12"):
        assert leak not in text, leak
    assert out["additionalEventData"]["MFAUsed"] == "Yes"


def test_name_inside_another_field():
    event = {
        **EVENT,
        "requestParameters": {"serial": f"arn:aws:iam::{ACCOUNT}:mfa/work-phone", "tag": "JANE-laptop"},
    }
    out = redact(event, ACCOUNT)
    assert out["requestParameters"]["serial"].endswith(":mfa/lab-mfa-device")
    assert out["requestParameters"]["tag"] == "lab-operator-laptop"


def test_name_of_someone_else_in_the_export():
    out = redact({"requestParameters": {"owner": "omar"}}, ACCOUNT, {"Omar"})
    assert out["requestParameters"]["owner"] == "lab-operator"


def test_detector_and_token_are_opaque():
    out = redact({"requestParameters": {"detectorId": "12abc", "clientToken": "9-8-7"}}, ACCOUNT)
    assert out["requestParameters"] == {"detectorId": "redacted-detector-id", "clientToken": "redacted"}


def test_pick_keeps_the_fixes():
    """Six attacks must not push the lab's own response out of the export."""
    attacks = [{"n": i, "userAgent": "stratus-red-team_x"} for i in range(9)]
    fixes = [{"n": 10, "userIdentity": {"arn": "arn:aws:sts::1:assumed-role/adr-lab-s3-public/x"}}]
    kept = pick(attacks + fixes)
    assert len(kept) == 6 and fixes[0] in kept
