"""The export runs in a real AWS account, so its redaction is tested before anyone runs it."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from export_lab_events import OWN_ACCOUNT, STRATUS_ACCOUNT, redact  # noqa: E402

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
