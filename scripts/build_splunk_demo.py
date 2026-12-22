#!/usr/bin/env python3
"""Turn the test events into a file that dashboards/splunk/demo/load_test_events.ps1 can feed to Splunk.

build_splunk_demo.py            write dashboards/splunk/demo/ and the app package
build_splunk_demo.py --check    fail if any of it is out of date (CI)

The samples keep the shape they were recorded in. The SPL reads what the Splunk add-ons produce, so
Windows and Entra events are renamed here. Nothing is made up: a field the sample lacks stays missing.
"""

from __future__ import annotations

import argparse
import gzip
import io
import json
import sys
import tarfile
from datetime import UTC, datetime
from pathlib import Path

from _common import ROOT, Rule, load_rules
from build_dashboards import APP, REPLAY_HOST, day_long

SPLUNK = ROOT / "dashboards" / "splunk"
PACKAGE = SPLUNK / "detection_engineering_lab.tgz"
EVENTS = SPLUNK / "demo" / "events.jsonl"
EXPECTED = SPLUNK / "demo" / "expected_alerts.json"

HOUR = 3600
# The newest event is older than the hour the scheduled searches cover, and all of it is inside the
# seven days the dashboard opens with. Rules that look back a day get events older than that day.
NEWEST, NEWEST_DAY_LONG, OLDEST = 3 * HOUR, 26 * HOUR, 156 * HOUR

CHANNELS = {"security": "Security", "system": "System"}
TIME_FIELDS = {
    "windows": ("UtcTime", "EventTime", "TimeCreated"),
    "entra": ("TimeGenerated",),
    "m365": ("CreationTime",),
    "aws": ("eventTime",),
}
# Column in the Sentinel table SigninLogs -> field in the record that Azure Monitor exports
SIGNIN_PROPERTIES = {
    "UserDisplayName": "userDisplayName",
    "UserPrincipalName": "userPrincipalName",
    "AppDisplayName": "appDisplayName",
    "IPAddress": "ipAddress",
    "ClientAppUsed": "clientAppUsed",
    "UserAgent": "userAgent",
    "AuthenticationRequirement": "authenticationRequirement",
    "ConditionalAccessStatus": "conditionalAccessStatus",
    "RiskLevelDuringSignIn": "riskLevelDuringSignIn",
    "Status": "status",
    "LocationDetails": "location",
}


def seconds(platform: str, event: dict) -> float:
    raw = next(event[f] for f in TIME_FIELDS[platform] if f in event)
    moment = datetime.fromisoformat(raw)
    return (moment if moment.tzinfo else moment.replace(tzinfo=UTC)).timestamp()


def windows(event: dict) -> dict:
    channel = CHANNELS.get(event["Channel"].lower(), event["Channel"])
    renamed = {"EventCode": event["EventID"], "Computer": event.get("Computer") or event["Hostname"]}
    rest = {k: v for k, v in event.items() if k not in ("EventID", "Computer", "Hostname", "Channel")}
    return {"Channel": channel, **renamed, **rest}


def entra(event: dict) -> dict:
    return {
        "time": event["TimeGenerated"],
        "category": event["Category"],
        "operationName": event["OperationName"],
        "resultType": event["ResultType"],
        "resultDescription": event.get("ResultDescription", ""),
        "callerIpAddress": event["IPAddress"],
        "properties": {new: event[old] for old, new in SIGNIN_PROPERTIES.items() if old in event},
    }


def envelope(platform: str, event: dict) -> dict:
    """What the HTTP Event Collector needs around an event."""
    if platform == "windows":
        body = windows(event)
        meta = {
            "index": "windows",
            "sourcetype": "XmlWinEventLog",
            "source": f"XmlWinEventLog:{body['Channel']}",
        }
    elif platform == "entra":
        body = entra(event)
        meta = {"index": "azure", "sourcetype": "azure:monitor:aad", "source": "azure:monitor:aad"}
    elif platform == "m365":
        body = event
        meta = {
            "index": "o365",
            "sourcetype": "o365:management:activity",
            "source": "o365:management:activity",
        }
    else:
        body = event
        meta = {"index": "aws", "sourcetype": "aws:cloudtrail", "source": "aws:cloudtrail"}
    return {"host": REPLAY_HOST, **meta, "event": body}


def cases(rule: Rule, kind: str) -> list[list[dict]]:
    path = rule.samples / f"{kind}.json"
    return [case["events"] for case in json.loads(path.read_text(encoding="utf-8"))["cases"]]


def replay(rules: list[Rule]) -> list[dict]:
    """Every sample event, oldest first. "time" is seconds before the moment of loading.

    Cases are spread evenly and take turns between rules. Inside a case the original gaps stay.
    """
    turns, used = [], []
    for position, rule in enumerate(rules):
        for rank, case in enumerate(cases(rule, "true_positive") + cases(rule, "false_positive")):
            if case not in used:  # some recordings serve two rules, and an event happens once
                used.append(case)
                turns.append((rank, position, rule, case))
    turns.sort(key=lambda t: t[:2])
    out = []
    for long in (True, False):
        group = [t for t in turns if day_long(t[2]) == long]
        newest = NEWEST_DAY_LONG if long else NEWEST
        step = (OLDEST - newest) / len(group)
        for i, (_, _, rule, case) in enumerate(group):
            times = [seconds(rule.platform, e) for e in case]
            end = newest + round(i * step)
            for moment, event in zip(times, case, strict=True):
                before = -round(end + max(times) - moment, 3)
                out.append({"time": before, **envelope(rule.platform, event)})
    return sorted(out, key=lambda e: e["time"])


def package() -> bytes:
    """The app as Splunk installs it. No clock or user name in it, so the same input gives the same file."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for path in [APP, *sorted(APP.rglob("*"))]:
            info = tarfile.TarInfo(path.relative_to(APP.parent).as_posix())
            if path.is_dir():
                info.type, info.mode = tarfile.DIRTYPE, 0o755
                tar.addfile(info)
            else:
                data = path.read_bytes()
                info.size, info.mode = len(data), 0o644
                tar.addfile(info, io.BytesIO(data))
    return gzip.compress(raw.getvalue(), mtime=0)


def current(path: Path, content: bytes) -> bool:
    if not path.exists():
        return False
    old = path.read_bytes()
    if path == PACKAGE:  # zlib versions compress differently, so compare what is inside
        return gzip.decompress(old) == gzip.decompress(content)
    return old == content


def main() -> None:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--check", action="store_true", help="compare only, write nothing")
    args = parser.parse_args()

    rules = load_rules()
    events = replay(rules)
    lines = [json.dumps(e, ensure_ascii=False, separators=(",", ":")) for e in events]
    alerts = {r.primary["title"]: len(cases(r, "true_positive")) for r in rules}
    files = {
        EVENTS: ("\n".join(lines) + "\n").encode(),
        EXPECTED: (json.dumps(alerts, indent=2) + "\n").encode(),
        PACKAGE: package(),
    }
    stale = [p for p, content in files.items() if not current(p, content)]
    if args.check:
        for path in stale:
            print(f"STALE {path.relative_to(ROOT)}: run scripts/build_splunk_demo.py")
        sys.exit(1 if stale else 0)
    for path in stale:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(files[path])
    print(f"{len(events)} events, {sum(alerts.values())} alerts expected, {len(stale)} files rewritten")


if __name__ == "__main__":
    main()
