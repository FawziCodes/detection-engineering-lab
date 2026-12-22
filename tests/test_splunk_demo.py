"""The replay events and the loader, tested without Splunk. mini_spl.py and fake_splunk.py say how."""

import json
import os
import shutil
import subprocess
import sys
import tarfile
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT / "scripts"), str(ROOT / "tests")]

import mini_spl  # noqa: E402
from _common import load_rules  # noqa: E402
from build_dashboards import MACRO, SPLUNK_BASE, SPLUNK_CHAINS, SPLUNK_REMEDIATION  # noqa: E402
from build_splunk_demo import EVENTS, EXPECTED, PACKAGE  # noqa: E402
from check_spl import stages, strip_comments  # noqa: E402
from fake_splunk import PASSWORD, USER, FakeSplunk  # noqa: E402

RULES = load_rules()
LINES = [json.loads(line) for line in EVENTS.read_text(encoding="utf-8").splitlines()]
ALERTS = json.loads(EXPECTED.read_text(encoding="utf-8"))
LOADER = EVENTS.with_name("load_test_events.ps1")
SHELL = shutil.which(os.environ.get("LOADER_SHELL", "pwsh"))


def indexed(line: dict) -> dict:
    meta = {k: line[k] for k in ("index", "sourcetype", "source", "host")}
    raw = json.dumps(line["event"], ensure_ascii=False)
    return {**mini_spl.extract(line["event"]), **meta, "_raw": raw, "_time": 1_800_000_000 + line["time"]}


ROWS = sorted((indexed(line) for line in LINES), key=lambda r: -r["_time"])


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.slug)
def test_search_raises_one_alert_per_true_positive(rule):
    """All events together, as in the index: other rules' samples must not add or hide alerts."""
    found = mini_spl.run(stages(strip_comments(rule.spl.read_text(encoding="utf-8")))[0], ROWS)
    assert len(found) == ALERTS[rule.primary["title"]]


def test_times_fit_the_dashboard_and_avoid_the_hourly_searches():
    offsets = [line["time"] for line in LINES]
    assert -6.9 * 86400 < min(offsets) and max(offsets) < -2 * 3600


def test_every_day_has_alerts_to_show():
    days = {int(-line["time"] // 86400) for line in LINES}
    assert days == set(range(7))


# The loader needs PowerShell. GitHub's runners have it: PowerShell 7 on Linux, 5.1 on Windows.
needs_shell = pytest.mark.skipif(not SHELL, reason="no PowerShell here")


def load(fake: FakeSplunk, password: str = PASSWORD) -> subprocess.CompletedProcess:
    script = (
        "$c = [Management.Automation.PSCredential]::new($env:LAB_USER, "
        "(ConvertTo-SecureString $env:LAB_PASSWORD -AsPlainText -Force)); "
        f"& '{LOADER}' -Port {fake.port} -Credential $c; exit $LASTEXITCODE"
    )
    # Windows PowerShell cannot use the modules of PowerShell 7, which the runner's own shell puts here
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    command = [SHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script]
    try:
        return subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=120,
            env={**env, "LAB_USER": USER, "LAB_PASSWORD": password},
        )
    except subprocess.TimeoutExpired as stuck:
        pytest.fail(f"the loader hangs after {fake.log[-5:]}\n{stuck.stdout}\n{stuck.stderr}")


@pytest.fixture
def fake(tmp_path):
    server = FakeSplunk(tmp_path)
    yield server
    server.close()


@needs_shell
def test_loader_fills_an_empty_splunk(fake):
    first = load(fake)
    assert first.returncode == 0, first.stdout + first.stderr
    assert "Done." in first.stdout
    assert len(fake.events) == len(LINES)
    assert {"windows", "azure", "o365", "aws", "detections"} <= fake.indexes
    assert max(e["_time"] for e in fake.events) < time.time() - 2 * 3600

    # Nothing of the loader stays behind
    assert not fake.tokens and fake.collector is None
    for secret in (PASSWORD, "made-up-token", *fake.sessions):
        assert secret not in first.stdout + first.stderr

    # What the collector received is what the file holds, letter for letter
    sent = sorted(e["_raw"] for e in fake.events)
    assert sent == sorted(json.dumps(line["event"], ensure_ascii=False) for line in LINES)

    # Every panel has something to draw
    base = stages(SPLUNK_BASE.replace("`detections`", MACRO).replace("$rule$", "*"))[0]
    alerts = mini_spl.run(base, fake.alerts)
    assert len(alerts) == sum(ALERTS.values())
    for name, chain in SPLUNK_CHAINS.items():
        if name != "timeline":  # timechart is the one command mini_spl does not have
            assert mini_spl.run(["", *stages(chain)[0][1:]], alerts), name
    assert mini_spl.run(stages(SPLUNK_REMEDIATION)[0], fake.events)

    second = load(fake)
    assert second.returncode == 0, second.stdout + second.stderr
    assert "already there" in second.stdout
    assert len(fake.events) == len(LINES)
    assert len(mini_spl.run(base, fake.alerts)) == sum(ALERTS.values()), "a second run must not count twice"


@needs_shell
def test_loader_stops_at_a_wrong_password(fake):
    result = load(fake, "nope")
    assert result.returncode != 0
    assert "did not accept that user name and password" in result.stdout + result.stderr
    assert fake.log == ["POST /services/auth/login"]


def test_package_has_one_root_folder():
    with tarfile.open(PACKAGE) as tar:
        names = tar.getnames()
        assert {n.split("/")[0] for n in names} == {"detection_engineering_lab"}
        assert not [m for m in tar if m.uid or m.uname or m.mtime]
