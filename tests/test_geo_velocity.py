"""Impossible travel is native KQL and SPL, so its arithmetic is checked here on the same samples.

This does not run the queries. It reads the two limits out of both, applies the great-circle formula
they use, and confirms that the attack exceeds the limits and the ordinary trip does not.
"""

import json
import re
from datetime import datetime
from math import asin, cos, radians, sin, sqrt
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "tests" / "data" / "impossible_travel"
KQL = ROOT / "rules" / "sentinel" / "entra" / "impossible_travel.kql"
SPL = ROOT / "rules" / "splunk" / "entra" / "impossible_travel.spl"

pytestmark = pytest.mark.skipif(not KQL.exists(), reason="rule not present")


def limits() -> tuple[float, float]:
    kql, spl = KQL.read_text(encoding="utf-8"), SPL.read_text(encoding="utf-8")
    from_kql = tuple(float(re.search(rf"let {n} = (\d+)", kql)[1]) for n in ("minDistanceKm", "maxSpeedKmh"))
    from_spl = tuple(float(x) for x in re.search(r"distance_km>(\d+) AND speed_kmh>(\d+)", spl).groups())
    assert from_kql == from_spl, "KQL and SPL use different limits"
    return from_kql


def speed(a: dict, b: dict) -> tuple[float, float]:
    (la1, lo1), (la2, lo2) = [
        [radians(e["LocationDetails"]["geoCoordinates"][k]) for k in ("latitude", "longitude")]
        for e in (a, b)
    ]
    h = sin((la2 - la1) / 2) ** 2 + cos(la1) * cos(la2) * sin((lo2 - lo1) / 2) ** 2
    km = 2 * 6371 * asin(min(1, sqrt(h)))
    t1, t2 = (datetime.fromisoformat(e["TimeGenerated"].replace("Z", "+00:00")) for e in (a, b))
    return km, km / max((t2 - t1).total_seconds() / 3600, 1 / 60)


def alerts(events: list[dict]) -> bool:
    min_km, max_kmh = limits()
    ok = [e for e in events if e["ResultType"] == "0"]
    return any(km > min_km and kmh > max_kmh for km, kmh in map(speed, ok, ok[1:]))


@pytest.mark.parametrize("kind,expected", [("true_positive", True), ("false_positive", False)])
def test_speed_separates_attack_from_travel(kind: str, expected: bool):
    for case in json.loads((SAMPLES / f"{kind}.json").read_text(encoding="utf-8"))["cases"]:
        assert alerts(case["events"]) is expected, case["name"]
