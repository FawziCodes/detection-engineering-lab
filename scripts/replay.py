#!/usr/bin/env python3
"""Replay the Windows rules over OTRF Security-Datasets to see how noisy they are.

    git clone https://github.com/OTRF/Security-Datasets
    python scripts/replay.py Security-Datasets

Samples in tests/data show that a rule can match. This shows how often it matches in recordings that
mix one attack with everything else Windows was doing. Only the event types the rules read are kept.
"""

from __future__ import annotations

import io
import json
import sys
import tarfile
import zipfile
from collections import Counter
from collections.abc import Iterator
from multiprocessing import Pool
from pathlib import Path

from _common import load_rules
from sigma_eval import SigmaEvaluator

SECURITY = {4688, 4697, 4698, 1102, 4720, 4732}


def wanted(event: dict) -> bool:
    channel, eid = str(event.get("Channel", "")).lower(), event.get("EventID")
    if "sysmon" in channel:
        return eid == 1 or (eid == 10 and "lsass" in str(event.get("TargetImage", "")).lower())
    return (channel == "security" and eid in SECURITY) or (channel == "system" and eid in (7045, 104))


def lines(path: Path) -> Iterator[str]:
    if path.suffix.lower() == ".zip":
        with zipfile.ZipFile(path) as z:
            for name in z.namelist():
                if name.lower().endswith(".json"):
                    with z.open(name) as f:
                        yield from io.TextIOWrapper(f, "utf-8", errors="replace")
    else:
        with tarfile.open(path) as t:
            for member in t:
                if member.name.endswith(".json") and not Path(member.name).name.startswith("._"):
                    yield from io.TextIOWrapper(t.extractfile(member), "utf-8", errors="replace")


def scan(path: Path) -> tuple[str, Counter, Counter]:
    rules = [r for r in load_rules() if r.platform == "windows" and not r.is_correlation]
    evaluators = {r.slug: SigmaEvaluator(r.path.read_text(encoding="utf-8")) for r in rules}
    seen, hits = Counter(), Counter()
    for line in lines(path):
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if isinstance(event, dict) and wanted(event):
            seen[f"{event['Channel'].split('/')[0].split('-')[-1].lower()} {event['EventID']}"] += 1
            hits.update(slug for slug, ev in evaluators.items() if ev.matches([event]))
    return path.stem, seen, hits


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    files = [
        p
        for p in Path(sys.argv[1]).joinpath("datasets").rglob("*")
        if p.suffix.lower() in (".zip", ".gz") and "pcap" not in p.name and "zeek" not in p.name
    ]
    seen, hits, recordings = Counter(), Counter(), Counter()
    with Pool() as pool:
        for _, s, h in pool.imap_unordered(scan, files):
            seen += s
            hits += h
            recordings.update(h.keys())
    print(f"{sum(seen.values())} events: {dict(seen.most_common())}\n")
    for slug, n in hits.most_common():
        print(f"{slug:32} {n:4} alerts in {recordings[slug]} recordings")


if __name__ == "__main__":
    main()
