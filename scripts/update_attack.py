#!/usr/bin/env python3
"""Refresh data/attack.json (technique names, tactics, revoked IDs) from MITRE's STIX release.

python scripts/update_attack.py [path-or-url]
"""

from __future__ import annotations

import json
import sys
from urllib.request import urlopen

from _common import DATA

URL = (
    "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/"
    "enterprise-attack/enterprise-attack.json"
)
TACTIC_ORDER = [
    "reconnaissance", "resource-development", "initial-access", "execution", "persistence",
    "privilege-escalation", "stealth", "defense-impairment", "credential-access", "discovery",
    "lateral-movement", "collection", "command-and-control", "exfiltration", "impact",
]  # fmt: skip


def attack_id(obj: dict) -> str:
    return next(r["external_id"] for r in obj["external_references"] if r["source_name"] == "mitre-attack")


def main() -> None:
    src = sys.argv[1] if len(sys.argv) > 1 else URL
    if src.startswith("https://"):
        with urlopen(src, timeout=120) as r:
            objects = json.load(r)["objects"]
    else:
        with open(src, encoding="utf-8") as f:
            objects = json.load(f)["objects"]

    by_id = {o["id"]: o for o in objects}
    version = next(o["x_mitre_version"] for o in objects if o["type"] == "x-mitre-collection")
    tactics = {
        o["x_mitre_shortname"]: {"id": attack_id(o), "name": o["name"]}
        for o in objects
        if o["type"] == "x-mitre-tactic" and not o.get("x_mitre_deprecated")
    }
    unknown = set(tactics) - set(TACTIC_ORDER)
    if unknown:
        sys.exit(f"New ATT&CK tactics, add them to TACTIC_ORDER: {sorted(unknown)}")
    techniques = {
        attack_id(o): {
            "name": o["name"],
            "tactics": [p["phase_name"] for p in o.get("kill_chain_phases", [])],
        }
        for o in objects
        if o["type"] == "attack-pattern" and not o.get("revoked") and not o.get("x_mitre_deprecated")
    }
    formerly: dict[str, list[str]] = {}
    for rel in objects:
        if rel["type"] == "relationship" and rel["relationship_type"] == "revoked-by":
            old, new = by_id.get(rel["source_ref"]), by_id.get(rel["target_ref"])
            if old and new and old["type"] == "attack-pattern":
                formerly.setdefault(attack_id(new), []).append(attack_id(old))

    out = {
        "source": URL,
        "version": version,
        "tactics": {k: tactics[k] for k in TACTIC_ORDER if k in tactics},
        "techniques": dict(sorted(techniques.items())),
        "formerly": {k: sorted(v) for k, v in sorted(formerly.items())},
    }
    (DATA / "attack.json").write_text(json.dumps(out, indent=1) + "\n", encoding="utf-8")
    print(f"ATT&CK {version}: {len(techniques)} techniques, {len(tactics)} tactics")


if __name__ == "__main__":
    main()
