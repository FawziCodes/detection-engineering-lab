"""Shared paths and loaders. Every script goes through here so they agree on what a rule is."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
RULES = ROOT / "rules"
TEST_DATA = ROOT / "tests" / "data"
DOCS = ROOT / "docs" / "detections"
COVERAGE = ROOT / "coverage"
DATA = ROOT / "data"

PLATFORMS = {
    "windows": "Windows",
    "entra": "Entra ID",
    "m365": "Microsoft 365",
    "aws": "AWS",
}


@dataclass
class Rule:
    """One detection: a Sigma file (one or more YAML documents) and everything derived from it."""

    slug: str
    platform: str
    path: Path
    docs: list[dict] = field(repr=False)

    @property
    def primary(self) -> dict:
        """The document that raises the alert: the correlation if there is one, else the only rule."""
        return next((d for d in self.docs if "correlation" in d), self.docs[-1])

    @property
    def is_correlation(self) -> bool:
        return "correlation" in self.primary

    @property
    def techniques(self) -> list[str]:
        tags = self.primary.get("tags", [])
        return [t.split(".", 1)[1].upper() for t in tags if t.startswith("attack.t")]

    @property
    def tactics(self) -> list[str]:
        tags = self.primary.get("tags", [])
        return [t.split(".", 1)[1] for t in tags if t.startswith("attack.") and t[7:9] != "t1"]

    @property
    def kql(self) -> Path:
        return RULES / "sentinel" / self.platform / f"{self.slug}.kql"

    @property
    def spl(self) -> Path:
        return RULES / "splunk" / self.platform / f"{self.slug}.spl"

    @property
    def doc(self) -> Path:
        return DOCS / f"{self.slug}.md"

    @property
    def samples(self) -> Path:
        return TEST_DATA / self.slug

    @property
    def logic_hash(self) -> str:
        """Hash of what the rule matches, ignoring prose. Changes only when the logic changes."""
        logic = [{k: d[k] for k in ("logsource", "detection", "correlation") if k in d} for d in self.docs]
        return hashlib.sha256(json.dumps(logic, sort_keys=True).encode()).hexdigest()[:16]


def load_rules() -> list[Rule]:
    rules = []
    for platform in PLATFORMS:
        for path in sorted((RULES / "sigma" / platform).glob("*.yml")):
            docs = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]
            rules.append(Rule(path.stem, platform, path, docs))
    return rules


def load_attack() -> dict:
    return json.loads((DATA / "attack.json").read_text(encoding="utf-8"))
