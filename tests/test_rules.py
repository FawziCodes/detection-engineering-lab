"""Every rule has to match its true positives, ignore its false positives, and ship complete."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))

from _common import Rule, load_attack, load_rules  # noqa: E402
from sigma_eval import SigmaEvaluator  # noqa: E402

RULES = load_rules()
ATTACK = load_attack()
DOC_SECTIONS = [
    "ATT&CK technique and why it matters",
    "Data source and required logging",
    "Detection logic in plain English",
    "False positives and tuning",
    "Triage steps",
    "Response actions",
    "Test evidence",
]
PROVENANCE = {"public-dataset", "vendor-docs", "lab", "synthetic"}


def cases(kind: str) -> list:
    out = []
    for rule in RULES:
        path = rule.samples / f"{kind}.json"
        if path.exists():
            for case in json.loads(path.read_text(encoding="utf-8"))["cases"]:
                out.append(pytest.param(rule, case, id=f"{rule.slug}: {case['name']}"))
    return out


def evaluator(rule: Rule) -> SigmaEvaluator:
    return SigmaEvaluator(rule.path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("rule,case", cases("true_positive"))
def test_true_positive_matches(rule: Rule, case: dict):
    assert evaluator(rule).matches(case["events"])


@pytest.mark.parametrize("rule,case", cases("false_positive"))
def test_false_positive_is_ignored(rule: Rule, case: dict):
    assert not evaluator(rule).matches_any(case["events"])


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.slug)
def test_samples_exist_and_are_cited(rule: Rule):
    for kind in ("true_positive", "false_positive"):
        data = json.loads((rule.samples / f"{kind}.json").read_text(encoding="utf-8"))
        assert data["rule"] == rule.slug
        assert data["cases"], f"{kind} has no cases"
        for case in data["cases"]:
            prov = case["provenance"]
            assert prov["kind"] in PROVENANCE
            assert case["events"]
            assert prov["changes"], "say what was changed, or why the event is synthetic"
            if prov["kind"] in ("public-dataset", "vendor-docs"):
                assert prov["source"].startswith("https://") and prov["license"]


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.slug)
def test_sigma_metadata(rule: Rule):
    for doc in rule.docs:
        for key in ("title", "id", "status", "description", "references", "author", "date", "tags",
                    "falsepositives", "level"):  # fmt: skip
            assert doc.get(key), f"{doc.get('title')}: missing {key}"
        assert doc["author"] == "Fawzi Rabah"
        assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
                            doc["id"])  # fmt: skip


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.slug)
def test_attack_tags_are_current(rule: Rule):
    assert rule.techniques and rule.tactics
    for technique in rule.techniques:
        assert technique in ATTACK["techniques"], f"{technique} is revoked or unknown"
    allowed = {t for x in rule.techniques for t in ATTACK["techniques"][x]["tactics"]}
    assert set(rule.tactics) <= allowed, "a tactic no tagged technique belongs to"


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.slug)
def test_ships_kql_spl_and_doc(rule: Rule):
    for path in (rule.kql, rule.spl, rule.doc):
        assert path.exists(), f"missing {path.relative_to(ROOT)}"
    text = rule.doc.read_text(encoding="utf-8")
    headings = re.findall(r"^## (.+)$", text, re.M)
    assert headings == DOC_SECTIONS
    triage = text.split("## Triage steps")[1].split("\n## ")[0]
    steps = re.findall(r"^\d+\. ", triage, re.M)
    assert 5 <= len(steps) <= 7, f"{len(steps)} triage steps"


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.slug)
def test_queries_scope_time_and_name_entities(rule: Rule):
    kql = rule.kql.read_text(encoding="utf-8")
    assert "TimeGenerated" in kql and "| project" in kql
    assert re.search(r"^// entities: .*(Account|Host|IP)", kql, re.M)
    spl = rule.spl.read_text(encoding="utf-8")
    assert re.search(r"\bindex=\S+", spl) and "sourcetype=" in spl
    assert re.search(r"\| (table|stats)\b", spl)


def test_ids_and_titles_are_unique():
    docs = [d for r in RULES for d in r.docs]
    for key in ("id", "title"):
        values = [d[key] for d in docs]
        assert len(values) == len(set(values))
