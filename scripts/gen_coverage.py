#!/usr/bin/env python3
"""Generate everything that states what is covered, from the Sigma tags and the test results.

Writes coverage/coverage.json (feeds the website), coverage/coverage.md, the ATT&CK Navigator layer,
the table in README.md and the fact and evidence tables in each write-up. A rule only counts as tested
if its samples pass right now.

    python scripts/gen_coverage.py           write
    python scripts/gen_coverage.py --check   fail if any of them is stale (CI)
"""

from __future__ import annotations

import json
import re
import sys

import yaml
from _common import COVERAGE, DATA, PLATFORMS, ROOT, Rule, load_attack, load_rules
from sigma_eval import SigmaEvaluator

LEVEL_COLOR = {"critical": "#b91c1c", "high": "#ea580c", "medium": "#eab308", "low": "#84cc16"}


def test_summary(rule: Rule) -> dict:
    ev = SigmaEvaluator(rule.path.read_text(encoding="utf-8"))
    out = {"passed": True, "true_positives": 0, "false_positives": 0}
    out |= {"real": 0, "vendor": 0, "synthetic": 0, "lab": 0}
    for kind, want in (("true_positive", True), ("false_positive", False)):
        cases = json.loads((rule.samples / f"{kind}.json").read_text(encoding="utf-8"))["cases"]
        for case in cases:
            got = ev.matches(case["events"]) if want else ev.matches_any(case["events"])
            out["passed"] &= got is want
            out[f"{kind}s"] += 1
            source = case["provenance"]["kind"]
            out[{"synthetic": "synthetic", "vendor-docs": "vendor"}.get(source, "real")] += 1
            out["lab"] += source == "lab"  # also counted as real
    return out


def load_lab() -> dict:
    path = DATA / "lab.yml"
    return yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else {"scenarios": []}


def build() -> dict:
    attack, lab = load_attack(), load_lab()
    rules = []
    for rule in load_rules():
        p = rule.primary
        scenario = next((s for s in lab["scenarios"] if rule.slug in s["rules"]), None)
        rules.append(
            {
                "slug": rule.slug,
                "id": p["id"],
                "title": p["title"],
                "description": " ".join(p["description"].split()),
                "platform": rule.platform,
                "platform_name": PLATFORMS[rule.platform],
                "level": p.get("level", "medium"),
                "status": p["status"],
                "tactics": rule.tactics,
                "techniques": [
                    {
                        "id": t,
                        "name": attack["techniques"][t]["name"],
                        "formerly": attack["formerly"].get(t, []),
                    }
                    for t in rule.techniques
                ],
                "correlation": rule.is_correlation,
                "tests": test_summary(rule),
                "lab": scenario["id"] if scenario else None,
                "files": {
                    "sigma": str(rule.path.relative_to(ROOT)),
                    "kql": str(rule.kql.relative_to(ROOT)),
                    "spl": str(rule.spl.relative_to(ROOT)),
                    "doc": str(rule.doc.relative_to(ROOT)),
                },
            }
        )
    order = list(attack["tactics"])
    rules.sort(key=lambda r: (min(order.index(t) for t in r["tactics"]), r["title"]))
    tactics = [t for t in order if any(t in r["tactics"] for r in rules)]
    techniques = {t["id"] for r in rules for t in r["techniques"]}
    tested = sum(r["tests"]["passed"] for r in rules)
    return {
        "attack_version": attack["version"],
        "counts": {
            "rules": len(rules),
            "techniques": len(techniques),
            "tactics": len(tactics),
            "platforms": len({r["platform"] for r in rules}),
            "tested_percent": round(100 * tested / len(rules)) if rules else 0,
            "test_cases": sum(r["tests"]["true_positives"] + r["tests"]["false_positives"] for r in rules),
            "real_cases": sum(r["tests"]["real"] for r in rules),
            "lab_cases": sum(r["tests"]["lab"] for r in rules),
        },
        "tactics": [{"key": t, **attack["tactics"][t]} for t in tactics],
        "rules": rules,
    }


def table(cov: dict, prefix: str) -> str:
    names = {t["key"]: t["name"] for t in cov["tactics"]}
    out = [
        "| Tactic | Technique | Detection | Sigma | KQL | SPL | Tested |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in cov["rules"]:
        tech = "<br>".join(f"{t['id']} {t['name']}" for t in r["techniques"])
        f = {k: prefix + v for k, v in r["files"].items()}
        out.append(
            f"| {'<br>'.join(names[t] for t in r['tactics'])} | {tech} | [{r['title']}]({f['doc']}) "
            f"| [yml]({f['sigma']}) | [kql]({f['kql']}) | [spl]({f['spl']}) "
            f"| {'✅' if r['tests']['passed'] else '❌'} |"
        )
    return "\n".join(out)


def markdown(cov: dict) -> str:
    c = cov["counts"]
    lines = [
        "# ATT&CK coverage",
        "",
        "Generated by `scripts/gen_coverage.py`. Do not edit by hand.",
        "",
        f"{c['rules']} detections for {c['techniques']} techniques across {c['tactics']} tactics and "
        f"{c['platforms']} platforms, mapped to ATT&CK v{cov['attack_version']}. "
        f"{c['tested_percent']}% pass their tests: {c['test_cases']} cases, {c['real_cases']} of them real "
        f"log events ({c['real_cases'] - c['lab_cases']} from public datasets, "
        f"{c['lab_cases']} from this repo's AWS lab).",
        "",
        table(cov, "../"),
        "",
        "## Test samples and lab status",
        "",
        "| Detection | Platform | Level | Should alert | Should not | Real / vendor / synthetic | AWS lab |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in cov["rules"]:
        t = r["tests"]
        lab = "n/a" if r["platform"] != "aws" else (r["lab"] or "not yet exercised in lab")
        lines.append(
            f"| {r['title']} | {r['platform_name']} | {r['level']} | {t['true_positives']} | "
            f"{t['false_positives']} | {t['real']} / {t['vendor']} / {t['synthetic']} | {lab} |"
        )
    renamed = {t["id"]: t["formerly"] for r in cov["rules"] for t in r["techniques"] if t["formerly"]}
    if renamed:
        lines += [
            "",
            "## Renumbered techniques",
            "",
            "ATT&CK v19 split Defense Evasion into Stealth and Defense Impairment and gave some "
            "techniques new IDs. Older reports use the old ones.",
            "",
            "| Now | Before |",
            "|---|---|",
            *(f"| {new} | {', '.join(old)} |" for new, old in sorted(renamed.items())),
        ]
    return "\n".join(lines) + "\n"


def navigator(cov: dict) -> dict:
    scored: dict[tuple[str, str], list[dict]] = {}
    for r in cov["rules"]:
        for t in r["techniques"]:
            for tactic in r["tactics"]:
                scored.setdefault((t["id"], tactic), []).append(r)
    attack = load_attack()["techniques"]
    techniques = [
        {
            "techniqueID": tid,
            "tactic": tactic,
            "score": len(rules),
            "comment": "; ".join(r["title"] for r in rules),
            "enabled": True,
            "showSubtechniques": any(t.startswith(f"{tid}.") and tac == tactic for t, tac in scored),
        }
        for (tid, tactic), rules in sorted(scored.items())
        if tactic in attack[tid]["tactics"]
    ]
    top = max((t["score"] for t in techniques), default=1)
    # Navigator folds sub-techniques away unless their parent says otherwise, so list the parents too.
    listed = {(t["techniqueID"], t["tactic"]) for t in techniques}
    parents = {(t["techniqueID"].split(".")[0], t["tactic"]) for t in techniques if "." in t["techniqueID"]}
    techniques += [
        {"techniqueID": tid, "tactic": tactic, "enabled": True, "showSubtechniques": True}
        for tid, tactic in sorted(parents - listed)
    ]
    return {
        "name": "detection-engineering-lab",
        "versions": {"attack": cov["attack_version"].split(".")[0], "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Techniques with at least one tested detection. The score is the number of rules.",
        "techniques": techniques,
        "gradient": {"colors": ["#bfdbfe", "#1d4ed8"], "minValue": 0, "maxValue": top},
        "legendItems": [{"label": "tested detection", "color": "#1d4ed8"}],
        "hideDisabled": False,
        "layout": {"layout": "side", "showID": True, "showName": True},
        "sorting": 3,
    }


def readme(cov: dict) -> str:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    c = cov["counts"]
    counts = (
        f"**{c['rules']} rules, {c['techniques']} techniques, {c['tactics']} tactics, "
        f"{c['platforms']} platforms.** "
        f"{c['test_cases']} test cases, {c['real_cases']} of them from real recorded events."
    )
    return between(between(text, "counts", counts), "coverage", table(cov, ""))


def facts(r: dict) -> str:
    tech = ", ".join(
        f"[{t['id']}](https://attack.mitre.org/techniques/{t['id'].replace('.', '/')}/) {t['name']}"
        + (f" (was {', '.join(t['formerly'])})" if t["formerly"] else "")
        for t in r["techniques"]
    )
    f = {k: f"../../{v}" for k, v in r["files"].items()}
    kind = "correlation" if r["correlation"] else "single event"
    return "\n".join(
        [
            "| | |",
            "|---|---|",
            f"| **Platform** | {r['platform_name']} |",
            f"| **Level** | {r['level']} |",
            f"| **ATT&CK** | {tech} |",
            f"| **Type** | {kind}, status `{r['status']}` |",
            f"| **Rule** | [Sigma]({f['sigma']}) · [KQL]({f['kql']}) · [SPL]({f['spl']}) |",
        ]
    )


def evidence(r: dict) -> str:
    out = ["| Sample | Expected | Source |", "|---|---|---|"]
    for kind, expected in (("true_positive", "alert"), ("false_positive", "no alert")):
        path = f"tests/data/{r['slug']}/{kind}.json"
        for case in json.loads((ROOT / path).read_text(encoding="utf-8"))["cases"]:
            p = case["provenance"]
            if p["kind"] == "lab":
                source = "real event from this repo's AWS lab, redacted"
            elif p["kind"] == "synthetic":
                source = "synthetic"
            else:
                source = f"real, [{p['dataset']}]({p['source']})"
            if p["kind"] == "vendor-docs":
                source = f"vendor example, [{p['dataset']}]({p['source']})"
            out.append(f"| [{case['name']}](../../{path}) | {expected} | {source} |")
    if r["platform"] == "aws":
        lab = f"exercised, scenario `{r['lab']}`" if r["lab"] else "not yet exercised in lab"
        out += ["", f"**AWS lab:** {lab}."]
    return "\n".join(out)


def between(text: str, name: str, body: str) -> str:
    start, end = f"<!-- {name}:start -->", f"<!-- {name}:end -->"
    if start not in text or end not in text:
        sys.exit(f"missing {start} markers")
    return re.sub(f"{start}.*?{end}", lambda _: f"{start}\n{body}\n{end}", text, flags=re.S)


def write_up(r: dict) -> str:
    text = (ROOT / r["files"]["doc"]).read_text(encoding="utf-8")
    return between(between(text, "facts", facts(r)), "evidence", evidence(r))


def main() -> None:
    cov = build()
    outputs = {
        COVERAGE / "coverage.json": json.dumps(cov, indent=1, ensure_ascii=False) + "\n",
        COVERAGE / "coverage.md": markdown(cov),
        COVERAGE / "attack-navigator-layer.json": json.dumps(navigator(cov), indent=1) + "\n",
        ROOT / "README.md": readme(cov),
    }
    outputs |= {ROOT / r["files"]["doc"]: write_up(r) for r in cov["rules"]}
    stale = [p for p, text in outputs.items() if not p.exists() or p.read_text(encoding="utf-8") != text]
    if "--check" in sys.argv:
        for p in stale:
            print(f"STALE {p.relative_to(ROOT)}: run `make coverage` and commit the result")
    else:
        for p in stale:
            p.write_text(outputs[p], encoding="utf-8")
            print(f"wrote {p.relative_to(ROOT)}")
    failing = [r["slug"] for r in cov["rules"] if not r["tests"]["passed"]]
    if failing:
        print(f"FAILING {', '.join(failing)}")
    print(json.dumps(cov["counts"]))
    sys.exit(1 if failing or ("--check" in sys.argv and stale) else 0)


if __name__ == "__main__":
    main()
