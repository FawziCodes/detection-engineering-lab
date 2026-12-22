#!/usr/bin/env python3
"""Build the static coverage site into _site/ from coverage.json, the rules and the write-ups."""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import os
import re
import shutil
import subprocess
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from posixpath import normpath
from string import Template

import markdown
from _common import COVERAGE, ROOT, load_attack

SITE = ROOT / "site"
REPO = "https://github.com/FawziCodes/detection-engineering-lab"
BLOB = f"{REPO}/blob/main"
FORMATS = {"sigma": "Sigma", "kql": "Sentinel KQL", "spl": "Splunk SPL"}
LEVELS = ["critical", "high", "medium", "low"]
esc = html.escape

TOKENS = {
    "sigma": r"(?P<c>(?m:^|(?<=\s))#[^\n]*)|(?P<s>'[^'\n]*'|\"[^\"\n]*\")"
    r"|(?P<k>(?m:^)[ \t]*(?:- )?[\w.|]+(?=:(?:\s|$)))",
    "kql": r"(?P<c>//[^\n]*)|(?P<s>@?\"(?:\\.|[^\"\\\n])*\"|@?'(?:\\.|[^'\\\n])*')"
    r"|(?P<k>\|\s*[a-z][\w-]*|\blet\b|\b(?:and|or|not|in|by|on|kind)\b)|(?P<n>\b\d+(?:\.\d+)?[smhd]?\b)",
    "spl": r"(?P<c>```.*?```)|(?P<s>\"(?:\\.|[^\"\\])*\")"
    r"|(?P<k>\|\s*[a-z]\w*|\b(?:AND|OR|NOT|IN|BY|AS)\b)|(?P<n>\b\d+(?:\.\d+)?\b)",
}


def highlight(code: str, fmt: str) -> str:
    out, last = [], 0
    for m in re.finditer(TOKENS[fmt], code, re.S):
        out += [esc(code[last : m.start()]), f'<span class="t-{m.lastgroup}">{esc(m[0])}</span>']
        last = m.end()
    return "".join([*out, esc(code[last:])])


def github_link(path: str) -> str:
    return f"{BLOB}/{path}"


def technique_url(tid: str) -> str:
    return f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"


def write_up(path: str, slugs: set[str]) -> str:
    """Render a write-up. The page header already shows its title, summary and fact table."""
    text = (ROOT / path).read_text(encoding="utf-8")
    text = text.split("<!-- facts:end -->", 1)[1]
    text = re.sub(r"<!--.*?-->", "", text, flags=re.S)
    body = markdown.markdown(text, extensions=["tables", "fenced_code", "sane_lists"])

    def fix(match: re.Match) -> str:
        href = match[1]
        if re.match(r"(https?:|#|mailto:)", href):
            return match[0]
        target, _, anchor = href.partition("#")
        page = Path(target).stem
        if target == f"{page}.md" and page in slugs:
            return f'href="{page}.html{"#" + anchor if anchor else ""}"'
        full = normpath(f"{Path(path).parent}/{target}")
        return f'href="{github_link(full)}{"#" + anchor if anchor else ""}"'

    body = re.sub(r'href="([^"]*)"', fix, body)
    return body.replace("<table>", '<div class="scroll"><table>').replace("</table>", "</table></div>")


def tests_label(rule: dict) -> str:
    t = rule["tests"]
    total = t["true_positives"] + t["false_positives"]
    return f'<span class="{"pass" if t["passed"] else "fail"}">{total} cases</span>'


def level(rule: dict) -> str:
    return f'<span class="level {rule["level"]}">{rule["level"].capitalize()}</span>'


def matrix(cov: dict) -> str:
    by_cell = defaultdict(list)
    names = {}
    for rule in cov["rules"]:
        for tech in rule["techniques"]:
            names[tech["id"]] = tech["name"]
            for tactic in set(load_attack()["techniques"][tech["id"]]["tactics"]) & set(rule["tactics"]):
                by_cell[tactic, tech["id"]].append(rule)
    out = []
    for tactic in cov["tactics"]:
        cells = sorted((tid, rules) for (key, tid), rules in by_cell.items() if key == tactic["key"])
        count = len({r["slug"] for _, rules in cells for r in rules})
        out.append('      <div class="tactic">')
        out.append(f"        <h3>{esc(tactic['name'])}<small>{count} rule{'s' * (count != 1)}</small></h3>")
        for tid, rules in cells:
            titles = ", ".join(r["title"] for r in rules)
            out.append(
                f'        <button type="button" class="cell n{min(len(rules), 3)}" data-technique="{tid}" '
                f'aria-pressed="false" title="{esc(titles)}"><b>{tid}</b>{esc(names[tid])}</button>'
            )
        out.append("      </div>")
    return "\n".join(out)


def row(rule: dict) -> str:
    techniques = "".join(
        f'<div><a href="{technique_url(t["id"])}"><code>{t["id"]}</code></a> {esc(t["name"])}</div>'
        for t in rule["techniques"]
    )
    old_ids = [i for t in rule["techniques"] for i in t["formerly"]]
    text = [rule["title"], rule["slug"], rule["platform_name"], *rule["tactics"], *old_ids]
    text += [v for t in rule["techniques"] for v in (t["id"], t["name"])]
    page = f"rules/{rule['slug']}.html"
    links = "".join(f'<a href="{page}#{f}">{n.split()[-1]}</a>' for f, n in FORMATS.items())
    return (
        f'        <tr data-platform="{rule["platform"]}" data-level="{rule["level"]}" '
        f'data-techniques="{" ".join(t["id"] for t in rule["techniques"])}" '
        f'data-text="{esc(" ".join(text).lower())}">'
        f'<td><a href="{page}">{esc(rule["title"])}</a></td><td>{techniques}</td>'
        f"<td>{rule['platform_name']}</td><td>{level(rule)}</td><td>{tests_label(rule)}</td>"
        f'<td><span class="links">{links}</span></td></tr>'
    )


def rule_page(rule: dict, template: Template, slugs: set[str]) -> str:
    t = rule["tests"]
    kinds = [f"{t['real']} real" if t["real"] else "", f"{t['vendor']} vendor" if t["vendor"] else ""]
    kinds += [f"{t['synthetic']} synthetic" if t["synthetic"] else ""]
    facts = {
        "Technique": "<br>".join(
            f'<a href="{technique_url(x["id"])}">{x["id"]}</a> {esc(x["name"])}' for x in rule["techniques"]
        ),
        "Platform": rule["platform_name"],
        "Level": level(rule),
        "Tests": f"{tests_label(rule)}: {', '.join(k for k in kinds if k)}",
    }
    if rule["lab"]:
        facts["AWS lab"] = f'<a href="{github_link("docs/aws-lab/README.md")}">{rule["lab"]}</a>'
    tabs, panels = [], []
    for i, (fmt, name) in enumerate(FORMATS.items()):
        path = rule["files"][fmt]
        code = (ROOT / path).read_text(encoding="utf-8").rstrip()
        tabs.append(
            f'      <button type="button" role="tab" id="tab-{fmt}" '
            f'aria-controls="panel-{fmt}" data-format="{fmt}" '
            f'aria-selected="{str(i == 0).lower()}" tabindex="{0 if i == 0 else -1}">{name}</button>'
        )
        panels.append(
            f'    <div class="panel" role="tabpanel" id="panel-{fmt}" '
            f'aria-labelledby="tab-{fmt}"{" hidden" if i else ""}>'
            f'<div class="tools"><a href="{github_link(path)}">{path}</a>'
            f'<button type="button" class="copy">Copy</button></div>'
            f'<pre tabindex="0"><code>{highlight(code, fmt)}</code></pre></div>'
        )
    return template.substitute(
        title=esc(rule["title"]),
        summary=esc(rule["description"].split(". ")[0].rstrip(".") + "."),
        description=esc(rule["description"]),
        repo=REPO,
        blob=BLOB,
        facts="\n".join(f"    <div><dt>{k}</dt><dd>{v}</dd></div>" for k, v in facts.items()),
        tabs="\n".join(tabs),
        panels="\n".join(panels),
        doc=write_up(rule["files"]["doc"], slugs),
        doc_path=rule["files"]["doc"],
    )


def versioned(page: str) -> str:
    """Browsers keep the stylesheet and script for a while. A new version gets a new address."""
    for name in ("style.css", "app.js"):
        digest = hashlib.sha256((SITE / name).read_bytes()).hexdigest()[:8]
        page = page.replace(f'{name}"', f'{name}?v={digest}"')
    return page


def commit() -> str:
    sha = os.environ.get("GITHUB_SHA")
    if not sha:
        sha = subprocess.run(
            ["git", "rev-parse", "HEAD"], cwd=ROOT, capture_output=True, text=True
        ).stdout.strip()
    return f'<a href="{REPO}/commit/{sha}"><code>{sha[:7]}</code></a>' if sha else "a local copy"


def build(out: Path) -> int:
    cov = json.loads((COVERAGE / "coverage.json").read_text(encoding="utf-8"))
    counts, rules = cov["counts"], cov["rules"]
    shutil.rmtree(out, ignore_errors=True)
    (out / "rules").mkdir(parents=True)
    for name in ("style.css", "app.js", "icon.svg"):
        shutil.copy(SITE / name, out / name)
    shutil.copy(COVERAGE / "coverage.json", out / "coverage.json")
    shutil.copy(COVERAGE / "attack-navigator-layer.json", out / "attack-navigator-layer.json")
    (out / ".nojekyll").touch()

    covered = {t["key"] for t in cov["tactics"]}
    missing = [t["name"] for key, t in load_attack()["tactics"].items() if key not in covered]
    shown = {
        "Rules": counts["rules"],
        "Techniques": counts["techniques"],
        "Tactics": counts["tactics"],
        "Platforms": counts["platforms"],
        "Tested": f"{counts['tested_percent']}%",
        "Test cases from real events": f"{counts['real_cases']} of {counts['test_cases']}",
    }
    platforms = dict(sorted({r["platform"]: r["platform_name"] for r in rules}.items(), key=lambda p: p[1]))
    present = [x for x in LEVELS if any(r["level"] == x for r in rules)]
    page = Template((SITE / "index.html").read_text(encoding="utf-8")).substitute(
        description=f"{counts['rules']} tested detections in Sigma, KQL and SPL, mapped to ATT&amp;CK.",
        repo=REPO,
        blob=BLOB,
        rules=counts["rules"],
        built=datetime.now(UTC).strftime("%-d %B %Y, %H:%M UTC"),
        commit=commit(),
        counts="\n".join(f"    <div><dt>{k}</dt><dd>{v}</dd></div>" for k, v in shown.items()),
        attack_version=cov["attack_version"],
        matrix=matrix(cov),
        uncovered=" or ".join([", ".join(missing[:-1]), missing[-1]] if len(missing) > 1 else missing),
        platforms="".join(f'<option value="{k}">{v}</option>' for k, v in platforms.items()),
        levels="".join(f'<option value="{x}">{x.capitalize()}</option>' for x in present),
        rows="\n".join(row(r) for r in rules),
    )
    page = page.replace('class="matrix"', f'class="matrix" style="--columns: {len(cov["tactics"])}"')
    (out / "index.html").write_text(versioned(page), encoding="utf-8")
    template = Template(versioned((SITE / "rule.html").read_text(encoding="utf-8")))
    slugs = {r["slug"] for r in rules}
    for rule in rules:
        (out / "rules" / f"{rule['slug']}.html").write_text(
            rule_page(rule, template, slugs), encoding="utf-8"
        )
    return len(rules)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "_site")
    args = parser.parse_args()
    print(f"built {build(args.out)} rule pages in {args.out}")


if __name__ == "__main__":
    main()
