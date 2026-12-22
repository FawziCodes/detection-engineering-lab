#!/usr/bin/env python3
"""Compile Sigma to KQL and SPL, and catch queries that drift from their Sigma rule.

Query files are hand-tuned around a compiled core. The core sits between markers, and this script
owns everything between them:

    KQL   // sigma:begin <pipeline> [rule=<name>]      ...  // sigma:end
    SPL   ```sigma:begin <pipeline> [rule=<name>]```   ...  ```sigma:end```

<pipeline> is a file in pipelines/kusto or pipelines/splunk. rule=<name> picks one base rule out of
a correlation file.

Where the tuned query replaces the compiled logic (per-statement policy parsing, geo-velocity), there
is no block. Such a file carries the hash of the Sigma logic it was written against instead:

    // sigma-logic: <hash>        ```sigma-logic: <hash>```

If the Sigma logic changes, the hash no longer fits and CI fails until someone re-reads the query and
runs `python scripts/convert.py --stamp <rule>`.

    python scripts/convert.py            rewrite the compiled blocks
    python scripts/convert.py --check    fail on drift, change nothing (CI)
"""

from __future__ import annotations

import argparse
import re
import sys
from functools import cache
from pathlib import Path

import yaml
from _common import ROOT, Rule, load_rules
from sigma.backends.kusto import KustoBackend
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.processing.pipeline import ProcessingPipeline

BLOCK = {
    "kusto": re.compile(
        r"(?P<b>^[ \t]*// sigma:begin (?P<p>\w+)(?: rule=(?P<r>\w+))?[ \t]*\n)(?P<q>.*?)"
        r"(?P<e>^[ \t]*// sigma:end)",
        re.S | re.M,
    ),
    "splunk": re.compile(
        r"(?P<b>^[ \t]*```sigma:begin (?P<p>\w+)(?: rule=(?P<r>\w+))?```[ \t]*\n)(?P<q>.*?)"
        r"(?P<e>^[ \t]*```sigma:end```)",
        re.S | re.M,
    ),
}
STAMP = re.compile(r"sigma-logic: (\w+)")
TUNED = re.compile(r"hand-tuned: \S.{15,}")
WIDTH = 100


@cache
def pipeline(target: str, name: str) -> ProcessingPipeline:
    path = ROOT / "pipelines" / target / f"{name}.yml"
    return ProcessingPipeline.from_yaml(path.read_text(encoding="utf-8"))


def compile_rule(rule: Rule, target: str, pipe: str, name: str | None) -> str:
    """Return the raw backend output for one (base) rule."""
    docs = [d for d in rule.docs if "detection" in d]
    if name:
        docs = [d for d in docs if d.get("name") == name]
    if len(docs) != 1:
        raise SystemExit(f"{rule.slug}: block needs rule=<name>, found {len(docs)} candidates")
    collection = SigmaCollection.from_yaml(yaml.safe_dump(docs[0], sort_keys=False))
    backend = {"kusto": KustoBackend, "splunk": SplunkBackend}[target](pipeline(target, pipe))
    (query,) = backend.convert(collection)
    return query.strip()


def scan(expr: str):
    """Yield (index, char, depth) for everything outside double quotes."""
    depth, quoted, i = 0, False, 0
    while i < len(expr):
        ch = expr[i]
        if quoted:
            if ch == "\\":
                i += 1
            elif ch == '"':
                quoted = False
        elif ch == '"':
            quoted = True
        else:
            if ch == ")":
                depth -= 1
            yield i, ch, depth
            if ch == "(":
                depth += 1
        i += 1


def split_top(expr: str, sep: str) -> list[str]:
    """Split on a separator that is outside quotes and parentheses."""
    parts, start = [], 0
    for i, _, depth in scan(expr):
        if depth == 0 and i >= start and expr.startswith(sep, i):
            parts.append(expr[start:i])
            start = i + len(sep)
    return [*parts, expr[start:]]


def split_implicit_and(expr: str) -> list[str]:
    """Splunk ANDs terms by juxtaposition, and OR binds tighter. Split into the ANDed terms."""
    terms: list[str] = []
    glue = False
    for token in split_top(expr, " "):
        if terms and (glue or token in ("OR", "IN")):
            terms[-1] += " " + token
        else:
            terms.append(token)
        glue = token in ("OR", "IN", "NOT")
    return terms


def unwrap(expr: str) -> tuple[str, str] | None:
    """Split 'prefix(...)' into prefix and content if one pair of parentheses spans it all."""
    m = re.match(r"^((?:not|NOT |[\w.{}-]+ (?:IN|in~) ))?\(", expr)
    if not m or not expr.endswith(")"):
        return None
    closes = [i for i, ch, depth in scan(expr) if ch == ")" and depth == 0]
    return (m[1] or "", expr[m.end() : -1]) if closes == [len(expr) - 1] else None


def pretty(expr: str, target: str, indent: int) -> str:
    """Break a long boolean expression over lines. Only whitespace and redundant () change."""
    inner = unwrap(expr)
    while inner and not inner[0] and unwrap(inner[1]) and not unwrap(inner[1])[0]:
        expr = inner[1]
        inner = unwrap(expr)
    if len(expr) + indent <= WIDTH:
        return expr
    pad = " " * indent
    if target == "splunk" and len(parts := split_implicit_and(expr)) > 1:
        return f"\n{pad}".join(pretty(p, target, indent) for p in parts)
    for sep, lead, tail in ((" or ", "or ", ""), (" and ", "and ", ""), (" OR ", "OR ", "")):
        if len(parts := split_top(expr, sep)) > 1:
            return f"{tail}\n{pad}{lead}".join(pretty(p, target, indent) for p in parts)
    if inner:
        prefix, body = inner
        if len(parts := split_top(body, ", ")) > 1 and prefix:
            lines, line = [], ""
            for part in parts:
                if line and len(line) + len(part) + indent + 6 > WIDTH:
                    lines.append(line)
                    line = ""
                line += (" " if line else "") + part + ","
            body = f"\n{pad}    ".join([*lines, line.rstrip(",")])
        else:
            body = pretty(body, target, indent + 4)
        return f"{prefix}(\n{pad}    {body}\n{pad})"
    return expr


def format_block(target: str, query: str, indent: int) -> str:
    pad = " " * indent
    if target == "kusto":
        return f"{pad}| where {pretty(query, target, indent + 4)}\n"
    search, *rest = query.split("\n")  # regexes become extra pipeline stages after the search
    return "\n".join([pad + pretty(search, target, indent), *(pad + r for r in rest)]) + "\n"


def sync(rule: Rule, target: str, path: Path, stamp: bool) -> tuple[str, str, list[str]]:
    """Return (current text, text it should have, problems)."""
    text = path.read_text(encoding="utf-8")
    rel = path.relative_to(ROOT)
    problems = []
    if not TUNED.search(text):
        problems.append(f"{rel}: no 'hand-tuned: <reason>' line")
    if str(rule.primary["id"]) not in text:
        problems.append(f"{rel}: does not carry the Sigma rule id")

    def fill(m: re.Match) -> str:
        indent = len(m["b"]) - len(m["b"].lstrip())
        raw = compile_rule(rule, target, m["p"], m["r"])
        return m["b"] + format_block(target, raw, indent) + m["e"]

    new, blocks = BLOCK[target].subn(fill, text)
    found = STAMP.search(text)
    if found:
        if stamp:
            new = STAMP.sub(f"sigma-logic: {rule.logic_hash}", new)
        elif found[1] != rule.logic_hash:
            problems.append(
                f"{rel}: Sigma logic changed since this query was tuned. Review it, then run "
                f"scripts/convert.py --stamp {rule.slug}"
            )
    elif not blocks:
        problems.append(f"{rel}: has neither a compiled block nor a sigma-logic hash")
    return text, new, problems


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="report drift, change nothing")
    ap.add_argument("--stamp", metavar="RULE", help="accept a hand-tuned query for this rule")
    args = ap.parse_args()

    problems, changed, total = [], [], 0
    for rule in load_rules():
        for target, path in (("kusto", rule.kql), ("splunk", rule.spl)):
            if not path.exists():
                problems.append(f"{path.relative_to(ROOT)}: missing")
                continue
            total += 1
            old, new, found = sync(rule, target, path, stamp=args.stamp == rule.slug)
            problems += found
            if old != new:
                changed.append(path.relative_to(ROOT))
                if not args.check:
                    path.write_text(new, encoding="utf-8")

    for p in problems:
        print(f"ERROR {p}")
    for c in changed:
        print(f"{'DRIFT' if args.check else 'wrote'} {c}")
    print(f"{total} queries, {len(changed)} {'drifted' if args.check else 'updated'}")
    if problems or (args.check and changed):
        sys.exit(1)


if __name__ == "__main__":
    main()
