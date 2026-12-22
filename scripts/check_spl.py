#!/usr/bin/env python3
"""Structural check for the SPL files. Splunk has no offline parser, so this is a lint, not proof.

It catches what breaks a search most often: unbalanced quotes or brackets, a misspelled command, a
base search with no index or sourcetype, and a leftover comment fence.
"""

from __future__ import annotations

import re
import sys

from _common import ROOT, load_rules

COMMANDS = {
    "convert", "dedup", "eval", "eventstats", "fields", "fillnull", "join", "lookup", "mvexpand", "regex",
    "rename", "rex", "search", "sort", "spath", "stats", "streamstats", "table", "timechart", "where",
}  # fmt: skip


def strip_comments(spl: str) -> str:
    return re.sub(r"```.*?```", " ", spl, flags=re.S)


def stages(spl: str) -> tuple[list[str], list[str]]:
    """Split into pipeline stages, reporting anything left open."""
    out, buf, stack, quoted, i = [], [], [], False, 0
    pairs = {")": "(", "]": "[", "}": "{"}
    while i < len(spl):
        ch = spl[i]
        if quoted:
            if ch == "\\":
                buf.append(ch)
                i += 1
                ch = spl[i]
            elif ch == '"':
                quoted = False
        elif ch == '"':
            quoted = True
        elif ch in "([{":
            stack.append(ch)
        elif ch in ")]}":
            if not stack or stack.pop() != pairs[ch]:
                return out, [f"unbalanced {ch}"]
        elif ch == "|" and not stack:
            out.append("".join(buf).strip())
            buf = []
            i += 1
            continue
        buf.append(ch)
        i += 1
    out.append("".join(buf).strip())
    problems = (["unclosed quote"] if quoted else []) + ([f"unclosed {stack[-1]}"] if stack else [])
    return out, problems


def check(spl: str) -> list[str]:
    body = strip_comments(spl)
    problems = ["stray ``` fence"] if "```" in body else []
    parts, found = stages(body)
    problems += found
    if "index=" not in parts[0] or "sourcetype=" not in parts[0]:
        problems.append("base search needs index= and sourcetype=")
    for stage in parts[1:]:
        command = stage.split(None, 1)[0] if stage else ""
        if command not in COMMANDS:
            problems.append(f"unknown command {command!r}")
    return problems


def main() -> None:
    bad = count = 0
    for rule in load_rules():
        count += 1
        for problem in check(rule.spl.read_text(encoding="utf-8")):
            bad += 1
            print(f"ERROR {rule.spl.relative_to(ROOT)}: {problem}")
    print(f"{count} SPL searches checked, {bad} problems")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
