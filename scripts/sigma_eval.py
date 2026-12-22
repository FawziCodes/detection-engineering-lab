"""Evaluate Sigma rules against sample events.

pySigma does the parsing, so modifiers (contains, windash, re, cidr, fieldref ...) mean exactly
what they mean when the rule is converted. This module only walks the parsed condition tree and
implements the four basic correlation types: event_count, value_count, temporal and
temporal_ordered.
"""

from __future__ import annotations

import ipaddress
import json
import re
from collections import defaultdict
from datetime import UTC, datetime

from sigma.collection import SigmaCollection
from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
)
from sigma.correlations import SigmaCorrelationRule
from sigma.pipelines.sysmon import sysmon_pipeline
from sigma.pipelines.windows import windows_logsource_pipeline
from sigma.types import (
    SigmaBool,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExists,
    SigmaExpansion,
    SigmaFieldReference,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)

TIME_FIELDS = (
    "TimeGenerated", "eventTime", "createdDateTime", "CreationTime",
    "EventTime", "UtcTime", "TimeCreated", "@timestamp",
)  # fmt: skip


def get_field(event: dict, name: str):
    """Look a field up by its literal name first, then as a dotted path (CloudTrail style)."""
    if name in event:
        return event[name]
    cur = event
    for part in name.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def as_texts(value) -> list[str]:
    """What a SIEM would search: scalars as text, nested objects as compact JSON."""
    if value is None:
        return []
    if isinstance(value, bool):
        return [str(value).lower()]
    if isinstance(value, dict):
        return [json.dumps(value, separators=(",", ":"), ensure_ascii=False)]
    if isinstance(value, list):
        if any(isinstance(v, (dict, list)) for v in value):
            return [json.dumps(value, separators=(",", ":"), ensure_ascii=False)]
        return [t for v in value for t in as_texts(v)]
    return [str(value)]


def wildcard_regex(value: SigmaString) -> re.Pattern:
    out = []
    for part in value.s:
        if part is SpecialChars.WILDCARD_MULTI:
            out.append(".*")
        elif part is SpecialChars.WILDCARD_SINGLE:
            out.append(".")
        else:
            out.append(re.escape(str(part)))
    return re.compile("".join(out), re.IGNORECASE | re.DOTALL)


def match_value(event: dict, name: str, expected) -> bool:
    actual = get_field(event, name)
    if isinstance(expected, SigmaExpansion):
        return any(match_value(event, name, v) for v in expected.values)
    if isinstance(expected, SigmaNull):
        return actual in (None, "")
    if isinstance(expected, SigmaExists):
        return (actual is not None) == bool(expected.exists)
    texts = as_texts(actual)
    if isinstance(expected, SigmaBool):
        return str(expected.boolean).lower() in (t.lower() for t in texts)
    if isinstance(expected, SigmaNumber):
        return str(expected.number) in texts
    if isinstance(expected, SigmaCompareExpression):
        op = {"<": float.__lt__, "<=": float.__le__, ">": float.__gt__, ">=": float.__ge__}[expected.op.value]
        return any(op(float(t), float(expected.number.number)) for t in texts)
    if isinstance(expected, SigmaCIDRExpression):
        net = ipaddress.ip_network(expected.cidr)
        return any(ipaddress.ip_address(t) in net for t in texts)
    if isinstance(expected, SigmaRegularExpression):
        flags = 0
        for flag in expected.flags:
            flags |= getattr(re, flag.name)
        pattern = re.compile(str(expected.regexp), flags)
        return any(pattern.search(t) for t in texts)
    if isinstance(expected, SigmaFieldReference):
        others = as_texts(get_field(event, expected.field))
        return any(t.lower() == o.lower() for t in texts for o in others)
    if isinstance(expected, SigmaString):
        pattern = wildcard_regex(expected)
        return any(pattern.fullmatch(t) for t in texts)
    raise NotImplementedError(f"{type(expected).__name__} on field {name}")


def match_condition(event: dict, node) -> bool:
    if isinstance(node, ConditionAND):
        return all(match_condition(event, a) for a in node.args)
    if isinstance(node, ConditionOR):
        return any(match_condition(event, a) for a in node.args)
    if isinstance(node, ConditionNOT):
        return not match_condition(event, node.args[0])
    if isinstance(node, ConditionFieldEqualsValueExpression):
        return match_value(event, node.field, node.value)
    raise NotImplementedError(f"{type(node).__name__}: keyword searches are not used in this repo")


def event_time(event: dict) -> datetime:
    raw = next((event[f] for f in TIME_FIELDS if event.get(f)), None)
    if raw is None:
        raise ValueError("correlation samples need a timestamp field")
    parsed = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


class SigmaEvaluator:
    """Load one Sigma file and answer: which of these events raise the alert?"""

    def __init__(self, yaml_text: str):
        self.collection = SigmaCollection.from_yaml(yaml_text)
        self.collection.resolve_rule_references()
        self.base = [r for r in self.collection.rules if not isinstance(r, SigmaCorrelationRule)]
        self.correlation = next(
            (r for r in self.collection.rules if isinstance(r, SigmaCorrelationRule)), None
        )
        # Generic Windows categories become the EventID and Channel a real event carries,
        # so a sample from the wrong log cannot pass.
        pipeline = sysmon_pipeline() + windows_logsource_pipeline()
        for rule in self.base:
            if rule.logsource.product == "windows":
                pipeline.apply(rule)

    def _base_match(self, rule, event: dict) -> bool:
        return any(match_condition(event, c.parsed) for c in rule.detection.parsed_condition)

    def matches(self, events: list[dict]) -> bool:
        """True when the rule raises an alert. For a plain rule every event has to match."""
        if self.correlation is None:
            return bool(events) and all(self._base_match(self.base[0], e) for e in events)
        return self._correlate(events)

    def matches_any(self, events: list[dict]) -> bool:
        if self.correlation is None:
            return any(self._base_match(self.base[0], e) for e in events)
        return self._correlate(events)

    def _correlate(self, events: list[dict]) -> bool:
        c = self.correlation
        names = [ref.reference for ref in c.rules]
        aliases = {a.alias: {str(r.reference): f for r, f in a.mapping.items()} for a in c.aliases}

        hits: dict[tuple, list] = defaultdict(list)
        for event in events:
            for rule in self.base:
                if rule.name not in names or not self._base_match(rule, event):
                    continue
                key = tuple(
                    str(get_field(event, aliases.get(g, {}).get(rule.name, g))).lower()
                    for g in (c.group_by or [])
                )
                hits[key].append((event_time(event), rule.name, event))
        return any(self._window(sorted(h, key=lambda x: x[0]), names) for h in hits.values())

    def _window(self, hits: list, names: list[str]) -> bool:
        c = self.correlation
        kind = c.type.name.lower()
        for i, (start, _, _) in enumerate(hits):
            window = [h for h in hits[i:] if (h[0] - start).total_seconds() <= c.timespan.seconds]
            if kind == "temporal":
                if {h[1] for h in window} >= set(names):
                    return True
            elif kind == "temporal_ordered":
                seen = iter(h[1] for h in window)
                if all(n in seen for n in names):
                    return True
            else:
                if kind == "event_count":
                    count = len(window)
                elif kind == "value_count":
                    ref = c.condition.fieldref
                    ref = ref[0] if isinstance(ref, list) else ref
                    count = len({str(get_field(h[2], ref)).lower() for h in window})
                else:
                    raise NotImplementedError(f"correlation type {kind}")
                op = c.condition.op.name
                want = c.condition.count
                if {"GTE": count >= want, "GT": count > want, "EQ": count == want}[op]:
                    return True
        return False
