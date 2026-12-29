"""Run Sigma rules against JSON log events, so every rule can be tested before it ships.

Rules are parsed by pySigma, the reference Sigma library, and this module only evaluates
the condition tree pySigma produces. That keeps the tests honest: the same parsed rule is
what gets converted to Splunk.

Supported: field matches with the standard modifiers (contains, startswith, endswith, all,
re, cidr, gt/gte/lt/lte, exists), keyword searches, and/or/not, "1 of" and "all of", and
correlation rules of type event_count and value_count with group-by and a timespan.
String matches are case-insensitive, as the Sigma specification requires.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path

import yaml
from sigma import conditions as cond
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationConditionOperator as Op
from sigma.correlations import SigmaCorrelationRule
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import ValueListPlaceholderTransformation
from sigma.rule import SigmaRule
from sigma.types import (
    SigmaBool,
    SigmaCasedString,
    SigmaCIDRExpression,
    SigmaCompareExpression,
    SigmaExists,
    SigmaNull,
    SigmaNumber,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)

MISSING = object()


def load_lookups(path: Path) -> dict[str, list[str]]:
    data = yaml.safe_load(path.read_text(encoding="utf-8")) if path.exists() else {}
    return {k: [str(v) for v in vals] for k, vals in (data or {}).items()}


def load_rules(root: Path, lookups: dict[str, list[str]] | None = None) -> SigmaCollection:
    """Parse every rule under root. With lookups, %name% placeholders are expanded to the
    listed values (for testing); without, they're left for a backend pipeline to handle."""
    docs = []
    for path in sorted(root.rglob("*.yml")):
        docs.append(path.read_text(encoding="utf-8").strip())
    coll = SigmaCollection.from_yaml("\n---\n".join(docs))
    if lookups is not None:
        pipeline = ProcessingPipeline(items=[ProcessingItem(ValueListPlaceholderTransformation())], vars=lookups)
        for rule in coll.rules:
            if isinstance(rule, SigmaRule):
                pipeline.apply(rule)
    coll.resolve_rule_references()
    return coll


def field(event, name: str):
    """Look up a dotted name in nested JSON. Keys may themselves contain dots, as
    OpenTelemetry attributes do ("attributes" -> "agent.name"), so every split is tried,
    longest key first."""
    if not isinstance(event, dict):
        return MISSING
    if name in event:
        return event[name]
    parts = name.split(".")
    for i in range(len(parts) - 1, 0, -1):
        head = ".".join(parts[:i])
        if head in event:
            found = field(event[head], ".".join(parts[i:]))
            if found is not MISSING:
                return found
    return MISSING


def timestamp(event: dict) -> float:
    for key in ("@timestamp", "published", "TimeGenerated", "timestamp", "startTimeUnixNano", "time"):
        v = field(event, key)
        if v is not MISSING:
            if isinstance(v, (int, float)):
                return float(v) / (1e9 if v > 1e12 else 1)
            return dt.datetime.fromisoformat(str(v).replace("Z", "+00:00")).timestamp()
    raise ValueError("event has no timestamp")


def _string_regex(s: SigmaString) -> re.Pattern:
    """Sigma strings match case-insensitively, except values with the |cased modifier."""
    parts = []
    for p in s.s:
        if p == SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        elif p == SpecialChars.WILDCARD_SINGLE:
            parts.append(".")
        else:
            parts.append(re.escape(p))
    return re.compile("".join(parts), re.S if isinstance(s, SigmaCasedString) else re.I | re.S)


def _match_value(expected, actual) -> bool:
    if isinstance(expected, SigmaExists):
        return (actual is not MISSING) == expected.exists
    if actual is MISSING:
        return isinstance(expected, SigmaNull)
    if isinstance(expected, SigmaNull):
        return actual is None
    values = actual if isinstance(actual, list) else [actual]
    for v in values:
        if v is None:
            continue
        if isinstance(expected, SigmaString):
            if _string_regex(expected).fullmatch(str(v).lower() if isinstance(v, bool) else str(v)):
                return True
        elif isinstance(expected, SigmaNumber):
            try:
                if float(v) == float(expected.number):
                    return True
            except (TypeError, ValueError):
                pass
        elif isinstance(expected, SigmaBool):
            if v is expected.boolean or str(v).lower() == str(expected.boolean).lower():
                return True
        elif isinstance(expected, SigmaRegularExpression):
            flags = re.I if "i" in {f.name.lower()[:1] for f in expected.flags} else 0
            if re.search(str(expected.regexp), str(v), flags):
                return True
        elif isinstance(expected, SigmaCIDRExpression):
            try:
                if ipaddress.ip_address(str(v)) in expected.network:
                    return True
            except ValueError:
                pass
        elif isinstance(expected, SigmaCompareExpression):
            try:
                x, n = float(v), float(expected.number.number)
            except (TypeError, ValueError):
                continue
            o = expected.op.name
            if (o == "LT" and x < n) or (o == "LTE" and x <= n) or (o == "GT" and x > n) or \
                    (o == "GTE" and x >= n) or (o == "NEQ" and x != n):
                return True
        else:
            raise NotImplementedError(f"value type {type(expected).__name__} isn't supported")
    return False


def _keyword(expected, event: dict) -> bool:
    text = json.dumps(event, default=str)
    if isinstance(expected, SigmaString):
        return bool(_string_regex(expected).search(text))
    return _match_value(expected, text)


def _eval(node, event: dict) -> bool:
    if isinstance(node, cond.ConditionAND):
        return all(_eval(a, event) for a in node.args)
    if isinstance(node, cond.ConditionOR):
        return any(_eval(a, event) for a in node.args)
    if isinstance(node, cond.ConditionNOT):
        return not _eval(node.args[0], event)
    if isinstance(node, cond.ConditionFieldEqualsValueExpression):
        return _match_value(node.value, field(event, node.field))
    if isinstance(node, cond.ConditionValueExpression):
        return _keyword(node.value, event)
    raise NotImplementedError(f"condition {type(node).__name__} isn't supported")


def matches(rule: SigmaRule, event: dict) -> bool:
    return any(_eval(c.parse(), event) for c in rule.detection.parsed_condition)


@dataclass
class Alert:
    rule: str
    title: str
    level: str
    time: float
    group: dict
    value: int


def _cond_ok(op, threshold: int, n: int) -> bool:
    return {Op.GTE: n >= threshold, Op.GT: n > threshold, Op.LTE: n <= threshold, Op.LT: n < threshold,
            Op.EQ: n == threshold}.get(op, False)


def correlate(rule: SigmaCorrelationRule, events: list[dict]) -> list[Alert]:
    """Sliding-window event_count and value_count. One alert per group per window that crosses the threshold."""
    if rule.type.name not in ("EVENT_COUNT", "VALUE_COUNT"):
        raise NotImplementedError(f"correlation type {rule.type.name} isn't supported")
    base = [r.rule for r in rule.rules]
    hits = sorted(((timestamp(e), e) for e in events if any(matches(b, e) for b in base)), key=lambda x: x[0])
    span, want = rule.timespan.seconds, rule.condition
    windows: dict[tuple, deque] = defaultdict(deque)
    fired_until: dict[tuple, float] = {}
    out = []
    for t, e in hits:
        key = tuple(str(field(e, g)) for g in rule.group_by or [])
        w = windows[key]
        w.append((t, e))
        while w and w[0][0] < t - span:
            w.popleft()
        n = len(w) if rule.type.name == "EVENT_COUNT" else len({str(field(x, want.fieldref)) for _, x in w})
        if _cond_ok(want.op, want.count, n) and t > fired_until.get(key, float("-inf")):
            out.append(Alert(rule.name or str(rule.id), rule.title, rule.level.name.lower() if rule.level else "",
                             t, dict(zip(rule.group_by or [], key, strict=True)), n))
            fired_until[key] = t + span
    return out


def run(coll: SigmaCollection, events: list[dict]) -> list[Alert]:
    """Every alert the collection raises on these events. Base rules referenced by a
    correlation only feed it; they don't alert on their own unless marked `alert: true`."""
    feeders = {id(r.rule) for c in coll.rules if isinstance(c, SigmaCorrelationRule) for r in c.rules}
    out = []
    for rule in coll.rules:
        if isinstance(rule, SigmaCorrelationRule):
            out += correlate(rule, events)
        elif id(rule) not in feeders or rule.custom_attributes.get("alert"):
            for e in events:
                if matches(rule, e):
                    out.append(Alert(rule.name or str(rule.id), rule.title,
                                     rule.level.name.lower() if rule.level else "", timestamp(e), {}, 1))
    return sorted(out, key=lambda a: a.time)


def read_jsonl(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
