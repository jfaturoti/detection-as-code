import pytest
from sigma.collection import SigmaCollection

from dac.engine import MISSING, field, matches, run, timestamp

HEAD = ("title: t\nid: 6b0e9f3a-0000-4000-8000-{n:012d}\nname: r{n}\nstatus: test\nlevel: high\n"
        "logsource:\n  product: x\n")


def rule(detection: str, n: int = 1):
    c = SigmaCollection.from_yaml(HEAD.format(n=n) + "detection:\n" + detection)
    return c.rules[0]


def ev(**kw):
    return {"@timestamp": "2026-12-28T10:00:00Z", **kw}


@pytest.mark.parametrize("det, event, expected", [
    ("  s:\n    a|startswith: Ab\n  condition: s", ev(a="abc"), True),
    ("  s:\n    a|endswith: '.exe'\n  condition: s", ev(a="C:\\\\x.EXE"), True),
    ("  s:\n    a|contains|all:\n      - x\n      - y\n  condition: s", ev(a="x..y"), True),
    ("  s:\n    a|contains|all:\n      - x\n      - y\n  condition: s", ev(a="x"), False),
    ("  s:\n    a|re: '^ab+c$'\n  condition: s", ev(a="abbbc"), True),
    ("  s:\n    ip|cidr: 10.0.0.0/8\n  condition: s", ev(ip="10.2.3.4"), True),
    ("  s:\n    ip|cidr: 10.0.0.0/8\n  condition: s", ev(ip="not-an-ip"), False),
    ("  s:\n    n|gte: 5\n  condition: s", ev(n=5), True),
    ("  s:\n    n|lt: 5\n  condition: s", ev(n="7"), False),
    ("  s:\n    a|exists: true\n  condition: s", ev(b=1), False),
    ("  s:\n    a: null\n  condition: s", ev(b=1), True),
    ("  s:\n    a: 3\n  condition: s", ev(a="3"), True),
    ("  s:\n    a: true\n  condition: s", ev(a=True), True),
    ("  s:\n    a: x\n  condition: s", ev(a=["y", "X"]), True),
    ("  s:\n    a|cased: Abc\n  condition: s", ev(a="abc"), False),
    ("  s:\n    a|cased: Abc\n  condition: s", ev(a="Abc"), True),
    ("  s:\n    - evil.test\n  condition: s", ev(url="https://EVIL.test/a"), True),
    ("  a1:\n    a: 1\n  a2:\n    b: 2\n  condition: 1 of a*", ev(b=2), True),
    ("  a1:\n    a: 1\n  a2:\n    b: 2\n  condition: all of a*", ev(b=2), False),
    ("  s:\n    a: 1\n  f:\n    b: 2\n  condition: s and not f", ev(a=1, b=2), False),
])
def test_modifiers_and_conditions(det, event, expected):
    assert matches(rule(det), event) is expected


def test_field_lookup_with_dotted_keys():
    e = {"attributes": {"agent.name": "x", "a": {"b": 1}}, "flat.key": 2}
    assert field(e, "attributes.agent.name") == "x" and field(e, "attributes.a.b") == 1
    assert field(e, "flat.key") == 2 and field(e, "attributes.nope") is MISSING


def test_timestamps():
    assert timestamp({"published": "2026-12-28T10:00:00Z"}) == timestamp({"startTimeUnixNano": 1798452000 * 10**9})
    with pytest.raises(ValueError):
        timestamp({"x": 1})


CORR = """
title: base
id: 6b0e9f3a-0000-4000-8000-000000000101
name: base
status: test
level: informational
logsource:
  product: x
detection:
  s:
    kind: fail
  condition: s
---
title: corr
id: 6b0e9f3a-0000-4000-8000-000000000102
name: corr
status: test
level: high
correlation:
  type: {type}
  rules: [base]
  group-by: [host]
  timespan: 60s
  condition:
    gte: 3
{field}"""


def fails(times, host="h", user=None):
    out = []
    for i, t in enumerate(times):
        out.append({"@timestamp": f"2026-12-28T10:{t // 60:02d}:{t % 60:02d}Z", "kind": "fail", "host": host,
                    "user": user or f"u{i}"})
    return out


def corr(kind):
    c = SigmaCollection.from_yaml(CORR.format(type=kind, field="    field: user" if kind == "value_count" else ""))
    c.resolve_rule_references()
    return c


def test_event_count_window_edges():
    c = corr("event_count")
    assert [a.value for a in run(c, fails([0, 30, 60]))] == [3]       # exactly 60s apart: still inside
    assert run(c, fails([0, 30, 61])) == []                            # 61s: outside
    assert len(run(c, fails([0, 1, 2, 3, 4]))) == 1                    # one alert per window, not per event
    assert len(run(c, fails([0, 1, 2]) + fails([0, 1, 2], host="other"))) == 2


def test_value_count_counts_distinct_values():
    c = corr("value_count")
    assert run(c, fails([0, 1, 2], user="same")) == []
    assert len(run(c, fails([0, 1, 2]))) == 1


def test_unsupported_value_types_fail_loudly():
    r = rule("  s:\n    a|fieldref: b\n  condition: s", n=7)
    with pytest.raises(NotImplementedError):
        matches(r, ev(a=1, b=1))


def test_unsupported_correlation_type():
    c = SigmaCollection.from_yaml(CORR.format(type="temporal", field="").replace("  condition:\n    gte: 3\n", ""))
    c.resolve_rule_references()
    with pytest.raises(NotImplementedError):
        run(c, fails([0]))
