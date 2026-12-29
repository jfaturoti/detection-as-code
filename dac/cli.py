"""Command line.

  dac test                 replay every rule's test cases (match must alert, nomatch must stay quiet)
  dac convert              write Splunk searches to splunk/, one .spl per alerting rule
  dac convert --check      fail if splunk/ is out of date with the rules
  dac coverage             write docs/coverage.md: rules by ATT&CK and ATLAS technique
  dac scan FILE.jsonl      run every rule over a log file and print the alerts
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
from collections import defaultdict
from pathlib import Path

import yaml
from sigma.backends.splunk import SplunkBackend
from sigma.collection import SigmaCollection
from sigma.correlations import SigmaCorrelationRule
from sigma.processing.conditions import LogsourceCondition
from sigma.processing.pipeline import ProcessingItem, ProcessingPipeline
from sigma.processing.transformations import AddConditionTransformation, QueryExpressionPlaceholderTransformation

from .engine import load_lookups, load_rules, read_jsonl, run

ROOT = Path(__file__).resolve().parent.parent
LOOKUPS = ROOT / "config" / "lookups.yml"
SOURCES = ROOT / "config" / "splunk-sources.yml"
SPLUNK_LOOKUP = "[| inputlookup {id}.csv | rename value as {field} | fields {field}]"


def splunk_backend() -> SplunkBackend:
    """Scope each search to its index and sourcetype, and read lookups with inputlookup."""
    items = []
    for src in yaml.safe_load(SOURCES.read_text(encoding="utf-8")):
        items.append(ProcessingItem(AddConditionTransformation({"index": src["index"],
                                                                "sourcetype": src["sourcetype"]}),
                                    rule_conditions=[LogsourceCondition(**src["logsource"])]))
    items.append(ProcessingItem(QueryExpressionPlaceholderTransformation(expression=SPLUNK_LOOKUP)))
    return SplunkBackend(processing_pipeline=ProcessingPipeline(name="dac splunk", items=items))


def alerting(coll: SigmaCollection) -> list:
    feeders = {id(r.rule) for c in coll.rules if isinstance(c, SigmaCorrelationRule) for r in c.rules}
    return [r for r in coll.rules if id(r) not in feeders]


def test_cases(coll: SigmaCollection, cases: Path) -> list[str]:
    problems = []
    names = {r.name for r in alerting(coll)}
    for name in sorted(names):
        d = cases / name
        if not (d / "match.jsonl").exists() or not (d / "nomatch.jsonl").exists():
            problems.append(f"{name}: missing tests/cases/{name}/match.jsonl or nomatch.jsonl")
            continue
        hit = {a.rule for a in run(coll, read_jsonl(d / "match.jsonl"))}
        miss = {a.rule for a in run(coll, read_jsonl(d / "nomatch.jsonl"))}
        if name not in hit:
            problems.append(f"{name}: did not alert on its match cases")
        if name in miss:
            problems.append(f"{name}: alerted on its nomatch cases (false positive)")
    return problems


def splunk(coll: SigmaCollection, lookups: dict[str, list[str]]) -> dict[str, str]:
    """Splunk searches, plus one lookup CSV per list in config/lookups.yml."""
    out = {}
    for rule in alerting(coll):
        if isinstance(rule, SigmaCorrelationRule):
            sub = SigmaCollection([r.rule for r in rule.rules] + [rule])
            sub.resolve_rule_references()
            converted = splunk_backend().convert(sub)
        else:
            converted = splunk_backend().convert_rule(rule)
        query = "\n".join(converted).strip()
        runbook = rule.custom_attributes.get("runbook", "")
        out[f"{rule.name}.spl"] = (f"``` {rule.title} | {rule.id} | level {rule.level.name.lower()} | "
                                   f"runbook {runbook} ```\n{query}\n")
    for name, values in sorted(lookups.items()):
        out[f"lookups/{name}.csv"] = "value\n" + "".join(f"{v}\n" for v in values)
    return out


def techniques(rule) -> list[str]:
    out = [f"ATT&CK {t.name.upper()}" for t in rule.tags if t.namespace == "attack" and t.name.lower().startswith("t")]
    out += [f"ATLAS {a}" for a in rule.custom_attributes.get("atlas", [])]
    return out


def navigator_layer(coll: SigmaCollection) -> str:
    """An ATT&CK Navigator layer: every technique with a rule, scored by how many rules cover it."""
    hits: dict[str, list[str]] = defaultdict(list)
    for rule in alerting(coll):
        for t in rule.tags:
            if t.namespace == "attack" and t.name.lower().startswith("t"):
                hits[t.name.upper()].append(rule.name)
    layer = {
        "name": "detection-as-code coverage", "domain": "enterprise-attack",
        "description": "Techniques covered by rules in github.com/jfaturoti/detection-as-code",
        "versions": {"layer": "4.5", "navigator": "5.1.0"},
        "gradient": {"colors": ["#c6dbef", "#2171b5"], "minValue": 0, "maxValue": max(map(len, hits.values()))},
        "techniques": [{"techniqueID": t, "score": len(rs), "comment": ", ".join(sorted(rs)), "enabled": True}
                       for t, rs in sorted(hits.items())],
    }
    return json.dumps(layer, indent=2) + "\n"


def coverage(coll: SigmaCollection) -> str:
    by_tech: dict[str, list[str]] = defaultdict(list)
    for rule in alerting(coll):
        for tech in techniques(rule):
            by_tech[tech].append(rule.name)
    lines = ["# Coverage", "", f"{len(alerting(coll))} alerting rules, generated by `python -m dac coverage`. "
             "The same ATT&CK coverage, as a layer for the ATT&CK Navigator, is in attack-navigator-layer.json.", "",
             "| Technique | Rules |", "|---|---|"]
    for tech in sorted(by_tech):
        lines.append(f"| {tech} | {', '.join(sorted(by_tech[tech]))} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="dac", description="Detections as code")
    ap.add_argument("--rules", type=Path, default=ROOT / "rules")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("test")
    c = sub.add_parser("convert")
    c.add_argument("--check", action="store_true")
    sub.add_parser("coverage")
    s = sub.add_parser("scan")
    s.add_argument("file", type=Path)
    args = ap.parse_args(argv)
    lookups = load_lookups(LOOKUPS)
    coll = load_rules(args.rules, lookups)

    if args.cmd == "test":
        problems = test_cases(coll, ROOT / "tests" / "cases")
        for p in problems:
            print(f"FAIL {p}")
        print(f"{len(alerting(coll))} rules, {len(problems)} failure(s)")
        return 1 if problems else 0
    if args.cmd == "convert":
        out, folder = splunk(load_rules(args.rules), lookups), ROOT / "splunk"
        if args.check:
            stale = [n for n, q in out.items() if not (folder / n).exists() or (folder / n).read_text() != q]
            existing = [str(p.relative_to(folder)) for p in folder.rglob("*") if p.suffix in (".spl", ".csv")]
            extra = [n for n in existing if n not in out]
            for n in stale + extra:
                print(f"out of date: splunk/{n}")
            return 1 if stale or extra else 0
        for n, q in out.items():
            (folder / n).parent.mkdir(parents=True, exist_ok=True)
            (folder / n).write_text(q)
        print(f"wrote {sum(n.endswith('.spl') for n in out)} searches and "
              f"{sum(n.endswith('.csv') for n in out)} lookups to splunk/")
        return 0
    if args.cmd == "coverage":
        (ROOT / "docs" / "coverage.md").write_text(coverage(coll))
        (ROOT / "docs" / "attack-navigator-layer.json").write_text(navigator_layer(coll))
        print("wrote docs/coverage.md and docs/attack-navigator-layer.json")
        return 0
    alerts = run(coll, read_jsonl(args.file))
    for a in alerts:
        when = dt.datetime.fromtimestamp(a.time, dt.UTC).strftime("%Y-%m-%d %H:%M:%S")
        group = ", ".join(f"{k}={v}" for k, v in a.group.items())
        print(f"{when}  [{a.level:<8}] {a.rule}" + (f"  ({group}, count {a.value})" if group else ""))
    print(f"{len(alerts)} alert(s)")
    return 1 if alerts else 0
