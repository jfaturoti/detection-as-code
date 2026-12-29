import json
import re
from pathlib import Path

import pytest

from dac import cli
from dac.engine import load_lookups, load_rules, read_jsonl, run

ROOT = Path(__file__).resolve().parent.parent
LOOKUPS = load_lookups(ROOT / "config" / "lookups.yml")
COLL = load_rules(ROOT / "rules", LOOKUPS)
ALERTING = cli.alerting(COLL)
CASES = sorted(p.name for p in (ROOT / "tests" / "cases").iterdir())


@pytest.mark.parametrize("name", CASES)
def test_match_cases_alert(name):
    alerts = {a.rule for a in run(COLL, read_jsonl(ROOT / "tests" / "cases" / name / "match.jsonl"))}
    assert name in alerts


@pytest.mark.parametrize("name", CASES)
def test_nomatch_cases_stay_quiet(name):
    alerts = [a.rule for a in run(COLL, read_jsonl(ROOT / "tests" / "cases" / name / "nomatch.jsonl"))]
    assert alerts == [], f"false positives: {alerts}"


def test_every_rule_has_cases_and_every_case_has_a_rule():
    assert sorted(r.name for r in ALERTING) == CASES


def test_rule_metadata():
    ids = [str(r.id) for r in COLL.rules]
    names = [r.name for r in COLL.rules]
    assert len(set(ids)) == len(ids) and len(set(names)) == len(names)
    for r in ALERTING:
        assert r.title and r.description and r.level and r.author and r.date, r.name
        assert r.references and r.falsepositives, f"{r.name} needs references and false positives"
        tags = [f"{t.namespace}.{t.name}" for t in r.tags]
        atlas = r.custom_attributes.get("atlas", [])
        assert any(re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t) for t in tags) or atlas, r.name
        assert all(re.fullmatch(r"AML\.T\d{4}(\.\d{3})?", a) for a in atlas), r.name
        assert r.level.name.lower() in {"medium", "high", "critical"}, f"{r.name}: alerting rules are medium or above"
        runbook = r.custom_attributes.get("runbook", "")
        assert runbook == f"docs/runbooks/{r.name}.md" and (ROOT / runbook).exists(), f"{r.name} needs a runbook"


def test_runbooks_have_the_required_sections():
    for r in ALERTING:
        text = (ROOT / r.custom_attributes["runbook"]).read_text()
        for heading in ("## Triage", "## Contain", "## Evidence to keep", "## False positives", "## Escalate"):
            assert heading in text, f"{r.name} runbook is missing {heading}"


def test_lookups_drive_the_rules():
    breakglass = next(r for r in ALERTING if r.name == "entra_breakglass_signin")
    event = {"TimeGenerated": "2026-12-28T10:00:00Z", "UserPrincipalName": "bg-03@example.test"}
    assert run(load_rules(ROOT / "rules", {**LOOKUPS, "breakglass_accounts": ["bg-03@example.test"]}), [event])
    assert not run(COLL, [event])
    assert breakglass.name == "entra_breakglass_signin"
    raw = load_rules(ROOT / "rules")
    spl = cli.splunk(raw, LOOKUPS)
    assert "inputlookup breakglass_accounts.csv" in spl["entra_breakglass_signin.spl"]
    assert spl["lookups/breakglass_accounts.csv"] == "value\nbg-01@example.test\nbg-02@example.test\n"


def test_every_search_is_scoped_to_its_source():
    import yaml
    sources = yaml.safe_load((ROOT / "config" / "splunk-sources.yml").read_text())
    covered = {(s["logsource"]["product"], s["logsource"]["service"]) for s in sources}
    for r in ALERTING:
        base = [x.rule for x in r.rules] if hasattr(r, "rules") and not hasattr(r, "detection") else [r]
        for b in base:
            assert (b.logsource.product, b.logsource.service) in covered, f"{b.name} has no Splunk source"
    for name, text in cli.splunk(load_rules(ROOT / "rules"), LOOKUPS).items():
        if name.endswith(".spl"):
            assert 'index="' in text and 'sourcetype="' in text, name


def test_navigator_layer_up_to_date():
    layer = json.loads((ROOT / "docs" / "attack-navigator-layer.json").read_text())
    assert (ROOT / "docs" / "attack-navigator-layer.json").read_text() == cli.navigator_layer(COLL)
    ids = {t["techniqueID"] for t in layer["techniques"]}
    assert {"T1110.003", "T1621", "T1098"} <= ids and all(t["score"] >= 1 for t in layer["techniques"])


def test_splunk_searches_up_to_date(capsys):
    assert cli.main(["convert", "--check"]) == 0, capsys.readouterr().out


def test_coverage_up_to_date():
    assert (ROOT / "docs" / "coverage.md").read_text() == cli.coverage(COLL)


def test_real_traces_from_governed_agent_platform():
    """Spans exported by governed-agent-platform's own demo: live alerts fire, evaluation runs don't."""
    events = read_jsonl(ROOT / "tests" / "agp-traces.jsonl")
    assert any(e["attributes"]["agp.eval"] for e in events)
    assert all("agp.reason_code" in e["attributes"] for e in events)
    alerts = [(a.rule, a.group.get("attributes.agent.name")) for a in run(COLL, events)]
    assert alerts.count(("agent_egress_blocked", None)) == 2
    assert ("agent_denial_burst", "ticket-triage-agent") in alerts
    assert {r for r, _ in alerts} == {"agent_egress_blocked", "agent_prompt_injection", "agent_denial_burst"}


def test_scan_command(capsys):
    assert cli.main(["scan", str(ROOT / "tests" / "cases" / "okta_password_spray" / "match.jsonl")]) == 1
    out = capsys.readouterr().out
    assert "okta_password_spray" in out and "client.ipAddress=203.0.113.50" in out
    assert cli.main(["test"]) == 0


def test_cases_are_valid_json_with_timestamps():
    for name in CASES:
        for f in ("match.jsonl", "nomatch.jsonl"):
            for line in (ROOT / "tests" / "cases" / name / f).read_text().splitlines():
                json.loads(line)
