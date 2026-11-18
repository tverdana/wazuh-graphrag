"""lab/scenarios/spec.json: well formed, on agent hosts, and documented in lab/README.md."""

import json
import re
from pathlib import Path

from kg.etl import fields, runtime

ROOT = Path(__file__).resolve().parents[3]
SPEC = json.loads((ROOT / "lab" / "scenarios" / "spec.json").read_text())
README = (ROOT / "lab" / "README.md").read_text()
AGENT_HOSTS = {"lab-web-01", "lab-jump-01"}  # lab-db-01 stays disconnected on purpose


def test_spec_shape() -> None:
    scenarios = SPEC["scenarios"]
    assert len(scenarios) >= 8
    assert len({s["id"] for s in scenarios}) == len(scenarios)
    assert {s["host"] for s in scenarios} == AGENT_HOSTS
    inventory = json.loads(runtime.DEFAULT_INVENTORY.read_text())
    assert AGENT_HOSTS <= {h["host"] for h in inventory["hosts"]}
    for s in scenarios:
        assert s["expected"], s["id"]
        for e in s["expected"]:
            assert isinstance(e["rule"], int), s["id"]
            assert all(re.fullmatch(r"T\d{4}(\.\d{3})?", t) for t in e["techniques"])
            # match fields must map to Alert properties, so the graph can be checked
            match = {**s.get("match", {}), **e.get("match", {})}
            assert set(match) <= set(fields.ALERT_FIELDS), s["id"]
            for field, value in match.items():
                prop = fields.ALERT_FIELDS[field]
                assert fields.ALERT_PROPERTIES[prop](value) == value, (s["id"], field)


def test_correlation_rules_carry_their_timeframe() -> None:
    timeframes = {
        e["rule"]: e["timeframe"]
        for s in SPEC["scenarios"]
        for e in s["expected"]
        if "timeframe" in e
    }
    assert timeframes == {5712: 120, 5763: 120, 31151: 90, 40112: 240}
    for s in SPEC["scenarios"]:  # the same rule always has the same timeframe
        for e in s["expected"]:
            if e["rule"] in timeframes:
                assert e.get("timeframe") == timeframes[e["rule"]], s["id"]


def test_readme_table_lists_every_scenario() -> None:
    for s in SPEC["scenarios"]:
        [row] = [
            line for line in README.splitlines() if line.startswith(f"| `{s['id']}` |")
        ]
        assert f"| {s['host']} |" in row, s["id"]
        for e in s["expected"]:
            assert re.search(rf"\b{e['rule']}\b", row), (s["id"], e["rule"])
            for technique in e["techniques"]:
                assert technique in row, (s["id"], technique)
