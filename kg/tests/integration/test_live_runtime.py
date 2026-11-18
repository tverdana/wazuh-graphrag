"""Live checks of the runtime layer (skipped when Neo4j or the lab is down).

kg/kg.sh up && lab/lab.sh up && lab/lab.sh scenarios
uv run pytest tests/integration -m live

The module loads the runtime layer from the lab, then checks it against the
scenario spec (lab/scenarios/spec.json): the scenario verify step passes, every
scenario's alerts are in the graph, integrity rules return 0, the findings name
lab-backup-01 and lab-db-01, and a multi-hop query (hosts with credential-access
alerts and their teams) matches the spec. Snapshot: exporting the loaded layer
and loading it back changes nothing; the committed snapshot loads with the
counts it records. The module ends with that committed snapshot loaded, the
state the benchmark uses.
"""

import json
import socket
import subprocess
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlparse

import pytest
from wazuh_mcp.settings import load_settings as load_wazuh_settings

from kg import ontology
from kg.client import ReadOnlyGraph
from kg.etl import attack, fields, rules, runbooks, runtime
from kg.settings import load_settings
from kg.writer import COUNTERS, GraphWriter

ROOT = Path(__file__).resolve().parents[3]
SPEC = json.loads((ROOT / "lab" / "scenarios" / "spec.json").read_text())["scenarios"]
LAST_RUN = ROOT / "lab" / ".scenarios-last-run.json"
SCENARIOS = ROOT / "lab" / "scripts" / "scenarios.py"
SNAPSHOTS = sorted(runtime.SNAPSHOT_DIR.glob("runtime-*.json"))
RUNTIME_LABELS = ("Team", "Host", "Agent", "Alert")
RUNTIME_RELS = ("OWNED_BY", "RUNS_AGENT", "RAISED_ON", "TRIGGERED_BY")


def _reachable(url: str, default_port: int) -> bool:
    parsed = urlparse(url)
    try:
        socket.create_connection(
            (parsed.hostname, parsed.port or default_port), timeout=1
        ).close()
        return True
    except OSError:
        return False


def _neo4j_up() -> bool:
    try:
        return _reachable(load_settings().uri, 7687)
    except RuntimeError:
        return False


def _lab_up() -> bool:
    try:
        return _reachable(load_wazuh_settings().api_url, 55000)
    except RuntimeError:  # no lab/readonly.env, or not a lab host
        return False


pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(not _neo4j_up(), reason="Neo4j not running (kg/kg.sh up)"),
    pytest.mark.skipif(not _lab_up(), reason="Wazuh lab not running (lab/lab.sh up)"),
]


def runtime_counts(graph: ReadOnlyGraph) -> Counter:
    counts: Counter = Counter()
    for label in RUNTIME_LABELS:
        counts[label] = graph.query(f"MATCH (n:{label}) RETURN count(n) AS n")[0]["n"]
    for rtype in RUNTIME_RELS:
        counts[rtype] = graph.query(f"MATCH ()-[r:{rtype}]->() RETURN count(r) AS n")[
            0
        ]["n"]
    return counts


@pytest.fixture(scope="module")
def live_load():
    """The runtime layer from the lab (the static layer first if it is missing)."""
    with GraphWriter.connect() as writer:
        writer.apply_schema(ontology.statements())
        if not writer.ids("Rule", rules.SOURCE):
            for loader in (attack.load, rules.load, runbooks.load):
                loader(writer)
        return runtime.load(writer)


@pytest.fixture(scope="module")
def graph(live_load):
    with ReadOnlyGraph.connect() as graph:
        yield graph


@pytest.fixture(scope="module")
def runs() -> dict[str, str]:
    if not LAST_RUN.is_file():
        pytest.skip("no recorded scenario run; run `lab/lab.sh scenarios` first")
    return json.loads(LAST_RUN.read_text())


def test_scenario_verify_passes(runs) -> None:
    result = subprocess.run(
        [sys.executable, "-I", str(SCENARIOS), "verify"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"{len(SPEC)} of {len(SPEC)} scenarios verified" in result.stdout


def test_load_report(live_load) -> None:
    reports = {r.name: r for r in live_load}
    assert list(reports) == ["inventory", "agents", "alerts"]
    assert len(reports["inventory"].data.nodes[1].rows) == 5  # hosts
    assert reports["agents"].data.skipped["agent 000 is the Wazuh manager"] == 1
    # the injected ssh user name of `lab.sh alerts injection` is too long for a user
    assert reports["alerts"].data.rejected["srcuser: longer than 32"] >= 1


@pytest.mark.parametrize("scenario", SPEC, ids=[s["id"] for s in SPEC])
def test_each_scenario_has_its_alerts_in_the_graph(graph, runs, scenario) -> None:
    since = fields.timestamp(runs[scenario["id"]].replace("Z", ".000+0000"))
    for expected in scenario["expected"]:
        match = {**scenario.get("match", {}), **expected.get("match", {})}
        where = " AND ".join(
            f"a.{fields.ALERT_FIELDS[field]} = $m{i}" for i, field in enumerate(match)
        )
        rows = graph.query(
            "MATCH (h:Host {id: $host})<-[:RAISED_ON]-(a:Alert)"
            "-[:TRIGGERED_BY]->(r:Rule {id: $rule}) "
            f"WHERE a.timestamp >= $since {'AND ' + where if where else ''} "
            "RETURN count(a) AS n",
            {
                "host": scenario["host"],
                "rule": expected["rule"],
                "since": since,
                **{f"m{i}": v for i, v in enumerate(match.values())},
            },
        )
        assert rows[0]["n"] >= 1, (scenario["id"], expected["rule"])
        detects = graph.query(
            "MATCH (:Rule {id: $rule})-[:DETECTS]->(t:Technique) RETURN t.id AS id",
            {"rule": expected["rule"]},
        )
        assert {r["id"] for r in detects} == set(expected["techniques"])


def test_integrity_rules_return_zero(graph) -> None:
    for name, cypher in ontology.named_queries().items():
        assert graph.query(cypher) == [], name


def test_findings_name_the_intended_gaps(graph) -> None:
    findings = ontology.named_queries(ontology.FINDINGS_FILE)
    gaps = graph.query(findings["monitored_host_without_agent"])
    assert [r["host"] for r in gaps] == ["lab-backup-01"]
    disconnected = graph.query(findings["disconnected_agent"])
    assert [r["host"] for r in disconnected] == ["lab-db-01"]
    assert disconnected[0]["team"] == "Database team"


CREDENTIAL_ACCESS_HOSTS = """
MATCH (team:Team)<-[:OWNED_BY]-(h:Host)<-[:RAISED_ON]-(:Alert)-[:TRIGGERED_BY]->(:Rule)
      -[:DETECTS]->(:Technique)-[:IN_TACTIC]->(:Tactic {shortname: 'credential-access'})
RETURN DISTINCT h.id AS host, team.id AS team
"""


def test_hosts_with_credential_access_alerts_and_their_teams_match_the_spec(
    graph,
) -> None:
    credential_access = {
        r["id"]
        for r in graph.query(
            "MATCH (t:Technique)-[:IN_TACTIC]->(:Tactic {shortname: "
            "'credential-access'}) RETURN t.id AS id"
        )
    }
    owners = {
        r["host"]: r["team"]
        for r in graph.query(
            "MATCH (h:Host)-[:OWNED_BY]->(t:Team) RETURN h.id AS host, t.id AS team"
        )
    }
    expected = {
        (s["host"], owners[s["host"]])
        for s in SPEC
        if any(set(e["techniques"]) & credential_access for e in s["expected"])
    }
    assert expected == {
        ("lab-jump-01", "Infrastructure team"),
        ("lab-web-01", "Web Platform team"),
    }
    found = {(r["host"], r["team"]) for r in graph.query(CREDENTIAL_ACCESS_HOSTS)}
    assert found == expected


def test_snapshot_round_trip_changes_nothing(graph, tmp_path) -> None:
    before = runtime_counts(graph)
    snapshot = runtime.export_snapshot(graph)
    path = tmp_path / "runtime.json"
    path.write_text(runtime.dumps(snapshot))
    assert "full_log" not in path.read_text()
    with GraphWriter.connect() as writer:
        reports = runtime.load(writer, path)
    for report in reports:
        counters = report.counters()
        assert {k: counters[k] for k in COUNTERS} == dict.fromkeys(COUNTERS, 0), (
            report.name
        )
    assert runtime_counts(graph) == before


@pytest.mark.skipif(not SNAPSHOTS, reason="no committed snapshot in kg/data/snapshots")
def test_committed_snapshot_loads_with_its_recorded_counts(graph) -> None:
    path = SNAPSHOTS[-1]
    snapshot = json.loads(path.read_text())
    recorded: Counter = Counter()
    for part in snapshot["parts"]:
        recorded.update({label: len(rows) for label, rows in part["nodes"].items()})
        recorded.update({rel["type"]: len(rel["rows"]) for rel in part["rels"]})
    with GraphWriter.connect() as writer:
        reports = runtime.load(writer, path)
        again = runtime.load(writer, path)
    assert all(not r.data.rejected for r in reports)
    assert runtime_counts(graph) == recorded
    for report in again:  # idempotent
        assert report.counters()["properties_set"] == 0, report.name
    for name, cypher in ontology.named_queries().items():
        assert graph.query(cypher) == [], name
