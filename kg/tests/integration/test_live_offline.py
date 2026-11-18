"""Live checks of the offline build (skipped when Neo4j is down; no lab needed).

kg/kg.sh up (or kg/scripts/throwaway.sh up + KG_ENV_FILE=.env.throwaway)
uv run pytest tests/integration/test_live_offline.py -m live

Loads the committed rule and runtime snapshots (what `kg load all --offline` does
after ATT&CK) and exports them back: the rules export is byte-identical to the
committed file, the runtime export equal apart from its `created` time, and a
second load changes nothing. Writes the Rule and runtime layers of the graph it
runs against.
"""

import json
import socket
from urllib.parse import urlparse

import pytest

from kg import ontology
from kg.client import ReadOnlyGraph
from kg.etl import attack, rules, runtime, snapshot
from kg.settings import load_settings
from kg.writer import COUNTERS, GraphWriter


def _neo4j_up() -> bool:
    try:
        parsed = urlparse(load_settings().uri)
        socket.create_connection((parsed.hostname, parsed.port or 7687), 1).close()
        return True
    except (RuntimeError, OSError):
        return False


pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(not _neo4j_up(), reason="Neo4j not running (kg/kg.sh up)"),
]


@pytest.fixture(scope="module")
def second_load() -> list:
    with GraphWriter.connect() as writer:
        if not writer.ids("Technique", attack.SOURCE):
            pytest.skip("no ATT&CK layer in the graph (uv run kg load attack)")
        writer.apply_schema(ontology.statements())  # as `kg load` does
        rules.load(writer, rules.OFFLINE_SNAPSHOT)
        runtime.load(writer, runtime.BENCHMARK_SNAPSHOT)
        return [
            rules.load(writer, rules.OFFLINE_SNAPSHOT),
            *runtime.load(writer, runtime.BENCHMARK_SNAPSHOT),
        ]


@pytest.fixture(scope="module")
def graph(second_load):
    with ReadOnlyGraph.connect() as graph:
        yield graph


def test_second_offline_load_changes_nothing(second_load) -> None:
    for report in second_load:
        counters = report.counters()
        assert {k: counters[k] for k in COUNTERS} == dict.fromkeys(COUNTERS, 0), (
            report.name
        )


def test_rules_snapshot_round_trips_byte_identical(graph) -> None:
    exported = snapshot.dumps(rules.export_snapshot(graph))
    assert exported == rules.OFFLINE_SNAPSHOT.read_text()


def test_runtime_snapshot_round_trips(graph) -> None:
    committed = json.loads(runtime.BENCHMARK_SNAPSHOT.read_text())
    exported = runtime.export_snapshot(graph)
    assert {**exported, "created": committed["created"]} == committed
