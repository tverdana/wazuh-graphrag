"""Live checks against the running Neo4j (skipped when it is not up).

kg/kg.sh up
uv run pytest tests/integration -m live

Proves that writes fail through ReadOnlyGraph: every write form is rejected by
the server with Neo.ClientError.Statement.AccessMode and the graph is unchanged.
"""

import socket
import uuid
from urllib.parse import urlparse

import neo4j
import pytest

from kg.client import ReadOnlyGraph
from kg.settings import load_settings

PROBE = "ReadOnlyProbe"


def _neo4j_up() -> bool:
    try:
        bolt = urlparse(load_settings().uri)
        socket.create_connection((bolt.hostname, bolt.port or 7687), timeout=1).close()
        return True
    except (RuntimeError, OSError):
        return False


pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(not _neo4j_up(), reason="Neo4j not running (kg/kg.sh up)"),
]


@pytest.fixture
def probe_id():
    """One probe node written with a normal (write) driver, removed afterwards."""
    settings = load_settings()
    probe_id = uuid.uuid4().hex
    with neo4j.GraphDatabase.driver(
        settings.uri, auth=(settings.user, settings.password)
    ) as admin:
        admin.execute_query(f"CREATE (:{PROBE} {{id: $id, v: 0}})", id=probe_id)
        yield probe_id
        admin.execute_query(f"MATCH (n:{PROBE}) DETACH DELETE n")
        admin.execute_query("DROP INDEX read_only_probe IF EXISTS")


@pytest.fixture
def graph():
    with ReadOnlyGraph.connect() as graph:
        yield graph


def test_read_query_works(graph: ReadOnlyGraph, probe_id: str) -> None:
    rows = graph.query(
        f"MATCH (n:{PROBE} {{id: $id}}) RETURN n.v AS v", {"id": probe_id}
    )
    assert rows == [{"v": 0}]


@pytest.mark.parametrize(
    "cypher",
    [
        f"CREATE (:{PROBE} {{id: 'new'}})",
        f"MERGE (:{PROBE} {{id: 'new'}})",
        f"MATCH (n:{PROBE} {{id: $id}}) SET n.v = 1",
        f"MATCH (n:{PROBE} {{id: $id}}) DETACH DELETE n",
        f"CREATE INDEX read_only_probe IF NOT EXISTS FOR (n:{PROBE}) ON (n.id)",
        f"CALL apoc.create.node(['{PROBE}'], {{id: 'new'}}) YIELD node RETURN node",
        # APOC procedures that run their statement in an inner transaction
        f"CALL apoc.periodic.iterate('RETURN 1', 'CREATE (:{PROBE} {{id: \"new\"}})', {{}})",
        f"CALL apoc.cypher.doIt('CREATE (:{PROBE} {{id: \"new\"}})', {{}}) YIELD value RETURN value",
    ],
)
def test_write_query_fails(graph: ReadOnlyGraph, probe_id: str, cypher: str) -> None:
    with pytest.raises(neo4j.exceptions.ClientError) as err:
        graph.query(cypher, {"id": probe_id})
    assert err.value.code == "Neo.ClientError.Statement.AccessMode"

    rows = graph.query(f"MATCH (n:{PROBE}) RETURN n.id AS id, n.v AS v")
    assert rows == [{"id": probe_id, "v": 0}]
    indexes = graph.query(
        "SHOW INDEXES YIELD name WHERE name = 'read_only_probe' RETURN name"
    )
    assert indexes == []
