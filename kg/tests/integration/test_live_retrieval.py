"""Live checks of the retrieval interface (skipped when Neo4j is down).

kg/kg.sh up (or kg/scripts/throwaway.sh up + KG_ENV_FILE=.env.throwaway), with the
retrieval layer loaded (uv run kg load all --offline)
uv run pytest tests/integration/test_live_retrieval.py -m live

A neo4j-graphrag retriever built by ReadOnlyGraph.retriever() runs its queries in
READ transactions: a write in its retrieval query fails with AccessMode.
"""

import socket
from urllib.parse import urlparse

import neo4j
import pytest
from neo4j_graphrag.retrievers import VectorCypherRetriever

from kg.client import ReadOnlyGraph
from kg.settings import load_settings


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
def graph():
    with ReadOnlyGraph.connect() as graph:
        if not graph.query("MATCH (c:Card) RETURN c.id AS id LIMIT 1"):
            pytest.skip("no Card layer in the graph (uv run kg load cards)")
        yield graph


def test_a_retriever_cannot_write(graph) -> None:
    [card] = graph.query("MATCH (c:Card) RETURN c.embedding AS v LIMIT 1")
    retriever = graph.retriever(
        VectorCypherRetriever,
        index_name="card_embedding",
        retrieval_query="CREATE (:KgProbe {id: 'probe'}) RETURN node.id AS id, score",
    )
    with pytest.raises(neo4j.exceptions.ClientError) as caught:
        retriever.search(query_vector=card["v"], top_k=1)
    assert caught.value.code == "Neo.ClientError.Statement.AccessMode"
    assert graph.query("MATCH (n:KgProbe) RETURN count(n) AS n") == [{"n": 0}]
