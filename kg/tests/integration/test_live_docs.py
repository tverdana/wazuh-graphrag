"""Live: the Cypher of docs/onboarding.md's guided tour runs and finds data.

Needs Neo4j with the snapshot graph (uv run kg load all --offline); read-only.
uv run pytest tests/integration/test_live_docs.py -m live
"""

import re
import socket
from pathlib import Path
from urllib.parse import urlparse

import pytest

from kg.client import ReadOnlyGraph
from kg.settings import load_settings

ONBOARDING = Path(__file__).resolve().parents[3] / "docs" / "onboarding.md"
TOUR = re.findall(r"```cypher\n(.*?)```", ONBOARDING.read_text(), re.S)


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
            pytest.skip("no snapshot graph with cards (uv run kg load all --offline)")
        yield graph


def test_the_tour_has_eight_to_ten_queries() -> None:
    assert 8 <= len(TOUR) <= 10


@pytest.mark.parametrize("cypher", TOUR, ids=[f"q{i}" for i in range(1, len(TOUR) + 1)])
def test_tour_query_finds_data(graph, cypher) -> None:
    assert graph.query(cypher)
