"""Live checks of the retrieval layer (skipped when Neo4j or Ollama is down).

kg/kg.sh up (or kg/scripts/throwaway.sh up + KG_ENV_FILE=.env.throwaway), Ollama
with qwen3-embedding:0.6b
uv run pytest tests/integration/test_live_cards.py -m live

Loads the cards twice (needs the other layers in the graph): the second load
embeds nothing (cache) and changes nothing. Checks the vector index
configuration and that every card is its own nearest neighbour.
"""

import socket
from urllib.parse import urlparse

import httpx
import pytest

from kg import corpus, ontology
from kg.client import ReadOnlyGraph
from kg.embeddings import DIMENSIONS, MODEL, ollama_base
from kg.etl import cards
from kg.settings import load_settings
from kg.writer import COUNTERS, GraphWriter


def _neo4j_up() -> bool:
    try:
        parsed = urlparse(load_settings().uri)
        socket.create_connection((parsed.hostname, parsed.port or 7687), 1).close()
        return True
    except (RuntimeError, OSError):
        return False


def _ollama_has_model() -> bool:
    try:
        tags = httpx.get(f"{ollama_base()}/api/tags", timeout=2).json()
    except httpx.HTTPError:
        return False
    return any(m["name"] == MODEL for m in tags.get("models", []))


pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(not _neo4j_up(), reason="Neo4j not running (kg/kg.sh up)"),
    pytest.mark.skipif(not _ollama_has_model(), reason=f"Ollama without {MODEL}"),
]


@pytest.fixture(scope="module")
def second_load():
    with GraphWriter.connect() as writer:
        if not writer.ids("Host"):
            pytest.skip("no runtime layer in the graph (uv run kg load all --offline)")
        writer.apply_schema(ontology.statements())  # as `kg load` does: the index
        cards.load(writer)
        return cards.load(writer)


@pytest.fixture(scope="module")
def graph(second_load):
    with ReadOnlyGraph.connect() as graph:
        yield graph


def test_second_load_embeds_and_changes_nothing(second_load) -> None:
    counters = second_load.counters()
    assert {k: counters[k] for k in COUNTERS} == dict.fromkeys(COUNTERS, 0)
    assert any("embedded 0 with" in note for note in second_load.notes)


def test_cards_match_the_corpus_of_the_graph(graph) -> None:
    rows = graph.query("MATCH (c:Card) RETURN c.id AS id, c.entity_ids AS ids")
    generated = corpus.generate(graph)
    assert {r["id"]: r["ids"] for r in rows} == {c.id: c.entity_ids for c in generated}


def test_vector_index_is_1024_cosine_unquantized(graph) -> None:
    [index] = graph.query(
        "SHOW VECTOR INDEXES YIELD name, state, labelsOrTypes, properties, options "
        "WHERE name = 'card_embedding' "
        "RETURN state, labelsOrTypes, properties, options.indexConfig AS config"
    )
    assert index["state"] == "ONLINE"
    assert (index["labelsOrTypes"], index["properties"]) == (["Card"], ["embedding"])
    config = index["config"]
    assert config["vector.dimensions"] == DIMENSIONS
    assert config["vector.similarity_function"] == "COSINE"
    assert config["vector.quantization.type"] == "NONE"


def test_every_card_is_its_own_nearest_neighbour(graph) -> None:
    rows = graph.query(
        "MATCH (c:Card) "
        "CALL (c) { MATCH (n:Card) SEARCH n IN (VECTOR INDEX card_embedding "
        "FOR c.embedding LIMIT 1) SCORE AS score RETURN n.id AS nearest, score } "
        "RETURN c.id AS id, nearest, score"
    )
    assert rows
    for row in rows:
        assert row["nearest"] == row["id"] and row["score"] > 0.9999, row
