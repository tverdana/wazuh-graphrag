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


# --- strategy `vector` (needs Ollama with the embedding model; no LLM call) -------


def _ollama_has(model: str) -> bool:
    import httpx

    from kg.embeddings import ollama_base

    try:
        tags = httpx.get(f"{ollama_base()}/api/tags", timeout=2).json()
    except httpx.HTTPError:
        return False
    return any(m["name"] == model for m in tags.get("models", []))


needs_embeddings = pytest.mark.skipif(
    not _ollama_has("qwen3-embedding:0.6b"),
    reason="Ollama without qwen3-embedding:0.6b",
)


@pytest.fixture(scope="module")
def vector(graph):
    from kg.retrieval import make_strategy

    return make_strategy("vector", graph)


@needs_embeddings
@pytest.mark.parametrize(
    ("question", "expected"),
    [
        ("Which team owns lab-db-01?", {"host/lab-db-01", "team/Database team"}),
        # by description; asked by id ("rule 5712") the card is not in the top 20
        (
            "Which Wazuh rule detects sshd brute force with a non-existent user?",
            {"rule/5712"},
        ),
        ("How do I respond to SSH brute force?", {"runbook/runbooks/ssh-bruteforce"}),
    ],
)
def test_vector_finds_the_obvious_card(vector, question, expected) -> None:
    from kg.retrieval import block, retrieve

    run = retrieve(question, vector)
    ids = [item.id for item in run.items]
    assert expected <= set(ids), ids
    # equal budget: the cards fill it; no card left out would still fit
    assert len(ids) > 10 and run.context_tokens <= 5000
    assert all(block(d)[1] > 5000 - run.context_tokens for d in run.dropped)
    assert len(run.items) + len(run.dropped) == 111
    scores = [item.score for item in run.items]
    assert scores == sorted(scores, reverse=True)
    assert all(item.tokens and item.entity_ids for item in run.items)


@needs_embeddings
def test_vector_context_respects_a_small_budget(vector) -> None:
    from kg.retrieval import retrieve

    run = retrieve("Which mitigations apply to brute force?", vector, budget=600)
    assert run.items and run.dropped
    assert run.context_tokens <= 600


def test_smoke_gold_answers_are_current(graph) -> None:
    """eval/questions/smoke.jsonl holds the gold its gold_cypher gives on this graph."""
    from kg import evaluation

    path = evaluation.ROOT / "eval" / "questions" / "smoke.jsonl"
    questions = evaluation.load_questions(path)
    assert evaluation.fill_gold(graph, questions) == questions


def test_fairness_flags_a_question_the_corpus_cannot_answer(graph) -> None:
    """Every smoke gold entity has a card; T1003 (detected by no fired rule) has none."""
    from kg import evaluation

    path = evaluation.ROOT / "eval" / "questions" / "smoke.jsonl"
    for q in evaluation.load_questions(path):
        assert evaluation.undescribed(graph, q) == [], q["id"]
    unfair = {
        "id": "x",
        "type": "single-hop",
        "gold_entity_ids": ["Tactic:TA0006", "Technique:T1003"],
    }
    assert evaluation.undescribed(graph, unfair) == ["Technique:T1003"]
