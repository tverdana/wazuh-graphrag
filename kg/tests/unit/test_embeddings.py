"""Embeddings (fake Ollama via httpx.MockTransport) and Card rows; no network."""

import hashlib
import json

import httpx
import pytest

from kg import corpus, embeddings
from kg.etl import cards


def fake_ollama(requests: list, dims: int = embeddings.DIMENSIONS, status: int = 200):
    def handle(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        requests.append(body)
        if status != 200:
            return httpx.Response(status, text="model not found")
        vector = [len(body["input"]) / 1000] + [0.0] * (dims - 1)
        return httpx.Response(
            200, json={"embeddings": [vector], "prompt_eval_count": len(body["input"])}
        )

    return embeddings.OllamaEmbedder(
        base_url="http://ollama.test",
        client=httpx.Client(transport=httpx.MockTransport(handle)),
    )


def test_query_text_follows_the_model_card() -> None:
    text = embeddings.query_text("Who owns lab-db-01?")
    assert text == f"Instruct: {embeddings.QUERY_TASK}\nQuery:Who owns lab-db-01?"


def test_documents_are_embedded_without_instruction_and_never_truncated() -> None:
    requests: list = []
    embedder = fake_ollama(requests)
    result = embedder.embed("Host lab-db-01")
    assert requests == [
        {"model": "qwen3-embedding:0.6b", "input": "Host lab-db-01", "truncate": False}
    ]
    assert len(result.vector) == 1024 and result.tokens == len("Host lab-db-01")


def test_query_embedder_adds_the_instruction() -> None:
    requests: list = []
    embedder = embeddings.QueryEmbedder(fake_ollama(requests))
    embedder.embed_query("Who owns lab-db-01?")
    assert requests[0]["input"].startswith("Instruct: ")
    assert embedder.embedding_model_name == "qwen3-embedding:0.6b"


def test_token_counter_counts_like_card_tokens_once_per_text() -> None:
    requests: list = []
    count = embeddings.TokenCounter(fake_ollama(requests))
    assert count("Rule:5712: Wazuh rule") == len("Rule:5712: Wazuh rule")
    assert count("Rule:5712: Wazuh rule") == len("Rule:5712: Wazuh rule")
    assert count("Host:lab-db-01") == len("Host:lab-db-01")
    # no instruction (documents, like the cards), never truncated, cached by text
    assert [r["input"] for r in requests] == ["Rule:5712: Wazuh rule", "Host:lab-db-01"]
    assert all(r["truncate"] is False for r in requests)


def test_ollama_errors_are_clear() -> None:
    with pytest.raises(
        embeddings.EmbeddingError, match=r"ollama pull qwen3-embedding:0\.6b"
    ):
        fake_ollama([], status=404).embed("x")
    with pytest.raises(embeddings.EmbeddingError, match="returned 8 dimensions"):
        fake_ollama([], dims=8).embed("x")

    def refuse(request):
        raise httpx.ConnectError("connection refused")

    down = embeddings.OllamaEmbedder(
        base_url="http://ollama.test",
        client=httpx.Client(transport=httpx.MockTransport(refuse)),
    )
    with pytest.raises(embeddings.EmbeddingError, match="Ollama is not reachable"):
        down.embed("x")


def test_cache_embeds_each_text_once_and_persists(tmp_path) -> None:
    requests: list = []
    embedder = fake_ollama(requests)
    cache = embeddings.EmbeddingCache(directory=tmp_path)
    first, new = embeddings.embed_documents(["a", "bb", "a"], embedder, cache)
    assert new == 2 and len(requests) == 2 and first[0] == first[2]
    reopened = embeddings.EmbeddingCache(directory=tmp_path)
    again, new = embeddings.embed_documents(["bb", "a"], embedder, reopened)
    assert new == 0 and len(requests) == 2 and again == [first[1], first[0]]
    assert cache.path.name == "embeddings-qwen3-embedding-0.6b.jsonl"
    other_model = embeddings.EmbeddingCache(model="other", directory=tmp_path)
    assert other_model.get("a") is None  # the key covers the model


def test_card_rows_and_describes_edges() -> None:
    card = corpus.Card(
        "rule/5712", "rule", ["Rule:5712", "Rule:5710", "Technique:T1110"], "Rule 5712."
    )
    embedding = embeddings.Embedding([0.1] * 1024, 5)
    data = cards.parse_cards([card], [embedding], "qwen3-embedding:0.6b")
    [row] = data.nodes[0].rows
    assert row["text_sha256"] == hashlib.sha256(b"Rule 5712.").hexdigest()
    assert (row["tokens"], row["embedding_model"]) == (5, "qwen3-embedding:0.6b")
    assert data.replace  # derived layer: stale cards are deleted
    edges = {r.end: r.rows for r in data.rels}
    assert edges["Rule"] == [("rule/5712", 5712, {}), ("rule/5712", 5710, {})]
    assert edges["Technique"] == [("rule/5712", "T1110", {})]
    assert edges["Host"] == []  # every triple is synced, so stale edges go
