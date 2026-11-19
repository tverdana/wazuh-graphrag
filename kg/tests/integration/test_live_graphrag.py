"""Live check of graphrag-local on the committed index (skipped when Ollama is down).

Needs the msgraphrag extra (uv sync --extra msgraphrag) and Ollama with
qwen3-embedding:0.6b; not Neo4j, and no LLM call (Gemini is made to fail).
uv run pytest tests/integration/test_live_graphrag.py -m live
"""

import json

import httpx
import pytest

pytest.importorskip("graphrag")

from kg import msgraphrag
from kg.embeddings import MODEL, ollama_base
from kg.retrieval import CONTEXT_BUDGET, llm, retrieve
from kg.retrieval import graphrag as gr


def _ollama_has_model() -> bool:
    try:
        tags = httpx.get(f"{ollama_base()}/api/tags", timeout=2).json()
    except (httpx.HTTPError, ValueError):
        return False
    return any(m.get("name", "").startswith(MODEL) for m in tags.get("models", []))


pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(not _ollama_has_model(), reason=f"Ollama with {MODEL} not up"),
    pytest.mark.skipif(
        not (msgraphrag.OUTPUT_DIR / "community_reports.parquet").is_file(),
        reason="no committed index in kg/msgraphrag/output",
    ),
]


@pytest.fixture(scope="module")
def local():
    return gr.GraphragLocal()


@pytest.fixture(autouse=True)
def no_llm(monkeypatch):
    def fail(*args, **kwargs):
        raise AssertionError("graphrag-local's context must not call an LLM")

    monkeypatch.setattr(llm, "generate_gemini", fail)
    monkeypatch.setattr(llm, "generate_local", fail)


def corpus() -> dict[str, list[str]]:
    lines = msgraphrag.CORPUS_FILE.read_text(encoding="utf-8").splitlines()
    return {c["id"]: c["entity_ids"] for c in map(json.loads, lines)}


def test_local_context_maps_to_cards_within_the_budget(local) -> None:
    run = retrieve("Which team owns the host lab-db-01?", local)
    assert 0 < run.context_tokens <= CONTEXT_BUDGET
    assert "-----Entities-----" in run.context and "-----Sources-----" in run.context
    cards = corpus()
    assert run.items, "the context maps back to no card"
    for item in run.items:  # the same entity ids as the vector and hybrid strategies
        assert item.entity_ids == cards[item.id]
    ids = {e for item in run.items for e in item.entity_ids}
    assert {"Host:lab-db-01", "Team:Database team"} <= ids  # smoke sh-1's gold
    # cards whose own text was in the context come first
    text_cards = run.trace["cards"]["text"]
    assert [i.id for i in run.items[: len(text_cards)]] == sorted(
        text_cards, key=[i.id for i in run.items].index
    )


def test_every_context_record_is_a_known_record(local) -> None:
    run = local.build("Which rules detect T1110 Brute Force?")
    for kind, ids in run.trace["records"].items():
        assert ids, kind
        assert all(local.index.cards_of(kind, [i]) for i in ids), kind


def test_global_maps_the_18_root_reports() -> None:
    reports = gr.GraphragIndex(community_level=gr.GLOBAL_COMMUNITY_LEVEL).reports
    levels = msgraphrag.read_table("communities").set_index("community")["level"]
    assert len(reports) == 18  # C0: level 0 of 18 / 67 / 43 (D24)
    assert {levels[int(r.short_id)] for r in reports} == {0}
