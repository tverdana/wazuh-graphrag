"""Retrieval layer: Card nodes with embeddings, (Card)-[:DESCRIBES]->(entity).

The corpus is generated from the graph being loaded (kg.corpus), so the Cards
always match it; the report notes whether it equals the committed
kg/data/corpus/cards.jsonl (the benchmark state). Card texts are embedded with
Ollama qwen3-embedding:0.6b through the cache of kg.embeddings. Like the runtime
layer, the cards are derived data: a load replaces them.
"""

import hashlib
from collections import defaultdict

from kg import corpus
from kg.embeddings import EmbeddingCache, OllamaEmbedder, embed_documents
from kg.etl import GraphData, LoadError, LoadReport, write_graph
from kg.ontology import DESCRIBED_LABELS
from kg.writer import GraphWriter, Nodes, Rels

SOURCE = "kg/corpus"


def load(
    writer: GraphWriter,
    embedder: OllamaEmbedder | None = None,
    cache: EmbeddingCache | None = None,
) -> LoadReport:
    cards = corpus.generate(writer)
    if not cards:
        raise LoadError("the graph gives no cards; load the other layers first")
    text = corpus.dumps(cards)
    embedder = embedder or OllamaEmbedder()
    cache = cache or EmbeddingCache(embedder.model)
    embeddings, new = embed_documents([c.text for c in cards], embedder, cache)
    data = parse_cards(cards, embeddings, embedder.model)
    report = write_graph(writer, "cards", data, SOURCE, corpus.version(text))
    tokens = sum(e.tokens for e in embeddings)
    report.notes.append(
        f"{len(cards)} cards, {tokens} tokens; embedded {new} with {embedder.model}, "
        f"{len(cards) - new} from the cache ({cache.path.name})"
    )
    committed = (
        corpus.CORPUS_FILE.read_text(encoding="utf-8")
        if corpus.CORPUS_FILE.is_file()
        else None
    )
    report.notes.append(
        "corpus equals the committed kg/data/corpus/cards.jsonl"
        if committed == text
        else "corpus differs from the committed kg/data/corpus/cards.jsonl (the graph "
        "is not the benchmark state; `uv run kg corpus` would rewrite the file)"
    )
    return report


def parse_cards(cards: list[corpus.Card], embeddings: list, model: str) -> GraphData:
    data = GraphData(replace=True)
    rows = []
    describes: dict[str, list] = defaultdict(list)
    for card, embedding in zip(cards, embeddings, strict=True):
        rows.append(
            {
                "id": card.id,
                "type": card.type,
                "text": card.text,
                "entity_ids": card.entity_ids,
                "text_sha256": hashlib.sha256(card.text.encode()).hexdigest(),
                "tokens": embedding.tokens,
                "embedding": embedding.vector,
                "embedding_model": model,
            }
        )
        for eid in card.entity_ids:
            label, node_id = corpus.parse_entity_id(eid)
            describes[label].append((card.id, node_id, {}))
    data.nodes = [Nodes("Card", rows)]
    data.rels = [
        Rels("Card", "DESCRIBES", label, describes[label]) for label in DESCRIBED_LABELS
    ]
    return data
