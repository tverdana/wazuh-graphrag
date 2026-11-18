"""Strategy `vector`: cards by cosine similarity to the question, until the budget is full.

neo4j-graphrag's VectorRetriever over the `card_embedding` index: it embeds the
question with QueryEmbedder (the Qwen3-Embedding query instruction) and runs the
Cypher SEARCH clause in a READ transaction
(https://neo4j.com/docs/neo4j-graphrag-python/current/user_guide_rag.html#vector-retriever).
By default every card is ranked, and the shared packer keeps them in rank order
while they fit the context budget, so the baseline gets the same budget as every
other strategy (k = the cards that fit). No graph traversal: this is the baseline.
"""

import neo4j
from neo4j_graphrag.retrievers import VectorRetriever
from neo4j_graphrag.types import RetrieverResultItem

from kg.client import ReadOnlyGraph
from kg.embeddings import QueryEmbedder
from kg.retrieval import Item

INDEX = "card_embedding"
RETURN_PROPERTIES = ["id", "type", "text", "entity_ids", "tokens"]


def _item(record: neo4j.Record) -> RetrieverResultItem:
    node = record["node"]
    item = Item(
        id=node["id"],
        type=node["type"],
        entity_ids=list(node["entity_ids"]),
        score=float(record["score"]),
        text=node["text"],
        tokens=node.get("tokens"),
    )
    return RetrieverResultItem(content=item.text, metadata={"item": item})


class VectorStrategy:
    name = "vector"

    def __init__(
        self,
        graph: ReadOnlyGraph,
        top_k: int | None = None,
        embedder: QueryEmbedder | None = None,
    ) -> None:
        if top_k is None:  # rank every card; the packer fills the budget
            [row] = graph.query("MATCH (c:Card) RETURN count(c) AS n")
            top_k = max(row["n"], 1)
        self.top_k = top_k
        self._retriever = graph.retriever(
            VectorRetriever,
            index_name=INDEX,
            embedder=embedder or QueryEmbedder(),
            return_properties=RETURN_PROPERTIES,
            result_formatter=_item,
        )

    def candidates(self, question: str) -> list[Item]:
        result = self._retriever.search(query_text=question, top_k=self.top_k)
        return [entry.metadata["item"] for entry in result.items]
