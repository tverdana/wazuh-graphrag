"""Strategy `hybrid`: ontology-grounded retrieval in three parts.

(a) kg.retrieval.linking: the entities the question names, by id or name, without an
    LLM; when it names none, vector cards -> DESCRIBES -> entities.
(b) kg.retrieval.expansion: the ontology relationships around them, up to 2 hops,
    alerts aggregated per host and rule, as ranked fact blocks with typed ids.
(c) kg.retrieval.text2cypher: one generated read-only query for counts, lists and
    filters, checked by kg.retrieval.guard before it runs. Its rows come first in
    the context when the query passed and returned rows; on rejection, error or no
    rows the context is (a)+(b) alone.

Same context budget and answer prompt as every strategy (kg.retrieval): every item
is measured with the Qwen3 tokenizer the cards' `tokens` come from (TokenCounter), so
5000 tokens of facts are 5000 tokens of cards. For
ablations, `text2cypher=False` drops (c) and `expansion=False` keeps 0 hops (only
the linked entities' own facts). `trace` keeps the links, the generated Cypher and
what happened to it; `usage` the Text2Cypher tokens. Reads only through ReadOnlyGraph.
"""

import time
from collections.abc import Callable
from dataclasses import replace

from kg.client import ReadOnlyGraph
from kg.embeddings import OllamaEmbedder, QueryEmbedder, TokenCounter
from kg.retrieval import Item, llm
from kg.retrieval.expansion import MAX_HOPS, Expander
from kg.retrieval.linking import Linker
from kg.retrieval.text2cypher import ROWS_BUDGET, Text2Cypher


class HybridStrategy:
    name = "hybrid"

    def __init__(
        self,
        graph: ReadOnlyGraph,
        backend: str = "gemini",
        thinking: str = llm.DEFAULT_THINKING,
        text2cypher: bool = True,
        expansion: bool = True,
        dry_run: bool = False,
        embedder: OllamaEmbedder | None = None,
        count_tokens: Callable[[str], int] | None = None,
    ) -> None:
        embedder = embedder or OllamaEmbedder()
        self.linker = Linker(graph, QueryEmbedder(embedder))
        self.count_tokens = count_tokens or TokenCounter(embedder)
        self.expander = Expander(graph, MAX_HOPS if expansion else 0)
        self.text2cypher = (
            Text2Cypher(graph, backend, thinking) if text2cypher else None
        )
        self.dry_run = dry_run
        # dry run: context room the Text2Cypher rows may take
        self.reserve_tokens = ROWS_BUDGET if text2cypher else 0
        self.variant = (
            "hybrid"
            + ("" if text2cypher else "-no-t2c")
            + ("" if expansion else "-no-expansion")
        )
        self.trace: dict = {}
        self.usage = llm.Usage()

    def candidates(self, question: str) -> list[Item]:
        start = time.perf_counter()
        links = self.linker.link(question)
        linked = time.perf_counter()
        facts = self.expander.items(links)
        expanded = time.perf_counter()
        result = (
            self.text2cypher.run(question, links, self.dry_run)
            if self.text2cypher
            else None
        )
        self.usage = result.usage if result else llm.Usage()
        self.trace = {
            "variant": self.variant,
            "links": [
                {
                    "entity_id": lk.entity_id,
                    "how": lk.how,
                    "score": lk.score,
                    "mention": lk.mention,
                }
                for lk in links
            ],
            "expansion": {"hops": self.expander.max_hops, "blocks": len(facts)},
            "text2cypher": result.log() if result else None,
            "seconds": {
                "link": round(linked - start, 3),
                "expand": round(expanded - linked, 3),
                "text2cypher": round(result.seconds, 3) if result else 0.0,
            },
        }
        items = ([result.item] if result and result.item else []) + facts
        return [replace(item, tokens=self.count_tokens(item.text)) for item in items]
