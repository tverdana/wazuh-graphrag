"""One retrieval/answer interface for every strategy.

    retrieve(question, strategy) -> Retrieval: the context text and its items
        (card id, entity_ids, score), within CONTEXT_BUDGET tokens
    answer(question, strategy, backend) -> Answer: the answer text, the entity
        ids it cites, token usage and latency

A strategy ranks candidate items for a question; pack() keeps them in rank order
while they fit the budget (~5K tokens, so the local model's 8K context has room
for the prompt and the answer) and wraps each one as data, not instructions.
Every strategy shares the answer prompt (kg.retrieval.prompt) and the backends
(kg.retrieval.llm: Gemini or the local Ollama model). The graph is read through
kg.client.ReadOnlyGraph only. Strategies: `vector` (the baseline, D18),
`hybrid` (linking, expansion and Text2Cypher, kg.retrieval.hybrid) and the
Microsoft GraphRAG family (kg.retrieval.graphrag, its own index files, D26):
`graphrag-local` builds its own context (`build`), `graphrag-global` and
`graphrag-drift` answer with graphrag's own prompts (`answer`).
"""

import math
import time
from dataclasses import dataclass, field
from typing import Protocol

from kg.client import ReadOnlyGraph
from kg.retrieval import llm, prompt

CONTEXT_BUDGET = 5000  # tokens of the <context> block


@dataclass(frozen=True)
class Item:
    """One unit of context: a card, or (later strategies) another text item."""

    id: str
    type: str
    entity_ids: list[str]
    score: float
    text: str
    tokens: int | None = None  # Qwen3 tokens of `text` (Card.tokens), if known


@dataclass
class Retrieval:
    question: str
    strategy: str
    context: str
    items: list[Item]  # in the context, in rank order
    dropped: list[Item]  # ranked, but over the budget
    context_tokens: int  # estimate: item tokens + wrapper estimate
    seconds: float
    usage: llm.Usage = field(default_factory=llm.Usage)  # LLM calls while retrieving
    trace: dict = field(default_factory=dict)  # strategy details (links, Cypher, ...)


@dataclass
class Answer:
    question: str
    strategy: str
    backend: str
    model: str
    text: str
    cited_ids: list[str]  # entity ids cited, in order (graphrag-*: also `reports:12`)
    cited_outside_context: list[str]  # cited, but in no context item
    not_found: bool  # the answer says "not found in the data"
    retrieval: Retrieval
    usage: llm.Usage  # every LLM call: retrieval (Text2Cypher) + answer
    finish_reason: str | None
    latency: dict[str, float] = field(default_factory=dict)  # retrieve/generate/total s

    @property
    def retrieved_ids(self) -> list[str]:
        return [item.id for item in self.retrieval.items]

    @property
    def context_entity_ids(self) -> list[str]:
        return list(
            dict.fromkeys(e for item in self.retrieval.items for e in item.entity_ids)
        )


class Strategy(Protocol):
    """Ranks items for a question. Optional attributes, about the last call:
    `usage` (llm.Usage of LLM calls made while retrieving) and `trace` (a dict).
    Optional methods: `build(question, budget) -> Retrieval` (a context of its own
    instead of packed items), `answer(question, backend, thinking, budget) -> Answer`
    (its own prompts and calls), `cite(text, retrieval) -> (cited, outside)` (its own
    citation format)."""

    name: str

    def candidates(self, question: str) -> list[Item]:
        """Items for the question, best first."""
        ...


def estimate_tokens(text: str) -> int:
    """Upper-bound estimate for text without a measured count (~3 chars a token)."""
    return math.ceil(len(text) / 3)


def _escape(text: str, quote: bool = False) -> str:
    """No `<`/`>` from the data, so it cannot close or open the context tags."""
    text = text.replace("<", "&lt;").replace(">", "&gt;")
    return text.replace('"', "&quot;") if quote else text


def block(item: Item) -> tuple[str, int]:
    """The item wrapped as a <card> element, and its token cost."""
    head = (
        f'<card id="{_escape(item.id, True)}" type="{_escape(item.type, True)}" '
        f'entities="{_escape("; ".join(item.entity_ids), True)}">'
    )
    text = _escape(item.text)
    tokens = item.tokens if item.tokens is not None else estimate_tokens(item.text)
    return f"{head}\n{text}\n</card>", tokens + estimate_tokens(head + "</card>")


def pack(
    items: list[Item], budget: int = CONTEXT_BUDGET
) -> tuple[str, list, list, int]:
    """(context, kept, dropped, tokens): items in rank order while they fit."""
    kept, dropped, blocks, used = [], [], [], 0
    for item in items:
        text, cost = block(item)
        if used + cost > budget:
            dropped.append(item)
            continue
        kept.append(item)
        blocks.append(text)
        used += cost
    return "<context>\n" + "\n".join(blocks) + "\n</context>", kept, dropped, used


def strategy_names() -> list[str]:
    return list(_STRATEGIES)


def needs_graph(name: str) -> bool:
    """False for graphrag-*: they read kg/msgraphrag/output, not Neo4j."""
    return not name.startswith("graphrag-")


def make_strategy(name: str, graph: ReadOnlyGraph, **options) -> Strategy:
    if name not in _STRATEGIES:
        raise ValueError(f"unknown strategy {name!r}; choose from {strategy_names()}")
    return _STRATEGIES[name](graph, **options)


def retrieve(
    question: str,
    strategy: Strategy,
    budget: int = CONTEXT_BUDGET,
) -> Retrieval:
    if hasattr(strategy, "build"):
        return strategy.build(question, budget)
    start = time.perf_counter()
    candidates = strategy.candidates(question)
    context, kept, dropped, tokens = pack(candidates, budget)
    return Retrieval(
        question,
        strategy.name,
        context,
        kept,
        dropped,
        tokens,
        time.perf_counter() - start,
        getattr(strategy, "usage", None) or llm.Usage(),
        dict(getattr(strategy, "trace", None) or {}),
    )


def answer(
    question: str,
    strategy: Strategy,
    backend: str = "gemini",
    thinking: str = llm.DEFAULT_THINKING,
    budget: int = CONTEXT_BUDGET,
) -> Answer:
    if hasattr(strategy, "answer"):
        return strategy.answer(question, backend, thinking, budget)
    start = time.perf_counter()
    retrieval = retrieve(question, strategy, budget)
    generation = llm.generate(
        prompt.SYSTEM_PROMPT,
        prompt.user_message(question, retrieval.context),
        backend,
        thinking,
    )
    if hasattr(strategy, "cite"):
        cited, outside = strategy.cite(generation.text, retrieval)
    else:
        cited = prompt.cited_ids(generation.text)
        in_context = {e for item in retrieval.items for e in item.entity_ids}
        outside = [e for e in cited if e not in in_context]
    return Answer(
        question=question,
        strategy=strategy.name,
        backend=backend,
        model=generation.model,
        text=generation.text,
        cited_ids=cited,
        cited_outside_context=outside,
        not_found=prompt.is_not_found(generation.text),
        retrieval=retrieval,
        usage=retrieval.usage + generation.usage,
        finish_reason=generation.finish_reason,
        latency={
            "retrieve_s": retrieval.seconds,
            "generate_s": generation.seconds,
            "total_s": time.perf_counter() - start,
        },
    )


def _vector(graph: ReadOnlyGraph, **options) -> Strategy:
    from kg.retrieval.vector import VectorStrategy

    return VectorStrategy(graph, **options)


def _hybrid(graph: ReadOnlyGraph, **options) -> Strategy:
    from kg.retrieval.hybrid import HybridStrategy

    return HybridStrategy(graph, **options)


def _graphrag(cls_name: str):
    def factory(graph: ReadOnlyGraph, **options) -> Strategy:
        from kg.retrieval import graphrag

        return getattr(graphrag, cls_name)(**options)  # its own index, not Neo4j

    return factory


# name -> factory(graph, **options)
_STRATEGIES = {
    "vector": _vector,
    "hybrid": _hybrid,
    "graphrag-local": _graphrag("GraphragLocal"),
    "graphrag-global": _graphrag("GraphragGlobal"),
    "graphrag-drift": _graphrag("GraphragDrift"),
}
