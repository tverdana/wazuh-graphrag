"""Strategies `graphrag-local`, `graphrag-global`, `graphrag-drift`: Microsoft GraphRAG 3.3.0.

They query the index in kg/msgraphrag/output (`kg graphrag index`, D24), not Neo4j.

- graphrag-local: graphrag's local context builder (LocalSearchMixedContext: community
  reports, entities, relationships and text units around the entities closest to the
  question) with the 5000-token budget, then kg's shared answer prompt and backend
  (kg.retrieval.answer), so Local is compared with vector and hybrid on retrieval only.
- graphrag-global, graphrag-drift: graphrag's own search (GlobalSearch map/reduce;
  DRIFTSearch: HyDE primer, follow-up local searches, reduce) with graphrag's prompts,
  every per-call context limited to 5000 tokens, on gemini-4-hydrogen thinking low
  (settings.yaml `query_model`). They answer in graphrag's format: citations like
  `[Data: Reports (2, 7, +more)]`, and "I am sorry but I am unable to answer ..." when
  nothing is relevant.

Context -> cards. Every graphrag record comes from text units, and every text unit is
one card (document id = card id, D24): an entity or relationship through its
`text_unit_ids`, a community report through its community's `text_unit_ids`, a source
(text unit) directly. A strategy's items are the cards its context maps back to, with
the card's `entity_ids` (the indexed documents' raw_data), so recall@k counts the same
ids as for vector and hybrid; k is the number of cards. `trace["cards"]` separates the
cards whose own text was in the context from those reached only through graphrag's
derived records (descriptions, reports), which carry part of a card's facts. For
Global and DRIFT, `trace["answer_cards"]` keeps the cards behind the records cited in
what reached the final (reduce) call.

Budget: the context builders count tokens with QwenTokenizer, the Qwen3 tokenizer the
cards' `tokens` come from (kg.embeddings.TokenCounter), so 5000 tokens of graphrag
context are 5000 tokens of cards (D17, D23). Usage: graphrag reports tokenizer
estimates, so the query model is wrapped (RecordingModel) and every call's usage
comes from the API response; streamed calls are made unstreamed for that (same
prompt, same answer, one chunk). graphrag logs a failed map/search call instead of
raising, and a map reply it cannot parse as a warning; the strategies keep those log
records (`trace["errors"]`, `trace["warnings"]`). graphrag-llm 3.3.0 never sends JSON
mode (it passes `response_format=None`, which blocks its own `json_object` default), so
map and local-search replies are JSON only because the prompts ask for it; graphrag
repairs them with json_repair.
"""

import asyncio
import logging
import re
import time
from collections import Counter
from pathlib import Path
from types import SimpleNamespace

from kg.embeddings import TokenCounter
from kg.msgraphrag import OUTPUT_DIR, load_settings, read_table, require
from kg.retrieval import (
    CONTEXT_BUDGET,
    Answer,
    Item,
    Retrieval,
    _escape,
    estimate_tokens,
    llm,
    prompt,
)

# graphrag's query CLI default (`--community-level 2`): reports of communities up to
# level 2, each entity's deepest one
COMMUNITY_LEVEL = 2
# Global: the root communities' reports only, condition C0 of Edge et al. 2024 (D27)
GLOBAL_COMMUNITY_LEVEL = 0
RESPONSE_TYPE = "multiple paragraphs"  # graphrag's default response type
NO_DATA_ANSWER = (  # graphrag.prompts.query.global_search_reduce_system_prompt
    "I am sorry but I am unable to answer this question given the provided data."
)
# graphrag's prompts say "If you don't know the answer, just say so": a reply that
# says so in other words also counts as "not found" (eval/README.md, fairness).
# "dataset" and "not possible to identify" were added after the smoke run (D27)
DECLINES = re.compile(
    r"unable to answer|cannot answer|can't answer|cannot be answered|"
    r"(?:no|not enough|insufficient) (?:information|data|records?|mention)\b|"
    r"(?:is|are) not (?:mentioned|provided|available|listed|included|present)|"
    r"(?:data(?:set)?|reports?|context|records?|tables?) (?:do|does|did) not "
    r"(?:contain|include|provide|mention|say)|"
    r"(?:not possible|impossible) to (?:identify|determine|tell|say|answer)",
    re.IGNORECASE,
)
# graphrag's citation format: [Data: Reports (2, 7, +more); Entities (5)]
DATA_REF = re.compile(r"\[Data:([^\]]*)\]", re.IGNORECASE)
DATASET = re.compile(r"(\w+)\s*\(([^)]*)\)")
KINDS = ("reports", "entities", "relationships", "sources")
# kg's answer prompt over graphrag's tables (graphrag-local): models cite the tables'
# row ids in their own way, e.g. [Entity:5; Relationship:3] or [Sources: 0, 2]
BRACKETS = re.compile(r"\[([^\[\]]+)\]")
TABLE_REF = re.compile(
    r"\b(report|entit(?:y|ie)|relationship|source)s?\s*[:#]?\s*\(?\s*"
    r"(\d+(?:\s*,\s*\d+)*)",
    re.IGNORECASE,
)
SINGULAR = {
    "report": "reports",
    "entity": "entities",
    "entitie": "entities",
    "relationship": "relationships",
    "source": "sources",
}
# dry-run estimates: Gemini counts ~6-9 % more tokens than the Qwen3 tokenizer (D19);
# output per call capped like kg eval's ESTIMATE_OUTPUT_TOKENS (answer + thinking)
GEMINI_TOKEN_FACTOR = 1.1
ESTIMATE_OUTPUT = 1000
# DRIFT's local searches answer at length: 1 443 per call on the smoke run (D27)
DRIFT_ESTIMATE_OUTPUT = 2000


class QwenTokenizer:
    """graphrag_llm Tokenizer that counts Qwen3 tokens. graphrag's query-time context
    builders only take len(encode(text)); the ids are placeholders, decode fails.

    Ollama's embedding endpoint refuses inputs longer than the model's runtime context
    (a 5000-token context is), so a long text is counted in pieces of at most
    PIECE_CHARS characters, cut at line ends and summed: a piece boundary can shift
    the count by a token. Pieces are cut from the start, so a table graphrag grows
    row by row recounts only its last piece (TokenCounter caches by text)."""

    PIECE_CHARS = 4000

    def __init__(self, count=None) -> None:
        self.count = count or TokenCounter()

    def encode(self, text: str) -> list[int]:
        return [0] * self.num_tokens(text)

    def decode(self, tokens: list[int]) -> str:
        raise NotImplementedError("QwenTokenizer counts tokens only")

    def num_tokens(self, text: str) -> int:
        return sum(self.count(piece) for piece in self.pieces(text))

    @classmethod
    def pieces(cls, text: str) -> list[str]:
        if not text:
            return []
        out, current = [], ""
        for line in text.splitlines(keepends=True):
            while len(line) > cls.PIECE_CHARS:  # one very long line
                if current:
                    out.append(current)
                    current = ""
                out.append(line[: cls.PIECE_CHARS])
                line = line[cls.PIECE_CHARS :]
            if len(current) + len(line) > cls.PIECE_CHARS:
                out.append(current)
                current = ""
            current += line
        if current:
            out.append(current)
        return out


class GraphragIndex:
    """The index tables, graphrag's query objects, and the record -> card mapping."""

    def __init__(
        self, output_dir: Path = OUTPUT_DIR, community_level: int = COMMUNITY_LEVEL
    ) -> None:
        require()
        from graphrag.query.indexer_adapters import (
            read_indexer_communities,
            read_indexer_entities,
            read_indexer_relationships,
            read_indexer_reports,
            read_indexer_text_units,
        )

        self.output_dir = output_dir
        self.community_level = community_level
        documents = read_table("documents", output_dir)
        units = read_table("text_units", output_dir)
        entities = read_table("entities", output_dir)
        relationships = read_table("relationships", output_dir)
        communities = read_table("communities", output_dir)
        reports = read_table("community_reports", output_dir)
        self.card_entities = {
            row.id: list(row.raw_data["entity_ids"]) for row in documents.itertuples()
        }
        self.card_types = {
            row.id: row.raw_data["type"] for row in documents.itertuples()
        }
        self.entities = read_indexer_entities(entities, communities, community_level)
        self.relationships = read_indexer_relationships(relationships)
        self.text_units = read_indexer_text_units(units)
        self.reports = read_indexer_reports(reports, communities, community_level)
        self.communities = read_indexer_communities(communities, reports)
        unit_card = {u.id: u.document_id for u in self.text_units}

        def cards(unit_ids) -> frozenset:  # a list, or a numpy array from parquet
            units = () if unit_ids is None else unit_ids
            return frozenset(unit_card[u] for u in units if u in unit_card)

        # by the short ids the context tables and graphrag's citations show: entity
        # and relationship human_readable_id, a text unit's row number, the community
        self.record_cards: dict[str, dict[str, frozenset]] = {
            "entities": {e.short_id: cards(e.text_unit_ids) for e in self.entities},
            "relationships": {
                r.short_id: cards(r.text_unit_ids) for r in self.relationships
            },
            "sources": {
                u.short_id: frozenset([u.document_id]) for u in self.text_units
            },
            "reports": {
                str(r.community): cards(r.text_unit_ids)
                for r in communities.itertuples()
            },
        }
        self._config = None

    @property
    def config(self):
        """graphrag's settings (kg.msgraphrag.load_settings), read when first used."""
        if self._config is None:
            self._config = load_settings(self.output_dir)
        return self._config

    def cards_of(self, kind: str, ids) -> set[str]:
        table = self.record_cards[kind]
        return {card for i in ids for card in table.get(str(i).strip(), ())}

    def items(self, records: dict[str, set], text_records: set[str]) -> list[Item]:
        """One item per card behind `records` ({kind: short ids}), most-cited first;
        a card in `text_records` had its own text in the context."""
        votes: Counter = Counter()
        for kind, ids in records.items():
            for i in ids:
                votes.update(self.record_cards[kind].get(str(i), ()))
        return [
            Item(
                id=card,
                type=self.card_types.get(card, "card"),
                entity_ids=self.card_entities.get(card, []),
                score=float(n),
                text="",
                tokens=0,
            )
            for card, n in sorted(
                votes.items(), key=lambda kv: (-(kv[0] in text_records), -kv[1], kv[0])
            )
        ]

    def entity_store(self, name: str):
        from graphrag.utils.api import get_embedding_store

        return get_embedding_store(self.config.vector_store, name)

    def embedder(self):
        from graphrag_llm.embedding import create_embedding

        return create_embedding(
            self.config.get_embedding_model_config("default_embedding_model")
        )

    def query_model(self, thinking: str = llm.DEFAULT_THINKING) -> "RecordingModel":
        """settings.yaml's query_model (gemini-4-hydrogen) at this thinking level."""
        from graphrag_llm.completion import create_completion

        llm.gemini_api_key()  # raises AnswerError when there is no key
        config = self.config.get_completion_model_config("query_model")
        config = config.model_copy(deep=True)
        config.call_args["extra_body"]["generationConfig"]["thinkingConfig"] = {
            "thinkingLevel": thinking
        }
        return RecordingModel(create_completion(config))


def context_records(records: dict) -> dict[str, set[str]]:
    """{kind: short ids} from graphrag's context_records (DataFrames with `id`)."""
    out = {}
    for kind in KINDS:
        table = records.get(kind)
        if table is not None and len(table) and "id" in table:
            out[kind] = {str(i) for i in table["id"]}
    return out


def cited_records(text: str, lenient: bool = False) -> dict[str, set[str]]:
    """{kind: ids} cited as graphrag does: [Data: Reports (2, 7, +more); Entities (5)].
    lenient: also table row ids cited without "Data:" ([Entity:5; Relationship:3])."""
    out: dict[str, set[str]] = {}
    for group in DATA_REF.findall(text or ""):
        for name, ids in DATASET.findall(group):
            kind = name.lower()
            if kind in KINDS:
                out.setdefault(kind, set()).update(
                    i.strip() for i in ids.split(",") if i.strip().isdigit()
                )
    if lenient:
        for group in BRACKETS.findall(text or ""):
            if group.lstrip().lower().startswith("data:"):
                continue
            for name, ids in TABLE_REF.findall(group):
                kind = SINGULAR[name.lower()]
                out.setdefault(kind, set()).update(i.strip() for i in ids.split(","))
    return out


def flat_refs(records: dict[str, set]) -> list[str]:
    return [
        f"{kind}:{i}" for kind in KINDS for i in sorted(records.get(kind, ()), key=int)
    ]


class RecordingModel:
    """graphrag LLMCompletion proxy: the usage and the reply text of every call, from
    the API response. A streamed call is made unstreamed and replayed as one chunk."""

    def __init__(self, model) -> None:
        self._model = model
        self.calls: list[llm.Usage] = []
        self.replies: list[str] = []

    def __getattr__(self, name):
        return getattr(self._model, name)

    def _record(self, response) -> None:
        u = response.usage
        details = getattr(u, "completion_tokens_details", None)
        thinking = (getattr(details, "reasoning_tokens", None) or 0) if details else 0
        self.calls.append(
            llm.Usage(
                prompt_tokens=u.prompt_tokens or 0,
                output_tokens=(u.completion_tokens or 0) - thinking,
                thinking_tokens=thinking,
            )
        )
        self.replies.append(response.content)

    async def completion_async(self, **kwargs):
        stream = kwargs.pop("stream", False)
        response = await self._model.completion_async(**kwargs)
        self._record(response)
        if not stream:
            return response
        return _one_chunk(response.content)

    def completion(self, **kwargs):
        stream = kwargs.pop("stream", False)
        if stream:
            raise NotImplementedError("RecordingModel: sync streaming is not used")
        response = self._model.completion(**kwargs)
        self._record(response)
        return response

    @property
    def usage(self) -> llm.Usage:
        total = llm.Usage()
        for u in self.calls:
            total = total + u
        return total


async def _one_chunk(text: str):
    yield SimpleNamespace(
        choices=[SimpleNamespace(delta=SimpleNamespace(content=text))]
    )


class _GraphragLog(logging.Handler):
    """WARNING and ERROR records of graphrag's loggers while a search runs: a failed
    map batch or local search is logged as an error and answered with nothing, a map
    reply that is not JSON as a warning ("skipping this batch")."""

    def __init__(self) -> None:
        super().__init__(logging.WARNING)
        self.errors: list[str] = []
        self.warnings: Counter = Counter()

    def emit(self, record: logging.LogRecord) -> None:
        message = f"{record.name}: {record.getMessage()[:300]}"
        if record.levelno >= logging.ERROR:
            self.errors.append(message)
        else:
            self.warnings[message] += 1

    def __enter__(self):
        logging.getLogger("graphrag").addHandler(self)
        return self

    def __exit__(self, *exc) -> None:
        logging.getLogger("graphrag").removeHandler(self)


class GraphragLocal:
    """graphrag's local context with kg's shared answer prompt (kg.retrieval.answer)."""

    name = "graphrag-local"
    variant = "graphrag-local"

    def __init__(
        self,
        index: GraphragIndex | None = None,
        tokenizer: QwenTokenizer | None = None,
        embedder=None,
        entity_store=None,
    ) -> None:
        from graphrag.query.context_builder.entity_extraction import (
            EntityVectorStoreKey,
        )
        from graphrag.query.structured_search.local_search.mixed_context import (
            LocalSearchMixedContext,
        )

        self.index = index or GraphragIndex()
        self.tokenizer = tokenizer or QwenTokenizer()
        settings = self.index.config.local_search
        self.builder = LocalSearchMixedContext(
            community_reports=self.index.reports,
            text_units=self.index.text_units,
            entities=self.index.entities,
            relationships=self.index.relationships,
            covariates={},
            entity_text_embeddings=entity_store
            or self.index.entity_store("entity_description"),
            embedding_vectorstore_key=EntityVectorStoreKey.ID,
            text_embedder=embedder or self.index.embedder(),
            tokenizer=self.tokenizer,
        )
        # graphrag.query.factory.get_local_search_engine's context_builder_params
        self.params = {
            "text_unit_prop": settings.text_unit_prop,
            "community_prop": settings.community_prop,
            "top_k_mapped_entities": settings.top_k_entities,
            "top_k_relationships": settings.top_k_relationships,
            "include_entity_rank": True,
            "include_relationship_weight": True,
            "include_community_rank": False,
            "return_candidate_context": False,
            "embedding_vectorstore_key": EntityVectorStoreKey.ID,
        }

    def candidates(self, question: str) -> list[Item]:
        return self.build(question).items

    def build(self, question: str, budget: int = CONTEXT_BUDGET) -> Retrieval:
        start = time.perf_counter()
        result = self.builder.build_context(
            query=question, max_context_tokens=budget, **self.params
        )
        text = result.context_chunks
        records = context_records(result.context_records)
        sources = self.index.cards_of("sources", records.get("sources", ()))
        items = self.index.items(records, sources)
        return Retrieval(
            question=question,
            strategy=self.name,
            context="<context>\n" + _escape(text) + "\n</context>",
            items=items,
            dropped=[],
            context_tokens=self.tokenizer.num_tokens(text),
            seconds=time.perf_counter() - start,
            trace={
                "variant": self.variant,
                "records": {k: sorted(v, key=int) for k, v in records.items()},
                "cards": {
                    "text": sorted(sources),
                    "derived_only": sorted({i.id for i in items} - sources),
                },
            },
        )

    def cite(self, text: str, retrieval: Retrieval) -> tuple[list[str], list[str]]:
        """Entity ids in kg's format, then graphrag record refs (`entities:5`); those
        that are in neither the context's items nor its records."""
        ours = prompt.cited_ids(text)
        in_context = {e for item in retrieval.items for e in item.entity_ids}
        refs = cited_records(text, lenient=True)
        read = retrieval.trace.get("records", {})
        outside = [e for e in ours if e not in in_context] + [
            ref
            for ref in flat_refs(refs)
            if ref.split(":")[1] not in set(read.get(ref.split(":")[0], ()))
        ]
        return ours + flat_refs(refs), outside


class _GraphragSearch:
    """Shared by Global and DRIFT: graphrag answers with its own prompts."""

    name = "graphrag"
    variant = "graphrag"
    community_level = COMMUNITY_LEVEL

    def __init__(
        self,
        index: GraphragIndex | None = None,
        tokenizer=None,
        model_factory=None,
        embedder=None,
        stores: dict | None = None,
    ) -> None:
        """model_factory(thinking) -> graphrag LLMCompletion (default: settings.yaml's
        query_model); embedder and stores (LanceDB tables by name) for tests."""
        self.index = index or GraphragIndex(community_level=self.community_level)
        self.tokenizer = tokenizer or QwenTokenizer()
        self.model_factory = model_factory
        self._embedder = embedder
        self._stores = stores or {}

    def candidates(self, question: str) -> list[Item]:
        raise NotImplementedError(f"{self.name} answers with graphrag's own search")

    def _model(self, thinking: str) -> "RecordingModel":
        if self.model_factory is None:
            return self.index.query_model(thinking)
        return RecordingModel(self.model_factory(thinking))

    def _store(self, name: str):
        return self._stores.get(name) or self.index.entity_store(name)

    def _text_embedder(self):
        return self._embedder or self.index.embedder()

    def _prompt(self, attribute: str) -> str:
        section, key = attribute.split(".")
        return Path(getattr(getattr(self.index.config, section), key)).read_text(
            encoding="utf-8"
        )

    def answer(
        self,
        question: str,
        backend: str = "gemini",
        thinking: str = llm.DEFAULT_THINKING,
        budget: int = CONTEXT_BUDGET,
    ) -> Answer:
        if backend != "gemini":
            raise llm.AnswerError(
                f"{self.name} runs graphrag's own LLM calls on gemini-4-hydrogen; "
                "--backend local is not supported"
            )
        model = self._model(thinking)
        start = time.perf_counter()
        with _GraphragLog() as log:
            text, read, reduced, trace = asyncio.run(
                self._search(question, model, budget)
            )
        seconds = time.perf_counter() - start
        sources = self.index.cards_of("sources", read.get("sources", ()))
        items = self.index.items(read, sources)
        answer_cards = sorted(
            {c for kind, ids in reduced.items() for c in self.index.cards_of(kind, ids)}
        )
        cited = cited_records(text)
        outside = [
            ref
            for ref in flat_refs(cited)
            if ref.split(":")[1] not in read.get(ref.split(":")[0], set())
        ]
        retrieval = Retrieval(
            question=question,
            strategy=self.name,
            context="",
            items=items,
            dropped=[],
            context_tokens=0,
            seconds=0.0,
            # every call before the final (reduce) call, as Text2Cypher for hybrid
            usage=sum(model.calls[:-1], llm.Usage()),
            trace={
                "variant": self.variant,
                **trace,
                "llm_calls": len(model.calls),
                # graphrag parses map and DRIFT replies silently: a reply without
                # its "points" scores 0, so they are kept to check the verdicts
                "replies": model.replies,
                "records": {k: sorted(v, key=int) for k, v in read.items()},
                "cards": {
                    "text": sorted(sources),
                    "derived_only": sorted({i.id for i in items} - sources),
                },
                "answer_cards": answer_cards,
                "errors": log.errors,
                "warnings": dict(log.warnings),
            },
        )
        return Answer(
            question=question,
            strategy=self.name,
            backend=backend,
            model=llm.GEMINI_MODEL,
            text=text,
            cited_ids=flat_refs(cited),
            cited_outside_context=outside,
            not_found=is_not_found(text),
            retrieval=retrieval,
            usage=model.usage,
            finish_reason=None,
            latency={"retrieve_s": 0.0, "generate_s": seconds, "total_s": seconds},
        )

    async def _search(self, question, model, budget):
        raise NotImplementedError

    def evidence(self, retrieval: Retrieval, budget: int) -> tuple[str, int]:
        """The records this search read, as context for the faithfulness judge
        (kg.judge): reports (full content), text units (card text), entity and
        relationship descriptions. Records cited in what reached the reduce call come
        first, then the rest by kind and id, while they fit `budget` estimated tokens.
        (context, records left out)."""
        read = retrieval.trace.get("records", {})
        reduced = retrieval.trace.get("reduce_records", {})
        text = self._record_texts()
        order = [
            (k, i) for k in KINDS for i in reduced.get(k, ()) if i in read.get(k, ())
        ]
        order += [(k, i) for k in KINDS for i in read.get(k, ()) if (k, i) not in order]
        blocks, used, dropped = [], 0, 0
        for kind, i in order:
            block = text[kind].get(str(i))
            if block is None:
                continue
            cost = estimate_tokens(block)
            if used + cost > budget:
                dropped += 1
                continue
            blocks.append(block)
            used += cost
        return "<context>\n" + "\n".join(blocks) + "\n</context>", dropped

    def _record_texts(self) -> dict[str, dict[str, str]]:
        """{kind: {short id: the record wrapped as an element}}, escaped."""
        idx = self.index
        return {
            "reports": {
                str(r.community_id): f'<report id="{r.community_id}" title='
                f'"{_escape(r.title, True)}">\n{_escape(r.full_content)}\n</report>'
                for r in idx.reports
            },
            "sources": {
                str(u.short_id): f'<card id="{_escape(u.document_id, True)}" '
                f'source="{u.short_id}">\n{_escape(u.text)}\n</card>'
                for u in idx.text_units
            },
            "entities": {
                str(e.short_id): f'<entity id="{e.short_id}" title="'
                f'{_escape(e.title, True)}">\n{_escape(e.description or "")}\n</entity>'
                for e in idx.entities
            },
            "relationships": {
                str(r.short_id): f'<relationship id="{r.short_id}" source="'
                f'{_escape(r.source, True)}" target="{_escape(r.target, True)}">\n'
                f"{_escape(r.description or '')}\n</relationship>"
                for r in idx.relationships
            },
        }


def is_not_found(text: str) -> bool:
    """kg's "not found in the data", graphrag's no-data answer, or a reply that says
    the data does not answer (graphrag's prompts: "just say so")."""
    text = text or ""
    return (
        prompt.is_not_found(text)
        or NO_DATA_ANSWER.lower() in text.lower()
        or DECLINES.search(text) is not None
    )


class GraphragGlobal(_GraphragSearch):
    """GlobalSearch: map over batches of the root communities' reports (each <= budget
    tokens), reduce over the key points (<= budget tokens)."""

    name = "graphrag-global"
    variant = "graphrag-global"
    community_level = GLOBAL_COMMUNITY_LEVEL

    def _builder(self):
        from graphrag.query.structured_search.global_search.community_context import (
            GlobalCommunityContext,
        )

        return GlobalCommunityContext(
            community_reports=self.index.reports,
            communities=self.index.communities,
            entities=self.index.entities,
            tokenizer=self.tokenizer,
            dynamic_community_selection=False,
        )

    @staticmethod
    def _context_params(budget: int) -> dict:
        # graphrag.query.factory.get_global_search_engine, with our budget
        return {
            "use_community_summary": False,
            "shuffle_data": True,
            "include_community_rank": True,
            "min_community_rank": 0,
            "community_rank_name": "rank",
            "include_community_weight": True,
            "community_weight_name": "occurrence weight",
            "normalize_community_weight": True,
            "max_context_tokens": budget,
            "context_name": "Reports",
        }

    def estimate(self, question: str, budget: int = CONTEXT_BUDGET) -> dict:
        """No LLM: graphrag's map batches for the question; output per call capped at
        ESTIMATE_OUTPUT tokens (answer + thinking)."""
        settings = self.index.config.global_search
        result = asyncio.run(
            self._builder().build_context(
                query=question, **self._context_params(budget)
            )
        )
        template = self._prompt("global_search.map_prompt")
        question_tokens = self.tokenizer.num_tokens(question)
        maps = [
            self.tokenizer.num_tokens(
                template.format(context_data=batch, max_length=settings.map_max_length)
            )
            + question_tokens
            for batch in result.context_chunks
        ]
        reduce = (
            self.tokenizer.num_tokens(self._prompt("global_search.reduce_prompt"))
            + budget
            + question_tokens
        )
        calls = len(maps) + 1
        return {
            "calls": calls,
            "prompt_tokens": round(GEMINI_TOKEN_FACTOR * (sum(maps) + reduce)),
            "output_tokens": ESTIMATE_OUTPUT * calls,
            "detail": (
                f"{len(maps)} map batches over {len(self.index.reports)} reports"
                " + reduce"
            ),
        }

    async def _search(self, question, model, budget):
        from graphrag.query.structured_search.global_search.search import GlobalSearch

        settings = self.index.config.global_search
        engine = GlobalSearch(
            model=model,
            map_system_prompt=self._prompt("global_search.map_prompt"),
            reduce_system_prompt=self._prompt("global_search.reduce_prompt"),
            general_knowledge_inclusion_prompt=self._prompt(
                "global_search.knowledge_prompt"
            ),
            context_builder=self._builder(),
            tokenizer=self.tokenizer,
            max_data_tokens=budget,
            # settings.yaml's call_args go with every request (graphrag-llm)
            map_llm_params={},
            reduce_llm_params={},
            map_max_length=settings.map_max_length,
            reduce_max_length=settings.reduce_max_length,
            allow_general_knowledge=False,
            json_mode=False,
            context_builder_params=self._context_params(budget),
            concurrent_coroutines=self.index.config.concurrent_requests,
            response_type=RESPONSE_TYPE,
        )
        result = await engine.search(question)
        read = context_records(result.context_data)
        reduced = cited_records(str(result.reduce_context_text))
        trace = {
            "map_batches": len(result.context_text),
            "reports_read": len(read.get("reports", ())),
            "reduce_records": {k: sorted(v, key=int) for k, v in reduced.items()},
        }
        return str(result.response), read, reduced, trace


class GraphragDrift(_GraphragSearch):
    """DRIFTSearch: HyDE primer over the most similar reports, follow-up local searches
    (each context <= budget tokens), reduce over the intermediate answers."""

    name = "graphrag-drift"
    variant = "graphrag-drift"

    def estimate(self, question: str, budget: int = CONTEXT_BUDGET) -> dict:
        """No LLM, upper bound from the config: 1 HyDE call (a report as template),
        `primer_folds` primer calls over the `drift_k_followups` closest reports,
        at most `n_depth` x `drift_k_followups` local searches (budget-sized context
        each), 1 reduce over their answers."""
        c = self.index.config.drift_search
        sizes = sorted(
            self.tokenizer.num_tokens(r.full_content) for r in self.index.reports
        )
        report = sizes[len(sizes) // 2]  # median report
        top = sum(sizes[-c.drift_k_followups :])  # the largest k, as an upper bound
        local_prompt = self.tokenizer.num_tokens(self._prompt("drift_search.prompt"))
        reduce_prompt = self.tokenizer.num_tokens(
            self._prompt("drift_search.reduce_prompt")
        )
        actions = c.n_depth * c.drift_k_followups
        prompt_tokens = (
            report
            + 200  # HyDE
            + top
            + c.primer_folds * 600  # primer (prompt ~600 per fold)
            + actions * (budget + local_prompt)
            + reduce_prompt
            + actions * 500  # reduce over intermediate answers
        )
        calls = 1 + c.primer_folds + actions + 1
        return {
            "calls": calls,
            "prompt_tokens": round(GEMINI_TOKEN_FACTOR * prompt_tokens),
            "output_tokens": DRIFT_ESTIMATE_OUTPUT * calls,
            "detail": (
                f"<= 1 HyDE + {c.primer_folds} primer + {c.n_depth}x"
                f"{c.drift_k_followups} local + reduce"
            ),
        }

    async def _search(self, question, model, budget):
        from graphrag.query.indexer_adapters import read_indexer_report_embeddings
        from graphrag.query.structured_search.drift_search.drift_context import (
            DRIFTSearchContextBuilder,
        )
        from graphrag.query.structured_search.drift_search.search import DRIFTSearch

        config = self.index.config.drift_search.model_copy()
        config.data_max_tokens = budget
        config.local_search_max_data_tokens = budget
        reports = list(self.index.reports)
        read_indexer_report_embeddings(reports, self._store("community_full_content"))
        builder = DRIFTSearchContextBuilder(
            model=model,
            text_embedder=self._text_embedder(),
            entities=self.index.entities,
            relationships=self.index.relationships,
            reports=reports,
            entity_text_embeddings=self._store("entity_description"),
            text_units=self.index.text_units,
            local_system_prompt=self._prompt("drift_search.prompt"),
            reduce_system_prompt=self._prompt("drift_search.reduce_prompt"),
            config=config,
            response_type=RESPONSE_TYPE,
            tokenizer=self.tokenizer,
        )
        primer_reports: set[str] = set()
        build = builder.build_context

        async def recording_build(query, **kwargs):
            top, counts = await build(query, **kwargs)
            primer_reports.update(str(i) for i in top["short_id"])
            return top, counts

        builder.build_context = recording_build
        engine = DRIFTSearch(
            model=model, context_builder=builder, tokenizer=self.tokenizer
        )
        result = await engine.search(question)
        read: dict[str, set[str]] = {"reports": set(primer_reports)}
        for records in (result.context_data or {}).values():
            for kind, ids in context_records(records).items():
                read.setdefault(kind, set()).update(ids)
        state = engine.query_state.serialize(include_context=False)
        answers = "\n".join(str(node.get("answer") or "") for node in state["nodes"])
        reduced = cited_records(answers)
        trace = {
            "primer_reports": sorted(primer_reports, key=int),
            "actions": len(result.context_data or {}),
            "reduce_records": {k: sorted(v, key=int) for k, v in reduced.items()},
        }
        return str(result.response), read, reduced, trace
