"""MS GraphRAG adapter (kg.msgraphrag, kg.retrieval.graphrag) on tiny index files, no LLM.

The fixture index has three cards (host/lab-db-01, team/Database team, rule/5712), one
text unit each, four entities, two relationships and two communities, written as
parquet in graphrag 3.3.0's column layout. Text units get human_readable_id 1..3 on
purpose: graphrag's query tables number sources by row (0..2), and so must we.
"""

import asyncio
import json
from types import SimpleNamespace

import pytest

pytest.importorskip("graphrag")
pd = pytest.importorskip("pandas")

from kg import msgraphrag  # noqa: E402
from kg.retrieval import Retrieval, llm, retrieve  # noqa: E402
from kg.retrieval import graphrag as gr  # noqa: E402

CARDS = {
    "host/lab-db-01": (
        "host",
        ["Host:lab-db-01", "Team:Database team", "Agent:002"],
        "Host lab-db-01: PostgreSQL primary. Owner: Database team.",
    ),
    "team/Database team": (
        "team",
        ["Team:Database team"],
        "Team Database team (contact dba@lab.example).",
    ),
    "rule/5712": (
        "rule",
        ["Rule:5712", "Technique:T1110"],
        "Rule 5712 (level 10): sshd brute force. Detects T1110 Brute Force.",
    ),
}
UNITS = {"tu-a": "host/lab-db-01", "tu-b": "team/Database team", "tu-c": "rule/5712"}
# title, type, text units
ENTITIES = [
    ("LAB-DB-01", "HOST", ["tu-a"]),
    ("DATABASE TEAM", "TEAM", ["tu-a", "tu-b"]),
    ("RULE 5712", "RULE", ["tu-c"]),
    ("T1110", "TECHNIQUE", ["tu-c"]),
]
RELATIONSHIPS = [
    ("LAB-DB-01", "DATABASE TEAM", "owned by", ["tu-a"]),
    ("RULE 5712", "T1110", "detects", ["tu-c"]),
]


def write_index(directory) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    unit_of = {card: unit for unit, card in UNITS.items()}
    pd.DataFrame(
        [
            {
                "id": card,
                "human_readable_id": i,
                "title": card,
                "text": text,
                "text_unit_ids": [unit_of[card]],
                "creation_date": "2026-11-19",
                "raw_data": {"id": card, "type": kind, "entity_ids": ids, "text": text},
            }
            for i, (card, (kind, ids, text)) in enumerate(CARDS.items())
        ]
    ).to_parquet(directory / "documents.parquet")
    pd.DataFrame(
        [
            {
                "id": unit,
                "human_readable_id": i + 1,
                "text": CARDS[card][2],
                "n_tokens": 20,
                "document_id": card,
                "entity_ids": [f"e{j}" for j, e in enumerate(ENTITIES) if unit in e[2]],
                "relationship_ids": [
                    f"r{j}" for j, r in enumerate(RELATIONSHIPS) if unit in r[3]
                ],
                "covariate_ids": None,
            }
            for i, (unit, card) in enumerate(UNITS.items())
        ]
    ).to_parquet(directory / "text_units.parquet")
    pd.DataFrame(
        [
            {
                "id": f"e{j}",
                "human_readable_id": 10 + j,
                "title": title,
                "type": kind,
                "description": f"{title.title()} in the lab",
                "text_unit_ids": units,
                "frequency": len(units),
                "degree": 1,
            }
            for j, (title, kind, units) in enumerate(ENTITIES)
        ]
    ).to_parquet(directory / "entities.parquet")
    pd.DataFrame(
        [
            {
                "id": f"r{j}",
                "human_readable_id": 20 + j,
                "source": source,
                "target": target,
                "description": desc,
                "weight": 1.0,
                "combined_degree": 2,
                "text_unit_ids": units,
            }
            for j, (source, target, desc, units) in enumerate(RELATIONSHIPS)
        ]
    ).to_parquet(directory / "relationships.parquet")
    communities = [
        (0, ["e0", "e1"], ["r0"], ["tu-a", "tu-b"], "Database ownership"),
        (1, ["e2", "e3"], ["r1"], ["tu-c"], "SSH brute force"),
    ]
    pd.DataFrame(
        [
            {
                "id": f"c{c}",
                "human_readable_id": c,
                "community": c,
                "level": 0,
                "parent": -1,
                "children": [],
                "title": f"Community {c}",
                "entity_ids": ents,
                "relationship_ids": rels,
                "text_unit_ids": units,
                "period": "2026-11-19",
                "size": len(ents),
            }
            for c, ents, rels, units, _ in communities
        ]
    ).to_parquet(directory / "communities.parquet")
    pd.DataFrame(
        [
            {
                "id": f"report-{c}",
                "human_readable_id": c,
                "community": c,
                "level": 0,
                "parent": -1,
                "children": [],
                "title": title,
                "summary": f"{title} summary",
                "full_content": f"# {title}\n\n{title} report text.",
                "rank": 5.0,
                "rating_explanation": "test",
                "findings": [],
                "full_content_json": "{}",
                "period": "2026-11-19",
                "size": len(ents),
            }
            for c, ents, _, _, title in communities
        ]
    ).to_parquet(directory / "community_reports.parquet")


@pytest.fixture
def index(tmp_path):
    write_index(tmp_path / "output")
    return gr.GraphragIndex(tmp_path / "output")


def short_id(index, title: str) -> str:
    return next(e.short_id for e in index.entities if e.title == title)


def test_records_map_to_cards_through_text_units(index) -> None:
    assert index.cards_of("entities", [short_id(index, "DATABASE TEAM")]) == {
        "host/lab-db-01",
        "team/Database team",
    }
    rel = next(r.short_id for r in index.relationships if r.target == "T1110")
    assert index.cards_of("relationships", [rel]) == {"rule/5712"}
    assert index.cards_of("reports", ["0"]) == {"host/lab-db-01", "team/Database team"}
    assert index.cards_of("reports", [1]) == {"rule/5712"}
    assert index.cards_of("entities", ["999"]) == set()  # unknown ids map to nothing


def test_sources_are_numbered_by_row_like_graphrag(index) -> None:
    from graphrag.query.context_builder.source_context import build_text_unit_context

    _, records = build_text_unit_context(
        index.text_units, gr.QwenTokenizer(count=lambda t: len(t) // 4 + 1)
    )
    ids = sorted(records["sources"]["id"])  # graphrag shuffles the rows
    assert ids == ["0", "1", "2"]  # row numbers, not human_readable_id 1..3
    assert [index.cards_of("sources", [i]) for i in ids] == [
        {"host/lab-db-01"},
        {"team/Database team"},
        {"rule/5712"},
    ]


def test_items_carry_the_cards_entity_ids_text_cards_first(index) -> None:
    items = index.items(
        {"entities": {short_id(index, "DATABASE TEAM")}, "sources": {"2"}},
        text_records={"rule/5712"},
    )
    assert [i.id for i in items] == [
        "rule/5712",
        "host/lab-db-01",
        "team/Database team",
    ]
    assert items[0].entity_ids == ["Rule:5712", "Technique:T1110"]
    assert items[1].entity_ids == ["Host:lab-db-01", "Team:Database team", "Agent:002"]
    assert items[1].type == "host"


def test_cited_records_reads_graphrags_citation_format() -> None:
    text = (
        "lab-db-01 is owned by the Database team [Data: Reports (0, 1, +more); "
        "Entities (10, 11)]. Rule 5712 detects T1110 [Data: Relationships (21); "
        "Sources (2); Claims (7)]. No citation [Data: Entities ()]."
    )
    assert gr.cited_records(text) == {
        "reports": {"0", "1"},
        "entities": {"10", "11"},
        "relationships": {"21"},
        "sources": {"2"},
    }
    assert gr.flat_refs(gr.cited_records(text))[:2] == ["reports:0", "reports:1"]
    assert gr.cited_records("no data references") == {}


def test_local_citations_may_name_table_rows_without_data() -> None:
    """kg's prompt over graphrag's tables: models cite the rows their own way."""
    assert gr.cited_records("owns it [Entity:5; Relationship:3].", lenient=True) == {
        "entities": {"5"},
        "relationships": {"3"},
    }
    assert gr.cited_records("[Sources: 0, 2] [Data: Reports (1)]", lenient=True) == {
        "sources": {"0", "2"},
        "reports": {"1"},
    }
    # kg's own entity ids are no table rows; strict mode reads only [Data: ...]
    assert gr.cited_records("[Host:lab-db-01; Rule:5712]", lenient=True) == {}
    assert gr.cited_records("owns it [Entity:5]") == {}


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("not found in the data", True),
        (gr.NO_DATA_ANSWER, True),
        ("The reports do not contain any information about lab-mail-01.", True),
        ("I cannot answer this question with the provided reports.", True),
        ("lab-mail-01 is not mentioned in the data.", True),
        # smoke un-2 on graphrag-drift (D27)
        (
            "It is not possible to identify any source IP addresses that have attacked "
            "lab-backup-01. The dataset does not contain any security alerts.",
            True,
        ),
        ("lab-db-01 is owned by the Database team [Data: Reports (0)].", False),
        ("Rule 19009 fired 441 times.", False),
    ],
)
def test_not_found_accepts_graphrags_way_of_declining(text, expected) -> None:
    assert gr.is_not_found(text) is expected


class FakeCompletion:
    def __init__(self, content="answer", prompt=100, completion=30, reasoning=10):
        self.content = content
        self.usage = SimpleNamespace(
            prompt_tokens=prompt,
            completion_tokens=completion,
            completion_tokens_details=SimpleNamespace(reasoning_tokens=reasoning),
        )
        self.seen: list[dict] = []
        self.tokenizer = "graphrag tokenizer"

    async def completion_async(self, **kwargs):
        self.seen.append(kwargs)
        return self


def test_recording_model_counts_usage_and_replays_streams_unstreamed() -> None:
    fake = FakeCompletion()
    model = gr.RecordingModel(fake)

    async def run():
        plain = await model.completion_async(
            messages=[], response_format_json_object=True
        )
        streamed = await model.completion_async(messages=[], stream=True)
        chunks = [c.choices[0].delta.content async for c in streamed]
        return plain, chunks

    plain, chunks = asyncio.run(run())
    assert plain is fake and chunks == ["answer"]
    assert all("stream" not in kw for kw in fake.seen)  # sent unstreamed
    assert len(model.calls) == 2 and model.replies == ["answer", "answer"]
    assert model.usage == llm.Usage(
        prompt_tokens=200, output_tokens=40, thinking_tokens=20
    )
    assert model.tokenizer == "graphrag tokenizer"  # everything else is passed through


def test_qwen_tokenizer_only_counts() -> None:
    tokenizer = gr.QwenTokenizer(count=lambda text: len(text.split()))
    assert len(tokenizer.encode("three short words")) == 3
    assert tokenizer.num_tokens("") == 0
    with pytest.raises(NotImplementedError):
        tokenizer.decode([0, 0])


class FakeStore:
    """graphrag VectorStore stand-in: the entities closest to any question."""

    def __init__(self, entity_ids):
        self.entity_ids = entity_ids

    def similarity_search_by_text(self, text, text_embedder, k):
        return [
            SimpleNamespace(document=SimpleNamespace(id=i)) for i in self.entity_ids
        ]


def local(index, closest=("e0",)) -> gr.GraphragLocal:
    return gr.GraphragLocal(
        index,
        tokenizer=gr.QwenTokenizer(count=lambda t: len(t) // 4 + 1),
        embedder=SimpleNamespace(),
        entity_store=FakeStore(list(closest)),
    )


def test_local_context_maps_back_to_cards(index) -> None:
    strategy = local(index)
    run = retrieve("Which team owns lab-db-01?", strategy)  # the shared interface
    assert run.strategy == "graphrag-local"
    assert run.context.startswith("<context>\n") and "LAB-DB-01" in run.context
    assert 0 < run.context_tokens <= 5000
    cards = [i.id for i in run.items]
    assert cards[0] == "host/lab-db-01"  # its own text is in the context
    assert set(cards) == {"host/lab-db-01", "team/Database team"}
    assert run.trace["cards"]["text"] == ["host/lab-db-01"]
    assert run.trace["cards"]["derived_only"] == ["team/Database team"]
    assert "rule/5712" not in cards  # nothing in this context comes from it


def test_local_budget_is_respected(index) -> None:
    run = local(index, closest=("e0", "e1", "e2", "e3")).build("lab", budget=60)
    assert run.context_tokens <= 60


def test_local_cite_checks_graphrag_refs_against_the_context(index) -> None:
    run = local(index).build("Which team owns lab-db-01?")
    cited, outside = local(index).cite(
        "Database team [Team:Database team; Rule:5712] [Data: Sources (0); "
        "Entities (999)]",
        run,
    )
    assert cited == ["Team:Database team", "Rule:5712", "entities:999", "sources:0"]
    assert outside == ["Rule:5712", "entities:999"]


def test_global_and_drift_need_gemini(index) -> None:
    for cls in (gr.GraphragGlobal, gr.GraphragDrift):
        with pytest.raises(llm.AnswerError, match="local is not supported"):
            cls(index).answer("Which team owns lab-db-01?", backend="local")


def test_graphrag_strategies_do_not_need_neo4j() -> None:
    from kg import retrieval

    assert not retrieval.needs_graph("graphrag-local")
    assert retrieval.needs_graph("vector") and retrieval.needs_graph("hybrid")
    assert {"graphrag-local", "graphrag-global", "graphrag-drift"} <= set(
        retrieval.strategy_names()
    )


def test_phases_are_graphrags_standard_pipeline() -> None:
    from graphrag.index.workflows.factory import PipelineFactory

    standard = PipelineFactory.pipelines["standard"]
    assert [*msgraphrag.PHASES["graph"], *msgraphrag.PHASES["reports"]] == standard


def test_usage_counts_only_cache_entries_created_since(tmp_path) -> None:
    cache = tmp_path / "cache"

    def entry(step, name, prompt, completion, reasoning, model):
        (cache / step).mkdir(parents=True, exist_ok=True)
        response = {
            "model": model,
            "usage": {
                "prompt_tokens": prompt,
                "completion_tokens": completion,
                "completion_tokens_details": {"reasoning_tokens": reasoning},
            },
        }
        (cache / step / name).write_text(
            json.dumps({"result": {"response": response, "metrics": {}}})
        )

    entry("extract_graph", "old", 999, 999, 0, "gemini-3.1-flash-lite")
    before = msgraphrag.cache_entries(cache)
    entry("extract_graph", "new", 1000, 200, 0, "gemini-3.1-flash-lite")
    entry("community_reporting", "new", 2000, 500, 0, "gemini-3.1-flash-lite")
    usage = msgraphrag.usage_since(before, cache)
    assert usage["extract_graph"].calls == 1
    assert usage["extract_graph"].prompt_tokens == 1000
    assert usage["community_reporting"].cost_usd == pytest.approx(
        (2000 * 0.25 + 500 * 1.50) / 1e6
    )
    assert usage["summarize_descriptions"].calls == 0
    total = msgraphrag.runs_total(
        [
            {"steps": {s: u.as_dict() for s, u in usage.items()}, "total": u.as_dict()}
            for u in [msgraphrag._total(usage.values())]
        ]
    )
    assert total["total"]["calls"] == 2


@pytest.fixture
def no_key(monkeypatch, tmp_path):
    """No Gemini key anywhere, and no graphrag pipeline can start."""
    import graphrag.api

    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.setattr(llm, "ROOT_ENV", tmp_path / "no.env")

    async def no_pipeline(**kwargs):
        raise AssertionError("a unit test reached graphrag's build_index")

    monkeypatch.setattr(graphrag.api, "build_index", no_pipeline)


def test_settings_paths_are_absolute_and_need_no_key(no_key, tmp_path) -> None:
    import os

    config = msgraphrag.load_settings(tmp_path / "out")
    assert config.output_storage.base_dir == str(tmp_path / "out")
    assert config.vector_store.db_uri == str(tmp_path / "out" / "lancedb")
    assert config.reporting.base_dir == str(tmp_path / "out" / "logs")
    assert config.extract_graph.prompt.startswith(str(msgraphrag.MSGRAPHRAG_DIR))
    assert config.input_storage.base_dir == str(msgraphrag.CORPUS_FILE.parent)
    assert "ip address" in config.extract_graph.entity_types
    model = config.get_completion_model_config("index_model")
    assert model.api_key == msgraphrag.KEY_PLACEHOLDER
    assert "GEMINI_API_KEY" not in os.environ  # set only while parsing


def test_index_without_key_fails_before_graphrag_runs(no_key, tmp_path) -> None:
    msgraphrag.load_settings(tmp_path / "out")  # leaves no placeholder behind
    with pytest.raises(llm.AnswerError, match="GEMINI_API_KEY"):
        msgraphrag.run_index(tmp_path / "out")


def test_write_sample_keeps_corpus_order(tmp_path) -> None:
    path = msgraphrag.write_sample(["rule/5712", "host/lab-db-01"], tmp_path)
    ids = [json.loads(line)["id"] for line in path.read_text().splitlines()]
    assert ids == ["host/lab-db-01", "rule/5712"]
    with pytest.raises(msgraphrag.GraphragError, match="no cards"):
        msgraphrag.write_sample(["rule/0"], tmp_path)


def test_retrieval_result_type() -> None:
    assert Retrieval  # the graphrag strategies return the shared Retrieval/Answer


class FakeResponse:
    """What graphrag reads from an LLMCompletionResponse."""

    def __init__(self, content: str, formatted=None) -> None:
        self.content = content
        self.formatted_response = formatted
        self.choices = [SimpleNamespace(message=SimpleNamespace(content=content))]
        self.usage = SimpleNamespace(
            prompt_tokens=len(content),
            completion_tokens=10,
            completion_tokens_details=SimpleNamespace(reasoning_tokens=3),
        )


class ScriptedModel:
    """graphrag LLMCompletion stand-in: the primer's structured answer, JSON for the
    map and local-search calls, text for HyDE and the reduce."""

    def __init__(self, map_score: int = 90) -> None:
        self.map_score = map_score
        self.prompts: list[str] = []

    async def completion_async(
        self, messages, response_format=None, response_format_json_object=None, **kw
    ):
        assert not kw.get("stream"), "RecordingModel sends every call unstreamed"
        text = (
            messages
            if isinstance(messages, str)
            else "\n".join(str(m["content"]) for m in messages)
        )
        self.prompts.append(text)
        if response_format is not None:  # DRIFT primer
            data = {
                "intermediate_answer": "Owner [Data: Reports (0)]",
                "score": 80,
                "follow_up_queries": ["Who owns lab-db-01?"],
            }
            return FakeResponse(json.dumps(data), response_format(**data))
        if response_format_json_object:  # Global map, DRIFT local search
            return FakeResponse(
                json.dumps(
                    {
                        "points": [
                            {
                                "description": "Database team owns lab-db-01 "
                                "[Data: Reports (0)]",
                                "score": self.map_score,
                            }
                        ],
                        "response": "Database team [Data: Sources (0); Entities (10)]",
                        "score": 70,
                        "follow_up_queries": [],
                    }
                )
            )
        return FakeResponse(
            "The Database team owns lab-db-01 [Data: Reports (0); Entities (99)]."
        )


class FakeReportStore(FakeStore):
    def search_by_id(self, report_id):
        return SimpleNamespace(vector=[1.0, 0.0])


class FakeEmbedder:
    def embedding(self, input):
        return SimpleNamespace(first_embedding=[1.0, 0.0])


def search(cls, index, model):
    return cls(
        index,
        tokenizer=gr.QwenTokenizer(count=lambda t: len(t) // 4 + 1),
        model_factory=lambda thinking: model,
        embedder=FakeEmbedder(),
        stores={
            "entity_description": FakeStore(["e0", "e1"]),
            "community_full_content": FakeReportStore([]),
        },
    )


@pytest.fixture
def gemini_key(monkeypatch):
    monkeypatch.setenv("GEMINI_API_KEY", "test-key")  # never sent: the model is fake


def test_global_runs_graphrags_map_reduce_and_maps_its_citations(index, gemini_key):
    model = ScriptedModel()
    answer = search(gr.GraphragGlobal, index, model).answer(
        "Which team owns lab-db-01?"
    )
    assert "Database team" in answer.text and not answer.not_found
    trace = answer.retrieval.trace
    assert trace["map_batches"] == 1 and trace["llm_calls"] == 2  # map + reduce
    assert '"points"' in trace["replies"][0] and trace["replies"][1] == answer.text
    assert trace["records"] == {"reports": ["0", "1"]}  # Global reads every report
    assert {i.id for i in answer.retrieval.items} == set(CARDS)
    assert trace["answer_cards"] == ["host/lab-db-01", "team/Database team"]
    assert answer.cited_ids == ["reports:0", "entities:99"]
    assert answer.cited_outside_context == ["entities:99"]  # Global read no entities
    # each fake call: 10 completion tokens, 3 of them thinking (map + reduce)
    assert (answer.usage.output_tokens, answer.usage.thinking_tokens) == (14, 6)
    assert (
        answer.retrieval.usage.total_tokens < answer.usage.total_tokens
    )  # reduce apart
    assert trace["errors"] == []


def add_child_community(directory) -> None:
    """Community 2 at level 1, under community 1 (the fixture's are both roots)."""
    for table in ("communities", "community_reports"):
        frame = pd.read_parquet(directory / f"{table}.parquet")
        child = frame[frame.community == 1].copy()
        child[["id", "human_readable_id", "community", "level", "parent"]] = [
            f"{table}-2",
            2,
            2,
            1,
            1,
        ]
        if table == "communities":
            child["title"] = "Community 2"
        pd.concat([frame, child]).to_parquet(directory / f"{table}.parquet")


def test_global_maps_only_the_root_reports(tmp_path, gemini_key) -> None:
    write_index(tmp_path / "output")
    add_child_community(tmp_path / "output")
    # level 2, graphrag's default: its roll-up keeps every report up to the level
    assert len(gr.GraphragIndex(tmp_path / "output").reports) == 3
    root = gr.GraphragIndex(tmp_path / "output", community_level=0)
    assert sorted(r.short_id for r in root.reports) == ["0", "1"]
    answer = search(gr.GraphragGlobal, root, ScriptedModel()).answer(
        "Which team owns lab-db-01?"
    )
    assert answer.retrieval.trace["records"] == {"reports": ["0", "1"]}


def test_global_builds_its_index_at_level_0(monkeypatch) -> None:
    levels = []
    monkeypatch.setattr(gr, "GraphragIndex", lambda **kw: levels.append(kw))
    gr.GraphragGlobal(tokenizer=object())
    gr.GraphragDrift(tokenizer=object())
    assert levels == [{"community_level": 0}, {"community_level": 2}]


def test_global_says_graphrags_no_data_answer_without_a_reduce(index, gemini_key):
    answer = search(gr.GraphragGlobal, index, ScriptedModel(map_score=0)).answer(
        "Which team owns lab-mail-01?"
    )
    assert answer.text == gr.NO_DATA_ANSWER and answer.not_found
    assert answer.retrieval.trace["llm_calls"] == 1  # the map only


def test_drift_runs_primer_follow_ups_and_reduce(index, gemini_key):
    model = ScriptedModel()
    answer = search(gr.GraphragDrift, index, model).answer("Which team owns lab-db-01?")
    trace = answer.retrieval.trace
    assert "Database team" in answer.text
    assert trace["primer_reports"] == ["0", "1"]  # both fixture reports, k = 5
    assert trace["actions"] >= 1  # follow-up local searches ran
    # HyDE + primer + local searches + reduce, every one recorded with its usage
    assert trace["llm_calls"] == len(model.prompts) >= 4
    assert "Create a hypothetical answer" in model.prompts[0]
    assert {"host/lab-db-01", "team/Database team"} <= {
        i.id for i in answer.retrieval.items
    }
    assert trace["records"]["reports"] == ["0", "1"]
    assert trace["errors"] == []


def test_search_evidence_puts_reduce_records_first_within_the_budget() -> None:
    """The faithfulness judge's context for Global/DRIFT: the records read, those
    cited in the reduce input first, while they fit the budget."""
    from types import SimpleNamespace as NS

    from kg.retrieval import Retrieval
    from kg.retrieval.graphrag import GraphragDrift

    index = NS(
        reports=[NS(community_id="3", title="R3", full_content="r" * 300)],
        text_units=[
            NS(short_id=i, document_id=f"card/{i}", text=f"text {i} <x>")
            for i in range(4)
        ],
        entities=[NS(short_id=0, title="E", description="d")],
        relationships=[],
    )
    search = GraphragDrift.__new__(GraphragDrift)
    search.index = index
    trace = {
        "records": {"reports": ["3"], "sources": ["0", "1", "2"]},
        "reduce_records": {"sources": ["2"], "entities": ["9"]},  # 9 was not read
    }
    run = Retrieval("q", "graphrag-drift", "", [], [], 0, 0.0, trace=trace)
    text, dropped = search.evidence(run, budget=10_000)
    assert dropped == 0 and text.startswith('<context>\n<card id="card/2"')
    assert (
        text.index('id="card/2"')
        < text.index('<report id="3"')
        < text.index('id="card/0"')
    )
    assert "text 2 &lt;x&gt;" in text and "card/3" not in text and "<entity" not in text
    text, dropped = search.evidence(run, budget=60)  # cards ~18 tokens, report ~113
    assert dropped == 1 and "<report" not in text and 'id="card/1"' in text
