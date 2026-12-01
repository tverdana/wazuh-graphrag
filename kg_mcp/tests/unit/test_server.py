"""ask_graph without Neo4j or an LLM: a fake engine returns kg.retrieval Answers."""

import asyncio
import inspect
import re
import time
from urllib.parse import parse_qs, urlparse

import neo4j
import pytest
from kg import bench
from kg.retrieval import Answer, Item, Retrieval, guard, llm
from kg.retrieval.hybrid import HybridStrategy
from mcp.client import Client
from mcp.server.mcpserver.exceptions import ToolError

from kg_mcp import server
from kg_mcp.server import (
    MAX_BROWSER_IDS,
    MAX_QUESTION_CHARS,
    HybridEngine,
    browser_query,
    check_local,
    clean_question,
    llm_backend,
)

QUERY = (
    "MATCH (h:Host)-[:OWNED_BY]->(t:Team)\n"
    "WHERE h.id = 'lab-db-01'\nRETURN t.id AS team\nLIMIT 50"
)
TEXT = (
    "lab-db-01 is owned by the Database team [Host:lab-db-01; Team:Database team]. "
    "It runs agent 002 [Agent:002]."
)


def make_answer(
    question: str,
    backend: str = "gemini",
    text: str = TEXT,
    cited: tuple[str, ...] = ("Host:lab-db-01", "Team:Database team", "Agent:002"),
    t2c: dict | None = None,
    links: tuple[dict, ...] = (),
) -> Answer:
    t2c = t2c or {
        "status": "rows",
        "cypher": QUERY.removesuffix("\nLIMIT 50"),
        "query": QUERY,
        "reason": None,
        "rows": 1,
        "seconds": 1.2,
        "tokens": 900,
    }
    item = Item("cypher/result", "query result", list(cited), 1.0, "rows")
    retrieval = Retrieval(
        question,
        "hybrid",
        "<context>...</context>",
        [item],
        [],
        120,
        2.5,
        llm.Usage(800, 60, 40),
        {"variant": "hybrid", "links": list(links), "text2cypher": t2c},
    )
    return Answer(
        question=question,
        strategy="hybrid",
        backend=backend,
        model=llm.GEMINI_MODEL if backend == "gemini" else llm.LOCAL_MODEL,
        text=f"{text}\n",
        cited_ids=list(cited),
        cited_outside_context=[],
        not_found=False,
        retrieval=retrieval,
        usage=llm.Usage(2000, 150, 100),
        finish_reason="stop",
        latency={"retrieve_s": 2.51234, "generate_s": 3.0, "total_s": 5.51234},
    )


class FakeEngine:
    def __init__(self, backend: str = "gemini", **answer) -> None:
        self.backend = backend
        self.questions: list[str] = []
        self.answer = answer
        self.error: Exception | None = None

    def ask(self, question: str) -> Answer:
        self.questions.append(question)
        if self.error:
            raise self.error
        return make_answer(question, self.backend, **self.answer)

    def alerts_until(self) -> str | None:
        return "2026-11-18T09:59:58.000Z"


@pytest.fixture
def engine():
    fake = FakeEngine()
    server.set_engine(fake)
    yield fake
    server.set_engine(None)


# ---------------------------------------------------------------------------
# The MCP wire: one read-only tool with structured output
# ---------------------------------------------------------------------------


async def test_one_read_only_tool(engine):
    async with Client(server.mcp) as client:
        tools = (await client.list_tools()).tools
    assert [t.name for t in tools] == ["ask_graph"]
    tool = tools[0]
    assert tool.annotations.read_only_hint is True
    assert tool.annotations.destructive_hint is False
    assert tool.output_schema is not None
    assert set(tool.input_schema["properties"]) == {"question"}


async def test_ask_graph_structured_output(engine):
    async with Client(server.mcp) as client:
        result = await client.call_tool(
            "ask_graph", {"question": "Which team owns lab-db-01?"}
        )
    assert not result.is_error
    out = result.structured_content
    assert engine.questions == ["Which team owns lab-db-01?"]
    assert out["answer"] == TEXT  # stripped model output, unchanged
    assert out["cited_ids"] == ["Host:lab-db-01", "Team:Database team", "Agent:002"]
    assert out["cypher"] == {
        "status": "rows",
        "query": QUERY,
        "rows": 1,
        "reason": None,
    }
    assert out["strategy"] == "hybrid" and out["backend"] == "gemini"
    assert out["model"] == llm.GEMINI_MODEL
    assert out["tokens"] == {
        "prompt": 2000,
        "output": 150,
        "thinking": 100,
        "total": 2250,
    }
    assert out["llm_calls"] == 2  # Text2Cypher + answer
    assert out["cost_usd"] == pytest.approx((2000 * 1.5 + 250 * 7.5) / 1e6)
    assert out["latency_s"] == {
        "retrieve_s": 2.512,
        "generate_s": 3.0,
        "total_s": 5.512,
    }
    assert out["alerts_until"] == "2026-11-18T09:59:58.000Z"
    assert '(n:Team AND n.id IN ["Database team"])' in out["browser_query"]
    url = urlparse(out["browser_url"])
    assert (url.scheme, url.netloc, url.path) == ("http", "127.0.0.1:7474", "/browser/")
    params = parse_qs(url.query)
    assert params["cmd"] == ["edit"]
    assert params["arg"] == [out["browser_query"]]


async def test_local_backend_costs_nothing(engine):
    engine.backend = "local"
    out = await server.ask_graph("Which team owns lab-db-01?")
    assert out.backend == "local" and out.model == llm.LOCAL_MODEL
    assert out.cost_usd == 0.0


async def test_rejected_cypher_has_no_query(engine):
    engine.answer = {
        "t2c": {
            "status": "rejected",
            "cypher": "MATCH (n) DETACH DELETE n",
            "query": None,
            "reason": "write clause",
            "rows": 0,
            "seconds": 0.8,
            "tokens": 700,
        }
    }
    out = await server.ask_graph("Which team owns lab-db-01?")
    assert out.cypher.model_dump() == {
        "status": "rejected",
        "query": None,
        "rows": 0,
        "reason": "write clause",
    }


async def test_browser_query_adds_what_the_question_names(engine):
    engine.answer = {
        "cited": ("Host:lab-web-01",),
        "links": (
            {"entity_id": "Runbook:runbooks/ssh-bruteforce", "how": "name"},
            {"entity_id": "Rule:5712", "how": "id"},
            {"entity_id": "Technique:T1078", "how": "vector"},  # a guess: left out
        ),
    }
    out = await server.ask_graph("Which hosts raised alerts of the SSH runbook?")
    assert out.cited_ids == ["Host:lab-web-01"]
    assert out.browser_query.startswith(
        'MATCH (n)\nWHERE (n:Host AND n.id IN ["lab-web-01"])\n'
        '   OR (n:Runbook AND n.id IN ["runbooks/ssh-bruteforce"])\n'
        "   OR (n:Rule AND n.id IN [5712])\nWITH"
    )


async def test_answer_without_citations_has_no_browser_query(engine):
    engine.answer = {"text": "not found in the data", "cited": ()}
    out = await server.ask_graph("Which team owns lab-mail-01?")
    assert out.cited_ids == []
    assert out.browser_query is None and out.browser_url is None


# ---------------------------------------------------------------------------
# Input
# ---------------------------------------------------------------------------


def test_clean_question_strips_control_characters():
    assert clean_question("  Which\x1b[31m team\u200b owns\n lab-db-01? ") == (
        "Which [31m team owns lab-db-01?"
    )


@pytest.mark.parametrize("question", ["", "   ", "\x00\u200b"])
async def test_empty_question_is_refused(engine, question):
    with pytest.raises(ToolError, match="empty"):
        await server.ask_graph(question)
    assert engine.questions == []


async def test_long_question_is_refused(engine):
    with pytest.raises(ToolError, match="too long"):
        await server.ask_graph("x" * (MAX_QUESTION_CHARS + 1))
    await server.ask_graph("x" * MAX_QUESTION_CHARS)
    assert engine.questions == ["x" * MAX_QUESTION_CHARS]


# ---------------------------------------------------------------------------
# Errors: short messages, no tracebacks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "error,message",
    [
        (llm.AnswerError("Gemini gemini-4-hydrogen: 503 UNAVAILABLE"), "503"),
        (neo4j.exceptions.ServiceUnavailable("connection refused"), "kg/kg.sh up"),
    ],
)
async def test_errors_become_tool_errors(engine, error, message):
    engine.error = error
    async with Client(server.mcp) as client:
        result = await client.call_tool("ask_graph", {"question": "Which team?"})
    assert result.is_error
    assert message in result.content[0].text
    assert "Traceback" not in result.content[0].text


class SlowEngine(FakeEngine):
    """Counts how many questions run at once."""

    def __init__(self, seconds: float = 0.05) -> None:
        super().__init__()
        self.seconds, self.running, self.peak = seconds, 0, 0

    def ask(self, question):
        self.running += 1
        self.peak = max(self.peak, self.running)
        try:
            time.sleep(self.seconds)
            return super().ask(question)
        finally:
            self.running -= 1


async def test_questions_run_one_at_a_time(engine):
    slow = SlowEngine()
    server.set_engine(slow)
    await asyncio.gather(*(server.ask_graph(f"q{i}") for i in range(3)))
    assert slow.peak == 1


async def test_a_cancelled_question_still_blocks_the_next(engine):
    # the request goes away, its thread keeps the graph until it is done
    slow = SlowEngine(0.3)
    server.set_engine(slow)
    first = asyncio.create_task(server.ask_graph("first"))
    await asyncio.sleep(0.05)
    first.cancel()
    await server.ask_graph("second")
    assert slow.peak == 1
    assert slow.questions == ["first", "second"]


async def test_slow_answers_time_out(engine, monkeypatch):
    monkeypatch.setattr(server, "ASK_TIMEOUT_S", 0.05)
    server.set_engine(SlowEngine(0.3))
    with pytest.raises(ToolError, match="did not answer within 0 s"):
        await server.ask_graph("Which team owns lab-db-01?")


async def test_unexpected_errors_are_short(engine):
    engine.error = ConnectionResetError("details that stay in the server")
    with pytest.raises(ToolError) as e:
        await server.ask_graph("Which team owns lab-db-01?")
    assert str(e.value) == "the graph answer failed (ConnectionResetError)"


# ---------------------------------------------------------------------------
# The Browser query: only validated ids, always read-only
# ---------------------------------------------------------------------------


def test_browser_query_keeps_only_valid_ids():
    query = browser_query(
        [
            "Host:lab-db-01",
            "Rule:5712",
            "Rule:abc",  # Rule ids are integers
            'Host:x"]) OR true WITH 1 AS n DETACH DELETE n //',
            "Bogus:1",
            "Technique:T1110.001",
            "Runbook:runbooks/ssh-bruteforce",
            "Host:lab-db-01",  # duplicate
        ]
    )
    assert query.startswith(
        'MATCH (n)\nWHERE (n:Host AND n.id IN ["lab-db-01"])\n'
        "   OR (n:Rule AND n.id IN [5712])\n"
        '   OR (n:Technique AND n.id IN ["T1110.001"])\n'
        '   OR (n:Runbook AND n.id IN ["runbooks/ssh-bruteforce"])\n'
    )
    assert "DELETE" not in query and "Bogus" not in query


def test_browser_query_is_read_only():
    query = browser_query(["Host:lab-web-01", "Rule:5712", "Team:Web Platform team"])
    # the one APOC function builds a virtual relationship: nothing is stored
    assert re.findall(r"\bapoc\.\w+(?:\.\w+)*", query) == ["apoc.create.vRelationship"]
    masked = guard.mask(query).replace("apoc.create.vRelationship", "virtual")
    for pattern, what in guard.DENIED:
        assert not pattern.search(masked), what
    assert not guard.CALL.search(masked)


def test_browser_query_caps_the_ids():
    query = browser_query([f"Rule:{n}" for n in range(1000, 1100)])
    ids = re.search(r"n:Rule AND n.id IN \[([^\]]*)\]", query).group(1).split(", ")
    assert ids == [str(n) for n in range(1000, 1000 + MAX_BROWSER_IDS)]


def test_browser_query_without_valid_ids():
    assert browser_query([]) is None
    assert browser_query(["Bogus:1", "Rule:x"]) is None


# ---------------------------------------------------------------------------
# Settings and construction: the benchmarked strategy on a ReadOnlyGraph
# ---------------------------------------------------------------------------


def test_llm_backend(monkeypatch, tmp_path):
    monkeypatch.setattr(llm, "ROOT_ENV", tmp_path / ".env")
    assert llm_backend({}) == "gemini"
    assert llm_backend({"LLM_BACKEND": " Local "}) == "local"
    (tmp_path / ".env").write_text("LLM_BACKEND=local\n")
    assert llm_backend({}) == "local"
    assert llm_backend({"LLM_BACKEND": "gemini"}) == "gemini"
    with pytest.raises(RuntimeError, match="LLM_BACKEND"):
        llm_backend({"LLM_BACKEND": "openai"})


@pytest.mark.parametrize(
    "uri", ["bolt://127.0.0.1:7687", "neo4j://localhost:7687", "bolt://[::1]:7687"]
)
def test_local_neo4j_is_allowed(uri):
    check_local(uri)


@pytest.mark.parametrize("uri", ["bolt://10.0.0.5:7687", "neo4j+s://db.example.com"])
def test_remote_neo4j_is_refused(uri):
    with pytest.raises(RuntimeError, match="only a local graph"):
        check_local(uri)


class FakeGraph:
    """Stands in for ReadOnlyGraph: no linkable names, one alert timestamp."""

    def query(self, cypher, params=None):
        if "max(a.timestamp)" in cypher:
            return [{"t": "2026-11-18T09:59:58.000Z"}]
        return []


@pytest.mark.parametrize("backend", ["gemini", "local"])
def test_engine_builds_the_benchmarked_hybrid(backend):
    graph = FakeGraph()
    engine = HybridEngine(graph, backend)
    benched = bench.make_strategies(["hybrid"], graph, backend, llm.DEFAULT_THINKING)
    benched = benched["hybrid"]
    assert isinstance(engine.strategy, HybridStrategy)
    assert engine.thinking == llm.DEFAULT_THINKING
    for strategy in (engine.strategy, benched):
        assert strategy.variant == "hybrid"
    assert engine.strategy.expander.max_hops == benched.expander.max_hops
    assert engine.strategy.text2cypher.backend == benched.text2cypher.backend == backend
    assert engine.strategy.text2cypher.thinking == benched.text2cypher.thinking
    assert engine.strategy.text2cypher.examples == benched.text2cypher.examples
    assert engine.strategy.dry_run is False
    assert engine.alerts_until() == "2026-11-18T09:59:58.000Z"


def test_server_reads_only_through_read_only_graph():
    source = inspect.getsource(server)
    assert "ReadOnlyGraph.connect(" in source
    for forbidden in ("GraphWriter", "GraphDatabase", "execute_write", "kg.writer"):
        assert forbidden not in source
