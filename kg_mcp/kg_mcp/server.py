"""Knowledge-graph MCP server (mcp Python SDK 2.x `MCPServer` — the former FastMCP —
over Streamable HTTP, default http://127.0.0.1:8040/mcp).

One read-only tool for wazuh_agent:
  ask_graph(question)   the `hybrid` GraphRAG strategy of kg.retrieval, as benchmarked
                        (D35): entity linking, 2-hop expansion and one guarded
                        Text2Cypher query, then one answer call that cites entity ids

Design:
- Read-only: the graph is read only through kg.client.ReadOnlyGraph (READ sessions,
  writes fail with AccessMode); the generated Cypher passes kg's guard before it
  runs; there is no other tool.
- Same strategy and settings as `kg bench`: retrieval.make_strategy("hybrid") with
  the answer backend and thinking level of the benchmark, the shared answer prompt
  and the 5000-token context budget. LLM_BACKEND=local switches both LLM calls to
  the local Ollama model (wg-qwen9b), as `kg bench --backend local`.
- Neo4j must be local (loopback), like the lab-only guard of wazuh_mcp.
- The question is capped (MAX_QUESTION_CHARS) and stripped of control characters;
  one question runs at a time, and the caller gets an error after ASK_TIMEOUT_S.
- The answer is model output: it comes back with the ids it cites, the Cypher as it
  ran after the guard, and a Neo4j Browser query that shows the cited entities (and
  those the question names) and the relationships between them. The agent displays
  it; it never runs it.
- Errors become short ToolError messages, never tracebacks or secrets.
"""

import asyncio
import json
import logging
import os
import re
import threading
from typing import Protocol
from urllib.parse import quote, urlparse

import neo4j
from kg import evaluation, retrieval
from kg.client import ReadOnlyGraph
from kg.embeddings import EmbeddingError
from kg.ontology import parse_entity_id
from kg.retrieval import Answer, llm
from kg.settings import load_settings, read_env_file
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp_types import ToolAnnotations
from pydantic import BaseModel, Field

MCP_HOST = os.environ.get("KG_MCP_HOST", "127.0.0.1")
MCP_PORT = int(os.environ.get("KG_MCP_PORT", "8040"))
BROWSER_URL = os.environ.get("NEO4J_BROWSER_URL", "http://127.0.0.1:7474/browser/")
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}

STRATEGY = "hybrid"
MAX_QUESTION_CHARS = 500
# per question, waiting included: the benchmark's slowest answer took ~50 s (D35);
# below the agent's and agents-cli eval's 120 s read timeouts
ASK_TIMEOUT_S = 90.0
MAX_BROWSER_IDS = 25
# a cited id's value as it may appear in the Browser query (Team ids have spaces)
_ID_VALUE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._/&()-]{0,79}$")
_CONTROL = re.compile(
    r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff]"
)

READ_ONLY = ToolAnnotations(
    readOnlyHint=True, destructiveHint=False, idempotentHint=True, openWorldHint=False
)

log = logging.getLogger("kg_mcp")

mcp = MCPServer(
    "wazuh-lab-graph-readonly",
    instructions=(
        "Read-only question answering over the Wazuh lab knowledge graph (hosts, "
        "teams, agents, alerts, Wazuh rules, MITRE ATT&CK, runbooks). The answer "
        "is LLM output with cited entity ids; nothing in the graph can be changed."
    ),
)


# ---------------------------------------------------------------------------
# Output model (structured tool output)
# ---------------------------------------------------------------------------


class CypherQuery(BaseModel):
    status: str = Field(description="rows | empty | rejected | error")
    query: str | None = Field(
        default=None,
        description="the generated query as it ran after the guard (forced LIMIT); "
        "null when the guard rejected it or it failed",
    )
    rows: int = 0
    reason: str | None = None


class TokenUsage(BaseModel):
    prompt: int
    output: int
    thinking: int
    total: int


class Latency(BaseModel):
    retrieve_s: float
    generate_s: float
    total_s: float


class GraphAnswer(BaseModel):
    question: str
    strategy: str
    backend: str
    model: str
    answer: str = Field(description="model output, not verified")
    not_found: bool = Field(description='the answer says "not found in the data"')
    cited_ids: list[str] = Field(description="typed entity ids, e.g. Host:lab-db-01")
    cited_outside_context: list[str]
    cypher: CypherQuery | None
    browser_query: str | None = Field(
        description="Cypher for Neo4j Browser: the cited entities and those the "
        "question names, their relationships and alert counts (virtual ALERTS "
        "relationships)"
    )
    browser_url: str | None
    alerts_until: str | None = Field(
        description="newest alert in the graph (the runtime layer is a snapshot)"
    )
    tokens: TokenUsage
    llm_calls: int
    cost_usd: float
    latency_s: Latency


# ---------------------------------------------------------------------------
# Engine: the hybrid strategy on a ReadOnlyGraph (lazy, replaceable in tests)
# ---------------------------------------------------------------------------


class Engine(Protocol):
    backend: str

    def ask(self, question: str) -> Answer: ...

    def alerts_until(self) -> str | None: ...


def llm_backend(environ=None) -> str:
    """LLM_BACKEND from the environment, else from the repo's .env; gemini by default."""
    environ = os.environ if environ is None else environ
    value = environ.get("LLM_BACKEND") or read_env_file(llm.ROOT_ENV).get(
        "LLM_BACKEND", "gemini"
    )
    backend = value.strip().lower()
    if backend not in llm.BACKENDS:
        raise RuntimeError(f"LLM_BACKEND must be one of {llm.BACKENDS}, not {value!r}")
    return backend


def check_local(uri: str) -> None:
    host = urlparse(uri).hostname or ""
    if host not in LOCAL_HOSTS:
        raise RuntimeError(
            f"refusing to connect to Neo4j at {host!r}: only a local graph is allowed"
        )


class HybridEngine:
    """kg's hybrid strategy as `kg bench` builds it; one question at a time (the
    strategy keeps the last call's trace and usage)."""

    def __init__(self, graph: ReadOnlyGraph, backend: str) -> None:
        self.graph = graph
        self.backend = backend
        self.thinking = llm.DEFAULT_THINKING
        self.strategy = retrieval.make_strategy(
            STRATEGY, graph, backend=backend, thinking=self.thinking
        )
        self._alerts_until: str | None = None

    @classmethod
    def connect(cls) -> "HybridEngine":
        settings = load_settings()
        check_local(settings.uri)
        return cls(ReadOnlyGraph.connect(settings), llm_backend())

    def ask(self, question: str) -> Answer:
        return retrieval.answer(question, self.strategy, self.backend, self.thinking)

    def alerts_until(self) -> str | None:
        if self._alerts_until is None:
            rows = self.graph.query("MATCH (a:Alert) RETURN max(a.timestamp) AS t")
            self._alerts_until = rows[0]["t"] if rows else None
        return self._alerts_until


_engine: Engine | None = None
_lock = threading.Lock()  # one question at a time, held by the worker thread


def set_engine(engine: Engine | None) -> None:
    global _engine
    _engine = engine


def _get_engine() -> Engine:
    if _engine is None:
        try:
            set_engine(HybridEngine.connect())
        except RuntimeError as e:  # missing NEO4J_PASSWORD, non-local Neo4j, backend
            raise ToolError(str(e)) from e
    assert _engine is not None
    return _engine


# ---------------------------------------------------------------------------
# Input and the Browser query
# ---------------------------------------------------------------------------


def clean_question(question: str) -> str:
    text = " ".join(_CONTROL.sub(" ", question or "").split())
    if not text:
        raise ToolError("question is empty")
    if len(text) > MAX_QUESTION_CHARS:
        raise ToolError(
            f"question is too long ({len(text)} characters, at most "
            f"{MAX_QUESTION_CHARS}); ask one shorter question"
        )
    return text


def browser_query(entity_ids: list[str]) -> str | None:
    """Cypher that shows entities in Neo4j Browser: their relationships with each
    other, and per host the alerts that reach each shown rule, technique (detected by
    the rule) or runbook (covering the rule) as a virtual ALERTS relationship
    (apoc.create.vRelationship, not stored). Only ids of a known label with a plain
    value get in, so the query is always read-only."""
    by_label: dict[str, list] = {}
    for eid in entity_ids:
        try:
            label, node_id = parse_entity_id(eid)
        except ValueError:
            continue
        if isinstance(node_id, str) and not _ID_VALUE_RE.match(node_id):
            continue
        values = by_label.setdefault(label, [])
        if node_id not in values and sum(map(len, by_label.values())) < MAX_BROWSER_IDS:
            values.append(node_id)
    by_label = {label: values for label, values in by_label.items() if values}
    if not by_label:
        return None
    match = "\n   OR ".join(
        f"(n:{label} AND n.id IN [{', '.join(json.dumps(v) for v in values)}])"
        for label, values in by_label.items()
    )
    return (
        f"MATCH (n)\nWHERE {match}\n"
        "WITH collect(n) AS shown\n"
        "UNWIND shown AS a\n"
        "UNWIND shown AS b\n"
        "OPTIONAL MATCH (a)-[r]->(b)\n"
        "OPTIONAL MATCH (a:Host)<-[:RAISED_ON]-(x:Alert)-[:TRIGGERED_BY]->(rule:Rule)\n"
        "  WHERE rule = b OR (rule)-[:DETECTS]->(b) OR (b:Runbook AND (b)-[:COVERS]->(rule))\n"
        "WITH a, b, collect(DISTINCT r) AS rels, count(DISTINCT x) AS alerts\n"
        "RETURN a, b, rels,\n"
        '       CASE WHEN alerts > 0 THEN apoc.create.vRelationship(a, "ALERTS", '
        "{alerts: alerts}, b) END AS alerted"
    )


def browser_url(query: str | None) -> str | None:
    """Neo4j Browser with the query in its editor (`cmd=edit&arg=`, Browser URL
    parameters); the user presses Run."""
    return f"{BROWSER_URL}?cmd=edit&arg={quote(query, safe='')}" if query else None


def to_output(result: Answer, alerts_until: str | None) -> GraphAnswer:
    t2c = result.retrieval.trace.get("text2cypher")
    cypher = (
        CypherQuery(
            status=t2c["status"],
            query=t2c.get("query"),
            rows=t2c.get("rows") or 0,
            reason=t2c.get("reason"),
        )
        if t2c
        else None
    )
    # what the question names (linked by id or name, not the vector guesses) and
    # what the answer cites
    named = [
        link["entity_id"]
        for link in result.retrieval.trace.get("links") or []
        if link.get("how") in ("id", "name")
    ]
    query = browser_query(list(dict.fromkeys([*result.cited_ids, *named])))
    usage = result.usage
    return GraphAnswer(
        question=result.question,
        strategy=result.strategy,
        backend=result.backend,
        model=result.model,
        answer=result.text.strip(),
        not_found=result.not_found,
        cited_ids=result.cited_ids,
        cited_outside_context=result.cited_outside_context,
        cypher=cypher,
        browser_query=query,
        browser_url=browser_url(query),
        alerts_until=alerts_until,
        tokens=TokenUsage(
            prompt=usage.prompt_tokens,
            output=usage.output_tokens,
            thinking=usage.thinking_tokens,
            total=usage.total_tokens,
        ),
        llm_calls=evaluation.llm_calls(result),
        cost_usd=round(usage.cost_usd(result.backend), 6),
        latency_s=Latency(**{k: round(v, 3) for k, v in result.latency.items()}),
    )


# ---------------------------------------------------------------------------
# Tool
# ---------------------------------------------------------------------------


def _answer(engine: Engine, question: str) -> tuple[Answer, str | None]:
    # The worker thread holds the lock, not the request: a request that is cancelled
    # or times out leaves its thread running, and the next question must wait for it.
    with _lock:
        return engine.ask(question), engine.alerts_until()


@mcp.tool(annotations=READ_ONLY)
async def ask_graph(question: str) -> GraphAnswer:
    """Answer a question about the Wazuh lab from its knowledge graph: hosts, teams,
    agents, alerts, Wazuh rules, MITRE ATT&CK techniques and tactics, runbooks. Best
    for joins across them (multi-hop), counts over the whole alert history and
    coverage gaps. GraphRAG `hybrid`: entity linking, schema-aware expansion and one
    guarded read-only Cypher query, then an LLM answer that cites entity ids. The
    answer is model output; the alerts are the graph's snapshot, not live Wazuh.
    Read-only.

    Args:
        question: one question in English, at most 500 characters
    """
    text = clean_question(question)
    engine = _get_engine()
    try:
        result, until = await asyncio.wait_for(
            asyncio.to_thread(_answer, engine, text), ASK_TIMEOUT_S
        )
    except TimeoutError as e:
        raise ToolError(
            f"the knowledge graph did not answer within {ASK_TIMEOUT_S:.0f} s (the "
            "LLM or a question before this one is slow); please try again"
        ) from e
    except llm.AnswerError as e:
        raise ToolError(str(e)) from e
    except EmbeddingError as e:
        raise ToolError(f"embedding model: {e}") from e
    except neo4j.exceptions.ServiceUnavailable as e:
        raise ToolError("Neo4j is not reachable (start it with kg/kg.sh up)") from e
    except neo4j.exceptions.Neo4jError as e:
        raise ToolError(f"Neo4j error {e.code}") from e
    except Exception as e:  # e.g. an HTTP timeout inside a backend: short, no traceback
        log.warning("ask_graph failed: %s", type(e).__name__)
        raise ToolError(f"the graph answer failed ({type(e).__name__})") from e
    out = to_output(result, until)
    log.info(
        "ask_graph %d chars -> %s, %d cited, cypher %s, %d tokens, $%.4f, %.1f s",
        len(text),
        "not found" if out.not_found else "answer",
        len(out.cited_ids),
        out.cypher.status if out.cypher else "-",
        out.tokens.total,
        out.cost_usd,
        out.latency_s.total_s,
    )
    return out


def main() -> None:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s"
    )
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("neo4j").setLevel(logging.WARNING)
    settings = load_settings()  # fail fast: NEO4J_PASSWORD, local Neo4j, backend
    check_local(settings.uri)
    backend = llm_backend()
    # build the strategy now (it reads the graph's names): the first question is not
    # slower than the others, and a Neo4j that is down stops the server here
    set_engine(HybridEngine(ReadOnlyGraph.connect(settings), backend))
    log.info(
        "kg-mcp (read-only) on http://%s:%d/mcp -> Neo4j %s (database %s), strategy %s, "
        "backend %s",
        MCP_HOST,
        MCP_PORT,
        settings.uri,
        settings.database,
        STRATEGY,
        backend,
    )
    mcp.run(
        transport="streamable-http",
        host=MCP_HOST,
        port=MCP_PORT,
        streamable_http_path="/mcp",
        # no MCP sessions: ask_graph keeps no state per client, and a restarted server
        # (e.g. `scripts/kg-mcp.sh up local`) must not leave the agent with a session
        # id the new process rejects ("Session not found")
        stateless_http=True,
    )


if __name__ == "__main__":
    main()
