"""Live: kg-mcp over Streamable HTTP against the main graph (kg/.env), read-only.

    kg/kg.sh up                                   # Neo4j with the loaded graph
    uv run pytest tests/integration -m live       # local model (free, Ollama wg-qwen9b)
    KG_MCP_LIVE_BACKEND=gemini uv run pytest tests/integration -m live   # ~$0.02

Starts the server on a spare port, asks one question that is in neither eval split,
then runs the returned Browser query through ReadOnlyGraph and checks that a write
through the server's own graph connection is refused. Nothing is written.
"""

import os
import socket
import subprocess
import sys
import time

import httpx
import neo4j
import pytest
from kg.client import ReadOnlyGraph
from kg.embeddings import ollama_base
from kg.retrieval import llm
from kg.settings import load_settings
from mcp.client import Client

from kg_mcp.server import HybridEngine, browser_query

PORT = 18040
BACKEND = os.environ.get("KG_MCP_LIVE_BACKEND", "local")
QUESTION = "Which teams own the hosts that raised alerts for rule 5712?"
GOLD = (
    "MATCH (h:Host)<-[:RAISED_ON]-(:Alert)-[:TRIGGERED_BY]->(:Rule {id: 5712}) "
    "MATCH (h)-[:OWNED_BY]->(t:Team) RETURN DISTINCT t.id AS team"
)


def _graph_up() -> bool:
    try:
        with ReadOnlyGraph.connect() as graph:
            graph.query("RETURN 1")
        return True
    except (RuntimeError, neo4j.exceptions.Neo4jError, neo4j.exceptions.DriverError):
        return False


def _ollama_up() -> bool:
    try:
        return httpx.get(f"{ollama_base()}/api/tags", timeout=2).status_code == 200
    except httpx.HTTPError:
        return False


def _gemini_key() -> bool:
    try:
        return bool(llm.gemini_api_key())
    except llm.AnswerError:
        return False


pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(not _graph_up(), reason="Neo4j not running (kg/kg.sh up)"),
    pytest.mark.skipif(not _ollama_up(), reason="Ollama not running"),
    pytest.mark.skipif(
        BACKEND == "gemini" and not _gemini_key(), reason="no GEMINI_API_KEY"
    ),
]


def _listening(port: int) -> bool:
    try:
        socket.create_connection(("127.0.0.1", port), timeout=1).close()
        return True
    except OSError:
        return False


@pytest.fixture(scope="module")
def server_url():
    assert not _listening(PORT), f"port {PORT} is taken"
    env = {**os.environ, "KG_MCP_PORT": str(PORT), "LLM_BACKEND": BACKEND}
    env.pop("KG_ENV_FILE", None)  # the main graph
    proc = subprocess.Popen(
        [sys.executable, "-m", "kg_mcp.server"],
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    try:
        for _ in range(60):
            if _listening(PORT) or proc.poll() is not None:
                break
            time.sleep(0.5)
        assert proc.poll() is None, proc.stderr.read().decode()[-2000:]
        yield f"http://127.0.0.1:{PORT}/mcp"
    finally:
        proc.terminate()
        proc.wait(timeout=10)


async def test_ask_graph_over_http(server_url):
    async with Client(server_url) as client:
        tools = (await client.list_tools()).tools
        result = await client.call_tool("ask_graph", {"question": QUESTION})
    assert [t.name for t in tools] == ["ask_graph"]
    assert not result.is_error, result.content
    out = result.structured_content
    assert out["strategy"] == "hybrid" and out["backend"] == BACKEND
    assert out["answer"] and not out["not_found"]
    assert out["llm_calls"] == 2
    assert out["tokens"]["total"] > 0
    assert (out["cost_usd"] > 0) == (BACKEND == "gemini")
    assert out["alerts_until"].startswith("2026-")
    assert out["cypher"]["status"] in ("rows", "empty", "rejected", "error")
    if out["cypher"]["status"] in ("rows", "empty"):
        assert "LIMIT" in out["cypher"]["query"]

    with ReadOnlyGraph.connect() as graph:
        gold = {r["team"] for r in graph.query(GOLD)}
        assert gold == {"Infrastructure team", "Web Platform team"}
        # the model may cite a team inside or outside the brackets
        assert all(team in out["answer"] for team in gold), out["answer"]

        # the Browser query plans as read-only and shows every cited entity
        query = out["browser_query"]
        assert graph.explain(query).query_type == "r"
        keys, rows = graph.records(query, timeout=10, limit=1000)
        assert keys == ["a", "b", "rels", "alerted"]
        labels = {f"{next(iter(row[0].labels))}:{row[0]['id']}" for row in rows}
        assert set(out["cited_ids"]) <= labels


def test_browser_query_shows_alert_counts():
    query = browser_query(
        [
            "Host:lab-web-01",
            "Rule:5712",
            "Team:Web Platform team",
            "Runbook:runbooks/ssh-bruteforce",
        ]
    )
    with ReadOnlyGraph.connect() as graph:
        count = graph.query(
            "MATCH (:Host {id: 'lab-web-01'})<-[:RAISED_ON]-(x:Alert)"
            "-[:TRIGGERED_BY]->(:Rule {id: 5712}) RETURN count(x) AS n"
        )[0]["n"]
        covered = graph.query(
            "MATCH (:Host {id: 'lab-web-01'})<-[:RAISED_ON]-(x:Alert)-[:TRIGGERED_BY]"
            "->(:Rule)<-[:COVERS]-(:Runbook {id: 'runbooks/ssh-bruteforce'}) "
            "RETURN count(DISTINCT x) AS n"
        )[0]["n"]
        _, rows = graph.records(query, timeout=10, limit=100)
    links = {
        (row[0]["id"], row[1]["id"]): (
            [r.type for r in row[2]],
            row[3] and (row[3].type, dict(row[3])),
        )
        for row in rows
        if row[2] or row[3]
    }
    assert 0 < count < covered
    assert links == {
        ("lab-web-01", 5712): ([], ("ALERTS", {"alerts": count})),
        ("lab-web-01", "Web Platform team"): (["OWNED_BY"], None),
        ("lab-web-01", "runbooks/ssh-bruteforce"): (
            [],
            ("ALERTS", {"alerts": covered}),
        ),
        ("runbooks/ssh-bruteforce", 5712): (["COVERS"], None),
    }


def test_the_servers_graph_refuses_writes():
    settings = load_settings()
    engine = HybridEngine(ReadOnlyGraph.connect(settings), "local")
    try:
        # create and delete in one transaction: no net change even if it ran
        with pytest.raises(neo4j.exceptions.ClientError) as e:
            engine.graph.query("CREATE (n:KgMcpLiveTest) DELETE n")
        assert e.value.code == "Neo.ClientError.Statement.AccessMode"
    finally:
        engine.graph.close()
