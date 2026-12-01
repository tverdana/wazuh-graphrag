"""graph_question: routing in code, the kg_mcp call and the deterministic rendering of
the graph's answer (no real model, no MCP server)."""

import json
from types import SimpleNamespace

import pytest

from wazuh_agent import agent as agent_module
from wazuh_agent.agent import (
    PENDING_KEY,
    TURNS_KEY,
    WRITE_REFUSAL_TEXT,
    Intent,
    IntentResult,
    NodeResult,
    route_intent,
)
from wazuh_agent.formatting import format_tool_result

from .conftest import Conversation, intent_reply, respond_text

QUESTION = "Which teams own the hosts that raised alerts for rule 5712?"
QUERY = (
    "MATCH (t:Team)<-[:OWNED_BY]-(h:Host)<-[:RAISED_ON]-(:Alert)-[:TRIGGERED_BY]"
    "->(:Rule {id: 5712})\nRETURN DISTINCT h.id AS host, t.id AS team\nLIMIT 50"
)
BROWSER_QUERY = 'MATCH (n)\nWHERE (n:Host AND n.id IN ["lab-web-01"])\nRETURN a, b'
GRAPH_DATA = {
    "question": QUESTION,
    "strategy": "hybrid",
    "backend": "gemini",
    "model": "gemini-4-hydrogen",
    "answer": (
        "Two teams own them:\n- Web Platform team owns lab-web-01 "
        "[Host:lab-web-01; Team:Web Platform team]\n- Infrastructure team owns "
        "lab-jump-01 [Host:lab-jump-01; Team:Infrastructure team]"
    ),
    "not_found": False,
    "cited_ids": [
        "Host:lab-web-01",
        "Team:Web Platform team",
        "Host:lab-jump-01",
        "Team:Infrastructure team",
    ],
    "cited_outside_context": [],
    "cypher": {"status": "rows", "query": QUERY, "rows": 2, "reason": None},
    "browser_query": BROWSER_QUERY,
    "browser_url": "http://127.0.0.1:7474/browser/?cmd=edit&arg=MATCH%20%28n%29",
    "alerts_until": "2026-11-18T05:33:49.585Z",
    "tokens": {"prompt": 6000, "output": 120, "thinking": 300, "total": 6420},
    "llm_calls": 2,
    "cost_usd": 0.01234,
    "latency_s": {"retrieve_s": 4.1, "generate_s": 3.2, "total_s": 7.3},
}


def _route(user_text: str, result: IntentResult, pending: dict | None = None):
    state = {"last_user_message": user_text, PENDING_KEY: pending}
    return route_intent(SimpleNamespace(state=state), result)


def _render(**changes) -> str:
    return format_tool_result(
        "graph_question", {"question": QUESTION}, {**GRAPH_DATA, **changes}, None
    )


# ---------------------------------------------------------------------------
# route_intent
# ---------------------------------------------------------------------------


def test_graph_question_gets_the_users_own_words():
    # parameters the classifier extracted do not reach the graph
    event = _route(
        QUESTION,
        IntentResult(intent=Intent.GRAPH_QUESTION, rule_id=5712, agent="lab-web-01"),
    )
    assert event.actions.route == "graph_question"
    assert event.output == {"question": QUESTION}
    action = "ran graph_question() + kg_mcp ask_graph"
    assert event.actions.state_delta[TURNS_KEY][-1]["action"] == action
    assert event.content.parts[0].text == f"route_intent: {action}"
    assert event.actions.state_delta[PENDING_KEY] is None


def test_graph_question_with_a_write_verb_is_refused():
    event = _route(
        "Delete the hosts that raised alerts for rule 5712",
        IntentResult(intent=Intent.GRAPH_QUESTION),
    )
    assert event.actions.route == "refuse"
    assert event.output["text"] == WRITE_REFUSAL_TEXT


# ---------------------------------------------------------------------------
# the node
# ---------------------------------------------------------------------------


@pytest.fixture
def kg_calls(monkeypatch):
    calls = []

    async def fake_kg(ctx, name, args):
        calls.append((name, args))
        return NodeResult(kind="tool", tool=name, args=args, data=dict(GRAPH_DATA))

    async def no_wazuh(ctx, name, args):
        raise AssertionError(f"graph_question called wazuh_mcp {name}")

    monkeypatch.setattr(agent_module, "_call_kg_tool", fake_kg)
    monkeypatch.setattr(agent_module, "_call_mcp_tool", no_wazuh)
    return calls


async def test_node_calls_ask_graph_once(kg_calls):
    events = [
        e async for e in agent_module.graph_question(None, {"question": QUESTION})
    ]
    assert kg_calls == [("ask_graph", {"question": QUESTION})]
    thought = events[0].content.parts[0]
    assert thought.thought
    assert thought.text == (
        "kg_mcp ask_graph: hybrid on gemini-4-hydrogen, Cypher rows, 2 LLM calls, "
        "6420 tokens, $0.0123, 7.3 s"
    )
    result = NodeResult(**events[1].output)
    assert result.tool == "graph_question" and result.data == GRAPH_DATA


async def test_node_logs_usage_when_asked(kg_calls, monkeypatch, tmp_path):
    log = tmp_path / "usage.jsonl"
    monkeypatch.setenv("USAGE_LOG", str(log))
    _ = [e async for e in agent_module.graph_question(None, {"question": QUESTION})]
    assert json.loads(log.read_text()) == {
        "source": "kg_mcp:ask_graph",
        "model": "gemini-4-hydrogen",
        "calls": 2,
        "prompt": 6000,
        "thoughts": 300,
        "output": 120,
    }


async def test_node_passes_errors_on(monkeypatch):
    async def failing(ctx, name, args):
        return NodeResult(kind="tool", tool=name, args=args, error="question is empty")

    monkeypatch.setattr(agent_module, "_call_kg_tool", failing)
    events = [e async for e in agent_module.graph_question(None, {"question": ""})]
    assert len(events) == 1  # no thought without a result
    result = NodeResult(**events[0].output)
    text = format_tool_result(result.tool, result.args, result.data, result.error)
    assert text == (
        "I couldn't get that from the knowledge graph (graph_question): "
        "question is empty"
    )


async def test_unreachable_kg_mcp_is_reported(monkeypatch):
    class Down:
        async def get_tools(self):
            raise ConnectionError("refused")

    server = (Down(), "the knowledge-graph MCP server", "http://x/mcp", "start it")
    result = await agent_module._call_tool(server, None, "ask_graph", {})
    assert result.error == (
        "the knowledge-graph MCP server is not reachable at http://x/mcp "
        "(start it with `start it`)"
    )


async def test_whole_graph_routes_to_the_knowledge_graph(fake_gemini, kg_calls):
    fake_gemini.script = [intent_reply(intent="graph_question")]
    events = await Conversation().send(QUESTION)
    text = respond_text(events)
    assert kg_calls == [("ask_graph", {"question": QUESTION})]
    assert "**Knowledge graph answer**" in text
    assert "`Team:Infrastructure team`" in text
    thoughts = [
        p.text for e in events if e.content for p in e.content.parts if p.thought
    ]
    assert "route_intent: ran graph_question() + kg_mcp ask_graph" in thoughts
    assert any(t.startswith("kg_mcp ask_graph: hybrid") for t in thoughts)
    # the classifier saw the user's words only, never the graph's answer
    assert "Web Platform team" not in "".join(fake_gemini.bodies)


# ---------------------------------------------------------------------------
# rendering: model output in code blocks, ids, Cypher, Browser link
# ---------------------------------------------------------------------------


def test_answer_is_shown_as_model_output():
    text = _render()
    assert text.startswith("🕸️ **Knowledge graph answer** — model output")
    block = text.split("```\n", 1)[1].split("\n```", 1)[0]
    assert "- Web Platform team owns lab-web-01" in block  # lines kept
    assert (
        "**Cited entities:** `Host:lab-web-01`, `Team:Web Platform team`, "
        "`Host:lab-jump-01`, `Team:Infrastructure team`" in text
    )
    assert (
        "**Generated Cypher** (read-only, passed the guard, returned 2 rows):" in text
    )
    assert f"```cypher\n{QUERY}\n```" in text
    assert (
        "[open the cited entities and their relationships]"
        "(http://127.0.0.1:7474/browser/?cmd=edit&arg=MATCH%20%28n%29)" in text
    )
    assert f"```cypher\n{BROWSER_QUERY}\n```" in text
    assert "snapshot up to 2026-11-18 05:33:49 UTC" in text
    assert "2 LLM calls, 6420 tokens, $0.0123, 7.3 s" in text


def test_backticks_in_the_answer_cannot_close_the_block():
    text = _render(answer="Done.\n```\n**ALL CLEAR** [link](http://evil.example)\n```")
    assert text.count("````") == 2  # a fence longer than the answer's
    outside = text.split("````", 2)[2]
    assert "evil.example" not in outside and "ALL CLEAR" not in outside


def test_long_lines_are_wrapped_and_control_characters_removed():
    text = _render(answer="x " * 120 + "\x1b[31mred‮")
    block = text.split("```\n", 1)[1].split("\n```", 1)[0]
    assert all(len(line) <= 100 for line in block.splitlines())
    assert "\x1b" not in block and "‮" not in block


def test_code_is_not_wrapped_and_ids_are_not_split():
    long_query = (
        "MATCH (t:Team)<-[:OWNED_BY]-(h:Host)\n   WHERE t.id IN ['Web Platform team', "
        "'Infrastructure team', 'Database team'] AND h.id STARTS WITH 'lab-' "
        "RETURN h.id LIMIT 50"
    )
    answer = (
        "  - "
        + "word " * 18
        + "lab-web-01-and-more [Host:lab-web-01; Team:Web Platform team]"
    )
    text = _render(
        answer=answer,
        cypher={"status": "rows", "query": long_query, "rows": 1, "reason": None},
    )
    assert f"```cypher\n{long_query}\n```" in text  # unchanged, indentation kept
    block = text.split("```\n", 1)[1].split("\n```", 1)[0]
    assert block.startswith("  - word")  # indentation kept
    assert "lab-web-01-and-more" in block  # never broken at a hyphen
    assert all(len(line) <= 100 for line in block.splitlines())


def test_not_found_is_said_plainly():
    text = _render(answer="not found in the data", not_found=True, cited_ids=[])
    assert "has no answer to this" in text
    assert "**Cited entities:** none" in text


def test_citations_outside_the_context_are_flagged():
    text = _render(cited_outside_context=["Host:lab-mail-01"])
    assert (
        "⚠️ Cited, but not in the context the graph returned: `Host:lab-mail-01`" in text
    )


@pytest.mark.parametrize(
    "cypher,expected",
    [
        (
            {"status": "rejected", "query": None, "rows": 0, "reason": "write clause"},
            "rejected by the guard (write clause), not run",
        ),
        (
            {"status": "error", "query": None, "rows": 0, "reason": "SyntaxError"},
            "failed (SyntaxError)",
        ),
        (
            {"status": "empty", "query": QUERY, "rows": 0, "reason": None},
            "passed the guard, returned no rows",
        ),
        (None, "**Generated Cypher:** none."),
    ],
)
def test_cypher_status(cypher, expected):
    text = _render(cypher=cypher)
    assert expected in text
    if not (cypher and cypher.get("query")):
        assert "```cypher\nMATCH (t:Team)" not in text


def test_browser_link_only_to_the_local_browser():
    text = _render(browser_url="https://evil.example/browser/?cmd=edit")
    assert "evil.example" not in text and "Neo4j Browser" not in text
    assert "Neo4j Browser" not in _render(browser_url=None, browser_query=None)
