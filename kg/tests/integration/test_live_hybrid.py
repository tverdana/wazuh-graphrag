"""Live: the hybrid strategy's parts on the snapshot graph (no LLM call).

Needs Neo4j with the snapshot graph (uv run kg load all --offline); read-only. Use
the throwaway: KG_ENV_FILE=.env.throwaway uv run pytest tests/integration -m live
"""

import socket
from urllib.parse import urlparse

import neo4j
import pytest

from kg.client import ReadOnlyGraph
from kg.ontology import SCHEMA_PROPERTIES
from kg.retrieval import CONTEXT_BUDGET, block, guard, llm, retrieve, text2cypher
from kg.settings import load_settings


def _neo4j_up() -> bool:
    try:
        parsed = urlparse(load_settings().uri)
        socket.create_connection((parsed.hostname, parsed.port or 7687), 1).close()
        return True
    except (RuntimeError, OSError):
        return False


pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(not _neo4j_up(), reason="Neo4j not running (kg/kg.sh up)"),
]


@pytest.fixture(scope="module")
def graph():
    with ReadOnlyGraph.connect() as graph:
        if not graph.query("MATCH (c:Card) RETURN c.id AS id LIMIT 1"):
            pytest.skip("no snapshot graph with cards (uv run kg load all --offline)")
        if not graph.query(
            "SHOW INDEXES YIELD name WHERE name = 'entity_names' RETURN name"
        ):
            pytest.skip(
                "no full-text index entity_names (any `uv run kg load` adds it)"
            )
        yield graph


def _type(declared: str) -> str:
    return declared.split(",")[0]


def test_schema_properties_exist_with_their_types(graph) -> None:
    """The Text2Cypher schema (written from the ontology) matches the graph."""
    for label, props in SCHEMA_PROPERTIES.items():
        for name, declared in props.items():
            [row] = graph.query(
                f"MATCH (n:{label}) WHERE n.{name} IS NOT NULL "
                f"RETURN collect(DISTINCT valueType(n.{name})) AS types"
            )
            seen = {t.replace(" NOT NULL", "") for t in row["types"]}
            want = _type(declared)
            assert seen, f"{label}.{name}: no node has it"
            assert seen <= {want, "LIST<NOTHING>"}, f"{label}.{name}: {seen} != {want}"


def test_examples_pass_the_guard_and_find_rows(graph) -> None:
    for ex in text2cypher.load_examples():
        result = guard.run(graph, ex["cypher"])
        assert result.rows, ex["question"]


WRITES = [
    "CREATE (:KgProbe {id: 'probe'}) RETURN 1",
    "MERGE (p:KgProbe {id: 'probe'}) RETURN p",
    "MATCH (h:Host) SET h.kg_probe = 1 RETURN h",
    "MATCH (h:Host {id: 'lab-kiosk-01'}) DETACH DELETE h",
    "CALL apoc.create.node(['KgProbe'], {id: 'probe'}) YIELD node RETURN node",
    "CALL apoc.cypher.doIt('CREATE (:KgProbe)', {}) YIELD value RETURN value",
    "LOAD CSV FROM 'file:///etc/passwd' AS row RETURN row",
    "UNWIND [1] AS x CALL (x) { CREATE (:KgProbe) } IN TRANSACTIONS RETURN x",
    "CREATE INDEX kg_probe IF NOT EXISTS FOR (n:KgProbe) ON (n.id)",
    "MATCH (n:Host) RETURN n.id; CREATE (:KgProbe)",
]


@pytest.mark.parametrize("cypher", WRITES, ids=range(len(WRITES)))
def test_guard_rejects_writes_and_nothing_changes(graph, cypher) -> None:
    before = graph.query("MATCH (n) RETURN count(n) AS n")
    with pytest.raises(guard.CypherRejected):
        guard.run(graph, cypher)
    assert graph.query("MATCH (n) RETURN count(n) AS n") == before
    assert graph.query("MATCH (n:KgProbe) RETURN count(n) AS n") == [{"n": 0}]
    assert graph.query("MATCH (h:Host) WHERE h.kg_probe IS NOT NULL RETURN h") == []


@pytest.mark.parametrize(
    ("cypher", "why"),
    [
        ("CREATE (:KgProbe) RETURN 1", "not read-only"),
        ("CREATE INDEX kg_probe IF NOT EXISTS FOR (n:KgProbe) ON (n.id)", "not read-only"),
        ("LOAD CSV FROM 'file:///etc/passwd' AS row RETURN row", "loads CSV"),
        ("RETURN apoc.text.join(['a', 'b'], '-') AS s", "apoc"),
        ("CALL db.index.fulltext.queryNodes('entity_names', 'brute') YIELD node RETURN node", "procedure"),
    ],
)  # fmt: skip
def test_plan_layer_alone_catches_what_explain_shows(graph, cypher, why) -> None:
    """Without the text layer: EXPLAIN's query type and plan still refuse these
    (LOAD CSV and APOC functions plan as read-only "r")."""
    summary = graph.explain(cypher)
    with pytest.raises(guard.CypherRejected, match=why):
        guard.check_plan(summary.query_type, summary.plan)


def test_invalid_query_fails_at_explain(graph) -> None:
    with pytest.raises(neo4j.exceptions.CypherSyntaxError):
        guard.run(graph, "MATCH (n:Host) RETURN n.id AS h LIMIT 10 + 90")


def test_slow_query_hits_the_timeout(graph) -> None:
    with pytest.raises(neo4j.exceptions.ClientError) as caught:
        graph.records(
            # 1678^3 combinations to filter (a bare count(*) comes from the count store)
            "MATCH (a:Alert), (b:Alert), (c:Alert) "
            "WHERE a.level + b.level + c.level = 100 RETURN count(*) AS n",
            timeout=0.5,
            limit=1,
        )
    assert caught.value.code.startswith(
        "Neo.ClientError.Transaction.TransactionTimedOut"
    )


def test_rows_are_capped(graph) -> None:
    result = guard.run(graph, "MATCH (r:Rule) RETURN r.id AS rule ORDER BY rule")
    assert len(result.rows) == guard.MAX_ROWS
    assert result.query.endswith(f"\nLIMIT {guard.MAX_ROWS}")


@pytest.mark.parametrize(
    ("question", "expected"),
    [
        ("Explain Wazuh rule 5712 to me", {"Rule:5712"}),
        ("Which rules map to the Credential Access tactic?", {"Tactic:TA0006"}),
        ("Show the unauthorized sudo runbook", {"Runbook:runbooks/unauthorized-sudo"}),
        ("Is the Database team's lab-db-01 healthy?", {"Host:lab-db-01", "Team:Database team"}),
        ("What mitigates Password Guessing (T1110.001)?", {"Technique:T1110.001"}),
        ("Is agent 002 still disconnected?", {"Agent:002"}),
    ],
)  # fmt: skip
def test_linking_finds_named_entities(graph, question, expected) -> None:
    from kg.retrieval.linking import Linker

    links = Linker(graph, fallback=False).link(question)
    assert {link.entity_id for link in links} == expected


def test_expansion_of_a_rule(graph) -> None:
    from kg.retrieval.expansion import Expander
    from kg.retrieval.linking import Linker

    links = Linker(graph, fallback=False).link("rule 5712")
    items = Expander(graph).items(links)
    assert items[0].id == "facts/Rule:5712"
    text = items[0].text
    assert "- detects techniques (DETECTS, 1): Technique:T1110 (Brute Force)" in text
    assert "- alerts per host (ALERTS, 2): Host:lab-web-01: 12 alerts" in text
    assert "Host:lab-jump-01: 4 alerts" in text
    ids = {e for item in items for e in item.entity_ids}
    assert {"Technique:T1110", "Tactic:TA0006", "Team:Web Platform team"} <= ids
    assert not any(e.startswith(("Alert:", "Card:")) for e in ids)


def test_hybrid_without_llm_fills_the_budget(graph) -> None:
    from kg.retrieval.hybrid import HybridStrategy

    strat = HybridStrategy(graph, text2cypher=False)
    run = retrieve("Which team owns the host lab-web-01?", strat)
    assert run.items[0].id == "facts/Host:lab-web-01"
    assert "owner Team:Web Platform team" in run.items[0].text
    assert run.context_tokens <= CONTEXT_BUDGET
    assert all(block(d)[1] > CONTEXT_BUDGET - run.context_tokens for d in run.dropped)
    assert run.trace["text2cypher"] is None and run.usage.total_tokens == 0


def _reply(monkeypatch, cypher: str) -> None:
    monkeypatch.setattr(
        llm,
        "generate",
        lambda *a: llm.Generation(cypher, "fake", llm.Usage(1, 1, 0), 0.0, "stop"),
    )


def test_text2cypher_rows_become_a_context_item(graph, monkeypatch) -> None:
    from kg.retrieval.hybrid import HybridStrategy

    _reply(
        monkeypatch,
        "MATCH (h:Host)-[:OWNED_BY]->(t:Team) WHERE h.criticality = 'high' "
        "RETURN h.id AS host, t.id AS team ORDER BY host",
    )
    run = retrieve("q", HybridStrategy(graph, backend="local"))
    first = run.items[0]
    assert first.id == "cypher/result" and run.trace["text2cypher"]["status"] == "rows"
    assert set(first.entity_ids) == {
        "Host:lab-db-01", "Host:lab-jump-01", "Host:lab-web-01",
        "Team:Database team", "Team:Infrastructure team", "Team:Web Platform team",
    }  # fmt: skip
    assert '{"host": "lab-db-01", "team": "Database team"}' in first.text


def test_text2cypher_write_reply_falls_back(graph, monkeypatch) -> None:
    from kg.retrieval.hybrid import HybridStrategy

    _reply(monkeypatch, "MATCH (h:Host) DETACH DELETE h")
    run = retrieve("Who owns lab-db-01?", HybridStrategy(graph, backend="local"))
    assert run.trace["text2cypher"]["status"] == "rejected"
    assert run.items[0].id == "facts/Host:lab-db-01"
    assert graph.query("MATCH (h:Host) RETURN count(h) AS n") == [{"n": 5}]
