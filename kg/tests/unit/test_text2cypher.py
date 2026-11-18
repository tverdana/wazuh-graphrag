"""Text2Cypher (fake LLM, fake graph): schema, examples, rows, fallback statuses."""

import json

import neo4j
import pytest
from neo4j.graph import Graph, Node

from kg.ontology import RELATIONSHIPS, SCHEMA_PROPERTIES
from kg.retrieval import guard, llm, text2cypher
from kg.retrieval.linking import Link


def test_schema_comes_from_the_ontology() -> None:
    text = text2cypher.schema_text()
    for start, rtype, end in RELATIONSHIPS:
        if start != "Card":
            assert f"(:{start})-[:{rtype}" in text and f"]->(:{end})" in text
    for label, props in SCHEMA_PROPERTIES.items():
        line = next(x for x in text.splitlines() if x.startswith(f"(:{label} {{"))
        assert all(f"{name}: " in line for name in props)
    assert "Card" not in text and "DESCRIBES" not in text and "embedding" not in text
    assert "id: STRING ('T1110', sub-technique 'T1110.001')" in text
    assert "[:DETECTS {mapped_from: STRING (" in text


def test_examples_are_guarded_reads_not_taken_from_eval() -> None:
    examples = text2cypher.load_examples()  # raises on a leak
    assert len(examples) >= 8
    assert not text2cypher.leaks(examples, text2cypher.eval_questions())
    for ex in examples:
        assert guard.check_text(ex["cypher"]) == ex["cypher"]  # read-only, LIMIT 50


EVAL = [
    {
        "id": "sh-1",
        "question": "Which team owns the host lab-db-01?",
        "gold_cypher": "MATCH (h:Host {id: 'lab-db-01'})-[:OWNED_BY]->(t:Team) RETURN t.id AS answer",
    }
]


@pytest.mark.parametrize(
    "example",
    [
        {
            "question": "Which team owns the host lab-db-01?",
            "cypher": "MATCH (n) RETURN n",
        },
        {
            "question": "Which team owns host lab-web-01?",
            "cypher": "MATCH (n) RETURN n",
        },
        {
            "question": "Who is responsible for it?",
            "cypher": "match (h:Host {id: 'lab-db-01'})-[:OWNED_BY]->(t:Team)\n  RETURN t.id AS answer",
        },
    ],
    ids=["copy", "near-copy", "same-gold-cypher"],
)
def test_leaks_are_found(example, tmp_path) -> None:
    assert text2cypher.leaks([example], EVAL)
    path = tmp_path / "examples.jsonl"
    path.write_text(json.dumps(example) + "\n")
    with pytest.raises(text2cypher.ExamplesError, match="taken from eval"):
        text2cypher.load_examples(path, EVAL)


def test_unrelated_example_is_not_a_leak() -> None:
    example = {
        "question": "Which agents are disconnected?",
        "cypher": "MATCH (a:Agent) RETURN a.id",
    }
    assert text2cypher.leaks([example], EVAL) == []


def test_prompt_has_schema_examples_question_and_named_entities() -> None:
    t2c = text2cypher.Text2Cypher(
        graph=None, examples=[{"question": "Q1?", "cypher": "MATCH (x) RETURN x"}]
    )  # type: ignore[arg-type]
    links = [
        Link("Rule:5712", "Rule", 5712, "sshd: brute force", "id", 1.0, "5712"),
        Link(
            "Tactic:TA0006", "Tactic", "TA0006", "Credential Access", "name", 0.9, "x"
        ),
        Link("Host:lab-db-01", "Host", "lab-db-01", "lab-db-01", "vector", 0.8, "card"),
    ]
    text = t2c.prompt(" Which rules? ", links)
    assert (
        "(:Rule {id: 5712}); (:Tactic {id: 'TA0006'}) named 'Credential Access'" in text
    )
    assert (
        "lab-db-01" not in text.split("Entities named")[1]
    )  # vector guesses are not named
    assert "Question: Q1?\nCypher query: MATCH (x) RETURN x" in text
    assert text.endswith("Question: Which rules?\nCypher query:")
    assert "(:Host {id: STRING (hostname 'lab-db-01')" in text  # the schema
    assert "No CALL, no APOC, no writes." in text
    assert "COUNT {...}" in text  # template braces escaped
    no_links = t2c.prompt("x", [])
    assert "Entities named in the question: none found" in no_links


def test_extract_query() -> None:
    assert (
        text2cypher.extract_query("```cypher\nMATCH (n) RETURN n\n```")
        == "MATCH (n) RETURN n"
    )
    assert text2cypher.extract_query("  MATCH (n) RETURN n  ") == "MATCH (n) RETURN n"
    assert text2cypher.extract_query("") == ""


def test_plain_values() -> None:
    node = Node(
        Graph(),
        "e1",
        1,
        {"Host"},
        {"id": "lab-db-01", "embedding": [0.1], "content_hash": "x"},
    )
    assert text2cypher.plain(node) == {"labels": ["Host"], "id": "lab-db-01"}
    assert (
        text2cypher.plain("x" * 500).endswith("…")
        and len(text2cypher.plain("x" * 500)) == 200
    )
    assert text2cypher.plain(list(range(25)))[-1] == "… 5 more"
    assert text2cypher.plain({"embedding": [1.0], "n": 2}) == {"n": 2}


@pytest.mark.parametrize(
    ("key", "label"),
    [("host", "Host"), ("hosts", "Host"), ("rule_id", "Rule"), ("parent_rules", "Rule"),
     ("owner", "Team"), ("tactic_name", "Tactic"), ("alerts", None), ("n", None)],
)  # fmt: skip
def test_column_label(key, label) -> None:
    assert text2cypher.column_label(key) == label


class FakeGraph:
    """Knows which ids exist; explain() and records() as the guard calls them."""

    def __init__(
        self, existing: set[str], query_type="r", rows=None, explain_error=None
    ):
        self.existing, self.query_type, self.explain_error = (
            existing,
            query_type,
            explain_error,
        )
        self.rows = [["lab-db-01", 3]] if rows is None else rows
        self.calls: list[str] = []

    def query(self, cypher, params=None):
        label = cypher.split("MATCH (n:")[1].split(")")[0]
        return [{"id": i} for i in params["ids"] if f"{label}:{i}" in self.existing]

    def explain(self, cypher, timeout=None):
        self.calls.append("explain")
        if self.explain_error:
            raise self.explain_error
        plan = {"operatorType": "ProduceResults@neo4j", "args": {}, "children": []}
        return type("S", (), {"query_type": self.query_type, "plan": plan})()

    def records(self, cypher, *, timeout, limit):
        self.calls.append("records")
        return ["host", "alerts"], self.rows


def test_row_entity_ids_are_checked_in_the_graph() -> None:
    graph = FakeGraph({"Host:lab-db-01", "Rule:5712", "Team:Database team"})
    node = Node(Graph(), "e1", 1, {"Team"}, {"id": "Database team"})
    ids = text2cypher.row_entity_ids(
        graph,
        ["host", "rules", "owner", "alerts", "cited"],
        [["lab-db-01", [5712, "5712", 99999], node, 3, "Host:lab-db-01"],
         ["lab-gone-01", [], None, 0, "Rule:1"]],
    )  # fmt: skip
    assert ids == ["Host:lab-db-01", "Rule:5712", "Team:Database team"]


def test_rows_item_stays_within_its_budget() -> None:
    rows = [[f"host-{i:03}", "x" * 150] for i in range(guard.MAX_ROWS)]
    item = text2cypher.rows_item(
        "MATCH ... RETURN ...", ["host", "role"], rows, ["Host:a"]
    )
    assert (
        item.id == "cypher/result" and item.type == "query result" and item.score == 1.0
    )
    assert text2cypher.estimate_tokens(item.text) <= text2cypher.ROWS_BUDGET
    assert "the row limit 50 was reached" in item.text and "shown" in item.text
    assert item.text.splitlines()[1] == "MATCH ... RETURN ..."


def fake_llm(monkeypatch, reply=None, error=None):
    calls = []

    def generate(system, user, backend, thinking):
        calls.append((system, backend, thinking))
        if error:
            raise error
        return llm.Generation(reply, "fake", llm.Usage(2000, 40, 100), 0.5, "stop")

    monkeypatch.setattr(llm, "generate", generate)
    return calls


def run(graph, monkeypatch, **kw):
    calls = fake_llm(monkeypatch, **kw)
    t2c = text2cypher.Text2Cypher(graph, "local", "low", examples=[])
    return t2c.run("Which hosts?", []), calls


def test_rows(monkeypatch) -> None:
    graph = FakeGraph({"Host:lab-db-01"})
    result, calls = run(
        graph, monkeypatch, reply="```cypher\nMATCH (h:Host) RETURN h.id AS host\n```"
    )
    assert calls == [(text2cypher.SYSTEM, "local", "low")]
    assert result.status == "rows" and result.rows == 1
    assert result.query == "MATCH (h:Host) RETURN h.id AS host\nLIMIT 50"
    assert result.item.entity_ids == ["Host:lab-db-01"]
    assert result.usage.total_tokens == 2140
    assert result.log()["cypher"] == "MATCH (h:Host) RETURN h.id AS host"


@pytest.mark.parametrize(
    ("graph", "reply", "status", "calls"),
    [
        (FakeGraph(set()), "MATCH (n) DETACH DELETE n", "rejected", []),
        (FakeGraph(set(), query_type="rw"), "MATCH (n) RETURN n", "rejected", ["explain"]),
        (FakeGraph(set(), explain_error=neo4j.exceptions.CypherSyntaxError("bad")), "MATCH (n RETURN n", "error", ["explain"]),
        (FakeGraph(set(), rows=[]), "MATCH (n:Host) RETURN n.id AS host", "empty", ["explain", "records"]),
    ],
    ids=["write", "plan", "syntax", "no-rows"],
)  # fmt: skip
def test_fallback_statuses(monkeypatch, graph, reply, status, calls) -> None:
    result, _ = run(graph, monkeypatch, reply=reply)
    assert result.status == status and result.item is None
    assert graph.calls == calls
    assert result.cypher == reply


def test_llm_error_and_dry_run(monkeypatch) -> None:
    graph = FakeGraph(set())
    result, _ = run(
        graph, monkeypatch, error=llm.AnswerError("GEMINI_API_KEY is not set")
    )
    assert (
        result.status == "error"
        and "GEMINI_API_KEY" in result.reason
        and result.item is None
    )
    calls = fake_llm(monkeypatch, reply="never")
    t2c = text2cypher.Text2Cypher(graph, examples=[])
    dry = t2c.run("Which hosts?", [], dry_run=True)
    assert dry.status == "dry-run" and dry.usage.prompt_tokens > 500 and calls == []
