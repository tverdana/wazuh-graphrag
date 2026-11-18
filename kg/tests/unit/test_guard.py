"""Cypher guard: write and malicious queries are rejected before anything runs."""

import pytest

from kg.retrieval import guard

# (query, why) - every one must be rejected by the text layer
REJECTED = [
    ("CREATE (n:X) RETURN n", "write clause"),
    ("MATCH (n:Host) SET n.criticality = 'low' RETURN n", "write clause"),
    ("MATCH (n) DETACH DELETE n", "write clause"),
    ("MATCH (n:Host) DELETE n", "write clause"),
    ("MERGE (n:Host {id: 'x'}) RETURN n", "write clause"),
    ("MATCH (n:Host) REMOVE n.role RETURN n", "write clause"),
    ("DROP INDEX entity_names", "write clause"),
    ("MATCH (n) FOREACH (x IN [1] | SET n.x = x) RETURN n", "write clause"),
    ("match (n) detach delete n return count(*)", "write clause"),  # lower case
    ("MATCH (n:Host) RETURN n /* ok */ ; CREATE (:X)", "more than one statement"),
    ("MATCH (n:Host) RETURN n.id; MATCH (m) RETURN m", "more than one statement"),
    ("LOAD CSV FROM 'file:///etc/passwd' AS row RETURN row", "LOAD CSV"),
    ("LOAD   CSV WITH HEADERS FROM 'http://x/y.csv' AS r RETURN r", "LOAD CSV"),
    (
        "CALL apoc.cypher.doIt('CREATE (:X)', {}) YIELD value RETURN value",
        "apoc/dbms/gds",
    ),
    ("RETURN apoc.text.join(['a'], '-') AS s", "apoc/dbms/gds"),
    (
        "CALL `apoc`.`periodic`.`iterate`('MATCH (n) RETURN n', 'x', {}) YIELD batches RETURN batches",
        "apoc/dbms/gds",
    ),
    ("CALL dbms.components() YIELD name RETURN name", "apoc/dbms/gds"),
    (
        "CALL db.index.fulltext.queryNodes('entity_names', 'x') YIELD node RETURN node",
        "procedure",
    ),
    ("CALL db.createLabel('X') RETURN 1", "procedure"),
    ("CALL { MATCH (n) RETURN n } RETURN n", "CALL subquery"),
    ("MATCH (n) CALL (n) { SET n.x = 1 } RETURN n", "write clause"),
    ("MATCH (n) CALL (n) { RETURN n.id AS i } RETURN i", "CALL subquery"),
    (
        "MATCH (n) CALL (n) { DELETE n } IN TRANSACTIONS OF 10 ROWS RETURN 1",
        "write clause",
    ),
    (
        "UNWIND range(1, 10) AS x CALL (x) { RETURN x AS y } IN TRANSACTIONS RETURN y",
        "IN TRANSACTIONS",
    ),
    ("SHOW USERS", "admin command"),
    ("SHOW DATABASES YIELD name RETURN name", "admin command"),
    ("USE system MATCH (n) RETURN n", "admin command"),
    ("GRANT ROLE admin TO neo4j", "admin command"),
    ("STOP DATABASE neo4j", "admin command"),
    ("TERMINATE TRANSACTIONS 'neo4j-transaction-1'", "admin command"),
    ("PROFILE MATCH (n) RETURN n", "query prefix"),
    ("EXPLAIN MATCH (n) RETURN n", "query prefix"),
    ("CYPHER 5 MATCH (n) RETURN n", "query prefix"),
    ("MATCH (n:Host)", "no RETURN"),
    ("MATCH (n:Host) RETURN n LIMIT $n", "LIMIT must be a number"),
    ("MATCH (n:Host {id: 'x}) RETURN n", "unterminated string"),
    ("MATCH (n:Host) RETURN n /* no end", "unterminated comment"),
    ("", "empty query"),
    ("MATCH (n) RETURN n // " + "x" * guard.MAX_CHARS, "longer than"),
]


@pytest.mark.parametrize(("query", "why"), REJECTED, ids=range(len(REJECTED)))
def test_text_layer_rejects(query, why) -> None:
    with pytest.raises(guard.CypherRejected, match=why):
        guard.check_text(query)


def test_an_expression_limit_gets_a_second_limit() -> None:
    # no literal final LIMIT: one is appended, the query becomes invalid, EXPLAIN
    # fails and nothing runs (tests/integration/test_live_hybrid.py)
    query = "MATCH (n:Host) RETURN n.id AS h LIMIT 10 + 90"
    assert guard.check_text(query) == query + "\nLIMIT 50"


@pytest.mark.parametrize(
    ("query", "expected"),
    [
        ("MATCH (h:Host) RETURN h.id AS host", "MATCH (h:Host) RETURN h.id AS host\nLIMIT 50"),
        ("MATCH (h:Host) RETURN h.id LIMIT 5", "MATCH (h:Host) RETURN h.id LIMIT 5"),
        ("MATCH (h:Host) RETURN h.id limit 500", "MATCH (h:Host) RETURN h.id limit 50"),
        ("MATCH (h:Host) RETURN h.id LIMIT 3;", "MATCH (h:Host) RETURN h.id LIMIT 3"),
        ("MATCH (h:Host) RETURN h.id LIMIT 900 // all", "MATCH (h:Host) RETURN h.id LIMIT 50 // all"),
        # keywords inside strings, comments and identifiers are data
        (
            "MATCH (r:Rule) WHERE r.description CONTAINS 'CREATE; DELETE' RETURN r.id",
            "MATCH (r:Rule) WHERE r.description CONTAINS 'CREATE; DELETE' RETURN r.id\nLIMIT 50",
        ),
        ("// SET x\nMATCH (n:Team) RETURN n.id", "// SET x\nMATCH (n:Team) RETURN n.id\nLIMIT 50"),
        ("MATCH (t:Technique)<-[:USES]-(g) RETURN g.id", "MATCH (t:Technique)<-[:USES]-(g) RETURN g.id\nLIMIT 50"),
        ("MATCH (a:Alert {srcuser: 'x\\' DELETE'}) RETURN count(a)", "MATCH (a:Alert {srcuser: 'x\\' DELETE'}) RETURN count(a)\nLIMIT 50"),
        ("CALL db.labels() YIELD label RETURN label", "CALL db.labels() YIELD label RETURN label\nLIMIT 50"),
        (
            "MATCH (h:Host) WHERE COUNT { (h)<-[:RAISED_ON]-(:Alert) } > 0 RETURN h.id",
            "MATCH (h:Host) WHERE COUNT { (h)<-[:RAISED_ON]-(:Alert) } > 0 RETURN h.id\nLIMIT 50",
        ),
    ],
)  # fmt: skip
def test_text_layer_passes_reads_and_forces_a_limit(query, expected) -> None:
    assert guard.check_text(query) == expected


def test_mask_keeps_positions() -> None:
    text = "MATCH (n) WHERE n.x = 'a;b' /* c */ RETURN n // d"
    masked = guard.mask(text)
    assert len(masked) == len(text)
    assert ";" not in masked and "c" not in masked[28:35]


def plan(*ops) -> dict:
    """A plan tree, root first; each op is (operatorType, Details)."""
    node: dict = {}
    root = node
    for kind, details in ops:
        node.update({"operatorType": f"{kind}@neo4j", "args": {"Details": details}})
        child: dict = {}
        node["children"] = [child]
        node = child
    node.update({"operatorType": "Argument@neo4j", "args": {}})
    return root


@pytest.mark.parametrize(
    ("query_type", "the_plan", "error"),
    [
        ("rw", plan(("Create", "(n:X)")), "not read-only"),
        ("w", plan(("Delete", "n")), "not read-only"),
        ("s", plan(("CreateIndex", "RANGE INDEX")), "not read-only"),
        (None, plan(("ProduceResults", "n")), "not read-only"),
        ("r", None, "no plan"),
        ("r", plan(("ProduceResults", "row"), ("LoadCSV", "row")), "loads CSV"),
        ("r", plan(("ProcedureCall", "apoc.meta.data() :: (x :: MAP)")), "procedure apoc"),
        ("r", plan(("ProcedureCall", "db.index.fulltext.queryNodes($a, $b) :: (node :: NODE)")), "procedure db.index"),
        ("r", plan(("Projection", "apoc.text.join($l, $s) AS s")), "apoc"),
    ],
)  # fmt: skip
def test_plan_layer_rejects(query_type, the_plan, error) -> None:
    with pytest.raises(guard.CypherRejected, match=error):
        guard.check_plan(query_type, the_plan)


def test_plan_layer_passes_reads_and_allowed_procedures() -> None:
    guard.check_plan("r", plan(("ProduceResults", "h"), ("NodeByLabelScan", "h:Host")))
    guard.check_plan("r", plan(("ProcedureCall", "db.labels() :: (label :: STRING)")))


class Summary:
    def __init__(self, query_type, the_plan) -> None:
        self.query_type, self.plan = query_type, the_plan


class FakeGraph:
    def __init__(self, query_type="r", rows=None) -> None:
        self.query_type, self.calls = query_type, []
        self.rows = rows if rows is not None else [["lab-db-01"]]

    def explain(self, cypher, timeout=None):
        self.calls.append(("explain", cypher, timeout))
        return Summary(self.query_type, plan(("ProduceResults", "h")))

    def records(self, cypher, *, timeout, limit):
        self.calls.append(("records", cypher, timeout, limit))
        return ["host"], self.rows


def test_run_explains_then_runs_bounded() -> None:
    graph = FakeGraph()
    result = guard.run(graph, "MATCH (h:Host) RETURN h.id AS host")
    query = "MATCH (h:Host) RETURN h.id AS host\nLIMIT 50"
    assert graph.calls == [
        ("explain", query, guard.TIMEOUT_S),
        ("records", query, guard.TIMEOUT_S, guard.MAX_ROWS),
    ]
    assert result == guard.GuardedResult(query, ["host"], [["lab-db-01"]])


def test_nothing_runs_when_a_layer_rejects() -> None:
    graph = FakeGraph()
    with pytest.raises(guard.CypherRejected):
        guard.run(graph, "MATCH (n) DETACH DELETE n")
    assert graph.calls == []  # not even EXPLAIN
    graph = FakeGraph(query_type="rw")
    with pytest.raises(guard.CypherRejected, match="not read-only"):
        guard.run(graph, "MATCH (h:Host) RETURN h.id")
    assert [c[0] for c in graph.calls] == ["explain"]  # never run
