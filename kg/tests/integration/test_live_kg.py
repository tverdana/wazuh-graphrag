"""Live checks of the static knowledge layer (skipped when Neo4j or the lab is down).

kg/kg.sh up && lab/lab.sh up
uv run pytest tests/integration -m live

The module loads every source twice: the first pass brings the graph up to date,
the second must change nothing (idempotence). Then: counts above sane minimums,
0 validation violations, every validation rule fires on a planted violation
(inside a transaction that is rolled back), and the sanity chain rule 5763 ->
technique -> Credential Access, with the rule's mapping read from the Wazuh API.
"""

import asyncio
import socket
from collections import Counter
from urllib.parse import urlparse

import neo4j
import pytest
from wazuh_mcp.clients import WazuhApi
from wazuh_mcp.knowledge import bundle_root, load_bundle
from wazuh_mcp.settings import load_settings as load_wazuh_settings

from kg import cli, ontology
from kg.client import ReadOnlyGraph
from kg.etl import attack, rules, runbooks
from kg.settings import load_settings
from kg.writer import COUNTERS, GraphWriter


def _reachable(url: str, default_port: int) -> bool:
    parsed = urlparse(url)
    try:
        socket.create_connection(
            (parsed.hostname, parsed.port or default_port), timeout=1
        ).close()
        return True
    except OSError:
        return False


def _neo4j_up() -> bool:
    try:
        return _reachable(load_settings().uri, 7687)
    except RuntimeError:
        return False


def _lab_up() -> bool:
    try:
        return _reachable(load_wazuh_settings().api_url, 55000)
    except RuntimeError:  # no lab/readonly.env, or not a lab host
        return False


pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(not _neo4j_up(), reason="Neo4j not running (kg/kg.sh up)"),
    pytest.mark.skipif(not _lab_up(), reason="Wazuh lab not running (lab/lab.sh up)"),
]


@pytest.fixture(scope="module")
def second_load() -> dict[str, Counter]:
    """Load every source twice; return the Neo4j counters of the second pass."""
    with GraphWriter.connect() as writer:
        writer.apply_schema(ontology.statements())
        for loader in cli.LOADERS.values():
            loader(writer)
        return {name: loader(writer).counters() for name, loader in cli.LOADERS.items()}


@pytest.fixture(scope="module")
def graph(second_load):
    with ReadOnlyGraph.connect() as graph:
        yield graph


def count(graph: ReadOnlyGraph, pattern: str) -> int:
    return graph.query(f"MATCH {pattern} RETURN count(*) AS n")[0]["n"]


def test_second_load_changes_nothing(second_load) -> None:
    for name, counters in second_load.items():
        assert {k: counters[k] for k in COUNTERS} == dict.fromkeys(COUNTERS, 0), name


def test_counts_above_sane_minimums(graph) -> None:
    subtechniques = count(graph, "(:Technique {is_subtechnique: true})")
    minimums = {
        "(:Technique)": 600,
        "(:Tactic)": 14,
        "(:Mitigation)": 40,
        "(:ThreatGroup)": 150,
        "(:Rule)": 4000,
        "(:Technique)-[:IN_TACTIC]->(:Tactic)": 700,
        "(:ThreatGroup)-[:USES]->(:Technique)": 4000,
        "(:Technique)-[:MITIGATED_BY]->(:Mitigation)": 1000,
        "(:Rule)-[:CHILD_OF]->(:Rule)": 3500,
        "(:Rule)-[:DETECTS]->(:Technique)": 1000,
        "(:Runbook)-[:COVERS]->(:Rule)": 10,
        "(:Runbook)-[:COVERS]->(:Technique)": 1,
    }
    for pattern, minimum in minimums.items():
        assert count(graph, pattern) >= minimum, pattern
    assert subtechniques >= 400
    assert (
        count(graph, "(:Technique)-[:SUBTECHNIQUE_OF]->(:Technique)") == subtechniques
    )
    bundle_runbooks = [c for c in load_bundle(bundle_root()) if runbooks.is_runbook(c)]
    assert count(graph, "(:Runbook)") == len(bundle_runbooks)


def test_provenance(graph) -> None:
    rows = graph.query(
        "MATCH (n) RETURN head(labels(n)) AS label, collect(DISTINCT n.source) AS "
        "sources, collect(DISTINCT n.source_version) AS versions"
    )
    by_label = {r["label"]: (r["sources"], r["versions"]) for r in rows}
    for label in ("Technique", "Tactic", "Mitigation", "ThreatGroup"):
        assert by_label[label] == ([attack.SOURCE], [attack.ATTACK_VERSION]), label
    assert by_label["Rule"][0] == [rules.SOURCE]
    assert by_label["Runbook"][0] == [runbooks.SOURCE]


def test_validate_has_no_violations(graph, capsys) -> None:
    for name, cypher in ontology.named_queries().items():
        assert graph.query(cypher) == [], name
    assert cli.main(["validate"]) == 0
    assert "0 of 11 rules violated" in capsys.readouterr().out


async def _rule_from_api(rule_id: int) -> dict:
    api = WazuhApi(load_wazuh_settings())
    try:
        items, _ = await api.items("/rules", rule_ids=str(rule_id))
    finally:
        await api.aclose()
    return items[0]


def test_sshd_brute_force_rule_detects_a_credential_access_technique(graph) -> None:
    rule = asyncio.run(_rule_from_api(5763))
    assert "brute force" in rule["description"]
    mitre = set(rule["mitre"])
    assert mitre, "rule 5763 has no MITRE mapping in the ruleset"

    detected = graph.query(
        "MATCH (:Rule {id: 5763})-[:DETECTS]->(t:Technique) RETURN t.id AS id"
    )
    assert {r["id"] for r in detected} == mitre
    tactics = graph.query(
        "MATCH (:Rule {id: 5763})-[:DETECTS]->(:Technique)-[:IN_TACTIC]->(x:Tactic) "
        "RETURN DISTINCT x.name AS name"
    )
    assert "Credential Access" in {r["name"] for r in tactics}

    parents = graph.query(
        "MATCH (:Rule {id: 5763})-[c:CHILD_OF]->(p:Rule) RETURN p.id AS id, c.via AS via"
    )
    assert parents == [
        {"id": int(rule["details"]["if_matched_sid"]), "via": ["if_matched_sid"]}
    ]


# Each rule must catch a planted violation; the transaction is rolled back.
PLANTED = {
    "relationship_matches_ontology": (
        "MATCH (r:Rule {id: 5763}), (t:Technique {id: 'T1110'}) CREATE (r)-[:USES]->(t)"
    ),
    "node_has_id_and_provenance": "CREATE (:Runbook {id: 'probe/no-source'})",
    "subtechnique_has_one_parent": (
        "CREATE (:Technique {id: 'T9999.001', is_subtechnique: true})"
    ),
    "only_subtechniques_have_parent": (
        "MATCH (a:Technique {id: 'T1110'}), (b:Technique {id: 'T1078'}) "
        "CREATE (a)-[:SUBTECHNIQUE_OF]->(b)"
    ),
    "technique_has_tactic": "CREATE (:Technique {id: 'T9998'})",
    "detects_target_is_active_technique": (
        "MATCH (r:Rule {id: 5763}) CREATE (r)-[:DETECTS]->(:Technique "
        "{id: 'T9997', source: 'mitre-attack/enterprise-attack', deprecated: true})"
    ),
    "rule_child_of_acyclic": (
        "MATCH (a:Rule {id: 5700}), (b:Rule {id: 5763}) CREATE (a)-[:CHILD_OF]->(b)"
    ),
    "alert_has_one_rule_and_one_host": "CREATE (:Alert {id: 'probe-alert'})",
    "card_text_and_embedding": (
        "CREATE (:Card {id: 'probe/card', type: 'host', text: 'x', entity_ids: []})"
    ),
    "card_describes_its_entity_ids": (
        "CREATE (:Card {id: 'probe/card', type: 'host', "
        "entity_ids: ['Host:lab-db-01']})"
    ),
    "cards_cover_the_corpus_scope": (
        "CREATE (:Card {id: 'probe/card'}), (:Host {id: 'probe-host'})"
    ),
}
# Each finding query must report a planted observation; rolled back as well.
PLANTED_FINDINGS = {
    "monitored_host_without_agent": (
        "CREATE (:Host {id: 'probe-host', should_be_monitored: true})"
    ),
    "disconnected_agent": "CREATE (:Agent {id: '999', status: 'disconnected'})",
    "detected_technique_without_runbook": (
        "MATCH (r:Rule)-[:DETECTS]->(t:Technique) "
        "WHERE NOT EXISTS { (:Runbook)-[:COVERS]->(t) } "
        "WITH r LIMIT 1 CREATE (:Alert {id: 'probe-alert'})-[:TRIGGERED_BY]->(r)"
    ),
}


@pytest.fixture(scope="module")
def admin(second_load):
    settings = load_settings()
    with neo4j.GraphDatabase.driver(
        settings.uri, auth=(settings.user, settings.password)
    ) as driver:
        yield driver


def test_every_rule_has_a_planted_violation() -> None:
    assert set(PLANTED) == set(ontology.named_queries())
    assert set(PLANTED_FINDINGS) == set(ontology.named_queries(ontology.FINDINGS_FILE))


def _rows_with_planted(admin, plant: str, query: str) -> tuple[list, list]:
    """Rows of `query` before and after `plant`, in a rolled-back transaction."""
    with admin.session() as session:
        tx = session.begin_transaction()
        try:
            before = tx.run(query).data()
            tx.run(plant).consume()
            return before, tx.run(query).data()
        finally:
            tx.rollback()


@pytest.mark.parametrize("name", list(PLANTED))
def test_rule_catches_planted_violation(admin, graph, name: str) -> None:
    before = count(graph, "()")
    _, violations = _rows_with_planted(
        admin, PLANTED[name], ontology.named_queries()[name]
    )
    assert violations, name
    assert count(graph, "()") == before  # rolled back


@pytest.mark.parametrize("name", list(PLANTED_FINDINGS))
def test_finding_reports_planted_observation(admin, graph, name: str) -> None:
    before = count(graph, "()")
    rows_before, rows_after = _rows_with_planted(
        admin,
        PLANTED_FINDINGS[name],
        ontology.named_queries(ontology.FINDINGS_FILE)[name],
    )
    assert rows_after != rows_before, name
    assert count(graph, "()") == before  # rolled back


def test_uniqueness_constraint_rejects_a_duplicate_id(admin) -> None:
    with admin.session() as session:
        tx = session.begin_transaction()
        try:
            with pytest.raises(neo4j.exceptions.ConstraintError):
                tx.run("CREATE (:Technique {id: 'T1110'})").consume()
        finally:
            if not tx.closed():
                tx.rollback()
