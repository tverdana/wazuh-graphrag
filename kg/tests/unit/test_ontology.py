"""The ontology files agree with kg.ontology and docs/ontology.md."""

import re
from pathlib import Path

import pytest

from kg import ontology

DOC = Path(__file__).resolve().parents[3] / "docs" / "ontology.md"

VALIDATIONS = {
    "relationship_matches_ontology",
    "node_has_id_and_provenance",
    "subtechnique_has_one_parent",
    "only_subtechniques_have_parent",
    "technique_has_tactic",
    "detects_target_is_active_technique",
    "rule_child_of_acyclic",
    "alert_has_one_rule_and_one_host",
    "card_text_and_embedding",
    "card_describes_its_entity_ids",
    "cards_cover_the_corpus_scope",
}
FINDINGS = {
    "monitored_host_without_agent",
    "disconnected_agent",
    "detected_technique_without_runbook",
}


def test_schema_has_one_uniqueness_constraint_per_label() -> None:
    constrained = []
    for stmt in ontology.statements(ontology.SCHEMA_FILE):
        assert "IF NOT EXISTS" in stmt, stmt  # idempotent
        if m := re.search(r"FOR \(n:(\w+)\) REQUIRE n\.id IS UNIQUE", stmt):
            constrained.append(m.group(1))
    assert sorted(constrained) == sorted(ontology.LABELS)


def test_schema_has_the_card_vector_index() -> None:
    [index] = [
        s for s in ontology.statements(ontology.SCHEMA_FILE) if "VECTOR INDEX" in s
    ]
    assert "card_embedding" in index and "FOR (n:Card) ON n.embedding" in index
    assert "`vector.dimensions`: 1024" in index
    assert "`vector.similarity_function`: 'cosine'" in index
    assert "`vector.quantization.type`: 'none'" in index


def test_statements_drop_comments_and_semicolons(tmp_path) -> None:
    file = tmp_path / "x.cypher"
    file.write_text("// a; comment\nRETURN 1;\n\n// b\nRETURN 2\n  AS two;\n")
    assert ontology.statements(file) == ["RETURN 1", "RETURN 2\n  AS two"]


def test_validate_queries_are_named() -> None:
    queries = ontology.named_queries()
    assert set(queries) == VALIDATIONS
    for name, cypher in queries.items():
        assert cypher.startswith("MATCH"), name
        assert "RETURN" in cypher, name


def test_findings_are_named_and_separate_from_integrity_rules() -> None:
    findings = ontology.named_queries(ontology.FINDINGS_FILE)
    assert set(findings) == FINDINGS
    assert not set(findings) & set(ontology.named_queries())
    for name, cypher in findings.items():
        assert cypher.startswith("MATCH") and "RETURN" in cypher, name


def test_named_queries_need_a_header(tmp_path) -> None:
    file = tmp_path / "v.cypher"
    file.write_text("// name: ok\nRETURN 1;\nRETURN 2;\n")
    with pytest.raises(ValueError, match="without a `// name:` header"):
        ontology.named_queries(file)


def test_validation_lists_every_label_and_triple() -> None:
    queries = ontology.named_queries()
    label_expr = "|".join(ontology.LABELS)
    assert f"(a:{label_expr})" in queries["relationship_matches_ontology"]
    assert f"(n:{label_expr})" in queries["node_has_id_and_provenance"]
    triples = re.findall(
        r"\['(\w+)', '(\w+)', '(\w+)'\]", queries["relationship_matches_ontology"]
    )
    assert tuple(triples) == ontology.RELATIONSHIPS


def test_doc_describes_every_label_relationship_and_rule() -> None:
    doc = DOC.read_text()
    for label in ontology.LABELS:
        assert f"| {label} " in doc, label
    for start, rel, end in ontology.RELATIONSHIPS:
        assert f"`({start})-[:{rel}]->({end})`" in doc, rel
        assert f"{start} -->|{rel}| {end}" in doc, rel  # Mermaid diagram
    for name in VALIDATIONS | FINDINGS:
        assert f"`{name}`" in doc, name
