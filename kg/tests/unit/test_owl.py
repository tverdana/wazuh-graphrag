"""The OWL layer: T-box, A-box export, OWL 2 RL rules, checks and the report.

Offline: small hand-written graphs and a fake read-only graph, no Neo4j.
"""

import random
import re
from pathlib import Path

import pytest

pytest.importorskip("owlrl", reason="the `owl` extra: uv sync --extra owl")

import rdflib.namespace as ns
from rdflib import Graph, Literal, URIRef
from rdflib.namespace import OWL, RDF, RDFS

from kg import ontology, owl

W = owl.WKG
TBOX = owl.load(owl.TBOX_FILE)
DOC = Path(__file__).resolve().parents[3] / "docs" / "ontology.md"
PREFIX = """
@prefix wkg: <https://lab.example/wazuh-kg/ontology#> .
@prefix xsd: <http://www.w3.org/2001/XMLSchema#> .
@prefix Alert: <https://lab.example/wazuh-kg/id/Alert/> .
@prefix Rule: <https://lab.example/wazuh-kg/id/Rule/> .
@prefix Technique: <https://lab.example/wazuh-kg/id/Technique/> .
@prefix Tactic: <https://lab.example/wazuh-kg/id/Tactic/> .
@prefix Runbook: <https://lab.example/wazuh-kg/id/Runbook/> .
@prefix Host: <https://lab.example/wazuh-kg/id/Host/> .
@prefix Team: <https://lab.example/wazuh-kg/id/Team/> .
"""
ABSTRACT = {"AdversaryBehavior", "Actor", "Asset", "Countermeasure", "Event"}
IS_A = {
    "Tactic": "AdversaryBehavior",
    "Technique": "AdversaryBehavior",
    "SubTechnique": "Technique",
    "ThreatGroup": "Actor",
    "Team": "Actor",
    "Host": "Asset",
    "Agent": "Asset",
    "Rule": "Countermeasure",
    "Runbook": "Countermeasure",
    "Mitigation": "Countermeasure",
    "Alert": "Event",
}


def closure(ttl: str) -> owl.Closure:
    return owl.reason(TBOX, Graph().parse(data=PREFIX + ttl, format="turtle"))


def wkg_terms(kind) -> set[str]:
    return {
        str(s).removeprefix(str(W))
        for s in TBOX.subjects(RDF.type, kind)
        if str(s).startswith(str(W))
    }


def e(label: str, node_id) -> URIRef:
    return owl.iri(label, node_id)


# --- T-box ------------------------------------------------------------------------------


def test_classes_are_the_labels_plus_subtechnique_and_five_superclasses() -> None:
    assert wkg_terms(OWL.Class) == set(ontology.LABELS) | {"SubTechnique"} | ABSTRACT


def test_is_a_tree() -> None:
    named = {
        str(s).removeprefix(str(W)): str(o).removeprefix(str(W))
        for s, o in TBOX.subject_objects(RDFS.subClassOf)
        if str(s).startswith(str(W)) and str(o).startswith(str(W))
    }
    assert named == IS_A
    # Card and the superclasses are the top; every class reaches one of them
    tops = ABSTRACT | {"Card"}
    for cls in IS_A:
        while cls in IS_A:
            cls = IS_A[cls]
        assert cls in tops


def test_top_classes_and_siblings_are_disjoint() -> None:
    groups = []
    for node in TBOX.subjects(RDF.type, OWL.AllDisjointClasses):
        members = TBOX.value(node, OWL.members)
        groups.append({str(m).removeprefix(str(W)) for m in TBOX.items(members)})
    assert ABSTRACT | {"Card"} in groups
    assert {"Rule", "Runbook", "Mitigation"} in groups
    pairs = {
        frozenset(str(x).removeprefix(str(W)) for x in pair)
        for pair in TBOX.subject_objects(OWL.disjointWith)
        if all(isinstance(x, URIRef) for x in pair)
    }
    assert pairs == {
        frozenset(p)
        for p in (("Tactic", "Technique"), ("ThreatGroup", "Team"), ("Host", "Agent"))
    }


def test_every_term_has_label_and_comment() -> None:
    for kind in (
        OWL.Class,
        OWL.ObjectProperty,
        OWL.DatatypeProperty,
        OWL.AnnotationProperty,
    ):
        for name in wkg_terms(kind):
            assert (W[name], RDFS.label, None) in TBOX, name
            assert (W[name], RDFS.comment, None) in TBOX, name
    assert str(TBOX.value(W.Agent, RDFS.label)) == "Wazuh agent"


def test_header_version_source_and_reused_terms() -> None:
    onto = URIRef("https://lab.example/wazuh-kg/ontology")
    assert (onto, RDF.type, OWL.Ontology) in TBOX
    assert TBOX.value(onto, OWL.versionInfo)
    assert (onto, RDFS.seeAlso, URIRef(
        "https://github.com/tverdana/wazuh-graphrag/blob/main/kg/ontology/wazuh-kg.ttl"
    )) in TBOX  # fmt: skip
    assert any(
        "not dereferenceable" in str(c) for c in TBOX.objects(onto, RDFS.comment)
    )
    # every external class or property we use is declared with its source
    used = {o for s, p, o in TBOX if p in (RDFS.subClassOf, RDFS.subPropertyOf)}
    used |= set(
        TBOX.objects(None, URIRef("http://www.w3.org/2004/02/skos/core#closeMatch"))
    )
    for term in used:
        if isinstance(term, URIRef) and not str(term).startswith(str(W)):
            assert (term, RDFS.isDefinedBy, None) in TBOX, term


def test_tbox_avoids_the_owlrl_bugs() -> None:
    assert (None, OWL.hasKey, None) not in TBOX
    assert (None, RDF.type, OWL.AllDifferent) not in TBOX


def test_every_relationship_has_one_object_property() -> None:
    annotated = {
        str(v): str(s).removeprefix(str(W))
        for s, v in TBOX.subject_objects(W.kgRelationship)
    }
    for start, rel, end in ontology.RELATIONSHIPS:
        assert f"({start})-[:{rel}]->({end})" in annotated, rel
    for (start, rel, end), predicate in owl.RELATIONSHIPS.items():
        assert annotated[f"({start})-[:{rel}]->({end})"] == str(predicate).removeprefix(
            str(W)
        )
        # the label's class or a subclass of it (subTechniqueOf: SubTechnique)
        domain = TBOX.value(predicate, RDFS.domain)
        assert domain == W[start] or (domain, RDFS.subClassOf, W[start]) in TBOX
        assert TBOX.value(predicate, RDFS.range) == W[end]
    for predicate in owl.VIA.values():
        assert (predicate, RDFS.subPropertyOf, W.childOf) in TBOX


def test_property_mapping_agrees_with_the_tbox() -> None:
    annotated = {str(v): s for s, v in TBOX.subject_objects(W.kgProperty)}
    for label, props in owl.PROPERTIES.items():
        for prop, (predicate, datatype) in props.items():
            if predicate in (RDFS.label, RDFS.seeAlso):
                continue
            key = f"{label}.{prop}" if f"{label}.{prop}" in annotated else f"*.{prop}"
            assert annotated[key] == predicate, key
            assert TBOX.value(predicate, RDFS.range) == datatype, key
            domain = TBOX.value(predicate, RDFS.domain)
            assert domain in (None, W[label]), key


def test_every_v1_property_is_mapped_or_left_out_on_purpose() -> None:
    annotated = {str(v) for v in TBOX.objects(None, W.kgProperty)}
    for label, props in ontology.SCHEMA_PROPERTIES.items():
        for prop in props:
            if prop == "id" or prop in owl.NOT_EXPORTED:
                continue
            if label in owl.PROPERTIES:
                assert prop in owl.PROPERTIES[label], f"{label}.{prop}"
            else:  # ThreatGroup: T-box only
                assert {f"{label}.{prop}", f"*.{prop}"} & annotated or prop == "name"


# --- OWL 2 RL rules on tiny graphs -----------------------------------------------------------


def test_chains_evidences_evidences_tactic_and_routed_to() -> None:
    c = closure("""
        Alert:a1 wkg:triggeredBy Rule:5760 ; wkg:raisedOn Host:lab-jump-01 .
        Rule:5760 wkg:detects Technique:T1110.001 .
        Technique:T1110.001 wkg:inTactic Tactic:TA0006 .
        Host:lab-jump-01 wkg:ownedBy Team:infra .
    """)
    assert c.holds((e("Alert", "a1"), W.evidences, e("Technique", "T1110.001")))
    assert c.holds((e("Alert", "a1"), W.evidencesTactic, e("Tactic", "TA0006")))
    assert c.holds((e("Alert", "a1"), W.routedTo, e("Team", "infra")))
    assert c.holds((e("Team", "infra"), W.owns, e("Host", "lab-jump-01")))
    assert c.errors == []


def test_coverage_passes_to_sub_techniques_only() -> None:
    c = closure("""
        Runbook:rb wkg:coversTechnique Technique:T1110 .
        Technique:T1110.001 wkg:subTechniqueOf Technique:T1110 .
        Runbook:rb2 wkg:coversTechnique Technique:T1021.004 .
        Technique:T1021.004 wkg:subTechniqueOf Technique:T1021 .
    """)
    assert c.holds((e("Runbook", "rb"), W.coversTechnique, e("Technique", "T1110.001")))
    assert c.holds(
        (e("Technique", "T1110"), W.hasSubTechnique, e("Technique", "T1110.001"))
    )
    # a runbook for a sub-technique does not cover the parent
    assert not c.holds(
        (e("Runbook", "rb2"), W.coversTechnique, e("Technique", "T1021"))
    )
    assert c.holds((e("Runbook", "rb"), W.covers, e("Technique", "T1110.001")))


def test_rule_ancestry_is_transitive_and_child_of_is_not() -> None:
    c = closure("""
        Rule:5763 wkg:ifMatchedSidChildOf Rule:5760 .
        Rule:5760 wkg:ifSidChildOf Rule:5716 .
        Rule:5716 wkg:ifSidChildOf Rule:5700 .
    """)
    r = {n: e("Rule", n) for n in (5763, 5760, 5716, 5700)}
    assert c.holds((r[5763], W.childOf, r[5760]))
    assert {o for o in c.graph.objects(r[5763], W.descendantOf)} == {
        r[5760],
        r[5716],
        r[5700],
    }
    assert not c.holds((r[5763], W.childOf, r[5700]))


def test_subtechnique_is_classified_and_typed_up_the_tree() -> None:
    c = closure("""
        Technique:T1110.001 a wkg:Technique ; wkg:isSubtechnique true .
        Technique:T1110 a wkg:Technique ; wkg:isSubtechnique false .
    """)
    sub, top = e("Technique", "T1110.001"), e("Technique", "T1110")
    assert c.holds((sub, RDF.type, W.SubTechnique))
    assert c.holds((sub, RDF.type, W.AdversaryBehavior))
    assert not c.holds((top, RDF.type, W.SubTechnique))
    assert c.errors == []


def test_disjoint_classes_are_an_inconsistency() -> None:
    c = closure("""
        Technique:T1110 a wkg:Technique .
        Runbook:rb wkg:coversRule Technique:T1110 .
    """)
    assert any("AdversaryBehavior" in m and "Countermeasure" in m for m in c.errors)


def test_child_of_self_loop_is_an_inconsistency() -> None:
    assert closure("Rule:91821 wkg:ifSidChildOf Rule:91821 .").errors


def test_top_level_technique_with_a_parent_is_an_inconsistency() -> None:
    c = closure("""
        Technique:T1 a wkg:Technique ; wkg:isSubtechnique false ;
            wkg:subTechniqueOf Technique:T2 .
    """)
    assert any("SubTechnique" in m for m in c.errors)


def test_functional_data_property_with_two_values() -> None:
    c = closure('Rule:5712 wkg:identifier "5712", "5713" ; wkg:ruleLevel 10 .')
    failed = owl.checks(c)["functional_data_property_with_two_values"]
    assert failed == [{"x": e("Rule", 5712), "property": W.identifier}]


def test_ill_typed_literal_is_an_inconsistency() -> None:
    assert closure('Alert:a1 wkg:srcport "70000"^^xsd:unsignedShort .').errors


def test_functional_violation_is_caught_by_the_same_as_check() -> None:
    c = closure("""
        Alert:a1 a wkg:Alert ; wkg:identifier "a1" ; wkg:raisedOn Host:h ;
            wkg:triggeredBy Rule:5710, Rule:5760 .
        Host:h wkg:identifier "h" . Rule:5710 wkg:identifier "5710" .
        Rule:5760 wkg:identifier "5760" .
    """)
    failed = {k: v for k, v in owl.checks(c).items() if v}
    # the merged rules also carry both identifiers
    assert list(failed) == [
        "distinct_individuals_same_as",
        "functional_data_property_with_two_values",
    ]
    [row] = failed["distinct_individuals_same_as"]
    assert {row["a"], row["b"]} == {e("Rule", 5710), e("Rule", 5760)}


def test_closed_world_checks() -> None:
    c = closure("""
        Alert:a1 a wkg:Alert ; wkg:identifier "a1" ; wkg:triggeredBy Rule:1 .
        Rule:1 wkg:identifier "1" ; wkg:ifSidChildOf Rule:2 .
        Rule:2 wkg:identifier "2" ; wkg:ifSidChildOf Rule:1 .
        Technique:T1.001 a wkg:Technique ; wkg:identifier "T1.001" ;
            wkg:isSubtechnique true ; wkg:inTactic Tactic:TA1 .
        Technique:T2.001 wkg:identifier "T2.001" ; wkg:inTactic Tactic:TA1 ;
            wkg:subTechniqueOf Technique:T1.001 .
        Tactic:TA1 wkg:identifier "TA1" .
    """)
    failed = {k: len(v) for k, v in owl.checks(c).items() if v}
    assert failed == {
        "alert_without_rule_or_host": 1,
        "subtechnique_without_parent": 1,  # T1.001
        "subtechnique_parent_is_subtechnique": 1,  # T2.001 -> T1.001
        "rule_descendant_of_itself": 2,  # the 1 <-> 2 cycle
    }


def test_individual_without_identifier_and_technique_without_tactic() -> None:
    c = closure("""
        Technique:T1 a wkg:Technique ; wkg:identifier "T1" ; wkg:mitigatedBy Technique:M1 .
    """)
    failed = {k: v for k, v in owl.checks(c).items() if v}
    assert failed["individual_without_identifier"] == [{"x": e("Technique", "M1")}]
    assert failed["technique_without_tactic"] == [{"technique": e("Technique", "T1")}]


def test_gap_query_counts_alerts_and_respects_inherited_coverage() -> None:
    c = closure("""
        Alert:a1 wkg:triggeredBy Rule:1 . Alert:a2 wkg:triggeredBy Rule:1 .
        Alert:a3 wkg:triggeredBy Rule:2 .
        Rule:1 wkg:detects Technique:T1110.001, Technique:T1021 .
        Rule:2 wkg:detects Technique:T1021 .
        Technique:T1110.001 wkg:identifier "T1110.001" ; wkg:subTechniqueOf Technique:T1110 .
        Technique:T1021 wkg:identifier "T1021" .
        Runbook:rb wkg:coversTechnique Technique:T1110 .
    """)
    assert owl.gap(c) == [("T1021", 3)]


# --- export ----------------------------------------------------------------------------------

NODES = {
    "Technique": [
        {"id": "T1110", "name": "Brute Force", "is_subtechnique": False,
         "platforms": ["Linux", "Windows"], "url": "https://attack.mitre.org/techniques/T1110"},
        {"id": "T1110.001", "name": "Password Guessing", "is_subtechnique": True},
        {"id": "T1110.002", "name": "Password Cracking", "is_subtechnique": True},
        {"id": "T1595", "name": "Active Scanning", "is_subtechnique": False},
    ],
    "Tactic": [{"id": "TA0006", "name": "Credential Access", "matrix_order": 7}],
    "Mitigation": [{"id": "M1036", "name": "Account Use Policies"}],
    "Rule": [
        {"id": 5700, "level": 0, "description": "SSHD messages grouped."},
        {"id": 5760, "level": 5, "description": "sshd: authentication failed.",
         "groups": ["sshd", "authentication_failed"], "mitre_ids": ["T1110.001"]},
        {"id": 5763, "level": 10, "description": "sshd: brute force", "frequency": 8,
         "timeframe": 120},
        {"id": 1, "level": 0, "description": "unrelated"},
    ],
    "Runbook": [{"id": "runbooks/ssh-bruteforce", "title": "SSH brute force",
                 "tags": ["ssh"], "description": "not exported"}],
    "Team": [{"id": "Infrastructure team", "contact": "infra@lab.example"}],
    "Host": [{"id": "lab-jump-01", "criticality": "high", "should_be_monitored": True}],
    "Agent": [{"id": "003", "name": "lab-jump-01", "status": "active",
               "last_keep_alive": "2026-11-18T05:33:53+00:00"}],
    "Alert": [
        {"id": "-x1", "timestamp": "2026-11-18T04:44:19.009Z", "level": 5,
         "srcip": "203.0.113.45", "srcport": 52000, "srcuser": 'we"ird\\name'},
    ],
    "ThreatGroup": [{"id": "G0007", "name": "APT28"}],
}  # fmt: skip
EDGES = [
    ("Rule", "CHILD_OF", "Rule", 5760, 5700, ["if_sid"]),
    ("Rule", "CHILD_OF", "Rule", 5763, 5760, ["if_matched_sid"]),
    ("Rule", "DETECTS", "Technique", 5760, "T1110.001", None),
    ("Rule", "DETECTS", "Technique", 1, "T1595", None),
    ("Technique", "SUBTECHNIQUE_OF", "Technique", "T1110.001", "T1110", None),
    ("Technique", "SUBTECHNIQUE_OF", "Technique", "T1110.002", "T1110", None),
    ("Technique", "IN_TACTIC", "Tactic", "T1110", "TA0006", None),
    ("Technique", "IN_TACTIC", "Tactic", "T1110.001", "TA0006", None),
    ("Technique", "IN_TACTIC", "Tactic", "T1110.002", "TA0006", None),
    ("Technique", "MITIGATED_BY", "Mitigation", "T1110", "M1036", None),
    ("Runbook", "COVERS", "Rule", "runbooks/ssh-bruteforce", 5763, None),
    ("Host", "OWNED_BY", "Team", "lab-jump-01", "Infrastructure team", None),
    ("Host", "RUNS_AGENT", "Agent", "lab-jump-01", "003", None),
    ("Alert", "TRIGGERED_BY", "Rule", "-x1", 5760, None),
    ("Alert", "RAISED_ON", "Host", "-x1", "lab-jump-01", None),
    ("ThreatGroup", "USES", "Technique", "G0007", "T1110", None),
]


class FakeGraph:
    """The read queries of kg.owl.fetch, answered from NODES/EDGES in Python."""

    def __init__(self, shuffle: int | None = None) -> None:
        self.rng = random.Random(shuffle) if shuffle is not None else None

    def _edges(self, start, rel, end):
        return [x for x in EDGES if x[:3] == (start, rel, end)]

    def query(self, cypher: str, params: dict | None = None) -> list[dict]:
        rows = self._answer(cypher, params or {})
        if self.rng:
            self.rng.shuffle(rows)
        return rows

    def _answer(self, cypher: str, params: dict) -> list[dict]:
        child = {(a, b) for *_, a, b, _ in self._edges("Rule", "CHILD_OF", "Rule")}
        sub = {
            (a, b)
            for *_, a, b, _ in self._edges("Technique", "SUBTECHNIQUE_OF", "Technique")
        }
        if cypher == owl.SCOPE_RULES:
            ids = {x[4] for x in self._edges("Alert", "TRIGGERED_BY", "Rule")}
            ids |= {x[4] for x in self._edges("Runbook", "COVERS", "Rule")}
            while True:
                more = ids | {b for a, b in child if a in ids}
                if more == ids:
                    return [{"id": i} for i in ids]
                ids = more
        if cypher == owl.SCOPE_TECHNIQUES:
            ids = {
                x[4]
                for x in self._edges("Rule", "DETECTS", "Technique")
                if x[3] in params["rules"]
            }
            ids |= {x[4] for x in self._edges("Runbook", "COVERS", "Technique")}
            return [{"id": i} for i in ids]
        if "(t:Technique)-[:SUBTECHNIQUE_OF]->(p:Technique) WHERE t.id IN" in cypher:
            return [{"id": b} for a, b in sub if a in params["ids"]]
        if "(s:Technique)-[:SUBTECHNIQUE_OF]->(p:Technique) WHERE p.id IN" in cypher:
            return [{"id": a} for a, b in sub if b in params["ids"]]
        if m := re.match(r"MATCH \(t:Technique\)-\[:(\w+)\]->\(x:(\w+)\)", cypher):
            return [
                {"id": i}
                for i in {
                    x[4]
                    for x in self._edges("Technique", m[1], m[2])
                    if x[3] in params["ids"]
                }
            ]
        if m := re.match(r"MATCH \(n:(\w+)\)", cypher):
            props = re.findall(r"\.(\w+)", cypher.split("RETURN")[1])
            return [
                {
                    "n": {
                        p: {"source": "src", "source_version": "1"}.get(p, row.get(p))
                        for p in props
                    }
                }
                for row in NODES[m[1]]
                if params["ids"] is None or row["id"] in params["ids"]
            ]
        if m := re.match(r"MATCH \((\w):(\w+)\)-\[r:(\w+)\]->\((\w):(\w+)\)", cypher):
            return [
                {"start": a, "end": b, "via": via}
                for *_, a, b, via in self._edges(m[2], m[3], m[5])
                if (params["a"] is None or a in params["a"]) and (params["b"] is None or b in params["b"])
            ]  # fmt: skip
        raise AssertionError(f"unexpected query: {cypher}")


def test_export_scope() -> None:
    ids = owl.scope(FakeGraph())
    assert ids["Rule"] == [5700, 5760, 5763]  # fired, covered, ancestors; not rule 1
    # detected T1110.001 + its parent + the parent's other sub-technique; not T1595
    assert ids["Technique"] == ["T1110", "T1110.001", "T1110.002"]
    assert ids["Tactic"] == ["TA0006"] and ids["Mitigation"] == ["M1036"]
    g = owl.export(FakeGraph())
    labels = {o for s, o in g.subject_objects(RDF.type) if owl.is_individual(s)}
    assert W.ThreatGroup not in labels and W.SubTechnique not in labels
    assert (None, W.usesTechnique, None) not in g
    # CHILD_OF asserts the sub-property of its via
    assert (e("Rule", 5763), W.ifMatchedSidChildOf, e("Rule", 5760)) in g
    assert (e("Rule", 5763), W.childOf, None) not in g
    assert not any("not exported" in str(o) for o in g.objects())


def test_export_is_deterministic_and_round_trips() -> None:
    text = owl.dumps(owl.export(FakeGraph()))
    for seed in range(3):
        assert owl.dumps(owl.export(FakeGraph(shuffle=seed))) == text
    parsed = Graph().parse(data=text, format="turtle")
    assert set(parsed) == set(owl.export(FakeGraph()))
    assert 'wkg:srcuser "we\\"ird\\\\name"' in text
    assert "Team:Infrastructure team" not in text  # a space: full IRI
    assert "<https://lab.example/wazuh-kg/id/Team/Infrastructure%20team>" in text


def test_export_types_every_literal() -> None:
    g = owl.export(FakeGraph())
    alert = e("Alert", "-x1")
    assert g.value(alert, W.srcport) == Literal("52000", datatype=ns.XSD.unsignedShort)
    assert g.value(alert, W.timestamp).datatype == ns.XSD.dateTime
    assert g.value(e("Rule", 5763), W.ruleLevel).datatype == ns.XSD.nonNegativeInteger
    assert g.value(e("Host", "lab-jump-01"), W.shouldBeMonitored) == Literal(True)
    # data properties with a range: the literal has exactly that datatype
    for _, p, o in g:
        rng = TBOX.value(p, RDFS.range)
        if isinstance(o, Literal) and rng is not None and rng != ns.XSD.string:
            assert o.datatype == rng, (p, o)


@pytest.mark.parametrize(
    ("value", "datatype"),
    [
        ("5", owl.NONNEG),
        (True, owl.NONNEG),
        (-1, owl.NONNEG),
        (0, owl.POSITIVE),
        (70000, owl.PORT),
        (1, owl.BOOLEAN),
        (5, owl.STRING),
        ("yesterday", owl.DATETIME),
        ("http://example.org/x", None),
    ],
)
def test_typed_rejects_wrong_values(value, datatype) -> None:
    with pytest.raises(owl.OwlError):
        owl.typed(value, datatype, "X.y")


def test_iris_and_entity_names() -> None:
    assert owl.iri("Rule", 5712) == URIRef("https://lab.example/wazuh-kg/id/Rule/5712")
    assert (
        owl.entity(owl.iri("Team", "Infrastructure team")) == "Team:Infrastructure team"
    )
    assert owl.entity(owl.iri("Runbook", "runbooks/ssh-bruteforce")) == (
        "Runbook:runbooks/ssh-bruteforce"
    )
    assert owl.entity(W.routedTo) == "routedTo"
    assert owl.entity(OWL.sameAs) == "owl:sameAs"


def test_committed_abox_is_canonical() -> None:
    text = owl.ABOX_FILE.read_text()
    g = Graph().parse(data=text, format="turtle")
    header = "\n".join(line[2:] for line in text.splitlines() if line.startswith("# "))
    assert owl.dumps(g, header) == text
    assert f"triples: {len(g)}" in header


# --- run and report -----------------------------------------------------------------------------


def _files(tmp_path):
    abox = tmp_path / "abox.ttl"
    g = owl.export(FakeGraph())
    abox.write_text(owl.dumps(g, owl.abox_header(g)))
    return abox


def test_run_and_render_on_a_small_abox(tmp_path) -> None:
    abox = _files(tmp_path)

    def findings():
        return [{"technique": "T1110.001", "alerts": 1, "name": "Password Guessing"}]

    result = owl.run(owl.TBOX_FILE, abox, findings)
    # T1110.001 is covered? no runbook covers a technique here: it is a gap
    assert result.gap == [("T1110.001", 1)]
    assert result.ok, result.problems
    text = owl.render(result)
    assert text == owl.render(owl.run(owl.TBOX_FILE, abox, findings))
    assert "same rows in the same order: **yes**" in text
    assert "Synthetic: An alert triggered by two different rules" in text
    assert "owl:sameAs` (`x owl:sameAs x`" in text
    assert "_:" not in text and "<nf" not in text  # no blank-node labels
    # lab examples whose inputs this A-box lacks are skipped, not failed
    assert {x.status for x in result.examples} <= {
        "ok",
        "skipped (inputs not in the A-box)",
    }


def test_cross_check_mismatch_is_a_problem(tmp_path) -> None:
    abox = _files(tmp_path)
    result = owl.run(owl.TBOX_FILE, abox, lambda: [])
    assert not result.ok
    assert "gap query differs from the Cypher finding" in result.problems


def test_synthetic_violations_are_caught() -> None:
    first, second = owl.synthetic(TBOX)
    assert "distinct_individuals_same_as" in first["checks"]
    assert second["errors"] and not second["checks"]


def test_queries_file_is_named() -> None:
    queries = owl.named_queries()
    assert owl.GAP_QUERY in queries
    assert all(q.lstrip().startswith("SELECT") for q in queries.values())


def test_doc_lists_every_tbox_term() -> None:
    doc = DOC.read_text()
    section = doc.split("## Conceptual model (OWL)", 1)[1].split("\n## ", 1)[0]
    for kind in (OWL.Class, OWL.ObjectProperty, OWL.DatatypeProperty):
        for name in wkg_terms(kind):
            assert f"`{name}`" in section, name
