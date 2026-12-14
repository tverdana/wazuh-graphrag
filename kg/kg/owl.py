"""OWL 2 layer of ontology v1: A-box export from the graph and OWL 2 RL reasoning.

kg/ontology/wazuh-kg.ttl is the hand-written T-box: the OWL classes are the Neo4j
labels, 1:1 (docs/ontology.md#conceptual-model-owl). `uv run kg owl export` writes the
lab subgraph as an A-box, kg/ontology/abox-lab.ttl, through kg.client.ReadOnlyGraph; the
same graph gives the same bytes. `uv run kg owl reason` loads T-box and A-box offline,
computes the OWL 2 RL closure with owlrl, runs the closed-world checks and the gap
query of kg/ontology/owl-queries.rq and writes kg/ontology/inference-report.md.

A-box scope: teams, hosts, agents, alerts and runbooks; the rules that fired or that a
runbook covers, with their CHILD_OF ancestors; the techniques those rules detect or a
runbook covers, their parent techniques and the sub-techniques of those; the tactics
and mitigations of these techniques. ThreatGroup and Card stay T-box only, and free
text (descriptions) is left out. Each node asserts only its Neo4j label (SubTechnique
is inferred) and each CHILD_OF edge the sub-property of its `via`.

owlrl 7.6.2 (D40): owl:hasKey with a one-property key makes every pair of the class
owl:sameAs (RDFLib/OWL-RL #89) and owl:AllDifferent skips its last member (#85), so the
ontology uses neither. An individual's IRI is built from its label and id, and after
the closure an owl:sameAs between two distinct individuals is a violation (ids are
unique per label in the graph). owlrl does not check a data property's range against a
plain literal, so the export types every literal and rejects values of the wrong type.

Needs the `owl` extra: uv sync --extra owl.
"""

import hashlib
import re
import textwrap
import time
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from urllib.parse import quote, unquote

import owlrl
import rdflib
from rdflib import BNode, Graph, Literal, Namespace, URIRef
from rdflib.namespace import OWL, RDF, RDFS, XSD

from kg.ontology import ONTOLOGY_DIR

TBOX_FILE = ONTOLOGY_DIR / "wazuh-kg.ttl"
ABOX_FILE = ONTOLOGY_DIR / "abox-lab.ttl"
QUERIES_FILE = ONTOLOGY_DIR / "owl-queries.rq"
REPORT_FILE = ONTOLOGY_DIR / "inference-report.md"
# written by kg/scripts/owl-dl-check.sh (ROBOT + HermiT in Docker), not by the CLI
DL_CHECK_FILE = ONTOLOGY_DIR / "dl-check.txt"

WKG = Namespace("https://lab.example/wazuh-kg/ontology#")
PROV = Namespace("http://www.w3.org/ns/prov#")
ERR = Namespace("http://www.daml.org/2002/03/agents/agent-ont#")  # owlrl's error notes
ID = "https://lab.example/wazuh-kg/id/"
DATASET = ID + "dataset/"
NAMESPACES = {"wkg": WKG, "owl": OWL, "rdf": RDF, "rdfs": RDFS, "prov": PROV}
# for names in reports only
DISPLAY = {
    **NAMESPACES,
    "dcterms": Namespace("http://purl.org/dc/terms/"),
    "schema": Namespace("https://schema.org/"),
    "d3fend": Namespace("http://d3fend.mitre.org/ontologies/d3fend.owl#"),
}
GAP_QUERY = "evidenced_technique_without_runbook"

# subjects of the A-box file in this order (then the source datasets)
LABEL_ORDER = (
    "Technique",
    "Tactic",
    "Mitigation",
    "Rule",
    "Runbook",
    "Team",
    "Host",
    "Agent",
    "Alert",
)
STRING, BOOLEAN, DATETIME = XSD.string, XSD.boolean, XSD.dateTime
NONNEG, POSITIVE, PORT = XSD.nonNegativeInteger, XSD.positiveInteger, XSD.unsignedShort
INTEGER_RANGE = {NONNEG: (0, None), POSITIVE: (1, None), PORT: (0, 65535)}

# v1 node property -> (OWL predicate, datatype); a list gives one triple per item, a
# null none; rdfs:seeAlso takes the url as an IRI (datatype None). Every label also
# maps id -> wkg:identifier and source/source_version -> prov:wasDerivedFrom.
PROPERTIES: dict[str, dict[str, tuple[URIRef, URIRef | None]]] = {
    "Technique": {
        "name": (RDFS.label, STRING),
        "url": (RDFS.seeAlso, None),
        "stix_id": (WKG.stixId, STRING),
        "is_subtechnique": (WKG.isSubtechnique, BOOLEAN),
        "platforms": (WKG.platform, STRING),
    },
    "Tactic": {
        "name": (RDFS.label, STRING),
        "url": (RDFS.seeAlso, None),
        "stix_id": (WKG.stixId, STRING),
        "shortname": (WKG.shortname, STRING),
        "matrix_order": (WKG.matrixOrder, POSITIVE),
    },
    "Mitigation": {
        "name": (RDFS.label, STRING),
        "url": (RDFS.seeAlso, None),
        "stix_id": (WKG.stixId, STRING),
    },
    "Rule": {
        "description": (RDFS.label, STRING),
        "level": (WKG.ruleLevel, NONNEG),
        "groups": (WKG.group, STRING),
        "mitre_ids": (WKG.mitreId, STRING),
        "status": (WKG.ruleStatus, STRING),
        "filename": (WKG.filename, STRING),
        "relative_dirname": (WKG.directory, STRING),
        "if_group": (WKG.ifGroup, STRING),
        "if_matched_group": (WKG.ifMatchedGroup, STRING),
        "frequency": (WKG.frequency, POSITIVE),
        "timeframe": (WKG.timeframe, POSITIVE),
    },
    "Runbook": {
        "title": (RDFS.label, STRING),
        "path": (WKG.path, STRING),
        "tags": (WKG.tag, STRING),
        "status": (WKG.runbookStatus, STRING),
        "trust": (WKG.trust, STRING),
    },
    "Team": {"contact": (WKG.contact, STRING)},
    "Host": {
        "role": (WKG.role, STRING),
        "criticality": (WKG.criticality, STRING),
        "should_be_monitored": (WKG.shouldBeMonitored, BOOLEAN),
    },
    "Agent": {
        "name": (RDFS.label, STRING),
        "status": (WKG.agentStatus, STRING),
        "os": (WKG.os, STRING),
        "version": (WKG.agentVersion, STRING),
        "last_keep_alive": (WKG.lastKeepAlive, DATETIME),
    },
    "Alert": {
        "timestamp": (WKG.timestamp, DATETIME),
        "level": (WKG.alertLevel, NONNEG),
        "agent_id": (WKG.agentId, STRING),
        "decoder": (WKG.decoder, STRING),
        "srcip": (WKG.srcip, STRING),
        "srcport": (WKG.srcport, PORT),
        "dstip": (WKG.dstip, STRING),
        "dstport": (WKG.dstport, PORT),
        "srcuser": (WKG.srcuser, STRING),
        "dstuser": (WKG.dstuser, STRING),
        "url": (WKG.url, STRING),
        "http_method": (WKG.httpMethod, STRING),
        "http_status": (WKG.httpStatus, POSITIVE),
        "file_path": (WKG.filePath, STRING),
        "fim_event": (WKG.fimEvent, STRING),
    },
}
LABEL_IS_ID = ("Team", "Host")  # their id is the name: rdfs:label = id
# v1 properties the A-box leaves out: free text and the loader's change hash
NOT_EXPORTED = ("description", "content_hash")

# Neo4j relationship -> OWL object property; CHILD_OF asserts the sub-property of each
# `via` option instead (childOf follows by rdfs:subPropertyOf). USES (ThreatGroup) and
# DESCRIBES (Card) are not exported.
RELATIONSHIPS: dict[tuple[str, str, str], URIRef] = {
    ("Technique", "IN_TACTIC", "Tactic"): WKG.inTactic,
    ("Technique", "SUBTECHNIQUE_OF", "Technique"): WKG.subTechniqueOf,
    ("Technique", "MITIGATED_BY", "Mitigation"): WKG.mitigatedBy,
    ("Rule", "CHILD_OF", "Rule"): WKG.childOf,
    ("Rule", "DETECTS", "Technique"): WKG.detects,
    ("Runbook", "COVERS", "Rule"): WKG.coversRule,
    ("Runbook", "COVERS", "Technique"): WKG.coversTechnique,
    ("Host", "RUNS_AGENT", "Agent"): WKG.runsAgent,
    ("Host", "OWNED_BY", "Team"): WKG.ownedBy,
    ("Alert", "RAISED_ON", "Host"): WKG.raisedOn,
    ("Alert", "TRIGGERED_BY", "Rule"): WKG.triggeredBy,
}
VIA = {"if_sid": WKG.ifSidChildOf, "if_matched_sid": WKG.ifMatchedSidChildOf}


class OwlError(RuntimeError):
    """The export or the reasoning cannot go on; the message says why."""


# --- IRIs ---------------------------------------------------------------------------


def iri(label: str, node_id) -> URIRef:
    """`Rule`, 5712 -> <…/id/Rule/5712>: the typed graph id (kg.ontology.entity_id)."""
    return URIRef(f"{ID}{label}/{quote(str(node_id), safe='/')}")


def entity(node) -> str:
    """<…/id/Rule/5712> -> `Rule:5712`; other IRIs as prefixed names."""
    text = str(node)
    if text.startswith(DATASET):
        return "dataset:" + text.removeprefix(DATASET)
    if text.startswith(ID):
        label, _, rest = text.removeprefix(ID).partition("/")
        return f"{label}:{unquote(rest)}"
    for name, ns in DISPLAY.items():
        if text.startswith(str(ns)):
            return (
                text.removeprefix(str(ns))
                if name == "wkg"
                else f"{name}:{text.removeprefix(str(ns))}"
            )
    return f"<{text}>"


def dataset(source: str, version: str) -> URIRef:
    """The source dataset of a node: its Neo4j `source` and `source_version`."""
    return URIRef(DATASET + re.sub(r"[^A-Za-z0-9.]+", "-", f"{source} {version}"))


def is_individual(node) -> bool:
    return isinstance(node, URIRef) and str(node).startswith(ID)


# --- export: graph -> A-box -------------------------------------------------------------

SCOPE_RULES = """
MATCH (r:Rule)
WHERE EXISTS { (:Alert)-[:TRIGGERED_BY]->(r) } OR EXISTS { (:Runbook)-[:COVERS]->(r) }
MATCH (r)-[:CHILD_OF*0..]->(x:Rule)
RETURN DISTINCT x.id AS id
"""
SCOPE_TECHNIQUES = """
MATCH (t:Technique)
WHERE EXISTS { MATCH (r:Rule)-[:DETECTS]->(t) WHERE r.id IN $rules }
   OR EXISTS { (:Runbook)-[:COVERS]->(t) }
RETURN t.id AS id
"""


def scope(graph) -> dict[str, list | None]:
    """Ids of the nodes in the A-box per label; None: every node of the label."""
    q = graph.query
    rules = sorted(r["id"] for r in q(SCOPE_RULES))
    seed = {r["id"] for r in q(SCOPE_TECHNIQUES, {"rules": rules})}
    tops = seed | {
        r["id"]
        for r in q(
            "MATCH (t:Technique)-[:SUBTECHNIQUE_OF]->(p:Technique) "
            "WHERE t.id IN $ids RETURN p.id AS id",
            {"ids": sorted(seed)},
        )
    }
    techniques = sorted(
        tops
        | {
            r["id"]
            for r in q(
                "MATCH (s:Technique)-[:SUBTECHNIQUE_OF]->(p:Technique) "
                "WHERE p.id IN $ids RETURN s.id AS id",
                {"ids": sorted(tops)},
            )
        }
    )

    def linked(rel: str, label: str) -> list:
        return sorted(
            r["id"]
            for r in q(
                f"MATCH (t:Technique)-[:{rel}]->(x:{label}) WHERE t.id IN $ids "
                "RETURN DISTINCT x.id AS id",
                {"ids": techniques},
            )
        )

    return {
        "Technique": techniques,
        "Tactic": linked("IN_TACTIC", "Tactic"),
        "Mitigation": linked("MITIGATED_BY", "Mitigation"),
        "Rule": rules,
        "Runbook": None,
        "Team": None,
        "Host": None,
        "Agent": None,
        "Alert": None,
    }


def fetch(graph) -> tuple[dict[str, list[dict]], list[tuple]]:
    """Nodes per label and edges (start label, type, end label, start, end, via) of
    the A-box scope, read through `graph.query` (kg.client.ReadOnlyGraph)."""
    ids = scope(graph)
    nodes = {}
    for label in LABEL_ORDER:
        props = ", ".join(
            f".{p}" for p in ("id", "source", "source_version", *PROPERTIES[label])
        )
        nodes[label] = graph.query(
            f"MATCH (n:{label}) WHERE $ids IS NULL OR n.id IN $ids RETURN n {{{props}}} AS n",
            {"ids": ids[label]},
        )
        nodes[label] = [r["n"] for r in nodes[label]]
    edges = []
    for start, rel, end in RELATIONSHIPS:
        via = ", r.via AS via" if rel == "CHILD_OF" else ", null AS via"
        rows = graph.query(
            f"MATCH (a:{start})-[r:{rel}]->(b:{end}) "
            "WHERE ($a IS NULL OR a.id IN $a) AND ($b IS NULL OR b.id IN $b) "
            f"RETURN a.id AS start, b.id AS end{via}",
            {"a": ids[start], "b": ids[end]},
        )
        edges += [(start, rel, end, r["start"], r["end"], r["via"]) for r in rows]
    return nodes, edges


def _values(value) -> list:
    if value is None:
        return []
    return list(value) if isinstance(value, list | tuple) else [value]


def typed(value, datatype: URIRef | None, where: str):
    """A Python value as the RDF term of `datatype`; OwlError on the wrong type."""
    if datatype is None:
        if not isinstance(value, str) or not value.startswith("https://"):
            raise OwlError(f"{where}: expected an https URL, got {value!r}")
        return URIRef(value)
    if datatype == STRING:
        if not isinstance(value, str):
            raise OwlError(f"{where}: expected a string, got {type(value).__name__}")
        return Literal(value)
    if datatype == BOOLEAN:
        if not isinstance(value, bool):
            raise OwlError(f"{where}: expected a boolean, got {type(value).__name__}")
        return Literal(value)
    if datatype == DATETIME:
        try:
            datetime.fromisoformat(value)
        except (TypeError, ValueError) as e:
            raise OwlError(f"{where}: not an ISO date-time: {value!r}") from e
        return Literal(value, datatype=DATETIME)
    low, high = INTEGER_RANGE[datatype]
    if (
        not isinstance(value, int)
        or isinstance(value, bool)
        or value < low
        or (high is not None and value > high)
    ):
        raise OwlError(
            f"{where}: {value!r} is not an {datatype.removeprefix(str(XSD))}"
        )
    return Literal(str(value), datatype=datatype)


def build(nodes: dict[str, list[dict]], edges: list[tuple]) -> Graph:
    """The A-box graph of fetched nodes and edges."""
    g = Graph()
    sources = {}
    for label in LABEL_ORDER:
        for row in nodes.get(label, []):
            s = iri(label, row["id"])
            g.add((s, RDF.type, WKG[label]))
            g.add((s, WKG.identifier, Literal(str(row["id"]))))
            if label in LABEL_IS_ID:
                g.add((s, RDFS.label, Literal(str(row["id"]))))
            for prop, (predicate, datatype) in PROPERTIES[label].items():
                for value in _values(row.get(prop)):
                    g.add((s, predicate, typed(value, datatype, f"{label}.{prop}")))
            if not row.get("source") or not row.get("source_version"):
                raise OwlError(f"{label} {row['id']}: no source/source_version")
            source = dataset(row["source"], row["source_version"])
            sources[source] = (row["source"], row["source_version"])
            g.add((s, PROV.wasDerivedFrom, source))
    for source, (name, version) in sources.items():
        g.add((source, RDF.type, PROV.Entity))
        g.add((source, RDFS.label, Literal(f"{name} {version}")))
        g.add((source, WKG.sourceName, Literal(name)))
        g.add((source, WKG.sourceVersion, Literal(version)))
    for start, rel, end, a, b, via in edges:
        predicates = [VIA[v] for v in via or ()] or [RELATIONSHIPS[(start, rel, end)]]
        for predicate in predicates:
            g.add((iri(start, a), predicate, iri(end, b)))
    return g


def export(graph) -> Graph:
    return build(*fetch(graph))


# --- Turtle with a fixed order ----------------------------------------------------------

PREFIXES = (
    ("wkg", str(WKG)),
    ("rdf", str(RDF)),
    ("rdfs", str(RDFS)),
    ("xsd", str(XSD)),
    ("prov", str(PROV)),
    *((label, f"{ID}{label}/") for label in LABEL_ORDER),
    ("dataset", DATASET),
)
_LOCAL = re.compile(r"[A-Za-z0-9_](?:[A-Za-z0-9_.-]*[A-Za-z0-9_-])?")
_ESCAPES = {"\\": "\\\\", '"': '\\"', "\n": "\\n", "\r": "\\r", "\t": "\\t"}


def _ref(node) -> str:
    text = str(node)
    for name, ns in PREFIXES:
        local = text.removeprefix(ns)
        if text.startswith(ns) and _LOCAL.fullmatch(local):
            return f"{name}:{local}"
    return f"<{text}>"


def _term(node) -> str:
    if not isinstance(node, Literal):
        return _ref(node)
    if node.datatype == BOOLEAN:
        return str(node)
    text = "".join(
        _ESCAPES.get(c, f"\\u{ord(c):04X}" if ord(c) < 0x20 else c) for c in str(node)
    )
    if node.datatype in (None, STRING):
        return f'"{text}"'
    return f'"{text}"^^{_ref(node.datatype)}'


def _subject_key(node) -> tuple:
    text = str(node)
    if text.startswith(DATASET) or not text.startswith(ID):
        return (len(LABEL_ORDER), 0, text)
    label, _, rest = text.removeprefix(ID).partition("/")
    rank = LABEL_ORDER.index(label) if label in LABEL_ORDER else len(LABEL_ORDER)
    node_id = unquote(rest)
    return (rank, int(node_id) if label == "Rule" else 0, node_id)


def _predicate_key(p) -> tuple:
    first = {RDF.type: 0, RDFS.label: 1, WKG.identifier: 2}
    return (first.get(p, 4 if p == PROV.wasDerivedFrom else 3), _ref(p))


def dumps(g: Graph, header: str = "") -> str:
    """Turtle with prefixes, subjects, predicates and objects in a fixed order."""
    lines = [f"# {line}".rstrip() for line in header.splitlines()]
    lines += [f"@prefix {name}: <{ns}> ." for name, ns in PREFIXES] + [""]
    for s in sorted(set(g.subjects()), key=_subject_key):
        predicates = sorted(set(g.predicates(s)), key=_predicate_key)
        parts = []
        for p in predicates:
            objects = ", ".join(sorted(_term(o) for o in g.objects(s, p)))
            parts.append(f"{'a' if p == RDF.type else _ref(p)} {objects}")
        lines.append(f"{_ref(s)} " + " ;\n    ".join(parts) + " .")
    return "\n".join(lines) + "\n"


def abox_header(g: Graph) -> str:
    counts = Counter(
        entity(o) for s, o in g.subject_objects(RDF.type) if is_individual(s)
    )
    per_label = ", ".join(f"{label} {counts.get(label, 0)}" for label in LABEL_ORDER)
    return (
        "A-box of the lab subgraph for the T-box wazuh-kg.ttl (docs/ontology.md).\n"
        "Generated by `uv run kg owl export` from the Neo4j graph (read-only): the same\n"
        "graph gives the same bytes. Do not edit.\n"
        f"Individuals: {per_label}; triples: {len(g)}"
    )


# --- reasoning -----------------------------------------------------------------------------


@dataclass
class Closure:
    graph: Graph  # T-box + A-box + inferred, without owlrl's error notes
    asserted: set
    errors: list[str]  # owlrl inconsistency messages
    seconds: float

    def inferred(self) -> set:
        return set(self.graph) - self.asserted

    def holds(self, triple: tuple) -> bool:
        return triple in self.graph


def load(*paths: Path) -> Graph:
    g = Graph()
    for path in paths:
        g.parse(path, format="turtle")
    return g


def reason(*graphs: Graph) -> Closure:
    """OWL 2 RL closure (owlrl) of the union of `graphs`."""
    g = Graph()
    for part in graphs:
        g += part
    asserted = set(g)
    start = time.perf_counter()
    owlrl.DeductiveClosure(owlrl.OWLRL_Semantics).expand(g)
    seconds = time.perf_counter() - start
    errors = sorted(str(m) for m in g.objects(None, ERR.error))
    for note in list(g.subjects(RDF.type, ERR.ErrorMessage)):
        g.remove((note, None, None))
    return Closure(g, asserted, errors, seconds)


_NAME = re.compile(r"^#\s*name:\s*([a-z0-9_]+)\s*$")


def named_queries(path: Path = QUERIES_FILE) -> dict[str, str]:
    """`# name: x` header -> SPARQL query, in file order."""
    queries: dict[str, list[str]] = {}
    current = None
    for line in path.read_text().splitlines():
        if match := _NAME.match(line.strip()):
            current = match.group(1)
            if current in queries:
                raise ValueError(f"{path.name}: duplicate query name {current}")
            queries[current] = []
        elif current and not line.lstrip().startswith("#"):
            queries[current].append(line)
    return {name: "\n".join(body).strip() for name, body in queries.items()}


def select(g: Graph, query: str) -> list[dict]:
    rows = []
    for row in g.query(query, initNs=NAMESPACES):
        rows.append({str(k): v for k, v in row.asdict().items()})
    return rows


def checks(closure: Closure) -> dict[str, list[dict]]:
    """The closed-world checks: name -> violating rows (none on a valid A-box)."""
    return {
        name: select(closure.graph, query)
        for name, query in named_queries().items()
        if name != GAP_QUERY
    }


def gap(closure: Closure) -> list[tuple[str, int]]:
    """(technique, alerts) evidenced by alerts and covered by no runbook."""
    rows = select(closure.graph, named_queries()[GAP_QUERY])
    return [(str(r["technique"]), int(r["alerts"])) for r in rows]


def counts(closure: Closure) -> dict:
    """Asserted and inferred A-box triples per predicate and inferred types per named
    class; apart (bookkeeping): reflexive owl:sameAs, types owl:Thing and anonymous
    class expressions (blank nodes), and inferences about the T-box itself."""
    asserted = Counter(p for s, p, _ in closure.asserted if is_individual(s))
    inferred, types = Counter(), Counter()
    reflexive = trivial_types = schema = 0
    for s, p, o in closure.inferred():
        if p == OWL.sameAs and s == o:
            reflexive += 1
        elif not is_individual(s):
            schema += 1
        elif p == RDF.type and (isinstance(o, BNode) or o == OWL.Thing):
            trivial_types += 1
        else:
            inferred[p] += 1
            if p == RDF.type:
                types[o] += 1
    return {
        "asserted": asserted,
        "inferred": inferred,
        "types": types,
        "reflexive_same_as": reflexive,
        "trivial_types": trivial_types,
        "schema": schema,
    }


# --- worked examples ----------------------------------------------------------------------


@dataclass
class Example:
    title: str
    asserted: list[tuple]  # input facts, each must be in the A-box
    inferred: list[tuple[tuple, str]]  # (triple, axiom and OWL 2 RL rule)
    status: str = ""  # ok | skipped | FAILED

    def check(self, closure: Closure) -> "Example":
        if not all(t in closure.asserted for t in self.asserted):
            self.status = "skipped (inputs not in the A-box)"
        elif all(
            closure.holds(t) and t not in closure.asserted for t, _ in self.inferred
        ):
            self.status = "ok"
        else:
            self.status = "FAILED"
        return self


def lab_alert(closure: Closure, host: str, rule: int) -> URIRef | None:
    """The first alert (by time, then id) of `rule` raised on `host`."""
    rows = select(
        closure.graph,
        f"""SELECT ?a WHERE {{
              ?a wkg:raisedOn <{iri("Host", host)}> ;
                 wkg:triggeredBy <{iri("Rule", rule)}> ;
                 wkg:timestamp ?t ; wkg:identifier ?id .
            }} ORDER BY ?t ?id LIMIT 1""",
    )
    return rows[0]["a"] if rows else None


def examples(closure: Closure) -> list[Example]:
    rb, t1110, t1110_001 = (
        iri("Runbook", "runbooks/ssh-bruteforce"),
        iri("Technique", "T1110"),
        iri("Technique", "T1110.001"),
    )
    jump, infra, ta0006 = (
        iri("Host", "lab-jump-01"),
        iri("Team", "Infrastructure team"),
        iri("Tactic", "TA0006"),
    )
    r5763, r5760, r5716, r5700 = (iri("Rule", r) for r in (5763, 5760, 5716, 5700))
    alert = lab_alert(closure, "lab-jump-01", 5760) or iri("Alert", "none")
    found = [
        Example(
            "(a) A runbook for a technique covers its sub-techniques",
            [(rb, WKG.coversTechnique, t1110), (t1110_001, WKG.subTechniqueOf, t1110)],
            [
                (
                    (t1110, WKG.hasSubTechnique, t1110_001),
                    "hasSubTechnique owl:inverseOf subTechniqueOf (prp-inv)",
                ),
                (
                    (rb, WKG.coversTechnique, t1110_001),
                    "coversTechnique ∘ hasSubTechnique → coversTechnique (prp-spo2)",
                ),
            ],
        ),
        Example(
            "(b) An SSH password-guessing alert on lab-jump-01 evidences T1110.001 and TA0006",
            [
                (alert, WKG.triggeredBy, r5760),
                (r5760, WKG.detects, t1110_001),
                (t1110_001, WKG.inTactic, ta0006),
            ],
            [
                (
                    (alert, WKG.evidences, t1110_001),
                    "triggeredBy ∘ detects → evidences (prp-spo2)",
                ),
                (
                    (alert, WKG.evidencesTactic, ta0006),
                    "evidences ∘ inTactic → evidencesTactic (prp-spo2, on an inferred triple)",
                ),
            ],
        ),
        Example(
            "(c) The same alert is routed to the team that owns its host",
            [(alert, WKG.raisedOn, jump), (jump, WKG.ownedBy, infra)],
            [
                (
                    (alert, WKG.routedTo, infra),
                    "raisedOn ∘ ownedBy → routedTo (prp-spo2)",
                )
            ],
        ),
        Example(
            "(d) Rule ancestry is transitive",
            [
                (r5763, WKG.ifMatchedSidChildOf, r5760),
                (r5760, WKG.ifSidChildOf, r5716),
                (r5716, WKG.ifSidChildOf, r5700),
            ],
            [
                (
                    (r5763, WKG.childOf, r5760),
                    "ifMatchedSidChildOf ⊑ childOf (prp-spo1)",
                ),
                ((r5763, WKG.descendantOf, r5760), "childOf ⊑ descendantOf (prp-spo1)"),
                (
                    (r5763, WKG.descendantOf, r5716),
                    "descendantOf is transitive (prp-trp)",
                ),
                (
                    (r5763, WKG.descendantOf, r5700),
                    "descendantOf is transitive (prp-trp)",
                ),
            ],
        ),
        Example(
            "(e) Classification and an inverse",
            [
                (t1110_001, RDF.type, WKG.Technique),
                (t1110_001, WKG.isSubtechnique, Literal(True)),
                (jump, WKG.ownedBy, infra),
            ],
            [
                (
                    (t1110_001, RDF.type, WKG.SubTechnique),
                    "SubTechnique ≡ Technique ⊓ (isSubtechnique value true) (cls-hv2, cls-int1, cax-eqc)",
                ),
                (
                    (t1110_001, RDF.type, WKG.AdversaryBehavior),
                    "SubTechnique ⊑ Technique ⊑ AdversaryBehavior (cax-sco)",
                ),
                ((infra, WKG.owns, jump), "owns owl:inverseOf ownedBy (prp-inv)"),
            ],
        ),
    ]
    return [e.check(closure) for e in found]


# --- synthetic violations ---------------------------------------------------------------------

SYNTHETIC = {
    "An alert triggered by two different rules (triggeredBy is functional)": """
        @prefix wkg: <https://lab.example/wazuh-kg/ontology#> .
        @prefix Alert: <https://lab.example/wazuh-kg/id/Alert/> .
        @prefix Rule: <https://lab.example/wazuh-kg/id/Rule/> .
        @prefix Host: <https://lab.example/wazuh-kg/id/Host/> .
        Alert:synthetic-1 a wkg:Alert ; wkg:identifier "synthetic-1" ;
            wkg:raisedOn Host:lab-jump-01 ; wkg:triggeredBy Rule:5710, Rule:5760 .
        Host:lab-jump-01 a wkg:Host ; wkg:identifier "lab-jump-01" .
        Rule:5710 a wkg:Rule ; wkg:identifier "5710" .
        Rule:5760 a wkg:Rule ; wkg:identifier "5760" .
    """,
    "An individual typed both AdversaryBehavior and Countermeasure "
    "(a coversRule edge that points at a technique)": """
        @prefix wkg: <https://lab.example/wazuh-kg/ontology#> .
        @prefix Technique: <https://lab.example/wazuh-kg/id/Technique/> .
        @prefix Tactic: <https://lab.example/wazuh-kg/id/Tactic/> .
        @prefix Runbook: <https://lab.example/wazuh-kg/id/Runbook/> .
        Technique:T1110 a wkg:Technique ; wkg:identifier "T1110" ;
            wkg:inTactic Tactic:TA0006 .
        Tactic:TA0006 a wkg:Tactic ; wkg:identifier "TA0006" .
        Runbook:synthetic a wkg:Runbook ; wkg:identifier "synthetic" ;
            wkg:coversRule Technique:T1110 .
    """,
}


def synthetic(tbox: Graph) -> list[dict]:
    """Each synthetic A-box with the T-box: owlrl's errors and the failing checks."""
    out = []
    for title, ttl in SYNTHETIC.items():
        closure = reason(tbox, Graph().parse(data=ttl, format="turtle"))
        failed = {name: rows for name, rows in checks(closure).items() if rows}
        out.append(
            {
                "title": title,
                "input": textwrap.dedent(ttl).strip(),
                "errors": closure.errors,
                "checks": failed,
            }
        )
    return out


# --- report -----------------------------------------------------------------------------------


def _short(term) -> str:
    if isinstance(term, Literal):
        return _term(term)
    return entity(term)


def _row(row: dict) -> str:
    """A check's violating row: `a owl:sameAs b`, else its values in order."""
    if set(row) == {"a", "b"}:
        return f"{_short(row['a'])} owl:sameAs {_short(row['b'])}"
    return " ".join(_short(v) for v in row.values())


def _triple(t: tuple) -> str:
    s, p, o = t
    return f"`{_short(s)} {'a' if p == RDF.type else _short(p)} {_short(o)}`"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()[:12]


@dataclass
class Result:
    closure: Closure
    tbox: Graph
    abox: Graph
    checks: dict[str, list[dict]]
    gap: list[tuple[str, int]]
    examples: list[Example]
    synthetic: list[dict]
    tbox_path: Path = TBOX_FILE
    abox_path: Path = ABOX_FILE
    cross_check: list[dict] | None = None  # Cypher finding rows, when run
    problems: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return not self.problems


def run(
    tbox_path: Path = TBOX_FILE,
    abox_path: Path = ABOX_FILE,
    findings: Callable[[], list[dict]] | None = None,
) -> Result:
    """Reason over T-box + A-box; `findings` returns the Cypher rows of
    detected_technique_without_runbook for the cross-check (None: skip it)."""
    tbox, abox = load(tbox_path), load(abox_path)
    closure = reason(tbox, abox)
    result = Result(
        closure, tbox, abox, checks(closure), gap(closure), examples(closure),
        synthetic(tbox), tbox_path, abox_path,
    )  # fmt: skip
    if closure.errors:
        result.problems.append(f"{len(closure.errors)} OWL RL inconsistencies")
    for name, rows in result.checks.items():
        if rows:
            result.problems.append(f"check {name}: {len(rows)} violations")
    for example in result.examples:
        if example.status == "FAILED":
            result.problems.append(f"example {example.title}: not inferred")
    if findings is not None:
        result.cross_check = findings()
        cypher = [(r["technique"], r["alerts"]) for r in result.cross_check]
        if cypher != result.gap:
            result.problems.append("gap query differs from the Cypher finding")
    return result


def _version(g: Graph) -> str:
    return str(next(g.objects(None, OWL.versionInfo), "?"))


def render(result: Result) -> str:
    c = result.closure
    n = counts(c)
    individuals = Counter(
        entity(o) for s, o in result.abox.subject_objects(RDF.type) if is_individual(s)
    )
    out = [
        "# Inference report: OWL 2 RL over the lab A-box",
        "",
        "Generated by `uv run kg owl reason` (offline: T-box + A-box files, no Neo4j, no",
        "LLM). Same inputs, same bytes. Schema and modelling choices:",
        "[docs/ontology.md](../../docs/ontology.md#conceptual-model-owl),",
        "[D40](../../docs/decisions.md#d40-a-formal-owl-2-layer-over-ontology-v1).",
        "",
        "| Input | |",
        "|---|---|",
        f"| T-box | `{result.tbox_path.name}` {_version(result.tbox)}, {len(result.tbox)} triples, sha256 `{_sha(result.tbox_path)}` |",
        f"| A-box | `{result.abox_path.name}`, {len(result.abox)} triples, sha256 `{_sha(result.abox_path)}` |",
        f"| Individuals | {', '.join(f'{k} {individuals[k]}' for k in LABEL_ORDER)} |",
        f"| Reasoner | owlrl {owlrl.__version__} (OWL 2 RL), rdflib {rdflib.__version__} |",
        "",
        "## Consistency",
        "",
        f"- OWL RL inconsistencies (disjointness, irreflexivity, datatypes): **{len(c.errors)}**",
    ]
    out += [f"  - {e}" for e in c.errors[:10]]
    out += [
        "- Closed-world checks over the closure ([owl-queries.rq](owl-queries.rq)):",
        "",
        "| Check | Violations |",
        "|---|---:|",
    ]
    out += [f"| `{name}` | {len(rows)} |" for name, rows in result.checks.items()]
    out += [
        "",
        "## Inferred triples",
        "",
        f"Closure: {len(c.graph)} triples, {len(c.inferred())} of them inferred. The tables",
        "count inferred triples about A-box individuals; the bookkeeping below is not in them.",
        "",
        "| Property | Asserted | Inferred |",
        "|---|---:|---:|",
    ]
    for p in sorted(
        set(n["asserted"]) | set(n["inferred"]),
        key=lambda p: (-n["inferred"][p], entity(p)),
    ):
        if n["inferred"][p]:
            out.append(f"| `{entity(p)}` | {n['asserted'][p]} | {n['inferred'][p]} |")
    out += [
        f"| **total** | {sum(n['asserted'].values())} | {sum(n['inferred'].values())} |",
        "",
        "| Inferred `rdf:type` | Individuals |",
        "|---|---:|",
    ]
    out += [
        f"| `{entity(k)}` | {v} |"
        for k, v in sorted(n["types"].items(), key=lambda kv: (-kv[1], entity(kv[0])))
    ]
    out += [
        "",
        "Bookkeeping: "
        f"{n['reflexive_same_as']} reflexive `owl:sameAs` (`x owl:sameAs x`, rule eq-ref), "
        f"{n['trivial_types']} types `owl:Thing` or an anonymous class expression (the "
        "restrictions in SubTechnique's definition and Alert's cardinalities), and "
        f"{n['schema']} inferred triples about the T-box itself.",
        "",
        "## Worked examples",
        "",
        "Rule names are those of the OWL 2 RL rule set",
        "(https://www.w3.org/TR/owl2-profiles/#Reasoning_in_OWL_2_RL_and_RDF_Graphs_using_Rules).",
    ]
    for e in result.examples:
        out += [
            "",
            f"### {e.title}",
            "",
            f"Status: {e.status}",
            "",
            "| | Triple | Axiom (rule) |",
            "|---|---|---|",
        ]
        out += [f"| asserted | {_triple(t)} | |" for t in e.asserted]
        out += [f"| inferred | {_triple(t)} | {why} |" for t, why in e.inferred]
    out += [
        "",
        "### (f) Techniques evidenced by lab alerts and covered by no runbook",
        "",
        "SPARQL `evidenced_technique_without_runbook` over the closure: `evidences` and the",
        "inherited `coversTechnique` are inferred, the `FILTER NOT EXISTS` is a closed-world",
        "step. Compared row by row with the Cypher finding `detected_technique_without_runbook`.",
        "",
    ]
    if result.cross_check is None:
        out += ["| Technique | Alerts (SPARQL) |", "|---|---:|"]
        out += [f"| {t} | {a} |" for t, a in result.gap]
        out += [
            "",
            "Cross-check not run (`kg owl reason --cross-check` reads the graph).",
        ]
    else:
        cypher = {r["technique"]: r for r in result.cross_check}
        out += [
            "| Technique | Name | Alerts (SPARQL) | Alerts (Cypher) | Same |",
            "|---|---|---:|---:|---|",
        ]
        names = {str(t): str(lbl) for t, lbl in c.graph.subject_objects(RDFS.label)}
        for t, a in result.gap:
            row = cypher.get(t, {})
            same = "yes" if row.get("alerts") == a else "**no**"
            out.append(
                f"| {t} | {names.get(str(iri('Technique', t)), '')} | {a} | {row.get('alerts', '-')} | {same} |"
            )
        for t in sorted(set(cypher) - {t for t, _ in result.gap}):
            out.append(
                f"| {t} | {cypher[t].get('name', '')} | - | {cypher[t]['alerts']} | **no** |"
            )
        same = [(r["technique"], r["alerts"]) for r in result.cross_check] == result.gap
        out += [
            "",
            f"{len(result.gap)} techniques; same rows in the same order: **{'yes' if same else 'no'}**.",
        ]
    out += [
        "",
        "## Constraint violations on synthetic graphs",
        "",
        "Synthetic A-boxes (not lab data), each reasoned with the T-box; both are caught.",
    ]
    for s in result.synthetic:
        out += [
            "",
            f"### Synthetic: {s['title']}",
            "",
            "```turtle",
            s["input"],
            "```",
            "",
        ]
        out += [f"- owlrl: {e}" for e in s["errors"]] or ["- owlrl: no error"]
        out += [
            f"- check `{k}`: {'; '.join(_row(r) for r in rows)}"
            for k, rows in s["checks"].items()
        ]
    out += ["", "## OWL 2 DL check (recorded)", ""]
    if DL_CHECK_FILE.is_file():
        out += [
            f"Output of `kg/scripts/owl-dl-check.sh` ([{DL_CHECK_FILE.name}]({DL_CHECK_FILE.name})),",
            "not run by this command:",
            "",
            "```text",
            DL_CHECK_FILE.read_text().rstrip(),
            "```",
        ]
    else:
        out.append("Not recorded (`kg/scripts/owl-dl-check.sh` writes it).")
    out += [
        "",
        f"Result: **{'ok' if result.ok else 'problems: ' + '; '.join(result.problems)}**",
        "",
    ]
    return "\n".join(out)
