"""Ontology v1: labels, relationship triples and the Cypher files that define them.

kg/ontology/schema.cypher holds the constraints and indexes, kg/ontology/validate.cypher
the integrity rules Community cannot enforce (must return 0 rows) and
kg/ontology/findings.cypher the security findings (expected rows: coverage gaps).
docs/ontology.md describes them.
Labels and relationship types are interpolated into Cypher by the writer, so
only the names listed here are accepted.
"""

import re
from pathlib import Path

ONTOLOGY_DIR = Path(__file__).resolve().parents[1] / "ontology"
SCHEMA_FILE = ONTOLOGY_DIR / "schema.cypher"
VALIDATE_FILE = ONTOLOGY_DIR / "validate.cypher"
FINDINGS_FILE = ONTOLOGY_DIR / "findings.cypher"

# Loaded in stage 1a
STATIC_LABELS = ("Technique", "Tactic", "Mitigation", "ThreatGroup", "Rule", "Runbook")
# Stage 1b
RUNTIME_LABELS = ("Host", "Agent", "Team", "Alert")
# Stage 2a: text cards with embeddings (kg.corpus, kg.etl.cards)
RETRIEVAL_LABELS = ("Card",)
LABELS = STATIC_LABELS + RUNTIME_LABELS + RETRIEVAL_LABELS
# what a Card may describe (kg.corpus.ENTITY_LABELS)
DESCRIBED_LABELS = (
    "Host",
    "Team",
    "Agent",
    "Rule",
    "Technique",
    "Tactic",
    "Mitigation",
    "Runbook",
)

RELATIONSHIPS = (
    ("Technique", "IN_TACTIC", "Tactic"),
    ("Technique", "SUBTECHNIQUE_OF", "Technique"),
    ("Technique", "MITIGATED_BY", "Mitigation"),
    ("ThreatGroup", "USES", "Technique"),
    ("Rule", "CHILD_OF", "Rule"),
    ("Rule", "DETECTS", "Technique"),
    ("Runbook", "COVERS", "Rule"),
    ("Runbook", "COVERS", "Technique"),
    ("Host", "RUNS_AGENT", "Agent"),
    ("Host", "OWNED_BY", "Team"),
    ("Alert", "RAISED_ON", "Host"),
    ("Alert", "TRIGGERED_BY", "Rule"),
    *(("Card", "DESCRIBES", label) for label in DESCRIBED_LABELS),
)


def entity_id(label: str, node_id) -> str:
    """Typed graph id: `id` is unique per label only (Rule 5712, Host lab-db-01)."""
    return f"{label}:{node_id}"


def parse_entity_id(eid: str) -> tuple[str, object]:
    """`Rule:5712` -> ("Rule", 5712); Rule ids are integers in the graph."""
    label, sep, node_id = eid.partition(":")
    if not sep or label not in DESCRIBED_LABELS or not node_id:
        raise ValueError(f"not an entity id: {eid!r}")
    return label, int(node_id) if label == "Rule" else node_id


_NAME = re.compile(r"^//\s*name:\s*([a-z0-9_]+)\s*$")


def _code_lines(text: str) -> list[str]:
    """Lines without `//` comment lines; keeps `// name:` headers."""
    return [
        line
        for line in text.splitlines()
        if not line.lstrip().startswith("//") or _NAME.match(line.strip())
    ]


def statements(path: Path = SCHEMA_FILE) -> list[str]:
    """The `;`-terminated statements of a Cypher file, comments and `;` removed."""
    text = "\n".join(_code_lines(path.read_text())) + "\n"
    parts = (s.strip().removesuffix(";").strip() for s in text.split(";\n"))
    return [s for s in parts if s]


def named_queries(path: Path = VALIDATE_FILE) -> dict[str, str]:
    """`// name: x` header -> query, in file order."""
    queries: dict[str, str] = {}
    for stmt in statements(path):
        header, _, body = stmt.partition("\n")
        match = _NAME.match(header.strip())
        if not match:
            raise ValueError(
                f"{path.name}: query without a `// name:` header: {stmt!r}"
            )
        if match.group(1) in queries:
            raise ValueError(f"{path.name}: duplicate query name {match.group(1)}")
        queries[match.group(1)] = body.strip()
    return queries
