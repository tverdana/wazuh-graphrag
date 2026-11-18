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


# Stage 2b: the properties a generated query may use (the Text2Cypher schema,
# kg.retrieval.text2cypher), per label: name -> type and the value format. Provenance
# (source, source_version, content_hash), STIX ids and urls are left out, and so are
# Alert.dstip/dstport (no alert has them); Card is retrieval-only. A live test checks
# every entry against the graph's valueType().
SCHEMA_PROPERTIES: dict[str, dict[str, str]] = {
    "Technique": {
        "id": "STRING, 'T1110', sub-technique 'T1110.001'",
        "name": "STRING, 'Brute Force'",
        "description": "STRING",
        "platforms": "LIST<STRING>",
        "is_subtechnique": "BOOLEAN",
    },
    "Tactic": {
        "id": "STRING, 'TA0006'",
        "name": "STRING, 'Credential Access'",
        "shortname": "STRING, 'credential-access'",
        "description": "STRING",
        "matrix_order": "INTEGER",
    },
    "Mitigation": {
        "id": "STRING, 'M1036'",
        "name": "STRING, 'Account Use Policies'",
        "description": "STRING",
    },
    "ThreatGroup": {
        "id": "STRING, 'G0007'",
        "name": "STRING, 'APT28'",
        "aliases": "LIST<STRING>",
        "description": "STRING",
    },
    "Rule": {
        "id": "INTEGER, 5712",
        "level": "INTEGER, 0-16",
        "description": "STRING",
        "groups": "LIST<STRING>, e.g. 'sshd', 'authentication_failures'",
        "mitre_ids": "LIST<STRING>, ATT&CK ids as the ruleset names them",
        "status": "STRING, 'enabled' or 'disabled'",
        "filename": "STRING, '0095-sshd_rules.xml'",
        "frequency": "INTEGER, matches needed (correlation rules only)",
        "timeframe": "INTEGER, seconds (correlation rules only)",
        "if_group": "STRING, a rule group",
        "if_matched_group": "STRING, a rule group",
    },
    "Runbook": {
        "id": "STRING, 'runbooks/ssh-bruteforce'",
        "title": "STRING, 'SSH brute force'",
        "description": "STRING",
        "path": "STRING",
        "tags": "LIST<STRING>",
        "status": "STRING",
        "trust": "STRING",
    },
    "Host": {
        "id": "STRING, hostname 'lab-db-01'",
        "role": "STRING",
        "criticality": "STRING, 'high', 'medium' or 'low'",
        "should_be_monitored": "BOOLEAN",
    },
    "Agent": {
        "id": "STRING, Wazuh agent id '002'",
        "name": "STRING, the hostname",
        "status": "STRING, 'active' or 'disconnected'",
        "os": "STRING",
        "version": "STRING",
        "last_keep_alive": "STRING, ISO time",
    },
    "Team": {
        "id": "STRING, the team name 'Database team'",
        "contact": "STRING",
    },
    "Alert": {
        "id": "STRING",
        "timestamp": "STRING, UTC 'YYYY-MM-DDTHH:MM:SS.mmmZ' (string order = time order)",
        "level": "INTEGER, the rule level",
        "agent_id": "STRING, '001'",
        "decoder": "STRING, 'sshd', 'sca', 'sudo', 'web-accesslog', ...",
        "srcip": "STRING",
        "srcport": "INTEGER",
        "srcuser": "STRING",
        "dstuser": "STRING",
        "url": "STRING, path only",
        "http_method": "STRING",
        "http_status": "INTEGER",
        "file_path": "STRING",
        "fim_event": "STRING, 'added', 'modified' or 'deleted'",
    },
}
SCHEMA_REL_PROPERTIES: dict[str, dict[str, str]] = {
    "MITIGATED_BY": {"description": "STRING, how the mitigation applies"},
    "USES": {"description": "STRING, the procedure example"},
    "CHILD_OF": {"via": "LIST<STRING>, 'if_sid' and/or 'if_matched_sid'"},
    "DETECTS": {
        "mapped_from": "STRING, the revoked id the rule names",
        "mapping": "STRING, 'revoked-by'",
    },
}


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
