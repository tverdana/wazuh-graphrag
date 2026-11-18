"""OKF runbooks in knowledge/ -> Runbook nodes and COVERS edges.

Concepts are read with wazuh_mcp.knowledge.load_bundle, the parser behind the
assistant's knowledge tools, so node ids are the same concept ids
(runbooks/ssh-bruteforce). COVERS comes only from explicit front matter:
`wazuh_rules` (rule ids) and `mitre_techniques` (ATT&CK ids); a revoked ATT&CK
id follows its revoked-by replacement, like the rules' DETECTS. Ids that are not
in the graph are reported, never created. The source version is a SHA-256 over
the runbook files.
"""

import hashlib
import json
from pathlib import Path

from wazuh_mcp.knowledge import Concept, bundle_root, load_bundle, trust_tier

from kg.etl import GraphData, LoadError, LoadReport, attack, rules, write_graph
from kg.writer import GraphWriter, Nodes, Rels

SOURCE = "okf/knowledge"


def load(writer: GraphWriter, root: Path | None = None) -> LoadReport:
    rule_ids = writer.ids("Rule", rules.SOURCE)
    technique_ids = writer.ids("Technique", attack.SOURCE)
    if not rule_ids or not technique_ids:
        raise LoadError(
            "rules or techniques missing in the graph; "
            "run `uv run kg load attack` and `uv run kg load rules` first"
        )
    concepts = [c for c in load_bundle(root or bundle_root()) if is_runbook(c)]
    data = parse_runbooks(
        concepts, rule_ids, technique_ids, attack.cached_inactive_techniques()
    )
    return write_graph(writer, "runbooks", data, SOURCE, bundle_version(concepts))


def is_runbook(concept: Concept) -> bool:
    return str(concept.frontmatter.get("type", "")).lower() == "runbook"


def bundle_version(concepts: list[Concept]) -> str:
    digest = hashlib.sha256()
    for concept in sorted(concepts, key=lambda c: c.id):
        meta = json.dumps(concept.frontmatter, sort_keys=True, default=str)
        digest.update(f"{concept.id}\n{meta}\n{concept.body}\n".encode())
    return f"sha256:{digest.hexdigest()[:12]}"


def _id_list(concept: Concept, key: str, kind: type) -> list:
    values = concept.frontmatter.get(key)
    if values is None:
        return []
    if not isinstance(values, list) or not all(isinstance(v, kind) for v in values):
        raise LoadError(f"{concept.path}: `{key}` must be a list of {kind.__name__}")
    return values


def parse_runbooks(
    concepts: list[Concept],
    rule_ids: set[int],
    technique_ids: set[str],
    inactive: attack.Inactive | None = None,
) -> GraphData:
    inactive = inactive or attack.Inactive({}, {})
    data = GraphData()
    rows, covers_rule, covers_technique = [], [], []
    for concept in sorted(concepts, key=lambda c: c.id):
        meta = concept.frontmatter
        rows.append(
            {
                "id": concept.id,
                "title": meta.get("title"),
                "description": meta.get("description"),
                "path": concept.path,
                "tags": [str(t) for t in meta.get("tags") or []],
                "status": meta.get("status"),
                "trust": trust_tier(meta),
            }
        )
        for rule_id in dict.fromkeys(_id_list(concept, "wazuh_rules", int)):
            if rule_id in rule_ids:
                covers_rule.append((concept.id, rule_id, {}))
            else:
                data.unresolved.setdefault(f"rule {rule_id}", []).append(concept.id)
                data.reasons[f"rule {rule_id}"] = "not in the Wazuh ruleset"
        covers_technique += attack.technique_edges(
            concept.id,
            _id_list(concept, "mitre_techniques", str),
            technique_ids,
            inactive,
            data,
        )
    for ref in data.unresolved:
        if not ref.startswith("rule "):
            data.reasons[ref] = inactive.reasons.get(ref, "not in ATT&CK")
    data.nodes = [Nodes("Runbook", rows)]
    data.rels = [
        Rels("Runbook", "COVERS", "Rule", covers_rule),
        Rels("Runbook", "COVERS", "Technique", covers_technique),
    ]
    return data
