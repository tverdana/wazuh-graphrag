"""Loaders of the knowledge graph: the static layer (ATT&CK, the Wazuh ruleset,
OKF runbooks), the lab's runtime layer (inventory, agents, alerts) and the
retrieval layer (text cards with embeddings).

Each loader parses its source into GraphData (pure functions, unit-tested on
fixtures) and writes it with GraphWriter: node sets first, then relationship
sets. A runtime part replaces its labels (`replace`): nodes the source no longer
has are deleted; static loaders only report them as stale. Nothing that fails to resolve is invented; it is counted in `skipped` or
listed in `unresolved` for the load report. Revoked ATT&CK ids that follow
their `revoked-by` replacement are listed in `remapped`.
"""

from collections import Counter
from dataclasses import dataclass, field

from kg.writer import COUNTERS, Changes, GraphWriter, Nodes, Rels


class LoadError(RuntimeError):
    """A load cannot run; the message says what to do."""


@dataclass
class GraphData:
    nodes: list[Nodes] = field(default_factory=list)
    rels: list[Rels] = field(default_factory=list)
    skipped: Counter = field(default_factory=Counter)  # reason -> count
    unresolved: dict[str, list] = field(default_factory=dict)  # id -> referenced by
    reasons: dict[str, str] = field(default_factory=dict)  # unresolved id -> why
    # "T1562.001 -> T1685" -> the rules / runbooks that name the revoked id
    remapped: dict[str, list] = field(default_factory=dict)
    rejected: Counter = field(default_factory=Counter)  # "property: reason" -> count
    replace: bool = False  # delete nodes of these labels that the data does not have


@dataclass
class LoadReport:
    name: str
    source: str
    source_version: str
    data: GraphData
    changes: list[tuple[str, int, Changes]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)  # printed under the report

    def counters(self) -> Counter:
        total = Counter(dict.fromkeys(COUNTERS, 0))
        for _, _, changes in self.changes:
            total.update(changes.counters)
        return total


def write_graph(
    writer: GraphWriter, name: str, data: GraphData, source: str, source_version: str
) -> LoadReport:
    report = LoadReport(name, source, source_version, data)
    for nodes in data.nodes:
        deleted = (
            writer.delete_missing(nodes.label, {row["id"] for row in nodes.rows})
            if data.replace
            else Counter()
        )
        changes = writer.upsert_nodes(nodes, source, source_version)
        changes.deleted = deleted["nodes_deleted"]
        changes.counters.update(deleted)
        report.changes.append((nodes.label, len(nodes.rows), changes))
    for rels in data.rels:
        changes = writer.sync_rels(rels)
        what = f"({rels.start})-[:{rels.type}]->({rels.end})"
        report.changes.append((what, len(rels.rows), changes))
    return report
