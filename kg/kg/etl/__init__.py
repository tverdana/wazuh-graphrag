"""Loaders of the static knowledge layer: ATT&CK, the Wazuh ruleset, OKF runbooks.

Each loader parses its source into GraphData (pure functions, unit-tested on
fixtures) and writes it with GraphWriter: node sets first, then relationship
sets. Nothing that fails to resolve is invented; it is counted in `skipped` or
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
    remapped: dict[str, list] = field(
        default_factory=dict
    )  # "old -> new" -> referenced by


@dataclass
class LoadReport:
    name: str
    source: str
    source_version: str
    data: GraphData
    changes: list[tuple[str, int, Changes]] = field(default_factory=list)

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
        changes = writer.upsert_nodes(nodes, source, source_version)
        report.changes.append((nodes.label, len(nodes.rows), changes))
    for rels in data.rels:
        changes = writer.sync_rels(rels)
        what = f"({rels.start})-[:{rels.type}]->({rels.end})"
        report.changes.append((what, len(rels.rows), changes))
    return report
