"""Snapshot files: a graph layer exported to JSON, loaded back without its source.

A snapshot holds parts; a part is the nodes of some labels and the relationships
of some triples, from one source and version, with provenance (`source`,
`source_version`, `content_hash`) left out of the rows. `static_layer` records
the versions of the layers the snapshot's relationships point into; loading
checks them against the graph. One node or relationship per line, so a
committed snapshot diffs well. Used by the runtime layer (kg.etl.runtime) and
the rule layer (kg.etl.rules).
"""

import json
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from kg.etl import GraphData, LoadError
from kg.writer import Nodes, Rels

SNAPSHOT_DIR = Path(__file__).resolve().parents[2] / "data" / "snapshots"
PROVENANCE = ("source", "source_version", "content_hash")

# part name -> (labels, relationship triples), in write order
PartSpec = dict[str, tuple[tuple[str, ...], tuple[tuple[str, str, str], ...]]]


@dataclass
class Part:
    name: str
    source: str
    source_version: str
    data: GraphData


def static_query(labels: tuple[str, ...]) -> str:
    return (
        f"MATCH (n:{'|'.join(labels)}) RETURN DISTINCT head(labels(n)) AS label, "
        "n.source AS source, n.source_version AS version ORDER BY label"
    )


def export(
    graph,
    fmt: str,
    spec: PartSpec,
    static_labels: tuple[str, ...],
    created: bool = True,
) -> dict:
    """The layer as it is in the graph: nodes and relationships per part."""
    parts = []
    for name, (labels, triples) in spec.items():
        nodes, provenance = {}, set()
        for label in labels:
            rows = graph.query(
                f"MATCH (n:{label}) RETURN properties(n) AS p ORDER BY n.id"
            )
            props = [r["p"] for r in rows]
            provenance |= {(p.get("source"), p.get("source_version")) for p in props}
            nodes[label] = [
                {k: v for k, v in sorted(p.items()) if k not in PROVENANCE}
                for p in props
            ]
        if len(provenance) > 1:
            raise LoadError(f"{name}: nodes from several sources {sorted(provenance)}")
        source, version = provenance.pop() if provenance else (None, None)
        rels = []
        for start, rtype, end in triples:
            rows = graph.query(
                f"MATCH (a:{start})-[r:{rtype}]->(b:{end}) "
                "RETURN a.id AS a, b.id AS b, properties(r) AS p ORDER BY a, b"
            )
            rels.append(
                {
                    "start": start,
                    "type": rtype,
                    "end": end,
                    "rows": [[r["a"], r["b"], r["p"]] for r in rows],
                }
            )
        parts.append(
            {
                "name": name,
                "source": source,
                "source_version": version,
                "nodes": nodes,
                "rels": rels,
            }
        )
    doc: dict[str, Any] = {"format": fmt}
    if created:
        doc["created"] = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    doc["static_layer"] = {
        r["label"]: f"{r['source']} {r['version']}"
        for r in graph.query(static_query(static_labels))
    }
    doc["parts"] = parts
    return doc


def dumps(snapshot: dict) -> str:
    """JSON with one node or relationship per line, so the committed file diffs well."""

    def one(value: Any) -> str:
        return json.dumps(value, sort_keys=True, ensure_ascii=True)

    def rows(items: list, indent: str) -> list[str]:
        if not items:
            return ["[]"]
        body = [f"{indent}  {one(item)}," for item in items]
        body[-1] = body[-1].rstrip(",")
        return ["[", *body, f"{indent}]"]

    lines = ["{"]
    for key in ("format", "created", "static_layer"):
        if key in snapshot:
            lines.append(f"  {one(key)}: {one(snapshot[key])},")
    lines.append('  "parts": [')
    for i, part in enumerate(snapshot["parts"]):
        lines.append("    {")
        for key in ("name", "source", "source_version"):
            lines.append(f"      {one(key)}: {one(part[key])},")
        lines.append('      "nodes": {')
        for j, (label, items) in enumerate(part["nodes"].items()):
            head, *rest = rows(items, "        ")
            lines.append(f"        {one(label)}: {head}")
            lines += rest
            lines[-1] += "," if j < len(part["nodes"]) - 1 else ""
        lines.append("      },")
        lines.append('      "rels": [')
        for j, rel in enumerate(part["rels"]):
            meta = {k: rel[k] for k in ("start", "type", "end")}
            head, *rest = rows(rel["rows"], "        ")
            lines.append(f'        {{{one(meta)[1:-1]}, "rows": {head}')
            lines += rest
            lines[-1] += "}" + ("," if j < len(part["rels"]) - 1 else "")
        lines.append("      ]")
        lines.append("    }" + ("," if i < len(snapshot["parts"]) - 1 else ""))
    lines += ["  ]", "}"]
    return "\n".join(lines) + "\n"


def read_parts(
    snapshot: dict,
    fmt: str,
    spec: PartSpec,
    replace: bool,
    validate: dict | None = None,
) -> list[Part]:
    """Parts of a snapshot. `validate`: label -> fn(row, rejected) -> row, applied
    to that label's rows (alerts are validated again, like live ones)."""
    if snapshot.get("format") != fmt:
        raise LoadError(f"not a {fmt} snapshot: {snapshot.get('format')!r}")
    validate = validate or {}
    parts = []
    by_name = {p["name"]: p for p in snapshot["parts"]}
    for name, (labels, triples) in spec.items():
        part = by_name.get(name)
        if part is None:
            raise LoadError(f"the snapshot has no {name} part")
        data = GraphData(replace=replace)
        for label in labels:
            rows = part["nodes"].get(label, [])
            if label in validate:
                rows = [validate[label](row, data.rejected) for row in rows]
            data.nodes.append(Nodes(label, rows))
        for start, rtype, end in triples:
            [rel] = [
                r
                for r in part["rels"]
                if (r["start"], r["type"], r["end"]) == (start, rtype, end)
            ]
            data.rels.append(Rels(start, rtype, end, [tuple(r) for r in rel["rows"]]))
        parts.append(Part(name, part["source"], part["source_version"], data))
    return parts


def check_static_layer(graph, snapshot: dict, path: Path) -> None:
    """The graph has the static layers at the versions the snapshot was exported
    against (its relationships point into them)."""
    recorded = snapshot.get("static_layer") or {}
    if not recorded:
        return
    found = {
        r["label"]: f"{r['source']} {r['version']}"
        for r in graph.query(static_query(tuple(recorded)))
    }
    if found != recorded:
        raise LoadError(
            f"{path.name} was exported against {recorded}, the graph has {found}; "
            "load those layers first"
        )
