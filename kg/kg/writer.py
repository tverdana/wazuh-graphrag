"""Write path of the knowledge graph, used only by the ETL CLI (`uv run kg load`).

The assistant reads through kg.client.ReadOnlyGraph and never imports this
module (tests/unit/test_writer.py checks the imports). GraphWriter opens
sessions in WRITE access mode and writes in managed write transactions.

Loads are idempotent:
- nodes are MERGEd by id, and their properties are SET only when content_hash
  (SHA-256 of all other properties) differs, so loading unchanged data sets
  nothing;
- a loader owns its relationship triples: the wanted relationships are diffed
  against the graph, then only missing ones are MERGEd, changed properties SET
  and ones the source no longer has deleted;
- static loaders never delete nodes; ids of the same source that the data no
  longer has are reported as stale. The runtime layer is a snapshot of the lab,
  so its loader deletes (DETACH DELETE) the nodes of its labels that the current
  state no longer has (delete_missing).

Labels and relationship types cannot be Cypher parameters, so only the names in
kg.ontology are accepted.
"""

import hashlib
import json
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

import neo4j

from kg.ontology import LABELS, RELATIONSHIPS
from kg.settings import Neo4jSettings, load_settings

BATCH_SIZE = 1000
# neo4j SummaryCounters fields reported by the loads
COUNTERS = (
    "nodes_created",
    "nodes_deleted",
    "relationships_created",
    "relationships_deleted",
    "properties_set",
    "labels_added",
    "labels_removed",
    "constraints_added",
    "indexes_added",
)


@dataclass(frozen=True)
class Nodes:
    """Property maps of one label; each has a unique "id"."""

    label: str
    rows: list[dict[str, Any]]


@dataclass(frozen=True)
class Rels:
    """Wanted relationships of one triple as (start id, end id, properties)."""

    start: str
    type: str
    end: str
    rows: list[tuple[Any, Any, dict[str, Any]]]


@dataclass
class Changes:
    created: int = 0
    updated: int = 0
    deleted: int = 0
    stale: int = 0  # nodes of this source that the data no longer has (kept)
    missing_endpoint: int = 0  # relationships not created: start or end not found
    counters: Counter = field(default_factory=Counter)


def content_hash(props: Mapping[str, Any]) -> str:
    text = json.dumps(props, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def diff_rels(
    existing: Mapping[tuple[Any, Any], dict], wanted: Mapping[tuple[Any, Any], dict]
) -> tuple[list, list, list]:
    """(create, update, delete) to turn the existing relationships into the wanted."""
    create = [(a, b, p) for (a, b), p in wanted.items() if (a, b) not in existing]
    update = [
        (a, b, p)
        for (a, b), p in wanted.items()
        if (a, b) in existing and existing[(a, b)] != p
    ]
    delete = [(a, b) for (a, b) in existing if (a, b) not in wanted]
    return create, update, delete


class GraphWriter:
    def __init__(self, driver: neo4j.Driver, database: str = "neo4j") -> None:
        self._driver = driver
        self._database = database

    @classmethod
    def connect(cls, settings: Neo4jSettings | None = None) -> "GraphWriter":
        settings = settings or load_settings()
        driver = neo4j.GraphDatabase.driver(
            settings.uri, auth=(settings.user, settings.password)
        )
        return cls(driver, settings.database)

    def run(
        self, cypher: str, params: Mapping[str, Any] | None = None
    ) -> tuple[list[dict[str, Any]], Counter]:
        """Run one statement in a write transaction; return records and counters."""
        with self._session() as session:
            return session.execute_write(_run, cypher, dict(params or {}))

    def query(
        self, cypher: str, params: Mapping[str, Any] | None = None
    ) -> list[dict[str, Any]]:
        """Run one statement in a read transaction; return the records."""
        with self._session() as session:
            return session.execute_read(_run, cypher, dict(params or {}))[0]

    def apply_schema(self, statements: Iterable[str]) -> Counter:
        counters: Counter = Counter()
        for statement in statements:
            counters.update(self.run(statement)[1])
        return counters

    def ids(self, label: str, source: str | None = None) -> set:
        rows = self.query(
            f"MATCH (n:{_label(label)}) "
            "WHERE $source IS NULL OR n.source = $source RETURN n.id AS id",
            {"source": source},
        )
        return {row["id"] for row in rows}

    def delete_missing(self, label: str, keep: set) -> Counter:
        """DETACH DELETE the nodes of `label` whose id is not in `keep`."""
        label = _label(label)
        counters: Counter = Counter()
        stale = list(self.ids(label) - keep)
        for batch in _batches(stale):
            counters.update(
                self.run(
                    f"UNWIND $ids AS id MATCH (n:{label} {{id: id}}) DETACH DELETE n",
                    {"ids": list(batch)},
                )[1]
            )
        return counters

    def upsert_nodes(self, nodes: Nodes, source: str, source_version: str) -> Changes:
        label = _label(nodes.label)
        rows = []
        for row in nodes.rows:
            props = {**row, "source": source, "source_version": source_version}
            rows.append({**props, "content_hash": content_hash(props)})
        wanted = {row["id"] for row in rows}
        if len(wanted) != len(rows):
            raise ValueError(f"duplicate {label} ids in the load")

        changes = Changes(stale=len(self.ids(label, source) - wanted))
        written = 0
        for batch in _batches(rows):
            records, counters = self.run(
                f"UNWIND $rows AS row MERGE (n:{label} {{id: row.id}}) "
                "WITH n, row "
                "WHERE n.content_hash IS NULL OR n.content_hash <> row.content_hash "
                "SET n += row RETURN count(n) AS written",
                {"rows": batch},
            )
            written += records[0]["written"]
            changes.counters.update(counters)
        changes.created = changes.counters["nodes_created"]
        changes.updated = written - changes.created
        return changes

    def sync_rels(self, rels: Rels) -> Changes:
        start, rtype, end = _triple(rels)
        wanted: dict[tuple[Any, Any], dict] = {}
        for a, b, props in rels.rows:
            if (a, b) in wanted:
                raise ValueError(f"duplicate {rtype} {a} -> {b} in the load")
            wanted[(a, b)] = {k: v for k, v in props.items() if v is not None}
        existing = {
            (row["a"], row["b"]): row["props"]
            for row in self.query(
                f"MATCH (a:{start})-[r:{rtype}]->(b:{end}) "
                "RETURN a.id AS a, b.id AS b, properties(r) AS props"
            )
        }
        create, update, delete = diff_rels(existing, wanted)

        changes = Changes()
        match_rel = (
            f"MATCH (a:{start} {{id: row.a}})-[r:{rtype}]->(b:{end} {{id: row.b}})"
        )
        steps = (
            (
                "created",
                create,
                f"MATCH (a:{start} {{id: row.a}}) MATCH (b:{end} {{id: row.b}}) "
                f"MERGE (a)-[r:{rtype}]->(b) SET r = row.props RETURN count(r) AS n",
            ),
            ("updated", update, f"{match_rel} SET r = row.props RETURN count(r) AS n"),
            (
                "deleted",
                [(a, b, {}) for a, b in delete],
                f"{match_rel} DELETE r RETURN count(*) AS n",
            ),
        )
        for name, todo, cypher in steps:
            for batch in _batches(todo):
                records, counters = self.run(
                    f"UNWIND $rows AS row {cypher}",
                    {"rows": [{"a": a, "b": b, "props": p} for a, b, p in batch]},
                )
                setattr(changes, name, getattr(changes, name) + records[0]["n"])
                changes.counters.update(counters)
        changes.missing_endpoint = len(create) - changes.created
        return changes

    def close(self) -> None:
        self._driver.close()

    def __enter__(self) -> "GraphWriter":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _session(self) -> neo4j.Session:
        return self._driver.session(
            database=self._database, default_access_mode=neo4j.WRITE_ACCESS
        )


def _run(
    tx: neo4j.ManagedTransaction, cypher: str, params: dict[str, Any]
) -> tuple[list[dict[str, Any]], Counter]:
    result = tx.run(cypher, params)
    records = [record.data() for record in result]
    counters = result.consume().counters
    return records, Counter({name: getattr(counters, name) for name in COUNTERS})


def _batches(rows: Sequence) -> Iterator[Sequence]:
    for i in range(0, len(rows), BATCH_SIZE):
        yield rows[i : i + BATCH_SIZE]


def _label(label: str) -> str:
    if label not in LABELS:
        raise ValueError(f"unknown label {label!r}; ontology v1 has {LABELS}")
    return label


def _triple(rels: Rels) -> tuple[str, str, str]:
    triple = (rels.start, rels.type, rels.end)
    if triple not in RELATIONSHIPS:
        raise ValueError(f"{triple} is not a relationship of ontology v1")
    return triple
