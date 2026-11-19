"""GraphWriter: write sessions, idempotent Cypher, relationship diff (fake driver)."""

import os
import re
import subprocess
import sys
from pathlib import Path

import neo4j
import pytest

from kg.writer import GraphWriter, Nodes, Rels, content_hash, diff_rels

REPO = Path(__file__).resolve().parents[3]


class FakeCounters:
    def __getattr__(self, name: str) -> int:
        return 1 if name == "properties_set" else 0


class FakeResult:
    def __init__(self, records: list[dict]) -> None:
        self._records = records

    def __iter__(self):
        return iter(FakeRecord(r) for r in self._records)

    def consume(self):
        return type("Summary", (), {"counters": FakeCounters()})()


class FakeRecord:
    def __init__(self, data: dict) -> None:
        self._data = data

    def data(self) -> dict:
        return self._data


class FakeSession:
    def __init__(self, driver: "FakeDriver") -> None:
        self.driver = driver

    def __enter__(self) -> "FakeSession":
        return self

    def __exit__(self, *exc: object) -> None:
        pass

    def execute_write(self, fn, *args):
        self.driver.calls.append("write")
        return fn(self, *args)

    def execute_read(self, fn, *args):
        self.driver.calls.append("read")
        return fn(self, *args)

    def run(self, cypher: str, params: dict) -> FakeResult:
        self.driver.statements.append((cypher, params))
        return FakeResult(self.driver.respond(cypher, params))


class FakeDriver:
    """Answers reads from `existing` and counts every row of a write as done."""

    def __init__(self, existing: list[dict] | None = None) -> None:
        self.existing = existing or []
        self.calls: list[str] = []
        self.statements: list[tuple[str, dict]] = []
        self.session_kwargs: list[dict] = []

    def session(self, **kwargs) -> FakeSession:
        self.session_kwargs.append(kwargs)
        return FakeSession(self)

    def respond(self, cypher: str, params: dict) -> list[dict]:
        if "UNWIND" not in cypher:
            return self.existing
        key = "written" if "AS written" in cypher else "n"
        return [{key: len(params["rows"])}]

    def close(self) -> None:
        pass


def writes(driver: FakeDriver) -> list[tuple[str, dict]]:
    return [(c, p) for c, p in driver.statements if "UNWIND" in c]


def test_run_uses_write_session_and_write_transaction() -> None:
    driver = FakeDriver()
    _, counters = GraphWriter(driver).run("RETURN 1 AS x")
    assert driver.session_kwargs == [
        {"database": "neo4j", "default_access_mode": neo4j.WRITE_ACCESS}
    ]
    assert driver.calls == ["write"]
    assert counters["nodes_created"] == 0


def test_upsert_merges_by_id_and_sets_only_changed_nodes() -> None:
    driver = FakeDriver(existing=[{"id": "T1110"}, {"id": "T9999"}])
    changes = GraphWriter(driver).upsert_nodes(
        Nodes("Technique", [{"id": "T1110", "name": "Brute Force"}]),
        source="mitre-attack/enterprise-attack",
        source_version="20.1",
    )
    [(cypher, params)] = writes(driver)
    assert "MERGE (n:Technique {id: row.id})" in cypher
    assert (
        "WHERE n.content_hash IS NULL OR n.content_hash <> row.content_hash" in cypher
    )
    assert "SET n += row" in cypher
    [row] = params["rows"]
    assert row["source"] == "mitre-attack/enterprise-attack"
    assert row["source_version"] == "20.1"
    assert row["content_hash"] == content_hash(
        {k: v for k, v in row.items() if k != "content_hash"}
    )
    assert changes.stale == 1  # T9999 is in the graph, not in the data
    assert changes.updated == 1  # the fake counts every row as written


def test_upsert_rejects_duplicate_ids() -> None:
    nodes = Nodes("Rule", [{"id": 1}, {"id": 1}])
    with pytest.raises(ValueError, match="duplicate Rule ids"):
        GraphWriter(FakeDriver()).upsert_nodes(nodes, "s", "v")


@pytest.mark.parametrize(
    "label", ["Rule) DETACH DELETE (n", "Probe", "rule", "Technique:Rule"]
)
def test_only_ontology_labels(label: str) -> None:
    with pytest.raises(ValueError, match="unknown label"):
        GraphWriter(FakeDriver()).upsert_nodes(Nodes(label, []), "s", "v")


def test_only_ontology_triples() -> None:
    with pytest.raises(ValueError, match="not a relationship of ontology v1"):
        GraphWriter(FakeDriver()).sync_rels(Rels("Rule", "DETECTS", "Rule", []))


def test_sync_rels_creates_updates_and_deletes_the_difference() -> None:
    driver = FakeDriver(
        existing=[
            {"a": "G1", "b": "T1", "props": {"description": "same"}},
            {"a": "G1", "b": "T2", "props": {"description": "old"}},
            {"a": "G2", "b": "T1", "props": {}},
        ]
    )
    changes = GraphWriter(driver).sync_rels(
        Rels(
            "ThreatGroup",
            "USES",
            "Technique",
            [
                ("G1", "T1", {"description": "same"}),
                ("G1", "T2", {"description": "new"}),
                ("G3", "T1", {"description": None}),
            ],
        )
    )
    create, update, delete = writes(driver)
    assert "MERGE (a)-[r:USES]->(b) SET r = row.props" in create[0]
    assert create[1]["rows"] == [{"a": "G3", "b": "T1", "props": {}}]
    assert update[1]["rows"] == [
        {"a": "G1", "b": "T2", "props": {"description": "new"}}
    ]
    assert "DELETE r" in delete[0]
    assert delete[1]["rows"] == [{"a": "G2", "b": "T1", "props": {}}]
    assert (changes.created, changes.updated, changes.deleted) == (1, 1, 1)
    assert changes.missing_endpoint == 0


def test_sync_rels_without_difference_writes_nothing() -> None:
    driver = FakeDriver(
        existing=[{"a": 5763, "b": 5760, "props": {"via": ["if_matched_sid"]}}]
    )
    changes = GraphWriter(driver).sync_rels(
        Rels("Rule", "CHILD_OF", "Rule", [(5763, 5760, {"via": ["if_matched_sid"]})])
    )
    assert writes(driver) == []
    assert driver.calls == ["read"]
    assert (changes.created, changes.updated, changes.deleted) == (0, 0, 0)


def test_diff_rels() -> None:
    existing = {("a", "x"): {}, ("a", "y"): {"v": 1}, ("b", "x"): {}}
    wanted = {("a", "x"): {}, ("a", "y"): {"v": 2}, ("c", "x"): {}}
    assert diff_rels(existing, wanted) == (
        [("c", "x", {})],
        [("a", "y", {"v": 2})],
        [("b", "x")],
    )


def test_content_hash_ignores_key_order() -> None:
    assert content_hash({"a": 1, "b": [1, 2]}) == content_hash({"b": [1, 2], "a": 1})
    assert content_hash({"a": 1}) != content_hash({"a": 2})


def python_files(root: Path):
    skip = {".venv", ".git", "__pycache__", "wazuh-docker", "tests"}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip]
        yield from (Path(dirpath) / f for f in filenames if f.endswith(".py"))


def test_writer_is_imported_only_by_the_etl_cli() -> None:
    """The assistant and the MCP server read the graph through ReadOnlyGraph."""
    imports_writer = re.compile(
        r"^\s*(from kg\.writer |import kg\.writer|from kg import .*\bwriter\b)", re.M
    )
    importers = {
        file.relative_to(REPO).as_posix()
        for file in python_files(REPO)
        if imports_writer.search(file.read_text(errors="ignore"))
    }
    allowed = {"kg/kg/cli.py"} | {
        f.relative_to(REPO).as_posix() for f in (REPO / "kg/kg/etl").glob("*.py")
    }
    assert importers <= allowed, importers - allowed


def test_retrieval_does_not_load_the_writer() -> None:
    """The read path (kg.retrieval) loads neither kg.writer nor the ETL package."""
    code = (
        "import sys, kg.retrieval, kg.retrieval.vector, kg.retrieval.llm, "
        "kg.retrieval.hybrid, kg.retrieval.guard, kg.retrieval.graphrag; "
        "print(sorted(m for m in sys.modules if m in ('kg.writer', 'kg.etl')))"
    )
    out = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=True,
        cwd=REPO / "kg",
    ).stdout
    assert out.strip() == "[]"
