"""ReadOnlyGraph opens READ sessions and read transactions only (fake driver)."""

import neo4j
import pytest

from kg.client import ReadOnlyGraph
from kg.settings import load_settings


class FakeRecord:
    def __init__(self, data: dict) -> None:
        self._data = data

    def data(self) -> dict:
        return self._data


class FakeTx:
    def __init__(self, calls: list) -> None:
        self.calls = calls

    def run(self, cypher: str, params: dict) -> list[FakeRecord]:
        self.calls.append(("run", cypher, params))
        return [FakeRecord({"one": 1})]


class FakeSession:
    def __init__(self, calls: list) -> None:
        self.calls = calls

    def __enter__(self) -> "FakeSession":
        return self

    def __exit__(self, *exc: object) -> None:
        pass

    def execute_read(self, fn, *args):
        self.calls.append(("execute_read",))
        return fn(FakeTx(self.calls), *args)

    def execute_write(self, fn, *args):
        raise AssertionError("ReadOnlyGraph must never open a write transaction")

    def run(self, *args, **kwargs):
        raise AssertionError("ReadOnlyGraph must use managed read transactions")


class FakeDriver:
    def __init__(self) -> None:
        self.calls: list = []
        self.session_kwargs: list[dict] = []
        self.closed = False

    def session(self, **kwargs) -> FakeSession:
        self.session_kwargs.append(kwargs)
        return FakeSession(self.calls)

    def close(self) -> None:
        self.closed = True


def test_query_uses_read_session_and_read_transaction() -> None:
    driver = FakeDriver()
    with ReadOnlyGraph(driver, database="neo4j") as graph:
        rows = graph.query("RETURN $x AS one", {"x": 1})

    assert rows == [{"one": 1}]
    assert driver.session_kwargs == [
        {"database": "neo4j", "default_access_mode": neo4j.READ_ACCESS}
    ]
    assert driver.calls == [("execute_read",), ("run", "RETURN $x AS one", {"x": 1})]
    assert driver.closed


def test_no_write_api() -> None:
    # retriever(): neo4j-graphrag retrievers query in READ transactions only
    # (tests/integration/test_live_retrieval.py writes through one: AccessMode);
    # explain() and records() run in execute_read like query()
    public = {name for name in dir(ReadOnlyGraph) if not name.startswith("_")}
    assert public == {"connect", "query", "explain", "records", "retriever", "close"}


def test_retriever_gets_the_driver_and_database() -> None:
    driver = object()
    graph = ReadOnlyGraph(driver, "kgdb")  # type: ignore[arg-type]

    def factory(drv, **kwargs):
        return drv, kwargs

    assert graph.retriever(factory, index_name="card_embedding") == (
        driver,
        {"neo4j_database": "kgdb", "index_name": "card_embedding"},
    )


def test_settings_env_overrides_file(tmp_path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text("NEO4J_PASSWORD='from-file'\nNEO4J_URI=bolt://127.0.0.1:7688\n")
    settings = load_settings(
        {"KG_ENV_FILE": str(env_file), "NEO4J_PASSWORD": "from-env"}
    )
    assert settings.password == "from-env"
    assert settings.uri == "bolt://127.0.0.1:7688"
    assert settings.user == "neo4j"
    assert "from-env" not in repr(settings)


def test_settings_without_password_fail(tmp_path) -> None:
    with pytest.raises(RuntimeError, match="NEO4J_PASSWORD"):
        load_settings({"KG_ENV_FILE": str(tmp_path / "missing.env")})


class FakeResult:
    def __init__(self, rows: list[list]) -> None:
        self.rows, self.fetched, self.consumed = rows, None, False

    def fetch(self, n: int) -> list:
        self.fetched = n
        return [type("R", (), {"values": lambda self, r=r: r})() for r in self.rows[:n]]

    def keys(self) -> list[str]:
        return ["host"]

    def consume(self):
        self.consumed = True
        return "summary"


class RawSession(FakeSession):
    def __init__(self, calls: list, result: FakeResult) -> None:
        super().__init__(calls)
        self.result = result

    def execute_read(self, fn, *args):
        self.calls.append(("execute_read", getattr(fn, "timeout", None)))
        tx = type("Tx", (), {})()
        tx.run = lambda cypher: self.calls.append(("run", cypher)) or self.result
        return fn(tx, *args)


def test_explain_and_records_are_bounded_reads() -> None:
    driver = FakeDriver()
    result = FakeResult([["a"], ["b"], ["c"]])
    driver.session = lambda **kw: (
        driver.session_kwargs.append(kw) or RawSession(driver.calls, result)
    )
    graph = ReadOnlyGraph(driver)  # type: ignore[arg-type]
    assert graph.explain("MATCH (h:Host) RETURN h", timeout=5.0) == "summary"
    assert graph.records("MATCH (h:Host) RETURN h", timeout=2.5, limit=2) == (
        ["host"],
        [["a"], ["b"]],
    )
    assert driver.calls == [
        ("execute_read", 5.0),
        ("run", "EXPLAIN MATCH (h:Host) RETURN h"),
        ("execute_read", 2.5),
        ("run", "MATCH (h:Host) RETURN h"),
    ]
    assert result.fetched == 2 and result.consumed
    assert all(
        kw["default_access_mode"] == neo4j.READ_ACCESS for kw in driver.session_kwargs
    )
