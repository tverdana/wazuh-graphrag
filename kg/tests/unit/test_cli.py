"""kg CLI: validate exit codes and error handling (fake graph, no Neo4j)."""

import neo4j
import pytest

from kg import cli


class FakeGraph:
    def __init__(self, violations: dict[str, list[dict]]) -> None:
        self.violations = violations

    def query(self, cypher: str, params=None) -> list[dict]:
        for marker, rows in self.violations.items():
            if marker in cypher:
                return rows
        return []

    def __enter__(self) -> "FakeGraph":
        return self

    def __exit__(self, *exc: object) -> None:
        pass


def use_graph(monkeypatch, violations: dict[str, list[dict]]) -> None:
    monkeypatch.setattr(cli.ReadOnlyGraph, "connect", lambda: FakeGraph(violations))


def test_validate_passes_on_zero_rows(monkeypatch, capsys) -> None:
    use_graph(monkeypatch, {})
    assert cli.main(["validate"]) == 0
    out = capsys.readouterr().out
    assert "OK   technique_has_tactic: 0 violations" in out
    assert "0 of 11 rules violated" in out


def test_validate_fails_and_shows_rows(monkeypatch, capsys) -> None:
    use_graph(monkeypatch, {"(r)-[:CHILD_OF]->+(r)": [{"rule": 91821}]})
    assert cli.main(["validate"]) == 1
    out = capsys.readouterr().out
    assert "FAIL rule_child_of_acyclic: 1 violations" in out
    assert '{"rule": 91821}' in out
    assert "1 of 11 rules violated" in out


def test_findings_are_shown_and_exit_zero(monkeypatch, capsys) -> None:
    use_graph(
        monkeypatch,
        {"should_be_monitored: true": [{"host": "lab-backup-01", "team": "Infra"}]},
    )
    assert cli.main(["findings"]) == 0
    out = capsys.readouterr().out
    assert "monitored_host_without_agent: 1" in out
    assert '"host": "lab-backup-01"' in out
    assert "disconnected_agent: 0" in out
    assert "1 findings from 3 queries" in out


def test_neo4j_down_is_a_clear_error(monkeypatch, capsys) -> None:
    def down():
        raise neo4j.exceptions.ServiceUnavailable("connection refused")

    monkeypatch.setattr(cli.ReadOnlyGraph, "connect", down)
    assert cli.main(["stats"]) == 1
    assert "Neo4j is not reachable (kg/kg.sh up)" in capsys.readouterr().err


def test_load_choices_in_dependency_order() -> None:
    assert list(cli.LOADERS) == ["attack", "rules", "runbooks"]
    with pytest.raises(SystemExit):
        cli.main(["load", "alerts"])


@pytest.mark.parametrize(
    ("argv", "error"),
    [
        (["load", "attack", "--from-snapshot", "x.json"], "load rules|runtime`"),
        (["load", "all", "--from-snapshot", "x.json"], "load rules|runtime`"),
        (["load", "runbooks", "--offline"], "load rules|runtime|all`"),
        (["load", "rules", "--offline", "--from-snapshot", "x"], "exclude each other"),
        (["snapshot", "--out", "x.json"], "needs `snapshot rules`"),
    ],
)
def test_snapshot_options_are_checked(argv, error, capsys) -> None:
    with pytest.raises(SystemExit):
        cli.main(argv)
    assert error in capsys.readouterr().err


class OfflineWriter:
    """Records which snapshot each loader got; the static layer is loaded."""

    def __init__(self) -> None:
        self.loaded: list[tuple[str, object]] = []

    def apply_schema(self, statements):
        return {"constraints_added": 0, "indexes_added": 0}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass


def test_offline_loads_the_committed_snapshots(monkeypatch) -> None:
    writer = OfflineWriter()
    monkeypatch.setattr(cli.GraphWriter, "connect", lambda: writer)
    monkeypatch.setattr(cli, "print_report", lambda report: None)

    def record(name):
        def load(w, path=None):
            writer.loaded.append((name, path))
            return [] if name == "runtime" else FakeReport()

        return load

    for name in ("attack", "runbooks"):
        monkeypatch.setitem(cli.LOADERS, name, record(name))
    monkeypatch.setattr(cli.rules, "load", record("rules"))
    monkeypatch.setattr(cli.runtime, "load", record("runtime"))
    monkeypatch.setattr(cli.cards, "load", record("cards"))
    assert cli.main(["load", "all", "--offline"]) == 0
    assert writer.loaded == [
        ("attack", None),
        ("rules", cli.rules.OFFLINE_SNAPSHOT),
        ("runbooks", None),
        ("runtime", cli.runtime.BENCHMARK_SNAPSHOT),
        ("cards", None),
    ]
    assert cli.rules.OFFLINE_SNAPSHOT.is_file()
    assert cli.runtime.BENCHMARK_SNAPSHOT.is_file()


class FakeReport:
    def counters(self):
        return {}


def test_missing_snapshot_file_is_a_clear_error(monkeypatch, tmp_path, capsys) -> None:
    class Writer:
        def apply_schema(self, statements):
            return {"constraints_added": 0, "indexes_added": 0}

        def ids(self, label, source=None):
            return {5710}

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            pass

    monkeypatch.setattr(cli.GraphWriter, "connect", lambda: Writer())
    missing = tmp_path / "nope.json"
    assert cli.main(["load", "runtime", "--from-snapshot", str(missing)]) == 1
    assert "nope.json" in capsys.readouterr().err


class PropsGraph:
    """Answers the fingerprint queries with one Host node."""

    def __init__(self, host: dict) -> None:
        self.host = host

    def query(self, cypher: str, params=None) -> list[dict]:
        return [{"p": self.host}] if "(n:Host)" in cypher else []


def test_fingerprint_covers_properties_but_not_content_hash() -> None:
    host = {"id": "lab-db-01", "criticality": "high", "content_hash": "a"}
    same = cli.fingerprints(PropsGraph({**host, "content_hash": "b"}))
    assert cli.fingerprints(PropsGraph(host)) == same
    changed = cli.fingerprints(PropsGraph({**host, "criticality": "low"}))
    assert changed["Host"] != same["Host"] and changed["Rule"] == same["Rule"]
