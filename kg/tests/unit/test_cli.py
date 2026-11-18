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
    assert "0 of 8 rules violated" in out


def test_validate_fails_and_shows_rows(monkeypatch, capsys) -> None:
    use_graph(monkeypatch, {"(r)-[:CHILD_OF]->+(r)": [{"rule": 91821}]})
    assert cli.main(["validate"]) == 1
    out = capsys.readouterr().out
    assert "FAIL rule_child_of_acyclic: 1 violations" in out
    assert '{"rule": 91821}' in out
    assert "1 of 8 rules violated" in out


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


def test_from_snapshot_only_with_runtime(capsys) -> None:
    with pytest.raises(SystemExit):
        cli.main(["load", "rules", "--from-snapshot", "x.json"])
    assert "only applies to `load runtime`" in capsys.readouterr().err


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
