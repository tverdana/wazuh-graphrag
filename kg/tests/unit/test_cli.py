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


def test_ask_prints_answer_ids_tokens_and_latency(monkeypatch, capsys) -> None:
    from kg import retrieval
    from kg.retrieval import llm

    item = retrieval.Item("host/lab-db-01", "host", ["Host:lab-db-01"], 0.83, "x", 40)
    run = retrieval.Retrieval("q", "vector", "<context/>", [item], [], 60, 0.02)
    answer = retrieval.Answer(
        question="Who owns lab-db-01?",
        strategy="vector",
        backend="gemini",
        model="gemini-4-hydrogen",
        text="Database team [Team:Database team] [Host:lab-db-01]",
        cited_ids=["Team:Database team", "Host:lab-db-01"],
        cited_outside_context=["Team:Database team"],
        not_found=False,
        retrieval=run,
        usage=llm.Usage(prompt_tokens=1500, output_tokens=20, thinking_tokens=100),
        finish_reason="stop",
        latency={"retrieve_s": 0.02, "generate_s": 1.5, "total_s": 1.52},
    )
    seen = {}
    monkeypatch.setattr(cli.ReadOnlyGraph, "connect", lambda: FakeGraph({}))
    monkeypatch.setattr(
        cli.retrieval, "make_strategy", lambda name, graph, **o: seen.update(o) or name
    )
    monkeypatch.setattr(cli.retrieval, "answer", lambda *a: answer)
    assert cli.main(["ask", "Who owns lab-db-01?", "--top-k", "5"]) == 0
    out = capsys.readouterr().out
    assert seen == {"top_k": 5}
    assert "  Database team [Team:Database team] [Host:lab-db-01]" in out
    assert "cited ids:      Team:Database team, Host:lab-db-01" in out
    assert "! not in the context: Team:Database team" in out
    assert "retrieved ids:  host/lab-db-01 0.830" in out
    assert "prompt 1500, output 20, thinking 100, total 1620 (~$0.0032)" in out
    assert "generate 1.50 s" in out and "thinking low" in out


def test_ask_backend_error_is_clear(monkeypatch, capsys) -> None:
    from kg.retrieval import llm

    def fail(*args):
        raise llm.AnswerError("GEMINI_API_KEY is not set")

    monkeypatch.setattr(cli.ReadOnlyGraph, "connect", lambda: FakeGraph({}))
    monkeypatch.setattr(cli.retrieval, "make_strategy", lambda *a, **o: None)
    monkeypatch.setattr(cli.retrieval, "answer", fail)
    assert cli.main(["ask", "x"]) == 1
    assert "kg: error: GEMINI_API_KEY is not set" in capsys.readouterr().err


def test_gold_check_fails_on_stale_gold_or_an_undescribed_entity(
    monkeypatch, tmp_path, capsys
) -> None:
    from kg import evaluation

    q = {
        "id": "sh-9",
        "type": "single-hop",
        "question": "Which tactic is T1003 in?",
        "gold_cypher": "MATCH ...",
        "gold_entity_ids": ["Tactic:TA0006", "Technique:T1003"],
        "gold_answer": ["TA0006"],
        "gold_key_points": [],
        "notes": "Technique -> Tactic.",
    }
    path = tmp_path / "q.jsonl"
    path.write_text(evaluation.dumps_questions([q]))
    monkeypatch.setattr(cli.ReadOnlyGraph, "connect", lambda: FakeGraph({}))
    monkeypatch.setattr(evaluation, "fill_gold", lambda graph, qs: qs)
    monkeypatch.setattr(evaluation, "undescribed", lambda graph, q: [])
    assert cli.main(["gold", str(path), "--check"]) == 0
    assert "every gold entity has a card" in capsys.readouterr().out

    monkeypatch.setattr(evaluation, "undescribed", lambda graph, q: ["Technique:T1003"])
    assert cli.main(["gold", str(path), "--check"]) == 1
    out = capsys.readouterr().out
    assert (
        "! described by no card (the corpus cannot answer it): Technique:T1003" in out
    )
    assert "sh-9 need entities that no card describes" in out
    assert cli.main(["gold", str(path)]) == 0  # writing still works, with a warning
    assert "! sh-9: gold entities described by no card" in capsys.readouterr().out


def test_gold_checks_both_splits_and_the_freeze(monkeypatch, tmp_path, capsys) -> None:
    from kg import evaluation

    q = {
        "id": "sh-1",
        "type": "single-hop",
        "question": "Which team owns lab-db-01?",
        "gold_cypher": "MATCH ...",
        "gold_entity_ids": ["Host:lab-db-01"],
        "gold_answer": ["Database team"],
        "gold_key_points": [],
        "notes": "Host -> Team.",
    }
    dev, test = tmp_path / "dev.jsonl", tmp_path / "test.jsonl"
    manifest = tmp_path / "test.manifest.json"
    dev.write_text(evaluation.dumps_questions([q]))
    test.write_text(evaluation.dumps_questions([{**q, "id": "sh-2"}]))
    monkeypatch.setattr(evaluation, "SPLITS", {"dev": dev, "test": test})
    monkeypatch.setattr(evaluation, "MANIFEST", manifest)
    monkeypatch.setattr(cli.ReadOnlyGraph, "connect", lambda: FakeGraph({}))
    monkeypatch.setattr(evaluation, "fill_gold", lambda graph, qs: qs)
    monkeypatch.setattr(evaluation, "undescribed", lambda graph, q: [])
    assert cli.main(["gold", "--check"]) == 1  # same question text in both splits
    out = capsys.readouterr().out
    assert "! test shares ids or question texts with dev: sh-2" in out
    assert "single-hop       1     1" in out and "total            1     1" in out

    test.write_text(
        evaluation.dumps_questions([{**q, "id": "sh-2", "question": "Other?"}])
    )
    assert cli.main(["eval", str(test), "--dry-run"]) == 1
    assert "is not frozen" in capsys.readouterr().err
    assert cli.main(["eval", "freeze"]) == 0
    assert "froze test.jsonl: 1 questions" in capsys.readouterr().out
    assert cli.main(["gold", "--check"]) == 0
    assert "test.jsonl: frozen, matches test.manifest.json" in capsys.readouterr().out
    monkeypatch.setattr(
        evaluation,
        "fill_gold",
        lambda graph, qs: [{**x, "gold_answer": ["DBA"]} for x in qs],
    )
    assert cli.main(["gold"]) == 1  # would rewrite the frozen file
    assert "test.jsonl is frozen" in capsys.readouterr().err
    test.write_text(test.read_text().replace("Other?", "Changed?"))
    assert cli.main(["gold", "--check"]) == 1
    assert "changed after it was frozen" in capsys.readouterr().out


@pytest.mark.parametrize(
    ("argv", "error"),
    [
        (["ask", "q", "--no-text2cypher"], "need --strategy hybrid"),
        (["eval", "f.jsonl", "--no-expansion"], "need --strategy hybrid"),
        (["ask", "q", "--strategy", "hybrid", "--top-k", "5"], "--top-k needs"),
    ],
)
def test_hybrid_flags_are_checked(argv, error, capsys) -> None:
    with pytest.raises(SystemExit):
        cli.main(argv)
    assert error in capsys.readouterr().err


def test_hybrid_options_and_trace_are_shown(monkeypatch, capsys) -> None:
    from kg import retrieval
    from kg.retrieval import llm

    trace = {
        "links": [{"entity_id": "Rule:5712", "how": "id", "score": 1.0}],
        "text2cypher": {
            "status": "rejected",
            "rows": 0,
            "reason": "write clause not allowed: 'DELETE'",
            "cypher": "MATCH (n) DETACH DELETE n",
            "query": None,
        },
    }
    run = retrieval.Retrieval(
        "q", "hybrid", "<context/>", [], [], 0, 0.1, llm.Usage(2000, 30, 50), trace
    )
    answer = retrieval.Answer(
        "q", "hybrid", "gemini", "m", "not found in the data", [], [], True, run,
        llm.Usage(7000, 40, 150), "stop",
        {"retrieve_s": 1.0, "generate_s": 1.0, "total_s": 2.0},
    )  # fmt: skip
    seen = {}
    monkeypatch.setattr(cli.ReadOnlyGraph, "connect", lambda: FakeGraph({}))
    monkeypatch.setattr(
        cli.retrieval, "make_strategy", lambda name, graph, **o: seen.update(o) or name
    )
    monkeypatch.setattr(cli.retrieval, "answer", lambda *a: answer)
    assert cli.main(["ask", "q", "--strategy", "hybrid", "--no-expansion"]) == 0
    assert seen == {
        "backend": "gemini",
        "thinking": "low",
        "text2cypher": True,
        "expansion": False,
        "dry_run": False,
    }
    out = capsys.readouterr().out
    assert "linked:         Rule:5712 (id 1.0)" in out
    assert "text2cypher:    rejected: write clause not allowed: 'DELETE'" in out
    assert "                MATCH (n) DETACH DELETE n" in out
    assert "total 7190; text2cypher 2080" in out
