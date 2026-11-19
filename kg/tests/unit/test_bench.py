"""kg bench: strategies, stratified subsets, resumable runs and the budget guard
(fake strategies and answers, no Neo4j, no LLM)."""

import pytest

from kg import bench, cli, evaluation, retrieval
from kg.retrieval import Answer, Item, Retrieval, llm


def question(qid: str, qtype: str, **overrides) -> dict:
    q = {
        "id": qid,
        "type": qtype,
        "question": f"Question {qid}?",
        "gold_cypher": "MATCH ... RETURN ...",
        "gold_entity_ids": [] if qtype == "unanswerable" else ["Host:lab-db-01"],
        "gold_answer": [] if qtype == "unanswerable" else ["Database team"],
        "gold_key_points": ["a point"] if qtype == "sensemaking" else [],
        "notes": "n",
    }
    return {**q, **overrides}


QUESTIONS = (
    [question(f"sh-{i}", "single-hop") for i in range(1, 7)]
    + [question(f"mh-{i}", "multi-hop") for i in range(1, 4)]
    + [question("un-1", "unanswerable")]
)


@pytest.fixture
def splits(monkeypatch, tmp_path):
    dev, test = tmp_path / "dev.jsonl", tmp_path / "test.jsonl"
    dev.write_text(evaluation.dumps_questions(QUESTIONS))
    test.write_text("")
    monkeypatch.setattr(evaluation, "SPLITS", {"dev": dev, "test": test})
    monkeypatch.setattr(evaluation, "MANIFEST", tmp_path / "test.manifest.json")
    monkeypatch.setattr(evaluation, "RESULTS_DIR", tmp_path / "results")
    monkeypatch.setattr(bench, "git_commit", lambda: "abc+dirty")
    return tmp_path


def test_strategies_include_the_ablations() -> None:
    assert bench.parse_strategies("vector, hybrid-no-expansion,vector") == [
        "vector",
        "hybrid-no-expansion",
    ]
    assert bench.parse_strategies("all") == list(bench.STRATEGIES)
    assert bench.STRATEGIES["hybrid-no-text2cypher"] == (
        "hybrid",
        {"text2cypher": False},
    )
    assert set(bench.COST_PER_QUESTION) == set(bench.STRATEGIES)
    with pytest.raises(bench.BenchError, match="unknown strategies"):
        bench.parse_strategies("vector,bm25")


def test_stratified_subset_is_proportional_seeded_and_in_file_order() -> None:
    picked = bench.stratified(QUESTIONS, 5, seed=1)
    types = [q["type"] for q in picked]
    # 10 questions: 6/3/1 -> 3, 1.5, 0.5 -> largest remainder gives 3 + 2 + 0; every
    # type needs one, so the largest quota gives one to unanswerable
    assert types.count("single-hop") == 2 and types.count("multi-hop") == 2
    assert types.count("unanswerable") == 1
    assert picked == [q for q in QUESTIONS if q in picked]  # file order
    assert bench.stratified(QUESTIONS, 5, seed=1) == picked
    assert any(bench.stratified(QUESTIONS, 5, seed=s) != picked for s in range(2, 6))
    assert bench.stratified(QUESTIONS, 20, seed=1) == QUESTIONS
    assert [q["type"] for q in bench.stratified(QUESTIONS, 2, seed=0)] == [
        "single-hop",
        "multi-hop",
    ]


def test_default_dirs() -> None:
    from datetime import date

    day = date(2026, 11, 19)
    assert bench.default_dir("test", day).name == "bench-2026-11-19"
    assert bench.default_dir("dev", day).name == "bench-2026-11-19-dev"


def test_plan_checks_the_split_and_the_backend(splits) -> None:
    with pytest.raises(evaluation.QuestionError, match="is not frozen"):
        bench.plan("test", ["vector"])
    with pytest.raises(bench.BenchError, match="run on Gemini only"):
        bench.plan("dev", ["vector", "graphrag-drift"], backend="local")
    run = bench.plan("dev", ["vector"], subset=3, seed=2)
    assert len(run.questions) == 3 and run.settings["subset"] == {"n": 3, "seed": 2}
    assert run.out.name.endswith("-dev") and run.todo["vector"] == run.questions
    est = bench.estimate(run, lambda s: (0.01, 0.02))
    mean, upper = bench.COST_PER_QUESTION["vector"]
    assert est[0].mean_usd == pytest.approx(3 * (mean + 0.01))
    assert est[0].max_usd == pytest.approx(3 * (upper + 0.02))
    local = bench.plan("dev", ["vector"], backend="local")
    assert bench.estimate(local, None)[0].max_usd == 0


class FakeStrategy:
    name = "fake"


def fake_answer(question, strategy, backend="gemini", thinking="low", budget=0):
    items = [Item("host/lab-db-01", "host", ["Host:lab-db-01"], 1.0, "x", 10)]
    run = Retrieval(question, "fake", "<context/>", items, [], 10, 0.1)
    return Answer(
        question, "fake", backend, "m", "The Database team [Host:lab-db-01]",
        ["Host:lab-db-01"], [], False, run, llm.Usage(1000, 100, 100), "stop",
        {"retrieve_s": 0.1, "generate_s": 1.0, "total_s": 1.1},
    )  # fmt: skip


COST = (1000 * 1.5 + 200 * 7.5) / 1e6  # one fake answer on Gemini


def test_run_appends_rows_resumes_and_keeps_strategies_in_step(
    splits, monkeypatch
) -> None:
    monkeypatch.setattr(retrieval, "answer", fake_answer)
    names = ["vector", "hybrid"]
    run = bench.plan("dev", names, subset=4, seed=0)
    log: list[str] = []
    strategies = dict.fromkeys(names, FakeStrategy())
    spent, stopped = bench.run_plan(run, strategies, log=log.append)
    assert not stopped and spent == pytest.approx(8 * COST)
    rows = bench.load_rows(bench.results_path(run.out, "vector", "gemini"))
    assert [r["id"] for r in rows] == [q["id"] for q in run.questions]
    row = rows[0]
    assert row["strategy"] == "vector" and row["scorer"] == "contains"
    assert row["split"] == "dev" and row["subset"] == {"n": 4, "seed": 0}
    assert row["git_commit"] == "abc+dirty" and row["backend"] == "gemini"
    assert row["questions_sha256"] == evaluation.sha256_file(evaluation.SPLITS["dev"])
    assert row["correct"] is True and row["recall_at_k"] == 1.0
    # question-major: both strategies answer a question before the next one
    assert [line.split()[:2] for line in log[:2]] == [
        [run.questions[0]["id"], "vector"],
        [run.questions[0]["id"], "hybrid"],
    ]

    again = bench.plan("dev", names, subset=4, seed=0)
    assert again.todo == {"vector": [], "hybrid": []} and again.done["vector"] == 4
    with pytest.raises(bench.BenchError, match="holds rows of another run"):
        bench.plan("dev", names, subset=4, seed=1)  # another sample, same files


def test_budget_guard_stops_before_passing_max_usd(splits, monkeypatch) -> None:
    monkeypatch.setattr(retrieval, "answer", fake_answer)
    run = bench.plan("dev", ["vector"])
    log: list[str] = []
    spent, stopped = bench.run_plan(
        run,
        {"vector": FakeStrategy()},
        max_usd=3.5 * COST,
        upper={"vector": COST},
        log=log.append,
    )
    assert stopped and spent == pytest.approx(3 * COST)
    assert "stopped before" in log[-1] and "run again to resume" in log[-1]
    assert len(bench.load_rows(bench.results_path(run.out, "vector", "gemini"))) == 3


def test_cli_bench_needs_a_budget_and_refuses_above_it(
    splits, monkeypatch, capsys
) -> None:
    assert (
        cli.main(["bench", "--split", "dev", "--strategies", "vector", "--dry-run"])
        == 0
    )
    out = capsys.readouterr().out
    assert "split dev: dev.jsonl" in out and "vector" in out and "10    0" in out
    assert cli.main(["bench", "--split", "dev", "--strategies", "vector"]) == 1
    assert "needs --max-usd" in capsys.readouterr().err
    argv = ["bench", "--split", "dev", "--strategies", "vector,graphrag-drift"]
    assert cli.main([*argv, "--max-usd", "1"]) == 1
    assert "is above --max-usd 1.0" in capsys.readouterr().err

    monkeypatch.setattr(retrieval, "answer", fake_answer)
    monkeypatch.setattr(
        bench, "make_strategies", lambda names, *a: dict.fromkeys(names)
    )
    monkeypatch.setattr(cli.ReadOnlyGraph, "connect", lambda: None)
    run = [*argv[:4], "vector", "--max-usd", "0.5", "--subset", "2", "--no-judge"]
    assert cli.main(run) == 0
    out = capsys.readouterr().out
    assert "judge: none" in out
    assert (
        "this run spent $0.0060" in out and "vector                    2    2/2" in out
    )
    assert cli.main(run) == 0
    assert "nothing to do" in capsys.readouterr().out
    rows = (splits / "results").glob("*/vector-gemini.jsonl")
    assert [len(f.read_text().splitlines()) for f in rows] == [2]


def test_cli_bench_with_a_fake_judge_counts_its_cost(
    splits, monkeypatch, capsys
) -> None:
    from kg import judge as judging

    def generate(system, user, schema):
        if "declined" in schema["properties"]:
            text = '{"declined": false, "items": ["Database team"]}'
        else:
            text = '{"claims": [{"claim": "c", "evidence": "", "supported": true}]}'
        return llm.Generation(text, "j", llm.Usage(1000, 50, 50), 0.5, "stop")

    real = judging.Judge
    monkeypatch.setattr(judging, "Judge", lambda: real(generate))
    monkeypatch.setattr(retrieval, "answer", fake_answer)
    monkeypatch.setattr(
        bench, "make_strategies", lambda names, *a: dict.fromkeys(names)
    )
    monkeypatch.setattr(cli.ReadOnlyGraph, "connect", lambda: None)
    monkeypatch.setenv("GEMINI_API_KEY", "test-placeholder")
    argv = ["bench", "--split", "dev", "--strategies", "vector", "--subset", "1"]
    assert cli.main([*argv, "--max-usd", "0.5"]) == 0
    out = capsys.readouterr().out
    judge_cost = 2 * (1000 * 1.5 + 100 * 7.5) / 1e6
    assert f"this run spent ${COST + judge_cost:.4f}" in out
    [row] = bench.load_rows(next((splits / "results").glob("*/vector-gemini.jsonl")))
    assert row["scorer"] == "set" and row["correct"] is True
    assert row["faithfulness"] == 1.0 and row["citations_in_context"] is True
    assert row["judge"]["calls"] == 2
    assert row["judge"]["version"] == row["judge_version"] == real(generate).version
    assert row["judge"]["context"]["source"] == "prompt context"
    assert cli.main([*argv, "--max-usd", "0.5"]) == 0  # resumes: same judge version
    assert "nothing to do" in capsys.readouterr().out
