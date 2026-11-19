"""kg report: statistics, the tables, and that the same JSONL gives the same bytes."""

import json

import pytest

from kg import bench, cli, evaluation, report

DEV = evaluation.load_questions(evaluation.SPLITS["dev"])


def row(q: dict, strategy: str, correct: bool, cost: float, subset=None) -> dict:
    gold = bool(q["gold_entity_ids"])
    return {
        "id": q["id"], "type": q["type"], "strategy": strategy, "backend": "gemini",
        "split": "dev", "questions_sha256": "ab" * 32, "subset": subset,
        "thinking": "low", "judge_version": "gemini-4-hydrogen/low/abc",
        "model": "gemini-4-hydrogen", "git_commit": "abc123", "run_at": "2026-11-19T10:00:00+00:00",
        "correct": correct, "scorer": "set", "recall_at_k": 0.5 if gold else None,
        "precision_at_k": 0.25 if gold else None, "faithfulness": 1.0 if correct else 0.5,
        "citations_in_context": True, "k": 20, "llm_calls": 1, "tokens": {"total": 6000},
        "cost_usd": cost, "latency_s": {"total_s": 4.0},
        "judge": {"cost_usd": 0.01, "errors": []},
    }  # fmt: skip


def write(out, strategy: str, rows: list[dict]) -> None:
    out.mkdir(parents=True, exist_ok=True)
    (out / f"{strategy}-gemini.jsonl").write_text(
        "".join(json.dumps(r) + "\n" for r in rows)
    )


@pytest.fixture
def bench_dir(tmp_path):
    out = tmp_path / "bench-2026-11-19-dev"
    write(
        out, "vector", [row(q, "vector", i % 2 == 0, 0.013) for i, q in enumerate(DEV)]
    )
    write(out, "hybrid", [row(q, "hybrid", q["id"] != "ag-2", 0.015) for q in DEV])
    sub = DEV[::2]  # 6 questions
    write(
        out,
        "graphrag-drift",
        [row(q, "graphrag-drift", False, 0.23, {"n": 6, "seed": 1}) for q in sub],
    )
    return out


def test_mcnemar_exact_and_holm() -> None:
    assert report.mcnemar_exact(0, 0) == 1.0
    assert report.mcnemar_exact(5, 0) == pytest.approx(2 / 32)
    assert report.mcnemar_exact(0, 5) == report.mcnemar_exact(5, 0)
    # b=7, c=2: 2 * P(X <= 2), X ~ Bin(9, 1/2) = 2 * 46 / 512
    assert report.mcnemar_exact(7, 2) == pytest.approx(2 * 46 / 512)
    assert report.mcnemar_exact(3, 3) == 1.0
    assert report.holm([0.01, 0.04, 0.03]) == pytest.approx([0.03, 0.06, 0.06])
    assert report.holm([0.5, 0.9]) == pytest.approx([1.0, 1.0])


def test_bootstrap_ci_is_seeded_and_brackets_the_mean() -> None:
    values = [1.0] * 9 + [0.0] * 3
    lo, hi = report.bootstrap_ci(values, resamples=2000)
    assert lo < 0.75 < hi and report.bootstrap_ci(values, resamples=2000) == (lo, hi)
    assert report.bootstrap_ci([1.0, 1.0, 1.0]) == (1.0, 1.0)
    assert report.bootstrap_ci([1.0]) is None


def test_paired_uses_shared_questions_only(bench_dir) -> None:
    runs = {r.strategy: r for r in report.load_runs(bench_dir)}
    p = report.paired(runs["hybrid"], runs["graphrag-drift"])
    # drift ran 6 questions (every second one); hybrid wrong on ag-2 only
    assert p["n"] == 6 and p["c"] == 0 and p["both"] == 0
    assert p["b"] == sum(q["id"] != "ag-2" for q in DEV[::2])
    assert [r.strategy for r in report.load_runs(bench_dir)] == [
        "vector",
        "hybrid",
        "graphrag-drift",
    ]


def test_report_is_deterministic_and_complete(bench_dir) -> None:
    path = report.write_report(bench_dir)
    first = {
        p.name: p.read_bytes() for p in bench_dir.iterdir() if p.suffix != ".jsonl"
    }
    assert set(first) == {"REPORT.md", *report.FIGURES}
    report.write_report(bench_dir)
    again = {
        p.name: p.read_bytes() for p in bench_dir.iterdir() if p.suffix != ".jsonl"
    }
    assert again == first
    text = path.read_text()
    for heading in (
        "## Overall", "## Accuracy by question type", "## recall@k by question type",
        "## Paired comparison: hybrid vs each strategy", "## Cost, latency and accuracy",
        "## Scorers", "## Per question",
    ):  # fmt: skip
        assert heading in text
    assert "| hybrid | 12 | **92 %**" in text and "(11/12)" in text
    assert (
        "subset 6 seed 1" in text
        and f"| ag-2 | aggregation | ✗ | ✗ | {report.DASH} | all wrong |" in text
    )
    assert "Spent: answers $1.7160, judge $0.3000" in text
    assert b"Software" not in first["accuracy_by_type.png"]


def test_report_refuses_mixed_question_files(bench_dir) -> None:
    rows = bench.load_rows(bench_dir / "vector-gemini.jsonl")
    write(bench_dir, "vector", [{**rows[0], "questions_sha256": "cd" * 32}, *rows[1:]])
    with pytest.raises(bench.BenchError, match="mixes question files"):
        report.load_runs(bench_dir)


def test_cli_report(bench_dir, capsys) -> None:
    assert cli.main(["report", str(bench_dir)]) == 0
    assert "REPORT.md" in capsys.readouterr().out
    assert cli.main(["report", str(bench_dir.parent / "nothing")]) == 1
    assert "no results" in capsys.readouterr().err
