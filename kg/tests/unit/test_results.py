"""kg report --numbers / --slides: the review flips, the sensitivity analysis, figures."""

import pytest
from test_report import DEV, row, write

from kg import cli, evaluation, report, results

BENCH = evaluation.RESULTS_DIR / "bench-2026-12-01"
REVIEW = """# Review

## Verdicts I disagree with

| question | strategy | judge | why I disagree |
|---|---|---|---|
| {wrong} | hybrid, vector | wrong | a correct decline |

**Cause.** prose with | pipes | that is not a row

## Gold notes
| {right} | hybrid | wrong | outside the section, ignored |
"""


@pytest.fixture
def bench_dir(tmp_path):
    """hybrid wrong on ag-2 only, vector right on every second question."""
    out = tmp_path / "bench-2026-12-01"
    write(out, "vector", [
        {**row(q, "vector", i % 2 == 0, 0.013), "correct_contains": i % 2 == 0}
        for i, q in enumerate(DEV)
    ])  # fmt: skip
    write(out, "hybrid", [
        {**row(q, "hybrid", q["id"] != "ag-2", 0.015), "correct_contains": True}
        for q in DEV
    ])  # fmt: skip
    return out


def wrong_for_both(bench_dir) -> str:
    runs = {r.strategy: r for r in report.load_runs(bench_dir)}
    vector = {r["id"]: r["correct"] for r in runs["vector"].rows}
    assert not vector["ag-2"]
    return "ag-2"


def test_review_flips_reads_only_its_table(bench_dir) -> None:
    qid = wrong_for_both(bench_dir)
    (bench_dir / "REVIEW.md").write_text(REVIEW.format(wrong=qid, right=DEV[0]["id"]))
    runs = report.load_runs(bench_dir)
    assert results.review_flips(bench_dir / "REVIEW.md", runs) == [
        ("hybrid", qid),
        ("vector", qid),
    ]


def test_review_flips_refuses_a_correct_row_or_an_unknown_run(bench_dir) -> None:
    runs = report.load_runs(bench_dir)
    review = bench_dir / "REVIEW.md"
    review.write_text(REVIEW.format(wrong=DEV[0]["id"], right="x"))
    with pytest.raises(results.ReviewError, match="judged correct"):
        results.review_flips(review, runs)
    review.write_text(
        REVIEW.format(wrong="ag-2", right="x").replace("hybrid, ", "drift, ")
    )
    with pytest.raises(results.ReviewError, match="no row for drift"):
        results.review_flips(review, runs)
    review.write_text("# no table\n")
    with pytest.raises(results.ReviewError, match="no 'Verdicts I disagree with'"):
        results.review_flips(review, runs)


def test_reviewed_flips_copies_and_agreement(bench_dir) -> None:
    runs = report.load_runs(bench_dir)
    flips = [("hybrid", "ag-2"), ("vector", "ag-2")]
    review = results.reviewed(runs, flips)
    by = {run.label: run for run in review}
    assert all(r["correct"] for r in by["hybrid"].rows)
    # the original rows are untouched
    assert not next(r for r in runs[1].rows if r["id"] == "ag-2")["correct"]
    agree = results.verdict_agreement(runs, flips)
    n = 2 * len(DEV)
    assert agree["judge"]["n"] == n and agree["judge"]["false_neg"] == 2
    assert agree["judge"]["false_pos"] == 0
    # contains passed hybrid's wrong ag-2 (now read as right) and nothing else wrong
    assert agree["contains"]["false_pos"] == 0 and agree["contains"]["false_neg"] == 1


def test_ranking_and_comparisons(bench_dir) -> None:
    runs = report.load_runs(bench_dir)
    assert results.ranking(runs) == ["hybrid", "vector"]
    [(other, p, adj)] = results.comparisons(runs)
    assert other.strategy == "vector" and p["c"] == 0 and adj == p["p"]
    assert results.local_vs_cloud(runs) is None


def test_slides_are_1920_wide_and_deterministic(bench_dir, tmp_path) -> None:
    from PIL import Image

    out = tmp_path / "figures"
    first = results.slides(bench_dir, out)
    assert [p.name for p in first] == [
        "accuracy_ci.png", "accuracy_by_type.png", "cost_vs_accuracy.png"
    ]  # fmt: skip
    data = {p.name: p.read_bytes() for p in first}
    for path in first:
        with Image.open(path) as image:
            assert image.size == (results.WIDTH, results.HEIGHT)
        assert b"Software" not in data[path.name]
    results.slides(bench_dir, out)
    assert {p.name: p.read_bytes() for p in first} == data
    assert not (bench_dir / "REPORT.md").exists()


def test_fit_png_centres_on_the_slide(tmp_path) -> None:
    from PIL import Image

    Image.new("RGB", (400, 100), "black").save(tmp_path / "raw.png")
    results.fit_png(tmp_path / "raw.png", tmp_path / "fit.png", margin=40)
    with Image.open(tmp_path / "fit.png") as image:
        assert image.size == (1920, 1080)
        assert image.getpixel((960, 540)) == (0, 0, 0)
        assert image.getpixel((10, 540)) != (0, 0, 0)


def test_committed_bench_numbers() -> None:
    """The numbers docs/results.md quotes, from the committed run."""
    text = "\n".join(results.numbers(BENCH))
    assert f"hybrid                 28/35  80 % [66{report.DASH}91]" in text
    assert "flipped: cg-4 hybrid, mh-5 hybrid (local)" in text
    assert "== sensitivity: the 15 verdicts of REVIEW.md read as correct" in text
    assert "graphrag-drift         judge  8/20 40 %  ->  reviewed 12/20 60 %" in text
    assert "significance changed at 0.05 (Holm): graphrag-drift" in text
    assert "judge                  agree 64/65  kappa 0.968" in text
    assert "contains               agree 57/65  kappa 0.752" in text
    assert "split over several graphrag entities 77 of 108" in text
    assert "spent: answers $9.2374, judge $4.7478, together $13.9852" in text


def test_cli_report_numbers_writes_nothing(capsys) -> None:
    before = {p.name: p.stat().st_mtime_ns for p in BENCH.iterdir()}
    assert cli.main(["report", str(BENCH), "--numbers"]) == 0
    assert "== worked example: mh-4" in capsys.readouterr().out
    assert {p.name: p.stat().st_mtime_ns for p in BENCH.iterdir()} == before
