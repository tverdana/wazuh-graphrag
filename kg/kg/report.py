"""Benchmark report (`kg report`, D31): REPORT.md and PNG figures from a bench directory.

Reads every `<strategy>-<backend>.jsonl` that `kg bench` wrote in the directory and
writes, next to them, REPORT.md and two figures for slides (accuracy_by_type.png,
cost_vs_accuracy.png). No LLM and no clock: the same files give the same bytes
(bootstrap with a fixed seed, PNGs without a timestamp or software tag).

Statistics, per strategy over its questions:
- 95 % confidence intervals: percentile bootstrap over questions (BOOTSTRAP resamples,
  seed SEED) for accuracy, recall@k and faithfulness;
- paired comparison of hybrid with every other strategy on correctness: exact
  McNemar test (two-sided binomial on the discordant pairs) over the questions both
  answered, e.g. the graphrag-drift subset; Holm's step-down correction over the
  comparisons.
"""

import random
import statistics
from dataclasses import dataclass
from math import comb
from pathlib import Path

from kg import bench, evaluation

BOOTSTRAP = 10_000
SEED = 0
ALPHA = 0.05
REFERENCE = "hybrid"
DASH = "\u2013"  # an empty cell or a range
FIGURES = ("accuracy_by_type.png", "cost_vs_accuracy.png")
# reference palette of the dataviz method (light surface): ink, sequential blue
SURFACE, INK, INK_2, GRID = "#fcfcfb", "#0b0b0b", "#52514e", "#e4e3df"
SERIES = "#2a78d6"
BLUES = [
    "#cde2fb", "#b7d3f6", "#9ec5f4", "#86b6ef", "#6da7ec", "#5598e7", "#3987e5",
    "#2a78d6", "#256abf", "#1c5cab", "#184f95", "#104281", "#0d366b",
]  # fmt: skip


@dataclass
class Run:
    strategy: str
    backend: str
    rows: list[dict]  # question order of the split file, then id

    @property
    def label(self) -> str:
        return self.strategy if self.backend == "gemini" else f"{self.strategy} (local)"


def load_runs(out: Path) -> list[Run]:
    order = {name: i for i, name in enumerate(bench.STRATEGIES)}
    runs = []
    for path in sorted(out.glob("*.jsonl")):
        rows = bench.load_rows(path)
        if not rows:
            continue
        strategy, backend = rows[0]["strategy"], rows[0]["backend"]
        runs.append(Run(strategy, backend, rows))
    if not runs:
        raise bench.BenchError(f"no results (*.jsonl) in {out}")
    splits = {(r["split"], r["questions_sha256"]) for run in runs for r in run.rows}
    if len(splits) > 1:
        raise bench.BenchError(f"{out} mixes question files: {sorted(splits)}")
    ids = question_order(runs)
    for run in runs:
        run.rows.sort(key=lambda r: ids[r["id"]])
    runs.sort(key=lambda r: (order.get(r.strategy, 99), r.strategy, r.backend))
    return runs


def question_order(runs: list[Run]) -> dict[str, int]:
    """Question id -> position in the split file (rows of a subset run keep it)."""
    split = runs[0].rows[0]["split"]
    path = evaluation.SPLITS.get(split)
    known = (
        [q["id"] for q in evaluation.load_questions(path)]
        if path and path.is_file()
        else []
    )
    rest = sorted({r["id"] for run in runs for r in run.rows} - set(known))
    return {qid: i for i, qid in enumerate(known + rest)}


# --- statistics -----------------------------------------------------------------------


def mean(values: list[float]) -> float | None:
    return sum(values) / len(values) if values else None


def bootstrap_ci(
    values: list[float], resamples: int = BOOTSTRAP, seed: int = SEED
) -> tuple[float, float] | None:
    """Percentile bootstrap CI (1 - ALPHA) of the mean; None below two values."""
    if len(values) < 2:
        return None
    rng = random.Random(seed)
    n = len(values)
    means = sorted(sum(rng.choices(values, k=n)) / n for _ in range(resamples))
    return means[int(resamples * ALPHA / 2)], means[
        int(resamples * (1 - ALPHA / 2)) - 1
    ]


def mcnemar_exact(b: int, c: int) -> float:
    """Two-sided exact McNemar p: b, c = discordant pairs, Binomial(b + c, 1/2)."""
    n = b + c
    if n == 0:
        return 1.0
    tail = sum(comb(n, i) for i in range(min(b, c) + 1)) / 2**n
    return min(1.0, 2 * tail)


def holm(pvalues: list[float]) -> list[float]:
    """Holm-Bonferroni adjusted p-values, in the input order."""
    m = len(pvalues)
    order = sorted(range(m), key=lambda i: pvalues[i])
    adjusted, running = [0.0] * m, 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (m - rank) * pvalues[i]))
        adjusted[i] = running
    return adjusted


def values(rows: list[dict], key: str) -> list[float]:
    return [float(r[key]) for r in rows if r.get(key) is not None]


def summarise(run: Run) -> dict:
    rows = run.rows
    correct = values(rows, "correct")
    recall, faith = values(rows, "recall_at_k"), values(rows, "faithfulness")
    latency = [r["latency_s"]["total_s"] for r in rows]
    judge = [(r.get("judge") or {}).get("cost_usd", 0.0) for r in rows]
    scorers: dict[str, int] = {}
    for r in rows:
        scorers[r["scorer"]] = scorers.get(r["scorer"], 0) + 1
    return {
        "n": len(rows),
        "correct": int(sum(correct)),
        "accuracy": mean(correct),
        "accuracy_ci": bootstrap_ci(correct),
        "recall": mean(recall),
        "recall_ci": bootstrap_ci(recall),
        "precision": mean(values(rows, "precision_at_k")),
        "faithfulness": mean(faith),
        "faithfulness_ci": bootstrap_ci(faith),
        "faithfulness_n": len(faith),
        "citations_ok": mean(
            [
                float(r["citations_in_context"])
                for r in rows
                if "citations_in_context" in r
            ]
        ),
        "k": mean([r["k"] for r in rows]),
        "llm_calls": mean([r["llm_calls"] for r in rows]),
        "tokens": mean([r["tokens"]["total"] for r in rows]),
        "cost": mean([r["cost_usd"] for r in rows]),
        "cost_total": sum(r["cost_usd"] for r in rows),
        "judge_total": sum(judge),
        "latency": mean(latency),
        "latency_median": statistics.median(latency),
        "scorers": scorers,
        "judge_errors": sum(bool((r.get("judge") or {}).get("errors")) for r in rows),
    }


def paired(reference: Run, other: Run) -> dict:
    ref = {r["id"]: r["correct"] for r in reference.rows}
    oth = {r["id"]: r["correct"] for r in other.rows}
    shared = [qid for qid in ref if qid in oth]
    b = sum(ref[q] and not oth[q] for q in shared)
    c = sum(oth[q] and not ref[q] for q in shared)
    return {
        "n": len(shared),
        "both": sum(ref[q] and oth[q] for q in shared),
        "neither": sum(not ref[q] and not oth[q] for q in shared),
        "b": b,
        "c": c,
        "ref_acc": mean([float(ref[q]) for q in shared]),
        "other_acc": mean([float(oth[q]) for q in shared]),
        "p": mcnemar_exact(b, c),
    }


# --- markdown ---------------------------------------------------------------------------


def pct(value: float | None) -> str:
    return DASH if value is None else f"{100 * value:.0f} %"


def num(value: float | None, digits: int = 2) -> str:
    return DASH if value is None else f"{value:.{digits}f}"


def ci(
    interval: tuple[float, float] | None, scale: float = 100, digits: int = 0
) -> str:
    if interval is None:
        return ""
    lo, hi = (scale * v for v in interval)
    return f" [{lo:.{digits}f}{DASH}{hi:.{digits}f}]"


def table(header: list[str], rows: list[list[str]], align: str) -> list[str]:
    """align: one of l/r per column."""
    out = ["| " + " | ".join(header) + " |"]
    out.append("|" + "|".join("---:" if a == "r" else "---" for a in align) + "|")
    out += ["| " + " | ".join(row) + " |" for row in rows]
    return out


def write_report(out: Path) -> Path:
    runs = load_runs(out)
    stats = {run.label: summarise(run) for run in runs}
    first = runs[0].rows[0]
    all_rows = [r for run in runs for r in run.rows]
    types = [t for t in evaluation.TYPES if any(r["type"] == t for r in all_rows)]
    lines = [
        f"# Benchmark report: {out.name}",
        "",
        "Written by `uv run kg report` from the JSONL files in this directory (no LLM; "
        "the same files give the same report). Correctness, recall@k, precision@k, "
        "faithfulness and the judge: [eval/README.md](../../README.md); statistics: "
        "[D31](../../../docs/decisions.md).",
        "",
        f"- split **{first['split']}**, question file sha256 "
        f"`{first['questions_sha256'][:12]}`",
        f"- judge: {', '.join(sorted({str(r.get('judge_version')) for r in all_rows}))}",
        f"- answer model: {', '.join(sorted({f'{r["model"]} ({r["backend"]}, thinking {r["thinking"]})' for r in all_rows}))}",
        f"- code: {', '.join(sorted({r['git_commit'] for r in all_rows}))}; rows written "
        f"{min(r['run_at'] for r in all_rows)} {DASH} {max(r['run_at'] for r in all_rows)}",
        "- files: "
        + ", ".join(
            f"`{run.strategy}-{run.backend}.jsonl` ({len(run.rows)}"
            + (
                f", subset {run.rows[0]['subset']['n']} seed {run.rows[0]['subset']['seed']}"
                if run.rows[0].get("subset")
                else ""
            )
            + ")"
            for run in runs
        ),
        "",
        "## Overall",
        "",
        "Means over each strategy's questions, 95 % bootstrap confidence intervals in "
        "brackets. Accuracy: share of correct answers. recall@k: share of the gold "
        "entities in the k context items; precision@k: share of the items holding a "
        "gold entity (both over questions with gold entities). Faithfulness: share of "
        "the answer's claims the judge found in the context (answers with claims). "
        "Citations ok: no cited id outside the context.",
        "",
    ]
    lines += table(
        ["strategy", "n", "accuracy", "recall@k", "precision@k", "faithfulness",
         "citations ok", "mean k"],
        [
            [
                label,
                str(s["n"]),
                f"**{pct(s['accuracy'])}**{ci(s['accuracy_ci'])} ({s['correct']}/{s['n']})",
                num(s["recall"]) + ci(s["recall_ci"], 1, 2),
                num(s["precision"]),
                num(s["faithfulness"]) + ci(s["faithfulness_ci"], 1, 2)
                + (f" (n {s['faithfulness_n']})" if s["faithfulness_n"] != s["n"] else ""),
                pct(s["citations_ok"]),
                num(s["k"], 1),
            ]
            for label, s in stats.items()
        ],
        "lrrrrrrr",
    )  # fmt: skip
    lines += ["", "## Accuracy by question type", ""]
    lines += table(
        ["type", *stats],
        [[t, *(_type_cell(run, t) for run in runs)] for t in [*types, "all"]],
        "l" + "r" * len(runs),
    )
    lines += [
        "",
        "![accuracy by type](accuracy_by_type.png)",
        "",
        "## recall@k by question type",
        "",
    ]
    lines += table(
        ["type", *stats],
        [
            [
                t,
                *(
                    num(
                        mean(
                            values(
                                [r for r in run.rows if r["type"] == t], "recall_at_k"
                            )
                        )
                    )
                    for run in runs
                ),
            ]
            for t in types
            if t != "unanswerable"
        ],
        "l" + "r" * len(runs),
    )
    lines += _paired_section(runs)
    lines += ["", "## Cost, latency and accuracy", ""]
    lines += [
        "Answer cost is the strategy's own LLM calls (Gemini list price, thinking "
        "billed as output); the judge's cost is apart. Sorted by cost per question.",
        "",
    ]
    by_cost = sorted(stats.items(), key=lambda kv: (kv[1]["cost"], kv[0]))
    lines += table(
        ["strategy", "accuracy", "$ / question", "LLM calls / q", "tokens / q",
         "latency mean", "latency median", "answers $", "judge $"],
        [
            [
                label,
                pct(s["accuracy"]),
                f"{s['cost']:.4f}",
                num(s["llm_calls"], 1),
                f"{s['tokens']:,.0f}".replace(",", " "),
                f"{s['latency']:.1f} s",
                f"{s['latency_median']:.1f} s",
                f"{s['cost_total']:.4f}",
                f"{s['judge_total']:.4f}",
            ]
            for label, s in by_cost
        ],
        "lrrrrrrrr",
    )  # fmt: skip
    total = sum(s["cost_total"] for s in stats.values())
    judge_total = sum(s["judge_total"] for s in stats.values())
    lines += [
        "",
        f"Spent: answers ${total:.4f}, judge ${judge_total:.4f}, together "
        f"${total + judge_total:.4f}.",
        "",
        "![cost vs accuracy](cost_vs_accuracy.png)",
        "",
        "## Scorers",
        "",
        "Which scorer decided correctness (eval/README.md): `set` and `numeric` compare "
        "the values the judge extracted with the gold, `decline` needs an answer that "
        "asserts no answer to what was asked (a decline or a corrected premise, explained "
        "or not), `key-points` counts the key points the judge found covered, "
        "`contains` is the automatic check (no judge, or the judge failed).",
        "",
    ]
    scorer_names = sorted({k for s in stats.values() for k in s["scorers"]})
    lines += table(
        ["strategy", *scorer_names, "judge errors"],
        [
            [
                label,
                *(str(s["scorers"].get(k, 0)) for k in scorer_names),
                str(s["judge_errors"]),
            ]
            for label, s in stats.items()
        ],
        "l" + "r" * (len(scorer_names) + 1),
    )
    lines += _question_matrix(runs)
    path = out / "REPORT.md"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    figures(runs, stats, types, out)
    return path


def _type_cell(run: Run, qtype: str) -> str:
    rows = run.rows if qtype == "all" else [r for r in run.rows if r["type"] == qtype]
    if not rows:
        return DASH
    right = sum(r["correct"] for r in rows)
    return f"{right}/{len(rows)}"


def _paired_section(runs: list[Run]) -> list[str]:
    lines = ["", f"## Paired comparison: {REFERENCE} vs each strategy", ""]
    refs = {run.backend: run for run in runs if run.strategy == REFERENCE}
    others = [run for run in runs if run.strategy != REFERENCE and run.backend in refs]
    if not others:
        return [*lines, f"No `{REFERENCE}` results with another strategy to compare."]
    pairs = [paired(refs[run.backend], run) for run in others]
    adjusted = holm([p["p"] for p in pairs])
    lines += [
        f"Exact McNemar test on correctness over the questions both answered: "
        f"*{REFERENCE} only* and *other only* are the discordant pairs; p is two-sided; "
        f"Holm's correction over the {len(pairs)} comparison"
        f"{'s' if len(pairs) > 1 else ''}. A small n (a subset) cannot show small "
        "differences.",
        "",
    ]
    lines += table(
        ["strategy", "shared n", f"{REFERENCE} acc.", "other acc.", "both right",
         f"{REFERENCE} only", "other only", "both wrong", "p", "p (Holm)"],
        [
            [
                run.label, str(p["n"]), pct(p["ref_acc"]), pct(p["other_acc"]),
                str(p["both"]), str(p["b"]), str(p["c"]), str(p["neither"]),
                f"{p['p']:.4f}", f"{adj:.4f}",
            ]
            for run, p, adj in zip(others, pairs, adjusted, strict=True)
        ],
        "lrrrrrrrrr",
    )  # fmt: skip
    return lines


def _question_matrix(runs: list[Run]) -> list[str]:
    ids = question_order(runs)
    by_run = [{r["id"]: r for r in run.rows} for run in runs]
    rows = []
    for qid in sorted({q for b in by_run for q in b}, key=ids.__getitem__):
        cells = [b.get(qid) for b in by_run]
        qtype = next(c["type"] for c in cells if c)
        marks = [DASH if c is None else ("✓" if c["correct"] else "✗") for c in cells]
        answered = [c for c in cells if c]
        note = "all wrong" if not any(c["correct"] for c in answered) else ""
        rows.append([qid, qtype, *marks, note])
    lines = [
        "",
        "## Per question",
        "",
        f"✓ correct, ✗ wrong, {DASH} not run (subset).",
        "",
    ]
    return lines + table(
        ["id", "type", *(run.label for run in runs), ""],
        rows,
        "ll" + "l" * len(runs) + "l",
    )


# --- figures ----------------------------------------------------------------------------


def figures(runs: list[Run], stats: dict, types: list[str], out: Path) -> None:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.colors import LinearSegmentedColormap

    plt.rcParams.update(
        {
            "font.size": 15,
            "axes.edgecolor": GRID,
            "axes.labelcolor": INK_2,
            "xtick.color": INK_2,
            "ytick.color": INK_2,
            "text.color": INK,
            "figure.facecolor": SURFACE,
            "axes.facecolor": SURFACE,
            "savefig.facecolor": SURFACE,
        }
    )
    save = {"dpi": 150, "metadata": {"Software": None}, "bbox_inches": "tight"}

    # accuracy by type: strategies x types, every cell labelled; "all" set apart
    columns = [*types, "all"]
    left = {t: x + (0.2 if t == "all" else 0) for x, t in enumerate(columns)}
    fig, ax = plt.subplots(figsize=(13, 1.8 + 0.75 * len(runs)))
    cmap = LinearSegmentedColormap.from_list("blues", BLUES)
    for y, run in enumerate(runs):
        for t in columns:
            x = left[t]
            rows = run.rows if t == "all" else [r for r in run.rows if r["type"] == t]
            if not rows:
                ax.add_patch(
                    plt.Rectangle((x, y), 1, 1, facecolor=GRID, edgecolor=SURFACE, lw=2)
                )
                ax.text(x + 0.5, y + 0.5, DASH, ha="center", va="center", color=INK_2)
                continue
            right = sum(r["correct"] for r in rows)
            acc = right / len(rows)
            ax.add_patch(
                plt.Rectangle(
                    (x, y), 1, 1, facecolor=cmap(acc), edgecolor=SURFACE, lw=2
                )
            )
            ink = "white" if acc >= 0.55 else INK
            ax.text(x + 0.5, y + 0.42, f"{100 * acc:.0f}%", ha="center", va="center",
                    color=ink, fontsize=16, fontweight="bold")  # fmt: skip
            ax.text(x + 0.5, y + 0.75, f"{right}/{len(rows)}", ha="center",
                    va="center", color=ink, fontsize=11)  # fmt: skip
    ax.set_xlim(0, left["all"] + 1)
    ax.set_ylim(len(runs), 0)
    ax.set_xticks(
        [left[t] + 0.5 for t in columns],
        [t.replace("-", "-\n").replace("unanswerable", "unanswer-\nable").replace(
            "sensemaking", "sense-\nmaking").replace("aggregation", "aggre-\ngation")
         for t in columns],
        fontsize=13,
    )  # fmt: skip
    ax.set_yticks([y + 0.5 for y in range(len(runs))], [run.label for run in runs])
    ax.xaxis.tick_top()
    ax.tick_params(length=0)
    for spine in ax.spines.values():
        spine.set_visible(False)
    ax.set_title("Accuracy by question type", loc="left", pad=16, fontsize=18)
    fig.savefig(out / FIGURES[0], **save)
    plt.close(fig)

    # cost vs accuracy: one color, every point labelled, 95 % CI bars
    fig, ax = plt.subplots(figsize=(12, 6.75))
    labels = []
    costs = []
    for label, s in stats.items():
        x, y = max(s["cost"], 1e-4), 100 * s["accuracy"]
        costs.append(x)
        lo, hi = s["accuracy_ci"] or (s["accuracy"], s["accuracy"])
        ax.errorbar(x, y, yerr=[[y - 100 * lo], [100 * hi - y]], fmt="none",
                    ecolor=SERIES, elinewidth=2, capsize=5, alpha=0.5)  # fmt: skip
        ax.scatter([x], [y], s=110, color=SERIES, edgecolors=SURFACE, linewidths=2,
                   zorder=3)  # fmt: skip
        labels.append(
            ax.annotate(
                label,
                (x, y),
                xytext=(10, 4),
                textcoords="offset points",
                color=INK,
                fontsize=14,
                va="bottom",
            )
        )
    ax.set_xscale("log")
    ticks = [t for t in DOLLAR_TICKS if min(costs) / 1.6 <= t <= max(costs) * 1.6]
    ax.set_xticks(ticks, [f"${t:g}" for t in ticks])
    ax.minorticks_off()
    ax.set_xlim(min(costs) / 1.6, max(costs) * 1.8)
    ax.set_ylim(-5, 105)
    ax.set_xlabel("answer cost per question (log scale)")
    ax.set_ylabel("accuracy, % (95 % CI)")
    ax.grid(True, color=GRID, linewidth=1)
    ax.set_axisbelow(True)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    ax.set_title("Cost vs accuracy", loc="left", fontsize=18)
    _separate(fig, labels)
    fig.savefig(out / FIGURES[1], **save)
    plt.close(fig)


DOLLAR_TICKS = (0.001, 0.002, 0.005, 0.01, 0.02, 0.05, 0.1, 0.2, 0.5, 1.0, 2.0)


def _separate(fig, labels: list) -> None:
    """Move point labels down, top label first, until none overlaps another."""
    renderer = fig.canvas.get_renderer()
    placed = []
    for ann in sorted(labels, key=lambda a: (-a.xy[1], a.xy[0])):
        for _ in range(30):
            box = ann.get_window_extent(renderer)
            if not any(box.overlaps(other) for other in placed):
                break
            dx, dy = ann.xyann
            ann.xyann = (dx, dy - 8)
        placed.append(ann.get_window_extent(renderer))


def latest_dir() -> Path:
    """The bench-* directory written last."""
    dirs = [p for p in evaluation.RESULTS_DIR.glob("bench-*") if p.is_dir()]
    if not dirs:
        raise bench.BenchError(f"no bench-* directory in {evaluation.RESULTS_DIR}")
    return max(dirs, key=lambda p: (p.stat().st_mtime, p.name))
