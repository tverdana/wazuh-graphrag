"""Numbers and slide figures of the results write-up (docs/results.md).

`kg report --numbers [DIR]` prints every number docs/results.md uses, from committed
files only (no LLM, no graph, nothing written):
- the bench run's JSONL rows, with `kg report`'s statistics (bootstrap CIs, exact
  McNemar, Holm);
- the run's REVIEW.md: the verdicts the hand review disagrees with, flipped for the
  sensitivity analysis (each must be a row the judge scored wrong);
- the judge check against hand labels (JUDGE_CHECK);
- GraphRAG's extraction quality and index cost (kg/msgraphrag/output/).

`kg report --slides OUT` writes the slide figures, WIDTH x HEIGHT PNG: accuracy with
CIs, accuracy by type, cost vs accuracy, and every OUT/*.mmd rendered by the pinned
mermaid-cli Docker image (MERMAID_IMAGE). Like `kg report`, the same inputs give the
same bytes (PNGs without a software tag).
"""

import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

from kg import bench, evaluation, judge, msgraphrag, report
from kg.report import BLUES, DASH, GRID, INK, INK_2, SERIES, SURFACE, Run

JUDGE_CHECK = evaluation.RESULTS_DIR / "judge-check-2026-12-01-hydrogen.json"
EXAMPLE = "mh-4"  # the worked example of docs/results.md
WIDTH, HEIGHT, DPI = 1920, 1080, 150
MERMAID_IMAGE = "minlag/mermaid-cli:11.4.2"
MUTED = "#9b9a95"  # the strategies that are not hybrid, on the slides
# run label -> slide name, in the order of the two groups of the slides
GROUPS = {
    "Retrieval strategies": {
        "hybrid": "Hybrid (ours)",
        "vector": "Vector RAG",
        "graphrag-drift": "GraphRAG DRIFT *",
        "graphrag-local": "GraphRAG Local",
        "graphrag-global": "GraphRAG Global",
    },
    "Hybrid ablations": {
        "hybrid-no-expansion": "Hybrid, no expansion",
        "hybrid (local)": "Hybrid, local model",
        "hybrid-no-text2cypher": "Hybrid, no Text2Cypher",
    },
}
NAMES = {label: name for group in GROUPS.values() for label, name in group.items()}
FOOTNOTE = (
    "* DRIFT on a stratified 20-question subset.  Verdicts of the LLM judge.  "
    "Answers: gemini-4-hydrogen; local model qwen3.5:9b."
)
# cost figure: run label -> label offset in points, alignment (default: right of it)
LABEL_AT = {
    "hybrid-no-expansion": (-16, 12, "right", "center"),
    "graphrag-drift": (0, 18, "center", "bottom"),
}


class ReviewError(bench.BenchError):
    pass


# --- the hand review --------------------------------------------------------------------


def review_flips(path: Path, runs: list[Run]) -> list[tuple[str, str]]:
    """(run label, question id) of every verdict REVIEW.md disagrees with.

    Reads the table under "## Verdicts I disagree with": question | strategies
    (comma-separated run labels) | judge | why.
    """
    text = path.read_text(encoding="utf-8")
    if "## Verdicts I disagree with" not in text:
        raise ReviewError(f"{path} has no 'Verdicts I disagree with' section")
    section = text.split("## Verdicts I disagree with", 1)[1].split("\n## ", 1)[0]
    rows = {run.label: {r["id"]: r for r in run.rows} for run in runs}
    flips = []
    for line in section.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 3 or cells[2] != "wrong":  # prose, header, separator
            continue
        qid = cells[0]
        for label in (s.strip() for s in cells[1].split(",")):
            row = rows.get(label, {}).get(qid)
            if row is None:
                raise ReviewError(f"{path.name}: no row for {label} on {qid}")
            if row["correct"]:
                raise ReviewError(f"{path.name}: {label} on {qid} is judged correct")
            flips.append((label, qid))
    return flips


def reviewed(runs: list[Run], flips: list[tuple[str, str]]) -> list[Run]:
    """The runs with the flipped verdicts read as correct (rows copied)."""
    flipped = set(flips)
    return [
        Run(
            run.strategy,
            run.backend,
            [
                {**r, "correct": True} if (run.label, r["id"]) in flipped else r
                for r in run.rows
            ],
        )
        for run in runs
    ]


# --- statistics -------------------------------------------------------------------------


def comparisons(runs: list[Run]) -> list[tuple[Run, dict, float]]:
    """(other run, paired stats, Holm p) for hybrid vs each run of its backend."""
    refs = {run.backend: run for run in runs if run.strategy == report.REFERENCE}
    others = [r for r in runs if r.strategy != report.REFERENCE and r.backend in refs]
    pairs = [report.paired(refs[run.backend], run) for run in others]
    adjusted = report.holm([p["p"] for p in pairs])
    return list(zip(others, pairs, adjusted, strict=True))


def local_vs_cloud(runs: list[Run]) -> dict | None:
    """Hybrid with Gemini answers vs hybrid with the local model, paired."""
    hybrid = {run.backend: run for run in runs if run.strategy == report.REFERENCE}
    if "gemini" not in hybrid or "local" not in hybrid:
        return None
    return report.paired(hybrid["gemini"], hybrid["local"])


def ranking(runs: list[Run]) -> list[str]:
    """Labels of the runs over the whole split, best accuracy first."""
    n = max(len(run.rows) for run in runs)
    full = [run for run in runs if len(run.rows) == n]
    acc = {
        run.label: report.mean([float(r["correct"]) for r in run.rows]) for run in full
    }
    return sorted(acc, key=lambda label: (-acc[label], label))


def verdict_agreement(runs: list[Run], flips: list[tuple[str, str]]) -> dict:
    """The judge and the `contains` check against the review's reading, every row."""
    flipped = set(flips)
    results = [
        {
            "expected": bool(r["correct"]) or (run.label, r["id"]) in flipped,
            "judge": bool(r["correct"]),
            "contains": bool(r["correct_contains"]),
        }
        for run in runs
        for r in run.rows
    ]
    return {
        "judge": judge.agreement(results, "judge"),
        "contains": judge.agreement(results, "contains"),
    }


# --- numbers ----------------------------------------------------------------------------


def _p(value: float) -> str:
    return f"{value:.4f}" if value >= 0.0001 else f"{value:.1e}"


def _paired_lines(runs: list[Run]) -> list[str]:
    lines = []
    for run, p, adj in comparisons(runs):
        verdict = "significant" if adj < report.ALPHA else "not significant"
        lines.append(
            f"  hybrid vs {run.label:22} n {p['n']:2}  hybrid {report.pct(p['ref_acc'])}"
            f" vs {report.pct(p['other_acc']):>4}  discordant {p['b']:2} / {p['c']}  "
            f"p {_p(p['p'])}  Holm {_p(adj)}  {verdict} at {report.ALPHA}"
        )
    lv = local_vs_cloud(runs)
    if lv:
        lines.append(
            f"  local vs cloud (hybrid): n {lv['n']}  cloud {report.pct(lv['ref_acc'])} "
            f"vs local {report.pct(lv['other_acc'])}  discordant {lv['b']} / {lv['c']}  "
            f"p {_p(lv['p'])} (not in the Holm family)"
        )
    return lines


def _example_lines(runs: list[Run], qid: str) -> list[str]:
    lines = [f"== worked example: {qid}"]
    for run in runs:
        row = next((r for r in run.rows if r["id"] == qid), None)
        if row is None:
            continue
        c = row.get("correctness") or {}
        lines.append(
            f"  {run.label:22} {'correct' if row['correct'] else 'wrong  '}  "
            f"k {row['k']:3}  recall@k {report.num(row['recall_at_k'])}  "
            f"calls {row['llm_calls']:2}  ${row['cost_usd']:.4f}  "
            f"{row['latency_s']['total_s']:.1f} s  items {c.get('items')}  "
            f"missed entities {row.get('gold_entities_missed')}"
        )
        t2c = (row.get("trace") or {}).get("text2cypher")
        if t2c:
            lines.append(f"  {'':22} Text2Cypher {t2c['status']}, {t2c['rows']} row(s)")
    return lines


def _quality_lines() -> list[str]:
    q = json.loads((msgraphrag.OUTPUT_DIR / "quality.json").read_text())
    run = json.loads((msgraphrag.OUTPUT_DIR / msgraphrag.RUN_FILE).read_text())
    found = sum(c["found"] for c in q["per_card"])
    ids = sum(c["entity_ids"] for c in q["per_card"])
    support = q["relationships_by_graph_support"]
    sizes = ", ".join(f"{n} into {k}" for k, n in q["split_sizes"].items())
    return [
        "== GraphRAG extraction quality (kg/msgraphrag/output/quality.json)",
        f"  cards {q['cards']}, extracted entities {q['entities']}, "
        f"relationships {q['relationships']}",
        f"  entity recall per card {found}/{ids} = {found / ids:.3f} (macro "
        f"{q['recall_macro']}), {q['cards_full_recall']} cards complete",
        f"  entities with no node in the graph {q['unmatched_entities']} of "
        f"{q['entities']} (software {q['unmatched_by_type'].get('SOFTWARE', 0)})",
        f"  ontology entities split over several graphrag entities "
        f"{q['split_ids']} of {q['ontology_ids_in_cards']} ({sizes})",
        f"  relationships with both ends aligned {q['relationships_aligned']}: "
        + ", ".join(f"{k} {v}" for k, v in support.items()),
        f"  titles with a word in none of their cards {q['ungrounded_titles']}",
        "  index cost: "
        + ", ".join(
            f"{r['phase']} {r['total']['calls']} calls ${r['total']['cost_usd']:.4f}"
            for r in run["runs"]
        )
        + f"; total ${sum(r['total']['cost_usd'] for r in run['runs']):.4f}",
    ]


def _data_lines() -> list[str]:
    from kg.etl import runtime

    doc = json.loads(runtime.BENCHMARK_SNAPSHOT.read_text())
    nodes: dict[str, int] = {}
    for part in doc["parts"]:
        for label, rows in part["nodes"].items():
            nodes[label] = nodes.get(label, 0) + len(rows)
    cards = [
        json.loads(line) for line in msgraphrag.CORPUS_FILE.read_text().splitlines()
    ]
    types: dict[str, int] = {}
    for card in cards:
        types[card["type"]] = types.get(card["type"], 0) + 1
    return [
        f"== data: {runtime.BENCHMARK_SNAPSHOT.name} ("
        + ", ".join(f"{label} {n}" for label, n in nodes.items())
        + f"); static layer {', '.join(doc['static_layer'].values())}",
        f"  corpus {msgraphrag.CORPUS_FILE.name}: {len(cards)} cards ("
        + ", ".join(f"{t} {n}" for t, n in sorted(types.items()))
        + ")",
    ]


def numbers(out: Path) -> list[str]:
    runs = report.load_runs(out)
    stats = {run.label: report.summarise(run) for run in runs}
    rows = [r for run in runs for r in run.rows]
    questions = evaluation.load_questions(evaluation.SPLITS[rows[0]["split"]])
    counts = {t: sum(q["type"] == t for q in questions) for t in evaluation.TYPES}
    lines = [
        f"# numbers of {out.name} (kg report --numbers)",
        "",
        *_data_lines(),
        "",
        f"== test set: {len(questions)} questions, sha256 "
        f"{rows[0]['questions_sha256'][:12]}: "
        + ", ".join(f"{t} {n}" for t, n in counts.items()),
        "",
        "== accuracy (judge verdicts), 95 % bootstrap CI",
    ]
    for label, s in stats.items():
        lines.append(
            f"  {label:22} {s['correct']:2}/{s['n']}  {report.pct(s['accuracy']):>4}"
            f"{report.ci(s['accuracy_ci'])}  recall@k {report.num(s['recall'])}"
            f"{report.ci(s['recall_ci'], 1, 2)}  precision@k "
            f"{report.num(s['precision'])}  faithfulness {report.num(s['faithfulness'])}"
            f" (n {s['faithfulness_n']})  mean k {s['k']:.1f}"
        )
    types = [t for t in evaluation.TYPES if any(r["type"] == t for r in rows)]
    lines += ["", "== accuracy by type (right/answered)"]
    lines.append(f"  {'':22} " + "  ".join(f"{t[:12]:>12}" for t in types))
    for run in runs:
        lines.append(
            f"  {run.label:22} "
            + "  ".join(f"{report._type_cell(run, t):>12}" for t in types)
        )
    lines += [
        "",
        "== paired tests, judge verdicts (exact McNemar; Holm over the family)",
    ]
    lines += _paired_lines(runs)
    by = {run.label: run for run in runs}
    h = stats[report.REFERENCE]
    lines += ["", "== ablations (hybrid = linking + expansion + Text2Cypher)"]
    for label in ("hybrid-no-text2cypher", "hybrid-no-expansion"):
        if label in by:
            s = stats[label]
            lines.append(
                f"  {label:22} {s['correct']}/{s['n']} vs hybrid {h['correct']}/{h['n']}"
                f"  tokens/q {s['tokens']:.0f} vs {h['tokens']:.0f} "
                f"({s['tokens'] / h['tokens']:.2f}x)  $/q {s['cost']:.4f} vs "
                f"{h['cost']:.4f}  mean k {s['k']:.1f} vs {h['k']:.1f}"
            )
    lines += ["", "== cost and latency per question (answers; judge apart)"]
    for label, s in sorted(stats.items(), key=lambda kv: (kv[1]["cost"], kv[0])):
        lines.append(
            f"  {label:22} ${s['cost']:.4f}  calls {s['llm_calls']:.1f}  tokens "
            f"{s['tokens']:.0f}  latency mean {s['latency']:.1f} s median "
            f"{s['latency_median']:.1f} s  answers ${s['cost_total']:.4f}  judge "
            f"${s['judge_total']:.4f}"
        )
    answers = sum(s["cost_total"] for s in stats.values())
    judged = sum(s["judge_total"] for s in stats.values())
    lines.append(
        f"  spent: answers ${answers:.4f}, judge ${judged:.4f}, together "
        f"${answers + judged:.4f}"
    )
    check = json.loads(JUDGE_CHECK.read_text())
    lines += ["", f"== judge validation: hand labels ({JUDGE_CHECK.name})"]
    for key, name in (
        ("correctness", "judge"),
        ("correctness_contains", "contains"),
        ("faithfulness", "faithfulness judge"),
    ):
        a = check["summary"][key]
        lines.append(
            f"  {name:22} agree {a['agree']}/{a['n']}  kappa {a['kappa']}  false pos "
            f"{a['false_pos']}  false neg {a['false_neg']}"
        )
    flips = review_flips(out / "REVIEW.md", runs)
    agree = verdict_agreement(runs, flips)
    lines += [
        "",
        "== judge validation: the benchmark's verdicts vs the review's reading",
    ]
    for name, a in agree.items():
        lines.append(
            f"  {name:22} agree {a['agree']}/{a['n']}  kappa {a['kappa']}  false pos "
            f"{a['false_pos']}  false neg {a['false_neg']}"
        )
    review = reviewed(runs, flips)
    rstats = {run.label: report.summarise(run) for run in review}
    lines += [
        "",
        f"== sensitivity: the {len(flips)} verdicts of REVIEW.md read as correct",
        "  flipped: "
        + ", ".join(
            f"{qid} {label}" for label, qid in sorted(flips, key=lambda f: f[1])
        ),
    ]
    for label, s in rstats.items():
        lines.append(
            f"  {label:22} judge {stats[label]['correct']:2}/{s['n']} "
            f"{report.pct(stats[label]['accuracy']):>4}  ->  reviewed {s['correct']:2}/"
            f"{s['n']} {report.pct(s['accuracy']):>4}{report.ci(s['accuracy_ci'])}"
        )
    lines.append(f"  ranking, judge:    {' > '.join(ranking(runs))}")
    lines.append(f"  ranking, reviewed: {' > '.join(ranking(review))}")
    lines += _paired_lines(review)
    changed = [
        f"{run.label} (Holm {_p(before)} -> {_p(after)})"
        for (run, _, before), (_, _, after) in zip(
            comparisons(runs), comparisons(review), strict=True
        )
        if (before < report.ALPHA) != (after < report.ALPHA)
    ]
    lines.append(
        "  significance changed at "
        f"{report.ALPHA} (Holm): {', '.join(changed) if changed else 'none'}"
    )
    lines += ["", *_quality_lines(), "", *_example_lines(runs, EXAMPLE)]
    return lines


# --- slide figures ----------------------------------------------------------------------


def _figure(plt, left: float, bottom: float, right: float, top: float):
    fig = plt.figure(figsize=(WIDTH / DPI, HEIGHT / DPI), dpi=DPI)
    ax = fig.add_axes((left, bottom, right - left, top - bottom))
    return fig, ax


def _save(plt, fig, path: Path) -> None:
    fig.savefig(path, dpi=DPI, metadata={"Software": None})
    plt.close(fig)


def _ordered(runs: list[Run]) -> list[tuple[str, list[Run]]]:
    by = {run.label: run for run in runs}
    return [
        (group, [by[label] for label in labels if label in by])
        for group, labels in GROUPS.items()
    ]


def slides(out: Path, figures: Path) -> list[Path]:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.colors import LinearSegmentedColormap
    from matplotlib.transforms import blended_transform_factory

    runs = report.load_runs(out)
    stats = {run.label: report.summarise(run) for run in runs}
    figures.mkdir(parents=True, exist_ok=True)
    plt.rcParams.update(
        {
            "font.size": 18,
            "axes.edgecolor": GRID,
            "axes.labelcolor": INK_2,
            "xtick.color": INK_2,
            "ytick.color": INK,
            "text.color": INK,
            "figure.facecolor": SURFACE,
            "axes.facecolor": SURFACE,
        }
    )
    written = []

    # accuracy with 95 % CIs: one row per run in two groups, hybrid emphasised
    fig, ax = _figure(plt, 0.3, 0.13, 0.97, 0.86)
    beside = blended_transform_factory(fig.transFigure, ax.transData)
    y, ticks, names = 0.0, [], []
    for group, members in _ordered(runs):
        ax.text(0.02, y, group, transform=beside, va="center", fontsize=17,
                color=INK_2, fontweight="bold")  # fmt: skip
        y += 1
        for run in members:
            s = stats[run.label]
            acc, (lo, hi) = 100 * s["accuracy"], s["accuracy_ci"]
            ours = run.label == report.REFERENCE
            color = SERIES if ours else MUTED
            ax.plot([100 * lo, 100 * hi], [y, y], color=color, lw=4,
                    solid_capstyle="round", alpha=0.45)  # fmt: skip
            ax.scatter([acc], [y], s=260, color=color, edgecolors=SURFACE,
                       linewidths=2.5, zorder=3)  # fmt: skip
            ax.text(104, y, f"{acc:.0f} %  ({s['correct']}/{s['n']})", va="center",
                    fontsize=18, fontweight="bold" if ours else "normal")  # fmt: skip
            ticks.append(y)
            names.append(NAMES.get(run.label, run.label))
            y += 1
        y += 0.4
    ax.set_yticks(ticks, names, fontsize=19)
    ax.set_ylim(y - 0.6, -0.6)
    ax.set_xlim(0, 128)
    ax.set_xticks(range(0, 101, 20), [f"{v} %" for v in range(0, 101, 20)])
    ax.grid(True, axis="x", color=GRID, lw=1)
    ax.set_axisbelow(True)
    ax.tick_params(length=0)
    for spine in ax.spines.values():
        spine.set_visible(False)
    fig.text(0.02, 0.94, "Accuracy on the 35 test questions, 95 % bootstrap CI",
             fontsize=26, va="center")  # fmt: skip
    fig.text(0.02, 0.04, FOOTNOTE, fontsize=13, color=INK_2, va="center")
    _save(plt, fig, figures / "accuracy_ci.png")
    written.append(figures / "accuracy_ci.png")

    # accuracy by type: runs x types, every cell labelled, "all" set apart
    types = [
        t
        for t in evaluation.TYPES
        if any(r["type"] == t for run in runs for r in run.rows)
    ]
    columns = [*types, "all"]
    left = {t: x + (0.25 if t == "all" else 0) for x, t in enumerate(columns)}
    counts = {
        t: max(sum(r["type"] == t for r in run.rows) for run in runs) for t in types
    }
    counts["all"] = max(len(run.rows) for run in runs)
    fig, ax = _figure(plt, 0.26, 0.08, 0.98, 0.76)
    cmap = LinearSegmentedColormap.from_list("blues", BLUES)
    rows_y, names, y = [], [], 0.0
    for _, members in _ordered(runs):
        for run in members:
            for t in columns:
                x = left[t]
                rows = (
                    run.rows if t == "all" else [r for r in run.rows if r["type"] == t]
                )
                right = sum(r["correct"] for r in rows)
                acc = right / len(rows) if rows else 0.0
                fill = cmap(acc) if rows else GRID
                ax.add_patch(plt.Rectangle((x, y), 1, 1, facecolor=fill,
                                           edgecolor=SURFACE, lw=3))  # fmt: skip
                ink = "white" if rows and acc >= 0.55 else INK
                if not rows:
                    ax.text(
                        x + 0.5, y + 0.5, DASH, ha="center", va="center", color=INK_2
                    )
                    continue
                ax.text(x + 0.5, y + 0.4, f"{100 * acc:.0f}%", ha="center",
                        va="center", color=ink, fontsize=19, fontweight="bold")  # fmt: skip
                ax.text(x + 0.5, y + 0.76, f"{right}/{len(rows)}", ha="center",
                        va="center", color=ink, fontsize=13)  # fmt: skip
            rows_y.append(y + 0.5)
            names.append(NAMES.get(run.label, run.label))
            y += 1
        y += 0.25
    ax.set_xlim(0, left["all"] + 1)
    ax.set_ylim(y - 0.25, 0)
    ax.set_xticks(
        [left[t] + 0.5 for t in columns],
        [
            t.replace("single-hop", "single\nhop").replace("multi-hop", "multi\nhop")
            .replace("aggregation", "aggre-\ngation").replace("coverage-gap", "coverage\ngap")
            .replace("unanswerable", "unanswer-\nable").replace("sensemaking", "sense-\nmaking")
            + f"\n({counts[t]})"
            for t in columns
        ],
        fontsize=16,
    )  # fmt: skip
    ax.set_yticks(rows_y, names, fontsize=18)
    ax.xaxis.tick_top()
    ax.tick_params(length=0)
    ax.xaxis.set_tick_params(labelcolor=INK)
    for spine in ax.spines.values():
        spine.set_visible(False)
    fig.text(0.02, 0.94, "Accuracy by question type (questions per type)", fontsize=26,
             va="center")  # fmt: skip
    fig.text(0.02, 0.035, FOOTNOTE, fontsize=13, color=INK_2, va="center")
    _save(plt, fig, figures / "accuracy_by_type.png")
    written.append(figures / "accuracy_by_type.png")

    # cost vs accuracy: log cost, the free local run in its own slot at the left;
    # no CIs (the first figure has them), labels placed by LABEL_AT
    fig, ax = _figure(plt, 0.1, 0.2, 0.97, 0.86)
    paid = [s["cost"] for s in stats.values() if s["cost"] > 0]
    local_x, split = min(paid) / 4, min(paid) / 1.8
    for label, s in stats.items():
        x, acc = (s["cost"] if s["cost"] > 0 else local_x), 100 * s["accuracy"]
        ours = label == report.REFERENCE
        ax.scatter([x], [acc], s=300, color=SERIES if ours else MUTED,
                   edgecolors=SURFACE, linewidths=2.5, zorder=3)  # fmt: skip
        dx, dy, ha, va = LABEL_AT.get(label, (14, 0, "left", "center"))
        name = NAMES.get(label, label)
        if label == "hybrid (local)":
            name = name.replace("local model", "local\nmodel")
        ax.annotate(f"{name}  {acc:.0f} %", (x, acc), xytext=(dx, dy),
                    textcoords="offset points", ha=ha, va=va, fontsize=18,
                    fontweight="bold" if ours else "normal", zorder=4,
                    bbox={"facecolor": SURFACE, "edgecolor": "none", "pad": 1})  # fmt: skip
    ax.set_xscale("log")
    ax.axvline(split, color=GRID, lw=2)
    ticks = [t for t in report.DOLLAR_TICKS if split < t <= max(paid) * 1.6]
    ax.set_xticks([local_x, *ticks], ["$0\n(local)", *(f"${t:g}" for t in ticks)])
    ax.minorticks_off()
    ax.set_xlim(local_x / 1.6, max(paid) * 2.5)
    ax.set_ylim(0, 100)
    ax.set_yticks(range(0, 101, 20), [f"{v} %" for v in range(0, 101, 20)])
    ax.set_xlabel(
        "answer cost per question, Gemini list price (log scale)", fontsize=17
    )
    ax.set_ylabel("accuracy", fontsize=17)
    ax.grid(True, color=GRID, lw=1)
    ax.set_axisbelow(True)
    ax.tick_params(length=0)
    for spine in ax.spines.values():
        spine.set_visible(False)
    fig.text(0.02, 0.94, "Cost vs accuracy", fontsize=26, va="center")
    fig.text(0.02, 0.035, FOOTNOTE, fontsize=13, color=INK_2, va="center")
    _save(plt, fig, figures / "cost_vs_accuracy.png")
    written.append(figures / "cost_vs_accuracy.png")

    for source in sorted(figures.glob("*.mmd")):
        target = figures / f"{source.stem}.png"
        if render_mermaid(source, target):
            written.append(target)
    return written


def render_mermaid(source: Path, target: Path) -> bool:
    """SOURCE.mmd -> TARGET.png (MERMAID_IMAGE at 3x, fitted to WIDTH x HEIGHT)."""
    if not shutil.which("docker"):
        print(f"skipped {source.name}: no docker (needs {MERMAID_IMAGE})")
        return False
    config = source.parent / "mermaid.json"
    with tempfile.TemporaryDirectory() as tmp:
        cmd = [
            "docker", "run", "--rm", "--user", f"{os.getuid()}:{os.getgid()}",
            "-v", f"{source.parent.resolve()}:/in:ro", "-v", f"{tmp}:/out",
            MERMAID_IMAGE, "-i", f"/in/{source.name}", "-o", "/out/raw.png",
            "-s", "3", "-b", SURFACE,
        ]  # fmt: skip
        if config.is_file():
            cmd += ["-c", f"/in/{config.name}"]
        subprocess.run(cmd, check=True, capture_output=True)
        fit_png(Path(tmp) / "raw.png", target)
    return True


def fit_png(source: Path, target: Path, margin: int = 40) -> None:
    """Scale SOURCE into WIDTH x HEIGHT (minus a margin) on the slide surface."""
    from PIL import Image

    with Image.open(source) as raw:
        image = raw.convert("RGB")
    scale = min(
        (WIDTH - 2 * margin) / image.width, (HEIGHT - 2 * margin) / image.height
    )
    size = (round(image.width * scale), round(image.height * scale))
    image = image.resize(size, Image.Resampling.LANCZOS)
    canvas = Image.new("RGB", (WIDTH, HEIGHT), SURFACE)
    canvas.paste(image, ((WIDTH - size[0]) // 2, (HEIGHT - size[1]) // 2))
    canvas.save(target, format="PNG")
