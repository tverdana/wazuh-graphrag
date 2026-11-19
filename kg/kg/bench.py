"""Benchmark runner (`kg bench`, eval/README.md): every strategy on the same questions.

A run answers the questions of one split (dev or test; test only as frozen by `kg eval
freeze`) with each strategy and appends one JSON line per question to
`<strategy>-<backend>.jsonl` in its directory (default
eval/results/bench-<date>/, bench-<date>-dev/ for the dev split). A re-run with the
same directory skips the questions a file already holds, so a stopped run resumes;
the rows of one file must share the run settings (RUN_KEYS), so a changed question
file, subset or judge cannot mix into it.

Questions are taken question by question, every strategy on each, so a run that
stops early leaves the strategies with the same questions. `subset` takes a
stratified, seeded sample by question type (for the expensive graphrag-drift).

Budget: the dry run estimates each strategy's cost from measured per-question costs
(COST_PER_QUESTION: the smoke run, D27, and the dev calibration, D30) plus the
judge's (kg.judge); a
Gemini run needs `max_usd`, refuses to start when the upper estimate is above it,
and stops before a question whose upper estimate could take the spend past it.
"""

import json
import math
import random
import subprocess
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from pathlib import Path

from kg import evaluation, retrieval
from kg.retrieval import Answer, llm

# bench name -> (retrieval strategy, options); the hybrid ablations are strategies here
STRATEGIES = {
    "vector": ("vector", {}),
    "hybrid": ("hybrid", {}),
    "hybrid-no-text2cypher": ("hybrid", {"text2cypher": False}),
    "hybrid-no-expansion": ("hybrid", {"expansion": False}),
    "graphrag-local": ("graphrag-local", {}),
    "graphrag-global": ("graphrag-global", {}),
    "graphrag-drift": ("graphrag-drift", {}),
}
GEMINI_ONLY = ("graphrag-global", "graphrag-drift")  # graphrag's own LLM calls
# Gemini $ per question, (mean, max). vector and hybrid: the dev calibration (12
# questions of all six types, D30; sensemaking answers cost ~50 % more than the
# mean). The others: the 10 smoke questions (D27, eval/results/RESULTS.md), no
# sensemaking. The ablations were not measured: without Text2Cypher one answer call
# over a full budget (as vector), without expansion two calls (as hybrid).
COST_PER_QUESTION = {
    "vector": (0.0145, 0.0219),
    "hybrid": (0.0172, 0.0304),
    "hybrid-no-text2cypher": (0.0145, 0.0219),
    "hybrid-no-expansion": (0.0172, 0.0304),
    "graphrag-local": (0.0108, 0.0154),
    "graphrag-global": (0.0384, 0.0452),
    "graphrag-drift": (0.2304, 0.2592),
}
# the settings every row of one results file shares
RUN_KEYS = ("split", "questions_sha256", "subset", "thinking", "judge_version")


class BenchError(RuntimeError):
    pass


def parse_strategies(text: str) -> list[str]:
    names = list(STRATEGIES) if text == "all" else [s.strip() for s in text.split(",")]
    unknown = [n for n in names if n not in STRATEGIES]
    if unknown or not names:
        raise BenchError(
            f"unknown strategies {unknown}; choose from {list(STRATEGIES)}"
        )
    return list(dict.fromkeys(names))


def stratified(questions: list[dict], n: int, seed: int) -> list[dict]:
    """n questions, each type in proportion to its share (largest remainder; every
    type at least one when n allows), drawn with random.Random(seed); file order."""
    if n >= len(questions):
        return list(questions)
    groups = {t: [q for q in questions if q["type"] == t] for t in evaluation.TYPES}
    groups = {t: qs for t, qs in groups.items() if qs}
    shares = {t: n * len(qs) / len(questions) for t, qs in groups.items()}
    quota = {t: math.floor(s) for t, s in shares.items()}
    by_remainder = sorted(groups, key=lambda t: -(shares[t] - quota[t]))
    for t in by_remainder[: n - sum(quota.values())]:
        quota[t] += 1
    if n >= len(groups):
        for t in groups:
            if quota[t] == 0:
                donor = max(groups, key=lambda d: (quota[d], -list(groups).index(d)))
                quota[donor] -= 1
                quota[t] = 1
    rng = random.Random(seed)
    chosen = set()
    for t, qs in groups.items():
        chosen |= set(rng.sample(sorted(q["id"] for q in qs), quota[t]))
    return [q for q in questions if q["id"] in chosen]


def default_dir(split: str, today: date | None = None) -> Path:
    day = (today or date.today()).isoformat()
    return evaluation.RESULTS_DIR / (
        f"bench-{day}" if split == "test" else f"bench-{day}-{split}"
    )


def results_path(out: Path, strategy: str, backend: str) -> Path:
    return out / f"{strategy}-{backend}.jsonl"


def load_rows(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


def git_commit() -> str:
    """HEAD of the repo, `+dirty` when kg/ or eval/questions has uncommitted changes."""
    try:
        head = subprocess.run(
            ["git", "rev-parse", "--short=12", "HEAD"],
            cwd=evaluation.ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
        dirty = subprocess.run(
            ["git", "status", "--porcelain", "kg", "eval/questions"],
            cwd=evaluation.ROOT,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"
    return head + ("+dirty" if dirty else "")


@dataclass
class Plan:
    """What a run would do: per strategy, the questions its file does not hold yet."""

    split: str
    path: Path  # the question file
    questions: list[dict]  # the selected questions, file order
    strategies: list[str]
    backend: str
    thinking: str
    out: Path
    settings: dict  # RUN_KEYS
    todo: dict[str, list[dict]] = field(default_factory=dict)
    done: dict[str, int] = field(default_factory=dict)


def plan(
    split: str,
    strategies: list[str],
    backend: str = "gemini",
    subset: int | None = None,
    seed: int = 0,
    out: Path | None = None,
    judge: str | None = None,
    thinking: str = llm.DEFAULT_THINKING,
) -> Plan:
    """judge: the judge's version (kg.judge.Judge.version), None without a judge."""
    path = evaluation.SPLITS[split]
    evaluation.check_frozen(path)
    questions = evaluation.load_questions(path)
    if not questions:
        raise BenchError(f"{path.name} has no questions")
    if stale := [
        q["id"]
        for q in questions
        if q["type"] != "unanswerable" and not q["gold_answer"]
    ]:
        raise BenchError(f"no gold answers for {stale}; run `kg gold`")
    if backend != "gemini" and (local := [s for s in strategies if s in GEMINI_ONLY]):
        raise BenchError(
            f"{', '.join(local)} run on Gemini only (graphrag's own calls)"
        )
    if subset is not None:
        if subset < 1:
            raise BenchError("--subset must be at least 1")
        questions = stratified(questions, subset, seed)
    settings = {
        "split": split,
        "questions_sha256": evaluation.sha256_file(path),
        "subset": None if subset is None else {"n": subset, "seed": seed},
        "thinking": thinking if backend == "gemini" else None,
        "judge_version": judge,
    }
    run = Plan(
        split,
        path,
        questions,
        strategies,
        backend,
        thinking,
        out or default_dir(split),
        settings,
    )
    for s in strategies:
        rows = load_rows(results_path(run.out, s, backend))
        for row in rows:
            differ = [k for k in RUN_KEYS if row.get(k) != settings[k]]
            if differ:
                raise BenchError(
                    f"{results_path(run.out, s, backend)} holds rows of another run "
                    f"({', '.join(f'{k}: {row.get(k)!r}' for k in differ)}); "
                    "use another --out directory"
                )
        finished = {row["id"] for row in rows}
        run.todo[s] = [q for q in questions if q["id"] not in finished]
        run.done[s] = len(finished & {q["id"] for q in questions})
    return run


@dataclass
class Estimate:
    strategy: str
    questions: int
    answer: tuple[float, float]  # $ per question, mean and max
    judge: tuple[float, float]

    @property
    def mean_usd(self) -> float:
        return self.questions * (self.answer[0] + self.judge[0])

    @property
    def max_usd(self) -> float:
        return self.questions * (self.answer[1] + self.judge[1])


def estimate(run: Plan, judge_cost: Callable[[str], tuple[float, float]] | None):
    """judge_cost(strategy) -> (mean, max) $ per question; None without a judge."""
    out = []
    for s in run.strategies:
        answer = COST_PER_QUESTION[s] if run.backend == "gemini" else (0.0, 0.0)
        judge = judge_cost(s) if judge_cost else (0.0, 0.0)
        out.append(Estimate(s, len(run.todo[s]), answer, judge))
    return out


# score(question, answer, strategy) -> fields merged into the row: `scorer`, `correct`,
# the judge's verdicts and its usage under "judge" (kg.judge.score)
Scorer = Callable[[dict, Answer, object], dict]


def deterministic(question: dict, answer: Answer, strategy) -> dict:
    """Without a judge: the automatic check of kg eval (evaluation.score)."""
    return {"scorer": "contains"}


def row_cost(row: dict) -> float:
    return row["cost_usd"] + (row.get("judge") or {}).get("cost_usd", 0.0)


def run_plan(
    run: Plan,
    strategies: dict[str, object],
    score: Scorer = deterministic,
    max_usd: float | None = None,
    upper: dict[str, float] | None = None,
    log: Callable[[str], None] = print,
) -> tuple[float, bool]:
    """Answer, score and append every todo question; (spent $, stopped early).
    strategies: bench name -> retrieval strategy object; upper: bench name -> the
    upper estimate of one question (answer + judge) for the budget guard."""
    run.out.mkdir(parents=True, exist_ok=True)
    meta = {
        **run.settings,
        "backend": run.backend,
        "git_commit": git_commit(),
    }
    todo = {name: {q["id"] for q in qs} for name, qs in run.todo.items()}
    spent = 0.0
    for q in run.questions:
        for name in run.strategies:
            if q["id"] not in todo[name]:
                continue
            next_cost = (upper or {}).get(name, 0.0)
            if max_usd is not None and spent + next_cost > max_usd:
                log(
                    f"\nstopped before {q['id']} / {name}: ${spent:.4f} spent, the next "
                    f"question may cost up to ${next_cost:.4f} (--max-usd {max_usd}); "
                    "run again to resume"
                )
                return spent, True
            result = retrieval.answer(
                q["question"], strategies[name], run.backend, run.thinking
            )
            row = {
                **evaluation.result_row(q, result),
                "strategy": name,
                **meta,
                "run_at": datetime.now(UTC).isoformat(timespec="seconds"),
            }
            row.update(score(q, result, strategies[name]))
            with results_path(run.out, name, run.backend).open("a") as f:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
            cost = row_cost(row)
            spent += cost
            log(progress(row, cost, spent))
    return spent, False


def progress(row: dict, cost: float, spent: float) -> str:
    recall = row["recall_at_k"]
    judge = row.get("judge") or {}
    return (
        f"{row['id']:6} {row['strategy']:22} {'ok ' if row['correct'] else 'NO '} "
        f"{row['scorer']:10} k {row['k']:3}  recall "
        f"{'  - ' if recall is None else f'{recall:.2f}'}  "
        f"{row['llm_calls']:2}+{judge.get('calls', 0)} calls  ${cost:.4f}  "
        f"{row['latency_s']['total_s']:5.1f} s   spent ${spent:.4f}"
    )


def make_strategies(names: list[str], graph, backend: str, thinking: str) -> dict:
    out = {}
    for name in names:
        base, options = STRATEGIES[name]
        if base == "hybrid":
            options = {"backend": backend, "thinking": thinking, **options}
        out[name] = retrieval.make_strategy(base, graph, **options)
    return out


def needs_graph(names: list[str]) -> bool:
    return any(retrieval.needs_graph(STRATEGIES[n][0]) for n in names)
