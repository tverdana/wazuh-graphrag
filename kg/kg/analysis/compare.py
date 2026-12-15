"""RAG vs GraphRAG on five benchmark questions (docs/rag-vs-graphrag.md).

`uv run kg analysis compare` makes the page from the committed rows of the final run
(BENCH), its REVIEW.md and the text cards. No LLM call, no graph, nothing is re-judged.

Verdicts, gold answers, contexts and Cypher come from the rows. NOTES holds what a
person has to write: which words of an answer to quote, which answer is better and why.
`check` compares every note with the rows, so a quote that is not verbatim, or a claim
about the context that is not true, stops the build.
"""

import json
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from kg import evaluation, report, results
from kg.analysis import DOCS, ROOT
from kg.bench import BenchError
from kg.report import DASH, Run, pct, table

BENCH = evaluation.RESULTS_DIR / "bench-2026-12-01"
CARDS = ROOT / "kg" / "data" / "corpus" / "cards.jsonl"
DOC = DOCS / "rag-vs-graphrag.md"
VECTOR, HYBRID = "vector", "hybrid"


@dataclass(frozen=True)
class Note:
    vector: tuple[str, ...]  # verbatim pieces of the answer, in order
    hybrid: tuple[str, ...]
    better: str  # "hybrid" or "tie"
    why: str  # one table cell; {k} = number of cards vector had
    path: tuple[str, ...]  # the graph path, with the relationship types of the query
    detail: str
    had: tuple[str, ...] = ()  # cards in vector's context
    lacked: tuple[str, ...] = ()  # cards that were not
    unsaid: tuple[str, ...] = ()  # words on none of vector's cards
    hybrid_lacked: tuple[str, ...] = ()  # entities hybrid's context had no facts on


NOTES = {
    "t-02": Note(
        vector=("Only **lab-web-01** had alerts linked to T1110 (Brute Force)",),
        hybrid=("**lab-web-01**: 22 alerts", "**lab-jump-01**: 15 alerts"),
        better="hybrid",
        why="The activity card of lab-jump-01 was not among vector's {k} cards. The graph "
        "query reads all alerts.",
        path=(
            "(Host)<-[:RAISED_ON]-(Alert)-[:TRIGGERED_BY]->(Rule)"
            "-[:DETECTS]->(Technique T1110)",
        ),
        detail="Top-k search returns the most similar cards and not all that apply. "
        "Vector's answer is right about the cards it saw and wrong about the lab.",
        had=("activity/lab-web-01/2026-11-18",),
        lacked=("activity/lab-jump-01/2026-11-18",),
    ),
    "mh-4": Note(
        vector=(
            "`lab-jump-01`",
            "`Infrastructure team`",
            "Which specific source IP produced the successful login is **not found in "
            "the data**",
        ),
        hybrid=(
            "from source IP `203.0.113.51` on host `lab-jump-01`",
            "owned by the Infrastructure team",
        ),
        better="hybrid",
        why="The host's card lists the day's source IPs but not which one logged in. The "
        "graph joins single alerts on host, source IP and time.",
        path=(
            "(Alert)-[:TRIGGERED_BY]->(Rule)-[:DETECTS]->(Technique T1110.001)",
            "(both alerts, same srcip)-[:RAISED_ON]->(Host)-[:OWNED_BY]->(Team)",
        ),
        detail="Retrieval was not the problem here: vector found all gold entities. The "
        "link between the IP and the login was lost when alerts were summarised into "
        "cards. Vector says so instead of guessing between the two IPs.",
        had=("activity/lab-jump-01/2026-11-18", "rule/40112"),
    ),
    "t-16": Note(
        vector=("not found in the data",),
        hybrid=("2 distinct hosts had Credential Access alerts",),
        better="hybrid",
        why="Activity cards name techniques, not tactics. The graph goes from the tactic "
        "through technique, rule and alert to the host, and counts.",
        path=(
            "(Host)<-[:RAISED_ON]-(Alert)-[:TRIGGERED_BY]->(Rule)"
            "-[:DETECTS]->(Technique)-[:IN_TACTIC]->(Tactic TA0006)",
        ),
        detail='None of the cards vector retrieved contains the words "Credential '
        'Access". The question needs the link from technique to tactic and a distinct '
        "count over alerts; the database does the counting and not the model.",
        lacked=("tactic/TA0006", "technique/T1110"),
        unsaid=("Credential Access",),
    ),
    "cg-3": Note(
        vector=(
            "**Rule 510**",
            "**Rule 19007**",
            "whether a runbook covers them is not found in the data",
        ),
        hybrid=(
            "Six rules of level 7 or higher fired in the lab without a runbook covering "
            "them",
            "**Rule:40112** (level 12)",
        ),
        better="hybrid",
        why='"No runbook" is a missing relationship, and no card states it. The graph '
        "query asks for it with NOT EXISTS and returns the full set.",
        path=("(Alert)-[:TRIGGERED_BY]->(Rule)", "no (Runbook)-[:COVERS]->(Rule)"),
        detail="Vector names two of the six rules and misses the most severe one, 40112. "
        "It also cannot tell whether 5712 and 5763 are covered. They are, by "
        "ssh-bruteforce.",
        had=("rule/510", "rule/19007"),
        lacked=("rule/40112", "rule/5712", "runbook/runbooks/ssh-bruteforce"),
    ),
    "un-3": Note(
        vector=(
            "No Wazuh agent runs on the backup server `lab-backup-01`, so there is no "
            "keep-alive timestamp",
        ),
        hybrid=("not found in the data",),
        better="tie",
        why="Both decline correctly. Vector's answer is arguably better: the host's card "
        "gave it the reason. Hybrid's query came back empty, without a reason.",
        path=("(Host)-[:RUNS_AGENT]->(Agent)",),
        detail="lab-backup-01 has no RUNS_AGENT relationship, so the query has no rows, "
        "and an empty result does not say whether the host, the agent or the value is "
        'missing. Entity linking did not help: it matched the word "server" to two '
        "ATT&CK techniques and not to the host.",
        had=("host/lab-backup-01",),
        hybrid_lacked=("Host:lab-backup-01",),
    ),
}


# --- checks -----------------------------------------------------------------------------


def excerpt(answer: str, pieces: tuple[str, ...]) -> str:
    """The pieces joined by an ellipsis; each must be in the answer, in this order."""
    position = 0
    for piece in pieces:
        found = answer.find(piece, position)
        if found < 0:
            raise BenchError(f"not a verbatim piece of the answer, in order: {piece!r}")
        position = found + len(piece)
    return " … ".join(pieces)


def relations(text: str) -> set[str]:
    """Relationship types of a path or a Cypher query."""
    return set(re.findall(r"\[\w*:(\w+)", text))


def check(qid: str, note: Note, vector: dict, hybrid: dict, cards: dict) -> None:
    """Every claim of the note against the two rows and the cards."""

    def fail(problem: str):
        raise BenchError(f"{qid}: {problem}")

    expected = (
        (vector["correct"] == hybrid["correct"])
        if note.better == "tie"
        else note.better == HYBRID and hybrid["correct"] and not vector["correct"]
    )
    if not expected:
        fail(f"'{note.better}' does not fit the judge's verdicts")
    retrieved = vector["retrieved_ids"]
    for card in note.had:
        if card not in retrieved:
            fail(f"vector did not retrieve {card}")
    for card in note.lacked:
        if card in retrieved:
            fail(f"vector did retrieve {card}")
        if card not in cards:
            fail(f"there is no card {card}")
    for words in note.unsaid:
        for card in retrieved:
            if words.lower() in cards[card]["text"].lower():
                fail(f"{card} contains {words!r}")
    for entity in note.hybrid_lacked:
        if f"facts/{entity}" in hybrid["retrieved_ids"]:
            fail(f"hybrid had facts on {entity}")
    cypher = hybrid["trace"]["text2cypher"]["cypher"]
    if relations(" ".join(note.path)) != relations(cypher):
        fail(
            f"the path names {sorted(relations(' '.join(note.path)))}, the query "
            f"{sorted(relations(cypher))}"
        )


# --- pieces of the page -----------------------------------------------------------------


def cell(text: str) -> str:
    return " ".join(text.split()).replace("|", "\\|")


def gold(row: dict) -> str:
    """The gold rows in one line; an empty gold means the data has no answer."""
    items = row["gold_answer"]
    if not items:
        return "no answer in the data"
    if any(isinstance(item, list) for item in items):
        return "; ".join(", ".join(map(str, item)) for item in items)
    return ", ".join(map(str, items))


def verdict(row: dict | None) -> str:
    return DASH if row is None else "right" if row["correct"] else "wrong"


def vector_context(row: dict) -> str:
    kinds = Counter(i.split("/")[0] for i in row["retrieved_ids"])
    listed = ", ".join(f"{n} {kind}" for kind, n in sorted(kinds.items()))
    return f"{row['k']} cards ({listed}), {row['context_tokens']} tokens"


def hybrid_context(row: dict) -> str:
    trace = row["trace"]
    links = ", ".join(
        f"{link['entity_id']} (by {link['how']})" for link in trace["links"]
    )
    query = trace["text2cypher"]
    facts = sum(i.startswith("facts/") for i in row["retrieved_ids"])
    rows = query["rows"]
    result = (
        "no rows" if not rows else f"{rows} row{'s' if rows > 1 else ''}, put first"
    )
    return (
        f"linked {links or 'no entity'}; facts on {facts} entities within "
        f"{trace['expansion']['hops']} hops; Text2Cypher: {result}; "
        f"{row['context_tokens']} tokens"
    )


def _list(items: list[str]) -> str:
    return ", ".join(items[:-1]) + " and " + items[-1] if len(items) > 1 else items[0]


# --- the page ---------------------------------------------------------------------------


def render(runs: list[Run], flips: list[tuple[str, str]], cards: dict) -> str:
    rows = {run.label: {r["id"]: r for r in run.rows} for run in runs}
    for label in (VECTOR, HYBRID):
        missing = [q for q in NOTES if q not in rows.get(label, {})]
        if missing:
            raise BenchError(f"no {label} row for {', '.join(missing)}")
    by_label = {run.label: run for run in runs}
    vector, hybrid = rows[VECTOR], rows[HYBRID]
    for qid, note in NOTES.items():
        check(qid, note, vector[qid], hybrid[qid], cards)

    stats = {
        label: report.summarise(by_label[label]) | {"run": by_label[label]}
        for label in (VECTOR, HYBRID)
    }
    v, h = stats[VECTOR], stats[HYBRID]
    lines = [
        "# RAG vs GraphRAG: five questions",
        "",
        "<!-- Generated by `uv run kg analysis compare` (kg/kg/analysis/compare.py) from "
        "the committed rows of the final benchmark run; do not edit by hand. -->",
        "",
        f"**Over all {h['n']} frozen test questions the hybrid GraphRAG is right on "
        f"{pct(h['accuracy'])} ({h['correct']}/{h['n']}) and vector RAG on "
        f"{pct(v['accuracy'])} ({v['correct']}/{v['n']})**; statistics, all strategies "
        "and costs are in [results.md](results.md#5-results).",
        "",
        "Both strategies use the same answer model, prompt and context budget. Vector "
        "RAG searches text cards made from the graph. The hybrid links the question's "
        "entities to graph nodes, adds facts from their neighbourhood and runs one "
        "generated read-only Cypher query (Text2Cypher). Right and wrong are the LLM "
        "judge's verdicts from the run. Quotes are verbatim, with … for cuts.",
        "",
        "## The five questions",
        "",
    ]
    lines += table(
        ["question", "type", "gold answer", "vector RAG", "hybrid GraphRAG", "better",
         "why"],
        [
            [
                f"**{qid}** {cell(hybrid[qid]['question'])}",
                hybrid[qid]["type"],
                cell(gold(hybrid[qid])),
                f"{verdict(vector[qid])}: "
                f'"{cell(excerpt(vector[qid]["answer"], note.vector))}"',
                f"{verdict(hybrid[qid])}: "
                f'"{cell(excerpt(hybrid[qid]["answer"], note.hybrid))}"',
                "**hybrid**" if note.better == HYBRID else "tie",
                cell(note.why.format(k=vector[qid]["k"])),
            ]
            for qid, note in NOTES.items()
        ],
        "lllllll",
    )  # fmt: skip
    lines += ["", *_selection(rows, flips), "", "## Verdicts of every strategy", ""]
    lines += _verdicts(runs, rows, flips)
    lines += ["", *_parts(rows), "", "## What each one retrieved", ""]
    for qid, note in NOTES.items():
        query = hybrid[qid]["trace"]["text2cypher"]["cypher"].strip()
        lines += [
            f"### {qid}: {hybrid[qid]['question']}",
            "",
            f"- Vector: {vector_context(vector[qid])}.",
            f"- Hybrid: {hybrid_context(hybrid[qid])}.",
            f"- Graph path: {'; '.join(f'`{p}`' for p in note.path)}",
            f"- {note.detail}",
            "",
            "```cypher",
            query,
            "```",
            "",
        ]
    lines += [
        "## What the five show",
        "",
        "- **Completeness.** Top-k returns similar cards; a query returns all rows "
        "(t-02, cg-3).",
        "- **Joins and counts.** Facts that the cards summarise away are still separate "
        "nodes and relationships in the graph (mh-4, t-16).",
        "- **Absence.** A missing relationship can be queried (cg-3). An empty result "
        "explains nothing, though, where a sentence on a card does (un-3).",
        f"- **Price.** The hybrid makes {h['llm_calls']:.0f} LLM calls per question "
        f"instead of {v['llm_calls']:.0f}, costs ${h['cost']:.4f} instead of "
        f"${v['cost']:.4f} and takes {h['latency']:.1f} s instead of "
        f"{v['latency']:.1f} s on average.",
        "",
        "## Reproduce",
        "",
        "```bash",
        "cd kg && uv run kg analysis compare   # offline, no LLM calls",
        "```",
    ]
    return "\n".join(lines) + "\n"


def _selection(rows: dict, flips: list[tuple[str, str]]) -> list[str]:
    """How the five relate to the whole set, so they do not read as a sample."""
    vector, hybrid = rows[VECTOR], rows[HYBRID]
    shared = [q for q in hybrid if q in vector]
    only_h = [q for q in shared if hybrid[q]["correct"] and not vector[q]["correct"]]
    only_v = [q for q in shared if vector[q]["correct"] and not hybrid[q]["correct"]]
    same = len(shared) - len(only_h) - len(only_v)
    text = (
        "These five were picked to explain the difference and are not a sample. Of the "
        f"{len(shared)} questions, {len(only_h)} are right only with the hybrid, "
        f"{len(only_v)} only with vector"
        + (f" ({_list(only_v)})" if only_v else "")
        + f", and on {same} the verdicts agree."
    )
    if only_v and all((HYBRID, q) in flips for q in only_v):
        text += (
            f" The hand review reads the hybrid's answers to {_list(only_v)} as correct "
            "too ([REVIEW.md]"
            "(../eval/results/bench-2026-12-01/REVIEW.md#verdicts-i-disagree-with))."
        )
    return [text]


def _verdicts(runs: list[Run], rows: dict, flips: list[tuple[str, str]]) -> list[str]:
    body = []
    for run in runs:
        correct = sum(r["correct"] for r in run.rows)
        cells = [
            verdict(rows[run.label].get(q)) + ("†" if (run.label, q) in flips else "")
            for q in NOTES
        ]
        body.append([run.label, *cells, f"{correct}/{len(run.rows)}"])
    lines = table(["strategy", *NOTES, "all questions"], body, "l" * 6 + "r")
    notes = []
    if any(DASH in row for row in body):
        notes.append(f"{DASH}: not run on this question (DRIFT ran on a subset).")
    if any("†" in c for row in body for c in row):
        notes.append("†: the hand review disagrees with the judge.")
    if any(run.backend != "gemini" for run in runs):
        notes.append("(local): the same strategy with the local answer model.")
    return lines + (["", " ".join(notes)] if notes else [])


def _parts(rows: dict) -> list[str]:
    """Which half of the hybrid the wins need, from the two ablations."""
    no_query = rows.get("hybrid-no-text2cypher")
    no_facts = rows.get("hybrid-no-expansion")
    wins = [q for q, note in NOTES.items() if note.better == HYBRID]
    if not no_query or not no_facts or not wins:
        return []
    lost = [q for q in wins if not no_query[q]["correct"]]
    kept = [q for q in wins if no_facts[q]["correct"]]
    if not lost or len(kept) != len(wins):
        return []
    return [
        f"The Cypher query does most of the work. Without it the hybrid loses "
        f"{len(lost)} of its {len(wins)} wins ({_list(lost)}); without the neighbourhood "
        "facts it keeps all of them. The ablations over all questions say the same "
        "([results.md](results.md#54-ablations-what-carries-the-hybrid)).",
    ]


def load_cards(path: Path = CARDS) -> dict[str, dict]:
    with path.open(encoding="utf-8") as f:
        return {card["id"]: card for card in map(json.loads, f)}


def run(bench_dir: Path = BENCH, doc: Path = DOC) -> tuple[list[Run], Path]:
    runs = report.load_runs(bench_dir)
    flips = results.review_flips(bench_dir / "REVIEW.md", runs)
    doc.parent.mkdir(parents=True, exist_ok=True)
    doc.write_text(render(runs, flips, load_cards()), encoding="utf-8")
    return runs, doc
