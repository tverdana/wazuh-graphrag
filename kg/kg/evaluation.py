"""Question sets of the benchmark (eval/README.md): gold from Cypher, scored answers.

A question set is a JSONL file, one question per line with the keys of
QUESTION_KEYS. `gold_cypher` is a read-only query on the snapshot graph; each row
has `answer` (a value, or a list of values) and `entity_ids` (typed ids of the
nodes on the answer's path, alerts excluded). `kg gold` runs it and writes
`gold_answer` (the row answers, in query order) and `gold_entity_ids` (sorted,
unique); no rows means the data cannot answer the question. `sensemaking`
questions also carry `gold_key_points`, written by hand and backed by the rows
of their gold_cypher; the judge scores answers against them (kg.judge).

Splits (SPLITS): `dev` may be used to tune retrieval code and prompts; `test` is
frozen (`kg eval freeze` writes MANIFEST, the SHA-256 of the file) and runs refuse
a test file that does not match it (check_frozen).

Scoring, per answer:
- correct (automatic): an unanswerable question (empty gold_answer) needs
  "not found in the data"; otherwise every gold value must appear in the answer
  (case-insensitive, as a whole token: T1110 does not match T1110.001);
- recall@k: the share of gold_entity_ids found in the entity ids of the k
  context items (none for unanswerable questions).

Fairness: every gold entity must be described by a card (undescribed()), so a
question is answerable from the data the shared text corpus covers.
"""

import hashlib
import json
import re
from collections import Counter
from datetime import date
from pathlib import Path

from kg.client import ReadOnlyGraph
from kg.ontology import entity_id, parse_entity_id
from kg.retrieval import Answer

QUESTION_KEYS = (
    "id",
    "type",
    "question",
    "gold_cypher",
    "gold_entity_ids",
    "gold_answer",
    "gold_key_points",
    "notes",
)
# type -> id prefix
TYPES = {
    "single-hop": "sh-",
    "multi-hop": "mh-",
    "aggregation": "ag-",
    "coverage-gap": "cg-",
    "unanswerable": "un-",
    "sensemaking": "sm-",
}
ROOT = Path(__file__).resolve().parents[2]
RESULTS_DIR = ROOT / "eval" / "results"
QUESTIONS_DIR = ROOT / "eval" / "questions"
SPLITS = {"dev": QUESTIONS_DIR / "dev.jsonl", "test": QUESTIONS_DIR / "test.jsonl"}
MANIFEST = QUESTIONS_DIR / "test.manifest.json"


class QuestionError(ValueError):
    pass


def load_questions(path: Path) -> list[dict]:
    questions = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        q = json.loads(line)
        if set(q) != set(QUESTION_KEYS):
            raise QuestionError(
                f"{path.name}:{n}: keys must be {list(QUESTION_KEYS)}, got {list(q)}"
            )
        if q["type"] not in TYPES:
            raise QuestionError(
                f"{path.name}:{n}: type {q['type']!r} not in {list(TYPES)}"
            )
        questions.append(q)
    ids = Counter(q["id"] for q in questions)
    if dupes := [i for i, c in ids.items() if c > 1]:
        raise QuestionError(f"{path.name}: duplicate ids {dupes}")
    return questions


def schema_problems(questions: list[dict]) -> list[str]:
    """What `kg gold --check` reports beyond the keys and types load_questions
    enforces: id prefixes, empty fields, key points only and always on sensemaking."""
    problems = []
    for q in questions:
        qid = q["id"]
        if not qid.startswith(TYPES[q["type"]]):
            problems.append(f"{qid}: a {q['type']} id starts with {TYPES[q['type']]}")
        for key in ("question", "gold_cypher", "notes"):
            if not str(q[key]).strip():
                problems.append(f"{qid}: empty {key}")
        points = q["gold_key_points"]
        if not isinstance(points, list) or not all(
            isinstance(p, str) and p.strip() for p in points
        ):
            problems.append(f"{qid}: gold_key_points must be a list of strings")
        elif (q["type"] == "sensemaking") != bool(points):
            problems.append(
                f"{qid}: gold_key_points are required for sensemaking questions "
                "and empty for every other type"
            )
    return problems


def leaks(dev: list[dict], test: list[dict]) -> list[str]:
    """Ids or question texts (case and spacing ignored) the two splits share."""

    def norm(text: str) -> str:
        return " ".join(text.lower().split())

    dev_ids, dev_texts = {q["id"] for q in dev}, {norm(q["question"]) for q in dev}
    return [
        q["id"] for q in test if q["id"] in dev_ids or norm(q["question"]) in dev_texts
    ]


def by_type(questions: list[dict]) -> dict[str, int]:
    counts = Counter(q["type"] for q in questions)
    return {t: counts[t] for t in TYPES}


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def freeze(path: Path | None = None, manifest: Path | None = None) -> dict:
    """Write the manifest of the test split: its SHA-256 and counts."""
    path, manifest = path or SPLITS["test"], manifest or MANIFEST
    questions = load_questions(path)
    if not questions:
        raise QuestionError(f"{path.name} has no questions; nothing to freeze")
    if problems := schema_problems(questions):
        raise QuestionError(f"{path.name}: " + "; ".join(problems))
    if stale := [
        q["id"]
        for q in questions
        if q["type"] != "unanswerable" and not q["gold_answer"]
    ]:
        raise QuestionError(f"no gold answers for {stale}; run `kg gold` first")
    doc = {
        "file": path.name,
        "sha256": sha256_file(path),
        "questions": len(questions),
        "by_type": by_type(questions),
        "frozen": date.today().isoformat(),
    }
    manifest.write_text(json.dumps(doc, indent=2) + "\n")
    return doc


def check_frozen(path: Path, manifest: Path | None = None) -> None:
    """A run on the test split needs the file the manifest froze."""
    manifest = manifest or MANIFEST
    if path.resolve() != SPLITS["test"].resolve():
        return
    if not manifest.is_file():
        raise QuestionError(
            f"{path.name} is not frozen; run `kg gold --check`, then `kg eval freeze`"
        )
    frozen = json.loads(manifest.read_text())
    if sha256_file(path) != frozen["sha256"]:
        raise QuestionError(
            f"{path.name} changed after it was frozen on {frozen['frozen']} "
            f"(sha256 {frozen['sha256'][:12]}…); the test split is read-only: restore "
            "it, or freeze a new version on purpose and say so in the report"
        )


def dumps_questions(questions: list[dict]) -> str:
    return "".join(
        json.dumps({k: q[k] for k in QUESTION_KEYS}, ensure_ascii=False) + "\n"
        for q in questions
    )


def compute_gold(graph: ReadOnlyGraph, question: dict) -> tuple[list, list[str]]:
    """(gold_answer, gold_entity_ids) from the question's gold_cypher."""
    rows = graph.query(question["gold_cypher"])
    answers, entity_ids = [], set()
    for row in rows:
        if set(row) != {"answer", "entity_ids"}:
            raise QuestionError(
                f"{question['id']}: gold_cypher must return `answer` and "
                f"`entity_ids`, got {sorted(row)}"
            )
        answers.append(row["answer"])
        entity_ids |= set(row["entity_ids"])
    for eid in sorted(entity_ids):
        label, node_id = parse_entity_id(eid)
        found = graph.query(
            f"MATCH (n:{label} {{id: $id}}) RETURN count(n) AS n", {"id": node_id}
        )
        if found[0]["n"] != 1:
            raise QuestionError(f"{question['id']}: {eid} is not a node of the graph")
    if question["type"] == "unanswerable" and answers:
        raise QuestionError(f"{question['id']}: unanswerable, but gold_cypher has rows")
    if question["type"] != "unanswerable" and not answers:
        raise QuestionError(f"{question['id']}: gold_cypher returned no rows")
    return answers, sorted(entity_ids)


def fill_gold(graph: ReadOnlyGraph, questions: list[dict]) -> list[dict]:
    filled = []
    for q in questions:
        answer, entity_ids = compute_gold(graph, q)
        filled.append({**q, "gold_answer": answer, "gold_entity_ids": entity_ids})
    return filled


def undescribed(graph: ReadOnlyGraph, question: dict) -> list[str]:
    """Gold entity ids that no Card DESCRIBES: the corpus cannot reach them, so the
    question would measure the corpus scope instead of retrieval (eval/README.md)."""
    if graph.query("MATCH (c:Card) RETURN count(c) AS n")[0]["n"] == 0:
        raise QuestionError("no Card layer in the graph; run `uv run kg load cards`")
    by_label: dict[str, list] = {}
    for eid in question["gold_entity_ids"]:
        label, node_id = parse_entity_id(eid)
        by_label.setdefault(label, []).append(node_id)
    missing = []
    for label, ids in by_label.items():
        rows = graph.query(
            f"UNWIND $ids AS id MATCH (n:{label} {{id: id}}) "
            "WHERE NOT EXISTS { (:Card)-[:DESCRIBES]->(n) } RETURN n.id AS id",
            {"ids": ids},
        )
        missing += [entity_id(label, r["id"]) for r in rows]
    return sorted(missing)


def gold_values(gold_answer: list) -> list[str]:
    values = []
    for item in gold_answer:
        values += [str(v) for v in (item if isinstance(item, list) else [item])]
    return list(dict.fromkeys(values))


def value_present(value: str, text: str) -> bool:
    """`value` as a whole token: not inside a longer id, word or number."""
    pattern = rf"(?<![\w.-]){re.escape(value)}(?![\w-]|\.\d)"
    return re.search(pattern, text or "", re.IGNORECASE) is not None


def score(question: dict, answer: Answer) -> dict:
    gold = set(question["gold_entity_ids"])
    context = set(answer.context_entity_ids)
    if question["gold_answer"]:
        missing = [
            v
            for v in gold_values(question["gold_answer"])
            if not value_present(v, answer.text)
        ]
        correct = not missing
    else:
        missing = []
        correct = answer.not_found
    return {
        "correct": correct,
        "missing_values": missing,
        "k": len(answer.retrieval.items),
        "recall_at_k": len(gold & context) / len(gold) if gold else None,
        "gold_entities_missed": sorted(gold - context),
    }


def result_row(question: dict, answer: Answer) -> dict:
    u = answer.usage
    return {
        "id": question["id"],
        "type": question["type"],
        "question": question["question"],
        **score(question, answer),
        "answer": answer.text,
        "not_found": answer.not_found,
        "cited_ids": answer.cited_ids,
        "cited_outside_context": answer.cited_outside_context,
        "retrieved_ids": answer.retrieved_ids,
        "gold_answer": question["gold_answer"],
        "gold_entity_ids": question["gold_entity_ids"],
        "context_tokens": answer.retrieval.context_tokens,
        "llm_calls": llm_calls(answer),
        "tokens": {
            "prompt": u.prompt_tokens,
            "output": u.output_tokens,
            "thinking": u.thinking_tokens,
            "total": u.total_tokens,
            # Text2Cypher; graphrag-global/-drift: every call before the final one
            "retrieval": answer.retrieval.usage.total_tokens,
        },
        "cost_usd": round(u.cost_usd(answer.backend), 6),
        "latency_s": {k: round(v, 3) for k, v in answer.latency.items()},
        "finish_reason": answer.finish_reason,
        "model": answer.model,
        "trace": answer.retrieval.trace,  # hybrid: links and the generated Cypher
    }


def llm_calls(answer: Answer) -> int:
    """LLM calls for the answer: graphrag's own count, else the answer call plus one
    when retrieval called an LLM (hybrid's Text2Cypher)."""
    calls = answer.retrieval.trace.get("llm_calls")
    if calls is not None:
        return calls
    return 1 + bool(answer.retrieval.usage.total_tokens)


def summary(rows: list[dict]) -> dict:
    recalls = [r["recall_at_k"] for r in rows if r["recall_at_k"] is not None]
    by_type: dict[str, list] = {}
    for r in rows:
        by_type.setdefault(r["type"], []).append(r["correct"])
    return {
        "questions": len(rows),
        "correct": sum(r["correct"] for r in rows),
        "correct_by_type": {t: f"{sum(v)}/{len(v)}" for t, v in by_type.items()},
        "mean_k": round(sum(r["k"] for r in rows) / len(rows), 1) if rows else None,
        "mean_recall_at_k": round(sum(recalls) / len(recalls), 3) if recalls else None,
        "llm_calls": sum(r.get("llm_calls", 1) for r in rows),
        "tokens": sum(r["tokens"]["total"] for r in rows),
        "cost_usd": round(sum(r["cost_usd"] for r in rows), 4),
        "mean_latency_s": round(
            sum(r["latency_s"]["total_s"] for r in rows) / len(rows), 2
        )
        if rows
        else None,
    }
