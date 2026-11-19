"""Question sets of the benchmark (eval/README.md): gold from Cypher, scored answers.

A question set is a JSONL file, one question per line with the keys of
QUESTION_KEYS. `gold_cypher` is a read-only query on the snapshot graph; each row
has `answer` (a value, or a list of values) and `entity_ids` (typed ids of the
nodes on the answer's path, alerts excluded). `kg gold` runs it and writes
`gold_answer` (the row answers, in query order) and `gold_entity_ids` (sorted,
unique); no rows means the data cannot answer the question.

Scoring, per answer:
- correct (automatic): an unanswerable question (empty gold_answer) needs
  "not found in the data"; otherwise every gold value must appear in the answer
  (case-insensitive, as a whole token: T1110 does not match T1110.001);
- recall@k: the share of gold_entity_ids found in the entity ids of the k
  context items (none for unanswerable questions).

Fairness: every gold entity must be described by a card (undescribed()), so a
question is answerable from the data the shared text corpus covers.
"""

import json
import re
from collections import Counter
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
    "notes",
)
TYPES = ("single-hop", "multi-hop", "aggregation", "coverage-gap", "unanswerable")
ROOT = Path(__file__).resolve().parents[2]
RESULTS_DIR = ROOT / "eval" / "results"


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
            raise QuestionError(f"{path.name}:{n}: type {q['type']!r} not in {TYPES}")
        questions.append(q)
    ids = Counter(q["id"] for q in questions)
    if dupes := [i for i, c in ids.items() if c > 1]:
        raise QuestionError(f"{path.name}: duplicate ids {dupes}")
    return questions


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
