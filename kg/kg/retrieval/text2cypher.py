"""Text2Cypher for the hybrid strategy: counts, lists and filters as one Cypher query.

The question goes to the answer backend (Gemini or the local model) with:
- the schema, written from the ontology (kg.ontology: labels, relationship triples
  and SCHEMA_PROPERTIES), not read from the database (no apoc.meta);
- few-shot examples from kg/ontology/text2cypher_examples.jsonl; load_examples()
  refuses examples that copy or nearly copy a question or gold query of
  eval/questions (so the benchmark does not leak into the prompt);
- the entities linking found by id or name, as Cypher patterns.

The prompt is neo4j-graphrag's Text2CypherTemplate with our own text. We do not use
its Text2CypherRetriever: it runs the generated query right after its own EXPLAIN
check, and our guard (kg.retrieval.guard) must run first; the backends also need
thinking control and token counts (D17). The guarded query's rows become one context
item with the query, so the answer model sees what the rows mean.
"""

import json
import re
import time
from dataclasses import dataclass, field
from pathlib import Path

import neo4j
from neo4j_graphrag.generation.prompts import Text2CypherTemplate

from kg.client import ReadOnlyGraph
from kg.ontology import (
    DESCRIBED_LABELS,
    ONTOLOGY_DIR,
    RELATIONSHIPS,
    SCHEMA_PROPERTIES,
    SCHEMA_REL_PROPERTIES,
    entity_id,
    parse_entity_id,
)
from kg.retrieval import Item, estimate_tokens, llm, prompt
from kg.retrieval import guard as cypher_guard
from kg.retrieval.linking import Link

EXAMPLES_FILE = ONTOLOGY_DIR / "text2cypher_examples.jsonl"
EVAL_QUESTIONS = Path(__file__).resolve().parents[3] / "eval" / "questions"
ROWS_BUDGET = 2000  # tokens of the query-result item, at most
VALUE_CHARS = 200
LIST_ITEMS = 20
MAX_SIMILARITY = 0.5  # word Jaccard of an example question with an eval question
HIDDEN = {
    "embedding",
    "content_hash",
    "source",
    "source_version",
    "stix_id",
    "text_sha256",
}
# a result column named like this holds ids of that label (checked in the graph)
COLUMN_LABELS = {
    "host": "Host",
    "team": "Team",
    "owner": "Team",
    "agent": "Agent",
    "rule": "Rule",
    "technique": "Technique",
    "tactic": "Tactic",
    "mitigation": "Mitigation",
    "runbook": "Runbook",
}

SYSTEM = "You write Cypher queries for Neo4j. Reply with one query and nothing else."
TEMPLATE = """\
Task: write one read-only Cypher query (Neo4j 2026, Cypher 25) that answers the \
question from a graph of a Wazuh security lab: MITRE ATT&CK, the Wazuh ruleset, \
runbooks, and the lab's teams, hosts, agents and alerts.

Schema:
{schema}

Rules:
- Use only the labels, relationship types (in the direction shown) and properties \
of the schema. Property values are case-sensitive; use the formats shown.
- Read only: MATCH, OPTIONAL MATCH, WHERE, WITH, UNWIND, RETURN, ORDER BY, SKIP, \
LIMIT and the subqueries COUNT {{...}}, EXISTS {{...}}, COLLECT {{...}}. No CALL, no \
APOC, no writes.
- Return ids, names and values, not whole nodes; name each column after what it \
holds (host, team, rule, technique, alerts, ...).
- There are many Alert nodes: aggregate them (count, min/max of timestamp, \
collect(DISTINCT ...)); never return alerts one by one.
- Add ORDER BY for a stable result, and LIMIT 50 or less.
- Reply with the query only: no explanation, no code fences.

Examples:
{examples}

Entities named in the question: {entities}

Question: {query_text}
Cypher query:"""


class ExamplesError(ValueError):
    pass


def schema_text() -> str:
    """The graph schema for the prompt: properties per label, then relationships."""
    lines = ["Node labels and properties:"]
    for label, props in SCHEMA_PROPERTIES.items():
        inner = ", ".join(_property(name, kind) for name, kind in props.items())
        lines.append(f"(:{label} {{{inner}}})")
    lines.append("Relationships:")
    for start, rtype, end in RELATIONSHIPS:
        if start == "Card":
            continue
        props = SCHEMA_REL_PROPERTIES.get(rtype)
        inner = (
            " {" + ", ".join(_property(k, v) for k, v in props.items()) + "}"
            if props
            else ""
        )
        lines.append(f"(:{start})-[:{rtype}{inner}]->(:{end})")
    return "\n".join(lines)


def _property(name: str, kind: str) -> str:
    """`id: STRING ('T1110', sub-technique 'T1110.001')` from `STRING, 'T1110', ...`."""
    kind, _, note = kind.partition(", ")
    return f"{name}: {kind} ({note})" if note else f"{name}: {kind}"


# --- few-shot examples -------------------------------------------------------------


def _words(text: str) -> set[str]:
    return set(re.findall(r"[a-z0-9]+", text.lower()))


def _same_cypher(a: str, b: str) -> bool:
    return " ".join(a.lower().split()) == " ".join(b.lower().split())


def leaks(examples: list[dict], questions: list[dict]) -> list[str]:
    """Examples that copy an eval question or gold query, or nearly copy a question
    (word Jaccard >= MAX_SIMILARITY)."""
    found = []
    for ex in examples:
        for q in questions:
            a, b = _words(ex["question"]), _words(q["question"])
            similarity = len(a & b) / len(a | b) if a | b else 1.0
            if similarity >= MAX_SIMILARITY or _same_cypher(
                ex["cypher"], q["gold_cypher"]
            ):
                found.append(f"{ex['question']!r} ~ {q['id']} {q['question']!r}")
    return found


def eval_questions(directory: Path = EVAL_QUESTIONS) -> list[dict]:
    questions = []
    for path in sorted(directory.glob("*.jsonl")):
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.strip():
                questions.append(json.loads(line))
    return questions


def load_examples(
    path: Path = EXAMPLES_FILE, questions: list[dict] | None = None
) -> list[dict]:
    examples = [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    for ex in examples:
        if set(ex) != {"question", "cypher"}:
            raise ExamplesError(f"{path.name}: keys must be question, cypher: {ex}")
    found = leaks(examples, eval_questions() if questions is None else questions)
    if found:
        raise ExamplesError(f"{path.name}: examples taken from eval/questions: {found}")
    return examples


# --- rows -> context ---------------------------------------------------------------


def plain(value):
    """A result value as JSON-friendly data: nodes as their properties (no embedding
    or provenance), long strings and lists cut."""
    if isinstance(value, neo4j.graph.Node):
        props = {k: plain(v) for k, v in value.items() if k not in HIDDEN}
        return {"labels": sorted(value.labels), **props}
    if isinstance(value, neo4j.graph.Relationship):
        return {"type": value.type, **{k: plain(v) for k, v in value.items()}}
    if isinstance(value, neo4j.graph.Path):
        return [plain(n) for n in value.nodes]
    if isinstance(value, list):
        items = [plain(v) for v in value[:LIST_ITEMS]]
        return items + (
            [f"… {len(value) - LIST_ITEMS} more"] if len(value) > LIST_ITEMS else []
        )
    if isinstance(value, dict):
        return {k: plain(v) for k, v in value.items() if k not in HIDDEN}
    if isinstance(value, str):
        return value if len(value) <= VALUE_CHARS else value[: VALUE_CHARS - 1] + "…"
    if value is None or isinstance(value, bool | int | float):
        return value
    return str(value)


def column_label(key: str) -> str | None:
    for word in reversed(re.findall(r"[a-z]+", key.lower())):
        word = word[:-1] if word.endswith("s") and word[:-1] in COLUMN_LABELS else word
        if word in COLUMN_LABELS:
            return COLUMN_LABELS[word]
    return None


def _candidates(key: str, value, out: list[tuple[str, object]]) -> None:
    if isinstance(value, neo4j.graph.Node):
        label = next((lb for lb in value.labels if lb in DESCRIBED_LABELS), None)
        if label and "id" in value:
            out.append((label, value["id"]))
    elif isinstance(value, list | tuple):
        for v in value:
            _candidates(key, v, out)
    elif isinstance(value, str) and prompt.ENTITY.match(value):
        try:
            out.append(parse_entity_id(value))
        except ValueError:
            pass
    elif isinstance(value, str | int) and not isinstance(value, bool):
        label = column_label(key)
        if label == "Rule" and str(value).isdigit():
            out.append(("Rule", int(value)))
        elif label and label != "Rule":
            out.append((label, str(value)))


def row_entity_ids(
    graph: ReadOnlyGraph, keys: list[str], rows: list[list]
) -> list[str]:
    """Entity ids in the rows: nodes, typed ids, and values of columns named after a
    label; each one checked against the graph."""
    found: list[tuple[str, object]] = []
    for row in rows:
        for key, value in zip(keys, row, strict=True):
            _candidates(key, value, found)
    by_label: dict[str, list] = {}
    for label, node_id in dict.fromkeys(found):
        by_label.setdefault(label, []).append(node_id)
    exists = set()
    for label, ids in by_label.items():
        for r in graph.query(
            f"MATCH (n:{label}) WHERE n.id IN $ids RETURN n.id AS id", {"ids": ids}
        ):
            exists.add(entity_id(label, r["id"]))
    return [
        eid
        for eid in dict.fromkeys(entity_id(lb, i) for lb, i in found)
        if eid in exists
    ]


def rows_item(
    query: str, keys: list[str], rows: list[list], entity_ids: list[str]
) -> Item:
    head = f"Result of a read-only Cypher query generated for the question ({len(rows)} rows"
    if len(rows) >= cypher_guard.MAX_ROWS:
        head += (
            f"; the row limit {cypher_guard.MAX_ROWS} was reached, there may be more"
        )
    lines = [query, "rows:"]
    shown = 0
    for row in rows:
        line = json.dumps(
            {k: plain(v) for k, v in zip(keys, row, strict=True)},
            ensure_ascii=False,
            default=str,
        )
        if estimate_tokens("\n".join([head, *lines, line])) > ROWS_BUDGET:
            break
        lines.append(line)
        shown += 1
    if shown < len(rows):
        head += f"; the first {shown} shown"
    text = head + "):\n" + "\n".join(lines)
    return Item("cypher/result", "query result", entity_ids, 1.0, text)


# --- generate, guard, run ----------------------------------------------------------


@dataclass
class CypherResult:
    status: str  # rows | empty | rejected | error | dry-run
    cypher: str | None = None  # as generated
    query: str | None = None  # as run (forced LIMIT)
    reason: str | None = None
    rows: int = 0
    item: Item | None = None
    usage: llm.Usage = field(default_factory=llm.Usage)
    seconds: float = 0.0

    def log(self) -> dict:
        return {
            "status": self.status,
            "cypher": self.cypher,
            "query": self.query,
            "reason": self.reason,
            "rows": self.rows,
            "seconds": round(self.seconds, 3),
            "tokens": self.usage.total_tokens,
        }


def extract_query(reply: str) -> str:
    """The query in a reply: the first code fence's content, or the whole text."""
    fenced = re.search(r"```(?:[A-Za-z]+\n)?(.*?)```", reply or "", re.S)
    return (fenced.group(1) if fenced else reply or "").strip()


class Text2Cypher:
    def __init__(
        self,
        graph: ReadOnlyGraph,
        backend: str = "gemini",
        thinking: str = llm.DEFAULT_THINKING,
        examples: list[dict] | None = None,
    ) -> None:
        self.graph = graph
        self.backend = backend
        self.thinking = thinking
        self.examples = load_examples() if examples is None else examples
        self.template = Text2CypherTemplate(template=TEMPLATE)
        self.schema = schema_text()

    def prompt(self, question: str, links: list[Link]) -> str:
        named = [link for link in links if link.how in ("id", "name")]
        entities = "; ".join(_pattern(link) for link in named) or "none found"
        examples = "\n\n".join(
            f"Question: {ex['question']}\nCypher query: {ex['cypher']}"
            for ex in self.examples
        )
        return self.template.format(
            schema=self.schema,
            examples=examples,
            query_text=question.strip(),
            entities=entities,
        )

    def run(
        self, question: str, links: list[Link], dry_run: bool = False
    ) -> CypherResult:
        start = time.perf_counter()
        text = self.prompt(question, links)
        if dry_run:
            usage = llm.Usage(prompt_tokens=estimate_tokens(SYSTEM + text))
            return CypherResult("dry-run", usage=usage)
        try:
            generation = llm.generate(SYSTEM, text, self.backend, self.thinking)
        except llm.AnswerError as e:
            return CypherResult(
                "error", reason=str(e), seconds=time.perf_counter() - start
            )
        result = CypherResult(
            "error", extract_query(generation.text), usage=generation.usage
        )
        try:
            guarded = cypher_guard.run(self.graph, result.cypher)
        except cypher_guard.CypherRejected as e:
            result.status, result.reason = "rejected", str(e)
        except (neo4j.exceptions.Neo4jError, neo4j.exceptions.DriverError) as e:
            result.reason = f"{getattr(e, 'code', type(e).__name__)}: {str(e)[:300]}"
        else:
            result.query, result.rows = guarded.query, len(guarded.rows)
            if guarded.rows:
                ids = row_entity_ids(self.graph, guarded.keys, guarded.rows)
                result.status = "rows"
                result.item = rows_item(guarded.query, guarded.keys, guarded.rows, ids)
            else:
                result.status = "empty"
        result.seconds = time.perf_counter() - start
        return result


def _pattern(link: Link) -> str:
    label, node_id = link.label, link.id
    value = node_id if isinstance(node_id, int) else f"'{node_id}'"
    text = f"(:{label} {{id: {value}}})"
    if link.name and link.name != str(node_id) and label != "Rule":
        text += f" named '{link.name}'"
    return text
