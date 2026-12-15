"""Command line of the knowledge graph ETL.

    uv run kg load attack|rules|runbooks       static layer (idempotent; schema first)
    uv run kg load runtime                     runtime layer from the lab
    uv run kg load rules|runtime --from-snapshot F   ... from a `kg snapshot` file
    uv run kg load cards                       retrieval layer: corpus + embeddings (Ollama)
    uv run kg load all                         attack -> rules -> runbooks -> runtime -> cards
    uv run kg load all --offline               same without the lab: rules and runtime
                                               from the committed snapshots
    uv run kg snapshot [rules|runtime]         rule / runtime layer -> kg/data/snapshots/
    uv run kg stats [--fingerprint]            nodes and relationships with their sources
    uv run kg validate                         integrity rules; exit 1 on any violation
    uv run kg findings                         security findings (coverage gaps); exit 0
    uv run kg corpus [--check]                 text corpus -> kg/data/corpus/cards.jsonl
    uv run kg ask "QUESTION" [--strategy vector|hybrid] [--backend gemini|local]
                [--no-text2cypher] [--no-expansion]
                                               answer from the graph (read-only, LLM calls)
    uv run kg gold [FILE] [--check]            gold answers of a question set, default
                                               both splits (eval/README.md)
    uv run kg eval FILE [--strategy S] [--backend B] [--ids a,b] [--dry-run]
                                               answer and score a question set
    uv run kg eval freeze                      freeze the test split (SHA-256 manifest)
    uv run kg bench --split dev|test --strategies a,b|all [--subset N --seed S]
                [--backend B] [--max-usd X] [--dry-run] [--out DIR] [--no-judge]
                                               benchmark run: resumable JSONL per
                                               strategy, budget guard (LLM calls)
    uv run kg report [DIR]                     REPORT.md + PNG figures of a bench run
                                               (no LLM, deterministic)
    uv run kg report [DIR] --numbers           print the numbers of docs/results.md
    uv run kg report [DIR] --slides OUT        slide figures (+ OUT/*.mmd via Docker)
    uv run kg judge-check [--max-usd X] [--dry-run] [--judge-model M]
                                               the judge vs hand labels (LLM calls)
    uv run kg graphrag index [--phase all|graph|reports] [--ids a,b] [--out DIR]
                                               MS GraphRAG index of the cards (LLM
                                               calls; needs `uv sync --extra msgraphrag`)
    uv run kg graphrag stats [--out DIR]       index counts and the run's tokens/$
    uv run kg graphrag quality [--out DIR]     extraction vs the ontology (no LLM)
    uv run kg owl export [--out FILE]          lab subgraph -> OWL A-box
                                               (kg/ontology/abox-lab.ttl, read-only)
    uv run kg owl reason [--abox F] [--report F] [--cross-check]
                                               OWL 2 RL closure, checks, worked examples
                                               -> kg/ontology/inference-report.md (offline;
                                               --cross-check reads the graph; needs
                                               `uv sync --extra owl`)
    uv run kg analysis eda [--doc F] [--figures DIR]
                                               docs/dataset.md + docs/figures/eda*.png
                                               (offline, no LLM)
    uv run kg analysis graph-ml [--offline]    link prediction of runbook coverage:
                                               docs/data/graph-ml.json, docs/graph-ml.md,
                                               docs/figures/graph-ml.png (reads the graph;
                                               --offline: from the JSON; needs
                                               `uv sync --extra analysis`)
    uv run kg analysis compare [--doc F]       docs/rag-vs-graphrag.md: five questions,
                                               vector RAG vs hybrid, from the committed
                                               bench rows (offline, no LLM)

`load` is the only writer of the graph (kg.writer.GraphWriter); `snapshot`,
`stats`, `validate`, `findings`, `corpus`, `ask`, `gold`, `eval`, `bench`, `owl` and
`analysis` read through kg.client.ReadOnlyGraph. `graphrag` writes only its own files in kg/msgraphrag/.
"""

import argparse
import contextlib
import functools
import hashlib
import json
import logging
import sys
import time
from collections import Counter
from pathlib import Path

import neo4j
from wazuh_mcp.clients import WazuhError
from wazuh_mcp.settings import LabOnlyError

from kg import bench, corpus, evaluation, msgraphrag, retrieval
from kg.client import ReadOnlyGraph
from kg.embeddings import EmbeddingError
from kg.etl import (
    LoadError,
    LoadReport,
    attack,
    cards,
    rules,
    runbooks,
    runtime,
    snapshot,
)
from kg.ontology import FINDINGS_FILE, LABELS, RELATIONSHIPS, named_queries, statements
from kg.retrieval import llm
from kg.writer import COUNTERS, GraphWriter

# Static layer in dependency order: rules need techniques, runbooks need rules
# and techniques. The runtime layer (runtime.load) needs rules and comes last.
LOADERS = {"attack": attack.load, "rules": rules.load, "runbooks": runbooks.load}
SCHEMA_COUNTERS = ("constraints_added", "indexes_added")
SHOW_ROWS = 5
SHOW_FINDINGS = 20


def format_counters(counters: Counter) -> str:
    return " ".join(f"{k}={counters[k]}" for k in COUNTERS if k not in SCHEMA_COUNTERS)


def print_report(report: LoadReport) -> None:
    print(f"\n== {report.name}: {report.source} {report.source_version}")
    print(
        f"  {'':44} {'rows':>6} {'created':>8} {'updated':>8} {'deleted':>8} {'stale':>6}"
    )
    for what, rows, c in report.changes:
        print(
            f"  {what:44} {rows:6} {c.created:8} {c.updated:8} {c.deleted:8} {c.stale:6}"
        )
        if c.missing_endpoint:
            print(f"    ! {c.missing_endpoint} not created: start or end node missing")
    print("  neo4j:", format_counters(report.counters()))
    for note in report.notes:
        print(f"  {note}")
    data = report.data
    if data.skipped:
        print("  skipped:")
        for reason, count in sorted(data.skipped.items()):
            print(f"    {count:6}  {reason}")
    if data.rejected:
        print(f"  rejected values, stored as null ({sum(data.rejected.values())}):")
        for reason, count in sorted(data.rejected.items()):
            print(f"    {count:6}  {reason}")
    if data.remapped:
        print(f"  remapped revoked-by ({len(data.remapped)}):")
        for remap, where in sorted(data.remapped.items()):
            shown = ", ".join(map(str, where[:8])) + (" …" if len(where) > 8 else "")
            print(f"    {remap:28} {len(where):4} refs: {shown}")
    if data.unresolved:
        print(f"  unresolved ({len(data.unresolved)}):")
        for ref, where in sorted(data.unresolved.items()):
            why = data.reasons.get(ref, "")
            shown = ", ".join(map(str, where[:8])) + (" …" if len(where) > 8 else "")
            print(f"    {ref:22} {why:28} referenced by {shown}")


def cmd_load(
    what: str, from_snapshot: Path | None = None, offline: bool = False
) -> int:
    total: Counter = Counter()
    with GraphWriter.connect() as writer:
        schema = writer.apply_schema(statements())
        print(
            f"schema: {schema['constraints_added']} constraints, "
            f"{schema['indexes_added']} indexes added"
        )
        for name in [*LOADERS, "runtime", "cards"] if what == "all" else [what]:
            if name == "cards":
                reports = [cards.load(writer)]
            elif name == "runtime":
                path = from_snapshot or (
                    runtime.BENCHMARK_SNAPSHOT if offline else None
                )
                reports = runtime.load(writer, path)
            elif name == "rules":
                path = from_snapshot or (rules.OFFLINE_SNAPSHOT if offline else None)
                reports = [rules.load(writer, path)]
            else:
                reports = [LOADERS[name](writer)]
            for report in reports:
                print_report(report)
                total.update(report.counters())
        stale_cards = what == "runtime" and writer.ids("Card")
    if what in ("all", "runtime"):
        print("\n== total neo4j:", format_counters(total))
    if stale_cards:
        print(
            "\nnote: the Card layer was generated from the previous runtime state; "
            "run `uv run kg load cards`"
        )
    return 0


def cmd_snapshot(what: str = "all", out: Path | None = None) -> int:
    with ReadOnlyGraph.connect() as graph:
        if what in ("all", "rules"):
            doc = rules.export_snapshot(graph)
            [part] = doc["parts"]
            if not part["nodes"]["Rule"]:
                raise LoadError("no rules in the graph; run `uv run kg load rules`")
            write_snapshot(
                doc,
                out or snapshot.SNAPSHOT_DIR / f"rules-{part['source_version']}.json",
            )
        if what in ("all", "runtime"):
            doc = runtime.export_snapshot(graph)
            if not any(part["nodes"].get("Host") for part in doc["parts"]):
                raise LoadError(
                    "no runtime layer in the graph; run `uv run kg load runtime`"
                )
            write_snapshot(
                doc,
                out or snapshot.SNAPSHOT_DIR / f"runtime-{doc['created'][:10]}.json",
            )
    return 0


def write_snapshot(doc: dict, out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(snapshot.dumps(doc))
    print(f"wrote {out} (static layer: {doc['static_layer']})")
    for part in doc["parts"]:
        sizes = [f"{label} {len(rows)}" for label, rows in part["nodes"].items()]
        sizes += [f"{rel['type']} {len(rel['rows'])}" for rel in part["rels"]]
        print(
            f"  {part['name']:10} {part['source']} {part['source_version']}: "
            + ", ".join(sizes)
        )


# Left out of fingerprints: content_hash is derived from the other properties;
# embedding floats can differ between machines (text_sha256 and tokens stay)
FINGERPRINT_SKIP = ("content_hash", "embedding")


def fingerprints(graph) -> dict[str, str]:
    """SHA-256 (first 12 hex) per label and relationship triple over ids and
    properties: two graphs with the same fingerprints hold the same data."""
    out = {}
    for label in LABELS:
        rows = graph.query(f"MATCH (n:{label}) RETURN properties(n) AS p ORDER BY n.id")
        out[label] = _digest(
            {k: v for k, v in r["p"].items() if k not in FINGERPRINT_SKIP} for r in rows
        )
    for start, rtype, end in RELATIONSHIPS:
        rows = graph.query(
            f"MATCH (a:{start})-[r:{rtype}]->(b:{end}) "
            "RETURN a.id AS a, b.id AS b, properties(r) AS p ORDER BY a, b"
        )
        out[f"({start})-[:{rtype}]->({end})"] = _digest(
            [r["a"], r["b"], r["p"]] for r in rows
        )
    return out


def _digest(items) -> str:
    digest = hashlib.sha256()
    for item in items:
        digest.update(json.dumps(item, sort_keys=True, default=str).encode() + b"\n")
    return digest.hexdigest()[:12]


def cmd_stats(fingerprint: bool = False) -> int:
    with ReadOnlyGraph.connect() as graph:
        nodes = graph.query(
            "MATCH (n) UNWIND labels(n) AS label "
            "RETURN label, n.source AS source, n.source_version AS version, "
            "count(*) AS n"
        )
        rels = graph.query(
            "MATCH (a)-[r]->(b) "
            "RETURN head(labels(a)) AS start, type(r) AS type, head(labels(b)) AS end, "
            "count(*) AS n"
        )
        prints = fingerprints(graph) if fingerprint else {}
    order = {label: i for i, label in enumerate(LABELS)}
    print(f"{'label':14} {'nodes':>7}  source")
    for row in sorted(
        nodes, key=lambda r: (order.get(r["label"], 99), str(r["version"]))
    ):
        print(f"{row['label']:14} {row['n']:7}  {row['source']} {row['version']}")
    print(f"{'total':14} {sum(r['n'] for r in nodes):7}")
    print(f"\n{'relationship':48} {'count':>7}")
    for row in sorted(
        rels, key=lambda r: (order.get(r["start"], 99), r["type"], r["end"])
    ):
        what = f"({row['start']})-[:{row['type']}]->({row['end']})"
        print(f"{what:48} {row['n']:7}")
    print(f"{'total':48} {sum(r['n'] for r in rels):7}")
    if fingerprint:
        print(f"\n{'fingerprint':48} {'sha256':>12}")
        for what, digest in prints.items():
            print(f"{what:48} {digest}")
    return 0


def cmd_validate() -> int:
    failed = 0
    with ReadOnlyGraph.connect() as graph:
        for name, cypher in named_queries().items():
            rows = graph.query(cypher)
            print(f"{'OK  ' if not rows else 'FAIL'} {name}: {len(rows)} violations")
            for row in rows[:SHOW_ROWS]:
                print("       ", json.dumps(row, default=str))
            failed += bool(rows)
    print(f"\n{failed} of {len(named_queries())} rules violated")
    return 1 if failed else 0


def cmd_findings() -> int:
    queries = named_queries(FINDINGS_FILE)
    total = 0
    with ReadOnlyGraph.connect() as graph:
        for name, cypher in queries.items():
            rows = graph.query(cypher)
            print(f"{name}: {len(rows)}")
            for row in rows[:SHOW_FINDINGS]:
                print("    ", json.dumps(row, default=str))
            if len(rows) > SHOW_FINDINGS:
                print(f"     … {len(rows) - SHOW_FINDINGS} more")
            total += len(rows)
    print(
        f"\n{total} findings from {len(queries)} queries (expected observations, not errors)"
    )
    return 0


def cmd_corpus(check: bool = False) -> int:
    with ReadOnlyGraph.connect() as graph:
        cards = corpus.generate(graph)
    text = corpus.dumps(cards)
    by_type: dict[str, list] = {}
    for card in cards:
        by_type.setdefault(card.type, []).append(card)
    print(f"{'type':12} {'cards':>6} {'chars':>8} {'entity ids':>11}")
    for kind, group in by_type.items():
        chars = sum(len(c.text) for c in group)
        ids = sum(len(c.entity_ids) for c in group)
        print(f"{kind:12} {len(group):6} {chars:8} {ids:11}")
    chars = sum(len(c.text) for c in cards)
    print(f"{'total':12} {len(cards):6} {chars:8}  version {corpus.version(text)}")
    path = corpus.CORPUS_FILE
    if check:
        current = path.read_text(encoding="utf-8") if path.is_file() else ""
        if current != text:
            print(f"\n{path} differs from the graph's corpus; run `uv run kg corpus`")
            return 1
        print(f"\n{path} is up to date")
        return 0
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")
    print(f"\nwrote {path}")
    return 0


def strategy_options(
    strategy: str,
    backend: str,
    thinking: str,
    top_k: int | None = None,
    text2cypher: bool = True,
    expansion: bool = True,
    dry_run: bool = False,
) -> dict:
    if strategy == "hybrid":
        return {
            "backend": backend,
            "thinking": thinking,
            "text2cypher": text2cypher,
            "expansion": expansion,
            "dry_run": dry_run,
        }
    return {} if top_k is None else {"top_k": top_k}


def cmd_ask(
    question: str,
    strategy: str = "vector",
    backend: str = "gemini",
    thinking: str = llm.DEFAULT_THINKING,
    top_k: int | None = None,
    text2cypher: bool = True,
    expansion: bool = True,
) -> int:
    options = strategy_options(
        strategy, backend, thinking, top_k, text2cypher, expansion
    )
    with _graph_for(strategy) as graph:
        result = retrieval.answer(
            question,
            retrieval.make_strategy(strategy, graph, **options),
            backend,
            thinking,
        )
    run = result.retrieval
    model = result.model + (f", thinking {thinking}" if backend == "gemini" else "")
    print(f"question:  {question}")
    print(f"strategy:  {strategy}    backend: {backend} ({model})")
    print("\nanswer:")
    for line in result.text.strip().splitlines() or [""]:
        print(f"  {line}")
    print(f"\n{'cited ids:':15} {', '.join(result.cited_ids) or '-'}")
    if result.cited_outside_context:
        print(
            f"{'':15} ! not in the context: {', '.join(result.cited_outside_context)}"
        )
    _print_trace(run.trace)
    retrieved = ", ".join(f"{i.id} {i.score:.3f}" for i in run.items)
    print(f"{'retrieved ids:':15} {retrieved or '-'}")
    if run.dropped:
        shown = ", ".join(i.id for i in run.dropped[:SHOW_ROWS])
        more = (
            f" … {len(run.dropped) - SHOW_ROWS} more"
            if len(run.dropped) > SHOW_ROWS
            else ""
        )
        print(f"{'':15} over the budget: {shown}{more}")
    print(
        f"{'context:':15} {len(run.items)} items, ~{run.context_tokens} tokens "
        f"(budget {retrieval.CONTEXT_BUDGET})"
    )
    u = result.usage
    cost = f" (~${u.cost_usd(backend):.4f})" if backend == "gemini" else ""
    t2c = f"; text2cypher {run.usage.total_tokens}" if run.usage.total_tokens else ""
    print(
        f"{'tokens:':15} prompt {u.prompt_tokens}, output {u.output_tokens}, "
        f"thinking {u.thinking_tokens}, total {u.total_tokens}{t2c}{cost}"
    )
    lat = result.latency
    print(
        f"{'latency:':15} retrieve {lat['retrieve_s']:.2f} s, generate "
        f"{lat['generate_s']:.2f} s, total {lat['total_s']:.2f} s"
    )
    if result.finish_reason not in (None, "stop"):
        print(f"{'':15} ! finish reason: {result.finish_reason}")
    return 0


def _print_trace(trace: dict) -> None:
    """Hybrid: the linked entities and what happened to the generated Cypher;
    graphrag-*: the records read, the cards behind them, graphrag's own calls."""
    if "records" in trace:
        records = ", ".join(f"{k} {len(v)}" for k, v in trace["records"].items())
        cards = trace["cards"]
        print(f"{'records read:':15} {records or '-'}")
        print(
            f"{'cards:':15} {len(cards['text'])} with their text in the context, "
            f"{len(cards['derived_only'])} only through descriptions/reports"
        )
        steps = [
            f"{key.replace('_', ' ')} {trace[key] if isinstance(trace[key], int) else len(trace[key])}"
            for key in ("map_batches", "reports_read", "primer_reports", "actions")
            if key in trace
        ]
        if "llm_calls" in trace:
            print(f"{'llm calls:':15} {trace['llm_calls']} ({', '.join(steps)})")
        if "answer_cards" in trace:
            print(
                f"{'reduce input:':15} cites records of {len(trace['answer_cards'])} cards"
            )
        for error in trace.get("errors", []):
            print(f"{'':15} ! {error}")
        for warning, n in trace.get("warnings", {}).items():
            print(f"{'':15} warning ({n}x): {warning[:150]}")
    if "links" in trace:
        links = ", ".join(
            f"{lk['entity_id']} ({lk['how']} {lk['score']})" for lk in trace["links"]
        )
        print(f"{'linked:':15} {links or '-'}")
    t2c = trace.get("text2cypher")
    if t2c:
        status = t2c["status"] + (f", {t2c['rows']} rows" if t2c["rows"] else "")
        status += f": {t2c['reason']}" if t2c.get("reason") else ""
        print(f"{'text2cypher:':15} {status}")
        for line in (t2c.get("query") or t2c.get("cypher") or "").splitlines():
            print(f"{'':15} {line}")


def cmd_gold(path: Path | None = None, check: bool = False) -> int:
    """Gold of one question file, or of both splits (dev, test) without one."""
    paths = [path] if path else list(evaluation.SPLITS.values())
    sets = {p: evaluation.load_questions(p) for p in paths}
    failed = False
    with ReadOnlyGraph.connect() as graph:
        for p, questions in sets.items():
            failed |= _gold_file(graph, p, questions, check)
    if not path:
        dev, test = (sets[p] for p in evaluation.SPLITS.values())
        if shared := evaluation.leaks(dev, test):
            print(
                f"\n! test shares ids or question texts with dev: {', '.join(shared)}"
            )
            failed = True
        print(f"\n{'type':13} {'dev':>4} {'test':>5}")
        counts = [evaluation.by_type(dev), evaluation.by_type(test)]
        for t in evaluation.TYPES:
            print(f"{t:13} {counts[0][t]:4} {counts[1][t]:5}")
        print(f"{'total':13} {len(dev):4} {len(test):5}")
    return 1 if failed and check else 0


def _gold_file(graph, path: Path, questions: list[dict], check: bool) -> bool:
    """Fill (or with `check`, compare) one file's gold; True if a check failed."""
    print(f"== {path}")
    problems = evaluation.schema_problems(questions)
    filled = evaluation.fill_gold(graph, questions)
    unfair = {q["id"]: evaluation.undescribed(graph, q) for q in filled}
    for q in filled:
        shown = json.dumps(q["gold_answer"], ensure_ascii=False)
        shown = shown if len(shown) <= 70 else shown[:67] + "..."
        points = f"  + {len(q['gold_key_points'])} key points" * bool(
            q["gold_key_points"]
        )
        print(
            f"{q['id']:6} {q['type']:13} {len(q['gold_entity_ids']):3} ids  {shown}{points}"
        )
        if unfair[q["id"]]:
            print(
                f"{'':6} ! described by no card (the corpus cannot answer it): "
                + ", ".join(unfair[q["id"]])
            )
    for problem in problems:
        print(f"! {problem}")
    unfair_ids = [qid for qid, missing in unfair.items() if missing]
    text = evaluation.dumps_questions(filled)
    stale = path.read_text(encoding="utf-8") != text
    frozen = path.resolve() == evaluation.SPLITS["test"].resolve() and (
        evaluation.MANIFEST.is_file()
    )
    if check:
        failed = bool(problems)
        if stale:
            print(f"{path} has stale gold answers; run `uv run kg gold {path}`")
            failed = True
        if unfair_ids:
            print(
                f"{path}: {', '.join(unfair_ids)} need entities that no card "
                "describes; rewrite them (eval/README.md, fairness)"
            )
            failed = True
        if frozen:
            try:
                evaluation.check_frozen(path)
                print(f"{path.name}: frozen, matches {evaluation.MANIFEST.name}")
            except evaluation.QuestionError as e:
                print(f"! {e}")
                failed = True
        if not failed:
            print(
                f"{path}: {len(filled)} questions, schema ok, gold answers are "
                "current, every gold entity has a card"
            )
        print()
        return failed
    if frozen and stale:
        raise evaluation.QuestionError(
            f"{path.name} is frozen ({evaluation.MANIFEST.name}); its gold would change"
        )
    path.write_text(text, encoding="utf-8")
    print(f"wrote {path}")
    if unfair_ids:
        print(f"! {', '.join(unfair_ids)}: gold entities described by no card")
    print()
    return False


def cmd_freeze() -> int:
    doc = evaluation.freeze()
    print(
        f"froze {doc['file']}: {doc['questions']} questions {doc['by_type']}, "
        f"sha256 {doc['sha256']} -> {evaluation.MANIFEST}"
    )
    return 0


# Upper bound for the dry-run cost estimate: answer + thinking tokens per question
ESTIMATE_OUTPUT_TOKENS = 1000


def cmd_eval(
    path: Path,
    strategy: str = "vector",
    backend: str = "gemini",
    thinking: str = llm.DEFAULT_THINKING,
    ids: list[str] | None = None,
    out: Path | None = None,
    dry_run: bool = False,
    text2cypher: bool = True,
    expansion: bool = True,
) -> int:
    evaluation.check_frozen(path)
    questions = evaluation.load_questions(path)
    if ids:
        unknown = set(ids) - {q["id"] for q in questions}
        if unknown:
            raise evaluation.QuestionError(f"unknown question ids {sorted(unknown)}")
        questions = [q for q in questions if q["id"] in ids]
    stale = [
        q["id"]
        for q in questions
        if q["type"] != "unanswerable" and not q["gold_answer"]
    ]
    if stale:
        raise evaluation.QuestionError(f"no gold answers for {stale}; run `kg gold`")
    rows = []
    with _graph_for(strategy) as graph:
        options = strategy_options(
            strategy, backend, thinking, None, text2cypher, expansion, dry_run
        )
        strat = retrieval.make_strategy(strategy, graph, **options)
        if dry_run:
            return _estimate(questions, strat, backend)
        for q in questions:
            result = retrieval.answer(q["question"], strat, backend, thinking)
            row = evaluation.result_row(q, result)
            rows.append(row)
            t2c = (row["trace"].get("text2cypher") or {}).get("status")
            print(
                f"{row['id']:6} {'ok ' if row['correct'] else 'NO '} "
                f"k {row['k']:3}  recall {_fmt_recall(row['recall_at_k'])}  "
                f"{row['llm_calls']:2} calls {row['tokens']['total']:6} tok  "
                f"{row['latency_s']['total_s']:5.1f} s"
                + (f"  text2cypher {t2c}" if t2c else "")
                + (
                    f"  ! {len(row['trace']['errors'])} errors"
                    if row["trace"].get("errors")
                    else ""
                )
            )
    summary = evaluation.summary(rows)
    _print_table(rows, summary, backend)
    variant = getattr(strat, "variant", strategy)
    out = out or evaluation.RESULTS_DIR / f"{path.stem}-{variant}-{backend}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    run = {
        "questions_file": path.name,
        "strategy": strategy,
        "variant": variant,
        "backend": backend,
        "model": rows[0]["model"] if rows else None,
        "thinking": thinking if backend == "gemini" else None,
        "context_budget": retrieval.CONTEXT_BUDGET,
        "ids": [q["id"] for q in questions],
    }
    doc = {"run": run, "summary": summary, "results": rows}
    out.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
    print(f"\nwrote {out}")
    return 0


def cmd_bench(
    split: str,
    strategies: str,
    subset: int | None = None,
    seed: int = 0,
    backend: str = "gemini",
    max_usd: float | None = None,
    dry_run: bool = False,
    out: Path | None = None,
    use_judge: bool = True,
) -> int:
    from kg import judge as judging

    names = bench.parse_strategies(strategies)
    thinking = llm.DEFAULT_THINKING
    judge = judging.Judge() if use_judge else None
    version = judge.version if judge else None
    run = bench.plan(split, names, backend, subset, seed, out, version, thinking)
    estimates = bench.estimate(
        run,
        functools.partial(judging.cost_per_question, model=judge.model)
        if judge
        else None,
    )
    _print_plan(run, estimates, max_usd)
    print(f"judge: {version or 'none (automatic `contains` verdicts)'}")
    upper = sum(e.max_usd for e in estimates)
    if dry_run:
        return 0
    if not any(run.todo.values()):
        print("\nnothing to do: every file holds these questions")
        return 0
    if upper > 0 and max_usd is None:
        raise bench.BenchError(
            "a run with Gemini calls needs --max-usd (see the estimate above)"
        )
    if max_usd is not None and upper > max_usd:
        raise bench.BenchError(
            f"the upper estimate ${upper:.2f} is above --max-usd {max_usd}; "
            "raise it, or run fewer strategies or a --subset"
        )
    if judge or backend == "gemini":
        llm.gemini_api_key()  # fail before any work when there is no key
    print()
    graph = ReadOnlyGraph.connect() if bench.needs_graph(names) else None
    with graph or contextlib.nullcontext():
        strategies_ = bench.make_strategies(names, graph, backend, thinking)
        spent, stopped = bench.run_plan(
            run,
            strategies_,
            score=functools.partial(judging.score, judge)
            if judge
            else bench.deterministic,
            max_usd=max_usd,
            upper={e.strategy: e.answer[1] + e.judge[1] for e in estimates},
        )
    _print_bench_summary(run, spent)
    return 2 if stopped else 0


def _print_plan(run: "bench.Plan", estimates: list, max_usd: float | None) -> None:
    subset = run.settings["subset"]
    chosen = (
        f", stratified subset of {len(run.questions)} (seed {subset['seed']}): "
        + ", ".join(q["id"] for q in run.questions)
        if subset
        else ""
    )
    print(
        f"split {run.split}: {run.path.name}, sha256 "
        f"{run.settings['questions_sha256'][:12]}, {len(run.questions)} questions"
        f"{chosen}"
    )
    print(f"results: {run.out}/<strategy>-{run.backend}.jsonl")
    print(
        f"\n{'strategy':22} {'todo':>4} {'done':>4}  {'answer $/q mean (max)':>21}  "
        f"{'judge $/q mean (max)':>20}  {'total mean':>10} {'total max':>9}"
    )
    for e in estimates:
        print(
            f"{e.strategy:22} {e.questions:4} {run.done[e.strategy]:4}  "
            f"{e.answer[0]:12.4f} ({e.answer[1]:.4f})  "
            f"{e.judge[0]:11.4f} ({e.judge[1]:.4f})  "
            f"{e.mean_usd:10.2f} {e.max_usd:9.2f}"
        )
    mean, upper = sum(e.mean_usd for e in estimates), sum(e.max_usd for e in estimates)
    print(f"{'total':22} {'':4} {'':4}  {'':21}  {'':20}  {mean:10.2f} {upper:9.2f}")
    print(
        "(answer $/q: measured on the smoke run, D27, and the dev calibration, D30; "
        + (
            f"Gemini, thinking {run.thinking})"
            if run.backend == "gemini"
            else "local: free)"
        )
    )
    if max_usd is not None:
        verdict = "within" if upper <= max_usd else "ABOVE"
        print(f"--max-usd {max_usd}: the upper estimate ${upper:.2f} is {verdict} it")


def _print_bench_summary(run: "bench.Plan", spent: float) -> None:
    ids = {q["id"] for q in run.questions}
    print(f"\nthis run spent ${spent:.4f}\n")
    print(f"{'strategy':22} {'rows':>4} {'correct':>8} {'answers $':>9} {'judge $':>8}")
    for s in run.strategies:
        rows = [
            r
            for r in bench.load_rows(bench.results_path(run.out, s, run.backend))
            if r["id"] in ids
        ]
        judge = sum((r.get("judge") or {}).get("cost_usd", 0.0) for r in rows)
        print(
            f"{s:22} {len(rows):4} {sum(r['correct'] for r in rows):4}/{len(rows):<3} "
            f"{sum(r['cost_usd'] for r in rows):9.4f} {judge:8.4f}"
        )
    print(f"\nnext: uv run kg report {run.out}")


def cmd_judge_check(
    max_usd: float | None = None,
    dry_run: bool = False,
    out: Path | None = None,
    model: str | None = None,
) -> int:
    from datetime import date

    from kg import judge as judging

    judge = judging.Judge(model=model or judging.MODEL)
    scale = judging.price_scale(judge.model)
    labels = judging.load_labels()
    questions = {
        q["id"]: q for q in evaluation.load_questions(evaluation.SPLITS["dev"])
    }
    free = [
        lb
        for lb in labels
        if lb["kind"] == "correctness"
        and judging.plain_decline(lb["answer"])
        and evaluation.scorer_for(questions[lb["question_id"]]) != "key-points"
    ]
    kinds = Counter(lb["kind"] for lb in labels if lb not in free)
    mean = scale * sum(n * judging.CHECK_COST[k][0] for k, n in kinds.items())
    upper = scale * sum(n * judging.CHECK_COST[k][1] for k, n in kinds.items())
    print(
        f"{len(labels)} labels ({judging.LABELS.name}): "
        + ", ".join(f"{k} {n}" for k, n in Counter(lb["kind"] for lb in labels).items())
        + f"; {len(free)} plain declines need no call"
    )
    print(f"judge {judge.version}: ~${mean:.2f} (at most ~${upper:.2f})")
    if dry_run:
        return 0
    if max_usd is None or upper > max_usd:
        raise bench.BenchError(
            f"judge-check needs --max-usd at or above the upper estimate ${upper:.2f}"
        )
    llm.gemini_api_key()
    results, spent = [], 0.0
    for lb in labels:
        if spent + scale * judging.CHECK_COST[lb["kind"]][1] > max_usd:
            print(
                f"stopped before {lb['id']}: ${spent:.4f} spent (--max-usd {max_usd})"
            )
            break
        r = judging.check_label(judge, lb, questions[lb["question_id"]])
        results.append(r)
        spent += r["cost_usd"]
        mark = "ok " if r["agree"] else "DIFF"
        print(
            f"{mark} {r['id']:34} expected {r['expected']!s:5} judge "
            f"{r['predicted']!s:5}"
            + (f" contains {r['contains']!s:5}" if "contains" in r else "")
            + f"  ${r['cost_usd']:.4f}"
            + (f"  ! {r['error']}" if r.get("error") else "")
        )
    summary = {
        kind: judging.agreement([r for r in results if r["kind"] == kind])
        for kind in ("correctness", "faithfulness")
    }
    summary["correctness_contains"] = judging.agreement(
        [r for r in results if r["kind"] == "correctness"], "contains"
    )
    print()
    for name, a in summary.items():
        if a["n"]:
            print(
                f"{name:22} agree {a['agree']}/{a['n']} ({a['share']}), kappa "
                f"{a['kappa']}; false pos {a['false_pos']}, false neg "
                f"{a['false_neg']}, no verdict {a['no_verdict']}"
            )
    print(f"spent ${spent:.4f}")
    out = out or evaluation.RESULTS_DIR / f"judge-check-{date.today().isoformat()}.json"
    doc = {
        "judge": judge.version,
        "labels": judging.LABELS.name,
        "summary": summary,
        "cost_usd": round(spent, 4),
        "results": results,
    }
    out.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
    print(f"wrote {out}")
    return 0


def cmd_report(
    out: Path | None = None, numbers: bool = False, slides: Path | None = None
) -> int:
    from kg import report

    out = out or report.latest_dir()
    if numbers or slides:
        from kg import results

        if numbers:
            print("\n".join(results.numbers(out)))
        for path in results.slides(out, slides) if slides else []:
            print(f"wrote {path}")
        return 0
    path = report.write_report(out)
    print(f"wrote {path}")
    for name in report.FIGURES:
        print(f"wrote {out / name}")
    return 0


def _estimate_search(questions: list[dict], strat) -> int:
    total = llm.Usage()
    calls = 0
    for q in questions:
        est = strat.estimate(q["question"])
        usage = llm.Usage(
            prompt_tokens=est["prompt_tokens"], output_tokens=est["output_tokens"]
        )
        total = total + usage
        calls += est["calls"]
        print(
            f"{q['id']:6} {est['calls']:3} LLM calls  prompt ~{usage.prompt_tokens:6}  "
            f"output+thinking <= ~{usage.output_tokens:5}  {est['detail']}"
        )
    print(
        f"\n{len(questions)} questions, {calls} LLM calls: ~{total.prompt_tokens} "
        f"prompt tokens, at most ~{total.output_tokens} output + thinking tokens: "
        f"~${total.cost_usd('gemini'):.3f} on Gemini"
    )
    return 0


def _fmt_recall(value) -> str:
    return "  - " if value is None else f"{value:.2f}"


def _graph_for(strategy: str):
    """Neo4j for the strategies that read it; graphrag-* read their own index."""
    if retrieval.needs_graph(strategy):
        return ReadOnlyGraph.connect()
    return contextlib.nullcontext(None)


def _estimate(questions: list[dict], strat, backend: str) -> int:
    from kg.retrieval import prompt

    if hasattr(strat, "estimate"):  # graphrag-global / -drift: graphrag's own calls
        return _estimate_search(questions, strat)
    system = retrieval.estimate_tokens(prompt.SYSTEM_PROMPT)
    reserve = getattr(strat, "reserve_tokens", 0)  # e.g. Text2Cypher rows, not run
    total_in, calls = 0, 0
    for q in questions:
        run = retrieval.retrieve(q["question"], strat)
        context = min(run.context_tokens + reserve, retrieval.CONTEXT_BUDGET)
        tokens = context + system + retrieval.estimate_tokens(q["question"])
        extra = run.usage.prompt_tokens  # LLM calls while retrieving (Text2Cypher)
        total_in += tokens + extra
        calls += 1 + bool(extra)
        print(
            f"{q['id']:6} {len(run.items):2} items  context ~{context:5}  "
            f"prompt ~{tokens:5}"
            + (f"  + text2cypher prompt ~{extra}" if extra else "")
        )
    total_out = ESTIMATE_OUTPUT_TOKENS * calls
    usage = llm.Usage(prompt_tokens=total_in, output_tokens=total_out)
    print(
        f"\n{len(questions)} questions, {calls} LLM calls: ~{total_in} prompt tokens, "
        f"at most ~{total_out} answer + thinking tokens"
        + (
            f": ~${usage.cost_usd('gemini'):.3f} on Gemini"
            if backend == "gemini"
            else ""
        )
    )
    return 0


def _print_table(rows: list[dict], summary: dict, backend: str) -> None:
    print(
        f"\n{'id':6} {'type':13} {'correct':7} {'k':>3} {'recall@k':>8} {'prompt':>6} "
        f"{'output':>6} {'think':>5} {'latency':>8}"
    )
    for r in rows:
        t = r["tokens"]
        print(
            f"{r['id']:6} {r['type']:13} {'yes' if r['correct'] else 'no':7} {r['k']:3} "
            f"{_fmt_recall(r['recall_at_k']):>8} {t['prompt']:6} {t['output']:6} "
            f"{t['thinking']:5} {r['latency_s']['total_s']:7.1f}s"
        )
    cost = f", ${summary['cost_usd']:.4f}" if backend == "gemini" else ""
    print(
        f"\ncorrect {summary['correct']}/{summary['questions']} "
        f"{summary['correct_by_type']}, mean k {summary['mean_k']}, "
        f"mean recall@k {summary['mean_recall_at_k']}, "
        f"{summary['tokens']} tokens{cost}, mean latency {summary['mean_latency_s']} s"
    )


def _judge_models() -> list[str]:
    from kg import judge as judging

    return list(judging.MODELS)


def _ablation_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--no-text2cypher",
        action="store_true",
        help="hybrid: no generated Cypher (linking + expansion only)",
    )
    parser.add_argument(
        "--no-expansion",
        action="store_true",
        help="hybrid: 0 hops, only the linked entities' own facts",
    )


def cmd_graphrag_index(
    out: Path | None = None, ids: list[str] | None = None, phase: str = "all"
) -> int:
    msgraphrag.require()
    out = out or msgraphrag.OUTPUT_DIR
    what = f"{len(ids)} cards" if ids else "all cards"
    print(f"MS GraphRAG index of {what}, phase {phase} -> {out}")
    record = msgraphrag.run_index(out, ids, phase)
    _print_run(record)
    print()
    _print_stats(msgraphrag.stats(out))
    if record["workflow_errors"] or record["logged_errors"]:
        print(
            "\n! errors (see above): the index is incomplete; run the same command "
            "again (cached calls are not paid twice)"
        )
        return 1
    return 0


def cmd_graphrag_stats(out: Path | None = None) -> int:
    msgraphrag.require()
    out = out or msgraphrag.OUTPUT_DIR
    runs = msgraphrag.load_runs(out)
    for run in runs:
        print(f"\n== run: phase {run['phase']}, cards {run['cards']}")
        _print_run(run)
    if len(runs) > 1:
        print("\n== all runs")
        _print_run(
            {
                **msgraphrag.runs_total(runs),
                "seconds": sum(r["seconds"] for r in runs),
                "graphrag": runs[-1]["graphrag"],
                "workflow_errors": [],
                "logged_errors": [],
            }
        )
    print()
    _print_stats(msgraphrag.stats(out))
    return 0


def cmd_graphrag_quality(out: Path | None = None) -> int:
    from kg import msgraphrag_quality

    msgraphrag.require()
    out = out or msgraphrag.OUTPUT_DIR
    with ReadOnlyGraph.connect() as graph:
        q = msgraphrag_quality.analyse(graph, out)
    path = out / "quality.json"
    path.write_text(json.dumps(q, indent=2, ensure_ascii=False, default=str) + "\n")
    found = sum(r["found"] for r in q["per_card"])
    mentions = sum(r["entity_ids"] for r in q["per_card"])
    print(
        f"entity recall per card: micro {q['recall_micro']} ({found}/{mentions}), "
        f"macro {q['recall_macro']}; every entity found in "
        f"{q['cards_full_recall']}/{q['cards']} cards"
    )
    for kind, r in q["recall_by_card_type"].items():
        print(
            f"  {kind:11} {r['cards']:3} cards  {r['found']:4}/{r['entity_ids']:<4} {r['recall']}"
        )
    print(
        "  by label: "
        + ", ".join(
            f"{label} {r['found']}/{r['mentions']}"
            for label, r in q["recall_by_label"].items()
        )
    )
    print(
        f"\nextracted entities {q['entities']}: aligned with a graph node "
        f"{q['aligned_entities']}, no counterpart {q['unmatched_entities']} "
        f"{q['unmatched_by_type']}"
    )
    for kind, titles in q["unmatched_examples"].items():
        print(f"  {kind:15} {', '.join(titles)}")
    print(f"titles with a word in none of their source cards: {q['ungrounded_titles']}")
    for u in q["ungrounded_examples"][: SHOW_ROWS * 2]:
        print(
            f"  {u['title']} [{u['type']}] missing {u['missing']} ({', '.join(u['cards'][:2])})"
        )
    print(
        f"\nsplits: {q['split_ids']} ontology entities ({q['split_ids_in_cards']} of the "
        f"{q['ontology_ids_in_cards']} in the cards) are 2+ graphrag entities, "
        f"sizes {q['split_sizes']}"
    )
    for eid, titles in q["split_examples"].items():
        print(f"  {eid:24} {' | '.join(titles)}")
    support = q["relationships_by_graph_support"]
    print(
        f"\nrelationships {q['relationships']}: both ends aligned "
        f"{q['relationships_aligned']} -> {support}; "
        f"outside the ontology {q['relationships_outside_ontology']}"
    )
    print(
        f"  graph relationship types behind direct ones: {q['graph_relationship_types']}"
    )
    print(f"  graphrag type pairs: {q['relationship_type_pairs']}")
    for ex in q["no_path_examples"][:SHOW_FINDINGS]:
        print(
            f"  no path: {ex['source']} -> {ex['target']} ({', '.join(ex['aligned'])}): "
            f"{ex['description'][:140]} [{', '.join(ex['cards'])}]"
        )
    print(f"\nwrote {path}")
    return 0


def _print_run(record: dict) -> None:
    print(
        f"\n{'step':24} {'calls':>6} {'prompt':>9} {'output':>8} {'thinking':>8} {'$':>8}"
    )
    for step, u in [*record["steps"].items(), ("total", record["total"])]:
        print(
            f"{step:24} {u['calls']:6} {u['prompt_tokens']:9} {u['output_tokens']:8} "
            f"{u['thinking_tokens']:8} {u['cost_usd']:8.4f}"
        )
    print(
        f"(calls = requests made in this run; cached responses are free. "
        f"{record['seconds']} s, graphrag {record['graphrag']})"
    )
    for error in record["workflow_errors"] + record["logged_errors"]:
        print(f"  ! {error}")


def _print_stats(s: dict) -> None:
    print(
        f"documents {s['documents']}, text units {s['text_units']} "
        f"(per document: {s['text_units_per_document']}), "
        f"entities {s['entities']}, relationships {s['relationships']}"
    )
    print(f"entities by type: {s['entities_by_type']}")
    print(
        f"communities per level: {s['communities_per_level']}; "
        f"reports per level: {s['reports_per_level']}"
    )
    if s["text_units_without_entities"]:
        print(
            "! text units without entities: "
            + ", ".join(s["text_units_without_entities"])
        )
    print(f"index size: {s['size_mb']} MB")


READ_COMMANDS = {"validate": cmd_validate, "findings": cmd_findings}


def _owl():
    """kg.owl; rdflib and owlrl are the `owl` extra."""
    try:
        from kg import owl
    except ImportError as e:
        raise LoadError(
            "rdflib/owlrl are not installed: run `uv sync --extra owl` in kg/"
        ) from e
    return owl


def cmd_owl_export(out: Path | None = None) -> int:
    owl = _owl()
    out = out or owl.ABOX_FILE
    with ReadOnlyGraph.connect() as graph:
        try:
            abox = owl.export(graph)
        except owl.OwlError as e:
            print(f"kg: error: {e}", file=sys.stderr)
            return 1
    text = owl.dumps(abox, owl.abox_header(abox))
    unchanged = out.is_file() and out.read_text() == text
    out.write_text(text)
    print(owl.abox_header(abox).splitlines()[-1])
    print(f"wrote {out} ({'unchanged' if unchanged else 'changed'})")
    return 0


def cmd_owl_reason(
    abox: Path | None = None, report: Path | None = None, cross_check: bool = False
) -> int:
    owl = _owl()
    findings = None
    if cross_check:

        def findings() -> list[dict]:
            query = named_queries(FINDINGS_FILE)["detected_technique_without_runbook"]
            with ReadOnlyGraph.connect() as graph:
                return graph.query(query)

    start = time.perf_counter()
    result = owl.run(owl.TBOX_FILE, abox or owl.ABOX_FILE, findings)
    report = report or owl.REPORT_FILE
    report.write_text(owl.render(result))
    closure = result.closure
    print(
        f"closure: {len(closure.graph)} triples, {len(closure.inferred())} inferred, "
        f"{closure.seconds:.1f} s (total {time.perf_counter() - start:.1f} s)"
    )
    print(f"OWL RL inconsistencies: {len(closure.errors)}")
    for name, rows in result.checks.items():
        print(f"{'OK  ' if not rows else 'FAIL'} {name}: {len(rows)} violations")
    for example in result.examples:
        print(f"example {example.title}: {example.status}")
    print(f"gap query: {len(result.gap)} techniques", end="")
    if result.cross_check is not None:
        same = [(r["technique"], r["alerts"]) for r in result.cross_check] == result.gap
        print(f"; Cypher finding: {len(result.cross_check)}, same rows: {same}")
    else:
        print(" (no cross-check)")
    print(f"wrote {report}")
    for problem in result.problems:
        print(f"kg: problem: {problem}", file=sys.stderr)
    return 0 if result.ok else 1


def cmd_analysis_eda(doc: Path | None = None, figures: Path | None = None) -> int:
    from kg.analysis import eda

    stats, written = eda.run(doc or eda.DOC, figures or eda.FIGURES)
    s = eda.summary(stats)
    print(
        f"{s['nodes']} nodes, {s['rels']} relationships; {s['alerts']} alerts on "
        f"{s['hosts_with_alerts']} hosts, {s['days']} days, {s['rules']} rules, "
        f"{s['techniques']} techniques; SCA {s['sca_pct']}"
    )
    for path in written:
        print(f"wrote {path}")
    return 0


def cmd_analysis_graph_ml(offline: bool = False) -> int:
    try:
        from kg.analysis import graph_ml
    except ImportError as e:
        raise LoadError(
            "networkx is not installed: run `uv sync --extra analysis` in kg/"
        ) from e
    if offline:
        doc, written = graph_ml.run()
    else:
        with ReadOnlyGraph.connect() as graph:
            doc, written = graph_ml.run(graph)
    res = doc["results"]
    for name, m in res["loo"]["metrics"].items():
        print(
            f"leave-one-out {name:<7} Hits@1 {m['hits1']:g}/{res['loo']['n']}  "
            f"Hits@3 {m['hits3']:g}/{res['loo']['n']}  MRR {m['mrr']:.3f}"
        )
    for e in res["predicted"]:
        print(
            f"candidate {e['runbook']} COVERS {e['technique']}: "
            f"AA {e['scores']['aa']:.2f} via {e['rules']}, {e['alerts']} alerts"
        )
    for g in res["gap"]:
        print(f"gap {g['technique']}: {g['status']}, {g['alerts']} alerts")
    for path in written:
        print(f"wrote {path}")
    return 0


def cmd_analysis_compare(doc: Path | None = None) -> int:
    from kg.analysis import compare

    runs, written = compare.run(doc=doc or compare.DOC)
    for run in runs:
        rows = {r["id"]: r for r in run.rows}
        verdicts = "  ".join(
            f"{qid} {compare.verdict(rows.get(qid))}" for qid in compare.NOTES
        )
        print(f"{run.label:<22} {verdicts}")
    print(f"wrote {written}")
    return 0


def main(argv: list[str] | None = None) -> int:
    # Neo4j notifications ("label does not exist" on an empty graph) are noise here
    logging.getLogger("neo4j.notifications").setLevel(logging.ERROR)
    parser = argparse.ArgumentParser(prog="kg", description=__doc__.split("\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    load = sub.add_parser("load", help="load a source into Neo4j (idempotent)")
    load.add_argument("what", choices=[*LOADERS, "runtime", "cards", "all"])
    load.add_argument(
        "--from-snapshot",
        type=Path,
        metavar="FILE",
        help="rules or runtime: rebuild the layer from a `kg snapshot` file",
    )
    load.add_argument(
        "--offline",
        action="store_true",
        help="rules, runtime or all: no lab, load the committed snapshots "
        f"({rules.OFFLINE_SNAPSHOT.name}, {runtime.BENCHMARK_SNAPSHOT.name})",
    )
    snap = sub.add_parser(
        "snapshot", help="export the rule and/or runtime layer to JSON (read-only)"
    )
    snap.add_argument(
        "what", nargs="?", default="all", choices=["all", "rules", "runtime"]
    )
    snap.add_argument(
        "--out",
        type=Path,
        help="rules or runtime only; default kg/data/snapshots/rules-<version>.json "
        "or runtime-<date>.json",
    )
    stats = sub.add_parser("stats", help="node and relationship counts (read-only)")
    stats.add_argument(
        "--fingerprint",
        action="store_true",
        help="also a SHA-256 per label and relationship over ids and properties",
    )
    sub.add_parser("validate", help="run the integrity rules (read-only)")
    sub.add_parser("findings", help="security findings, e.g. coverage gaps (read-only)")
    corpus_cmd = sub.add_parser(
        "corpus", help="text corpus (cards) from the graph -> cards.jsonl (read-only)"
    )
    corpus_cmd.add_argument(
        "--check",
        action="store_true",
        help="exit 1 if cards.jsonl differs from the graph's corpus; write nothing",
    )
    ask = sub.add_parser(
        "ask", help="answer a question from the graph (read-only; calls an LLM)"
    )
    ask.add_argument("question")
    ask.add_argument("--strategy", default="vector", choices=retrieval.strategy_names())
    ask.add_argument("--backend", default="gemini", choices=llm.BACKENDS)
    ask.add_argument(
        "--thinking",
        default=llm.DEFAULT_THINKING,
        choices=llm.THINKING_LEVELS,
        help="Gemini thinking level",
    )
    ask.add_argument(
        "--top-k",
        type=int,
        help="vector: rank only the top K cards (default: all; the budget decides k)",
    )
    _ablation_flags(ask)
    gold = sub.add_parser(
        "gold", help="gold answers of a question set from gold_cypher"
    )
    gold.add_argument(
        "file", type=Path, nargs="?", help="default: both splits (dev and test)"
    )
    gold.add_argument(
        "--check",
        action="store_true",
        help="write nothing; exit 1 on a schema problem, stale gold, a gold entity "
        "described by no card, dev/test overlap, or a test file that changed after "
        "`kg eval freeze`",
    )
    ev = sub.add_parser(
        "eval",
        help="answer and score a question set (LLM calls); `kg eval freeze` freezes "
        "the test split",
    )
    ev.add_argument(
        "file",
        type=Path,
        help="a question file, or `freeze`: write eval/questions/test.manifest.json "
        "(SHA-256 of test.jsonl)",
    )
    ev.add_argument("--strategy", default="vector", choices=retrieval.strategy_names())
    ev.add_argument("--backend", default="gemini", choices=llm.BACKENDS)
    ev.add_argument(
        "--thinking", default=llm.DEFAULT_THINKING, choices=llm.THINKING_LEVELS
    )
    ev.add_argument("--ids", help="comma-separated question ids (default: all)")
    ev.add_argument(
        "--out", type=Path, help="default eval/results/<set>-<strategy>-<backend>.json"
    )
    ev.add_argument(
        "--dry-run",
        action="store_true",
        help="retrieve only, no LLM call: context sizes and a cost estimate",
    )
    _ablation_flags(ev)
    be = sub.add_parser(
        "bench",
        help="benchmark: every strategy on one split, resumable, with a budget guard",
    )
    be.add_argument("--split", required=True, choices=list(evaluation.SPLITS))
    be.add_argument(
        "--strategies",
        required=True,
        help=f"comma-separated, or `all`: {', '.join(bench.STRATEGIES)}",
    )
    be.add_argument(
        "--subset",
        type=int,
        metavar="N",
        help="a stratified sample of N questions by type (e.g. for graphrag-drift)",
    )
    be.add_argument("--seed", type=int, default=0, help="seed of --subset (default 0)")
    be.add_argument("--backend", default="gemini", choices=llm.BACKENDS)
    be.add_argument(
        "--max-usd",
        type=float,
        help="needed with Gemini calls: refuse to start above it, stop before passing it",
    )
    be.add_argument(
        "--dry-run",
        action="store_true",
        help="no LLM call, no Neo4j: what would run and its estimated cost",
    )
    be.add_argument(
        "--out",
        type=Path,
        help="results directory (default eval/results/bench-<date>[-dev]); the same "
        "directory resumes a run",
    )
    be.add_argument(
        "--no-judge",
        action="store_true",
        help="no LLM judge: automatic `contains` correctness, no faithfulness",
    )
    rep = sub.add_parser(
        "report",
        help="REPORT.md and figures from a bench directory (no LLM, deterministic)",
    )
    rep.add_argument(
        "dir", type=Path, nargs="?", help="default: the bench-* directory written last"
    )
    rep.add_argument(
        "--numbers",
        action="store_true",
        help="print the numbers of docs/results.md (rows, REVIEW.md, judge check, "
        "GraphRAG quality); writes nothing",
    )
    rep.add_argument(
        "--slides",
        type=Path,
        metavar="OUT",
        help="write the slide figures (1920x1080 PNG) and render OUT/*.mmd with "
        "Docker; REPORT.md is not written",
    )
    jc = sub.add_parser(
        "judge-check",
        help="the judge on hand-labelled answers (eval/judge/labels.jsonl; LLM calls)",
    )
    jc.add_argument("--max-usd", type=float, help="needed unless --dry-run")
    jc.add_argument("--dry-run", action="store_true", help="labels and cost estimate")
    jc.add_argument(
        "--out", type=Path, help="default eval/results/judge-check-<date>.json"
    )
    jc.add_argument(
        "--judge-model",
        choices=_judge_models(),
        help="the judge's model (default: the benchmark's, kg.judge.MODEL)",
    )
    gr = sub.add_parser(
        "graphrag", help="Microsoft GraphRAG index over the cards (kg/msgraphrag/)"
    )
    gr_sub = gr.add_subparsers(dest="graphrag_command", required=True)
    gr_index = gr_sub.add_parser(
        "index", help="index the corpus with graphrag (LLM calls; cached)"
    )
    gr_index.add_argument(
        "--ids", help="comma-separated card ids only (calibration; needs --out)"
    )
    gr_index.add_argument(
        "--phase",
        default="all",
        choices=["all", *msgraphrag.PHASES],
        help="graph = extraction, summaries, communities; reports = community "
        "reports and embeddings (on the graph phase's tables)",
    )
    gr_stats = gr_sub.add_parser("stats", help="index counts and the run's usage")
    gr_quality = gr_sub.add_parser(
        "quality",
        help="extraction quality against the ontology (no LLM; reads Neo4j)",
    )
    for p in (gr_index, gr_stats, gr_quality):
        p.add_argument(
            "--out",
            type=Path,
            help=f"index directory (default {msgraphrag.OUTPUT_DIR.relative_to(msgraphrag.MSGRAPHRAG_DIR.parent)})",
        )
    owl_cmd = sub.add_parser(
        "owl", help="OWL 2 layer: A-box export and OWL 2 RL reasoning (no LLM)"
    )
    owl_sub = owl_cmd.add_subparsers(dest="owl_command", required=True)
    owl_export = owl_sub.add_parser(
        "export", help="lab subgraph -> OWL A-box in Turtle (read-only)"
    )
    owl_export.add_argument("--out", type=Path, help="default kg/ontology/abox-lab.ttl")
    owl_reason = owl_sub.add_parser(
        "reason",
        help="OWL 2 RL closure of T-box + A-box, checks and the inference report",
    )
    owl_reason.add_argument(
        "--abox", type=Path, help="default kg/ontology/abox-lab.ttl"
    )
    owl_reason.add_argument(
        "--report", type=Path, help="default kg/ontology/inference-report.md"
    )
    owl_reason.add_argument(
        "--cross-check",
        action="store_true",
        help="compare the gap query with the Cypher finding "
        "detected_technique_without_runbook (reads the graph)",
    )
    an = sub.add_parser(
        "analysis", help="dataset/EDA, graph ML, RAG vs GraphRAG pages (no LLM)"
    )
    an_sub = an.add_subparsers(dest="analysis_command", required=True)
    an_eda = an_sub.add_parser(
        "eda", help="docs/dataset.md and the EDA figures from the committed sources"
    )
    an_eda.add_argument("--doc", type=Path, help="default docs/dataset.md")
    an_eda.add_argument("--figures", type=Path, help="default docs/figures")
    an_ml = an_sub.add_parser(
        "graph-ml", help="missing runbook coverage as link prediction (read-only)"
    )
    an_ml.add_argument(
        "--offline",
        action="store_true",
        help="rebuild from docs/data/graph-ml.json, without Neo4j",
    )
    an_cmp = an_sub.add_parser(
        "compare",
        help="RAG vs GraphRAG on five questions from the committed bench rows",
    )
    an_cmp.add_argument("--doc", type=Path, help="default docs/rag-vs-graphrag.md")
    args = parser.parse_args(argv)
    if args.command == "graphrag" and getattr(args, "ids", None) and not args.out:
        parser.error("graphrag index --ids needs --out (keep samples out of the index)")
    if args.command == "load":
        if args.from_snapshot and args.what not in ("rules", "runtime"):
            parser.error("--from-snapshot only applies to `load rules|runtime`")
        if args.offline and args.what not in ("rules", "runtime", "all"):
            parser.error("--offline only applies to `load rules|runtime|all`")
        if args.offline and args.from_snapshot:
            parser.error("--offline and --from-snapshot exclude each other")
    if args.command == "snapshot" and args.out and args.what == "all":
        parser.error("--out needs `snapshot rules` or `snapshot runtime`")
    if args.command in ("ask", "eval"):
        if (args.no_text2cypher or args.no_expansion) and args.strategy != "hybrid":
            parser.error("--no-text2cypher / --no-expansion need --strategy hybrid")
        if getattr(args, "top_k", None) is not None and args.strategy != "vector":
            parser.error("--top-k needs --strategy vector")
    try:
        if args.command == "load":
            return cmd_load(args.what, args.from_snapshot, args.offline)
        if args.command == "snapshot":
            return cmd_snapshot(args.what, args.out)
        if args.command == "stats":
            return cmd_stats(args.fingerprint)
        if args.command == "corpus":
            return cmd_corpus(args.check)
        if args.command == "gold":
            return cmd_gold(args.file, args.check)
        if args.command == "eval" and args.file == Path("freeze"):
            return cmd_freeze()
        if args.command == "eval":
            ids = [i.strip() for i in args.ids.split(",")] if args.ids else None
            return cmd_eval(
                args.file,
                args.strategy,
                args.backend,
                args.thinking,
                ids,
                args.out,
                args.dry_run,
                not args.no_text2cypher,
                not args.no_expansion,
            )
        if args.command == "bench":
            return cmd_bench(
                args.split,
                args.strategies,
                args.subset,
                args.seed,
                args.backend,
                args.max_usd,
                args.dry_run,
                args.out,
                not args.no_judge,
            )
        if args.command == "report":
            return cmd_report(args.dir, args.numbers, args.slides)
        if args.command == "judge-check":
            return cmd_judge_check(
                args.max_usd, args.dry_run, args.out, args.judge_model
            )
        if args.command == "ask":
            return cmd_ask(
                args.question,
                args.strategy,
                args.backend,
                args.thinking,
                args.top_k,
                not args.no_text2cypher,
                not args.no_expansion,
            )
        if args.command == "graphrag":
            if args.graphrag_command == "index":
                ids = [i.strip() for i in args.ids.split(",")] if args.ids else None
                return cmd_graphrag_index(args.out, ids, args.phase)
            if args.graphrag_command == "quality":
                return cmd_graphrag_quality(args.out)
            return cmd_graphrag_stats(args.out)
        if args.command == "owl":
            if args.owl_command == "export":
                return cmd_owl_export(args.out)
            return cmd_owl_reason(args.abox, args.report, args.cross_check)
        if args.command == "analysis":
            if args.analysis_command == "graph-ml":
                return cmd_analysis_graph_ml(args.offline)
            if args.analysis_command == "compare":
                return cmd_analysis_compare(args.doc)
            return cmd_analysis_eda(args.doc, args.figures)
        return READ_COMMANDS[args.command]()
    except (
        msgraphrag.GraphragError,
        LoadError,
        EmbeddingError,
        llm.AnswerError,
        evaluation.QuestionError,
        bench.BenchError,
        WazuhError,
        LabOnlyError,
        OSError,
        json.JSONDecodeError,
        neo4j.exceptions.Neo4jError,
    ) as e:
        print(f"kg: error: {e}", file=sys.stderr)
        return 1
    except neo4j.exceptions.ServiceUnavailable as e:
        print(f"kg: error: Neo4j is not reachable (kg/kg.sh up): {e}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
