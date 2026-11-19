# Benchmark report: bench-2026-11-19-dev

Written by `uv run kg report` from the JSONL files in this directory (no LLM; the same files give the same report). Correctness, recall@k, precision@k, faithfulness and the judge: [eval/README.md](../../README.md); statistics: [D31](../../../docs/decisions.md).

- split **dev**, question file sha256 `bc63b655acc8`
- judge: gemini-4-hydrogen/low/38b640fe15c9
- answer model: gemini-4-hydrogen (gemini, thinking low)
- code: 27ec7a8103f5; rows written 2026-11-19T07:57:22+00:00 – 2026-11-19T08:02:31+00:00
- files: `vector-gemini.jsonl` (12), `hybrid-gemini.jsonl` (12)

## Overall

Means over each strategy's questions, 95 % bootstrap confidence intervals in brackets. Accuracy: share of correct answers. recall@k: share of the gold entities in the k context items; precision@k: share of the items holding a gold entity (both over questions with gold entities). Faithfulness: share of the answer's claims the judge found in the context (answers with claims). Citations ok: no cited id outside the context.

| strategy | n | accuracy | recall@k | precision@k | faithfulness | citations ok | mean k |
|---|---:|---:|---:|---:|---:|---:|---:|
| vector | 12 | **50 %** [25–75] (6/12) | 0.83 [0.71–0.94] | 0.35 | 1.00 [1.00–1.00] (n 9) | 100 % | 19.3 |
| hybrid | 12 | **83 %** [58–100] (10/12) | 0.82 [0.66–0.96] | 0.54 | 1.00 [1.00–1.00] (n 10) | 100 % | 19.8 |

## Accuracy by question type

| type | vector | hybrid |
|---|---:|---:|
| single-hop | 1/2 | 2/2 |
| multi-hop | 0/2 | 2/2 |
| aggregation | 1/2 | 2/2 |
| coverage-gap | 1/2 | 2/2 |
| unanswerable | 2/2 | 2/2 |
| sensemaking | 1/2 | 0/2 |
| all | 6/12 | 10/12 |

![accuracy by type](accuracy_by_type.png)

## recall@k by question type

| type | vector | hybrid |
|---|---:|---:|
| single-hop | 0.75 | 1.00 |
| multi-hop | 0.75 | 0.92 |
| aggregation | 1.00 | 1.00 |
| coverage-gap | 0.82 | 0.79 |
| sensemaking | 0.84 | 0.42 |

## Paired comparison: hybrid vs each strategy

Exact McNemar test on correctness over the questions both answered: *hybrid only* and *other only* are the discordant pairs; p is two-sided; Holm's correction over the 1 comparison. A small n (a subset) cannot show small differences.

| strategy | shared n | hybrid acc. | other acc. | both right | hybrid only | other only | both wrong | p | p (Holm) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| vector | 12 | 83 % | 50 % | 5 | 5 | 1 | 1 | 0.2188 | 0.2188 |

## Cost, latency and accuracy

Answer cost is the strategy's own LLM calls (Gemini list price, thinking billed as output); the judge's cost is apart. Sorted by cost per question.

| strategy | accuracy | $ / question | LLM calls / q | tokens / q | latency mean | latency median | answers $ | judge $ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| vector | 50 % | 0.0145 | 1.0 | 6 611 | 6.2 s | 5.5 s | 0.1743 | 0.1996 |
| hybrid | 83 % | 0.0172 | 2.0 | 8 242 | 8.3 s | 7.5 s | 0.2064 | 0.1767 |

Spent: answers $0.3807, judge $0.3763, together $0.7569.

![cost vs accuracy](cost_vs_accuracy.png)

## Scorers

Which scorer decided correctness (eval/README.md): `set` and `numeric` compare the values the judge extracted with the gold, `decline` needs a declined answer, `key-points` counts the key points the judge found covered, `contains` is the automatic check (no judge, or the judge failed).

| strategy | decline | key-points | numeric | set | judge errors |
|---|---:|---:|---:|---:|---:|
| vector | 2 | 2 | 1 | 7 | 0 |
| hybrid | 2 | 2 | 1 | 7 | 0 |

## Per question

✓ correct, ✗ wrong, – not run (subset).

| id | type | vector | hybrid |  |
|---|---|---|---|---|
| sh-1 | single-hop | ✓ | ✓ |  |
| sh-2 | single-hop | ✗ | ✓ |  |
| mh-1 | multi-hop | ✗ | ✓ |  |
| mh-2 | multi-hop | ✗ | ✓ |  |
| ag-1 | aggregation | ✓ | ✓ |  |
| ag-2 | aggregation | ✗ | ✓ |  |
| cg-1 | coverage-gap | ✓ | ✓ |  |
| cg-2 | coverage-gap | ✗ | ✓ |  |
| un-1 | unanswerable | ✓ | ✓ |  |
| un-2 | unanswerable | ✓ | ✓ |  |
| sm-1 | sensemaking | ✓ | ✗ |  |
| sm-2 | sensemaking | ✗ | ✗ | all wrong |
