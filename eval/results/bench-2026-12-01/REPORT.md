# Benchmark report: bench-2026-12-01

Written by `uv run kg report` from the JSONL files in this directory (no LLM; the same files give the same report). Correctness, recall@k, precision@k, faithfulness and the judge: [eval/README.md](../../README.md); statistics: [D31](../../../docs/decisions.md).

- split **test**, question file sha256 `ba18a4acdc76`
- judge: gemini-4-hydrogen/low/bf1de0f43703
- answer model: gemini-4-hydrogen (gemini, thinking low), wg-qwen9b (local, thinking None)
- code: b6363d2a9fb9; rows written 2026-12-01T05:31:21+00:00 – 2026-12-01T07:34:27+00:00
- files: `vector-gemini.jsonl` (35), `hybrid-gemini.jsonl` (35), `hybrid-local.jsonl` (35), `hybrid-no-text2cypher-gemini.jsonl` (35), `hybrid-no-expansion-gemini.jsonl` (35), `graphrag-local-gemini.jsonl` (35), `graphrag-global-gemini.jsonl` (35), `graphrag-drift-gemini.jsonl` (20, subset 20 seed 1)

## Overall

Means over each strategy's questions, 95 % bootstrap confidence intervals in brackets. Accuracy: share of correct answers. recall@k: share of the gold entities in the k context items; precision@k: share of the items holding a gold entity (both over questions with gold entities). Faithfulness: share of the answer's claims the judge found in the context (answers with claims). Citations ok: no cited id outside the context.

| strategy | n | accuracy | recall@k | precision@k | faithfulness | citations ok | mean k |
|---|---:|---:|---:|---:|---:|---:|---:|
| vector | 35 | **43 %** [26–60] (15/35) | 0.89 [0.83–0.94] | 0.47 | 0.96 [0.92–1.00] (n 28) | 100 % | 17.1 |
| hybrid | 35 | **80 %** [66–91] (28/35) | 0.79 [0.67–0.90] | 0.64 | 1.00 [1.00–1.00] (n 31) | 100 % | 18.3 |
| hybrid (local) | 35 | **51 %** [34–69] (18/35) | 0.68 [0.55–0.81] | 0.63 | 0.96 [0.93–0.98] (n 24) | 100 % | 18.7 |
| hybrid-no-text2cypher | 35 | **49 %** [31–66] (17/35) | 0.68 [0.54–0.81] | 0.63 | 0.97 [0.94–1.00] (n 23) | 100 % | 18.8 |
| hybrid-no-expansion | 35 | **83 %** [69–94] (29/35) | 0.66 [0.52–0.80] | 0.57 | 1.00 [1.00–1.00] (n 30) | 100 % | 4.2 |
| graphrag-local | 35 | **34 %** [20–49] (12/35) | 0.84 [0.75–0.92] | 0.45 | 0.99 [0.96–1.00] (n 21) | 100 % | 23.7 |
| graphrag-global | 35 | **23 %** [9–37] (8/35) | 1.00 [1.00–1.00] | 0.28 | 0.95 [0.90–0.99] (n 20) | 100 % | 111.0 |
| graphrag-drift | 20 | **40 %** [20–60] (8/20) | 0.97 [0.90–1.00] | 0.37 | 0.97 [0.93–1.00] (n 19) | 100 % | 50.0 |

## Accuracy by question type

| type | vector | hybrid | hybrid (local) | hybrid-no-text2cypher | hybrid-no-expansion | graphrag-local | graphrag-global | graphrag-drift |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| single-hop | 4/5 | 5/5 | 5/5 | 5/5 | 4/5 | 3/5 | 1/5 | 3/3 |
| multi-hop | 3/9 | 8/9 | 3/9 | 3/9 | 8/9 | 1/9 | 1/9 | 2/5 |
| aggregation | 2/9 | 8/9 | 3/9 | 2/9 | 9/9 | 3/9 | 1/9 | 2/5 |
| coverage-gap | 0/3 | 2/3 | 0/3 | 0/3 | 3/3 | 0/3 | 0/3 | 0/2 |
| unanswerable | 6/7 | 5/7 | 7/7 | 7/7 | 5/7 | 5/7 | 5/7 | 1/4 |
| sensemaking | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 | 0/1 |
| all | 15/35 | 28/35 | 18/35 | 17/35 | 29/35 | 12/35 | 8/35 | 8/20 |

![accuracy by type](accuracy_by_type.png)

## recall@k by question type

| type | vector | hybrid | hybrid (local) | hybrid-no-text2cypher | hybrid-no-expansion | graphrag-local | graphrag-global | graphrag-drift |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| single-hop | 1.00 | 1.00 | 1.00 | 1.00 | 1.00 | 0.90 | 1.00 | 1.00 |
| multi-hop | 0.93 | 0.85 | 0.75 | 0.73 | 0.67 | 0.83 | 1.00 | 1.00 |
| aggregation | 0.89 | 0.65 | 0.62 | 0.62 | 0.45 | 0.94 | 1.00 | 0.99 |
| coverage-gap | 0.77 | 1.00 | 0.38 | 0.38 | 1.00 | 0.56 | 1.00 | 0.75 |
| sensemaking | 0.67 | 0.34 | 0.34 | 0.34 | 0.24 | 0.76 | 1.00 | 1.00 |

## Paired comparison: hybrid vs each strategy

Exact McNemar test on correctness over the questions both answered: *hybrid only* and *other only* are the discordant pairs; p is two-sided; Holm's correction over the 6 comparisons. A small n (a subset) cannot show small differences.

| strategy | shared n | hybrid acc. | other acc. | both right | hybrid only | other only | both wrong | p | p (Holm) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| vector | 35 | 80 % | 43 % | 13 | 15 | 2 | 5 | 0.0023 | 0.0094 |
| hybrid-no-text2cypher | 35 | 80 % | 49 % | 15 | 13 | 2 | 5 | 0.0074 | 0.0222 |
| hybrid-no-expansion | 35 | 80 % | 83 % | 26 | 2 | 3 | 4 | 1.0000 | 1.0000 |
| graphrag-local | 35 | 80 % | 34 % | 10 | 18 | 2 | 5 | 0.0004 | 0.0020 |
| graphrag-global | 35 | 80 % | 23 % | 7 | 21 | 1 | 6 | 0.0000 | 0.0001 |
| graphrag-drift | 20 | 75 % | 40 % | 8 | 7 | 0 | 5 | 0.0156 | 0.0312 |

## Cost, latency and accuracy

Answer cost is the strategy's own LLM calls (Gemini list price, thinking billed as output); the judge's cost is apart. Sorted by cost per question.

| strategy | accuracy | $ / question | LLM calls / q | tokens / q | latency mean | latency median | answers $ | judge $ |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| hybrid (local) | 51 % | 0.0000 | 2.0 | 7 578 | 9.9 s | 7.9 s | 0.0000 | 0.4142 |
| hybrid-no-expansion | 83 % | 0.0114 | 2.0 | 3 845 | 15.5 s | 10.3 s | 0.3988 | 0.3460 |
| hybrid-no-text2cypher | 49 % | 0.0126 | 1.0 | 6 129 | 8.4 s | 6.1 s | 0.4395 | 0.4356 |
| graphrag-local | 34 % | 0.0126 | 1.0 | 5 362 | 8.6 s | 7.8 s | 0.4421 | 0.3908 |
| vector | 43 % | 0.0146 | 1.0 | 6 622 | 6.7 s | 4.5 s | 0.5105 | 0.6333 |
| hybrid | 80 % | 0.0186 | 2.0 | 8 519 | 15.7 s | 12.9 s | 0.6498 | 0.5883 |
| graphrag-global | 23 % | 0.0475 | 3.6 | 19 891 | 18.2 s | 15.6 s | 1.6637 | 0.7161 |
| graphrag-drift | 40 % | 0.2566 | 13.0 | 83 596 | 69.8 s | 67.8 s | 5.1329 | 1.2235 |

Spent: answers $9.2374, judge $4.7478, together $13.9852.

![cost vs accuracy](cost_vs_accuracy.png)

## Scorers

Which scorer decided correctness (eval/README.md): `set` and `numeric` compare the values the judge extracted with the gold, `decline` needs an answer that asserts no answer to what was asked (a decline or a corrected premise, explained or not), `key-points` counts the key points the judge found covered, `contains` is the automatic check (no judge, or the judge failed).

| strategy | decline | key-points | numeric | set | judge errors |
|---|---:|---:|---:|---:|---:|
| vector | 7 | 2 | 5 | 21 | 0 |
| hybrid | 7 | 2 | 5 | 21 | 0 |
| hybrid (local) | 7 | 2 | 5 | 21 | 0 |
| hybrid-no-text2cypher | 7 | 2 | 5 | 21 | 0 |
| hybrid-no-expansion | 7 | 2 | 5 | 21 | 0 |
| graphrag-local | 7 | 2 | 5 | 21 | 0 |
| graphrag-global | 7 | 2 | 5 | 21 | 0 |
| graphrag-drift | 4 | 1 | 3 | 12 | 1 |

## Per question

✓ correct, ✗ wrong, – not run (subset).

| id | type | vector | hybrid | hybrid (local) | hybrid-no-text2cypher | hybrid-no-expansion | graphrag-local | graphrag-global | graphrag-drift |  |
|---|---|---|---|---|---|---|---|---|---|---|
| sh-3 | single-hop | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ |  |
| sh-4 | single-hop | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ | ✓ |  |
| sh-5 | single-hop | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✗ | – |  |
| t-01 | single-hop | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ | – |  |
| t-06 | single-hop | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |  |
| mh-3 | multi-hop | ✗ | ✓ | ✗ | ✗ | ✓ | ✗ | ✗ | – |  |
| mh-4 | multi-hop | ✗ | ✓ | ✗ | ✗ | ✓ | ✗ | ✗ | ✗ |  |
| mh-5 | multi-hop | ✗ | ✓ | ✗ | ✗ | ✓ | ✗ | ✗ | – |  |
| t-02 | multi-hop | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ |  |
| t-03 | multi-hop | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✗ | – |  |
| t-04 | multi-hop | ✗ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ |  |
| t-08 | multi-hop | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ | all wrong |
| t-12 | multi-hop | ✓ | ✓ | ✗ | ✗ | ✓ | ✗ | ✗ | ✗ |  |
| t-22 | multi-hop | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | ✗ | – |  |
| ag-3 | aggregation | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ |  |
| ag-4 | aggregation | ✓ | ✓ | ✗ | ✗ | ✓ | ✓ | ✗ | – |  |
| ag-5 | aggregation | ✗ | ✗ | ✗ | ✗ | ✓ | ✗ | ✗ | – |  |
| t-09 | aggregation | ✗ | ✓ | ✗ | ✗ | ✓ | ✗ | ✗ | ✗ |  |
| t-10 | aggregation | ✗ | ✓ | ✗ | ✗ | ✓ | ✗ | ✗ | – |  |
| t-13 | aggregation | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | – |  |
| t-14 | aggregation | ✗ | ✓ | ✗ | ✗ | ✓ | ✗ | ✗ | ✗ |  |
| t-15 | aggregation | ✗ | ✓ | ✓ | ✗ | ✓ | ✗ | ✗ | ✗ |  |
| t-16 | aggregation | ✗ | ✓ | ✗ | ✗ | ✓ | ✗ | ✗ | ✓ |  |
| cg-3 | coverage-gap | ✗ | ✓ | ✗ | ✗ | ✓ | ✗ | ✗ | – |  |
| cg-4 | coverage-gap | ✗ | ✗ | ✗ | ✗ | ✓ | ✗ | ✗ | ✗ |  |
| t-21 | coverage-gap | ✗ | ✓ | ✗ | ✗ | ✓ | ✗ | ✗ | ✗ |  |
| un-3 | unanswerable | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | – |  |
| un-4 | unanswerable | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | – |  |
| t-20 | unanswerable | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ | ✓ | ✓ |  |
| t-23 | unanswerable | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ | – |  |
| t-24 | unanswerable | ✓ | ✗ | ✓ | ✓ | ✗ | ✓ | ✗ | ✗ |  |
| t-25 | unanswerable | ✓ | ✗ | ✓ | ✓ | ✓ | ✓ | ✓ | ✗ |  |
| t-26 | unanswerable | ✗ | ✓ | ✓ | ✓ | ✗ | ✗ | ✗ | ✗ |  |
| sm-3 | sensemaking | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ | all wrong |
| t-28 | sensemaking | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ | ✗ | – | all wrong |
