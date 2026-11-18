# Smoke run: vector RAG baseline

2026-11-18, `eval/questions/smoke.jsonl` (10 questions, 2 per type), strategy `vector`
(top 10 cards by cosine similarity, 5000-token budget), on the snapshot graph built by
`kg load all --offline`. Raw results: [smoke-vector-gemini.json](smoke-vector-gemini.json)
(all 10, `gemini-4-hydrogen`, thinking low) and
[smoke-vector-local.json](smoke-vector-local.json) (3 questions, Ollama `wg-qwen9b`,
thinking off).

The automatic verdict (`correct`) was checked by reading every answer; it agrees on all
13. recall@k: share of the gold entity ids in the 10 context cards.

## Gemini (gemini-4-hydrogen, thinking low)

| id | type | correct | recall@10 | context tok | prompt | output | thinking | latency s | cost $ |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| sh-1 | single-hop | yes | 1.00 | 1201 | 1621 | 47 | 155 | 4.3 | 0.0039 |
| sh-2 | single-hop | no | 0.00 | 1042 | 1508 | 9 | 174 | 3.1 | 0.0036 |
| mh-1 | multi-hop | no | 0.75 | 2986 | 3562 | 165 | 325 | 3.8 | 0.0090 |
| mh-2 | multi-hop | no | 0.67 | 3920 | 4657 | 298 | 564 | 5.4 | 0.0135 |
| ag-1 | aggregation | yes | 1.00 | 4519 | 5387 | 144 | 290 | 5.9 | 0.0113 |
| ag-2 | aggregation | no | 1.00 | 2163 | 2767 | 94 | 700 | 5.0 | 0.0101 |
| cg-1 | coverage-gap | yes | 1.00 | 1844 | 2294 | 37 | 312 | 3.3 | 0.0061 |
| cg-2 | coverage-gap | no | 0.05 | 1185 | 1655 | 9 | 287 | 3.6 | 0.0047 |
| un-1 | unanswerable | yes | – | 1168 | 1570 | 9 | 226 | 4.0 | 0.0041 |
| un-2 | unanswerable | yes | – | 4749 | 5528 | 9 | 257 | 5.3 | 0.0103 |
| **all** | | **5/10** | **0.68** | | 30 549 | 821 | 3 290 | **4.4** (mean) | **0.0767** |

Retrieval took 0.11 s per question; the rest is generation. "context tok" is the
packer's estimate; Gemini's prompt count includes the ~330-token system prompt.

## Local (wg-qwen9b, thinking off)

| id | type | correct | recall@10 | prompt | output | latency s |
|---|---|---|---:|---:|---:|---:|
| sh-1 | single-hop | yes | 1.00 | 1583 | 26 | 7.3 (first call: model load) |
| mh-1 | multi-hop | no | 0.75 | 3562 | 6 | 2.7 |
| un-2 | unanswerable | yes | – | 5493 | 6 | 2.4 |
| **all** | | **2/3** | 0.88 | | | 4.1 (mean) |

The largest context (un-2, 9 cards, ~4750 estimated context tokens) gave a 5493-token
prompt: with 1024 answer tokens it stays inside the 8192-token window.

## What happened

- **sh-1, cg-1, ag-1 (correct):** the answer sits in one or a few cards that match the
  question's words (host card with owner; host card "should be monitored … Wazuh agent:
  none"; the four daily activity cards of lab-web-01, which Gemini summed to 735).
- **sh-2 (asked by id):** "rule 5712" retrieves the generic 50x rule cards; neither the
  rule card nor T1110 is in the top 10 (recall 0). Gemini said "not found in the data".
- **mh-1, mh-2 (multi-hop):** the context had the tactic/technique cards and lab-web-01's
  activity, but not lab-jump-01's activity card or any host card with the owner, so
  both answers name lab-web-01 only and say the owners are not found. Local: "not found"
  for mh-1.
- **ag-2 (aggregation):** right rule (19009), wrong count: 265 from the one activity
  card in the context (lab-db-01, 2026-10-25) instead of 441 over all host-days; the
  cards with the other 2 × 88 (lab-jump-01 2026-11-18, lab-web-01 2026-10-25) were not
  retrieved.
- **cg-2 (coverage gap):** needs all 9 uncovered techniques and the absence of runbooks;
  the context had none of them (recall 0.05). "not found in the data".
- **un-1, un-2 (unanswerable):** both backends said "not found in the data"; un-2 did not
  borrow the source IPs of other hosts that were in its context.
- No answer cited an id outside its context, and no answer invented a fact: every wrong
  answer is a retrieval miss, answered faithfully from the partial context. That is the
  expected failure mode of vector RAG on multi-hop, aggregation and coverage-gap
  questions; the baseline was not tuned.

Cost: $0.0767 for the 10 Gemini calls (34 660 tokens; $1.50 / $7.50 per 1M input /
output, thinking billed as output). The dry-run estimate was ≤ $0.117. The local run is
free.
