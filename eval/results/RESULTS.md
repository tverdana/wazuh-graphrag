# Smoke runs

`eval/questions/smoke.jsonl` (10 questions, 2 per type) on the snapshot graph built by
`kg load all --offline` (throwaway Neo4j). Every strategy gets the same 5000-token
context budget and the same answer prompt. The automatic verdict (`correct`) was checked
by reading every answer. recall@k: share of the gold entity ids in the k context items.

## Vector baseline, equal budget (stage 2b)

2026-11-18, strategy `vector`: every card ranked by cosine similarity, packed in rank
order until the 5000-token budget is full (k = the cards that fit, 11–29). Raw results:
[smoke-vector-gemini.json](smoke-vector-gemini.json) (all 10, `gemini-4-hydrogen`,
thinking low), [smoke-vector-local.json](smoke-vector-local.json) (3 questions, Ollama
`wg-qwen9b`, thinking off).

| id | type | correct | k | recall@k | context tok | prompt | output | thinking | latency s | cost $ |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| sh-1 | single-hop | yes | 22 | 1.00 | 4987 | 5817 | 45 | 117 | 3.3 | 0.0099 |
| sh-2 | single-hop | no | 29 | 0.50 | 5000 | 5871 | 9 | 298 | 3.9 | 0.0111 |
| mh-1 | multi-hop | no | 17 | 0.83 | 4999 | 5762 | 267 | 559 | 5.0 | 0.0148 |
| mh-2 | multi-hop | no | 14 | 0.67 | 4992 | 5833 | 234 | 453 | 5.0 | 0.0139 |
| ag-1 | aggregation | yes | 15 | 1.00 | 4999 | 5923 | 153 | 267 | 3.8 | 0.0120 |
| ag-2 | aggregation | no | 15 | 1.00 | 4964 | 5917 | 106 | 1231 | 6.9 | 0.0189 |
| cg-1 | coverage-gap | yes | 21 | 1.00 | 4996 | 5867 | 46 | 182 | 3.1 | 0.0105 |
| cg-2 | coverage-gap | no | 28 | 0.63 | 4947 | 5819 | 208 | 766 | 7.9 | 0.0160 |
| un-1 | unanswerable | yes | 25 | – | 4990 | 5886 | 9 | 146 | 3.1 | 0.0100 |
| un-2 | unanswerable | yes | 11 | – | 4957 | 5757 | 9 | 308 | 3.9 | 0.0110 |
| **all** | | **5/10** | 19.7 (mean) | **0.83** | | 58 452 | 1 086 | 4 327 | **4.6** (mean) | **0.1283** |

Local (`wg-qwen9b`): sh-1 yes (k 22, recall 1.00), mh-1 no (k 17, recall 0.83, "not
found"), un-2 yes (k 11): **2/3**, prompts 5711–5758 tokens (the 8K window holds with
1024 answer tokens), mean latency 6.3 s.

What changed against the top-10 run below: recall@k rose from 0.68 to 0.83 and the
prompts from 1.5–5.5K to ~5.8K tokens; the verdicts did not change (same 5/10, same 2/3).

- **sh-2:** T1110 is now in the context, but `rule/5712` still is not (29 cards; the
  question names the rule by id): "not found in the data".
- **mh-1:** both hosts (lab-web-01, lab-jump-01) are found now, but no host card with the
  owner is in the context, so the teams are "not found".
- **mh-2:** lab-web-01 found; lab-jump-01's activity and both owners are missing.
- **ag-2:** right rule (19009), 353 alerts from the two activity cards it saw instead of
  441 (lab-jump-01's 88 missing).
- **cg-2:** 3 of the 9 uncovered techniques (T1595.002, T1078, T1055); the others' cards
  are not in the context.
- **un-1, un-2:** "not found in the data" on both backends. No answer cited an id outside
  its context.

Cost: $0.1283 for the 10 Gemini calls (63 865 tokens); the dry-run estimate was
≤ $0.155. Retrieval 0.12 s per question.

## Vector baseline, top 10 (stage 2a)

2026-11-18, strategy `vector` with the top 10 cards (1.0–4.7K context tokens; the budget
was a cap, not filled). Raw results:
[smoke-vector-top10-gemini.json](smoke-vector-top10-gemini.json) and
[smoke-vector-top10-local.json](smoke-vector-top10-local.json).

### Gemini (top 10)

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

### Local (top 10)

| id | type | correct | recall@10 | prompt | output | latency s |
|---|---|---|---:|---:|---:|---:|
| sh-1 | single-hop | yes | 1.00 | 1583 | 26 | 7.3 (first call: model load) |
| mh-1 | multi-hop | no | 0.75 | 3562 | 6 | 2.7 |
| un-2 | unanswerable | yes | – | 5493 | 6 | 2.4 |
| **all** | | **2/3** | 0.88 | | | 4.1 (mean) |

The largest context (un-2, 9 cards, ~4750 estimated context tokens) gave a 5493-token
prompt: with 1024 answer tokens it stays inside the 8192-token window.

### What happened (top 10)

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
