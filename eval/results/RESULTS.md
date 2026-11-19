# Smoke runs

`eval/questions/smoke.jsonl` (10 questions, 2 per type; since stage 3 the first 10
questions of the dev split, `eval/questions/dev.jsonl`) on the snapshot graph built by
`kg load all --offline` (throwaway Neo4j). Every strategy gets the same 5000-token
context budget and the same answer prompt. The automatic verdict (`correct`) was checked
by reading every answer. recall@k: share of the gold entity ids in the k context items.

## Dev calibration of the benchmark harness (stage 3)

2026-11-19, `kg bench --split dev --strategies vector,hybrid` on the 12 dev questions
(the 10 smoke questions and 2 sensemaking ones), with the LLM judge; report:
[bench-2026-11-19-dev/REPORT.md](bench-2026-11-19-dev/REPORT.md). Run to check the
metrics and the report end to end, not to compare the strategies (12 questions).

- vector 6/12, hybrid 10/12 (95 % bootstrap intervals 25–75 % and 58–100 %; exact
  McNemar p = 0.22). On the 10 smoke questions the judged verdicts equal the stage 2b
  ones (vector 5/10, hybrid 10/10).
- Sensemaking: vector 1/2 (sm-1 5/5 key points; sm-2 3/5: only two runbook cards were
  in its context, so it said SSH brute force and sudo have no runbook), hybrid 0/2
  (Text2Cypher turned sm-1 into tactic counts, 0/5 key points; sm-2 1/5). The judge's
  verdicts were read and agree; it is strict on a few borderline key points (tactic
  names for themes), which would not change a final verdict.
- Faithfulness 1.00 for every answer with claims (9 vector, 10 hybrid), no cited id
  outside a context. The judge does catch planted false claims (10/10 in
  `kg judge-check`), so on these answers the metric does not separate the two.
- Cost $0.7569 (estimate $0.77, cap $1.40): answers $0.3807, judge $0.3763 ($0.0166 /
  $0.0147 a question). Judge check against 67 hand labels:
  [judge-check-2026-11-19.json](judge-check-2026-11-19.json), $0.2703; correctness 56/57
  (κ 0.96; `contains` 53/57), faithfulness 10/10.

## Five strategies: vector, hybrid, Microsoft GraphRAG (stage 2c)

2026-11-19, the same 10 questions, the same 5000-token context budget per LLM call
(Qwen3 tokens), `gemini-4-hydrogen` thinking low for every call. vector and hybrid are
the stage 2b runs above (not re-run). The graphrag strategies (D26) read graphrag's own
index of the same 111 cards: **graphrag-local** = graphrag's local context + kg's answer
prompt (one call); **graphrag-global** = graphrag's map/reduce over the 18 root
community reports (community level 0, condition C0 of the GraphRAG paper, D27);
**graphrag-drift** = graphrag's DRIFT search (HyDE, primer over 5 reports, 2 rounds of
5 follow-up local searches, reduce). Raw results:
[smoke-graphrag-local-gemini.json](smoke-graphrag-local-gemini.json),
[smoke-graphrag-global-gemini.json](smoke-graphrag-global-gemini.json),
[smoke-graphrag-drift-gemini.json](smoke-graphrag-drift-gemini.json).

| | vector | hybrid | graphrag-local | graphrag-global | graphrag-drift |
|---|---:|---:|---:|---:|---:|
| correct | **5/10** | **10/10** | **4/10** | **4/10** | **7/10** (8/10 read) |
| single-hop / multi-hop / aggregation / coverage-gap / unanswerable | 1/2, 0/2, 1/2, 1/2, 2/2 | 2/2 each | 2/2, 0/2, 0/2, 0/2, 2/2 | 2/2, 0/2, 0/2, 0/2, 2/2 | 2/2, 2/2, 1/2, 1/2, 1/2 (2/2 read) |
| mean recall@k | 0.83 | 0.93 | 0.78 | 1.00 | 1.00 |
| mean k (cards in the context) | 19.7 | 21.2 | 22.9 | 111 | 54.0 |
| LLM calls, 10 questions | 10 | 20 | 10 | 32 | 130 |
| tokens, all calls | 63 865 | 79 568 | 50 994 | 182 537 | 785 867 |
| cost, 10 questions | $0.1283 | $0.1538 | $0.1076 | $0.3843 | $2.3044 |
| **cost per question**, mean (min–max) | **$0.0128** (0.0099–0.0189) | **$0.0154** (0.0134–0.0209) | **$0.0108** (0.0077–0.0154) | **$0.0384** (0.0331–0.0452) | **$0.2304** (0.1867–0.2592) |
| LLM calls / tokens per question | 1 / 6 386 | 2 / 7 957 | 1 / 5 099 | 3.2 / 18 254 | 13 / 78 587 |
| 70 questions at this mix | $0.90 | $1.08 | $0.75 | $2.69 | $16.13 |
| latency mean / median | 4.6 s / 3.9 s | 15.1 s / 11.4 s | 5.2 s / 4.7 s | 8.5 s / 7.9 s | 50.9 s / 50.5 s |

Per question: correct · recall@k · k · LLM calls · cost.

| id | type | vector | hybrid | graphrag-local | graphrag-global | graphrag-drift |
|---|---|---|---|---|---|---|
| sh-1 | single-hop | yes · 1.00 · 22 · 1 · $0.0099 | yes · 1.00 · 27 · 2 · $0.0145 | yes · 1.00 · 24 · 1 · $0.0111 | yes · 1.00 · 111 · 4 · $0.0356 | yes · 1.00 · 46 · 13 · $0.2146 |
| sh-2 | single-hop | no · 0.50 · 29 · 1 · $0.0111 | yes · 1.00 · 30 · 2 · $0.0138 | yes · 1.00 · 18 · 1 · $0.0112 | yes · 1.00 · 111 · 4 · $0.0408 | yes · 1.00 · 43 · 13 · $0.2526 |
| mh-1 | multi-hop | no · 0.83 · 17 · 1 · $0.0148 | yes · 0.83 · 17 · 2 · $0.0159 | no · 0.83 · 26 · 1 · $0.0103 | no · 1.00 · 111 · 3 · $0.0432 | yes · 1.00 · 57 · 13 · $0.2346 |
| mh-2 | multi-hop | no · 0.67 · 14 · 1 · $0.0139 | yes · 1.00 · 19 · 2 · $0.0134 | no · 0.78 · 21 · 1 · $0.0094 | no · 1.00 · 111 · 3 · $0.0404 | yes · 1.00 · 63 · 13 · $0.2371 |
| ag-1 | aggregation | yes · 1.00 · 15 · 1 · $0.0120 | yes · 1.00 · 14 · 2 · $0.0151 | no · 1.00 · 23 · 1 · $0.0122 | no · 1.00 · 111 · 3 · $0.0349 | yes · 1.00 · 50 · 13 · $0.2517 |
| ag-2 | aggregation | no · 1.00 · 15 · 1 · $0.0189 | yes · 1.00 · 15 · 2 · $0.0155 | no · 1.00 · 32 · 1 · $0.0096 | no · 1.00 · 111 · 3 · $0.0370 | no · 1.00 · 58 · 13 · $0.2388 |
| cg-1 | coverage-gap | yes · 1.00 · 21 · 1 · $0.0105 | yes · 1.00 · 13 · 2 · $0.0153 | no · 0.00 · 24 · 1 · $0.0109 | no · 1.00 · 111 · 3 · $0.0373 | yes · 1.00 · 60 · 13 · $0.2223 |
| cg-2 | coverage-gap | no · 0.63 · 28 · 1 · $0.0160 | yes · 0.58 · 21 · 2 · $0.0209 | no · 0.63 · 16 · 1 · $0.0154 | no · 1.00 · 111 · 3 · $0.0452 | no · 1.00 · 63 · 13 · $0.2592 |
| un-1 | unanswerable | yes · – · 25 · 1 · $0.0100 | yes · – · 20 · 2 · $0.0151 | yes · – · 28 · 1 · $0.0077 | yes · – · 111 · 3 · $0.0331 | yes · – · 44 · 13 · $0.1867 |
| un-2 | unanswerable | yes · – · 11 · 1 · $0.0110 | yes · – · 36 · 2 · $0.0143 | yes · – · 17 · 1 · $0.0100 | yes · – · 111 · 3 · $0.0368 | no (yes read) · – · 56 · 13 · $0.2067 |

All 30 graphrag answers were read. The automatic verdicts hold except one:

- **DRIFT un-2 is a correct decline the automatic check missed**: "it is not possible
  to identify any source IP addresses that have attacked `lab-backup-01`. The dataset
  does not contain any security alerts … associated with this host", followed by the
  monitoring gap (no agent) and the IPs that attacked *other* hosts. The decline
  pattern was fixed before the run and did not know "dataset" or "not possible to
  identify"; it does now, for later runs. The stored verdict stays the automatic one.
- **graphrag-global** answered the two single-hop questions from one report each
  (report 10 for lab-db-01's owner, report 2 for rule 5712). On the other 8 every map
  point scored 0, so graphrag returned its canned "I am sorry but I am unable to answer
  this question given the provided data" without a reduce call (3 calls, not 4): right
  for the two unanswerable questions, wrong for the six others. A re-run of mh-1 and
  ag-1 with every reply recorded ($0.0764, not in the table;
  [smoke-graphrag-global-replies-gemini.json](smoke-graphrag-global-replies-gemini.json))
  showed well-formed map
  JSON with `"score": 0` and reasons such as "the provided data tables do not contain
  sufficient information to determine the total number of alerts raised on
  lab-web-01": the root reports summarise ~33 entities each and keep themes, not the
  host–rule links and alert counts these questions need. Global's recall@k is 1.00 at
  k = 111 because the root communities partition the graph; the cards behind the
  reports cited in its two answers (15 and 10, `answer_cards`) are its selective
  measure.
- **graphrag-drift** answered both multi-hop questions, ag-1 (735 = 492 + 55 + 45 +
  143, summed over the four host-day cards) and cg-1 from card text: each follow-up
  local search gives text units 90 % and reports 10 % of its 5000 tokens, no report fits
  in 500 tokens (97 "No community records added" warnings), and entities and
  relationships get 0 %. Over its 10 follow-ups DRIFT read the own text of 49 cards per
  question on average (k 54). Wrong: ag-2 (rule 19009, but "at least 353" from two
  host-days, not 441 over all), cg-2 (4 of the 9 techniques).
- **graphrag-local** said "not found in the data" on mh-1, mh-2, ag-2 and cg-1, gave
  592 of 735 alerts for ag-1 (the fourth day's card was not in the context) and 1 of 9
  techniques for cg-2. Its 5000 tokens hold graphrag's entity and relationship tables
  plus the text of ~9 cards; vector's hold ~20 cards.
- No answer cites a record its strategy did not read. Global's map replies come back in
  a ```json fence (graphrag-llm 3.3.0 does not send JSON mode, D26), which graphrag's
  parser strips: the "attempting repair" warnings in the traces, no failed batch.
- **Cost estimates**: Local $0.1076 (estimate ≤ $0.144), Global $0.3843 (≤ $0.662),
  DRIFT **$2.3044, above its estimate ≤ $2.106**: its prompts were smaller than
  estimated (598K ≤ 754K) but its calls returned 1 443 output + thinking tokens on
  average, not ≤ 1000. DRIFT's dry run now assumes 2000 per call (≤ $3.08 for these
  10).
- **Per question, for planning the ~70-question benchmark**: the spread comes from
  thinking tokens more than from the number of calls (Global $0.033–0.045 with 3 or 4
  calls; DRIFT always 13 calls, $0.19–0.26). The 70-question figures assume this mix
  (2 per type).

## Vector vs hybrid (stage 2b)

2026-11-18, same 10 questions, same 5000-token budget (every item counted with the
Qwen3 tokenizer of the cards), same answer prompt, `gemini-4-hydrogen` thinking low.
`hybrid` = entity linking + schema-aware expansion + guarded Text2Cypher (two LLM calls
per question: the Cypher, then the answer). Raw results:
[smoke-hybrid-gemini.json](smoke-hybrid-gemini.json),
[smoke-hybrid-local.json](smoke-hybrid-local.json); every row's `trace` holds the links
and the generated Cypher with its status.

| | vector (equal budget) | hybrid |
|---|---:|---:|
| correct | **5/10** | **10/10** |
| single-hop / multi-hop / aggregation / coverage-gap / unanswerable | 1/2, 0/2, 1/2, 1/2, 2/2 | 2/2 each |
| mean recall@k | 0.83 | 0.93 |
| mean k (items in the context) | 19.7 | 21.2 |
| tokens, all LLM calls | 63 865 | 79 568 (Text2Cypher 22 719) |
| cost | $0.1283 | $0.1538 |
| latency mean / median | 4.6 s / 3.9 s | 15.1 s / 11.4 s |
| local `wg-qwen9b` (sh-1, mh-1, un-2) | 2/3 | 2/3 |

| id | type | vector | hybrid | recall vector | recall hybrid | k vector | k hybrid | tokens vector | tokens hybrid | latency vector s | latency hybrid s | Text2Cypher (rows) |
|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---|
| sh-1 | single-hop | yes | yes | 1.00 | 1.00 | 22 | 27 | 5 979 | 8 030 | 3.3 | 17.3 | rows (1) |
| sh-2 | single-hop | no | yes | 0.50 | 1.00 | 29 | 30 | 6 178 | 7 938 | 3.9 | 6.2 | rows (1) |
| mh-1 | multi-hop | no | yes | 0.83 | 0.83 | 17 | 17 | 6 588 | 8 412 | 5.0 | 46.4 | rows (2) |
| mh-2 | multi-hop | no | yes | 0.67 | 1.00 | 14 | 19 | 6 520 | 6 267 | 5.0 | 12.7 | rows (2) |
| ag-1 | aggregation | yes | yes | 1.00 | 1.00 | 15 | 14 | 6 343 | 8 165 | 3.8 | 7.6 | rows (1) |
| ag-2 | aggregation | no | yes | 1.00 | 1.00 | 15 | 15 | 7 254 | 8 134 | 6.9 | 10.8 | rows (1) |
| cg-1 | coverage-gap | yes | yes | 1.00 | 1.00 | 21 | 13 | 6 095 | 8 128 | 3.1 | 8.0 | rows (1) |
| cg-2 | coverage-gap | no | yes | 0.63 | 0.58 | 28 | 21 | 6 793 | 8 901 | 7.9 | 12.0 | rows (9) |
| un-1 | unanswerable | yes | yes | – | – | 25 | 20 | 6 041 | 8 076 | 3.1 | 6.1 | empty |
| un-2 | unanswerable | yes | yes | – | – | 11 | 36 | 6 074 | 7 517 | 3.9 | 23.9 | empty |

All 13 hybrid verdicts were checked by reading the answers and the generated Cypher;
they agree with the automatic ones. No answer cites an id outside its context.

- **Every Gemini query passed the guard** (10/10): 8 returned the answer rows, the two
  unanswerable traps returned no rows (lab-mail-01 does not exist; lab-backup-01 has
  no alerts), so their context was linking + expansion only, and both answers were
  "not found in the data". The queries are short path patterns over the schema
  (`(:Rule {id: 5712})-[:DETECTS]->(t:Technique)`, the 6-hop team query of mh-1, a
  `count(a)` per rule with `LIMIT 1` for ag-2, two `NOT EXISTS` for cg-2).
- **sh-2 ("rule 5712") is fixed by linking**: `Rule:5712` is linked by its id, the
  expansion's first block states `DETECTS Technique:T1110`, and the query returns it.
- **recall@k below 1 with correct answers** (mh-1 0.83, cg-2 0.58): the query returns
  the teams (techniques) only, and the expansion from the linked tactic (the vector
  fallback's rules for cg-2) does not reach the hosts (rules) of the gold path within
  2 hops. recall@k measures retrieval of the whole path, not the answer.
- **Local mh-1 failed**: `wg-qwen9b` wrote `(te:Technique)-[:DETECTS]->(r:Rule)`, the
  reverse of the schema's direction; the query ran (it is valid Cypher) and returned no
  rows, the fallback context (2 hops from TA0006: techniques and their rules) does not
  reach hosts or owners, and the answer was "not found in the data". sh-1 and un-2
  were right, as with vector. Local prompts: Text2Cypher ~1.9K, answer ~5.6K tokens
  (the 8K window holds).
- **Latency**: linking, expansion, token counting and the guarded query take 0.3–1.4 s; the
  rest of retrieval is the Text2Cypher call (mean 9.8 s, median 6.7 s). Two calls were
  outliers on Gemini's side: 41.9 s for mh-1's Cypher and 16.0 s for un-2's answer
  (the SDK retries 429/503 internally, so a retry and a slow reply look the same
  here). The local runs had no outliers (hybrid median 6.9 s, vector 5.1 s).
- **Cost**: $0.1538 for 20 Gemini calls (dry-run estimate ≤ $0.261). Text2Cypher adds
  ~2.3K tokens per question (the schema and 10 examples are ~2K).

**Budget correction.** The first hybrid run counted fact blocks and query rows at
characters / 3, while cards carry their measured Qwen3 count. Measured afterwards with
the same tokenizer, those contexts were 23 % larger than counted (up to 42 % for blocks
full of ids, timestamps and IPs), i.e. hybrid had more context than the baseline. Now
every hybrid item is measured like a card (`TokenCounter`, Ollama `prompt_eval_count`)
and the run above uses that. The superseded run gave the same verdicts (10/10 Gemini,
2/3 local; mean k 27.7, $0.1663):
[smoke-hybrid-estimated-budget-gemini.json](smoke-hybrid-estimated-budget-gemini.json),
[smoke-hybrid-estimated-budget-local.json](smoke-hybrid-estimated-budget-local.json).

Caveat: 10 questions are a smoke test, not a benchmark, and the hybrid was built with
these questions in view (the few-shot examples are checked not to copy them). The
teammates' question set is the real test.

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
