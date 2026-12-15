# Results: question answering over a Wazuh lab with a knowledge graph

Final project of *Data Mining and Knowledge Discovery* (NTUST). This page is the
results section for the final presentation: what we asked, how we measured it, what came
out and how far it can be trusted.

**Every number on this page is printed by one command** from files committed in this
repository (benchmark rows, the hand review, the judge check, GraphRAG's quality file);
no LLM is called and nothing is written:

```bash
cd kg && uv run kg report ../eval/results/bench-2026-12-01 --numbers
```

The slide figures in [figures/](figures/) are regenerated with
`uv run kg report ../eval/results/bench-2026-12-01 --slides ../docs/figures`. The
generated benchmark report with the per-question matrix is
[REPORT.md](../eval/results/bench-2026-12-01/REPORT.md); the reading of every judged
answer is [REVIEW.md](../eval/results/bench-2026-12-01/REVIEW.md); design decisions are
numbered D1–D38 in [decisions.md](decisions.md).

**Result in one paragraph.** On 35 frozen test questions, the hybrid strategy (entity
linking, 2-hop graph expansion and guarded Text2Cypher over a typed knowledge graph)
answers **80 %** correctly [95 % CI 66–91], against 43 % for vector RAG over the same
facts as text and 23–40 % for three Microsoft GraphRAG search modes. Each of these
differences is significant after Holm correction (exact McNemar), although the one with
DRIFT, measured on 20 questions, is not once the judge's known errors are corrected.
The gain comes from Text2Cypher: without it hybrid drops to vector's level (49 %), while
the 2-hop expansion adds nothing measurable. Hybrid costs $0.019 a question; GraphRAG
DRIFT costs 14 times as much and answers 40 % correctly. With a local 9B model instead
of Gemini, the same pipeline reaches 51 %.

## 1. Research questions

- **RQ1.** Does retrieval over a typed knowledge graph (our *hybrid*) answer an
  analyst's questions about a SIEM lab more accurately than vector RAG over the same
  facts written as text?
- **RQ2.** How does it compare with Microsoft GraphRAG, which builds its own graph from
  the same text with an LLM?
- **RQ3.** Which part of the hybrid carries the result (ablations)?
- **RQ4.** What does each strategy cost in tokens, dollars and seconds, and does the
  hybrid still work with a small local model?

And one question about the method itself: **can the LLM judge's verdicts be trusted**,
and do the conclusions survive its errors?

![Benchmark pipeline](figures/pipeline.png)

## 2. Experimental design

**Data.** A local Wazuh 4.14.9 lab with 5 hosts, 4 owning teams and 3 Wazuh agents. 9
scripted scenarios produced the alerts: SSH brute force and a successful login after
it, sudo misuse, a new admin user, file-integrity changes (SSH keys, web root), a
rootcheck bait, a web scan and prompt-injection log lines. The runtime state is frozen in a
committed snapshot of **1 678 alerts** (`kg/data/snapshots/runtime-2026-11-18.json`, D12).
The static layer holds MITRE ATT&CK Enterprise 20.1, the lab manager's Wazuh ruleset and
5 runbooks. The ETL CLI loads all of it into Neo4j under ontology v1:

![Ontology v1](figures/ontology.png)

**One corpus for every strategy.** The graph is also written out as **111 text cards**
(D15): one per host, team and runbook, per rule that fired (and its parent rules), per
technique those rules detect with its tactics and mitigations, plus 9 *activity* cards
(alerts per host and day). Vector RAG ranks these
cards, Microsoft GraphRAG indexes them, and hybrid uses their embeddings as a linking
fallback. All strategies see the same facts; they differ in how they find and join them.

**Questions.** 35 test questions written by two teammates (14 and 21), triaged by fixed
rules (D32) and **frozen before any test run** (SHA-256 `ba18a4acdc76`; the tools refuse
a changed file, D28). Six types:

| type | n | example from the test set |
|---|---:|---|
| single-hop | 5 | Which MITRE ATT&CK tactic does T1110 fall under? |
| multi-hop | 9 | Someone logged in successfully right after a password-guessing burst. From which source IP, on which host, and which team has to be told? |
| aggregation | 9 | How many alerts did each host generate, and which host had the most? |
| coverage-gap | 3 | Which rules of level 7 or higher fired in the lab, but no runbook tells the analyst what to do about them? |
| unanswerable | 7 | When did the Wazuh agent on the backup server last send a keep-alive? (it has no agent) |
| sensemaking | 2 | If you were taking over the SOC shift, which host would you investigate first, and what evidence would you use to justify that choice? |

The gold answers are computed by Cypher on the snapshot graph, not written by hand
(sensemaking: 4–5 hand-written key points backed by Cypher evidence). A separate dev
split of 12 questions was the only one used to tune prompts and code.

**Strategies (8 runs).** The same answer model (`gemini-4-hydrogen`, thinking low), the
same **5 000-token context budget** per LLM call, and the same answer prompt for every
run except GraphRAG Global and DRIFT, which answer through GraphRAG's own prompts (D17,
D26):

| run | what it retrieves | LLM calls / q |
|---|---|---:|
| **vector** | the nearest cards (`qwen3-embedding:0.6b`) up to the budget | 1 |
| **hybrid** | entities named in the question (ids, names, full-text, vector fallback) → their typed 2-hop neighbourhood → one Cypher query written by the LLM, checked by a guard (read-only, `EXPLAIN` plan, `LIMIT 50`, 5 s) → answer | 2 |
| hybrid-no-text2cypher | ablation: linking + expansion only | 1 |
| hybrid-no-expansion | ablation: linking + Text2Cypher only | 2 |
| hybrid (local) | hybrid with `qwen3.5:9b` (Ollama, 8K context) for both calls | 2 |
| graphrag-local | GraphRAG 3.3.0's entity-centred context, our answer prompt | 1 |
| graphrag-global | GraphRAG map-reduce over the 18 root community reports (C0, Edge et al. 2024) | 3–4 |
| graphrag-drift | GraphRAG DRIFT: primer over 5 reports, 10 follow-up local searches, reduce; a stratified subset of 20 questions (seed 1), for cost | 13 |

GraphRAG's index was built from the 111 cards by `gemini-3.1-flash-lite`. One run per
strategy.

## 3. Metrics and statistics

- **Accuracy.** An LLM judge (`gemini-4-hydrogen`, prompts in [eval/judge/](../eval/judge/))
  only *extracts* the items an answer gives, without seeing the gold. The score is
  computed in code: `set` (every gold row matched, no extra item), `numeric`, `decline`
  (unanswerable: the answer asserts nothing about what was asked) or `key-points`
  (sensemaking: at least 75 % covered). D30, D33.
- **recall@k / precision@k**: share of the gold entities in the k context items; share
  of the items that hold a gold entity.
- **Faithfulness**: share of the answer's claims the judge finds in the context.
- **Cost** at Gemini list price, thinking billed as output; **latency** end to end.
- **Statistics** (D31): 95 % percentile bootstrap intervals over questions (10 000
  resamples, seed 0). Hybrid against every other run with the exact McNemar test on
  paired correctness, only over the questions both answered, with Holm's correction
  over the 6 comparisons.

## 4. One question, four strategies

The multi-hop question **mh-4**:

> *Someone logged in successfully right after a password-guessing burst. From which
> source IP, on which host, and which team has to be told?*

Gold (Cypher): **203.0.113.51, lab-jump-01, Infrastructure team**. In graph terms this
is the path *rule 40112 ("multiple authentication failures followed by a success") ←
alert (its `srcip`) → host → OWNED_BY → team*. The question names none of these
entities.

| run | verdict | context items k | recall@k | LLM calls | $ | latency |
|---|---|---:|---:|---:|---:|---:|
| vector | wrong | 14 | 1.00 | 1 | 0.0154 | 5.4 s |
| **hybrid** | **right** | 19 | 1.00 | 2 | 0.0211 | 25.4 s |
| hybrid-no-text2cypher | wrong | 21 | 1.00 | 1 | 0.0121 | 3.9 s |
| hybrid-no-expansion | right | 2 | 0.67 | 2 | 0.0130 | 10.1 s |
| hybrid (local) | wrong | 21 | 1.00 | 2 | 0 | 7.5 s |
| graphrag-local | wrong | 24 | 0.67 | 1 | 0.0123 | 9.9 s |
| graphrag-global | wrong | 111 | 1.00 | 4 | 0.0586 | 16.9 s |
| graphrag-drift | wrong | 39 | 1.00 | 13 | 0.2426 | 67.1 s |

**Vector RAG: the facts are there, the link is not.** Its 14 cards include the right
host-day card, the card of rule 40112 and the team's card: recall@k is 1.00. The
activity card reads:

```text
Alert activity on host lab-jump-01 on 2026-11-18 (UTC): 353 alerts between 04:39:38 and 05:33:35.
- rule 40112 (level 12), 4 alerts: Multiple authentication failures followed by a success. …
Source IPs: 203.0.113.50 (80 alerts), 203.0.113.51 (55 alerts).
```

The card counts source IPs per host and day, not per rule, so no text says which IP
logged in. The model answered host and team correctly and refused to guess the IP:
*"Which specific source IP produced the successful login is **not found in the data**
(the lab-jump-01 activity summary lists 203.0.113.50 and 203.0.113.51 …)"*. That is
honest, but 2 of 3 values are wrong under the `set` scorer.

**Hybrid: the graph does the join.**
1. *Linking* maps "password-guessing" to `Technique:T1110.001` (name match, score 0.9).
2. *Expansion* adds 56 fact blocks within 2 hops of T1110.001: its tactic, the rules
   that detect it, mitigations, threat groups, the SSH brute-force runbook. None of them
   holds the answer.
3. *Text2Cypher*. The model writes a query over the schema, and the guard accepts it:

   ```cypher
   MATCH (a1:Alert)-[:TRIGGERED_BY]->(:Rule)-[:DETECTS]->(:Technique {id: 'T1110.001'}),
         (a1)-[:RAISED_ON]->(h:Host)-[:OWNED_BY]->(t:Team),
         (a2:Alert)-[:RAISED_ON]->(h),
         (a2)-[:TRIGGERED_BY]->(r2:Rule)
   WHERE a1.srcip IS NOT NULL
     AND a2.srcip = a1.srcip
     AND a2.timestamp > a1.timestamp
     AND 'authentication_success' IN r2.groups
   RETURN a1.srcip AS srcip, h.id AS host, t.id AS team,
          count(DISTINCT a2) AS successful_logins, min(a2.timestamp) AS first_success
   ```

   One row comes back: 203.0.113.51, lab-jump-01, Infrastructure team, first success
   2026-11-18T04:44:19Z. The query takes a different route from the gold (a guessing
   alert followed by a successful login from the same IP, not rule 40112) and reaches
   the same answer.
4. *Answer*: *"…from source IP `203.0.113.51` on host `lab-jump-01` … owned by the
   Infrastructure team [Host:lab-jump-01; Team:Infrastructure team]"*. Faithfulness
   1.00. 19 of the 25 seconds were the Text2Cypher call.

The ablations show which step mattered. Without expansion the same query gives the same
right answer from 2 context items. Without Text2Cypher the 21 items of linking and
expansion hold every gold entity (recall 1.00) but not the alert-level join, and the
answer is "not found in the data". The local model wrote a query that filtered SSH
logins on `a.http_status = 200`, got no rows and also declined.

**GraphRAG Local: the wrong neighbourhood.** Local search picks GraphRAG entities whose
descriptions resemble the question. Its context had 16 entities, 22 relationships, one
community report and the text of 6 cards (two mitigations, rules 40112 and 5715, a
tactic, T1110), but not the lab-jump-01 activity card and not the team (recall 0.67).
The only relationship that tied a login to a host was this one:

```text
GUEST -> LAB-WEB-01: The entity GUEST serves as the source user account utilized in
authentication and login attempts directed against the host LAB-WEB-01.
```

The answer named the wrong host, *"LAB-WEB-01 … The source IP and the team … are not
found in the data"*. The same context shows GraphRAG's entity splitting (§5.7): rule
5763 is three entities, `5763` (typed ALERT ACTIVITY), `WAZUH RULE 5763` and
`RULE 5763`, each with its own description.

**GraphRAG DRIFT: much more reading, the same wall as vector.** DRIFT made 13 LLM calls
(a primer over 5 community reports, 10 follow-up searches, a reduce) and read 39 cards,
the lab-jump-01 activity card among them. Its answer is the most thorough of all: right
host, right team, both IPs with their counts, and the meaning of rule 40112. It then
concludes: *"It is not possible to identify the exact source IP … because the available
data consists of aggregated host-level summaries."* That is the vector answer at 16
times its cost and 12 times its latency. GraphRAG Global over the root community
reports found *"insufficient information to confirm a successful login"* and named
LAB-WEB-01.

**The lesson of this question.** The answer needs a join between a field of one alert
and the alert's rule, host and owner. Text, however it is retrieved or summarised,
records the lab at the granularity it was written at (a host and a day). Only a query
over the graph can express the join. This pattern explains most of §5.

## 5. Results

### 5.1 Accuracy

| run | n | accuracy [95 % CI] | recall@k | precision@k | faithfulness | $ / question | latency (mean) |
|---|---:|---|---:|---:|---:|---:|---:|
| **hybrid** | 35 | **80 %** [66–91] (28/35) | 0.79 | 0.64 | 1.00 | 0.0186 | 15.7 s |
| vector | 35 | 43 % [26–60] (15/35) | 0.89 | 0.47 | 0.96 | 0.0146 | 6.7 s |
| graphrag-drift | 20 | 40 % [20–60] (8/20) | 0.97 | 0.37 | 0.97 | 0.2566 | 69.8 s |
| graphrag-local | 35 | 34 % [20–49] (12/35) | 0.84 | 0.45 | 0.99 | 0.0126 | 8.6 s |
| graphrag-global | 35 | 23 % [9–37] (8/35) | 1.00 | 0.28 | 0.95 | 0.0475 | 18.2 s |
| hybrid-no-expansion | 35 | 83 % [69–94] (29/35) | 0.66 | 0.57 | 1.00 | 0.0114 | 15.5 s |
| hybrid (local) | 35 | 51 % [34–69] (18/35) | 0.68 | 0.63 | 0.96 | 0 | 9.9 s |
| hybrid-no-text2cypher | 35 | 49 % [31–66] (17/35) | 0.68 | 0.63 | 0.97 | 0.0126 | 8.4 s |

![Accuracy with 95 % CIs](figures/accuracy_ci.png)

- **Retrieval recall is not the bottleneck.** Vector (0.89) and the GraphRAG modes
  (0.84–1.00) put more gold entities into the context than hybrid (0.79). They are right
  less often because their text does not hold the relationships the questions ask about.
  Global's root reports cover all 111 cards (k = 111, recall 1.00), and it is the least
  accurate run.
- **Faithfulness is high everywhere** (0.95–1.00) and every cited id was in the context
  (100 % for all runs). The strategies differ in what they find, not in how much they
  invent.

### 5.2 By question type

| type | vector | hybrid | hybrid (local) | no Text2Cypher | no expansion | graphrag-local | graphrag-global | graphrag-drift |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| single-hop | 4/5 | 5/5 | 5/5 | 5/5 | 4/5 | 3/5 | 1/5 | 3/3 |
| multi-hop | 3/9 | **8/9** | 3/9 | 3/9 | 8/9 | 1/9 | 1/9 | 2/5 |
| aggregation | 2/9 | **8/9** | 3/9 | 2/9 | 9/9 | 3/9 | 1/9 | 2/5 |
| coverage-gap | 0/3 | 2/3 | 0/3 | 0/3 | 3/3 | 0/3 | 0/3 | 0/2 |
| unanswerable | 6/7 | 5/7 | 7/7 | 7/7 | 5/7 | 5/7 | 5/7 | 1/4 |
| sensemaking | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 | 0/2 | 0/1 |

![Accuracy by question type](figures/accuracy_by_type.png)

- Hybrid's lead is on the types that need joins or counts: multi-hop 8/9 vs 3/9 for
  vector, aggregation 8/9 vs 2/9, coverage-gap 2/3 vs 0/3. On single-hop lookups most
  strategies do well.
- Vector misses counts because a 5 000-token budget holds only some of the cards to add
  up (t-13: "2 hosts", the answer is 3). It also cannot attribute alert fields to rules
  (mh-4 above).
- On unanswerable questions hybrid without Text2Cypher and the local model do best
  (7/7). Hybrid's two misses (t-24, t-25) are correct declines the judge scored wrong
  (§5.8).
- **Sensemaking: 0 of 2 for every run.** We read this as a problem of the two questions'
  key points, not a result (§6).

### 5.3 Significance

Exact McNemar test, hybrid against each run on the questions both answered. *b* =
hybrid right, other wrong; *c* = the reverse. Holm correction over the 6 comparisons.

| hybrid vs | shared n | hybrid | other | b / c | p | p (Holm) |
|---|---:|---:|---:|---:|---:|---:|
| vector | 35 | 80 % | 43 % | 15 / 2 | 0.0023 | **0.0094** |
| hybrid-no-text2cypher | 35 | 80 % | 49 % | 13 / 2 | 0.0074 | **0.0222** |
| hybrid-no-expansion | 35 | 80 % | 83 % | 2 / 3 | 1.0000 | 1.0000 |
| graphrag-local | 35 | 80 % | 34 % | 18 / 2 | 0.0004 | **0.0020** |
| graphrag-global | 35 | 80 % | 23 % | 21 / 1 | 1.1e-05 | **6.6e-05** |
| graphrag-drift | 20 | 75 % | 40 % | 7 / 0 | 0.0156 | **0.0312** |

Hybrid is significantly more accurate than vector RAG and all three GraphRAG modes, and
than itself without Text2Cypher. It is not distinguishable from itself without
expansion. The DRIFT comparison rests on 20 questions and is the most fragile one
(§5.9).

### 5.4 Ablations: what carries the hybrid

| | accuracy | tokens / question | $ / question | context items |
|---|---:|---:|---:|---:|
| hybrid (linking + expansion + Text2Cypher) | 80 % | 8 519 | 0.0186 | 18.3 |
| without Text2Cypher | 49 % | 6 129 | 0.0126 | 18.8 |
| without expansion | 83 % | 3 845 | 0.0114 | 4.2 |

- **Text2Cypher carries the gain.** Without it hybrid falls to vector's level: 13
  questions lost, 2 gained, Holm p 0.022. Without generated queries the aggregations
  are declined or partial (t-15, t-16 "not found"; t-14 gives one host's count of
  three), and expansion returns fragments of sets (t-03, t-12, cg-3).
- **The 2-hop expansion adds nothing measurable** on this set (2 / 3 discordant
  pairs, p 1.0). It costs 2.2 times the tokens. It does raise recall@k (0.79 vs 0.66),
  but the Cypher rows already hold the answer, so the extra context does not change
  verdicts. On this evidence the cheaper variant would serve as well; the assistant still
  runs the benchmarked hybrid (D36), and a 35-question set cannot show a small effect
  either way.

### 5.5 Local model vs cloud model

The same hybrid pipeline with `qwen3.5:9b` on Ollama (both the Text2Cypher and the
answer call; the judge stays on Gemini):

- **51 % [34–69] vs 80 %**: 12 questions only the cloud model got right, 2 only the
  local one; exact McNemar p 0.013 (outside the Holm family above).
- Its single-hop and unanswerable answers match or beat the cloud run (5/5, 7/7).
  Multi-hop, aggregation and coverage-gap fall to 3/9, 3/9 and 0/3.
- **Cause: its Cypher.** The queries are valid but return nothing, and the model then
  reports "0" or "not found": ag-4 "0 distinct source IPs", t-16 "0", the
  `http_status = 200` filter on SSH logins in mh-4.
- It answers in 9.9 s on average (cloud hybrid 15.7 s) at no API cost. A local
  deployment would need a stronger query writer, not a different retrieval design.

### 5.6 Cost and latency

| run | accuracy | $ / question | LLM calls / q | tokens / q | latency mean / median |
|---|---:|---:|---:|---:|---|
| hybrid (local) | 51 % | 0 | 2.0 | 7 578 | 9.9 s / 7.9 s |
| hybrid-no-expansion | 83 % | 0.0114 | 2.0 | 3 845 | 15.5 s / 10.3 s |
| hybrid-no-text2cypher | 49 % | 0.0126 | 1.0 | 6 129 | 8.4 s / 6.1 s |
| graphrag-local | 34 % | 0.0126 | 1.0 | 5 362 | 8.6 s / 7.8 s |
| vector | 43 % | 0.0146 | 1.0 | 6 622 | 6.7 s / 4.5 s |
| **hybrid** | **80 %** | **0.0186** | 2.0 | 8 519 | 15.7 s / 12.9 s |
| graphrag-global | 23 % | 0.0475 | 3.6 | 19 891 | 18.2 s / 15.6 s |
| graphrag-drift | 40 % | 0.2566 | 13.0 | 83 596 | 69.8 s / 67.8 s |

![Cost vs accuracy](figures/cost_vs_accuracy.png)

- Hybrid costs 27 % more than vector per question and almost doubles its accuracy. Its
  latency is mostly the Text2Cypher call.
- DRIFT costs 14 times as much as hybrid and takes 4.4 times as long, for half the
  accuracy. Global costs 2.6 times hybrid.
- GraphRAG also needs a one-time index: 861 LLM calls, **$0.62** on
  `gemini-3.1-flash-lite`. Hybrid's graph comes from the ETL with no LLM.
- The whole benchmark cost **$13.99**: answers $9.24, judge $4.75.

### 5.7 What GraphRAG's extraction made of our data

`kg graphrag quality` aligns GraphRAG's extracted graph with the ontology without an LLM
(D25; details and hand-checked examples in [msgraphrag.md](msgraphrag.md)):

- **Entities are found.** 539 of the 558 entities the cards mention were extracted from
  their card (recall 0.97).
- **But they are split.** **77 of the 108 ontology entities** in the cards became 2
  (51) or 3 (26) GraphRAG entities. GraphRAG merges only by exact title, and the
  extractor names a node differently from card to card (`5712` in rule cards,
  `RULE 5712` in activity cards). A rule's definition and its alerts then sit on
  different entities, often in different communities.
- **Much of the extracted graph is outside the ontology.** 385 of 621 entities have no
  node (189 of them software names); some are mistyped (rule files as runbooks, rule
  groups as tactics).
- **Relations.** 354 relationships have both ends aligned. 290 match a direct
  relationship of our graph, 25 alert links and 32 a 2-hop path. 7 have no path; all 7
  are stated in ATT&CK prose. Reading them turned up invented or wrong relations: rule
  5715 → T1021.004 (the graph has T1021 and T1078), the revoked T1562.001 with a name
  that is in no card, and the bastion's SSH service typed as a technique.
- **Summaries lose counts.** An entity extracted from several cards gets one summarised
  description without the alert numbers. The 18 root community reports therefore keep
  themes, not the host–rule links and counts the questions need. This is why Global
  answers "insufficient information" to most lookups.

### 5.8 Can the judge be trusted?

**Against 65 hand labels** (the judge check, D30/D33, before the test run):

| scorer | agreement | Cohen's κ | false positives | false negatives |
|---|---:|---:|---:|---:|
| LLM judge | 64/65 | **0.968** | 0 | 1 |
| `contains` (every gold value appears in the answer) | 57/65 | 0.752 | 2 | 6 |
| faithfulness judge | 10/10 | 1.0 | 0 | 0 |

**Against our reading of all 265 benchmark answers** (REVIEW.md: we found 15 wrong
verdicts, all correct answers scored wrong, and no wrong answer scored correct):

| scorer | agreement | κ | false positives | false negatives |
|---|---:|---:|---:|---:|
| LLM judge | 250/265 | **0.887** | 0 | 15 |
| `contains` | 239/265 | 0.799 | 15 | 11 |

The judge is strict, never lenient, and better than string matching. `contains` passes
wrong answers that list extra items. **11 of the 15 judge errors** come from one prompt:
on "Can we tell X, or only Y?" questions (t-24 to t-26), the decline prompt reads "No,
the data cannot tell" as an asserted answer. The other 4 are extraction slips.

### 5.9 Sensitivity: reading the 15 judge errors as correct

`--numbers` flips the 15 verdicts listed in REVIEW.md (each must be a row the judge
scored wrong) and recomputes everything:

| run | judge | reviewed |
|---|---:|---:|
| hybrid | 28/35 (80 %) | 31/35 (89 %) [77–97] |
| hybrid-no-expansion | 29/35 (83 %) | 32/35 (91 %) |
| hybrid (local) | 18/35 (51 %) | 19/35 (54 %) |
| hybrid-no-text2cypher | 17/35 (49 %) | 17/35 (49 %) |
| vector | 15/35 (43 %) | 16/35 (46 %) |
| graphrag-local | 12/35 (34 %) | 13/35 (37 %) |
| graphrag-global | 8/35 (23 %) | 10/35 (29 %) |
| graphrag-drift | 8/20 (40 %) | 12/20 (60 %) |

- **The ranking of the seven full-set runs is unchanged.**
- **Every comparison that was significant stays significant at p < 0.05 before
  correction**, and all but one after it. The exception is DRIFT. On its 20 questions the reviewed reading
  gives 6 / 0 discordant pairs, p 0.031, and **Holm-corrected 0.0625: not significant
  at 5 %**. DRIFT gains the most from the review (4 of its 12 wrong verdicts were judge
  errors, 3 of them declines). The claim that hybrid beats DRIFT therefore rests on a
  20-question subset and on the judge's decline errors; the direction (hybrid right
  more often, never the reverse) holds either way.
- hybrid vs vector: 15 / 0, Holm p 0.0002. vs no-Text2Cypher: 14 / 0, Holm 0.0004.
  vs GraphRAG Local and Global: Holm < 0.0001. Local vs cloud: 12 / 0, p 0.0005.

## 6. Limitations

- **35 questions.** The 95 % intervals span ±12 to ±17 points. Differences of 2–3
  questions, such as hybrid vs hybrid-no-expansion, cannot be told apart.
- **One lab and one snapshot.** 5 hosts, 1 678 alerts from scripted scenarios. A real
  SOC has more hosts, more noise and alert fields we did not model. The ontology and
  the Text2Cypher examples were written for this schema.
- **Two sensemaking questions, with weak key points.** Every run fails both. sm-3 asks
  what to fix *first*, but its key points expect a coverage overview, so a focused
  answer covers 1 of 5. t-28's third key point bundles two facts. So the benchmark says
  little about the case GraphRAG Global and DRIFT were designed for: questions over the
  whole corpus.
- **The decline rule has a yes/no blind spot**, found only when reading the test
  answers (§5.8). We did not fix it: test results must not tune the judge (D28). A fix
  needs yes/no decline labels on the dev split first.
- **One run per strategy.** LLM sampling is not repeated, so run-to-run variance is
  not measured. Two runs stopped on Gemini 504 errors and were resumed from their saved
  rows (REVIEW.md, run log).
- **The judge is the answer model** (`gemini-4-hydrogen`). Any self-preference applies
  to every run's answers alike; we did not measure it.
- **DRIFT ran on 20 questions** for cost ($0.26 a question), and GraphRAG Global only at
  the root community level (C0).
- **Gold is the ontology's reading.** t-08 counts a runbook that covers a parent
  technique. Hybrid and its ablations counted only direct links and were scored wrong.

## 7. Reproducing

From a fresh clone, without the lab and without LLM calls (see the README):

```bash
cd kg
uv run kg report ../eval/results/bench-2026-12-01   # regenerates REPORT.md + 2 PNGs: no diff
uv run kg report ../eval/results/bench-2026-12-01 --numbers
uv run kg report ../eval/results/bench-2026-12-01 --slides ../docs/figures   # Docker for the 2 diagrams
```

Re-running the benchmark itself costs about $14 on Gemini (`kg bench --dry-run` prints
the estimate first).

## Figures for the slides

All 1920 × 1080 PNG, regenerated by `--slides`:

| file | content |
|---|---|
| [accuracy_ci.png](figures/accuracy_ci.png) | accuracy with 95 % CIs, the five strategies and the three hybrid variants |
| [accuracy_by_type.png](figures/accuracy_by_type.png) | accuracy per question type |
| [cost_vs_accuracy.png](figures/cost_vs_accuracy.png) | answer cost per question (log) against accuracy |
| [pipeline.png](figures/pipeline.png) | benchmark pipeline ([pipeline.mmd](figures/pipeline.mmd)) |
| [ontology.png](figures/ontology.png) | ontology v1 ([ontology.mmd](figures/ontology.mmd)) |

The other diagrams (architecture, the mh-4 path, the hybrid's steps, ETL, OWL, read-only
layers) are listed in the [README](../README.md#figures).
