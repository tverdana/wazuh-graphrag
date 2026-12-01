# Benchmark: questions, runs, metrics

Question sets for comparing retrieval strategies (vector RAG, the hybrid graph
retriever, Microsoft GraphRAG, …) on the same frozen data: the **snapshot graph** that
`uv run kg load all --offline` builds (Wazuh 4.14.9 rules, ATT&CK 20.1, runbooks, the
lab state of 2026-11-18, 111 text cards). Every strategy answers with the same 5000-token
context budget and the same backends ([docs/decisions.md](../docs/decisions.md), D17).

```
eval/
  questions/dev.jsonl            dev split: 12 questions, 2 per type; tuning allowed
  questions/test.jsonl           test split: the teammates' set, frozen
  questions/test.manifest.json   written by `kg eval freeze`: SHA-256 of test.jsonl
  judge/extract.md, decline.md,  the LLM judge's prompts
        grade.md, faithfulness.md
  judge/labels.jsonl             hand-labelled answers for `kg judge-check`
  results/bench-<date>/          one benchmark run on test: <strategy>-<backend>.jsonl,
                                 REPORT.md, accuracy_by_type.png, cost_vs_accuracy.png
  results/bench-<date>-dev/      the same on dev
  results/judge-check-<date>.json   the judge against the hand labels
  results/RESULTS.md, smoke-*    the smoke runs of stages 2a-2c (`kg eval`)
```

All commands run from `kg/` on the snapshot graph. Without the lab, build it in the
throwaway Neo4j: `scripts/throwaway.sh up`, then prefix commands with
`KG_ENV_FILE=.env.throwaway` ([docs/onboarding.md](../docs/onboarding.md)).

## Dev and test

| | dev (`dev.jsonl`) | test (`test.jsonl`) |
|---|---|---|
| who writes it | us, while building strategies | the teammates (Taufiq's set) |
| tuning | allowed: read answers, change retrieval code and prompts, re-run | **never**: its questions and results must not change retrieval code, prompts, few-shot examples, budgets or the judge |
| changes | add or fix questions any time | frozen by `kg eval freeze`; `kg bench` and `kg eval` refuse a test file whose SHA-256 differs from the manifest |
| results | `results/bench-<date>-dev/` | `results/bench-<date>/`, the numbers we report |

Rules:

- Write the test questions without running any strategy on them, and don't look at what
  a strategy retrieves while writing (that would tune the set to one strategy).
- Freeze the test file once `kg gold --check` passes, before the first benchmark run.
  After that, a change to `test.jsonl` (even a typo fix) is a new version: delete the
  manifest on purpose, freeze again, and say so in the report.
- Dev and test share no id and no question text (`kg gold --check` fails otherwise).
- `kg gold` will not rewrite a frozen test file.

## Question schema

One JSON object per line (JSONL), UTF-8, with exactly these keys:

| Key | Type | Written by | Meaning |
|---|---|---|---|
| `id` | string | you | unique in both splits; prefix by type: `sh-`, `mh-`, `ag-`, `cg-`, `un-`, `sm-`; Taufiq's test questions keep their original number, `t-01`…`t-30` (`incoming/TRIAGE.md`) |
| `type` | string | you | `single-hop`, `multi-hop`, `aggregation`, `coverage-gap`, `unanswerable` or `sensemaking` |
| `question` | string | you | what an analyst would ask, in plain English |
| `gold_cypher` | string | you | read-only Cypher on the snapshot graph that answers it (conventions below) |
| `gold_entity_ids` | list of strings | `kg gold` | sorted, unique entity ids from the gold rows |
| `gold_answer` | list | `kg gold` | the `answer` value of every gold row, in query order; `[]` = not answerable |
| `gold_key_points` | list of strings | you | sensemaking only: the points a good answer covers; `[]` for every other type |
| `notes` | string | you | why the question is interesting, which path it needs, traps |

Write `gold_entity_ids: []` and `gold_answer: []` and let `kg gold` fill them; never
type them by hand.

Example (from `dev.jsonl`, gold filled):

```json
{"id": "sh-1", "type": "single-hop", "question": "Which team owns the host lab-db-01?",
 "gold_cypher": "MATCH (h:Host {id: 'lab-db-01'})-[:OWNED_BY]->(t:Team) RETURN t.id AS answer, ['Host:' + h.id, 'Team:' + t.id] AS entity_ids",
 "gold_entity_ids": ["Host:lab-db-01", "Team:Database team"], "gold_answer": ["Database team"],
 "gold_key_points": [], "notes": "Host -> Team. The host card states the owner."}
```

## Entity ids

Typed graph ids, `Label:id`, because `id` is unique per label only: `Host:lab-db-01`,
`Team:Database team`, `Agent:002`, `Rule:5712` (Rule ids are integers),
`Technique:T1110.001`, `Tactic:TA0006`, `Mitigation:M1036`,
`Runbook:runbooks/ssh-bruteforce`. Alerts have no entity ids (there are 1678 of them;
the text corpus aggregates them per host and day). Cards and answers use the same ids:
answers cite them in square brackets, and every card lists the ids it describes.

## Gold Cypher conventions

- Read-only: `MATCH … RETURN`, no writes (it runs in a READ transaction anyway).
- Every row has exactly two columns:
  - `answer`: what a correct answer must contain: a string or number, or a list of
    them when one answer has several parts (`[h.id, t.id]` for "which host and which
    team");
  - `entity_ids`: the ids of the nodes on the path that proves this row, alerts
    excluded (for "which teams own hosts with credential-access alerts": the team,
    the hosts, the rules, the techniques, the tactic).
- `ORDER BY` so the gold is the same on every run.
- No rows = the data cannot answer the question. Use this for the `unanswerable`
  type: the query must be the natural one for the question and return nothing (a host
  that does not exist; alerts of a host without an agent). `kg gold` rejects an
  `unanswerable` question whose query returns rows, and any other question whose
  query returns none.
- Sensemaking: the query returns the evidence behind the key points (one row per
  technique, finding or status), so `gold_entity_ids` covers what a good answer draws
  on and recall@k can be measured. `UNION ALL` inside `CALL { … }` joins several
  kinds of evidence (see `sm-2`).
- Use the property values of the graph (`docs/ontology.md`): `Host.should_be_monitored`,
  `Agent.status`, `Alert.timestamp` (UTC, `…Z`), `Rule.level`, `Tactic.name`, …

## Fairness: answerable from the corpus

Every gold entity id must be described by at least one card
(`(:Card)-[:DESCRIBES]->(entity)`, i.e. it is in some card's `entity_ids`). The cards are
the text corpus every text-based strategy shares (111 cards: the lab's hosts, teams,
agents and alert activity, the rules that fired and their parents, the techniques they
detect with their tactics and mitigations, the runbooks;
[D15](../docs/decisions.md#d15-text-corpus-deterministic-cards-generated-from-the-graph)).
A question about a node outside that scope (a technique no fired rule detects, a threat
group) would measure the corpus, not retrieval, so it is not fair to the vector
baseline.

`kg gold` prints `! described by no card` under such a question, and `kg gold --check`
exits 1 and names it. Unanswerable questions have no gold entities and always pass.
Aggregations over alerts pass when their host or rule is described (the activity cards
hold the counts per host and day).

## Question types

| Type | What it needs | Dev examples | Scored by |
|---|---|---|---|
| `single-hop` | one relationship from a named entity | team of a host; technique of a rule | `set` |
| `multi-hop` | a path of 3+ relationships, joining facts that sit in different cards | teams owning hosts with Credential Access alerts; hosts and owners for a runbook's rules | `set` |
| `aggregation` | counting, summing or ranking over many alerts or nodes | total alerts on a host (`numeric`); most frequent rule and its count (`set` of one [rule, count] row) | `numeric` / `set` |
| `coverage-gap` | what is *missing*: a node without an expected relationship | monitored host without an agent; detected technique without a runbook | `set` |
| `unanswerable` | looks answerable, but the data has no answer (gold: no rows) | owner of a host that does not exist; attackers of a host without alerts | `decline` |
| `sensemaking` | an open question over the whole lab, answered with themes, not one list | main attack themes; monitoring and runbook coverage and its gaps | `key-points` |

Sensemaking is what GraphRAG's Global and DRIFT search were designed for ("global
sensemaking questions", Edge et al., arXiv:2404.16130, D27), so the benchmark tests
them there too, not only on fact lookups.

### Writing sensemaking questions

- Ask about the lab as a whole ("what are the main …", "how well is … covered"), not
  about one entity.
- Write 4–6 `gold_key_points`, each one short statement that a good answer makes,
  with the ids that pin it down: "Privilege escalation through sudo: unauthorized or
  failed sudo attempts (T1548.003) on lab-web-01 and lab-jump-01."
- Every key point must follow from the rows of the question's `gold_cypher` (or from
  card text you can point to in `notes`); check them against `kg gold`'s output.
- When a key point lists evidence, say how much of it an answer must name ("an answer
  that names some of them correctly covers this point"), or the judge will expect all.
- An answer is correct when it covers at least 75 % of the key points (4 of 5).

Guidelines for every type:

- Ask like an analyst would; don't copy card wording.
- Mix names and ids: some questions name entities by id (`rule 5712`), some by
  description ("sshd brute force with a non-existent user").
- Keep `answer` values short and literal: ids, names, numbers. A correct answer must
  give every value and nothing else, so prefer `T1110` over a long technique name.
- For `unanswerable`, make the trap plausible (`lab-backup-01` exists, but has no
  alerts; other hosts do).
- Note the expected difficulty or trap in `notes`.

## Adding questions

1. Add one JSON line per question to `questions/test.jsonl` (teammates) or
   `questions/dev.jsonl` (tuning), with the keys above; `gold_entity_ids: []`,
   `gold_answer: []`, and `gold_key_points: []` unless the type is `sensemaking`.
2. Try `gold_cypher` in Neo4j Browser first: it must return `answer` and `entity_ids`.
3. Fill the gold and check both splits:

   ```bash
   uv run kg gold          # runs gold_cypher, writes the gold fields of dev and test
   uv run kg gold --check  # writes nothing; exit 1 on a schema problem, stale gold, a
                           # gold entity without a card, dev/test overlap, or a test
                           # file that changed after the freeze; counts per type
   ```

4. When the test set is complete and `--check` passes: `uv run kg eval freeze` and
   commit `test.jsonl` with `test.manifest.json`.

Aim for a balanced test set: ~10–12 questions per type (≈ 70 in all) gives 95 %
intervals of roughly ±25 points per type and ±10–12 points overall; 2 per type (dev)
only shows whether the pipeline works.

## Running a benchmark

```bash
uv run kg bench --split test --strategies all --dry-run         # what would run, cost
uv run kg bench --split test --strategies vector,hybrid,hybrid-no-text2cypher,hybrid-no-expansion,graphrag-local,graphrag-global --max-usd 30
uv run kg bench --split test --strategies graphrag-drift --subset 20 --seed 1 --max-usd 7
uv run kg report                                                 # newest bench-* directory
```

- Strategies: `vector`, `hybrid`, the two hybrid ablations `hybrid-no-text2cypher`
  (linking + expansion, no generated Cypher) and `hybrid-no-expansion` (0 hops), and
  `graphrag-local`, `graphrag-global`, `graphrag-drift` (need `uv sync --extra
  msgraphrag`; Global and DRIFT run on Gemini only). `all` = every one of them.
- Every strategy answers the same questions, question by question; each writes one
  JSON line per question to `results/bench-<date>/<strategy>-<backend>.jsonl`
  (`bench-<date>-dev/` for dev; `--out DIR` to choose).
- **Resuming**: run the same command with the same `--out` directory; finished
  questions are skipped. A file's rows must share the run settings (split, question
  file SHA-256, subset, thinking level, judge version); `kg bench` refuses to mix
  them, so use a new directory after changing one of these.
- **`--subset N --seed S`**: a stratified, seeded sample of N questions by type (every
  type at least once), for graphrag-drift at ~$0.23 a question. The report compares
  strategies paired on the questions they share, so a DRIFT subset is compared with
  hybrid on those questions only.
- **Budget**: a run with Gemini calls needs `--max-usd`. The dry run estimates each
  strategy from measured per-question costs (the smoke run, D27; the dev calibration,
  D30) plus the judge's; the run refuses to start when the upper estimate is above
  `--max-usd`, and
  stops before a question whose upper estimate could take the spend past it (run again
  to resume).
- `--backend local` answers with the local model (free; not for Global/DRIFT); the
  judge still runs on Gemini unless `--no-judge`.
- `--no-judge`: no LLM judge (free apart from the answers): correctness is the
  automatic `contains` check, no faithfulness.

`kg report [DIR]` reads the JSONL files (no LLM) and writes `REPORT.md` and the two
figures into the directory: overall and per-type tables with 95 % bootstrap intervals,
hybrid against each strategy (exact McNemar test on the shared questions, Holm
correction), cost and latency against accuracy, and a per-question matrix. The same
files give the same report, byte for byte.

## What it costs

Gemini `gemini-4-hydrogen` at list price ($1.50 / $7.50 per 1M input / output tokens,
thinking billed as output), thinking low. Per question, mean (max), as the dry run
uses them:

| strategy | answer | judge |
|---|---:|---:|
| vector | $0.0145 (0.0219), dev calibration | $0.0166 (0.0377), dev calibration |
| hybrid | $0.0172 (0.0304), dev calibration | $0.0147 (0.0294), dev calibration |
| hybrid-no-text2cypher | as vector (one answer call; not measured) | as vector |
| hybrid-no-expansion | as hybrid (two calls; not measured) | as hybrid |
| graphrag-local | $0.0108 (0.0154), smoke run | as vector |
| graphrag-global | $0.0384 (0.0452), smoke run | ~$0.036 (estimate: ~18K-token evidence) |
| graphrag-drift | $0.2304 (0.2592), smoke run | ~$0.050 (estimate: ~24K-token evidence) |

The smoke run (D27) had no sensemaking question; on dev, sensemaking answers cost
about 50 % more than the mean. A full test run of 70 questions with the six cheaper
strategies and DRIFT on a 20-question subset: **~$22 expected** (answers ~$12.5, judge
~$9.5), upper bound ~$36; ~$12.5 with `--no-judge`. Run `--dry-run` for the current
numbers. `kg judge-check` (75 labels) costs ~$0.29.

## Scores

Every row records which scorer decided `correct` (`scorer`), and the automatic check of
`kg eval` as `correct_contains` for comparison.

- **set** (single-hop, multi-hop, coverage-gap; aggregations with a non-numeric row):
  the judge lists the values the answer gives as its answer (`items`; ids, names,
  numbers as written; for "which X and which Y" one item per row). It sees the question
  and the answer only, not the gold and not the context. The comparison is
  deterministic: every gold row must be matched by an item that contains all of the
  row's values as whole tokens (`T1110` does not match `T1110.001`), and every item must
  match a gold row: **an extra item makes the answer wrong** (exact set match).
- **numeric** (one number, e.g. a count): one item whose number equals the gold.
- **decline** (unanswerable): the answer asserts no answer to what was asked. A decline,
  or a correction of a false premise ("there is no such host"), is correct even when it
  explains itself with facts from the data (other hosts, the alerts that do exist); it is
  wrong when it gives a value for what was asked (a person, an owner, an IP, a time, a
  host that fits), hedged or not. The judge's `decline.md` decides this from the
  question and the answer alone (D33). An answer that is exactly "not found in the data"
  (or GraphRAG's canned no-data reply) needs no judge call.
- **key-points** (sensemaking): the judge marks each gold key point covered or not
  (with a quoted reason); correct when ≥ 75 % are covered.
- **contains** (no judge, or the judge failed twice): every gold value appears in the
  answer as a whole token, or "not found in the data" for unanswerable questions. It
  misses extra, wrong items.

Retrieval and grounding, per question:

- **recall@k**: the share of `gold_entity_ids` that appear in the entity ids of the k
  context items (cards or fact blocks). It measures retrieval, independent of the LLM.
- **precision@k**: the share of the k items that hold at least one gold entity.
  Both are undefined for questions without gold entities (unanswerable).
- **faithfulness**: the judge splits the answer into factual claims and marks each one
  supported or not by the context the strategy gave its answering model (for
  graphrag-global/-drift, which answer through graphrag's own calls: the reports, card
  texts and descriptions their search read, up to 24K tokens); the score is the share
  supported, undefined for an answer without claims. Each claim is kept in the row.
- **citations_in_context** (deterministic): no id the answer cites is outside its
  context.
- Also recorded: k, prompt / output / thinking tokens, the Text2Cypher (or graphrag
  pre-answer) share, LLM calls, Gemini cost, latency, and the judge's own calls, tokens
  and cost under `judge` (counted apart from the strategy's).

## The judge

`gemini-4-hydrogen`, thinking low, replies constrained to a JSON Schema; prompts in
`judge/` (`judge_version` in every row pins the model, the thinking level and the
SHA-256 of the prompts). Changing a prompt changes the version, so a new run directory
is needed. Its agreement with hand labels (`uv run kg judge-check --max-usd 0.80`, run
on 2026-12-01 with the decline prompt, 75 labels,
[results](results/judge-check-2026-12-01-hydrogen.json)): correctness 64/65 (Cohen's
κ 0.97; the 57 labels of stage 3: 56/57, the 8 decline labels of D33: 8/8; the automatic
`contains` check: 57/65, κ 0.75), faithfulness 10/10, $0.29. The one miss counted a team
the answer named only as context as one of its answers: the extraction errs on the
strict side (D30). `--judge-model gemini-3.1-flash-lite` (thinking minimal, a tenth of
the cost) was tried and not adopted: it rewrote a false claim into the true one while
splitting the answer into claims (D34).

## `kg eval`: single runs

The tuning tool of stages 2a–2c, one strategy and one file, automatic scoring only:

```bash
uv run kg eval ../eval/questions/dev.jsonl --dry-run           # retrieval only: sizes, cost
uv run kg eval ../eval/questions/dev.jsonl --strategy hybrid   # + --no-text2cypher / --no-expansion
uv run kg eval ../eval/questions/dev.jsonl --backend local --ids sh-1,mh-1,un-2
```

It writes `results/<set>-<variant>-<backend>.json` (see `RESULTS.md` for the smoke
runs) and also refuses an unfrozen or changed test file.
