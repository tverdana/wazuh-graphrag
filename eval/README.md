# Benchmark questions

Question sets for comparing retrieval strategies (vector RAG, graph strategies, …) on
the same frozen data: the **snapshot graph** that `uv run kg load all --offline` builds
(Wazuh 4.14.9 rules, ATT&CK 20.1, runbooks, the lab state of 2026-11-18, 111 text
cards). Every strategy answers with the same prompt, the same 5000-token context budget
and the same backends ([docs/decisions.md](../docs/decisions.md), D17).

```
eval/
  questions/dev.jsonl       12 questions, 2 per type: the dev split and the template
  questions/test.jsonl      the test split (frozen by `kg eval freeze`)
  results/                  one JSON file per run (kg eval), plus RESULTS.md
```

## Question schema

One JSON object per line (JSONL), UTF-8, with exactly these keys:

| Key | Type | Written by | Meaning |
|---|---|---|---|
| `id` | string | you | unique in the file; prefix by type: `sh-`, `mh-`, `ag-`, `cg-`, `un-` |
| `type` | string | you | `single-hop`, `multi-hop`, `aggregation`, `coverage-gap` or `unanswerable` |
| `question` | string | you | what an analyst would ask, in plain English |
| `gold_cypher` | string | you | read-only Cypher on the snapshot graph that answers it (conventions below) |
| `gold_entity_ids` | list of strings | `kg gold` | sorted, unique entity ids from the gold rows |
| `gold_answer` | list | `kg gold` | the `answer` value of every gold row, in query order; `[]` = not answerable |
| `notes` | string | you | why the question is interesting, which path it needs, traps |

Write `gold_entity_ids: []` and `gold_answer: []` and let `kg gold` fill them; never
type them by hand.

Example (from `dev.jsonl`, gold filled):

```json
{"id": "sh-1", "type": "single-hop", "question": "Which team owns the host lab-db-01?",
 "gold_cypher": "MATCH (h:Host {id: 'lab-db-01'})-[:OWNED_BY]->(t:Team) RETURN t.id AS answer, ['Host:' + h.id, 'Team:' + t.id] AS entity_ids",
 "gold_entity_ids": ["Host:lab-db-01", "Team:Database team"], "gold_answer": ["Database team"],
 "notes": "Host -> Team. The host card states the owner."}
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

| Type | What it needs | Smoke examples |
|---|---|---|
| `single-hop` | one relationship from a named entity | team of a host; technique of a rule |
| `multi-hop` | a path of 3+ relationships, joining facts that sit in different cards | teams owning hosts with Credential Access alerts; hosts and owners for a runbook's rules |
| `aggregation` | counting, summing or ranking over many alerts or nodes | total alerts on a host over all days; most frequent rule |
| `coverage-gap` | what is *missing*: a node without an expected relationship | monitored host without an agent; detected technique without a runbook |
| `unanswerable` | looks answerable, but the data has no answer (gold: no rows) | owner of a host that does not exist; attackers of a host without alerts |

Guidelines:

- Ask like an analyst would; don't copy card wording, and don't check what the vector
  baseline retrieves while writing (that would tune the set to one strategy).
- Mix names and ids: some questions name entities by id (`rule 5712`), some by
  description ("sshd brute force with a non-existent user").
- Keep `answer` values short and literal: ids, names, numbers. A correct answer must
  contain every value, so prefer `T1110` over a long technique name.
- For `unanswerable`, make the trap plausible (`lab-backup-01` exists, but has no
  alerts; other hosts do).
- Note the expected difficulty or trap in `notes`.

## Commands

From `kg/`, with the snapshot graph loaded (`uv run kg load all --offline`):

```bash
uv run kg gold ../eval/questions/dev.jsonl            # run gold_cypher, write the gold fields
uv run kg gold ../eval/questions/dev.jsonl --check    # exit 1 if stale or a gold entity has no card
uv run kg eval ../eval/questions/dev.jsonl --dry-run  # retrieval only: context sizes, cost estimate
uv run kg eval ../eval/questions/dev.jsonl                       # Gemini, strategy vector
uv run kg eval ../eval/questions/dev.jsonl --backend local --ids sh-1,mh-1,un-2
uv run kg eval ../eval/questions/dev.jsonl --strategy hybrid     # + --no-text2cypher / --no-expansion
```

`kg eval` makes one LLM call per question with `vector` (Gemini ≈ $0.013 per question at
the full budget) and two with `hybrid` (the Cypher, then the answer; ≈ $0.015); run
`--dry-run` first. It writes `eval/results/<set>-<variant>-<backend>.json` (variant:
`vector`, `hybrid`, `hybrid-no-t2c`, `hybrid-no-expansion`): the run settings, a summary
and one row per question (answer, cited ids, retrieved item ids, gold, scores, tokens
with the Text2Cypher share, cost, latency, and for `hybrid` a `trace` with the linked
entities and the generated Cypher, its status and the reason for a rejection).

## Scores

- **correct** (automatic): for an answerable question, every value of `gold_answer`
  appears in the answer text, case-insensitive and as a whole token (`T1110` does not
  match `T1110.001`, `735` does not match `7350`); for an unanswerable one, the answer
  says "not found in the data". Read the answers too: the check does not catch extra,
  wrong items in a list or a correct value stated with a wrong claim.
- **recall@k**: the share of `gold_entity_ids` that appear in the entity ids of the k
  context items (cards). It measures retrieval, independent of the LLM. Not defined for
  unanswerable questions.
- Also recorded: cited ids (and cited ids that were in no context card), prompt /
  output / thinking tokens, Gemini cost, latency (retrieval, generation, total).
