# Final pitch demo (5 minutes)

What the audience sees: one assistant that answers live questions from Wazuh and
questions that need joins across the lab from the knowledge graph, shows where every
graph answer comes from (cited entity ids, the generated Cypher, the subgraph in Neo4j
Browser), and says so when the data cannot answer.

Tested end to end on 2026-12-01 against the running playground (its HTTP API, one
session, the same server the browser tab uses), Gemini `gemini-4-hydrogen`, the main
graph. Times are the agent's whole turn as measured from the client; the graph part
(kg_mcp) is in brackets. Gemini's latency varies: the ranges are over the two or three
runs of each step that day. The rehearsal column is the run of 2026-12-03 in the browser,
after a warm-up question.

| Step | What | Rehearsal 12-03, warm | Final run 12-01 | Range 12-01 | Cost |
|---|---|---|---|---|---|
| 1 | live alerts (wazuh_mcp) | ~4 s | 4.7 s | 4.7–11.2 s | ~$0.005 |
| 2 | multi-hop (graph) | ~14 s | 24.6 s (16.7 s) | 21.7–24.6 s | ~$0.022 |
| 3 | coverage gap (graph) | ~20 s | 20.7 s (12.2 s) | 14.8–20.7 s | ~$0.024 |
| 4 | decline (graph) | ~16 s | 26.7 s (22.7 s) | 18.3–26.7 s | ~$0.022 |
| 5 (optional) | switch kg_mcp to the local model / back | | 4 s / 4 s | | $0 |
| 5 (optional) | step 2 again on `wg-qwen9b` | | 27.0 s (21.2 s) | | ~$0.005 (classifier) |

**The first graph answer after a start is slow:** ~60 s in the rehearsal, 55.8 s of it
retrieval. Warm runs took 10–14 s; step 3 can take about 20 s. So ask one graph question
before the pitch (see below).

Steps 1–4 are 54 s of waiting at the rehearsal's timings and 77 s at those of 12-01 (+35
s with step 5), so the 5 minutes leave more than 3 minutes to talk. Setup outside the 5
minutes: `scripts/demo-up.sh` 54 s from cold (46 s with Neo4j already up), playground
ready in 3 s, `scripts/demo-down.sh` 21 s.

## Before the pitch (not part of the 5 minutes)

```bash
scripts/demo-up.sh          # lab, wazuh_mcp :8020, Neo4j :7687, kg_mcp :8040, fresh alerts, health table
```

All required rows of the health table must be ✅ (the graph is loaded with
`kg load all --offline` only on a machine where it is not built yet). Then, in two VS
Code terminals:

```bash
cd asset_agent && uv run asset-agent                 # terminal 1 (A2A, :8030)
cd agent && agents-cli playground --port 8502        # terminal 2
```

- Browser tab 1: http://127.0.0.1:8502, select `wazuh_agent`, new session.
- Browser tab 2: http://127.0.0.1:7474 (Neo4j Browser), log in as `neo4j` with
  `NEO4J_PASSWORD` from `kg/.env` (do not show the file). The link in a graph answer opens
  a **new tab that needs a login**, so log in beforehand, in the same browser that shows
  the playground.
- **Warm-up, at least 5 minutes before the pitch:** ask one graph question, for example
  step 2, and wait for the answer (~60 s the first time). Then start a new session.
- Optional local-model step: load the model and keep it loaded for 30 minutes.
  `ollama ps` only lists loaded models, it does not load one.

  ```bash
  ollama run --keepalive 30m wg-qwen9b ""
  ollama ps                                # wg-qwen9b is listed
  ```
- Close other tabs; zoom the playground to ~125 %.
- For a recording in Edge: turn off the mini menu that pops up on selected text (search
  for "mini menu" in `edge://settings`). It covered text in the rehearsal's recording.

## Script

Each step: type the question into the playground, then point at the reply and the
Events panel (the `route_intent: …` and `kg_mcp ask_graph: …` thoughts).

### 0:00 — What it is (30 s, no typing)

A read-only assistant for a Wazuh lab. One LLM call classifies the question; code
decides the route: live Wazuh tools, the runbook bundle, the asset inventory over A2A,
or — new — the knowledge graph (Neo4j: ATT&CK, Wazuh rules, runbooks, hosts, teams,
alerts) through `kg_mcp`, which runs the GraphRAG strategy that won the benchmark
(hybrid, 80 % on 35 test questions).

### 0:30 — 1. A live question (live Wazuh, not the graph)

> Show alerts of level 10 or higher from the last 24 hours

- Expect: a table of sshd brute-force alerts (rules 5712 / 5763) on `lab-web-01` from
  `203.0.113.45`, from the last 24 h (`demo-up.sh` generated them).
- Point at: Events → `route_intent: ran list_alerts(since=24h, min_level=10)`. A time
  window means live data, so the graph (a 2026-11-18 snapshot) is not asked.

### 1:15 — 2. A multi-hop graph question

> Which hosts raised alerts of rules covered by the SSH brute-force runbook, and which teams own those hosts?

- Expect (tested answer): `lab-web-01` (243 alerts), owned by Web Platform team;
  `lab-jump-01` (131 alerts), owned by Infrastructure team.
- Point at, in order:
  1. Events → `route_intent: ran graph_question() + kg_mcp ask_graph` and
     `kg_mcp ask_graph: hybrid on gemini-4-hydrogen, Cypher rows, 2 LLM calls, … $0.018`.
  2. The answer block: **model output**, shown as it came, with `[Host:…; Team:…]`
     citations; **Cited entities** lists them.
  3. **Generated Cypher**: runbook → `COVERS` → rule ← `TRIGGERED_BY` ← alert →
     `RAISED_ON` → host → `OWNED_BY` → team, four hops in one query; it passed the guard
     (read-only, `LIMIT 50`, 5 s timeout) and returned 2 rows.
  4. Click **open the cited entities and their relationships** → Neo4j Browser opens
     with the query in the editor → press Run. Expected view (the same query run through
     the Neo4j driver here; the Browser itself was not clicked): 7 nodes — the runbook, both
     hosts, both teams and T1110 / T1021.004 (named in the question): `OWNED_BY` host →
     team, `COVERS` runbook → T1110, and virtual `ALERTS` links from each host to the
     runbook (243 / 131, the same counts as the answer) and to the techniques.
- Say: the assistant only shows this; it never runs the Cypher or reads the answer.

### 2:30 — 3. A coverage gap

> Which ATT&CK techniques are detected by rules that fired in the lab but are not covered by any runbook, either directly or through their parent technique?

- Expect (tested): 9 techniques — T1021, T1021.004, T1055, T1070.004, T1078, T1136, T1485,
  T1565.001, T1595.002.
- Point at: the Cypher's two `NOT EXISTS { … }` subqueries (no runbook on the technique,
  none on its parent) — a gap no single tool call or vector search shows.
- If asked why T1110.001 (Password Guessing) is not listed, although its rules fired: a
  runbook for a parent technique covers its sub-techniques (`SUBTECHNIQUE_OF`), and the
  SSH brute-force runbook covers the parent T1110.
- Optional: open its Browser link (9 technique nodes, no links between them: none of
  them is covered, which is the point).

### 3:30 — 4. A question the data cannot answer

> Which analyst investigated the brute-force alerts on lab-jump-01?

- Expect (tested): the answer block says `not found in the data`, a line "The knowledge
  graph has no answer to this", **Cited entities: none**. The generated Cypher was
  `RETURN null AS analyst LIMIT 0`: the model saw there is no analyst in the schema.
- Say: the graph has hosts, teams, alerts, rules and runbooks, not who worked on them;
  the assistant says so instead of guessing.

### 4:15 — 5. Optional: the same graph question on the local model

In a terminal (4 s; the playground keeps running, kg_mcp has no sessions to lose):

```bash
scripts/kg-mcp.sh up local
```

Ask step 2 again. Tested: the reply says `wg-qwen9b`, $0.0000; it found the right two
hosts, but its Cypher reversed `TRIGGERED_BY` and returned no rows, so it said the teams
are "not found in the data" — a partial, honest answer, and the benchmark's picture
(local 51 % vs Gemini 80 %, D35). Then:

```bash
scripts/kg-mcp.sh up gemini
```

(Only kg_mcp's two calls switch; the classifier stays on Gemini. For a fully local
assistant, start the playground with `LLM_BACKEND=local` too.)

## After the pitch

```bash
scripts/kg-mcp.sh up gemini   # if the local model was switched on
ollama stop wg-qwen9b         # if it was preloaded: frees the GPU memory
scripts/demo-down.sh          # stops playground, asset_agent, kg_mcp, wazuh_mcp, Neo4j, lab (data kept)
```

## If something goes wrong

| Symptom | Cause | Fix |
|---|---|---|
| "I couldn't get that from the knowledge graph … not reachable" | kg_mcp not running | `scripts/kg-mcp.sh up` |
| "… embedding model: Ollama …" | Ollama stopped | start Ollama, ask again |
| A graph question is answered with a live table (or the reverse) | the classifier picked the other route | rephrase: "across the whole recorded history" for the graph, "in the last 24 hours" for live data |
| Browser link opens the login form | not logged in to Neo4j Browser in this browser | log in, click the link again |
| The first graph answer takes about a minute | no warm-up question since the start | wait; the next ones are faster |
| Gemini 429 / 503 message | quota or overload | wait a minute; the classifier and kg_mcp retry 429/503 three times |
