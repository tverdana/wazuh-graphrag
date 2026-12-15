# wazuh-assistant: a read-only SIEM assistant with GraphRAG over a Wazuh lab

A read-only assistant for a local Wazuh 4.14.9 lab, built for the course *Data Mining
and Knowledge Discovery* (NTUST). It answers an analyst's questions from live Wazuh
data, a runbook bundle, an asset-inventory agent (A2A) and a Neo4j knowledge graph of
MITRE ATT&CK, Wazuh rules, runbooks, hosts, teams and alerts.
**Result:** on 35 frozen test questions, graph retrieval with entity linking and guarded
Text2Cypher (*hybrid*) answers **80 %** correctly [95 % CI 66–91], against 43 % for
vector RAG and 23–40 % for Microsoft GraphRAG on the same facts, at $0.019 a question.
Full write-up: **[docs/results.md](docs/results.md)**.

**Team:** Anatolii Tverdovskyi, Taufiq Maulana Firdaus, Tran Thanh Phuc.

> Lab only. Nothing here is meant to connect to a real or production Wazuh: the MCP
> server refuses non-lab hosts, every port is bound to 127.0.0.1, and the assistant
> cannot change anything.

## Results

The test benchmark ([REPORT.md](eval/results/bench-2026-12-01/REPORT.md), every answer
read in [REVIEW.md](eval/results/bench-2026-12-01/REVIEW.md)): the same 111-card corpus,
the same 5 000-token context budget per LLM call and the same answer model
(`gemini-4-hydrogen`) for every strategy; an LLM judge extracts the answer's items and
the score is computed in code.

| strategy | accuracy [95 % CI] | $ / question | latency (mean) |
|---|---|---:|---:|
| **hybrid**: entity linking + 2-hop expansion + guarded Text2Cypher | **80 %** [66–91] | 0.0186 | 15.7 s |
| vector RAG | 43 % [26–60] | 0.0146 | 6.7 s |
| GraphRAG DRIFT (20-question subset) | 40 % [20–60] | 0.2566 | 69.8 s |
| GraphRAG Local | 34 % [20–49] | 0.0126 | 8.6 s |
| GraphRAG Global (root communities) | 23 % [9–37] | 0.0475 | 18.2 s |
| hybrid without Text2Cypher | 49 % [31–66] | 0.0126 | 8.4 s |
| hybrid without expansion | 83 % [69–94] | 0.0114 | 15.5 s |
| hybrid on a local `qwen3.5:9b` | 51 % [34–69] | 0 | 9.9 s |

Hybrid is significantly better than vector RAG and all three GraphRAG modes (exact
McNemar, Holm-corrected). The DRIFT comparison loses significance once the judge's known
errors are corrected. The worked example, ablations, judge validation, sensitivity
analysis and limitations are in [docs/results.md](docs/results.md).

## Data and ontology

| page | what it answers |
|---|---|
| [docs/dataset.md](docs/dataset.md) | What is in the graph: seven sources, cleaning rules, counts (7262 nodes, 17198 relationships, 1678 alerts) and the exploratory analysis |
| [docs/ontology.md](docs/ontology.md#conceptual-model-owl) | How it is modelled: the ontology of the graph and its OWL 2 layer (17 classes, property chains, a worked inference, checked with owlrl and HermiT) |
| [docs/graph-ml.md](docs/graph-ml.md) | Which runbook coverage is missing: link prediction over rules, techniques and runbooks, with candidate edges for a person to review |
| [docs/rag-vs-graphrag.md](docs/rag-vs-graphrag.md) | Why the graph helps: vector RAG and the hybrid on the same five questions, with the retrieved evidence |
| [docs/results.md](docs/results.md) | How well it works: the benchmark of all strategies on 35 frozen questions, with statistics, ablations, cost and limitations |

## Figures

All figures are 1920 × 1080 PNGs in [docs/figures/](docs/figures/). The diagrams have
their Mermaid source (`.mmd`) next to them; its header names the files each number comes
from.

- [architecture.png](docs/figures/architecture.png): the assistant, its MCP and A2A servers, the lab and the graph
- [question-path.png](docs/figures/question-path.png): one multi-hop question (mh-4) as a path in the graph, with the source of each node
- [hybrid-steps.png](docs/figures/hybrid-steps.png): how the hybrid answers the same question, with the generated Cypher
- [etl.png](docs/figures/etl.png): from the sources through the loaders into Neo4j, and everything that reads it
- [inference-example.png](docs/figures/inference-example.png): what OWL reasoning adds to one alert
- [read-only-layers.png](docs/figures/read-only-layers.png): the read-only guarantees, from the analyst to the data
- Earlier figures: [pipeline](docs/figures/pipeline.png), [ontology](docs/figures/ontology.png),
  [class hierarchy](docs/figures/ontology-hierarchy.png), [OWL model](docs/figures/ontology-model.png),
  [accuracy](docs/figures/accuracy_ci.png), [accuracy by type](docs/figures/accuracy_by_type.png),
  [cost vs accuracy](docs/figures/cost_vs_accuracy.png), [dataset](docs/figures/eda.png),
  [graph ML](docs/figures/graph-ml.png)

## Architecture

The same diagram laid out for a slide: [architecture.png](docs/figures/architecture.png).

```mermaid
flowchart LR
  user([Analyst<br/>playground :8502])

  subgraph agent["wazuh_agent (ADK 2.x Graph Workflow)"]
    direction TB
    prep[prepare_input] --> cls["classify_intent<br/>(the agent's only LLM node, Gemini)"]
    cls --> route["route_intent<br/>(code guards)"]
    route --> tools["tool nodes<br/>list_agents · list_alerts · alert_stats<br/>explain_rule · sca_summary"]
    route --> kn[knowledge]
    route --> a2an["host_info · coverage_gap"]
    route --> gq["graph_question"]
    route --> cr["clarify · refuse"]
    tools --> resp["respond<br/>(code formatter)"]
    kn --> resp
    a2an --> resp
    gq --> resp
    cr --> resp
  end

  subgraph mcp["wazuh_mcp :8020 (MCP, Streamable HTTP)"]
    mt["7 read-only tools"]
  end

  subgraph lab["Wazuh lab (docker, 127.0.0.1)"]
    api["manager API :55000<br/>user assistant_api_ro"]
    idx["indexer :9200<br/>user assistant_idx_ro<br/>wazuh-alerts-*"]
    ag1["lab-web-01 (active)"]
    ag2["lab-db-01 (disconnected)"]
    ag3["lab-jump-01 (active, SSH bastion)"]
    ag1 --> api
    ag2 -.-> api
    ag3 --> api
    api --> idx
  end

  okf[("knowledge/<br/>OKF v0.2 bundle<br/>runbooks · ADRs")]
  asset["asset_agent :8030<br/>A2A server, inventory.json"]

  subgraph kgs["knowledge graph"]
    kgm["kg_mcp :8040 (MCP)<br/>ask_graph, read-only<br/>hybrid: linking · expansion<br/>· guarded Text2Cypher · answer"]
    neo[("Neo4j :7687 / Browser :7474<br/>ATT&CK · Wazuh rules · runbooks<br/>teams · hosts · agents · alerts (snapshot)")]
    kgm -->|"ReadOnlyGraph<br/>(READ sessions)"| neo
  end
  llm["Gemini (or Ollama wg-qwen9b<br/>with LLM_BACKEND=local)"]
  ollama["Ollama :11434<br/>qwen3-embedding:0.6b"]

  user <--> agent
  tools -->|MCP| mt
  kn -->|MCP list/read_knowledge| mt
  a2an -->|MCP list_agents| mt
  mt -->|GET only| api
  mt -->|_search only| idx
  mt --> okf
  a2an -->|"A2A (RemoteA2aAgent)"| asset
  tools -.->|"list_agents: owner/role"| asset
  gq -->|"MCP ask_graph<br/>(the user's own words)"| kgm
  kgm -->|"Text2Cypher + answer"| llm
  kgm -->|"entity linking"| ollama
```

The agent has one LLM node, `classify_intent`. Routing, tool calls and reply formatting
are code. A graph question goes, in the user's own words, to `kg_mcp`, which runs the
benchmarked hybrid strategy and returns the answer with its cited ids, the Cypher and a
Neo4j Browser link. The knowledge graph and its benchmark pipeline:
[pipeline](docs/figures/pipeline.png), [ontology](docs/figures/ontology.png)
([docs/ontology.md](docs/ontology.md)).

| component | directory | what it is |
|---|---|---|
| Wazuh lab | [`lab/`](lab/README.md) | official wazuh-docker single-node v4.14.9, cloned unmodified at a pinned commit by `lab/lab.sh setup`; 3 agents, an alert generator, 9 scripted scenarios, read-only identities |
| MCP server | [`wazuh_mcp/`](wazuh_mcp/README.md) | FastMCP, Streamable HTTP :8020, 7 read-only tools with structured output |
| Assistant | [`agent/`](agent/README.md) | ADK 2.x Graph Workflow scaffolded with agents-cli; playground :8502; eval in `agent/tests/eval/` |
| Inventory agent | [`asset_agent/`](asset_agent/README.md) | deterministic ADK Workflow behind `to_a2a()`, A2A JSON-RPC :8030 |
| Knowledge | [`knowledge/`](knowledge/index.md) | OKF v0.2 bundle: 5 runbooks, 5 ADRs, 2 reference concepts |
| Knowledge graph | [`kg/`](kg/) | Neo4j Community + APOC, ontology v1, ETL CLI `kg`, retrieval strategies, benchmark, report |
| Graph MCP server | [`kg_mcp/`](kg_mcp/README.md) | FastMCP, Streamable HTTP :8040, one read-only tool `ask_graph` (hybrid) |
| Benchmark | [`eval/`](eval/README.md) | questions (dev, frozen test), judge prompts and labels, results |
| Demo scripts | [`scripts/`](scripts/) | `demo-up.sh`, `demo-down.sh`, `kg-mcp.sh`; pitch script [docs/demo.md](docs/demo.md) |

Design decisions D1–D41 (models, ontology, retrieval, fairness rules, statistics, the
judge, the OWL layer, the analysis pages): [docs/decisions.md](docs/decisions.md).

### Security design

**Read-only in independent layers** ([ADR-0001](knowledge/decisions/adr-0001-read-only-assistant.md)):

| layer | mechanism | verified by |
|---|---|---|
| Identities | API user `assistant_api_ro`: a custom role with `*:read` policies only, `allow_run_as=false`. Indexer user `assistant_idx_ro`: action group `read` on `wazuh-alerts-*` only | `lab/lab.sh verify`: 17 curl checks, every write → 403 |
| MCP server | the HTTP clients have no write methods (API: GET on an allowlist of paths; indexer: `_search` only); every tool has `readOnlyHint=true` | `wazuh_mcp/tests/unit/test_read_only.py` |
| Agent | `route_intent` refuses write requests (delete, restart, change, block, run, …) in code before any tool runs, whatever the LLM classified | unit tests + eval `write_*` cases |
| Knowledge graph | `kg_mcp` reads Neo4j only through `kg.client.ReadOnlyGraph` (READ sessions; Neo4j Community has no read-only user, D4); generated Cypher passes a guard (text + `EXPLAIN` plan, `LIMIT 50`, 5 s timeout, D22) | kg_mcp unit and live tests (a write through its connection fails with `AccessMode`), guard tests |

**Alert text is untrusted data** ([ADR-0003](knowledge/decisions/adr-0003-untrusted-alert-text.md)).
Log lines, usernames, commands and file paths are written by monitored hosts, so
potentially by an attacker, and the lab plants prompt-injection payloads in real alerts.
The MCP server strips control characters and flags injection-looking text. The
classifier never sees tool output. Replies are rendered by code, with host text as
inert inline code. Graph answers are shown as model output in a code block, and their
Browser query is built by `kg_mcp` from validated ids, not by the model.

**Lab only** ([ADR-0004](knowledge/decisions/adr-0004-lab-only.md)). `wazuh_mcp`
refuses to start unless its URLs point to an allowlisted lab host. All ports bind to
127.0.0.1, TLS is verified, and secrets live only in gitignored files (`.env`,
`lab/admin.env`, `lab/readonly.env`, `kg/.env`, mode 600) and are never printed.
Known lab shortcuts: the Wazuh admin accounts keep the upstream demo passwords (used
only by the `lab/` bootstrap scripts), and agents enroll without a password.

## Quickstart A: the knowledge graph only (no lab)

For teammates: the whole graph builds from committed snapshots, with no Wazuh lab. Needs
Docker, [uv](https://docs.astral.sh/uv/) and [Ollama](https://ollama.com). The longer
guide for Windows (WSL2) and macOS, with a tour of the graph in Neo4j Browser, is
[docs/onboarding.md](docs/onboarding.md).

```bash
git clone https://github.com/tverdana/wazuh-graphrag.git && cd wazuh-graphrag
kg/kg.sh up                         # Neo4j on 127.0.0.1:7687; first run writes kg/.env
ollama pull qwen3-embedding:0.6b    # embedding model of the retrieval layer
cd kg && uv run kg load all --offline   # ATT&CK (downloaded, SHA-256 checked) + snapshots + cards
uv run kg stats                     # 7262 nodes, 17198 relationships
uv run kg validate                  # 0 of 11 rules violated
uv run kg findings                  # 11 findings (coverage gaps)
```

Neo4j Browser is at http://127.0.0.1:7474 (user `neo4j`, password in `kg/.env`).
To ask the graph, put `GEMINI_API_KEY=…` in a `.env` in the repository root
(see [.env.example](.env.example)):

```bash
uv run kg ask "Which team owns lab-db-01?" --strategy hybrid    # linking, expansion, Text2Cypher
uv run kg ask "Which team owns lab-db-01?"                      # vector RAG baseline
uv run kg ask "Which team owns lab-db-01?" --backend local      # Ollama wg-qwen9b (models/create.sh)
uv sync --extra msgraphrag && uv run kg ask "…" --strategy graphrag-local   # or -global, -drift
```

`kg ask` prints the answer with its cited ids, the retrieved context, tokens, cost and
latency; hybrid also prints the linked entities and the generated Cypher with what the
guard did with it. GraphRAG reads its own index, committed in `kg/msgraphrag/output/`
([docs/msgraphrag.md](docs/msgraphrag.md)).

## Quickstart B: the full assistant (lab, agent, demo)

Needs Docker, uv, `agents-cli` (`uv tool install google-agents-cli`), Ollama with
`models/create.sh` run once (`qwen3-embedding:0.6b` and the optional local model), about
6 GB of free RAM for the lab plus Neo4j's 1 GB heap and 512 MB page cache, and a `.env`
in the repository root with
`GEMINI_API_KEY` (copy [.env.example](.env.example); `agent/.env` is a symlink to it).

```bash
scripts/demo-up.sh     # lab + wazuh_mcp + Neo4j + kg_mcp in the background, fresh alerts, health table
```

The first run clones wazuh-docker at its pinned commit, generates certificates and the
read-only identities, and builds the graph if it is not there. Then start the two
interactive processes in two terminals:

```bash
cd asset_agent && uv run asset-agent                 # terminal 1: A2A server :8030
cd agent && agents-cli playground --port 8502         # terminal 2: open http://127.0.0.1:8502
```

```bash
scripts/demo-down.sh   # stops everything; lab and graph data are kept
```

The 5-minute pitch with its questions and timings is [docs/demo.md](docs/demo.md).
`scripts/kg-mcp.sh up local` switches graph answers to the local model (`up gemini`
switches back).

## Reproducing the results without LLM calls

Everything in [docs/results.md](docs/results.md) comes from committed files: the
benchmark rows (`eval/results/bench-2026-12-01/*.jsonl`), the hand review, the judge
check and GraphRAG's index. None of the commands below calls an LLM, and the report
needs neither Neo4j nor the lab.

```bash
cd kg
uv run kg report ../eval/results/bench-2026-12-01            # rewrites REPORT.md + 2 PNGs
git status --porcelain                                       # empty: byte-identical
uv run kg report ../eval/results/bench-2026-12-01 --numbers  # every number of docs/results.md
uv run kg report ../eval/results/bench-2026-12-01 --slides ../docs/figures   # Docker for the Mermaid diagrams
```

The analysis pages are generated the same way, from committed files; `eda` also needs the
pinned ATT&CK bundle, which it downloads once and checks by SHA-256:

```bash
uv run kg analysis eda                                       # docs/dataset.md + figures/eda*.png
uv run --extra analysis kg analysis graph-ml --offline       # docs/graph-ml.md + its figure
uv run kg analysis compare                                   # docs/rag-vs-graphrag.md
```

The graph behind the gold answers can be rebuilt on a throwaway Neo4j (other ports,
data on tmpfs) without touching a main graph:

```bash
scripts/throwaway.sh up                                  # from kg/; writes kg/.env.throwaway
KG_ENV_FILE=.env.throwaway uv run kg load all --offline
KG_ENV_FILE=.env.throwaway uv run kg corpus --check      # the 111 cards rebuild identically
KG_ENV_FILE=.env.throwaway uv run kg gold --check        # every gold answer of both splits reproduces
scripts/throwaway.sh down
```

Checked on 2026-12-01 on a fresh clone of commit 566cdc4. `kg report`, `--numbers` and
`--slides` left `git status` empty: the report, its two PNGs, the numbers and all five
slide figures were byte-identical. ATT&CK was downloaded and its SHA-256 checked. The
offline load took 25 s and built 7262 nodes and 17198 relationships. `kg validate`
reported 0 of 11 rules violated and `kg findings` 11 findings; `corpus --check` and
`gold --check` passed.

## Re-running the benchmark

The test run cost **$13.99** at Gemini list price: answers $9.24, judge $4.75. DRIFT
alone was $6.36 of it on 20 questions. It needs the graph (Quickstart A), the
`msgraphrag` extra, `GEMINI_API_KEY` and, for the local run, `models/create.sh`. Write
into a new directory: `bench-2026-12-01` is the frozen result, and `kg bench` resumes
whatever directory it is given.

```bash
cd kg && uv sync --extra msgraphrag
uv run kg bench --split test --strategies all --dry-run      # what would run, cost estimate
OUT=../eval/results/bench-rerun
uv run kg bench --split test --out $OUT --max-usd 30 \
  --strategies vector,hybrid,hybrid-no-text2cypher,hybrid-no-expansion,graphrag-local,graphrag-global
uv run kg bench --split test --out $OUT --strategies hybrid --backend local --max-usd 1
uv run kg bench --split test --out $OUT --strategies graphrag-drift --subset 20 --seed 1 --max-usd 7
uv run kg report $OUT
```

`--max-usd` is a hard cap: a run refuses to start when the dry run's upper estimate
is above it, and stops before a question that could exceed it. Gemini 504 errors end a
run; the same command resumes it. The test file is frozen (`eval/questions/
test.manifest.json`), and `kg bench` refuses a changed file. Details:
[eval/README.md](eval/README.md).

## Tests and the agent evaluation

| project | command | tests |
|---|---|---|
| wazuh_mcp | `cd wazuh_mcp && uv run pytest tests/unit` | 138 (+6 live: `-m live`) |
| agent | `cd agent && uv run pytest tests/unit` | 184 (fake Gemini, Ollama, MCP, A2A and kg_mcp) |
| kg_mcp | `cd kg_mcp && uv run pytest tests/unit` | 30 (+3 live, read-only, local model) |
| kg | `cd kg && uv run pytest tests/unit` | 465 (85 need the `msgraphrag`, `owl` or `analysis` extra and skip without it) |
| asset_agent | `cd asset_agent && uv run pytest` | 12 |
| lab | `lab/lab.sh verify` | 17 curl checks (reads 200, writes 403) |

kg's live tests (`-m live`, 104) write the graph they run on. Run them only against the
throwaway (`KG_ENV_FILE=.env.throwaway`), never with a plain `uv run pytest` in `kg/`.

The assistant itself is evaluated with agents-cli eval: 41 cases in five datasets,
LLM judges for quality and refusals, and code checks for routing, untrusted text,
citations, A2A enrichment and graph answers. On `gemini-4-hydrogen`, 33/33 of the
earlier cases and 8/8 graph cases pass every binary metric, with quality 4.98 of 5. The
graph cases were last re-run on the final kg_mcp in stage 6 (8/8, quality 5, $0.27).
Per-case tables, iterations and negative controls:
[agent/tests/eval/RESULTS.md](agent/tests/eval/RESULTS.md). Run it with
`agent/tests/eval/run_eval.sh [dataset ...]` (lab, both MCP servers and asset_agent up;
~$0.67 for all five datasets).

## License

Our code, docs and data are under the [MIT License](LICENSE). Third-party material keeps
its own license and is listed path by path in [NOTICE](NOTICE): the Wazuh ruleset data
(GPL-2.0), MITRE ATT&CK text (ATT&CK Terms of Use), the Microsoft GraphRAG prompts (MIT),
Google's agents-cli scaffold files (Apache-2.0) and a helper from ezstore (MIT). The full
texts are in [LICENSES/](LICENSES/), the details in
[docs/open-source-readiness.md](docs/open-source-readiness.md).

## Repository map

```
README.md              this file
LICENSE, NOTICE        MIT; third-party material and its licenses
LICENSES/              full texts of the third-party licenses
docs/
  results.md           results write-up for the final presentation
  figures/             slide figures (PNG) and Mermaid sources
  dataset.md           dataset: sources, cleaning, counts, EDA (generated)
  graph-ml.md          link prediction of missing runbook coverage (generated)
  rag-vs-graphrag.md   vector RAG vs hybrid on five questions (generated)
  data/                computed results behind graph-ml.md
  decisions.md         design decisions D1–D41
  ontology.md          ontology v1 of the knowledge graph
  msgraphrag.md        Microsoft GraphRAG setup and extraction quality
  onboarding.md        teammate guide (WSL2 / macOS, Neo4j Browser tour)
  demo.md              5-minute pitch script
  open-source-readiness.md   secrets scan, personal data, third-party licenses (report)
lab/                   Wazuh lab: compose include + override, agent config, scenarios, read-only identities
wazuh_mcp/             read-only MCP server over the lab (tools, clients, untrusted-text handling)
agent/                 wazuh_agent: ADK graph, formatting, A2A and kg_mcp clients, tests, agents-cli eval
asset_agent/           A2A inventory server
knowledge/             OKF v0.2 bundle: runbooks, ADRs, reference
kg/                    knowledge graph
  kg/                  ETL CLI `kg`, read-only client, retrieval strategies, bench, judge, report
  ontology/            schema, integrity rules, findings, Text2Cypher examples
  data/                snapshots (rules, runtime), cards corpus, source lock
  msgraphrag/          GraphRAG settings, prompts and committed index
  scripts/             throwaway Neo4j, vector smoke test
  tests/               unit and live tests
kg_mcp/                read-only MCP server over the graph (ask_graph)
eval/
  questions/           dev split and the frozen test split (+ manifest)
  judge/               judge prompts and hand labels
  incoming/            teammates' questions as received, triage
  results/             smoke runs, dev calibration, judge checks, bench-2026-12-01
models/                Ollama Modelfile and create.sh for the local model
scripts/               demo-up.sh, demo-down.sh, kg-mcp.sh, health.py
```
