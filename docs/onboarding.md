# Onboarding: the knowledge graph without a Wazuh lab

For teammates who work on the GraphRAG part (questions, retrieval, evaluation) and do
not run the Wazuh lab. You need Docker, about 3 GB of free RAM and 2 GB of disk. Nothing
here touches a real Wazuh.

## Wazuh in five lines

Wazuh is an open-source security monitoring platform. A Wazuh **agent** on each
monitored host collects logs, file changes and configuration checks and sends them to
the Wazuh **server** (the manager). The manager decodes each event and matches it
against about 4500 XML **rules**; a match is an **alert** with the rule id, a level
(0–16) and, for many rules, MITRE ATT&CK technique ids (rule 5712 → T1110 *Brute
Force*). Alerts are stored in the Wazuh **indexer** and shown in the dashboard.

What we take from it: structured fields only (rule id and level, time, host and agent,
validated source IPs and user names), never the raw log text, because a monitored host
(an attacker) writes that text. Official docs:
[components](https://documentation.wazuh.com/current/getting-started/components/index.html),
[rules and alerts](https://documentation.wazuh.com/current/user-manual/ruleset/index.html),
[MITRE ATT&CK mapping](https://documentation.wazuh.com/current/user-manual/ruleset/mitre.html).
Our graph's schema is in [ontology.md](ontology.md).

## Setup

**Windows:** do everything inside WSL2 Ubuntu. Install Docker Desktop and turn on
*Settings → Resources → WSL integration* for Ubuntu. Open the Ubuntu terminal and clone
into your Linux home (`~/…`), not under `/mnt/c` (slow, and file modes break). Install
Ollama inside Ubuntu as well (Linux script below), so `127.0.0.1:11434` works from WSL.

**macOS:** Docker Desktop, then Ollama from https://ollama.com/download (or
`brew install ollama`).

**Both:** git, Python 3 (any; `kg.sh` uses it to make a password), and
[uv](https://docs.astral.sh/uv/), which installs Python 3.12 and every package for you:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh        # uv
curl -fsSL https://ollama.com/install.sh | sh          # Ollama (Linux / WSL only)
```

Then (the repository is private; you need read access to `tverdana/wazuh-assistant`):

```bash
git clone https://github.com/tverdana/wazuh-assistant.git
cd wazuh-assistant
kg/kg.sh up                          # Neo4j 2026.10 + APOC on 127.0.0.1; first run writes kg/.env
ollama pull qwen3-embedding:0.6b     # embedding model, ~640 MB
cd kg
uv run kg load all --offline         # the whole graph from committed snapshots, ~1 min
uv run kg stats                      # total 7262 nodes, 17198 relationships
uv run kg validate                   # "0 of 11 rules violated"
```

`kg load all --offline` downloads MITRE ATT&CK 20.1 once (55 MB, checked against a
SHA-256), loads the Wazuh 4.14.9 rules and the lab's state of 2026-11-18 from
`kg/data/snapshots/`, the runbooks from `knowledge/`, and embeds 111 text cards with
Ollama. Running it again changes nothing. `kg/kg.sh down` stops Neo4j and keeps the
data; `kg/kg.sh up` starts it again.

**Neo4j Browser:** open http://localhost:7474/browser/ (on Windows, in your normal
Windows browser). Connect URL `neo4j://localhost:7687`, user `neo4j`, password: the
`NEO4J_PASSWORD` line in your own `kg/.env` (`grep NEO4J_PASSWORD kg/.env`). `kg.sh`
generated it randomly on the first `up`; the file is gitignored, so never commit or share
it.

## A guided tour (paste into Neo4j Browser, Ctrl+Enter / Cmd+Enter)

1. What is in the graph: nodes per label. Alerts are the runtime data, Cards the text
   corpus for retrieval; the rest is ATT&CK, the Wazuh ruleset and our runbooks.

   ```cypher
   MATCH (n) RETURN labels(n)[0] AS label, count(*) AS nodes ORDER BY nodes DESC
   ```

2. The ontology as a picture: every label and relationship type.

   ```cypher
   CALL db.schema.visualization()
   ```

3. One alert's story: the alert, the rule that fired, the ATT&CK technique the rule
   maps to, and the technique's tactic.

   ```cypher
   MATCH p = (:Alert)-[:TRIGGERED_BY]->(:Rule {id: 5712})-[:DETECTS]->(:Technique)-[:IN_TACTIC]->(:Tactic)
   RETURN p LIMIT 1
   ```

4. Alerts are many (1678), so look at them aggregated: alerts per host and rule.

   ```cypher
   MATCH (h:Host)<-[:RAISED_ON]-(a:Alert)-[:TRIGGERED_BY]->(r:Rule)
   RETURN h.id AS host, r.id AS rule, r.description AS description, count(a) AS alerts
   ORDER BY alerts DESC LIMIT 10
   ```

5. The estate: each host with its owning team and its Wazuh agent (lab-db-01's agent is
   disconnected on purpose).

   ```cypher
   MATCH (h:Host)-[:OWNED_BY]->(t:Team)
   OPTIONAL MATCH (h)-[:RUNS_AGENT]->(a:Agent)
   RETURN h.id AS host, h.criticality AS criticality, h.should_be_monitored AS monitored,
          t.id AS team, a.id AS agent, a.status AS status
   ORDER BY host
   ```

6. A coverage gap: a host that should be monitored but runs no agent. This is smoke
   question `cg-1`; `uv run kg findings` lists all the gaps.

   ```cypher
   MATCH (h:Host {should_be_monitored: true})
   WHERE NOT EXISTS { (h)-[:RUNS_AGENT]->(:Agent) }
   RETURN h.id AS host, h.role AS role
   ```

7. Runbooks and what they COVER: the rules (and techniques) each runbook handles.

   ```cypher
   MATCH p = (:Runbook)-[:COVERS]->() RETURN p
   ```

8. Rule hierarchy: correlation rule 5763 fires when its parent 5760 matched 8 times
   within 120 s (`CHILD_OF`, up to three levels up).

   ```cypher
   MATCH p = (:Rule {id: 5763})-[:CHILD_OF*1..3]->(:Rule) RETURN p
   ```

9. Multi-hop: which ATT&CK tactics the alerts on the SSH bastion map to
   (Host ← Alert → Rule → Technique → Tactic).

   ```cypher
   MATCH (:Host {id: 'lab-jump-01'})<-[:RAISED_ON]-(a:Alert)-[:TRIGGERED_BY]->(:Rule)
         -[:DETECTS]->(:Technique)-[:IN_TACTIC]->(ta:Tactic)
   RETURN ta.name AS tactic, count(DISTINCT a) AS alerts ORDER BY alerts DESC
   ```

10. The retrieval layer: a text card and the entities it DESCRIBES. Retrieval strategies
    and the eval use these typed ids (`Rule:5712`, `Technique:T1110`).

    ```cypher
    MATCH (c:Card {id: 'rule/5712'})-[:DESCRIBES]->(e)
    RETURN c.text AS text, collect(labels(e)[0] + ':' + e.id) AS describes
    ```

## Writing eval questions

The rules are in [eval/README.md](../eval/README.md); `eval/questions/dev.jsonl` is the
template. Your questions are the **test split**, `eval/questions/test.jsonl`: we never
tune retrieval code or prompts on them, and they are frozen before the first benchmark
run. In short:

1. Add one JSON line per question to `eval/questions/test.jsonl`: `id`, `type`,
   `question`, `gold_cypher`, `notes`, `"gold_entity_ids": [], "gold_answer": []`
   (never type those two by hand), and `"gold_key_points": []`. Six types:
   `single-hop`, `multi-hop`, `aggregation`, `coverage-gap`, `unanswerable`, and
   `sensemaking` (open questions about the whole lab, with 4–6 hand-written
   `gold_key_points`); ~10–12 per type.
2. Try the `gold_cypher` in Neo4j Browser first. It must return the columns `answer`
   and `entity_ids` (typed ids such as `'Host:' + h.id`).
3. Fill and check the gold (from `kg/`):

   ```bash
   uv run kg gold            # writes the gold fields of both splits (dev and test)
   uv run kg gold --check    # exit 1 if stale, unfair, a schema problem, or overlap with dev
   ```

   Fairness rule: every gold entity must be described by some text card, so the
   question is answerable from the data the corpus covers; `--check` names the
   question otherwise.

4. Commit on a branch and open a pull request. After review we freeze the set
   (`uv run kg eval freeze`); from then on `test.jsonl` does not change.

Ask like an analyst; don't run a retrieval strategy on your questions while you write
them.

## Asking the graph with your own Gemini key

1. Create a free API key at https://aistudio.google.com/apikey. The free tier includes
   `gemini-4-hydrogen` at no charge (Google may use free-tier prompts to improve its
   products; ours contain lab data only). Rate limits are per Google Cloud project and
   shown in AI Studio.
2. In the repository root: `cp .env.example .env`, set `GEMINI_API_KEY=` in it, then
   `chmod 600 .env`. `.env` is gitignored; never commit it or paste the key anywhere.
3. From `kg/`:

   ```bash
   uv run kg ask "Which team owns lab-db-01?"                     # one Gemini call
   uv run kg ask "Which rules fired most often on lab-jump-01?" --strategy hybrid   # two calls
   uv run kg eval ../eval/questions/dev.jsonl --dry-run            # retrieval only: sizes + cost estimate, no LLM call
   uv run kg eval ../eval/questions/dev.jsonl --ids sh-1,un-1      # answer and score two questions
   ```

`kg ask` prints the answer, the entity ids it cites, the retrieved context, tokens and
latency. Strategies: `vector` (default; the vector RAG baseline) and `hybrid` (links the
entities a question names, expands along the ontology, and lets the LLM write one
read-only Cypher query, which a guard checks before it runs; `kg ask` shows the query).
`kg eval` writes `eval/results/<set>-<strategy>-<backend>.json`; run `--dry-run` before a
full set (vector ≈ $0.013, hybrid ≈ $0.015 per question on Gemini). Without a key,
`--backend local` uses the local model (`models/create.sh` pulls qwen3.5:9b, ~6.6 GB; a
GPU with 8 GB helps).

## Appendix (optional): running the full Wazuh lab

Not needed for the graph work: the snapshots hold the lab state. To run it anyway (Linux
or WSL2 with Docker, ~6 GB of free RAM, `vm.max_map_count` ≥ 262144 for the indexer):

```bash
lab/lab.sh setup        # clones wazuh-docker v4.14.9, generates certificates, lab/admin.env
lab/lab.sh up           # manager, indexer, dashboard and three agents (lab-db-01 then stopped)
lab/lab.sh users        # read-only identities for the assistant -> lab/readonly.env
lab/lab.sh scenarios    # 9 scripted attack scenarios, ~7 min
lab/lab.sh down         # stop; data kept
```

Dashboard: https://localhost (self-signed certificate; the user and password are the
upstream demo defaults in `lab/admin.env`). With the lab up, `uv run kg load all` (no
`--offline`) reads the live lab instead of the snapshots. Details:
[lab/README.md](../lab/README.md).
