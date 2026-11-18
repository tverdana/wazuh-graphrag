# Knowledge graph ontology v1

Schema of the Neo4j graph behind the GraphRAG assistant. The static layer (stage 1a)
holds MITRE ATT&CK Enterprise, the Wazuh ruleset of the lab manager and the OKF
runbooks. The runtime layer (stage 1b) holds the lab's state: teams, hosts, agents and
alerts, loaded from the lab or from a committed snapshot. The retrieval layer (stage
2a) holds text cards generated from the other two, with their embeddings.

- Constraints and indexes: [`kg/ontology/schema.cypher`](../kg/ontology/schema.cypher)
- Integrity rules Community cannot enforce: [`kg/ontology/validate.cypher`](../kg/ontology/validate.cypher)
- Security findings (coverage gaps): [`kg/ontology/findings.cypher`](../kg/ontology/findings.cypher)
- Labels and relationship triples in code: [`kg/kg/ontology.py`](../kg/kg/ontology.py)
- Text corpus (cards): [`kg/kg/corpus.py`](../kg/kg/corpus.py), [`kg/data/corpus/cards.jsonl`](../kg/data/corpus/cards.jsonl)

```mermaid
flowchart LR
  ThreatGroup -->|USES| Technique
  Technique -->|SUBTECHNIQUE_OF| Technique
  Technique -->|IN_TACTIC| Tactic
  Technique -->|MITIGATED_BY| Mitigation
  Rule -->|DETECTS| Technique
  Rule -->|CHILD_OF| Rule
  Runbook -->|COVERS| Rule
  Runbook -->|COVERS| Technique
  Alert -->|TRIGGERED_BY| Rule
  Alert -->|RAISED_ON| Host
  Host -->|RUNS_AGENT| Agent
  Host -->|OWNED_BY| Team
  classDef runtime stroke-dasharray: 5 5
  class Alert,Host,Agent,Team runtime
```

Dashed: runtime layer, replaced on every load (see [Runtime layer](#runtime-layer)).
The retrieval layer links each Card to the nodes it describes
(see [Retrieval layer](#retrieval-layer)):

```mermaid
flowchart LR
  Card -->|DESCRIBES| Host
  Card -->|DESCRIBES| Team
  Card -->|DESCRIBES| Agent
  Card -->|DESCRIBES| Rule
  Card -->|DESCRIBES| Technique
  Card -->|DESCRIBES| Tactic
  Card -->|DESCRIBES| Mitigation
  Card -->|DESCRIBES| Runbook
```

## Labels

Every node has `id` (unique per label), `source`, `source_version` and
`content_hash` (SHA-256 of its other properties; the loader rewrites a node only
when it changes).

| Label | `id` | Key properties | Source | `source` / `source_version` |
|---|---|---|---|---|
| Technique | `T1110`, `T1110.001` | `name`, `description`, `platforms`, `url`, `is_subtechnique`, `stix_id` | ATT&CK `attack-pattern` | `mitre-attack/enterprise-attack` / ATT&CK version, e.g. `20.1` |
| Tactic | `TA0006` | `name`, `shortname` (`credential-access`), `description`, `url`, `matrix_order`, `stix_id` | ATT&CK `x-mitre-tactic` | same |
| Mitigation | `M1036` | `name`, `description`, `url`, `stix_id` | ATT&CK `course-of-action` | same |
| ThreatGroup | `G0007` | `name`, `aliases`, `description`, `url`, `stix_id` | ATT&CK `intrusion-set` | same |
| Rule | `5763` (integer) | `level`, `description`, `groups`, `mitre_ids`, `status`, `filename`, `relative_dirname`, `if_group`, `if_matched_group`, `frequency`, `timeframe` | Wazuh server API `GET /rules` (read-only identity) | `wazuh-api/rules` / manager version, e.g. `4.14.9` |
| Runbook | `runbooks/ssh-bruteforce` (OKF concept id) | `title`, `description`, `path`, `tags`, `status`, `trust` (OKF trust tier) | OKF concepts of type Runbook in `knowledge/` | `okf/knowledge` / `sha256:` + first 12 hex of a hash over all runbooks |
| Host *(runtime)* | hostname, `lab-db-01` | `role`, `criticality`, `should_be_monitored` | asset inventory file `asset_agent/asset_agent/inventory.json`, read directly | `inventory/asset_agent` / the inventory's `updated` date, e.g. `2026-11-18` |
| Agent *(runtime)* | Wazuh agent id, `002` | `name`, `status`, `os`, `version`, `last_keep_alive` | Wazuh server API `GET /agents` (read-only identity); agent 000, the manager, is skipped | `wazuh-api/agents` / manager version, e.g. `4.14.9` |
| Team *(runtime)* | owner name, `Database team` | `contact` | asset inventory file | `inventory/asset_agent` / `updated` date |
| Alert *(runtime)* | indexer document `_id` | `timestamp` (UTC, `…Z`), `level`, `agent_id`, `decoder`; allowlisted, validated: `srcip`, `srcport`, `dstip`, `dstport`, `srcuser`, `dstuser`, `url` (path only), `http_method`, `http_status`, `file_path`, `fim_event` | Wazuh indexer `wazuh-alerts-*` (read-only indexer identity) | `wazuh-indexer/wazuh-alerts` / manager version |
| Card *(retrieval)* | `rule/5712`, `activity/lab-web-01/2026-10-25` | `type`, `text`, `entity_ids` (`Label:id` of the described nodes, subject first), `text_sha256`, `tokens`, `embedding` (1024 floats), `embedding_model` | `kg corpus` cards generated from the graph, embedded with Ollama `qwen3-embedding:0.6b` | `kg/corpus` / `sha256:` + first 12 hex of the corpus file's hash |

Notes:

- ATT&CK descriptions are kept verbatim (with their `(Citation: …)` markers); they
  feed the text corpus later. Revoked and deprecated objects are not loaded (the
  ATT&CK data guide recommends filtering them out); the loader counts them.
- `Rule.id` is an integer, as the Wazuh API returns it (alerts in the indexer carry it
  as a string; stage 1b converts). `Rule.mitre_ids` keeps the ids exactly as the
  ruleset has them, including revoked ones and ones that do not resolve to a Technique.
- `if_group` / `if_matched_group` name a rule *group*, not a rule, so they stay
  properties (ontology v1 has no Group node). Rule 91821 of the 4.14.9 ruleset lists
  itself in `if_sid` (`91820, 91821`); that self-reference is skipped, since a
  self-loop would be a `CHILD_OF` cycle.
- Runbook bodies stay in the files; the node carries the path.
- Alerts carry no free text: no `full_log`, no `data.command`, and no `description`
  (an alert's `rule.description` can embed decoded fields such as the user name). The
  rule's own description is on the Rule node. Values that fail validation are null
  ([D11](decisions.md#d11-alert-fields-an-allowlist-and-strict-validation)).
- Alerts raised on the manager itself (`wazuh.manager`, not an inventory host) are
  skipped and counted, so every Alert has a Host.

## Relationships

| Relationship | Meaning | Built from |
|---|---|---|
| `(Technique)-[:IN_TACTIC]->(Tactic)` | the technique serves this tactic | `kill_chain_phases[].phase_name` (kill chain `mitre-attack`) = tactic `x_mitre_shortname` |
| `(Technique)-[:SUBTECHNIQUE_OF]->(Technique)` | sub-technique → parent | STIX relationship `subtechnique-of` (source = sub-technique) |
| `(Technique)-[:MITIGATED_BY]->(Mitigation)` | `description`: how the mitigation applies | STIX `mitigates` (course-of-action → attack-pattern), reversed |
| `(ThreatGroup)-[:USES]->(Technique)` | `description`: the procedure example | STIX `uses` (intrusion-set → attack-pattern) |
| `(Rule)-[:CHILD_OF]->(Rule)` | the rule is evaluated only after the parent matched; `via`: `["if_sid"]`, `["if_matched_sid"]` or both | rule `details.if_sid` (ids separated by commas or spaces) and `details.if_matched_sid` (one id; the parent must have matched `frequency` times within `timeframe` s) |
| `(Rule)-[:DETECTS]->(Technique)` | the rule maps to this technique; a revoked id follows its replacement, with `mapped_from` (the id the rule names) and `mapping: "revoked-by"` | rule `mitre` ids that match a loaded Technique, or whose `revoked-by` chain ends at one; the rest go into the load report |
| `(Runbook)-[:COVERS]->(Rule)` | the runbook handles alerts of this rule | front matter `wazuh_rules` |
| `(Runbook)-[:COVERS]->(Technique)` | the runbook handles this technique; revoked ids as for `DETECTS` | front matter `mitre_techniques` |
| `(Host)-[:RUNS_AGENT]->(Agent)` *(runtime)* | the Wazuh agent on the host | agent `name` = inventory hostname; an agent without an inventory host has no edge |
| `(Host)-[:OWNED_BY]->(Team)` *(runtime)* | owning team | inventory `owner` |
| `(Alert)-[:RAISED_ON]->(Host)` *(runtime)* | host of the alert | alert `agent.name` (must be an inventory host) |
| `(Alert)-[:TRIGGERED_BY]->(Rule)` *(runtime)* | rule that fired | alert `rule.id` (a string in the indexer, converted to the integer `Rule.id`; must be in the graph) |
| `(Card)-[:DESCRIBES]->(Host)` *(retrieval)* | the card states facts about the host (its own card, a team card, an activity card) | the card's `entity_ids` |
| `(Card)-[:DESCRIBES]->(Team)` *(retrieval)* | … about the owning team | the card's `entity_ids` |
| `(Card)-[:DESCRIBES]->(Agent)` *(retrieval)* | … about the host's Wazuh agent | the card's `entity_ids` |
| `(Card)-[:DESCRIBES]->(Rule)` *(retrieval)* | … about a rule (its own card, a fired rule in an activity card, a parent or covered rule) | the card's `entity_ids` |
| `(Card)-[:DESCRIBES]->(Technique)` *(retrieval)* | … about an ATT&CK technique | the card's `entity_ids` |
| `(Card)-[:DESCRIBES]->(Tactic)` *(retrieval)* | … about a tactic | the card's `entity_ids` |
| `(Card)-[:DESCRIBES]->(Mitigation)` *(retrieval)* | … about a mitigation | the card's `entity_ids` |
| `(Card)-[:DESCRIBES]->(Runbook)` *(retrieval)* | … about a runbook | the card's `entity_ids` |

## Integrity rules

Neo4j Community supports uniqueness constraints only (existence, property type and key
constraints are Enterprise features), so `schema.cypher` has one uniqueness constraint
per label and everything else is a named query in `validate.cypher` that must return 0
rows (`uv run kg validate`, exit 1 on any violation):

| Query | Rule |
|---|---|
| `relationship_matches_ontology` | every relationship between ontology nodes is one of the triples above |
| `node_has_id_and_provenance` | every node has `id`, `source`, `source_version` |
| `subtechnique_has_one_parent` | a sub-technique has exactly one parent, a top-level technique whose id prefixes its own |
| `only_subtechniques_have_parent` | only sub-techniques have `SUBTECHNIQUE_OF` |
| `technique_has_tactic` | every Technique has ≥ 1 Tactic |
| `detects_target_is_active_technique` | every `DETECTS` target is an ATT&CK Technique that is not revoked or deprecated |
| `rule_child_of_acyclic` | no `CHILD_OF` cycles |
| `alert_has_one_rule_and_one_host` | every Alert has exactly one Rule and one Host |
| `card_text_and_embedding` | every Card has a known `type`, non-empty `text` whose SHA-256 (`apoc.util.sha256`) is `text_sha256`, `tokens` ≥ 1, a 1024-d `embedding` and `embedding_model` |
| `card_describes_its_entity_ids` | a Card's `DESCRIBES` edges are exactly its `entity_ids`, and the first one (the subject) has the label of the card type |
| `cards_cover_the_corpus_scope` | when any Card exists: every Host, Team and Runbook, every Rule that fired, every Technique such a rule detects and every host-day with alerts has its card |

## Findings

Security observations about the monitored estate. They are not integrity errors: the
lab has some on purpose. `uv run kg findings` lists them (read-only, exit 0):

| Query | Reports |
|---|---|
| `monitored_host_without_agent` | a Host with `should_be_monitored = true` that runs no Agent (lab: `lab-backup-01`, the coverage gap) |
| `disconnected_agent` | an Agent with `status = disconnected`, with its host and team (lab: `lab-db-01`) |
| `detected_technique_without_runbook` | a Technique that a fired rule detects (`Alert → Rule → Technique`) and no Runbook covers, directly or through its parent technique |

## Runtime layer

```bash
cd kg
uv run kg load runtime                     # from the lab (read-only identities), needs the Rule nodes
uv run kg snapshot                         # loaded layer -> kg/data/snapshots/runtime-<date>.json
uv run kg load runtime --from-snapshot data/snapshots/runtime-2026-11-18.json   # without the lab
uv run kg snapshot rules                   # rule layer -> kg/data/snapshots/rules-4.14.9.json
uv run kg load all --offline               # whole graph without the lab (both snapshots)
```

- Three parts, written in order: inventory (Team, Host, `OWNED_BY`), agents (Agent,
  `RUNS_AGENT`), alerts (Alert, `RAISED_ON`, `TRIGGERED_BY`). Everything is fetched
  before anything is written.
- The layer is a picture of the lab, so a load replaces it: nodes of these labels that
  the source no longer has are deleted with their relationships. The static layer never
  deletes nodes.
- The snapshot holds the loaded nodes and relationships with their provenance, one row
  per line, and the static versions it was loaded against. Loading it validates the
  alert rows again; loading it on top of the same graph changes nothing (every Neo4j
  counter 0). The benchmark uses the committed
  [`runtime-2026-11-18.json`](../kg/data/snapshots/runtime-2026-11-18.json)
  ([D12](decisions.md#d12-the-runtime-layer-is-replaced-on-load-and-frozen-in-a-committed-snapshot)).

Example (hosts with credential-access alerts and their owners, 5 hops):

```cypher
MATCH (team:Team)<-[:OWNED_BY]-(h:Host)<-[:RAISED_ON]-(:Alert)-[:TRIGGERED_BY]->(:Rule)
      -[:DETECTS]->(:Technique)-[:IN_TACTIC]->(:Tactic {shortname: 'credential-access'})
RETURN DISTINCT h.id AS host, team.id AS team
// lab-jump-01 / Infrastructure team, lab-web-01 / Web Platform team
```

## Retrieval layer

```bash
cd kg
uv run kg corpus           # graph -> kg/data/corpus/cards.jsonl (read-only; --check: is it current?)
uv run kg load cards       # corpus -> Card nodes + DESCRIBES + embeddings (needs Ollama)
```

- The cards are the text corpus every text-based strategy uses
  ([D15](decisions.md#d15-text-corpus-deterministic-cards-generated-from-the-graph)):
  111 cards, 32 002 tokens for the benchmark state.
- `kg load cards` generates the corpus from the graph it loads into (so the Cards always
  match that graph), embeds each card text with Ollama `qwen3-embedding:0.6b` (1024-d,
  documents without an instruction) and replaces the layer: Cards the corpus no longer
  has are deleted. Embeddings are cached by SHA-256 of model and text in
  `kg/data/cache/` (gitignored), so a repeated load embeds nothing. The load report says
  whether the corpus equals the committed `cards.jsonl`.
- Vector index `card_embedding` on `Card.embedding`: 1024 dimensions, cosine
  (`schema.cypher`). Questions are embedded with the model card's query instruction
  ([D16](decisions.md#d16-card-embeddings-and-the-vector-index)).
- `kg load all` ends with the cards. `kg stats --fingerprint` leaves the embedding out
  (floats can differ between machines) and keeps `text_sha256` and `tokens`.
- Full-text index `entity_names` (stage 2b) on `Technique.name`, `Tactic.name`,
  `Mitigation.name` and `Runbook.title`: the hybrid strategy's entity linking queries it
  with the Cypher `SEARCH` clause (`db.index.fulltext.queryNodes` is deprecated in
  Cypher 25 as of 2026.10). Created with the schema on every `kg load`.

Example (the three cards closest to a card's own embedding):

```cypher
MATCH (c:Card {id: 'host/lab-db-01'})
MATCH (n:Card) SEARCH n IN (VECTOR INDEX card_embedding FOR c.embedding LIMIT 3) SCORE AS s
RETURN n.id, round(s, 3)
```

## Counts

`uv run kg stats` with the committed snapshot loaded (2026-11-18):

| Label | Nodes | Source |
|---|---:|---|
| Technique | 706 | mitre-attack/enterprise-attack 20.1 |
| Tactic | 15 | same |
| Mitigation | 44 | same |
| ThreatGroup | 178 | same |
| Rule | 4513 | wazuh-api/rules 4.14.9 |
| Runbook | 5 | okf/knowledge sha256:55e08a51509c |
| Team | 4 | inventory/asset_agent 2026-11-18 |
| Host | 5 | same |
| Agent | 3 | wazuh-api/agents 4.14.9 |
| Alert | 1678 | wazuh-indexer/wazuh-alerts 4.14.9 |
| **total** | **7151** | |

| Relationship | Count |
|---|---:|
| `(Technique)-[:IN_TACTIC]->(Tactic)` | 881 |
| `(Technique)-[:MITIGATED_BY]->(Mitigation)` | 1477 |
| `(Technique)-[:SUBTECHNIQUE_OF]->(Technique)` | 479 |
| `(ThreatGroup)-[:USES]->(Technique)` | 4815 |
| `(Rule)-[:CHILD_OF]->(Rule)` | 4367 |
| `(Rule)-[:DETECTS]->(Technique)` | 1236 (42 via revoked-by) |
| `(Runbook)-[:COVERS]->(Rule)` | 17 |
| `(Runbook)-[:COVERS]->(Technique)` | 4 |
| `(Host)-[:OWNED_BY]->(Team)` | 5 |
| `(Host)-[:RUNS_AGENT]->(Agent)` | 3 |
| `(Alert)-[:RAISED_ON]->(Host)` | 1678 |
| `(Alert)-[:TRIGGERED_BY]->(Rule)` | 1678 |
| **total** | **16640** |

Alerts per host: lab-web-01 735, lab-db-01 590 (550 SCA results from the lab setup on
2026-10-25, plus 503/506 start/stop pairs from each `lab.sh up`), lab-jump-01 353. Findings on this graph: `monitored_host_without_agent` lab-backup-01,
`disconnected_agent` lab-db-01, `detected_technique_without_runbook` 9 techniques
(T1021.004, T1565.001, T1078, T1021, T1055, T1136, T1070.004, T1485, T1595.002).

## Sources

- ATT&CK STIX data and its data model (types, `kill_chain_phases`, `subtechnique-of`,
  revoked/deprecated, `uses`, `mitigates`):
  https://github.com/mitre-attack/attack-stix-data,
  https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/USAGE.md
- Wazuh rule options `if_sid`, `if_matched_sid`, `if_group`, `if_matched_group`:
  https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html
- Wazuh API `GET /rules` (needs `rules:read`; `details` is the rule definition; `limit`
  default 500): https://github.com/wazuh/wazuh/blob/v4.14.9/api/api/spec/spec.yaml
- Neo4j constraints (uniqueness in Community, the rest Enterprise):
  https://neo4j.com/docs/cypher-manual/current/schema/constraints/
- Wazuh API `GET /agents` (`select`, `lastKeepAlive`, `os`, `version`; agent 000 is the
  manager): https://github.com/wazuh/wazuh/blob/v4.14.9/api/api/spec/spec.yaml
- OpenSearch `search_after` (sort with a unique tie-breaker, not `_id`) and `_source`
  filtering: https://docs.opensearch.org/latest/search-plugins/searching-data/paginate/,
  https://docs.opensearch.org/latest/api-reference/search-apis/search/
- OKF v0.2 (producer-defined front matter keys):
  https://github.com/GoogleCloudPlatform/knowledge-catalog/blob/main/okf/SPEC.md
