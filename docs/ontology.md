# Knowledge graph ontology v1

Schema of the Neo4j graph behind the GraphRAG assistant. Stage 1a loads the static
knowledge (MITRE ATT&CK Enterprise, the Wazuh ruleset of the lab manager, the OKF
runbooks). Stage 1b adds the lab's runtime state (hosts, agents, teams, alerts); those
labels are already defined here and in the schema.

- Constraints and indexes: [`kg/ontology/schema.cypher`](../kg/ontology/schema.cypher)
- Integrity rules Community cannot enforce: [`kg/ontology/validate.cypher`](../kg/ontology/validate.cypher)
- Security findings (coverage gaps): [`kg/ontology/findings.cypher`](../kg/ontology/findings.cypher)
- Labels and relationship triples in code: [`kg/kg/ontology.py`](../kg/kg/ontology.py)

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

Dashed: defined now, loaded in stage 1b.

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
| Host *(1b)* | hostname, `lab-db-01` | `role`, `criticality`, `should_be_monitored` | asset inventory (A2A `asset_agent`) | — |
| Agent *(1b)* | Wazuh agent id, `002` | `name`, `status`, `version`, `last_keep_alive` | Wazuh server API `GET /agents` | — |
| Team *(1b)* | owner name, `Database team` | `contact` | asset inventory | — |
| Alert *(1b)* | indexer document `_id` | `timestamp`, `level`, `description` | Wazuh indexer `wazuh-alerts-*` | — |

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
| `(Host)-[:RUNS_AGENT]->(Agent)` *(1b)* | the Wazuh agent on the host | agent name = inventory hostname |
| `(Host)-[:OWNED_BY]->(Team)` *(1b)* | owning team | inventory `owner` |
| `(Alert)-[:RAISED_ON]->(Host)` *(1b)* | host of the alert | alert `agent.name` |
| `(Alert)-[:TRIGGERED_BY]->(Rule)` *(1b)* | rule that fired | alert `rule.id` |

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
| `alert_has_one_rule_and_one_host` *(1b)* | every Alert has exactly one Rule and one Host |

## Findings

Security observations about the monitored estate. They are not integrity errors: the
lab has some on purpose. `uv run kg findings` lists them (read-only, exit 0):

| Query | Reports |
|---|---|
| `monitored_host_without_agent` | a Host with `should_be_monitored = true` that runs no Agent (lab: `lab-backup-01`, the coverage gap) |
| `disconnected_agent` | an Agent with `status = disconnected`, with its host and team (lab: `lab-db-01`) |
| `detected_technique_without_runbook` | a Technique that a fired rule detects (`Alert → Rule → Technique`) and no Runbook covers, directly or through its parent technique |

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
- OKF v0.2 (producer-defined front matter keys):
  https://github.com/GoogleCloudPlatform/knowledge-catalog/blob/main/okf/SPEC.md
