# Final project decisions — stage 0 (models and infrastructure)

Baseline for the GraphRAG final project, built on the homework assistant (tag
`homework-submitted`). Numbers were measured on 2026-11-17 on the development laptop
(RTX 4070 Laptop GPU, 8 GB VRAM).

## D1. Cloud model: Gemini 4 Hydrogen

- `AGENT_MODEL=gemini-4-hydrogen` for `classify_intent` and the two eval judges.
- `classify_intent` only returns a label, so it runs at `thinking_level=LOW`, the lowest
  level Gemini 4 accepts (`minimal` is not supported on Gemini 4; Hydrogen defaults to
  `high`). The 429/503 retry policy is unchanged.
- Eval: 33/33 on every binary metric, quality 4.97/5. Per classifier call ~1640 prompt,
  ~94 thinking, ~86 output tokens; the whole eval run (classifier + judges) used ~191K
  tokens, ≈ $0.44 at paid-tier list prices. Details: `agent/tests/eval/RESULTS.md`.
- Sources: thinking levels per model https://aistudio.google.com/docs/thinking (from
  https://ai.google.dev/gemini-api/docs/thinking), model list
  https://aistudio.google.com/docs/models, prices https://aistudio.google.com/docs/pricing.

## D2. One local model: qwen3.5:9b, 8K context, thinking off

- `LLM_BACKEND=local` switches `classify_intent` (the only LLM node) to Ollama
  `wg-qwen9b`: qwen3.5:9b with `num_ctx 8192` and `temperature 0` pinned in
  `models/Modelfile.qwen9b` (created by `models/create.sh`). Thinking is turned off per
  request (`"think": false`); a Modelfile has no thinking parameter.
- Why 8K: the classifier prompt is ~1.6K tokens, and 8K keeps the model on the GPU.
  Measured decode speed with thinking off:

  | num_ctx | placement (`ollama ps`) | decode |
  |---|---|---|
  | 8192 | 100% GPU, 5.6 GB | ~39 tok/s |
  | 16384 | 15% CPU / 85% GPU, 6.5 GB | ~27 tok/s |

- ADK reaches Ollama through LiteLLM's `ollama_chat/` provider (the ADK docs warn
  against `ollama/`); the IntentResult schema is sent as Ollama's `format`.
- Smoke test: 5 eval prompts classified correctly, ~2 s per classification once loaded.
  No model comparisons in this stage.
- Sources: https://adk.dev/agents/models/ollama/, https://docs.ollama.com/modelfile,
  https://docs.ollama.com/capabilities/thinking,
  https://docs.ollama.com/capabilities/structured-outputs.

## D3. Embeddings: qwen3-embedding:0.6b (1024-d) for everything

- Every embedding (graph nodes, text chunks, queries) comes from Ollama
  `qwen3-embedding:0.6b`, 1024 dimensions; vector indexes use `vector.dimensions: 1024`
  and cosine similarity.
- One embedding space means any query vector can be compared with any index, and the
  0.6B model fits next to the 9B model. `/api/embed` returns L2-normalised vectors.
- Verified by `kg/scripts/smoke_vector.sh` (index, write, SEARCH round trip, clean-up).
- Source: https://docs.ollama.com/capabilities/embeddings.

## D4. Neo4j Community + APOC core, read-mode sessions for the assistant

- `kg/compose.yaml`: `neo4j:2026.10.2-community`, APOC core (the jar bundled in the
  image, enabled with `NEO4J_PLUGINS`), ports on 127.0.0.1 only, named volume, heap 1G,
  pagecache 512M; separate from `lab/`.
- Version: neo4j-graphrag (1.24.0, pinned with neo4j 6.4.1) supports Neo4j ≥ 5.18.1;
  2026.01+ adds the Cypher `SEARCH` clause for vector queries. Community indexes vectors
  stored as `LIST<FLOAT>` (the native `VECTOR` type needs Enterprise).
- Read-only access: Community has no role-based access control, so there is no
  read-only database user like the Wazuh read-only identities. The assistant reads
  through `kg.client.ReadOnlyGraph`, which opens sessions only in READ access mode, runs
  every query with `execute_read`, has no write method and keeps the driver private
  (`execute_write` would override the session mode). The live test shows CREATE, MERGE,
  SET, DELETE, CREATE INDEX, `apoc.create.node`, `apoc.periodic.iterate` and
  `apoc.cypher.doIt` all fail with `Neo.ClientError.Statement.AccessMode`.
- Limit: the driver manual says read mode is not access control ("There is no security
  guarantee that a write query submitted in read mode will be rejected"). It is the
  strongest guard Community offers; graph writers are separate code with their own
  driver, and Neo4j is reachable only from localhost.
- Sources: https://neo4j.com/docs/neo4j-graphrag-python/current/,
  https://neo4j.com/docs/cypher-manual/current/indexes/semantic-indexes/vector-indexes/,
  https://neo4j.com/docs/operations-manual/current/docker/plugins/,
  https://neo4j.com/docs/operations-manual/current/configuration/plugins/,
  https://neo4j.com/docs/python-manual/current/query-simple/,
  https://neo4j.com/docs/python-manual/current/transactions/.

# Stage 1a — ontology v1 and the static knowledge layer

Schema and sources: [ontology.md](ontology.md). Numbers measured on 2026-11-17.

## D5. ATT&CK Enterprise 20.1, pinned by tag and SHA-256

- The bundle is `enterprise-attack-20.1.json` from the `v20.1` tag of
  mitre-attack/attack-stix-data (current release, 2026-11-05). `kg/data/sources.lock`
  records URL, size and SHA-256; the first download records the hash, later loads
  verify the cached or re-downloaded file against it. The loader also checks that the
  bundle's `x-mitre-collection` says 20.1.
- Loaded: 15 tactics, 227 techniques + 479 sub-techniques, 44 mitigations, 178 groups
  (the figures MITRE publishes for v20), 881 `IN_TACTIC`, 479 `SUBTECHNIQUE_OF`,
  1477 `MITIGATED_BY`, 4815 `USES`. Relationship descriptions are kept.
- Skipped and counted, as the data guide recommends: 149 revoked + 12 deprecated
  techniques, 224 deprecated mitigations, 6 revoked + 9 deprecated groups, 2
  `subtechnique-of` touching them, and relationship types outside ontology v1
  (software, campaigns, detection strategies, `revoked-by`).
- Sources: https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/USAGE.md,
  https://github.com/mitre-attack/attack-stix-data/releases/tag/v20.1,
  https://attack.mitre.org/resources/updates/.

## D6. Wazuh rules from GET /rules with the read-only identity

- `kg` depends on `wazuh_mcp` (editable path dependency) and uses its `WazuhApi` and
  settings: `lab/readonly.env`, the lab-only host guard and the GET-only allowlist.
  `GET /rules` needs `rules:read`; pages of 500 sorted by id; the manager version
  (`4.14.9`, the rules' `source_version`) comes from agent 000.
- `CHILD_OF` from `details.if_sid` (a list separated by commas or spaces) and
  `details.if_matched_sid` (one id), with the options in `via`; `if_group` and
  `if_matched_group` name groups and stay properties (134 rules). Rule 91821 lists
  itself in `if_sid`; the self-reference is skipped.
- `Rule.id` is an integer, as the API returns it.
- Sources: https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html,
  https://github.com/wazuh/wazuh/blob/v4.14.9/api/api/spec/spec.yaml.

## D7. Revoked MITRE ids follow their revoked-by replacement

- 8 of the 169 distinct ids in the ruleset (44 references) are not Technique nodes.
  Seven were revoked in ATT&CK 20.1 (T1562, T1562.001/.004/.007/.008, T1070.001,
  T1574.002; e.g. T1562.001 → T1685 *Disable or Modify Tools*, tactic *Defense
  Impairment*); one is the template placeholder `$(threat.software.id)` (rule 99701),
  which stays unresolved.
- A revoked id maps to the technique at the end of its `revoked-by` chain (the bundle
  has chains: T1073 → T1574.002 → T1574.001). The edge keeps the id as the source wrote
  it: `DETECTS {mapped_from: "T1562.001", mapping: "revoked-by"}`; the load report lists
  every remap with the rules that use it. A direct mapping wins when a rule names both
  the revoked id and its replacement (rule 92219: T1574.002 and T1574.001). `Rule.mitre_ids`
  keeps the ruleset's ids unchanged.
- Runbook `COVERS` → Technique uses the same function (`attack.technique_edges`). The
  agent-disconnected runbook now cites T1685 ("formerly T1562.001").
- Stage 1a first only reported revoked ids; following MITRE's own replacement turned
  out to be the expected behaviour (stage 1b task 0).
- Source: `revoked-by` relationships, ATT&CK data model:
  https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/USAGE.md

## D8. Runbook metadata: `mitre_techniques`

- The OKF runbooks get the producer-defined key `mitre_techniques` next to
  `wazuh_rules`, listing only ids the runbook already cites; a unit test checks that.
  17 `COVERS` → Rule, 3 → Technique (agent-disconnected: T1685, see D7).
- The bundle is read with `wazuh_mcp.knowledge.load_bundle`, so node ids are the
  concept ids the knowledge tools use.

## D9. Idempotent loads through a separate writer

- `kg.writer.GraphWriter` (WRITE sessions, managed write transactions) is imported only
  by the ETL CLI; the assistant keeps `ReadOnlyGraph` (a unit test checks the imports).
- Nodes are MERGEd by id and SET only when `content_hash` changes; each loader owns its
  relationship triples and diffs them against the graph. Nodes are never deleted;
  ids missing from a source are reported as stale.
- Proof: a second `uv run kg load all` reports 0 for every Neo4j counter
  (`nodes_created`, `relationships_created`, `properties_set`, …); the live test
  `test_second_load_changes_nothing` asserts this on every run.

## D10. Integrity rules and findings as queries

- Community rejects existence and property-type constraints (checked on the server:
  "Property existence constraint is not supported in community edition"), so
  `schema.cypher` has the 10 uniqueness constraints and `validate.cypher` 8 named
  integrity queries that must return 0 rows (`kg validate`, exit 1 otherwise).
- Expected security observations are not integrity errors, so they live apart in
  `findings.cypher` (`kg findings`, exit 0): monitored host without an agent
  (`lab-backup-01`, the homework's coverage-gap case), disconnected agent
  (`lab-db-01`), and a technique detected by a fired rule that no runbook covers
  (directly or through its parent technique). `monitored_host_has_agent` moved there as
  `monitored_host_without_agent`.
- Every integrity rule and every finding is tested against an observation planted in a
  rolled-back transaction.
- Source: https://neo4j.com/docs/cypher-manual/current/schema/constraints/.
