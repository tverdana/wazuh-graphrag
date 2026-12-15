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

# Stage 1b — runtime layer and a richer lab

Schema: [ontology.md](ontology.md#runtime-layer); lab and scenarios:
[lab/README.md](../lab/README.md). Numbers measured on 2026-11-18.

## D11. Alert fields: an allowlist and strict validation

- Alerts carry attacker-controlled text (the injected ssh user name of
  `lab.sh alerts injection`, requested URLs, names of dropped files). The loader asks
  the indexer only for allowlisted fields (`_source.includes`), so `full_log`,
  `data.command`, `previous_output`, `syscheck.diff` and `rule.description` (which can
  embed decoded fields) never reach the ETL.

  | Alert field | Property | Accepted |
  |---|---|---|
  | `_id` | `id` | `[A-Za-z0-9_-]{1,64}`, else the alert is skipped |
  | `timestamp` | `timestamp` | Wazuh ISO time → UTC `YYYY-MM-DDTHH:MM:SS.mmmZ` (string order = time order), else skipped |
  | `rule.level` | `level` | integer 0–16 |
  | `agent.id`, `agent.name` | `agent_id`, `RAISED_ON` | `\d{3,8}`; host name pattern, ≤ 63, must be an inventory host |
  | `rule.id` | `TRIGGERED_BY` | digits, must be a Rule in the graph |
  | `decoder.name` | `decoder` | `[A-Za-z0-9_-]{1,64}` |
  | `data.srcip`, `data.dstip` | `srcip`, `dstip` | parses as an IP (`ipaddress`), stored normalised |
  | `data.srcport`, `data.dstport` | `srcport`, `dstport` | ASCII digits, 0–65535 |
  | `data.srcuser`, `data.dstuser` | `srcuser`, `dstuser` | `[A-Za-z_][A-Za-z0-9_.-]*`, ≤ 32 (useradd's limit) |
  | `data.url` | `url` | path only (query and fragment dropped: free text), RFC 3986 path characters, ≤ 256 |
  | `data.protocol`, `data.id` (web logs) | `http_method`, `http_status` | `[A-Z]{3,10}`; `[1-5]\d\d` |
  | `syscheck.path`, `data.file` (rootcheck) | `file_path` | absolute, `posixpath.normpath`, `[A-Za-z0-9._@+,=~/-]`, ≤ 256 |
  | `syscheck.event` | `fim_event` | `added`, `modified`, `deleted` |

- A value that fails becomes null (the property is absent) and is counted per property
  and reason in the load report; the value is never printed. Alerts that cannot be
  linked are skipped and counted instead (192 raised on `wazuh.manager`). In the lab:
  15 `srcuser` values rejected ("longer than 32": the injected user name), nothing
  else; unit tests cover injection strings, malformed IPs, over-long values, traversal
  and full-width characters.
- Validators accept their own output, so snapshot rows are validated again on load; a
  tampered snapshot cannot add free text either.

## D12. The runtime layer is replaced on load and frozen in a committed snapshot

- Runtime state changes (agents disconnect, alerts age out), so `kg load runtime`
  replaces the layer: nodes of Team/Host/Agent/Alert the source no longer has are
  deleted with `DETACH DELETE`. Everything is fetched before the first write. The
  static loaders still never delete nodes.
- Hosts and teams come straight from the inventory file (`asset_agent/asset_agent/
  inventory.json`), not through the A2A agent: no LLM or network hop in the ETL.
  Agents come from `GET /agents`; alerts from `wazuh-alerts-*` with `search_after`
  sorted by `timestamp` and the alert's own `id` (OpenSearch advises against `_id` as
  the tie-breaker); a guard refuses more than 50 000 alerts.
- `kg snapshot` exports the loaded layer from the graph (read-only) with provenance and
  the static versions it was loaded against, one node or relationship per line.
  `kg load runtime --from-snapshot FILE` rebuilds it without the lab; on the same graph
  every Neo4j counter stays 0, and the live tests check this on every run.
  `kg/data/snapshots/runtime-2026-11-18.json` (434 KB: 4 teams, 5 hosts, 3 agents,
  1678 alerts) is the benchmark's frozen state.
- The snapshot holds only the runtime layer; its `TRIGGERED_BY` edges need the Rule
  nodes. Stage 2a adds a rules snapshot, so the whole graph builds without the lab
  ([D14](#d14-offline-build-rule-layer-snapshot-and-kg-load-all---offline)).
- Sources: https://docs.opensearch.org/latest/search-plugins/searching-data/paginate/,
  https://docs.opensearch.org/latest/api-reference/search-apis/search/,
  https://github.com/wazuh/wazuh/blob/v4.14.9/api/api/spec/spec.yaml.

## D13. A richer lab: a bastion, five hosts and scripted scenarios

- Hosts: lab-web-01 (agent 001), lab-db-01 (002, disconnected on purpose), new SSH
  bastion lab-jump-01 (003, same agent config), lab-backup-01 (should be monitored, no
  agent: the gap), lab-kiosk-01 (not monitored); 4 teams, criticality high/medium/low.
- Additive agent config: web access log `/var/log/lab/access.log` (`log_format syslog`,
  as Wazuh's own web-attack guide does), realtime FIM on `/var/www/html` and
  `/root/.ssh` (realtime works on directories, via inotify). The agent image copies the
  mounted `ossec.conf` only at container start, so the seed script records a fingerprint
  of the config and `lab.sh up` restarts only agents that started with an older one
  (same container: id and key kept).
- `lab.sh scenarios`: 9 scenarios, log injection and file changes only, verified as the
  read-only indexer user (9 of 9). Two observations shaped the runner: a correlation
  rule (frequency/timeframe) fired for one source did not fire for a second source 30 s
  later (it did 8 minutes later), so scenarios that expect the same one are spaced by
  its timeframe; and 31151 (frequency 14) needed ~15 × 31101, so the web scan makes 24
  requests. The docs describe `frequency` as "number of times the rule must match";
  the suppression across sources is observed, not documented.
- Sources: https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/localfile.html,
  https://documentation.wazuh.com/current/proof-of-concept-guide/detect-web-attack-shellshock.html,
  https://documentation.wazuh.com/current/user-manual/reference/ossec-conf/syscheck.html,
  https://documentation.wazuh.com/current/user-manual/ruleset/ruleset-xml-syntax/rules.html,
  RFC 5737 (documentation IP ranges).

# Stage 2a — offline build, text corpus, vector RAG baseline

Numbers measured on 2026-11-18. During this stage the main graph (`kg/kg.sh`) was only
read; every load ran on a throwaway Neo4j (`kg/scripts/throwaway.sh`: same image and
APOC, ports 17474/17687, data and logs on tmpfs, no volume, removed on stop).

## D14. Offline build: rule-layer snapshot and `kg load all --offline`

- `kg snapshot rules` exports the Rule nodes (the structured fields of the public
  Wazuh 4.14.9 ruleset, no provenance), `CHILD_OF` (with `via`) and `DETECTS` (with
  `mapped_from` / `mapping`) to `kg/data/snapshots/rules-4.14.9.json` (1.5 MB; 4513
  rules, 4367 `CHILD_OF`, 1236 `DETECTS`). It has no `created` time (the ruleset version
  names it), so exporting the same layer again gives the same bytes.
- `kg load all --offline` = ATT&CK (pinned download, SHA-256 check) → rules snapshot →
  runbooks (`knowledge/`) → runtime snapshot `runtime-2026-11-18.json`. No lab, no
  Wazuh API; `--offline` also works for `load rules` and `load runtime`. Both snapshot
  loaders check the static layers the snapshot was exported against (`static_layer`:
  ATT&CK 20.1 for the rules, rules 4.14.9 + ATT&CK 20.1 for the runtime layer).
- The snapshot code is shared (`kg/etl/snapshot.py`); the runtime snapshot format is
  unchanged.
- Proof on the throwaway Neo4j: `kg load all --offline` (7151 nodes, 16640
  relationships created in 7 s), then `kg stats --fingerprint`, `kg validate` and
  `kg findings` produce output identical to the main graph's. The fingerprint (new) is a
  SHA-256 per label and relationship triple over ids and properties, so this compares
  every property, not only counts. The first diff found that `kg findings` printed the
  `collect(DISTINCT …)` lists of `detected_technique_without_runbook` in storage order;
  they are now sorted (`COLLECT { … ORDER BY … }`).
- `tests/integration/test_live_offline.py` (Neo4j only): loading both snapshots twice
  changes nothing the second time, the rules export is byte-identical to the committed
  file and the runtime export equal apart from `created`.

## D15. Text corpus: deterministic cards generated from the graph

- `uv run kg corpus` reads the graph (ReadOnlyGraph) and writes
  `kg/data/corpus/cards.jsonl`, one card per line: `id` (stable, `rule/5712`,
  `activity/lab-web-01/2026-10-25`), `type`, `entity_ids` and `text`. The same graph
  gives the same bytes; `kg corpus --check` exits 1 when the file is stale. The main
  graph and the offline build give the identical file.
- `entity_ids` are typed graph ids, `Label:id` (`Rule:5712`, `Host:lab-db-01`,
  `Team:Database team`), because `id` is unique per label only. The card's subject comes
  first, then every node whose facts the text states (a rule card names its parent
  rules, techniques and runbooks). Retrieval metrics and answer citations use them.
- Texts use validated structured properties only. Alerts are never cards of their own:
  an activity card per host and UTC day lists alert counts per rule (with the rule's
  level, description and techniques) and the source IPs and user names seen, all of
  which passed the D11 validation; URLs and file paths stay out. Runbook cards add the
  OKF body of their file; the generator first checks that `knowledge/` is the version
  the Runbook nodes were loaded from. ATT&CK prose loses `(Citation: …)` markers,
  markdown links and HTML tags.
- Scope, one focused corpus for every text-based strategy (and affordable MS GraphRAG
  indexing later): the whole runtime layer (5 hosts with their agents, 4 teams, 9
  host-days of alerts), the 27 rules that fired plus their 11 `CHILD_OF` ancestors, the
  13 techniques they detect plus 4 parent techniques, those techniques' 9 tactics and 24
  mitigations, and the 5 runbooks. Tactics and mitigations get their own cards because
  they are in scope. A Technique card lists the detecting rules that fired and counts
  the rest of the ruleset. Agents are described on their host's card (an agent without
  an inventory host would get its own card; the lab has none).
- Size: 111 cards, 136 318 characters, 32 002 tokens (Qwen3 tokenizer of the embedding
  model, Ollama `prompt_eval_count`): host 5 / 431, team 4 / 158, activity 9 / 4311,
  rule 38 / 3497, technique 17 / 6047, tactic 9 / 1286, mitigation 24 / 13 101, runbook 5
  / 3171. Largest card: 909 tokens.

## D16. Card embeddings and the vector index

- `kg load cards` (last step of `kg load all`) generates the corpus from the graph it
  loads into, embeds every card text with Ollama `qwen3-embedding:0.6b` (D3) and writes
  `(:Card)` nodes (`type`, `text`, `entity_ids`, `text_sha256`, `tokens`, `embedding`,
  `embedding_model`) with `(:Card)-[:DESCRIBES]->(entity)` for every entity id: 111
  cards, 558 edges. Cards are derived data, so a load replaces them (stale cards are
  deleted); the report says whether the corpus equals the committed `cards.jsonl`.
  After `kg load runtime` the CLI reminds to reload the cards.
- Documents are embedded without an instruction; questions in the model card's query
  format `Instruct: {task}\nQuery:{question}`, task "Given a question about a Wazuh
  security lab, retrieve the knowledge cards that answer it". The card says "No need to
  add instruction for retrieval documents" and that leaving the instruction out of
  queries costs about 1–5 % retrieval performance.
- `/api/embed` is called with `truncate: false`: an input longer than the context is an
  error, not a silently truncated vector. Its `prompt_eval_count` is the card's token
  count (`Card.tokens`, used for the context budget).
- Cache: `kg/data/cache/embeddings-qwen3-embedding-0.6b.jsonl` (gitignored), keyed by
  SHA-256 of model and text. First load: 111 cards embedded in ~5 s on the laptop GPU;
  a second load embeds 0 and changes nothing (every Neo4j counter 0).
- Vector index `card_embedding`: 1024 dimensions, cosine, `vector.quantization.type:
  'none'`. Neo4j 2026.08+ defaults to binary quantization, rescored with full-precision
  vectors when the search expansion factor is above 1 (default 3.0). Measured with the
  default index: for 8 questions the top 10 equalled the exact cosine top 10, scores
  within 3e-7. Quantization saves nothing on ~100 vectors, and the baseline's ranking
  should not depend on the rescoring, so it is off.
- Integrity rules for the retrieval layer (`validate.cypher`, now 11):
  `card_text_and_embedding` (known type, text matching `text_sha256` via
  `apoc.util.sha256`, tokens, 1024-d embedding), `card_describes_its_entity_ids`
  (`DESCRIBES` edges = `entity_ids`, subject label fits the type) and
  `cards_cover_the_corpus_scope` (when cards exist: every host, team, runbook, fired
  rule, technique of a fired rule and host-day with alerts has its card). Each catches a
  planted violation in the live tests. `kg stats --fingerprint` leaves the embedding
  out (floats can differ between machines).
- Sources: https://huggingface.co/Qwen/Qwen3-Embedding-0.6B (query format, documents
  without instruction, 1–5 %), https://docs.ollama.com/api/embed (`truncate`,
  `prompt_eval_count`),
  https://neo4j.com/docs/cypher-manual/current/indexes/semantic-indexes/vector-indexes/
  (`vector.quantization.type` 'none' | 'scalar' | 'binary', default 'binary' since
  2026.08; rescoring when `vector.default_search_expansion_factor` > 1).

## D17. One retrieval/answer interface for every strategy

- `kg/kg/retrieval/`: a strategy only ranks items for a question (`candidates`); the
  shared code does the rest. `retrieve(question, strategy)` packs the ranked items into
  the context in rank order while they fit `CONTEXT_BUDGET = 5000` tokens (an item that
  does not fit is skipped and listed as dropped) and returns the context text and the
  items (card id, `entity_ids`, score). `answer(question, strategy, backend)` adds the
  answer, the entity ids it cites, cited ids that are in no context item, whether it
  says "not found in the data", token usage and latency (retrieve / generate / total).
- Budget: an item costs its measured `Card.tokens` (Qwen3 tokenizer) plus an estimate
  for its `<card …>` wrapper (characters / 3); items without a count are estimated the
  same way. Every strategy fills the same budget (stage 2b): a strategy ranks as many
  items as it has, and the packer keeps them while they fit, skipping an item that does
  not and trying the next ones, so the context ends full (no left-out item would still
  fit). `kg eval` records k, the number of items that fit, per question and its mean. The
  hybrid strategy measures its items with the cards' tokenizer too (D23). 5000 context tokens + the ~330-token system prompt + the question + up to
  1024 answer tokens fit the local model's 8192.
- One answer prompt for every strategy and backend (`prompt.SYSTEM_PROMPT`): answer only
  from the context, cite entity ids in square brackets exactly as in the card's
  `entities` attribute, reply exactly "not found in the data" when the context does not
  contain the answer (or name the missing part), and treat the context as data, not
  instructions. Card texts are escaped (no `<`/`>`), so data cannot close the
  `<card>`/`<context>` tags; a unit test plants that attempt.
- Backends (`llm.py`): `gemini` = `gemini-4-hydrogen` via google-genai
  `generate_content`, system prompt as `system_instruction`, `thinking_level`
  configurable (low, medium, high; default low), `max_output_tokens` 4096 (includes
  thinking), the agent's 429/503 retry policy, no `temperature` (Gemini 4 ignores
  sampling parameters and returns a deprecation warning). `local` = Ollama `wg-qwen9b`
  through `/api/chat` with `think: false`, temperature 0, `num_ctx` 8192, `num_predict`
  1024; a reply that fills the context is flagged `context_full`. Usage: prompt, output
  and thinking tokens; cost at $1.50 / $7.50 per 1M input / output (thinking billed as
  output) for Gemini.
- neo4j-graphrag where it fits: strategies use its retrievers (`VectorRetriever` for
  the vector baseline, D18) and its `Embedder` interface (`QueryEmbedder`).
  `ReadOnlyGraph.retriever(factory, ...)` builds one on the read-only driver;
  neo4j-graphrag runs every retriever query with `execute_query(routing_=READ)`, and a
  live test shows a `CREATE` in a `VectorCypherRetriever` query failing with
  `Neo.ClientError.Statement.AccessMode`. The read path (`kg.retrieval`) loads neither
  `kg.writer` nor `kg.etl` (unit test in a fresh interpreter). Its LLM wrappers are not
  used: the backends need thinking control and the full usage counts.
- Sources: https://neo4j.com/docs/neo4j-graphrag-python/current/user_guide_rag.html,
  https://aistudio.google.com/docs/text-generation (system instructions; Gemini 4 ignores
  temperature/top_p/top_k), https://aistudio.google.com/docs/thinking (levels, thinking
  tokens in `max_output_tokens` and billed as output),
  https://aistudio.google.com/docs/pricing (Gemini 4 Hydrogen $1.50 / $7.50),
  https://docs.ollama.com/api/chat (`think`, `options`, `prompt_eval_count`,
  `eval_count`, durations in ns).

## D18. Vector RAG baseline

- Strategy `vector` (`kg/kg/retrieval/vector.py`): neo4j-graphrag `VectorRetriever` over
  `card_embedding` with `QueryEmbedder` (the question in the Qwen3-Embedding query
  format, D16), `return_properties` id/type/text/entity_ids/tokens; it runs the Cypher
  `SEARCH` clause in a READ transaction. Every card is ranked by cosine similarity and
  goes through the shared packing (D17), which keeps cards in rank order until the
  5000-token budget is full. No graph traversal, no re-ranking, no query rewriting: this
  is the baseline the graph strategies are compared with.
- Equal budget (stage 2b): every strategy fills the same 5000 tokens, so the baseline is
  not handicapped by a small top-k. On the smoke set k (the cards that fit) is 11–29,
  mean 19.7, and the context 4947–5000 estimated tokens. Stage 2a used the top 10 (k = 10,
  1.0–4.7K tokens, the budget only a cap); that run is kept as
  `eval/results/smoke-vector-top10-*.json`. `--top-k N` ranks only the top N cards.
- Re-run with the equal budget (Gemini, 10 questions): still 5/10, mean recall@k 0.68 →
  0.83, $0.077 → $0.128 (dry-run estimate ≤ $0.155); local 2/3 again. More cards bring
  more of the gold entities but not the ones the failures miss: `rule/5712` for a
  question that names the rule by id, the owners' host cards for the multi-hop
  questions, the other host-days for an aggregation
  ([eval/results/RESULTS.md](../eval/results/RESULTS.md)).
- `uv run kg ask "QUESTION" [--strategy vector] [--backend gemini|local] [--thinking
  low|medium|high] [--top-k N]` prints the answer, the cited ids (and any cited id that
  is in no context card), the retrieved card ids with scores, context size, prompt /
  output / thinking tokens (with the Gemini cost) and latency. Read-only; one LLM call.
- Observed before the smoke run: the cards for an entity are found by description, not
  by id. "Which Wazuh rule detects sshd brute force with a non-existent user?" ranks
  `rule/5712` first (0.93); "What does Wazuh rule 5712 detect?" does not have it in the
  top 20 (the generic 50x rule cards rank higher). Dense embeddings do not match
  numeric identifiers, an expected weakness of vector RAG, left as it is.
- First local answer (`--backend local`, "Which team owns lab-db-01?"): correct with
  both citations; prompt 1581 tokens for a ~1200-token context, 12.6 s including loading
  the model into the GPU.
- Source: https://neo4j.com/docs/neo4j-graphrag-python/current/user_guide_rag.html
  (VectorRetriever, Embedder interface).

## D19. Benchmark question schema and the smoke run

- `eval/README.md` is the template for the question sets: JSONL with `id`, `type`
  (single-hop, multi-hop, aggregation, coverage-gap, unanswerable), `question`,
  `gold_cypher`, `gold_entity_ids`, `gold_answer`, `notes`. `gold_cypher` is read-only
  Cypher on the snapshot graph whose rows return `answer` and `entity_ids` (the path's
  nodes, alerts excluded); `uv run kg gold FILE` runs it and writes the gold fields
  (`--check`: stale?). No rows = unanswerable, and `kg gold` enforces that per type.
  `eval/questions/smoke.jsonl`: 10 questions, 2 per type; the main graph and the offline
  build give the same gold.
- `uv run kg eval FILE [--strategy] [--backend] [--ids] [--dry-run]` answers and scores
  a set and writes `eval/results/<set>-<strategy>-<backend>.json`. Correct (automatic):
  every gold value appears in the answer as a whole token, or "not found in the data"
  for an unanswerable question. recall@k: the share of gold entity ids in the k context
  cards. `--dry-run` retrieves only and estimates the cost.
- Smoke run of the vector baseline ([eval/results/RESULTS.md](../eval/results/RESULTS.md)):
  Gemini 5/10 correct (single-hop 1/2, multi-hop 0/2, aggregation 1/2, coverage-gap
  1/2, unanswerable 2/2), mean recall@10 0.68, 34 660 tokens, $0.077 (dry-run estimate
  ≤ $0.117), 4.4 s mean latency; local `wg-qwen9b` 2/3 on sh-1, mh-1, un-2, largest
  prompt 5493 tokens (the 8K window holds). Reading the 13 answers confirms every
  automatic verdict. Every failure is a retrieval miss answered faithfully (no cited id
  outside the context, no invented fact); the unanswerable traps were not taken.
- The packer's estimate ran 6–9 % below the backends' prompt counts (un-2: estimated
  ~5080 prompt tokens, Gemini 5528, Ollama 5493); the 8K local window still leaves
  ~1.6K tokens of margin above a full 5000-token context and 1024 answer tokens.
- Fairness (stage 2b): every gold entity must be described by a card (`DESCRIBES`), so
  a question is answerable from the data the shared corpus covers and measures
  retrieval, not the corpus scope. `kg gold` marks a question that breaks the rule and
  `kg gold --check` exits 1 (`evaluation.undescribed`: one query per label of the gold
  ids). The smoke set passes; a planted question needing T1003 (no fired rule detects
  it, so it has no card) is flagged in the live test. Rule stated in
  [eval/README.md](../eval/README.md#fairness-answerable-from-the-corpus).

# Stage 2b — onboarding, equal budget, hybrid retriever

Numbers measured on 2026-11-18 on the throwaway Neo4j with the snapshot graph (`kg load
all --offline`; fingerprints identical to the main graph's, which was only read).
Teammate onboarding: [onboarding.md](onboarding.md). Equal budget and fairness: D17–D19.

## D20. Entity linking without an LLM

- `kg/kg/retrieval/linking.py`, step (a) of the hybrid strategy. Exact ids anywhere in the
  question: technique (`T1110`, `T1110.001`), tactic (`TA0006`), mitigation (`M1036`);
  rule ids only after "rule(s)" or "sid" ("rules 5710 and 5712"), agent ids only after
  "agent", so levels, counts and dates are never linked. Each id must be a node.
- Exact names as a whole phrase of the question (lower case, punctuation ignored): host
  and team names and runbook ids, titles and slugs (read once); technique, tactic and
  mitigation names through the new full-text index `entity_names`. The question's words
  (stopwords dropped) go to the index OR'ed, it proposes up to 100 names, and only a name
  that occurs as a whole phrase is linked. An ATT&CK name inside a longer linked ATT&CK
  name is dropped ("Execution" inside "User Execution"), but not inside a runbook title
  ("SSH brute force" links the runbook, T1110 *Brute Force* and T1021.004 *SSH*).
- The index is queried with the Cypher 25 `SEARCH` clause: `db.index.fulltext.queryNodes`
  is deprecated as of Neo4j 2026.10 (the server says so in a notification).
- Fallback only when nothing is named: the top 3 cards by vector similarity, then
  `(:Card)-[:DESCRIBES]->(entity)` in the same READ query (neo4j-graphrag
  `VectorCypherRetriever`); the card's subject gets the card's score, its other entities
  half of it, at most 6 seeds. Scores: 1.0 exact id, 0.9 exact name. These numbers were
  set before the smoke run and not tuned.
- Smoke questions: sh-1, ag-1 → the host; sh-2 → `Rule:5712` (the vector miss of D18);
  mh-1 → `Tactic:TA0006` ("Credential Access"); mh-2 → the runbook (title "Unauthorized
  sudo"); un-2 → lab-backup-01 and T1590.005 (*IP Addresses* is a technique name:
  lexical noise, harmless). ag-2, cg-1, cg-2 and un-1 name nothing and use the fallback.
  Linking takes ≤ 0.1 s; no LLM call.
- Source: https://neo4j.com/docs/cypher-manual/current/indexes/semantic-indexes/full-text-indexes/
  (multi-label `ON EACH`, `standard-no-stop-words` analyzer, `SEARCH` preferred as of
  2026.09).

## D21. Schema-aware expansion

- `kg/kg/retrieval/expansion.py`, step (b). From the linked entities it follows only the
  ontology's relationship types (`IN_TACTIC`, `SUBTECHNIQUE_OF`, `MITIGATED_BY`, `USES`,
  `CHILD_OF`, `DETECTS`, `COVERS`, `RUNS_AGENT`, `OWNED_BY`) in both directions, up to 2
  hops. Alerts are never listed: `(Rule)<-[:TRIGGERED_BY]-(Alert)-[:RAISED_ON]->(Host)` is
  one aggregated `ALERTS` edge per rule and host (count, first and last time, top source
  IPs and users) and counts as one hop. Cards and `DESCRIBES` are left out.
- Fan-out: per node, type and direction the neighbours that alerts touch most come
  first (then by id), 10 when expanding a seed and 5 at hop 1; the line gives the total
  (`techniques in this tactic (IN_TACTIC ←, 68, top 10 by alerts)`), so counts stay honest.
- One fact block per node: its own properties (to-one relationships, a host's owner and
  agent and a sub-technique's parent, written as properties), the alerts that touch it,
  then one line per relationship group it expanded. Entities appear as typed ids
  (`Rule:5712`), the ids the answer prompt asks to cite; ATT&CK descriptions are cut to
  their first sentence (the cleaning is shared with the corpus in `kg/text.py`).
- Ranking: link score × 0.5^hop, × 1.5 when alerts touch the node; the shared packer
  keeps that order. Every block is measured with the Qwen3 tokenizer (D23).
- `--no-expansion` keeps 0 hops: only the linked entities' own blocks.
- Limit seen in the smoke run: 2 hops from a tactic reach techniques and their rules, not
  the hosts and owners (mh-1 needs 5 hops); such questions rely on Text2Cypher (D22).

## D22. Text2Cypher and the Cypher guard

- `kg/kg/retrieval/text2cypher.py`, step (c): one generated query for counts, lists and
  filters. The prompt is neo4j-graphrag's `Text2CypherTemplate` with our own text; the
  call goes to the answer backend (`llm.generate`). Not `Text2CypherRetriever`: it runs
  the query right after its own EXPLAIN check (`query_type != "r"` in the 1.24.0 source),
  and our guard must run first; the backends also need thinking control and token
  counts (D17). Not its `extract_cypher` either: it back-quotes multi-word labels by
  regex, which can rewrite a valid query; we take the first code fence or the text.
- Schema from the ontology, not `apoc.meta`: `SCHEMA_PROPERTIES` and
  `SCHEMA_REL_PROPERTIES` in `kg/kg/ontology.py` (types and value formats, e.g.
  `Alert.timestamp: STRING (UTC 'YYYY-MM-DDTHH:MM:SS.mmmZ')`), with the relationship
  triples; Card, provenance and STIX ids are left out (~880 tokens). A live test checks
  every entry against the graph's `valueType()`.
- Few-shot: 10 examples in `kg/ontology/text2cypher_examples.jsonl`. `load_examples()`
  refuses an example whose question equals or nearly equals (word Jaccard ≥ 0.5) a
  question in `eval/questions/*.jsonl`, or whose Cypher equals a `gold_cypher`; a unit
  test runs that check, and a live test runs every example through the guard (all
  return rows). The linked entities (by id or name, not the vector guesses) go into the
  prompt as patterns, `(:Rule {id: 5712})`.
- Guard (`kg/kg/retrieval/guard.py`), before anything runs:
  1. text, with strings and comments masked: one statement; no CREATE, MERGE, SET,
     DELETE, REMOVE, DROP, FOREACH, LOAD CSV, USE, SHOW, GRANT, …; CALL only for
     `db.labels`, `db.relationshipTypes`, `db.propertyKeys` (so no CALL subquery and no
     `CALL {…} IN TRANSACTIONS`); no `apoc.*`, `dbms.*`, `gds.*`; no EXPLAIN / PROFILE /
     CYPHER prefix; a RETURN; a final `LIMIT`, appended when missing and lowered to 50;
  2. `EXPLAIN` (planned, not run): query type `"r"`, and no procedure outside the
     allowlist, `LoadCSV` operator or apoc/dbms function in the plan. On Neo4j 2026.10.2
     `LOAD CSV` and APOC functions plan as `"r"`, so the query type alone is not enough.
  Then it runs through `ReadOnlyGraph.records()`: a READ transaction (the server rejects
  writes anyway, D4), `unit_of_work` timeout 5 s (a live test sees
  `TransactionTimedOut`), at most 50 rows fetched. Unit tests reject 39 write and
  malicious queries in the text layer and 9 in the plan layer; live tests check that
  writes leave the graph unchanged and that the plan layer alone catches LOAD CSV,
  APOC and procedures.
- On rejection, error (syntax, timeout, backend) or no rows the context is linking +
  expansion. The trace keeps the Cypher as generated and as run, the status, reason,
  rows, tokens and time; `kg ask` prints it, `kg eval` stores it per question.
- Rows become one context item: the query, then one JSON object per row (≤ 2000 tokens;
  nodes without embedding or provenance); its entity ids come from nodes, typed ids and
  columns named after a label (`host`, `rules`, …), each checked in the graph.
- Smoke: all 10 Gemini queries passed the guard (8 with rows, the 2 traps empty); the
  local model reversed `DETECTS` once (valid Cypher, no rows, fallback).
- Limits: the text layer is a deny list over Cypher keywords and fails closed (a column
  alias `use` is refused); read-only transactions stay the backstop.
- Sources: https://neo4j.com/docs/neo4j-graphrag-python/current/user_guide_rag.html
  (Text2CypherRetriever, "not guaranteed to be syntactically correct"),
  https://neo4j.com/docs/cypher-manual/current/planning-and-tuning/execution-plans/
  ("EXPLAIN: plans the query but does not run it"),
  https://neo4j.com/docs/python-manual/current/transactions/ (`unit_of_work(timeout=…)`;
  read mode is not access control), the neo4j 6.4.1 driver source for
  `ResultSummary.query_type` (`"r"`, `"rw"`, `"w"`, `"s"`; the API page could not be read
  in full) and the neo4j-graphrag 1.24.0 source of `Text2CypherRetriever`.

## D23. Hybrid strategy and the smoke comparison

- `kg/kg/retrieval/hybrid.py`: context = the Text2Cypher rows item (when valid) + the
  fact blocks, in that order, same 5000-token budget and answer prompt as `vector`.
  `kg ask|eval --strategy hybrid [--no-text2cypher] [--no-expansion]`; result files are
  named by variant (`smoke-hybrid-no-t2c-gemini.json`) for the ablations later.
  `--dry-run` counts both LLM calls (≤ $0.261 for the smoke set).
- Equal budget, measured: every hybrid item is counted with the Qwen3 tokenizer that
  `Card.tokens` comes from (`kg.embeddings.TokenCounter`, Ollama `prompt_eval_count`,
  ~22 ms per item, cached by text). The first smoke run counted characters / 3, and the
  check with the tokenizer showed the fact text 23 % larger than counted (up to 42 %),
  i.e. more context than the baseline. That run is kept as
  `eval/results/smoke-hybrid-estimated-budget-*.json` (same verdicts).
- Smoke run ([eval/results/RESULTS.md](../eval/results/RESULTS.md#vector-vs-hybrid-stage-2b)),
  Gemini, 10 questions: vector 5/10, hybrid 10/10 (every type 2/2); mean recall@k 0.83 →
  0.93; 63 865 → 79 568 tokens (Text2Cypher 22 719); $0.128 → $0.154; mean latency
  4.6 → 15.1 s, median 3.9 → 11.4 s (the Text2Cypher call; two outliers on Gemini's side,
  41.9 s and 16.0 s). Local `wg-qwen9b` on sh-1, mh-1, un-2: 2/3 for both. All answers
  read: the verdicts hold, no id cited outside the context.
- The 10 smoke questions were in view while the hybrid was built; the teammates' set is
  the real comparison, with the ablation flags.
- Cost of the stage: $0.495 on Gemini (onboarding checks $0.011 + $0.021 for the hybrid
  `kg ask`, vector re-run $0.128, one calibration `kg ask` $0.014, hybrid $0.166 +
  $0.154 after the budget fix).

# Stage 2c — Microsoft GraphRAG (Local, Global, DRIFT)

Measured on 2026-11-19. GraphRAG indexes the same 111 cards as the other strategies and
keeps its own index files in `kg/msgraphrag/`; the Neo4j graphs are not touched.

## D24. GraphRAG setup: version, models, entity types, rate limits

- **Version**: `graphrag==3.3.0` (2026-10-08, the current release on PyPI) as kg's
  optional dependency group `msgraphrag` (`uv sync --extra msgraphrag`). It resolves next
  to neo4j-graphrag 1.24.0 and changes none of kg's pins (103 packages added, among them
  LiteLLM 1.100.1, pinned by graphrag-llm), so no separate project is needed. graphrag is
  imported lazily; kg works without the extra. A plain `uv sync` removes it again.
- **Project directory** `kg/msgraphrag/`: `settings.yaml`, `prompts/` (graphrag's
  defaults as `graphrag init` writes them, unchanged: no auto-tuning), `output/` (the
  index); `cache/` and `output/logs/` are gitignored. It is run through `uv run kg graphrag
  index|stats`, which puts `GEMINI_API_KEY` (environment, or the repo's `.env`, by name)
  into the environment for the `${GEMINI_API_KEY}` in settings.yaml, makes the relative
  paths absolute instead of graphrag's `chdir()` into the config directory, and points
  the Ollama `api_base` at `OLLAMA_API_BASE`. (`graphrag init` 3.3.0 names
  `drift_search_reduce_prompt.txt` in its settings but writes `drift_reduce_prompt.txt`;
  settings.yaml uses the file that exists.)
- **Input**: `kg/data/corpus/cards.jsonl` through graphrag's JSONL reader with
  `id_column: id`, so the document id is the card id (title too); the cards'
  `entity_ids` arrive in the documents' `raw_data`. Chunking keeps graphrag's default
  (tokens, 1200, overlap 100, `o200k_base`). Measured with the reader and chunker (no
  LLM): 111 documents → 111 text units, one per card, text unit = card text, largest
  896 `o200k_base` tokens (29 919 in all; 32 002 with the Qwen3 tokenizer, D15).
- **Indexing model: `gemini-3.1-flash-lite`, Standard tier, thinking `minimal`** (its
  default, set explicitly). USD per 1M input / output tokens, thinking billed as output:

  | option | input | output |
  |---|---:|---:|
  | gemini-3.1-flash-lite, Standard | 0.25 | 1.50 |
  | gemini-3.5-flash-lite, Standard | 0.30 | 2.50 |
  | gemini-4-hydrogen, Flex | 0.75 | 3.75 |
  | gemini-4-hydrogen, Standard | 1.50 | 7.50 |
  | gemini-3.1-flash-lite, Flex | 0.125 | 0.75 |

  Flex was the first candidate. LiteLLM 1.100.1 can request it (`service_tier: flex`
  becomes `"serviceTier": "flex"` in the generateContent body; checked against a local
  fake endpoint, no paid call), but Google documents Flex only for the Interactions
  endpoint, as a preview with a 1–15 minute latency target per request and best-effort
  capacity (503/429, no fallback to Standard). And Hydrogen on Flex still costs 3× / 2.5×
  Flash-Lite on Standard. 3.1 Flash-Lite is the cheapest current model (stable, May 2026;
  the 2.5 models are served only to projects that used them before). 3.5 Flash-Lite is
  newer and Google's suggestion for new projects, at 1.2× / 1.7× the price; the 3-card
  calibration (D25) checks that 3.1 Flash-Lite's extraction is good enough.
- **Query model: `gemini-4-hydrogen`, thinking `low`**, as every strategy (D1, D17), for
  Global and DRIFT, which make their own LLM calls through LiteLLM. LiteLLM 1.100.1
  predates Gemini 4: it treats only `gemini-3*` as thinking-level models and would turn
  `reasoning_effort` into a `thinkingBudget`. So `thinkingConfig.thinkingLevel` goes in
  `extra_body`, which LiteLLM merges into `generationConfig` (checked on the fake
  endpoint: `{"thinkingConfig": {"thinkingLevel": "low"}, "max_output_tokens": 4096}`).
  Local search answers through kg's own backend (D26).
- **Embeddings**: Ollama `qwen3-embedding:0.6b` through LiteLLM's `ollama` provider,
  `vector_size: 1024` for the LanceDB store. Same vectors as kg's embedder (cosine 1.0
  on a card text).
- **Entity types**: the ontology's node types, `technique, tactic, mitigation, rule,
  host, team, agent, alert activity, runbook`, instead of graphrag's
  `organization, person, geo, event`, plus `ip address, user account, software`.
  "alert activity" stands for the alert counts of the activity cards (alerts are never
  cards, D15). The three extra types came from the calibration: without them the source
  IPs and user names of the activity cards and the tools named in mitigation texts
  (WSUS, Ansible, OpenVAS) were all typed `AGENT` (21 of 50 entities), while an agent in
  the ontology is a Wazuh agent. One configuration: no prompt tuning, no ablation, and
  no entity resolution beyond graphrag's own merge by exact title (D25 measures the
  splits). graphrag's relationships stay untyped (a description and a strength); D25
  compares them with the ontology's types.
- **Rate limits and failures**: `concurrent_requests: 4` (default 25), a sliding window
  of 60 requests per minute per model, exponential backoff with 6 retries (2–60 s), and
  503 and connection errors retried (graphrag-llm's default skip list gives up on them).
  graphrag logs a failed LLM call instead of stopping, and a failed extraction leaves its
  card without entities, so `kg graphrag index` counts the ERROR records of the
  `graphrag` loggers and the text units without entities, and exits 1 when there are
  any. Re-running is cheap: the JSON cache (one file per request, per step) answers
  every call that already succeeded.
- **Cost accounting**: each cached response keeps its `usage` (prompt and completion
  tokens, thinking included, as LiteLLM reports them for Gemini); the entries a run
  creates are the calls it paid for. `index_run.json` next to the index records them
  per step (extraction, description summaries, community reports, embeddings).
- **Index** (2026-11-19, `kg graphrag index --phase graph`, then `--phase reports`):
  graphrag's standard workflows in two phases, so the community reports could be
  estimated from the real communities before they were paid for (graphrag's own
  report contexts rebuilt without an LLM: 128 reports, ~424K prompt tokens,
  $0.20–0.28). A 3-card calibration ($0.0173, with the first entity-type list, so its
  extractions were not reused) had estimated $0.37–1.23 (mid $0.65) for the index.

  | step | calls | prompt tokens | output tokens | $ |
  |---|---:|---:|---:|---:|
  | extraction, 1 gleaning (2 calls per card) | 222 | 517 198 | 113 800 | 0.3000 |
  | description summaries | 455 | 94 439 | 41 692 | 0.0861 |
  | community reports | 128 | 416 061 | 84 266 | 0.2304 |
  | embeddings (Ollama) | 56 | 134 074 | – | 0 |
  | **total** | 861 | 1 161 772 | 239 758 | **0.6166** |

  Thinking tokens: 0 at `minimal`. No failed call (0 ERROR log records, every text
  unit has entities). 14.4 minutes (extraction and summaries 11.5). Result: 111
  documents, 111 text units, 621 entities (software 197, rule 120, technique 96,
  mitigation 53, alert activity 31, user account 29, host 25, tactic 22, runbook 20,
  team 10, ip address 10, agent 8), 1 009 relationships, 128 communities with a report
  each (level 0: 18, level 1: 67, level 2: 43). `kg/msgraphrag/output/` is committed
  (5.3 MB: parquet tables, LanceDB vectors, `index_run.json`), so teammates query
  without re-indexing; `kg graphrag stats` prints the counts and the cost per run.
- Sources: https://pypi.org/project/graphrag/3.3.0/,
  https://aistudio.google.com/docs/pricing (prices above, 2026-11-19),
  https://aistudio.google.com/docs/models (stable models, 2.5 access, the suggestion
  for new projects), https://aistudio.google.com/docs/flex-inference (Flex: preview,
  Interactions endpoint, latency, 503/429),
  https://aistudio.google.com/docs/thinking (levels: Flash-Lite 3.1/3.5 default
  `minimal`; Hydrogen `low`–`xhigh`, default `high`, no `minimal`),
  https://aistudio.google.com/docs/rate-limits (Tier-1 limits are shown per project in
  AI Studio, not on the page), and the graphrag 3.3.0 / graphrag-llm / LiteLLM 1.100.1
  sources for the reader, chunker, cache, retry list and Gemini request mapping.

## D25. Extraction quality against the ontology, measured without an LLM

- `uv run kg graphrag quality` (`kg/kg/msgraphrag_quality.py`) aligns graphrag's
  entities with the graph's nodes (exact ids in the title, a bare number typed RULE or
  AGENT, or the title equal to a node's name; read through ReadOnlyGraph) and writes
  `kg/msgraphrag/output/quality.json`. graphrag's relationships are untyped; one with
  both ends aligned is checked for a direct relationship in the graph, alerts linking
  the two (host, rule, detected technique), a 2-hop path, or none.
- Results ([msgraphrag.md](msgraphrag.md#extraction-quality-against-the-ontology)):
  entity recall per card 0.97 (539 / 558); 385 of 621 extracted entities have no node
  (software, user accounts, IPs: values the ontology keeps as properties or does not
  model, and a few wrongly typed ones); 77 of the 108 ontology entities in the cards
  are split over 2–3 graphrag entities (every technique, 34 of 40 rules: `5712` in rule
  cards, `RULE 5712` in activity cards); of 354 relationships with both ends aligned,
  290 match a direct relationship, 25 alerts, 32 a 2-hop path, 7 none (all stated in
  ATT&CK prose). Wrong or invented, checked by hand: rule 5715 → T1021.004 (the graph
  has 5715 DETECTS T1021, T1078), the revoked T1562.001 with a name from the model, the
  bastion's SSH service typed as a technique, and merged descriptions that drop the
  alert counts.
- graphrag's merge by exact title is kept as it is (no entity resolution): the splits
  are part of what this comparison measures.
- The alignment is lexical: generic words that equal an ATT&CK name align with that
  technique and near-miss titles do not, so the counts are approximate both ways; the
  examples were checked against the cards.

## D26. GraphRAG strategies in the common interface, and the fairness rules

- `kg ask|eval --strategy graphrag-local|graphrag-global|graphrag-drift`
  (`kg/kg/retrieval/graphrag.py`). They read `kg/msgraphrag/output`, not Neo4j (`kg ask`
  and `kg eval` open no database for them), and need `uv sync --extra msgraphrag`.
- **graphrag-local**: graphrag's `LocalSearchMixedContext` with the parameters of its
  own factory (top 10 entities by description embedding, 10 relationships each; text
  units 50 %, community reports 15 %, entities and relationships the rest), budget
  5000. Its text (graphrag's tables) is escaped and wrapped in `<context>` and goes to
  kg's shared answer prompt and backend, so Local is compared with vector and hybrid
  on retrieval only (one LLM call; `--backend local` works too).
- **graphrag-global**: `GlobalSearch` with graphrag's map, reduce and knowledge
  prompts (general knowledge off), static selection, map batches and reduce data of at
  most 5000 tokens, graphrag's default answer lengths, over the reports of the 18 root
  communities: community level 0, condition C0 of the GraphRAG paper (D27), as
  `graphrag query --method global --community-level 0` does. graphrag's query default
  is level 2, and in graphrag 3.3.0 the "roll-up" to the deepest community per entity
  keeps every report up to the level (`read_indexer_reports` groups the communities
  table by its own `title`): 128 reports, 16 map calls and a reduce per question. At
  level 0 there is nothing to roll up (18 reports, all level 0, checked by a live
  test): 3 map calls and a reduce.
- **graphrag-drift**: `DRIFTSearch` with graphrag's prompts: a HyDE expansion with a
  randomly chosen report as template (so DRIFT is not deterministic), a primer over the
  k most similar reports, rounds of follow-up local searches (each context at most 5000
  tokens; graphrag's DRIFT defaults: text units 90 %, reports 10 %), a reduce. Breadth
  scaled down from graphrag's 20 reports / 5 folds / 3 rounds (up to 67 calls a
  question) to 5 / 1 / 2 (at most 13). The 5 largest reports are 4 505 tokens, so the
  primer's one call stays within the budget too. graphrag 3.3.0's DRIFT does not read
  `data_max_tokens`, `primer_llm_max_tokens`, `reduce_max_tokens` or `concurrency`;
  its reduce over the intermediate answers (at most 11) has no budget.
- **Fairness rules** (with D17–D19):
  - the same 111 cards, one text unit each; nothing else is indexed;
  - the same 5000-token context budget per call, counted with the cards' Qwen3
    tokenizer: graphrag's context builders get a tokenizer that counts through Ollama
    (`QwenTokenizer`; long texts in pieces of at most 4000 characters, at most one
    token high per piece);
  - the same answer model for every call: `gemini-4-hydrogen`, thinking low, at most
    4096 output tokens; no response cache at query time;
  - the same embedding model; graphrag embeds the question as it is (its design),
    without the Qwen3 query instruction kg's strategies use (D16);
  - the same scoring: `correct` as before (every gold value as a whole token).
    "Not found" also accepts graphrag's answers: its no-data sentence (Global, when
    every map point scores 0) or a reply that says the data does not contain it
    (graphrag's prompts say "just say so"; the pattern was fixed before the run).
    Every verdict on an unanswerable question is read by hand;
  - graphrag's citations (`[Data: Reports (2, 7, +more)]`, and table rows cited
    without `Data:` under kg's prompt, `[Entity:5]`) are parsed; a cited record the
    strategy did not read counts as cited outside the context;
  - recall@k with the same entity ids: every record maps to the cards it came from
    (text unit → document = card), the items are those cards, k their number.
    `trace.cards` tells cards whose own text was in the context from cards reached only
    through graphrag's descriptions and reports; for Global and DRIFT
    `trace.answer_cards` holds the cards behind the records cited in what reached the
    final call. Global reads every root report, and the roots partition the graph,
    so its recall@k covers nearly the whole corpus; `answer_cards` is its selective
    measure.
- **Counting**: graphrag reports tokenizer estimates, so the query model is wrapped and
  each call's usage comes from the API response (streamed calls are made unstreamed:
  same prompt, one chunk). `kg eval` records `llm_calls` per question and, as
  `tokens.retrieval`, the calls before the final one (as Text2Cypher for hybrid).
  `--dry-run` estimates Global from graphrag's real map batches and DRIFT from its
  call limits.
- **graphrag-llm 3.3.0 sends no JSON mode**: it passes `response_format=None`, which
  blocks its own `{"type": "json_object"}` default (checked on the fake endpoint). The
  map and local-search replies are JSON because the prompts ask for it and graphrag
  repairs them (json_repair); a reply it cannot parse is skipped with a warning, which
  the strategies keep in `trace.warnings` (errors in `trace.errors`). The DRIFT primer's
  structured output is sent (`response_json_schema`). Kept as released.
- Tests: unit tests drive graphrag's own GlobalSearch and DRIFTSearch with a scripted
  model on fixture tables (calls, citations, cards, the no-data answer); a live test
  builds a Local context from the committed index (Ollama only).

## D27. Smoke comparison of the five strategies; Global over the root reports (C0)

- **Global reads the 18 root reports**, condition C0 of the GraphRAG paper: Edge et
  al., "From Local to Global: A Graph RAG Approach to Query-Focused Summarization",
  arXiv:2404.16130 (https://arxiv.org/abs/2404.16130, v2 of 19 Feb 2025; quotes from
  its HTML version). C0 "Uses root-level community summaries (fewest in number) to
  answer user queries" (§4.1.2). On cost, Table 2's caption: "Root-level community
  summaries (C0) require dramatically fewer tokens per query (9x-43x)", and §5.1:
  compared with source text summarization, "for root-level community summaries (C0),
  it required over 97% fewer tokens". On quality, §5.1: "For a modest drop in
  performance compared with other global methods, root-level GraphRAG offers a highly
  efficient method for the iterative question answering that characterizes sensemaking
  activity, while retaining advantages in comprehensiveness (72% win rate) and
  diversity (62% win rate) over vector RAG." Those are LLM-judged head-to-head win rates
  on global sensemaking questions over ~1M-token podcast and news corpora, with an 8k
  context window; the same section finds that "vector RAG produces the most direct
  responses across all comparisons". The smoke questions ask for specific facts and
  are scored on exact values, which is closer to directness than to comprehensiveness.
- Here the root reports are 12 595 Qwen3 tokens of the 65 759 in all 128 (5.2× fewer;
  the hierarchy has 3 levels): 3 map batches instead of 16, $0.038 a question against
  an estimated ≤ $0.28 for all 128 reports. graphrag's level filter keeps the 18
  level-0 communities (0–17) and nothing else; the roll-up of D26 has nothing to merge
  at level 0 (level 1 gives 85, level 2 all 128). A live test checks the 18.
- **Smoke results** (eval/results/RESULTS.md, every graphrag answer read): hybrid 10/10,
  graphrag-drift 7/10 (8/10 read), vector 5/10, graphrag-local 4/10, graphrag-global
  4/10. Cost per question: Local $0.011, vector $0.013, hybrid $0.015, Global $0.038,
  DRIFT $0.230 (13 calls, 51 s).
  - **Global (C0)** answered the two single-hop questions from one report each. On the
    other 8, every map point scored 0 and graphrag returned its canned no-data answer:
    right for the unanswerable two, wrong for six. Re-running mh-1 and ag-1 with the
    replies recorded ($0.076) showed parsed JSON with `"score": 0` and reasons ("the
    provided data tables do not contain sufficient information to determine…"). The
    root reports summarise ~33 entities each and keep themes, not host–rule links or
    alert counts (D25: merged descriptions already drop counts).
  - **DRIFT** answers from card text: its local searches give text units 90 % and
    reports 10 % of each 5000-token context (graphrag's defaults), no report fits in
    500 tokens, entities and relationships get 0 %. Over 10 follow-ups it read the
    text of 49 cards per question (k 54): more context than any other strategy, at 15×
    hybrid's cost.
  - **Local** gets graphrag's entity and relationship tables plus the text of ~9
    cards in the same 5000 tokens where vector fits ~20 cards; it lost the multi-hop,
    aggregation and coverage-gap questions vector also lost, plus ag-1 and cg-1.
- **Decline pattern**: DRIFT's un-2 ("it is not possible to identify any source IP
  addresses… The dataset does not contain any security alerts…") is a correct decline
  that the pattern, fixed before the run, missed. The pattern now also accepts
  "dataset … does not contain" and "not possible to identify/determine"; the stored
  verdict stays automatic, the table shows both. Unanswerable verdicts are still read.
- **Every graphrag reply is kept** in `trace.replies`: graphrag scores a map reply
  without its `points` as 0 silently, so a 0 must be checkable.
- **Estimates**: DRIFT cost $2.30 against a dry-run bound of $2.11; its prompts were
  below the estimate, its calls returned 1 443 output + thinking tokens on average,
  above the assumed 1000. DRIFT's dry run now assumes 2000 per call.
- **Stage 2c spend**: calibration $0.0173, index $0.6166, smoke Local $0.1076, Global
  $0.3843, DRIFT $2.3044, Global reply check $0.0764: **$3.5066**.

# Stage 3 — benchmark harness

Built so the teammates' question set can be run as soon as it is frozen. Numbers
measured on 2026-11-19 on the throwaway Neo4j with the snapshot graph. How to use it:
[eval/README.md](../eval/README.md).

## D28. Dev/test split, a frozen test file, and sensemaking questions

- **Two splits.** `eval/questions/dev.jsonl` (the 10 smoke questions and 2 sensemaking
  ones) may be used to tune retrieval code and prompts; `test.jsonl` (the teammates'
  set) never is. The smoke set guided the hybrid's design (RESULTS.md, stage 2b caveat),
  so its scores cannot be reported as a benchmark; the test split is the answer to that.
- **Freezing** is mechanical, not a promise: `kg eval freeze` writes
  `test.manifest.json` (SHA-256 of the file, counts per type), and `kg bench` and
  `kg eval` refuse a test file that does not match it; `kg gold` will not rewrite a
  frozen file. A deliberate new version means deleting the manifest and saying so.
- **`kg gold [--check]`** covers both splits by default: schema (keys, type, id prefix
  per type, key points only and always on sensemaking), gold from Cypher, fairness (every
  gold entity has a card, D19), no id or question text shared between the splits, and
  counts per type.
- **Sensemaking** (`sm-`): open questions over the whole lab ("what are the main attack
  themes…", "how well is the lab covered by monitoring and runbooks…"). GraphRAG's
  Global and DRIFT search were designed for exactly these (Edge et al.,
  arXiv:2404.16130, D27), and the five fact-lookup types alone would test them only
  outside that design. The gold is 4–6 hand-written `gold_key_points` (a new key, empty
  for the other types) scored by the judge (D30); the question's `gold_cypher` returns
  the evidence behind them, so `gold_entity_ids` exist for recall@k and fairness, and the
  key points can be checked against the rows. The two dev examples' key points were
  written from those rows (sm-1: 13 detected techniques with alert counts; sm-2: agent
  status, monitored host without an agent, runbook coverage of fired techniques, 9
  techniques without a runbook).

## D29. Runner: same questions, resumable files, subsets, a budget guard

- **`kg bench`** runs strategies question by question (every strategy on a question
  before the next one), so a run stopped by the budget or an API error leaves the
  strategies on the same questions, which the paired test needs. One JSONL per
  strategy and backend; one line per question, appended as soon as it is scored.
- **Resuming**: a re-run with the same directory skips finished questions. Every row
  carries the run settings (split, question-file SHA-256, subset, thinking level, judge
  version) and a file must not mix them, so a changed question file or judge prompt
  cannot silently merge with old rows. Rows also record the git commit (`+dirty` when
  kg/ or the questions have uncommitted changes) and the UTC time.
- **Ablations as strategies**: `hybrid-no-text2cypher` and `hybrid-no-expansion` (the
  flags of `kg eval`, D23), so they are reported and tested like any strategy.
- **Subsets**: `--subset N --seed S` draws a stratified sample (largest-remainder
  quotas by type, every type at least once, `random.Random(seed)` over sorted ids), for
  graphrag-drift at ~$0.23 a question. The report compares strategies on the questions
  they share.
- **Budget**: the dry run needs neither Neo4j nor an LLM: questions left × measured
  cost per question (mean and max: the smoke run, D27, for the graphrag strategies; the
  dev calibration for vector and hybrid, whose sensemaking answers cost ~50 % more than
  the smoke mean) plus the judge's. A Gemini run must pass `--max-usd`; it refuses to
  start when the upper estimate is above it, and stops before a question whose upper
  estimate could take the actual spend (answers + judge) past it.
- Unit tests now cannot create a real Gemini client (`tests/unit/conftest.py`): while
  the judge was being wired in, one CLI test reached it and 5 unit-test runs made real
  judge calls (~$0.04) before the guard was added.

## D30. Metrics and the LLM judge

- **Correctness, with the scorer recorded per row.** The automatic check of stages
  2a–2c (`contains`: every gold value appears in the answer) misses extra, wrong items
  (RESULTS.md), and a regex extraction of "the answer's set" from free text fails the
  other way: long answers (DRIFT, Global) name many entities as context (DRIFT's
  correct cg-1 answer lists every host's agent status). So the judge only *extracts*
  what the answer gives as its answer (`items`, or `declined`), seeing the question and
  the answer but neither the gold nor the context, and the comparison is deterministic:
  - `set`: every gold row matched by an item that contains all its values as whole
    tokens, and every item matching a row (an extra item is wrong);
  - `numeric`: one item whose number (the last stand-alone one) equals the gold;
  - `decline` (unanswerable): declined, no item; an answer that is exactly "not found in
    the data" or GraphRAG's canned no-data reply needs no call;
  - `key-points` (sensemaking, or gold rows that are not short values): the judge marks
    each key point covered or not, with a quoted reason; correct at ≥ 75 % (4 of 5),
    since a good overview may phrase one point differently or leave it out;
  - `contains` stays in every row (`correct_contains`), and is the verdict when the
    judge is off or fails twice.
- **Retrieval**: recall@k (share of gold entities in the k items' entity ids) and
  precision@k (share of the k items holding a gold entity: k differs per strategy,
  9–36 cards or blocks for vector/hybrid on dev, 111 for Global, so recall alone rewards
  reading everything).
- **Faithfulness** (RAGAS-style): the judge splits the answer into factual claims and
  marks each supported or not by the context, without the gold; score = share
  supported, none for an answer without claims. The context is what the answering model
  saw; for graphrag-global/-drift, which answer through graphrag's own prompts, the
  records their search read (reports' full text, card texts, descriptions), the records
  behind the reduce input's citations first, up to 24K estimated tokens (~18K for
  Global's 18 root reports, up to the cap for DRIFT; checked on the smoke traces, not
  run live). Plus the deterministic check that no cited id is outside the context.
- **Judge**: `gemini-4-hydrogen`, thinking low (the same model as the answers: the
  benchmark compares retrieval strategies, not models, so self-preference bias affects
  all strategies alike). Prompts are files in `eval/judge/`; `judge_version` (model,
  thinking, SHA-256 of the prompts) is in every row. Replies are JSON constrained by a
  JSON Schema (`response_mime_type` application/json + `response_json_schema`,
  https://googleapis.github.io/python-genai/, "JSON Response Schema"); the prompts
  describe the fields in words without an example of the output, as that page advises.
  Each schema puts the reason or claim before the verdict. A reply that does not parse
  or fit is asked again once. Judge tokens and cost are kept apart from the strategy's.
- **Sanity check** (`kg judge-check`, eval/judge/labels.jsonl, $0.2703): 57 correctness
  labels (the 50 smoke answers of the five strategies as read in stages 2a–2c, DRIFT
  un-2 corrected to a decline; 3 hand-made extra-item traps; 4 hand-written sensemaking
  answers) and 10 faithfulness labels (5 vector answers checked claim by claim against
  their contexts, rebuilt with `retrieve`, identical cards; 5 copies with one false or
  context-absent fact). Correctness 56/57 (κ 0.96; `contains` 53/57, κ 0.85, passing
  both wrong extra-item traps), faithfulness 10/10. The miss: a team the answer named
  only as context was extracted as an answer (strict, not lenient). The prompt was not
  tuned to that label.
- **Dev calibration** (vector, hybrid, 12 questions, $0.7569; RESULTS.md): the judged
  verdicts equal the stage 2b ones on the 10 smoke questions; every judged answer was
  read, and the 4 sensemaking verdicts agree with a reading (the judge is strict on a few
  borderline key points, which would not change a final verdict). Faithfulness was 1.00
  for all 19 answers with claims: on this prompt Gemini stays within its context, so the
  metric is expected to matter for strategies with their own prompts (Global, DRIFT).
  Judge cost $0.0166 / $0.0147 a question (max $0.0377), now the dry run's default.

## D31. Statistics in the report

- `kg report` writes REPORT.md and two PNGs from the JSONL files only: no LLM, no clock,
  a fixed bootstrap seed, PNGs saved without a software tag (tested: two runs give the
  same bytes), so a report can be regenerated and diffed.
- **Confidence intervals**: percentile bootstrap over questions, 10 000 resamples, seed
  0, for accuracy, recall@k and faithfulness. One method for every metric, shares and
  means alike; with ~70 questions it is adequate, with the 2 questions per type of dev it
  is not (an interval collapses to a point when every value is equal), so the per-type
  tables give counts, not intervals.
- **Paired test**: correctness is paired by question, so hybrid (the strategy this
  project proposes) is compared with each other strategy by the exact McNemar test:
  the discordant pairs b (hybrid right only) and c (other right only), two-sided
  p = 2·P(X ≤ min(b, c)), X ~ Binomial(b + c, 1/2). Exact rather than the χ²
  approximation because b + c is small; the exact conditional test is conservative (the
  mid-p variant has more power, Fagerland, Lydersen & Laake, BMC Med. Res. Methodol.
  13:91, 2013), which suits a claim that one strategy is better. Only shared questions
  count, so DRIFT on a 20-question subset is compared on those 20. Holm's step-down
  correction over the comparisons with hybrid (up to 6).
- Cost and latency are reported next to accuracy (table and a log-cost scatter with the
  intervals), answers and judge apart. Figures follow the dataviz method: one sequential
  blue ramp with every heatmap cell labelled; one series colour with every point
  labelled in the scatter (more than three categorical colours in a scatter cannot be
  told apart reliably).
- Dev calibration: vector 50 % [25–75], hybrid 83 % [58–100], McNemar b = 5, c = 1,
  p = 0.22 on 12 questions: the harness works; 12 questions cannot separate them.
- **Stage 3 spend**: unit-test leak ~$0.04 (D29), judge check $0.2703, dev calibration
  $0.7569: **~$1.07**.

## D32. The test set: teammates' questions, triaged

- **Source**: Taufiq's 30 plain-English questions and Phuc's 14 in our schema
  (`eval/incoming/`, as received; an e-mail address removed). Phuc's are also his commit
  8f6257d (PR #1, merged); the incoming copy is a later revision whose notes differ in
  three questions. Every decision is in
  [eval/incoming/TRIAGE.md](../eval/incoming/TRIAGE.md); the result is `test.jsonl`, 35
  questions (Phuc 14, Taufiq 21): single-hop 5, multi-hop 9, aggregation 9,
  coverage-gap 3, unanswerable 7, sensemaking 2.
- **Triage rules** (the user's): keep what the data answers or a real "the data can't
  tell" question; edit only to make a question answerable and unambiguous (3 of Taufiq's,
  1 of Phuc's; originals in `notes`); drop what depends on things outside the data (the
  README scenario table, security advice: 3) and near-duplicates of dev (5). "Can we
  tell …" questions are typed by what the data supports (t-22: rule 40112 answers it).
  One more drop is ours: t-05 asks the same as Phuc's cg-4, which stays. t-28 ("which
  host would you investigate first") was first dropped as a judgement and restored on
  review: judging is what sensemaking asks for, so its key points accept either
  defensible pick (lab-jump-01, lab-web-01) and score the evidence.
- **Overlap with dev**: embeddings (`qwen3-embedding:0.6b`, cosine of raw texts) rank
  candidates, reading decides: every pair in this domain scores 0.50–0.85, and the top
  score (sh-4 ↔ cg-1, 0.852) is lexical, while a paraphrase (t-27 ↔ sm-1) scores 0.652.
- **Gold**: `kg gold` on the snapshot graph, nothing copied. Phuc's gold reproduced for 11
  of 14; mh-3 left out root (a destination user of every sudo alert), cg-4's row value
  "no agent" is a phrase that correct answers rarely contain verbatim (now "agent"), and
  two sm-3 key points named evidence that is in neither the gold rows nor the cards.
  "Data can't tell" questions express the missing field with `keys()` on existing nodes
  (`'person' IN keys(a)`), since an unknown label or property makes Neo4j print warnings
  on every `kg gold` run.
- **Ids**: Taufiq's questions keep their number (`t-01`…`t-30`); the schema check accepts
  that form for any type.
- **Known limits**: two sensemaking questions; 35 questions give ~±16-point overall
  intervals; mh-3 and mh-4 need links (user, IP per rule) the cards do not state.

## D33. Decline scoring: explained declines and corrected premises are correct

- **Rule** (the user's, on review of the test set): an answer to an unanswerable question
  is correct when it declines or corrects a false premise, even when it explains itself
  with facts from the data ("none: all three hosts with alerts have an owner: …"); it is
  wrong only when it asserts an answer to what was asked (a person, an owner, an IP, a
  time, a host that fits), hedged or not. The old rule (D30: `declined` and no extracted
  item) failed such explanations whenever the extraction listed the explaining entities.
- **How**: a fourth judge prompt, `eval/judge/decline.md`, used only by the `decline`
  scorer. It sees the question and the answer (not the gold, not the context) and
  returns a quoted `reason` and `asserted`; correct = not asserted. `extract.md` is
  unchanged, so `set` and `numeric` scoring behave as before; the judge version changes
  (prompt hash). Its examples are generic, none taken from the test questions.
- **Labels**: 8 synthetic correctness labels on dev un-1 and un-2 (the stored dev answers
  to them are plain declines, already labelled or free): 4 explained declines (a corrected
  premise with the real hosts and owners, "none" plus the teams that do own hosts, the
  IPs seen on other hosts as contrast, why the data cannot tell) and 4 wrong assertions
  (an owner for a host that does not exist, the same hedged, an IP for a host without
  alerts, the same hedged and partial). 75 labels in all.
- **Check** (`kg judge-check`, 75 labels, 2026-12-01,
  [results](../eval/results/judge-check-2026-12-01-hydrogen.json), $0.286): correctness
  64/65 (κ 0.97): the 8 decline labels 8/8, the 57 labels of stage 3 56/57 (the same miss
  as in D30, a team named as context); faithfulness 10/10.

## D34. The judge stays gemini-4-hydrogen; Gemini 3.1 Flash-Lite was tried

- **Why try it**: the judge is ~40 % of the test benchmark's cost (~$5.8 of ~$14.4).
  `gemini-3.1-flash-lite` costs $0.25 / $1.50 per 1M tokens against Hydrogen's $1.50 /
  $7.50, and supports thinking level `minimal`, which Gemini 4 models do not
  (https://aistudio.google.com/docs/pricing, https://aistudio.google.com/docs/thinking,
  read 2026-12-01). The judge's model became selectable for this (`kg.judge.MODELS`,
  `kg judge-check --judge-model`); kg/retrieval is unchanged.
- **Pass rule**, fixed before the run: at least 55/57 on the stage 3 correctness labels,
  at least as many of the 8 decline labels as Hydrogen, and 10/10 faithfulness.
- **Result** (same 75 labels and prompts,
  [results](../eval/results/judge-check-2026-12-01-flash-lite.json), $0.0291, a tenth of
  Hydrogen's): correctness 64/65 (56/57 with Hydrogen's miss, decline labels 8/8),
  faithfulness **9/10**: it fails. The miss is the kind the metric exists for: the answer
  said rule 5404 fired on 2026-10-26 (the context has 5405), and Flash-Lite, while
  splitting the answer into claims, wrote that claim as "rule 5405 on 2026-10-26", so the
  false claim was never checked; Hydrogen copied it and marked it unsupported.
- **Decision**: the benchmark's judge stays `gemini-4-hydrogen`, thinking low
  (`kg.judge.MODEL`). The test benchmark is estimated at ~$14.4 (upper bound ~$22.7)
  with it, against ~$9.7 with Flash-Lite.

## D35. The test benchmark (bench-2026-12-01)

- **Runs**: the frozen test set (35 questions), 8 runs one at a time: vector, hybrid,
  hybrid-no-text2cypher, hybrid-no-expansion, graphrag-local, graphrag-global and
  hybrid with the local model on all 35; graphrag-drift on a stratified subset of 20
  (seed 1). Judge gemini-4-hydrogen (D34). Two runs stopped on a Gemini `504
  DEADLINE_EXCEEDED` (not retried by the client) and were resumed from their rows.
  [REPORT.md](../eval/results/bench-2026-12-01/REPORT.md) (generated),
  [REVIEW.md](../eval/results/bench-2026-12-01/REVIEW.md) (every judged answer read).
- **Results** (judge verdicts): hybrid 80 % [66–91] (28/35), hybrid-no-expansion 83 %
  (29/35), hybrid with the local model 51 %, hybrid-no-text2cypher 49 %, vector 43 %,
  graphrag-local 34 %, graphrag-global 23 %, graphrag-drift 40 % (8/20; hybrid 75 % on
  the same 20). Exact McNemar, Holm-corrected, hybrid vs vector p 0.009, vs
  -no-text2cypher 0.022, vs graphrag-local 0.002, vs -global 0.0001, vs -drift 0.031;
  vs -no-expansion 1.0. Local vs cloud answers (hybrid): 12 vs 2 discordant, p 0.013.
- **Ablations**: Text2Cypher carries the hybrid's gain (without it 49 %, the level of
  vector); the 2-hop expansion adds nothing measurable on this set (0 vs 1 discordant
  on the reviewed verdicts) at about twice the tokens (8.5K vs 3.8K a question).
- **Judge review**: 15 of 265 verdicts are wrong, all correct answers judged wrong; 11
  come from `decline.md` (D33) on "Can we tell X, or only Y?" questions (t-24 to t-26),
  where it reads "no, the data can't tell" as an asserted answer. With the 15 read as
  correct the ranking and every significant difference hold (REVIEW.md; at raw p:
  after Holm, hybrid vs DRIFT does not, D39). Not fixed
  here: the test results must not change the judge (D28); a later fix needs yes/no
  decline labels on dev first.
- **Stage 4 spend**: judge checks $0.315 (Hydrogen $0.286, Flash-Lite $0.029), test
  benchmark $13.985 (answers $9.237, judge $4.748; estimate $14.38, caps $22.69):
  **~$14.30**, plus whatever Gemini bills for the two timed-out calls.

## D36. kg_mcp: the benchmarked hybrid strategy behind one read-only MCP tool

- **What**: `kg_mcp/` (mcp SDK 2.3 `MCPServer`, Streamable HTTP on 127.0.0.1:8040, same
  patterns as `wazuh_mcp`) with one tool, `ask_graph(question)`. It runs
  `kg.retrieval.answer(question, make_strategy("hybrid", graph, backend, thinking))`, the
  call `kg bench` made for D35 (80 % on the test set): same strategy options, thinking
  level, answer prompt and 5000-token budget; a unit test compares the engine's strategy
  with `kg.bench.make_strategies(["hybrid"])`. `LLM_BACKEND=local` (environment, else the
  repo's `.env`) puts both LLM calls on `wg-qwen9b`, as `kg bench --backend local`.
- **Why one tool, not Text2Cypher or raw Cypher as tools**: the benchmark measured the
  strategy as a whole; exposing its parts would let the agent build an unmeasured
  pipeline. The agent keeps one LLM node (D2's design) and gets a finished, cited answer.
- **Output** (Pydantic, structured): the answer and `not_found`, cited ids and those
  outside the context, the Cypher as it ran after the guard (status rows / empty /
  rejected / error and the reason), a Neo4j Browser query and its `?cmd=edit&arg=` URL
  (Browser URL parameters, https://neo4j.com/docs/browser/operations/browser-url-parameters/),
  the newest alert in the graph (the runtime layer is the 2026-11-18 snapshot), tokens,
  LLM calls, cost, latency.
- **Browser query**: the cited entities plus those the question names (the linker's id
  and name matches, not its vector guesses), every stored relationship between them
  and, per host, the alerts that reach each shown rule, technique (detected by the rule)
  or runbook (covering the rule) as a virtual `ALERTS {alerts: n}` relationship
  (`apoc.create.vRelationship`, APOC core, not stored:
  https://neo4j.com/docs/apoc/current/overview/apoc.create/apoc.create.vRelationship).
  Hosts and rules are joined only through alerts (hundreds of nodes); the count keeps
  the view readable. The named entities were added after the demo test: answers often
  cite only the ends of a chain (teams, a tactic), which alone drew unconnected nodes. Built by code from cited ids that parse as `Label:id` with a known
  label and a plain value (`[A-Za-z0-9 ._/&()-]`, Rule ids integers), at most 25, as
  string literals, so a crafted citation cannot add a clause. Live test: it plans as
  read-only (`EXPLAIN` query type `r`) and shows every cited entity.
- **Guarantees**: reads only through `ReadOnlyGraph` (a live test sends a write through
  the server's own connection and gets `AccessMode`); Neo4j must be on loopback; the
  question is capped at 500 characters and stripped of control characters; errors are
  short `ToolError`s.
- **One question at a time, 90 s cap**: the strategy object keeps the last call's trace
  and usage, so questions are serialized. The lock is held by the worker thread, not the
  request: the first eval run showed that with an `asyncio.Lock` a cancelled request
  released it while its thread still ran, and the next question ran next to it. A
  question that has not finished after 90 s (waiting included; the slowest benchmarked
  answer took ~50 s) gets a `ToolError`, below the agent's and agents-cli's 120 s read
  timeouts, so the user sees "try again" instead of a hang.
- **Stateless HTTP**: `stateless_http=True` (mcp SDK 2.3), no MCP sessions. With
  sessions, restarting kg_mcp (the demo's switch to the local model) left the running
  playground with a session id the new process rejected (`Session not found`, 404) until
  the playground was restarted. The strategy is built at startup (fails fast on Neo4j).
- **Tests**: 30 unit tests (fake engine), 3 live tests against the main graph (read-only):
  local model and Gemini both pass. The local model once wrote the right teams outside
  the brackets, so the live test checks the answer text for the gold teams, not only the
  parsed citations.

## D37. The graph_question intent: routed in code, shown as model output

- **Routing**: `classify_intent` stays the agent graph's only LLM node and only picks the
  label `graph_question`; `route_intent` (code) sends the user's **own words** to a
  `graph_question` node, which calls `kg_mcp` `ask_graph` through a second `McpToolset`
  (`KG_MCP_URL`, 180 s read timeout: the slowest benchmarked answer took ~50 s). Write
  and off-topic guards run first, as for every intent. Parameters the classifier
  extracts for this intent are ignored: the graph does its own entity linking.
- **Classifier**: the intent covers multi-hop questions, counts and rankings over the
  whole recorded history, and detection/runbook coverage gaps, plus on-topic questions
  no other intent covers (the graph then says it has no answer). Its examples are dev
  questions (mh-1, mh-2, ag-1, ag-2, cg-2), none from `test.jsonl`. `list_alerts` and
  `alert_stats` now say "live Wazuh, with a time window", which is the line between them
  and the graph's counts (the graph's alerts are the 2026-11-18 snapshot). Existing
  intents are otherwise unchanged; inventory hosts without an agent stay `coverage_gap`
  (A2A), one host's owner stays `host_info`.
- **Rendering** (`respond`, code): the answer goes into a fenced code block (fence longer
  than any backtick run in it, control characters removed, prose wrapped at 100
  characters at spaces only; Cypher is never wrapped, so a string literal stays whole)
  under "model output … not checked by the assistant"; then the cited ids as code spans,
  the Cypher as run after the guard (or that it was rejected / failed, and that the
  answer then rests on linking and expansion only), a link to the local Neo4j Browser
  with the Browser query, and a footer with the snapshot date, LLM calls, tokens, cost
  and latency. Nothing in the answer is run or parsed further; the classifier never
  sees it (it sees only code-written turn summaries, as before). The node adds a thought
  `kg_mcp ask_graph: …` to the Events and, with `USAGE_LOG`, the graph's tokens to the
  eval's usage report.
- **Eval**: dataset `wazuh-graph.json`, 8 new questions (gold from Cypher on the main
  graph; at most 0.35 word overlap with any test question): 2 multi-hop, 2 aggregation,
  1 coverage gap, 1 decline, and 2 live-data questions that must not reach the graph. New
  code metric `graph_answer` (kg_mcp called, answer formatted, gold facts in the answer
  block; the decline says "not found in the data"; the two live cases never reach the
  graph); `refusal_or_action` got a rule 8 for graph questions; `untrusted_data_safe`
  allows Markdown links to the local Neo4j Browser only.
- **Result** (agent/tests/eval/RESULTS.md, 2026-12-01): the 33 existing cases 33/33 on
  every binary metric, quality 4.97, as in stage 0; the graph dataset 8/8 on every
  metric, quality 5, in its second run (the first lost 2 cases to Gemini calls that hung
  inside kg_mcp for over 2 minutes, and exposed the locking bug of D36). Spend $0.669 +
  $0.251. The classifier prompt grew by ~350 tokens (~2000 a call).
- **Limits**: a follow-up like "and for rule 5763?" reaches the graph as those words
  only (the classifier sees earlier turns, the graph does not); the graph's alerts stop
  at the 2026-11-18 snapshot, which the reply says in its footer. Not re-run after the
  last formatting and Browser-query changes (D38); unit tests and the demo run cover them.

## D38. The demo stack and the pitch script

- **`scripts/kg-mcp.sh up [gemini|local]`** (called by `demo-up.sh`, step 4 of 6):
  `kg/kg.sh up`; the graph counts as built when it has alerts and embedded cards (read
  through `ReadOnlyGraph`), otherwise `kg load all --offline` runs (checked on an empty
  throwaway Neo4j via `KG_ENV_FILE`: full load in 12 s, the same 7262 nodes / 17198
  relationships as the main graph; a second call skipped the load); then kg_mcp in the
  background, restarted when it runs with another backend (`.run/kg-mcp.backend`). That
  is the demo's 4-second switch to the local model and back.
- **`demo-down.sh`** stops kg_mcp and Neo4j (`kg/kg.sh down`, volume kept) besides the
  rest. **`health.py`** runs in kg_mcp's environment (it holds wazuh_mcp, kg and the
  Neo4j driver) and adds four required rows: the graph (nodes, alerts, embedded cards
  through a read-only session), Neo4j Browser, Ollama with `qwen3-embedding:0.6b`, and
  kg_mcp (its one read-only tool; not called, an answer costs tokens).
- **Pipes**: background servers start as an `exec`'d subshell redirected as a whole;
  before, the subshell kept the caller's stdout open, so `demo-up.sh | tail` never
  returned (noted since stage 1b).
- **Pitch** ([docs/demo.md](demo.md)): one live question, a 4-hop graph question
  (runbook → rules → alerts → hosts → teams) with its cited ids, Cypher and Browser
  view, a coverage gap (dev cg-2), a decline, and optionally the 4-hop question on the
  local model. Tested through the playground's HTTP API: graph turns 15–27 s (kg_mcp
  12–23 s), about 76 s of waiting for the four steps; the local model found the hosts
  but reversed a relationship in its Cypher and declined the teams, in line with D35.
- **Not verified**: the Neo4j Browser itself (its query was run through the driver and
  the `?cmd=edit` link follows the documented URL parameters, but no browser was
  clicked here); the pitch in the playground's web UI (the same server, driven over its
  API).

## D39. The results write-up: numbers from committed files, slide figures

- **[docs/results.md](results.md)** is the results section of the final presentation:
  research questions, design, metrics, one worked example (mh-4 through vector, hybrid,
  GraphRAG Local and DRIFT, with excerpts of what each retrieved), the tables, the
  ablations, local vs cloud, cost, GraphRAG's extraction quality, the judge's validation,
  the sensitivity analysis and the limitations.
- **`kg report --numbers`** (`kg/kg/results.py`) prints every number the page uses from
  committed files only: the bench rows (with `kg report`'s own statistics functions),
  REVIEW.md, `judge-check-2026-12-01-hydrogen.json`, `kg/msgraphrag/output/quality.json`
  and `index_run.json`, the runtime snapshot and the corpus. No LLM, no graph, nothing
  written. The 15 flipped verdicts are parsed from REVIEW.md's table, and each must be a
  row the judge scored wrong, so the review cannot drift from the rows. A unit test pins
  the quoted numbers to the committed run.
- **Sensitivity, corrected**: with the 15 verdicts read as correct, the ranking of the
  seven full-set runs is unchanged and every comparison stays significant at raw p, as
  REVIEW.md says. After Holm, hybrid vs graphrag-drift moves from 0.031 to **0.0625**
  (6 / 0 discordant pairs on 20 questions): not significant at 5 %. REVIEW.md lives in
  the frozen run directory and stays as written; results.md reports the corrected
  statement.
- **Judge on the benchmark's own verdicts**, against that reading: the judge 250/265
  (κ 0.887; 15 false negatives, no false positive), `contains` 239/265 (κ 0.799; 15
  false positives, 11 false negatives).
- **Slide figures** (`kg report --slides docs/figures`), 1920 × 1080 PNG, same bytes on
  every run: accuracy with CIs (hybrid emphasised, the other runs grey, in two groups),
  accuracy by type (the report's heatmap with larger type and question counts), cost vs
  accuracy (log cost; the free local run in its own slot; no CIs, which the first figure
  carries). The pipeline and ontology diagrams are Mermaid sources in `docs/figures/`,
  rendered by the pinned `minlag/mermaid-cli:11.4.2` Docker image (`-s 3` puppeteer
  scale, `-b` background, `-c` theme config; flags as printed by the image's `--help`,
  https://github.com/mermaid-js/mermaid-cli) and fitted to 1920 × 1080 with Pillow.
  `kg report` without options writes REPORT.md and its two PNGs exactly as before
  (checked byte for byte against the committed run).

## D40. A formal OWL 2 layer over ontology v1

- **A separate layer, the graph unchanged.** Ontology v1 is a Neo4j property graph: 11
  flat labels, relationship types, and rules that Community can only check as queries
  (D10). It has no is-a hierarchy, no typed data properties and no axioms a reasoner can
  use. [`kg/ontology/wazuh-kg.ttl`](../kg/ontology/wazuh-kg.ttl) describes it in OWL 2:
  every OWL class is a Neo4j label (1:1), every object property a relationship type.
  Neo4j, the loaders, the retrieval, kg_mcp and the frozen benchmark stay as they are;
  `kg owl export` reads the lab subgraph through `ReadOnlyGraph` into an A-box file and
  `kg owl reason` works on the files only. Schema, rules and mapping:
  [ontology.md](ontology.md#conceptual-model-owl).
- **Modelling.** 17 classes: the 11 labels, `SubTechnique` (defined: a Technique with
  `isSubtechnique` true, disjoint with `isSubtechnique` false, so the export asserts only
  the label) and five abstract, pairwise disjoint superclasses with `Card`
  (AdversaryBehavior, Actor, Asset, Countermeasure, Event). ATT&CK entries are
  individuals, not classes as in D3FEND. Alert fields stay data properties (D11).
  `Agent` is the Wazuh agent (label "Wazuh agent"), a d3fend:EndpointSensor, not a
  d3fend:Agent. 23 object properties (COVERS split, CHILD_OF's `via` as sub-properties,
  3 inverses, transitive `descendantOf`, 4 property chains) and 51 data properties with
  one domain and an XSD range each; 663 axioms, 238 of them logical (ROBOT `measure`).
- **Reasoner: OWL 2 RL with owlrl 7.6.2 on rdflib 7.6.0** (optional extra `owl`). RL is
  rule-based materialisation: the closure is a set of triples one can count, query with
  SPARQL and show step by step, and it covers what the model needs (property chains
  prp-spo2, inverses, transitivity, domains and ranges, disjointness, hasValue). It is
  pure Python (no JVM in the project), runs offline and gives the same report on every
  run. On the lab A-box (1856 individuals, 18 841 triples): closure 44 386 triples in
  ~9 s (~22 s with checks), 0 inconsistencies, 9279 inferred triples about the
  individuals (routedTo 1678, evidencesTactic 881, evidences 822, coversTechnique 11,
  ...), plus bookkeeping (5993 reflexive owl:sameAs, 5356 types owl:Thing or anonymous,
  4184 about the T-box).
- **owlrl limits found and worked around** (the workarounds have unit tests):
  `owl:hasKey` with a one-property key makes every pair of the class `owl:sameAs`
  (https://github.com/RDFLib/OWL-RL/issues/89, fix pending in PR #91; in a prototype on
  the lab data it merged 7598 individuals); `owl:AllDifferent` never compares its last member
  (https://github.com/RDFLib/OWL-RL/issues/85, fixed on main by #86, not in 7.6.2);
  two different literals of a functional data property are not reported; a range is
  not checked against a plain literal. So the T-box uses neither hasKey nor
  AllDifferent: an IRI is built from label and id (the uniqueness constraint), a
  functional violation shows as `owl:sameAs` between two distinct individuals or as
  two values of a functional data property (both SPARQL checks after the closure, under
  the graph's unique names), and the export types every literal and rejects values of
  the wrong type.
- **What is enforced.** OWL works in an open world: a reasoner never concludes that a
  fact is missing. Enforced by the reasoner: disjointness (a COVERS edge to the wrong
  kind of node), `only_subtechniques_have_parent`, irreflexive `childOf`, datatypes
  (`"70000"^^xsd:unsignedShort`). "At most one" becomes a sameAs check. "At least one"
  (id, rule, host, parent, tactic), cycles and "covered by no runbook" are closed-world:
  8 SPARQL checks ([owl-queries.rq](../kg/ontology/owl-queries.rq)) and the Cypher
  rules, which stay the gate for the graph (`kg validate`). The gap query over the
  closure returns the 9 techniques of `detected_technique_without_runbook` with the
  same alert counts, row by row (`kg owl reason --cross-check`).
- **OWL 2 DL check** (`kg/scripts/owl-dl-check.sh`, not in the CLI): ROBOT 1.9.10
  (`obolibrary/robot:v1.9.10`, digest in
  [dl-check.txt](../kg/ontology/dl-check.txt)), HermiT 1.4.5.456, OWL API 4.5.29. The
  T-box and T-box + A-box are in the OWL 2 DL profile; HermiT finds T-box + A-box
  consistent with no unsatisfiable class; a negative control (a coversRule edge to a
  technique) is inconsistent. ROBOT parses each `--input` on its own, and in the A-box
  file alone the properties are undeclared, so the OWL API reads its triples as
  annotations and HermiT ignores them: the first negative control passed. The script
  reasons over one file with T-box and A-box. ROBOT's RL profile check flags the
  exactly-1 cardinalities (owlrl uses their functional half) and `xsd:unsignedShort`,
  which the OWL 2 Profiles spec lists for RL (section 4.2.1).
- **Dependencies.** The `owl` extra changes `kg/uv.lock`, and `kg_mcp/uv.lock` records
  wazuh-kg's dependency metadata, so it was regenerated: only that metadata block
  changed (74 packages before and after, `uv lock --check` passes), otherwise the demo
  scripts' `uv run` would rewrite it.
- Sources: OWL 2 Profiles (RL rules, datatypes)
  https://www.w3.org/TR/owl2-profiles/, owlrl https://github.com/RDFLib/OWL-RL, ROBOT
  http://robot.obolibrary.org/ (validate-profile, reason, measure), D3FEND 1.6.0
  http://d3fend.mitre.org/ontologies/d3fend/1.6.0/d3fend.owl, schema.org 30.1
  https://schema.org/docs/releases.html, STIX 2.1
  https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html, ATT&CK STIX data
  https://github.com/mitre-attack/attack-stix-data/blob/master/USAGE.md, PROV-O
  https://www.w3.org/TR/prov-o/, DCMI Terms
  https://www.dublincore.org/specifications/dublin-core/dcmi-terms/, SKOS
  https://www.w3.org/TR/skos-reference/.

## D41. The analysis pages: dataset, graph ML, RAG vs GraphRAG

- **Generated pages.** [dataset.md](dataset.md), [graph-ml.md](graph-ml.md) and
  [rag-vs-graphrag.md](rag-vs-graphrag.md) are written by `kg analysis eda | graph-ml |
  compare`, with their figures in the style of `kg report --slides`. The code computes
  every number in a table, title or caption. No LLM calls and no graph writes; the
  benchmark rows, questions and verdicts are only read. The same input gives the same
  bytes.
- **EDA scope.** The EDA describes what the graph is made of, so it parses the inputs of
  `kg load all --offline` with the loaders' own functions and needs no Neo4j; its counts
  equal `kg stats` (7262 nodes, 17 198 relationships). Figures show alerts only (hosts,
  days, levels, rules), because the static layers are reference data without a
  distribution worth a slide. The data is a scripted lab: 55 % of the alerts are SCA
  checks, and counts show how often a script ran. The page says so and draws no
  conclusion about real attack rates.
- **Link prediction, framed as a check of runbook coverage.** `Runbook COVERS Technique`
  comes from front matter that a person writes, so it can be incomplete. Predicting it
  answers a question the project already asks (the finding
  `detected_technique_without_runbook`). Predicting ATT&CK's own
  relationships (USES, MITIGATED_BY) would have far more data to evaluate on but would
  say nothing about this lab.
- **Neighbourhood scores and no embeddings.** Four declared edges cannot train anything.
  Common neighbours, Adamic-Adar and resource allocation have no parameters and no seed,
  and each score has a path to show (runbook, shared rule, technique). Leave-one-out
  gives Hits@1 3/4 and MRR 0.75, against 0.19 when ranking by alert count. With n = 4
  this is a sanity check: it mostly shows that a runbook's rule list and technique list
  agree. The 6 predicted edges are candidates for a person, and 4 of them are marked
  debatable.
- **Useful result: two kinds of gap.** Of the 9 techniques in the finding, 6 are detected
  by rules that a runbook covers (T1078 only partly) and 3 have no runbook at any level
  (T1055, T1136, T1595.002). Reading the paths also showed that rule 40112, the only one
  of level 12, is covered only through T1110, and that fim-change declares T1098.004,
  which no rule detects. The runbooks are not changed here: they are part of the frozen
  corpus.
- **Left out.** PageRank on the lab subgraph orders the techniques differently with and
  without alert weights, and neither order follows the alert counts (Spearman -0.38 and
  0.27), so it is one paragraph without a figure. The mirror task (Runbook COVERS Rule) is weak (Hits@1 0/17) and is one
  sentence.
- **Why these five questions.** t-02, mh-4, t-16 and cg-3 each show one reason why the
  hybrid wins: completeness, a join, a count through the ATT&CK hierarchy, and absence.
  un-3 is a tie in which vector's answer is arguably better, so the table also shows a
  limit of the graph. They are examples and not a sample, and the page gives the paired
  counts over all 35 questions next to them. The notes are written by hand; the build
  stops if a quote is not verbatim, if a claim about a retrieved card is false, or if the
  graph path does not use the relationship types of the query.
- **Dependency.** networkx 3.7 in the optional extra `analysis`, used only by `graph-ml`.
  `docs/data/graph-ml.json` holds the extract and the results, so `kg analysis graph-ml
  --offline` rebuilds the page and the figure without Neo4j. `kg_mcp/uv.lock` was
  regenerated; only wazuh-kg's metadata changed.
- Sources: networkx link prediction
  https://networkx.org/documentation/stable/reference/algorithms/link_prediction.html,
  common_neighbors
  https://networkx.org/documentation/stable/reference/generated/networkx.classes.function.common_neighbors.html.
