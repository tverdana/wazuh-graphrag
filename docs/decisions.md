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
