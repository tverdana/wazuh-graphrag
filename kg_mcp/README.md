# kg_mcp — read-only MCP server over the knowledge graph

mcp Python SDK 2.x `MCPServer` (the former FastMCP), Streamable HTTP at
`http://127.0.0.1:8040/mcp`, same patterns as [wazuh_mcp](../wazuh_mcp/README.md). It
answers questions from the Neo4j knowledge graph of the final project with the
`hybrid` GraphRAG strategy, exactly as `kg bench` ran it (D35: 80 % on the test set).

```bash
kg/kg.sh up                          # Neo4j with the loaded graph (kg load all --offline)
cd kg_mcp
uv sync
uv run kg-mcp                        # KG_MCP_HOST=127.0.0.1 KG_MCP_PORT=8040 by default
LLM_BACKEND=local uv run kg-mcp      # both LLM calls on the local model (Ollama wg-qwen9b)
../scripts/kg-mcp.sh up [gemini|local]   # the same in the background, with Neo4j and the graph (demo)
uv run pytest tests/unit             # 30 offline tests (fake engine, no Neo4j, no LLM)
uv run pytest tests/integration -m live                            # main graph, local model
KG_MCP_LIVE_BACKEND=gemini uv run pytest tests/integration -m live # same with Gemini (~$0.02)
```

Needs Neo4j (`kg/.env`, or `KG_ENV_FILE`), Ollama with `qwen3-embedding:0.6b` (entity
linking and token counts), and `GEMINI_API_KEY` in the repo's `.env` for the Gemini
backend. `LLM_BACKEND` comes from the environment, else from the repo's `.env`
(default `gemini`).

## Tool (`readOnlyHint=true`, structured output)

`ask_graph(question)` — one question, at most 500 characters (control characters
removed). It runs `kg.retrieval.answer(question, make_strategy("hybrid"))`: entity
linking, 2-hop schema-aware expansion and one Text2Cypher query that kg's guard checks
before it runs, then one answer call with the shared answer prompt and the
5000-token context budget. Returns:

| Field | What |
|---|---|
| `answer`, `not_found` | the model's answer (model output, not verified) and whether it says "not found in the data" |
| `cited_ids`, `cited_outside_context` | typed entity ids the answer cites in brackets (`Host:lab-db-01`), and those the context did not hold |
| `cypher` | `status` (rows / empty / rejected / error), the `query` as it ran after the guard (forced `LIMIT`), `rows`, `reason` |
| `browser_query`, `browser_url` | Cypher for Neo4j Browser that shows the cited entities and those the question names (linked by id or name), the relationships between them and, per host, the alerts that reach each shown rule, technique or runbook as a virtual `ALERTS` relationship (`apoc.create.vRelationship`, not stored); the URL opens Browser with it in the editor (`?cmd=edit&arg=`) |
| `alerts_until` | the newest alert in the graph: the runtime layer is a snapshot, not live Wazuh |
| `tokens`, `llm_calls`, `cost_usd`, `latency_s` | prompt / output / thinking tokens of both calls, Gemini list price (0 for local), retrieve / generate / total seconds |

## Security

- **Read-only**: the graph is read only through `kg.client.ReadOnlyGraph` (READ
  sessions; Neo4j rejects writes with `AccessMode`, checked by the live test). The
  generated Cypher passes kg's guard (text layer + `EXPLAIN` plan, `LIMIT 50`, 5 s
  timeout) before it runs. No other tool.
- **Local only**: refuses to use a Neo4j that is not on loopback.
- **The answer is data**: the agent shows it as model output with its ids and Cypher
  and runs nothing from it. The Browser query is written by code from validated ids
  (known label, plain value) as string literals, so a crafted citation cannot add a
  clause.
- One question at a time: the strategy keeps per-call state, so the worker thread holds
  a lock (a cancelled request cannot let the next question run next to it). A question
  gets a `ToolError` after 90 s (the benchmark's slowest answer took ~50 s; the agent's
  and the eval client's read timeouts are 120 s and more). Errors are short `ToolError`
  messages, never tracebacks or secrets.
- Stateless Streamable HTTP (`stateless_http=True`): no MCP sessions, so restarting the
  server (`scripts/kg-mcp.sh up local`) does not break a running agent. The strategy is
  built at startup, so a Neo4j that is down stops the server right away.
