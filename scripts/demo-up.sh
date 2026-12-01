#!/usr/bin/env bash
# Start the demo (LAB only): Wazuh lab, read-only MCP server, Neo4j knowledge graph
# and kg_mcp in the background, fresh alerts, health table. The graph is loaded
# (`kg load all --offline`) only if it is not built yet. asset_agent and the
# playground are NOT started here:
# run them yourself in two foreground terminals (commands printed at the end), so
# the A2A log lines stay visible and asset_agent can be stopped with Ctrl+C.
#
#   scripts/demo-up.sh            # idempotent; scripts/demo-down.sh stops everything
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN="$ROOT/.run"
mkdir -p "$RUN"

step() { printf '\n\033[1;34m==> %s\033[0m\n' "$*"; }
listening() { lsof -t -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; }

[ -f "$ROOT/.env" ] || { echo "missing $ROOT/.env (copy .env.example, set GEMINI_API_KEY)"; exit 1; }

step "1/6 Wazuh lab (docker compose, 127.0.0.1 only)"
"$ROOT/lab/lab.sh" up

step "2/6 Read-only identities"
if [ -f "$ROOT/lab/readonly.env" ]; then
  echo "lab/readonly.env exists (assistant_api_ro / assistant_idx_ro)"
else
  "$ROOT/lab/lab.sh" users
fi

step "3/6 MCP server wazuh_mcp on 127.0.0.1:8020 (background)"
if listening 8020; then
  echo "already running"
else
  # redirected and exec'd as a whole, so `demo-up.sh | tail` ends (see kg-mcp.sh)
  (cd "$ROOT/wazuh_mcp" && exec setsid nohup uv run wazuh-mcp) \
    >"$RUN/wazuh-mcp.log" 2>&1 </dev/null &
  echo $! >"$RUN/wazuh-mcp.pid"
  for _ in $(seq 1 60); do listening 8020 && break; sleep 1; done
  listening 8020 || { echo "wazuh-mcp did not start, see $RUN/wazuh-mcp.log"; exit 1; }
  echo "started (log: .run/wazuh-mcp.log)"
fi

step "4/6 Knowledge graph: Neo4j on 127.0.0.1:7687 + kg_mcp on 127.0.0.1:8040 (background)"
"$ROOT/scripts/kg-mcp.sh" up

step "5/6 Fresh alerts: ssh brute force + prompt injection"
"$ROOT/lab/lab.sh" alerts ssh
"$ROOT/lab/lab.sh" alerts injection

step "6/6 Health check (waits up to 120 s for indexing / agent status)"
set +e
(cd "$ROOT" && uv run -q --project kg_mcp python -I scripts/health.py --wait 120)
health=$?
set -e

cat <<EOF
Dashboard (optional): https://localhost
Neo4j Browser: http://127.0.0.1:7474 (user neo4j, password NEO4J_PASSWORD in kg/.env;
log in once before the demo so the graph answers' Browser links open directly)
Graph answers on the local model: scripts/kg-mcp.sh up local   (back: ... up gemini)

Now open two VS Code terminals and run (foreground, Ctrl+C stops them):

  Terminal 1 — asset_agent (A2A server, :8030):
    cd $ROOT/asset_agent && uv run asset-agent

  Terminal 2 — playground (wazuh_agent, :8502):
    cd $ROOT/agent && agents-cli playground --port 8502

Then open http://127.0.0.1:8502 and select wazuh_agent.
Agent card: curl -s http://127.0.0.1:8030/.well-known/agent-card.json | python3 -m json.tool
EOF
exit "$health"
