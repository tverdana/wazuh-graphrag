#!/usr/bin/env bash
# Stop the demo cleanly: playground, asset_agent, kg_mcp, MCP server, Neo4j, then the
# Wazuh lab containers. Lab data (volumes, certs, read-only users) and the graph
# (Neo4j volume) are kept.
#
#   scripts/demo-down.sh
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

stop_port() {  # stop_port <name> <port>: SIGTERM the listener, SIGKILL after 10 s
  local name="$1" port="$2" pids
  pids="$(lsof -t -iTCP:"$port" -sTCP:LISTEN 2>/dev/null | sort -u)"
  if [ -z "$pids" ]; then
    printf '  %-12s :%s not running\n' "$name" "$port"
    return
  fi
  kill $pids 2>/dev/null
  for _ in $(seq 1 10); do
    lsof -t -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1 || break
    sleep 1
  done
  if lsof -t -iTCP:"$port" -sTCP:LISTEN >/dev/null 2>&1; then
    kill -9 $pids 2>/dev/null
    printf '  %-12s :%s killed\n' "$name" "$port"
  else
    printf '  %-12s :%s stopped\n' "$name" "$port"
  fi
}

echo "==> Stopping processes"
stop_port playground 8502
stop_port asset_agent 8030
stop_port kg-mcp 8040
stop_port wazuh-mcp 8020
rm -f "$ROOT/.run/wazuh-mcp.pid" "$ROOT/.run/kg-mcp.pid" "$ROOT/.run/kg-mcp.backend"

echo "==> Stopping Neo4j (graph data kept in its volume)"
"$ROOT/kg/kg.sh" down

echo "==> Stopping the Wazuh lab (data kept; 'lab/lab.sh nuke' would delete it)"
"$ROOT/lab/lab.sh" down
