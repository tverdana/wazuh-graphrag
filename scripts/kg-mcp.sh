#!/usr/bin/env bash
# Knowledge-graph side of the demo: Neo4j (kg/kg.sh), the graph, and kg_mcp on :8040.
#
#   scripts/kg-mcp.sh up [gemini|local]  Neo4j up; `kg load all --offline` only when the
#                                        graph is not built yet (no alerts or no embedded
#                                        cards); kg_mcp in the background, restarted when it
#                                        runs with another backend. Default backend:
#                                        LLM_BACKEND from the environment or .env, else gemini
#   scripts/kg-mcp.sh stop               stop kg_mcp (Neo4j keeps running)
#
# Called by scripts/demo-up.sh; `scripts/kg-mcp.sh up local` switches the graph answers
# to the local model during the demo (a few seconds). KG_ENV_FILE (absolute path)
# points kg and kg_mcp at another Neo4j, e.g. the throwaway (kg/scripts/throwaway.sh);
# kg/kg.sh is then not started.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN="$ROOT/.run"
PORT=8040
OLLAMA="${OLLAMA_API_BASE:-http://127.0.0.1:11434}"
mkdir -p "$RUN"

listening() { lsof -t -iTCP:"$1" -sTCP:LISTEN >/dev/null 2>&1; }

default_backend() {  # LLM_BACKEND is not a secret; nothing else is read from .env
  local value="${LLM_BACKEND:-}"
  if [ -z "$value" ] && [ -f "$ROOT/.env" ]; then
    value="$(sed -n 's/^LLM_BACKEND=//p' "$ROOT/.env" | tail -1 | tr -d "\"' ")"
  fi
  echo "${value:-gemini}"
}

graph_counts() {  # "<alerts> <embedded cards>" through kg's read-only client
  (cd "$ROOT/kg" && uv run -q python -I -c '
import sys
from kg.client import ReadOnlyGraph
try:
    with ReadOnlyGraph.connect() as graph:
        alerts = graph.query("MATCH (a:Alert) RETURN count(a) AS n")[0]["n"]
        cards = graph.query(
            "MATCH (c:Card) WHERE c.embedding IS NOT NULL RETURN count(c) AS n"
        )[0]["n"]
except Exception as e:
    sys.exit(f"cannot read the graph: {type(e).__name__}: {str(e)[:200]}")
print(alerts, cards)
')
}

stop_kg_mcp() {
  local pids
  pids="$(lsof -t -iTCP:"$PORT" -sTCP:LISTEN 2>/dev/null | sort -u)"
  if [ -n "$pids" ]; then
    kill $pids 2>/dev/null || true
    for _ in $(seq 1 10); do listening "$PORT" || break; sleep 1; done
    listening "$PORT" && kill -9 $pids 2>/dev/null || true
  fi
  rm -f "$RUN/kg-mcp.pid" "$RUN/kg-mcp.backend"
}

cmd_up() {
  local backend="${1:-$(default_backend)}" alerts cards running
  case "$backend" in
    gemini|local) ;;
    *) echo "backend must be gemini or local, not '$backend'"; exit 1 ;;
  esac

  if [ -z "${KG_ENV_FILE:-}" ]; then
    "$ROOT/kg/kg.sh" up
  else
    echo "KG_ENV_FILE is set: using that Neo4j (kg/kg.sh not started)"
  fi
  curl -sf -o /dev/null "$OLLAMA/api/tags" \
    || { echo "Ollama is not running at $OLLAMA (embeddings for kg and kg_mcp)"; exit 1; }

  read -r alerts cards <<<"$(graph_counts)"
  if [ "$alerts" -gt 0 ] && [ "$cards" -gt 0 ]; then
    echo "graph is built: $alerts alerts, $cards embedded cards (no load)"
  else
    echo "graph not built yet ($alerts alerts, $cards embedded cards): kg load all --offline"
    (cd "$ROOT/kg" && uv run kg load all --offline)
  fi

  if listening "$PORT"; then
    running="$(cat "$RUN/kg-mcp.backend" 2>/dev/null || echo unknown)"
    if [ "$running" = "$backend" ]; then
      echo "kg-mcp already running on :$PORT (backend $backend)"
      return 0
    fi
    echo "kg-mcp runs with backend $running: restarting it with $backend"
    stop_kg_mcp
  fi
  # the whole subshell is redirected and replaced by the server (exec), so no process
  # keeps the caller's stdout open: `scripts/kg-mcp.sh up | tail` ends
  (cd "$ROOT/kg_mcp" && LLM_BACKEND="$backend" exec setsid nohup uv run kg-mcp) \
    >"$RUN/kg-mcp.log" 2>&1 </dev/null &
  echo $! >"$RUN/kg-mcp.pid"
  for _ in $(seq 1 60); do listening "$PORT" && break; sleep 1; done
  listening "$PORT" || { echo "kg-mcp did not start, see $RUN/kg-mcp.log"; exit 1; }
  echo "$backend" >"$RUN/kg-mcp.backend"
  echo "kg-mcp started on http://127.0.0.1:$PORT/mcp, backend $backend (log: .run/kg-mcp.log)"
}

case "${1:-}" in
  up)   shift; cmd_up "$@" ;;
  stop) stop_kg_mcp; echo "kg-mcp stopped" ;;
  *)    sed -n '2,14p' "$0"; exit 1 ;;
esac
