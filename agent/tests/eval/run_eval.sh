#!/usr/bin/env bash
# Run the eval datasets against the live LAB and print the result tables.
#   agent/tests/eval/run_eval.sh                  (from anywhere; all five datasets)
#   agent/tests/eval/run_eval.sh graph a2a        (only these datasets)
# Needs: lab up + readonly users, wazuh-mcp on :8020, asset_agent on :8030, kg-mcp on :8040
# (Neo4j + Ollama behind it), GEMINI_API_KEY in .env.
set -euo pipefail

AGENT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LAB="$AGENT_DIR/../lab/lab.sh"
cd "$AGENT_DIR"

curl -s -o /dev/null -X POST http://127.0.0.1:8020/mcp \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"ping"}' \
  || { echo "wazuh-mcp is not running on :8020 (cd wazuh_mcp && uv run wazuh-mcp)"; exit 1; }

curl -sf -o /dev/null http://127.0.0.1:8030/.well-known/agent-card.json \
  || { echo "asset_agent is not running on :8030 (cd asset_agent && uv run asset-agent)"; exit 1; }

curl -s -o /dev/null -X POST http://127.0.0.1:8040/mcp \
  -H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"ping"}' \
  || { echo "kg-mcp is not running on :8040 (kg/kg.sh up; cd kg_mcp && uv run kg-mcp)"; exit 1; }

DATASETS=("${@:-normal guardrails knowledge a2a graph}")
read -r -a DATASETS <<<"${DATASETS[*]}"

# Fresh lab data inside the 24h windows; injection lines last so they are newest.
"$LAB" alerts all
echo "waiting 20 s for the alerts to be indexed..."
sleep 20

# Token usage of classify_intent and both judges, one JSON line per model call.
mkdir -p artifacts
export USAGE_LOG="$AGENT_DIR/artifacts/usage_$(date +%Y%m%d_%H%M%S).jsonl"

# Low concurrency/qps: the agent and both LLM judges share the Gemini quota.
for ds in "${DATASETS[@]}"; do
  agents-cli eval run \
    --dataset "tests/eval/datasets/wazuh-$ds.json" \
    --config tests/eval/eval_config.yaml \
    --output "artifacts/grade_results/$ds" \
    --app-name wazuh_agent --concurrency 2 --qps 2
done

uv run python tests/eval/summarize.py "${DATASETS[@]/#/artifacts/grade_results/}"
uv run python tests/eval/usage_report.py "$USAGE_LOG"
