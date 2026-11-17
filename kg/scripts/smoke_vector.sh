#!/usr/bin/env bash
# Vector smoke test: 1024-d vector index, one qwen3-embedding:0.6b embedding from
# Ollama, write it, query it back with the Cypher SEARCH clause, clean up.
# Needs `kg/kg.sh up` and Ollama ($OLLAMA_API_BASE, default http://127.0.0.1:11434).
#
#   kg/scripts/smoke_vector.sh
set -euo pipefail

KG="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/kg.sh"
OLLAMA="${OLLAMA_API_BASE:-http://127.0.0.1:11434}"
MODEL="qwen3-embedding:0.6b"
TEXT="sshd: 8 failed password attempts for root from 203.0.113.7"
INDEX="kg_smoke_embedding"
LABEL="KgSmoke"

vec="$(curl -sf "$OLLAMA/api/embed" -d "{\"model\": \"$MODEL\", \"input\": \"$TEXT\"}" |
  python3 -c 'import json, sys
v = json.load(sys.stdin)["embeddings"][0]
assert len(v) == 1024, f"expected 1024 dimensions, got {len(v)}"
print(json.dumps(v))')"
echo "embedded with $MODEL: 1024 dimensions"

cleanup() { "$KG" cypher "MATCH (n:$LABEL) DETACH DELETE n; DROP INDEX $INDEX IF EXISTS;" >/dev/null; }
trap cleanup EXIT

"$KG" cypher "CREATE VECTOR INDEX $INDEX IF NOT EXISTS FOR (n:$LABEL) ON n.embedding
  OPTIONS {indexConfig: {\`vector.dimensions\`: 1024, \`vector.similarity_function\`: 'cosine'}};
  CALL db.awaitIndex('$INDEX', 60);"
"$KG" cypher -P "{text: '$TEXT', vec: $vec}" 'CREATE (:'"$LABEL"' {text: $text, embedding: $vec});'

result="$("$KG" cypher --format plain -P "{vec: $vec}" "
  MATCH (n:$LABEL)
    SEARCH n IN (VECTOR INDEX $INDEX FOR \$vec LIMIT 1) SCORE AS score
  RETURN n.text AS text, round(score, 4) AS score, size(n.embedding) AS dims;")"
echo "$result"
echo "$result" | grep -q "\"$TEXT\", 1.0, 1024" || { echo "FAIL: vector not found back" >&2; exit 1; }
echo "OK: vector index write + SEARCH round trip (cleaned up)"
