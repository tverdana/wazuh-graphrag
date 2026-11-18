#!/usr/bin/env bash
# Neo4j knowledge graph helper (GraphRAG final project). Local only — ports bound to 127.0.0.1.
#
#   ./kg.sh up              start Neo4j Community + APOC core, wait until Cypher answers
#                           (first run writes kg/.env with a random NEO4J_PASSWORD, mode 600)
#   ./kg.sh status          container, Neo4j version/edition, APOC version, indexes
#   ./kg.sh cypher [query]  cypher-shell in the container (interactive without a query)
#   ./kg.sh down            stop the container (keeps the container and the data volume)
set -euo pipefail

KG_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONTAINER="wazuh-kg-neo4j"

compose() { docker compose --project-directory "$KG_DIR" -f "$KG_DIR/compose.yaml" "$@"; }
log() { printf '\033[1;35m[kg]\033[0m %s\n' "$*"; }

ensure_env() {
  [ -f "$KG_DIR/.env" ] && return 0
  (
    umask 077  # before the redirection creates the file
    {
      echo "# Neo4j password for kg/compose.yaml and the kg package. Never commit."
      echo "NEO4J_PASSWORD=$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
    } > "$KG_DIR/.env"
  )
  log "wrote kg/.env (gitignored, mode 600)"
}

# cypher-shell reads NEO4J_USERNAME/NEO4J_PASSWORD from its environment; `-e NAME`
# without a value passes them through, so the password never appears in argv.
cypher() {
  local tty=(-i)
  [ $# -eq 0 ] && [ -t 0 ] && tty=(-it)
  (
    set -a; . "$KG_DIR/.env"; set +a
    NEO4J_USERNAME=neo4j docker exec "${tty[@]}" -e NEO4J_USERNAME -e NEO4J_PASSWORD \
      "$CONTAINER" cypher-shell "$@"
  )
}

cmd_up() {
  ensure_env
  compose up -d
  for _ in $(seq 1 60); do
    if cypher --format plain 'RETURN 1' >/dev/null 2>&1; then
      log "Neo4j is up: http://127.0.0.1:7474 (browser), bolt://127.0.0.1:7687"
      return 0
    fi
    sleep 2
  done
  echo "timeout waiting for Neo4j (docker logs $CONTAINER)" >&2
  return 1
}

cmd_status() {
  compose ps --format 'table {{.Name}}\t{{.Image}}\t{{.Status}}\t{{.Ports}}'
  cypher --format plain \
    'CALL dbms.components() YIELD name, versions, edition RETURN name, versions[0] AS version, edition;'
  cypher --format plain 'RETURN apoc.version() AS apoc;'
  cypher --format plain 'SHOW INDEXES YIELD name, type, state, labelsOrTypes, properties;'
}

case "${1:-}" in
  up)     cmd_up ;;
  status) cmd_status ;;
  cypher) shift; ensure_env; cypher "$@" ;;
  down)   compose stop ;;
  *)      sed -n '2,8p' "$0"; exit 1 ;;
esac
