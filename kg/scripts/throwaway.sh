#!/usr/bin/env bash
# Throwaway Neo4j for checking a build without touching the main graph: a second
# container next to kg.sh's, same image and APOC, other ports (17474/17687), data on
# tmpfs (no volume), removed when stopped.
#
#   kg/scripts/throwaway.sh up     start it, wait until Cypher answers; writes
#                                  kg/.env.throwaway (gitignored, mode 600)
#   kg/scripts/throwaway.sh down   stop it; the container and its data are gone
#
#   cd kg && KG_ENV_FILE=.env.throwaway uv run kg load all --offline
set -euo pipefail

KG_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NAME="wazuh-kg-neo4j-throwaway"
ENV_FILE="$KG_DIR/.env.throwaway"
IMAGE="$(sed -n 's/^ *image: *\(neo4j:[^ ]*\).*/\1/p' "$KG_DIR/compose.yaml")"

log() { printf '\033[1;36m[throwaway]\033[0m %s\n' "$*"; }

cmd_up() {
  if docker ps --format '{{.Names}}' | grep -qx "$NAME"; then
    log "$NAME is already running"
    return 0
  fi
  (
    umask 077  # before the redirection creates the file
    {
      echo "# Throwaway Neo4j ($NAME, kg/scripts/throwaway.sh). Never commit."
      echo "NEO4J_PASSWORD=$(python3 -c 'import secrets; print(secrets.token_urlsafe(24))')"
      echo "NEO4J_URI=bolt://127.0.0.1:17687"
    } > "$ENV_FILE"
  )
  (
    set -a; . "$ENV_FILE"; set +a
    export NEO4J_AUTH="neo4j/$NEO4J_PASSWORD"
    docker run -d --rm --name "$NAME" \
      -p 127.0.0.1:17474:7474 -p 127.0.0.1:17687:7687 \
      --tmpfs /data:rw --tmpfs /logs:rw \
      -e NEO4J_AUTH -e NEO4J_PLUGINS='["apoc"]' \
      -e NEO4J_server_memory_heap_initial__size=1G \
      -e NEO4J_server_memory_heap_max__size=1G \
      -e NEO4J_server_memory_pagecache_size=512M \
      "$IMAGE" >/dev/null
  )
  for _ in $(seq 1 60); do
    if (
      set -a; . "$ENV_FILE"; set +a
      NEO4J_USERNAME=neo4j docker exec -e NEO4J_USERNAME -e NEO4J_PASSWORD "$NAME" \
        cypher-shell --format plain 'RETURN 1' >/dev/null 2>&1
    ); then
      log "$IMAGE up: bolt://127.0.0.1:17687 (data on tmpfs, no volume)"
      log "use it with: cd kg && KG_ENV_FILE=.env.throwaway uv run kg ..."
      return 0
    fi
    sleep 2
  done
  echo "timeout waiting for $NAME (docker logs $NAME)" >&2
  return 1
}

# --rm removes the container after `docker stop` returns; wait until it is gone
cmd_down() {
  docker stop "$NAME" >/dev/null
  for _ in $(seq 1 30); do
    docker ps -a --format '{{.Names}}' | grep -qx "$NAME" || {
      log "stopped and removed $NAME"
      return 0
    }
    sleep 1
  done
  echo "$NAME is still there (docker ps -a)" >&2
  return 1
}

case "${1:-}" in
  up)   cmd_up ;;
  down) cmd_down ;;
  *)    sed -n '2,12p' "$0"; exit 1 ;;
esac
