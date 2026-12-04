#!/usr/bin/env bash
# fuseki-runtime-test.sh
#
# Starts the production Fuseki service from docker-compose.yml and checks its runtime settings:
#   1. the open-file limit the container really gets (FUSEKI_NOFILE, default 1,048,576);
#   2. that SELECT queries sent the way SemApps sends them (POST application/sparql-query) leave no
#      off-heap memory behind: Fuseki 3.17's default 5 MB response buffer per query is replaced by the
#      32 KB one from fuseki/jetty-small-output-buffer.xml;
#   3. that responses larger than the 32 KB buffer still arrive whole and correct.
# With CONTROL=1 it first measures the same queries without the Jetty file, for the before/after numbers.
#
# Usage: scripts/fuseki-runtime-test.sh   (env: QUERIES=300 FUSEKI_NOFILE=1048576 CONTROL=0 PORT=3046)
# Safe next to a running deployment: it uses its own compose project, container, port and data directory.
# Prints RESULT lines; exits non-zero on any failed check.

set -euo pipefail
cd "$(dirname "$0")/.."

QUERIES="${QUERIES:-300}"; export FUSEKI_NOFILE="${FUSEKI_NOFILE:-1048576}"; CONTROL="${CONTROL:-0}"
[[ "${QUERIES}" =~ ^[0-9]+$ && "${FUSEKI_NOFILE}" =~ ^[0-9]+$ ]] || { echo 'QUERIES and FUSEKI_NOFILE must be numbers' >&2; exit 2; }
SEMAPPS_JENA_PASSWORD="test-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"; export SEMAPPS_JENA_PASSWORD
export FUSEKI_JVM_ARGS="${FUSEKI_JVM_ARGS:--Xmx1200M}"
PORT="${PORT:-3046}"; F="http://127.0.0.1:${PORT}"; AUTH="admin:${SEMAPPS_JENA_PASSWORD}"
NAME=fuseki-runtime-test
DATA="$(pwd)/data/fuseki_runtime_test"
# The production service definition, isolated from any real deployment on this host: its own compose
# project, container name, port and data directory, so `down -v` and the data reset never touch a
# running stack or data/fuseki.
cat > docker-compose-runtime-test.yml <<YML
services:
  fuseki:
    container_name: ${NAME}
    ports: !override
      - '127.0.0.1:${PORT}:3030'
    volumes: !override
      - ${DATA}:/fuseki:z
      - ./docker/fuseki/hardened-entrypoint.sh:/opt/apods/hardened-entrypoint.sh:ro
      - ./docker/fuseki:/fuseki-maintenance:ro,z
      - ./fuseki/jetty-small-output-buffer.xml:/fuseki-jetty/jetty-small-output-buffer.xml:ro,z
YML
COMPOSE=(docker compose -p "${NAME}" -f docker-compose.yml -f docker-compose-runtime-test.yml)
trap 'rm -f docker-compose-runtime-test.yml docker-compose-runtime-control.yml' EXIT
fail=0
check() { if eval "$2"; then echo "PASS $1"; else echo "FAIL $1"; fail=1; fi; }

in_fuseki() { docker exec "${NAME}" sh -c "$1"; }
java_status() {
  in_fuseki 'for p in /proc/[0-9]*; do [ "$(cat $p/comm 2>/dev/null)" = java ] && { cat $p/'"$1"'; break; }; done'
}
rss_anon_mb() { java_status status | awk '/^RssAnon:/{print int($2/1024)}'; }

start() {
  "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  sudo rm -rf "${DATA}" 2>/dev/null || rm -rf "${DATA}"
  mkdir -p "${DATA}"
  "${COMPOSE[@]}" "$@" up -d fuseki >/dev/null
  for _ in $(seq 1 300); do curl -s -o /dev/null --max-time 2 "${F}/\$/ping" && return 0; sleep 1; done
  docker logs --tail 80 "${NAME}" >&2; echo 'Fuseki did not start' >&2; exit 1
}

load_pod() {
  curl -sf -u "${AUTH}" -o /dev/null -X POST "${F}/\$/datasets" --data 'dbName=pod1&dbType=tdb2'
  python3 - <<'PY' | curl -sf -u "${AUTH}" -o /dev/null -X POST "${F}/pod1/update" -H 'Content-Type: application/sparql-update' --data-binary @-
b = "http://localhost:3000/pod1/"
t = [f'<{b}r/{k // 10}> <https://www.w3.org/ns/activitystreams#content> "content {k} lorem ipsum dolor sit amet, consectetur adipiscing elit"' for k in range(1500)]
print("INSERT DATA { " + " . ".join(t) + " }")
PY
}

# QUERIES small SELECTs, 8 at a time, as SemApps sends them; prints the off-heap growth (RssAnon) in MB.
burst() {
  local before after
  curl -sf -u "${AUTH}" -o /dev/null "${F}/pod1/query" -H 'Content-Type: application/sparql-query' --data-binary 'ASK { ?s ?p ?o }'
  before=$(rss_anon_mb)
  seq 1 "${QUERIES}" | xargs -P 8 -I{} curl -sf -u "${AUTH}" -o /dev/null "${F}/pod1/query" \
    -H 'Content-Type: application/sparql-query' -H 'Accept: application/sparql-results+json' \
    --data-binary 'SELECT ?p ?o WHERE { <http://localhost:3000/pod1/r/7> ?p ?o }'
  after=$(rss_anon_mb)
  echo $(( after - before ))
}

if [ "${CONTROL}" = 1 ]; then
  # The same service with Fuseki's built-in Jetty setup, for comparison.
  printf 'services:\n  fuseki:\n    command: ["/jena-fuseki/fuseki-server"]\n' > docker-compose-runtime-control.yml
  start -f docker-compose-runtime-control.yml
  load_pod
  echo "RESULT control (5 MB buffer): ${QUERIES} SELECTs grew Fuseki's anonymous memory by $(burst) MB"
  "${COMPOSE[@]}" -f docker-compose-runtime-control.yml down -v >/dev/null 2>&1 || true
fi

start
limit=$(java_status limits | awk '/Max open files/{print $4}')
check "Fuseki runs with the open-file limit ${FUSEKI_NOFILE} (got ${limit})" "[ '${limit}' = '${FUSEKI_NOFILE}' ]"
check "Fuseki was started with the 32 KB Jetty file" \
  "java_status cmdline | tr '\\0' '\\n' | grep -qx -- '--jetty-config=/fuseki-jetty/jetty-small-output-buffer.xml'"
load_pod
grown=$(burst)
echo "RESULT 32 KB buffer: ${QUERIES} SELECTs grew Fuseki's anonymous memory by ${grown} MB"
# Each query used to leave 5 MB; allow ordinary heap growth but not per-query buffers.
check "SELECTs leave no per-query off-heap buffers (grew ${grown} MB, limit $(( QUERIES * 5 / 4 )) MB)" \
  "[ ${grown} -lt $(( QUERIES * 5 / 4 )) ]"
rows=$(curl -sf -u "${AUTH}" "${F}/pod1/query" -H 'Content-Type: application/sparql-query' -H 'Accept: text/csv' \
  --data-binary 'SELECT ?s ?o WHERE { ?s ?p ?o }' | tail -n +2 | wc -l)
bytes=$(curl -sf -u "${AUTH}" "${F}/pod1/query" -H 'Content-Type: application/sparql-query' -H 'Accept: application/sparql-results+json' \
  --data-binary 'SELECT ?s ?o WHERE { ?s ?p ?o }' | wc -c)
check "a ${bytes}-byte response (larger than the 32 KB buffer) arrives whole: ${rows} of 1500 rows" "[ ${rows} -eq 1500 ] && [ ${bytes} -gt 32768 ]"
code=$(curl -s -o /dev/null -w '%{http_code}' -u "${AUTH}" "${F}/pod1/query" -H 'Content-Type: application/sparql-query' --data-binary 'SELECT nonsense')
check "a bad query still gets HTTP 400 (got ${code})" "[ '${code}' = 400 ]"

[ -n "${KEEP:-}" ] || "${COMPOSE[@]}" down -v >/dev/null 2>&1 || true
exit "${fail}"
