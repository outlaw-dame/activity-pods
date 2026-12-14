#!/usr/bin/env bash
# fuseki-compaction-test.sh
#
# End-to-end test and measurement for docker/fuseki/compact-on-start.sh against the real Fuseki image.
#
#   1. Starts Fuseki (semapps/jena-fuseki-webacl) through docker/fuseki/entrypoint-with-compaction.sh.
#   2. Creates PODS TDB2 datasets with TRIPLES triples each, then WRITES small write transactions per Pod
#      (one default-graph triple plus one WebACL-graph triple each, like a delivery).
#   3. Records each Pod's quad count and a digest of its sorted N-Quads, and the disk used.
#   4. Plants three unverified copies (a newer Data-NNNN each) with ledger lines: killed mid-copy (START only),
#      failed (START + FAIL) and mismatched counts (START + DONE with different counts). Starts Fuseki with
#      FUSEKI_COMPACT_ON_START=false and checks they were rolled back and every Pod is unchanged.
#   5. Plants an interrupted compaction again and restarts Fuseki with FUSEKI_COMPACT_ON_START=true; checks:
#      identical counts and digests for every Pod, one generation per database, the partial generation removed,
#      disk reclaimed, writes still work.
#
# Usage: scripts/fuseki-compaction-test.sh   (env: PODS=100 TRIPLES=1500 WRITES=200 PORT=3045 IMAGE=...)
# Prints RESULT lines; exits non-zero on any failed check.

set -euo pipefail
cd "$(dirname "$0")/.."

PODS="${PODS:-100}"; TRIPLES="${TRIPLES:-1500}"; WRITES="${WRITES:-200}"; PORT="${PORT:-3045}"
IMAGE="${IMAGE:-semapps/jena-fuseki-webacl}"; NAME="${NAME:-fuseki-compaction-test}"
DATA="${DATA:-$(pwd)/data/fuseki_compaction_test}"
F="http://localhost:${PORT}"; AUTH='admin:admin'
for v in PODS TRIPLES WRITES PORT; do [[ "${!v}" =~ ^[0-9]+$ ]] || { echo "${v} must be a number" >&2; exit 2; }; done
[ "${PODS}" -ge 3 ] || { echo "PODS must be at least 3" >&2; exit 2; }

fail=0
check() { if eval "$2"; then echo "PASS $1"; else echo "FAIL $1"; fail=1; fi; }

start_fuseki() {
  local -a wrapper_args=()
  if [ "${FUSEKI_BAKED_MAINTENANCE:-false}" != true ]; then
    wrapper_args=(-v "$(pwd)/docker/fuseki:/fuseki-maintenance:ro" --entrypoint /fuseki-maintenance/entrypoint-with-compaction.sh)
  fi
  docker rm -f "${NAME}" >/dev/null 2>&1 || true
  docker run -d --name "${NAME}" -p "${PORT}:3030" --ulimit "nofile=${NOFILE:-1048576}:${NOFILE:-1048576}" \
    -e ADMIN_PASSWORD=admin -e JVM_ARGS=-Xmx1200m -e FUSEKI_COMPACT_ON_START="$1" -e FUSEKI_COMPACT_MIN_MB="${FUSEKI_COMPACT_MIN_MB:-8}" \
    -v "${DATA}:/fuseki" "${wrapper_args[@]}" \
    "${IMAGE}" /jena-fuseki/fuseki-server >/dev/null
  for _ in $(seq 1 600); do curl -s -o /dev/null --max-time 2 "${F}/\$/ping" && return 0; sleep 1; done
  echo "Fuseki did not start" >&2; docker logs --tail 80 "${NAME}" >&2; exit 1
}

gen_pod() {
  python3 - "$1" "${TRIPLES}" <<'PY'
import sys
i, n = sys.argv[1], int(sys.argv[2])
b = f"http://localhost:3000/pod{i}/"
t = []
for k in range(n):
    s, m = f"<{b}r/{k // 10}>", k % 10
    if m == 0: t.append(f"{s} <http://www.w3.org/1999/02/22-rdf-syntax-ns#type> <https://www.w3.org/ns/activitystreams#Note>")
    elif m < 5: t.append(f'{s} <https://www.w3.org/ns/activitystreams#content> "content {i} {k} lorem ipsum dolor sit amet"')
    elif m < 8: t.append(f'{s} <http://purl.org/dc/terms/created> "2026-12-03T00:00:{k % 60:02d}Z"^^<http://www.w3.org/2001/XMLSchema#dateTime>')
    else: t.append(f"{s} <http://www.w3.org/ns/ldp#contains> <{b}r/{k}>")
acl = [f"<{b}acl/{j}> <http://www.w3.org/ns/auth/acl#agent> <{b}profile/card#me>" for j in range(n // 10)]
print(f"INSERT DATA {{ {' . '.join(t)} }} ; INSERT DATA {{ GRAPH <http://semapps.org/webacl> {{ {' . '.join(acl)} }} }}")
PY
}
create_pod() {
  curl -sf -u "${AUTH}" -o /dev/null -X POST "${F}/\$/datasets" --data "dbName=pod$1&dbType=tdb2"
  gen_pod "$1" | curl -sf -u "${AUTH}" -o /dev/null -X POST "${F}/pod$1/update" -H 'Content-Type: application/sparql-update' --data-binary @-
}
write_pod() {
  local k
  for k in $(seq 1 "${WRITES}"); do
    curl -sf -u "${AUTH}" -o /dev/null -X POST "${F}/pod$1/update" -H 'Content-Type: application/sparql-update' --data-binary \
      "INSERT DATA { <http://localhost:3000/pod$1/inbox/$k> <https://www.w3.org/ns/activitystreams#content> \"delivered $k\" . GRAPH <http://semapps.org/webacl> { <http://localhost:3000/pod$1/inbox/$k.acl> <http://www.w3.org/ns/auth/acl#agent> <http://localhost:3000/pod$1/profile/card#me> } }"
  done
}
# Count plus a digest of the Pod's sorted N-Quads (default graph and named graphs).
digest_pod() {
  local n h
  n=$(curl -sf -u "${AUTH}" "${F}/pod$1/query" -H 'Content-Type: application/sparql-query' -H 'Accept: text/csv' \
    --data-binary 'SELECT (COUNT(*) AS ?n) { { ?s ?p ?o } UNION { GRAPH ?g { ?s ?p ?o } } }' | tail -1 | tr -d '\r')
  h=$(curl -sf -u "${AUTH}" "${F}/pod$1/query" -H 'Content-Type: application/sparql-query' -H 'Accept: text/csv' \
    --data-binary 'SELECT ?g ?s ?p ?o { { ?s ?p ?o } UNION { GRAPH ?g { ?s ?p ?o } } }' | LC_ALL=C sort | sha256sum | cut -c1-16)
  echo "pod$1 ${n} ${h}"
}
export -f gen_pod create_pod write_pod digest_pod
export F AUTH TRIPLES WRITES

disk_mb() { sync; du -sm "${DATA}/databases" | cut -f1; }

rm -rf "${DATA}" && mkdir -p "${DATA}"
start_fuseki false
t0=$(date +%s); seq 1 "${PODS}" | xargs -P 8 -I{} bash -c 'create_pod {}'; echo "RESULT created ${PODS} pods in $(( $(date +%s) - t0 ))s"
fresh_mb=$(disk_mb)
t0=$(date +%s); seq 1 "${PODS}" | xargs -P 8 -I{} bash -c 'write_pod {}'; echo "RESULT ${WRITES} writes per pod in $(( $(date +%s) - t0 ))s"
seq 1 "${PODS}" | xargs -P 8 -I{} bash -c 'digest_pod {}' | sort > "${DATA}/../digests-before.txt"
grown_mb=$(disk_mb)
docker stop -t 60 "${NAME}" >/dev/null

# Plant unverified copies in pod1..pod3 and start with compaction switched off: recovery must still run.
# Ledger paths are as the container sees them.
mkdir -p "${DATA}/compaction"
for i in 1 2 3; do mkdir -p "${DATA}/databases/pod${i}/Data-0009" && echo 'partial' > "${DATA}/databases/pod${i}/Data-0009/nodes.dat"; done
printf '%s\n' 'START /fuseki/databases/pod1 Data-0001' \
  'START /fuseki/databases/pod2 Data-0001' 'FAIL /fuseki/databases/pod2 Data-0001 java.io.IOException: test' \
  'START /fuseki/databases/pod3 Data-0001' 'DONE /fuseki/databases/pod3 Data-0001 Data-0009 4400:400 4399:400' \
  > "${DATA}/compaction/ledger"
start_fuseki false
docker logs "${NAME}" 2>&1 | grep '\[fuseki-compact\]' || true
seq 1 "${PODS}" | xargs -P 8 -I{} bash -c 'digest_pod {}' | sort > "${DATA}/../digests-recovered.txt"
check "compaction off: unverified copies rolled back (killed, failed, mismatched counts)" \
  "[ ! -d '${DATA}/databases/pod1/Data-0009' ] && [ ! -d '${DATA}/databases/pod2/Data-0009' ] && [ ! -d '${DATA}/databases/pod3/Data-0009' ]"
check "compaction off: every pod unchanged after recovery" "diff -q '${DATA}/../digests-before.txt' '${DATA}/../digests-recovered.txt' >/dev/null"
docker stop -t 60 "${NAME}" >/dev/null

# Plant an interrupted compaction in pod1: a partial newer generation and a START line without DONE.
part="${DATA}/databases/pod1/Data-0009"
mkdir -p "${part}" && echo 'partial' > "${part}/nodes.dat"
echo "START /fuseki/databases/pod1 Data-0001" > "${DATA}/compaction/ledger"

t0=$(date +%s); start_fuseki true; startup_s=$(( $(date +%s) - t0 ))
docker logs "${NAME}" 2>&1 | grep '\[fuseki-compact\]' || true
seq 1 "${PODS}" | xargs -P 8 -I{} bash -c 'digest_pod {}' | sort > "${DATA}/../digests-after.txt"
compact_mb=$(disk_mb)

check "every pod has identical quads after compaction" "diff -q '${DATA}/../digests-before.txt' '${DATA}/../digests-after.txt' >/dev/null"
check "partial generation from an interrupted run was removed" "[ ! -d '${part}' ]"
multi=$(for d in "${DATA}"/databases/*/; do ls -d "${d}"Data-* | wc -l; done | awk '$1>1' | wc -l)
check "one generation left per database" "[ ${multi} -eq 0 ]"
check "disk reclaimed (grown ${grown_mb} MB -> ${compact_mb} MB)" "[ ${compact_mb} -lt $(( grown_mb / 4 )) ]"
code=$(curl -s -o /dev/null -w '%{http_code}' -u "${AUTH}" -X POST "${F}/pod1/update" -H 'Content-Type: application/sparql-update' --data-binary 'INSERT DATA { <urn:t:a> <urn:t:b> "after" }')
check "writes work after compaction (HTTP ${code})" "[ '${code}' = 204 ] || [ '${code}' = 200 ]"

echo "RESULT pods=${PODS} triples=${TRIPLES} writes=${WRITES} fresh_mb=${fresh_mb} grown_mb=${grown_mb} compacted_mb=${compact_mb} startup_with_compaction_s=${startup_s}"
echo "RESULT per_pod_kb fresh=$(( fresh_mb * 1024 / PODS )) grown=$(( grown_mb * 1024 / PODS )) compacted=$(( compact_mb * 1024 / PODS ))"

# A second start must be a no-op (nothing at or above the threshold now).
t0=$(date +%s); docker restart "${NAME}" >/dev/null
for _ in $(seq 1 600); do curl -s -o /dev/null --max-time 2 "${F}/\$/ping" && break; sleep 1; done
echo "RESULT second start (nothing to compact) took $(( $(date +%s) - t0 ))s"
docker logs --since 2m "${NAME}" 2>&1 | grep '\[fuseki-compact\]' | tail -2 || true

[ -n "${KEEP:-}" ] || docker rm -f "${NAME}" >/dev/null
exit "${fail}"
