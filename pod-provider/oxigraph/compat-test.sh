#!/usr/bin/env bash
# Checks that a new build of our Oxigraph image reads the data an older build wrote, and the other way round:
#   1. the old image writes three Pods (long and short literals, language tags, datatypes, blank nodes, named
#      graphs, deletes), flushes them to disk and stops;
#   2. the new image opens them and must return exactly the same triples, then adds and deletes some;
#   3. the old image opens them again (a rollback) and must return exactly what the new one left.
# Every query result is compared in full, as sorted CSV.
#
# Usage: pod-provider/oxigraph/compat-test.sh OLD_IMAGE NEW_IMAGE
set -euo pipefail

old="${1:?Usage: compat-test.sh OLD_IMAGE NEW_IMAGE}"
new="${2:?Usage: compat-test.sh OLD_IMAGE NEW_IMAGE}"
password="compat-test-password-$RANDOM$RANDOM"
port=3062
url="http://127.0.0.1:$port"
data="$(mktemp -d)"
work="$(mktemp -d)"
pods=(alice bob carol)
failures=0
check() {
  if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1 (expected $3, got $2)"; failures=$((failures + 1)); fi
}
cleanup() {
  docker rm -f oxigraph-compat >/dev/null 2>&1 || true
  sudo rm -rf "$data" 2>/dev/null || rm -rf "$data"
  rm -rf "$work"
}
trap cleanup EXIT
auth=(-u "admin:$password")

start() {
  docker rm -f oxigraph-compat >/dev/null 2>&1 || true
  # FLUSH_AFTER=1: a Pod left alone for a second is written from memory to its table files, so the next image
  # reads table files written by this one, not only its log.
  docker run --detach --name oxigraph-compat --ulimit nofile=1048576:1048576 -v "$data:/data" \
    -e ADMIN_PASSWORD="$password" -e FLUSH_AFTER=1 --publish "127.0.0.1:$port:3030" "$1" >/dev/null
  for _ in $(seq 1 60); do
    curl -fs "$url/\$/ping" >/dev/null 2>&1 && return 0
    sleep 1
  done
  docker logs oxigraph-compat
  return 1
}
stop() {
  sleep 4 # past FLUSH_AFTER, so every Pod is flushed
  docker stop -t 30 oxigraph-compat >/dev/null
  docker rm oxigraph-compat >/dev/null
}
update() {
  local code
  code="$(curl -s -o /dev/null -w '%{http_code}' "${auth[@]}" -X POST -H 'Content-Type: application/sparql-update' \
    --data-binary @- "$url/$1/update")"
  [ "$code" = 204 ] || { echo "update on $1 returned $code"; exit 1; }
}
# Every quad in the Pod, blank node labels replaced by one marker (labels are not part of the data), sorted.
dump() {
  curl -fs "${auth[@]}" -X POST -H 'Content-Type: application/sparql-query' -H 'Accept: text/csv' \
    --data-binary 'SELECT ?g ?s ?p ?o ?lang ?type WHERE {
      { ?s0 ?p ?o0 } UNION { GRAPH ?g { ?s0 ?p ?o0 } }
      BIND(IF(isBlank(?s0), "_:b", STR(?s0)) AS ?s)
      BIND(IF(isBlank(?o0), "_:b", STR(?o0)) AS ?o)
      BIND(LANG(?o0) AS ?lang)
      BIND(IF(isLiteral(?o0), STR(DATATYPE(?o0)), "") AS ?type)
    }' "$url/$1/query" | tail -n +2 | LC_ALL=C sort
}
dump_all() { for pod in "${pods[@]}"; do dump "$pod"; done > "$work/$1"; }
write_pod() { # pod round
  local pod="$1" round="$2" i
  for i in $(seq 1 200); do
    update "$pod" <<SPARQL
PREFIX as: <https://www.w3.org/ns/activitystreams#>
PREFIX xsd: <http://www.w3.org/2001/XMLSchema#>
INSERT DATA {
  <http://localhost:3000/$pod/data/notes/$round-$i> a as:Note ;
    as:content "Round $round, note $i of $pod: a sentence long enough to be stored as a separate string, not inline."@en ;
    as:name "n$i" ;
    as:published "2026-12-05T04:$(printf %02d $((i % 60))):00Z"^^xsd:dateTime ;
    as:likes $((i * 7)) ;
    as:tag [ a as:Hashtag ; as:name "#tag$((i % 9))" ] .
  GRAPH <http://semapps.org/webacl> { <http://localhost:3000/$pod/_acl/$round-$i> <http://www.w3.org/ns/auth/acl#accessTo> <http://localhost:3000/$pod/data/notes/$round-$i> }
  GRAPH <http://localhost:3000/mirror/$((i % 3))> { <http://remote.example/$round-$i> as:content "Mirrored $round-$i"@fr }
}
SPARQL
  done
  # Some deletes too, so tombstones go through the same reopen
  for i in $(seq 1 200 | awk 'NR % 10 == 0'); do
    update "$pod" <<SPARQL
DELETE WHERE { <http://localhost:3000/$pod/data/notes/$round-$i> <https://www.w3.org/ns/activitystreams#name> ?n }
SPARQL
  done
}

echo "old image: $old"
echo "new image: $new"

start "$old"
for pod in "${pods[@]}"; do
  curl -fs -o /dev/null "${auth[@]}" -X POST "$url/\$/datasets" --data-urlencode "dbName=$pod" -d dbType=tdb2
  write_pod "$pod" 1
done
dump_all written-by-old
stop
check 'the old image flushed table files' "$(sudo find "$data/databases/alice" -name '*.sst' | grep -q . && echo yes || echo no)" yes
check 'the old image wrote the expected number of quads' "$(wc -l < "$work/written-by-old" | tr -d ' ')" $((3 * (200 * 10 - 20)))

start "$new"
dump_all read-by-new
check 'the new image reads exactly what the old one wrote' "$(cmp -s "$work/written-by-old" "$work/read-by-new" && echo same || echo different)" same
for pod in "${pods[@]}"; do write_pod "$pod" 2; done
dump_all written-by-new
stop
check 'the new image added to the old data' "$(wc -l < "$work/written-by-new" | tr -d ' ')" $((2 * 3 * (200 * 10 - 20)))

start "$old"
dump_all read-by-old-again
check 'the old image reads exactly what the new one left (rollback)' "$(cmp -s "$work/written-by-new" "$work/read-by-old-again" && echo same || echo different)" same
stop

if [ "$failures" -gt 0 ]; then
  echo "$failures check(s) failed"
  diff <(head -c 20000 "$work/written-by-old") <(head -c 20000 "$work/read-by-new") | head -20 || true
  exit 1
fi
echo 'All checks passed'
