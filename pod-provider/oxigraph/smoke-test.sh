#!/usr/bin/env bash
# Checks an image of our Oxigraph build does what our patches promise, before it is published:
#   - it refuses to start without an admin password, or with one shorter than 16 characters;
#   - everything but the ping needs the password, and a wrong one is refused;
#   - a Pod dataset can be created, written, queried and deleted, and its data survives a new container;
#   - with QUERY_TIMEOUT set, queries no longer leave a sleeping thread each (upstream had one per query);
#   - a backup dump (`?backup=1`) ends with a completion line that counts its quads, and loads back as it is.
#
# Usage: pod-provider/oxigraph/smoke-test.sh IMAGE
set -euo pipefail

image="${1:?Usage: smoke-test.sh IMAGE}"
password="smoke-test-password-$RANDOM$RANDOM"
port=3061
url="http://127.0.0.1:$port"
data="$(mktemp -d)"
failures=0
check() {
  if [ "$2" = "$3" ]; then echo "ok   $1"; else echo "FAIL $1 (expected $3, got $2)"; failures=$((failures + 1)); fi
}
cleanup() { docker rm -f oxigraph-smoke >/dev/null 2>&1 || true; sudo rm -rf "$data" 2>/dev/null || rm -rf "$data"; }
trap cleanup EXIT

start() {
  docker rm -f oxigraph-smoke >/dev/null 2>&1 || true
  docker run --detach --name oxigraph-smoke --ulimit nofile=1048576:1048576 -v "$data:/data" \
    --publish "127.0.0.1:$port:3030" "$@" "$image" >/dev/null
}
wait_ready() {
  for _ in $(seq 1 60); do
    curl -fs "$url/\$/ping" >/dev/null 2>&1 && return 0
    sleep 1
  done
  docker logs oxigraph-smoke
  return 1
}
exits_with_error() {
  start "$@"
  for _ in $(seq 1 20); do
    [ "$(docker inspect -f '{{.State.Running}}' oxigraph-smoke)" = false ] && break
    sleep 0.5
  done
  echo "$(docker inspect -f '{{.State.Running}} {{.State.ExitCode}}' oxigraph-smoke)"
}
status() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
auth=(-u "admin:$password")

check 'refuses to start without ADMIN_PASSWORD' "$(exits_with_error)" 'false 1'
check 'refuses to start with a short ADMIN_PASSWORD' "$(exits_with_error -e ADMIN_PASSWORD=short)" 'false 1'

start -e ADMIN_PASSWORD="$password" -e QUERY_TIMEOUT=60
wait_ready
check 'the ping needs no password' "$(status "$url/\$/ping")" 200
check 'the dataset list needs the password' "$(status "$url/\$/datasets")" 401
check 'a wrong password is refused' "$(status -u "admin:${password}x" "$url/\$/datasets")" 401
check 'a prefix of the password is refused' "$(status -u "admin:${password:0:10}" "$url/\$/datasets")" 401
check 'a query without the password is refused' \
  "$(status -X POST -H 'Content-Type: application/sparql-query' --data 'ASK {}' "$url/alice/query")" 401
check 'creates a Pod dataset' \
  "$(status "${auth[@]}" -X POST "$url/\$/datasets" --data-urlencode dbName=alice -d dbType=tdb2)" 200
check 'writes to it' "$(status "${auth[@]}" -X POST -H 'Content-Type: application/sparql-update' \
  --data 'INSERT DATA { <http://a/s> <http://a/p> "smoke" . GRAPH <http://semapps.org/webacl> { <http://a/acl> <http://a/p> "acl" } }' \
  "$url/alice/update")" 204

ask() {
  curl -s "${auth[@]}" -X POST -H 'Content-Type: application/sparql-query' -H 'Accept: application/sparql-results+json' \
    --data 'ASK { <http://a/s> <http://a/p> "smoke" }' "$url/alice/query" | tr -d ' \n'
}
check 'reads it back' "$(ask)" '{"head":{},"boolean":true}'

# The size of each dataset (patch 0006)
check 'the sizes need the password' "$(status "$url/\$/sizes")" 401
check 'tells the size of a dataset' \
  "$(curl -s "${auth[@]}" "$url/\$/sizes" | grep -Eq '^\{"sizes":\{"alice":[1-9][0-9]+\}\}$' && echo yes || echo no)" yes

# A backup dump (patch 0005) ends with a completion line counting its quads; a plain dump does not.
dump="$(curl -s "${auth[@]}" "$url/alice/data?backup=1")"
check 'a backup dump ends with its completion line' "$(printf '%s\n' "$dump" | tail -n 1)" '# complete quads=2'
check 'the completion line counts every quad' "$(printf '%s\n' "$dump" | grep -vc '^#' || true)" 2
check 'a plain dump has no completion line' "$(curl -s "${auth[@]}" "$url/alice/data" | grep -c '^# complete' || true)" 0
check 'a backup dump is N-Quads only' "$(status "${auth[@]}" -H 'Accept: application/trig' "$url/alice/data?backup=1")" 400
check 'a backup dump is of the whole dataset' \
  "$(status "${auth[@]}" "$url/alice/data?backup=1&graph=http://semapps.org/webacl")" 400
check 'a backup dump loads back as it is' "$(status "${auth[@]}" -X POST "$url/\$/datasets" --data-urlencode dbName=alice-copy)" 200
check 'loading it' "$(printf '%s\n' "$dump" | status "${auth[@]}" -X POST -H 'Content-Type: application/n-quads' --data-binary @- "$url/alice-copy/data")" 204
check 'the copy has the same quads' "$(curl -s "${auth[@]}" "$url/alice-copy/data?backup=1" | tail -n 1)" '# complete quads=2'
check 'deletes the copy' "$(status "${auth[@]}" -X DELETE "$url/\$/datasets/alice-copy")" 200

pid="$(docker inspect -f '{{.State.Pid}}' oxigraph-smoke)"
threads_before="$(sudo awk '/^Threads:/ {print $2}' "/proc/$pid/status")"
for _ in $(seq 1 300); do ask >/dev/null; done
threads_after="$(sudo awk '/^Threads:/ {print $2}' "/proc/$pid/status")"
echo "     threads with QUERY_TIMEOUT=60: $threads_before before 300 queries, $threads_after after"
check 'queries leave no sleeping thread each' "$([ "$threads_after" -lt $((threads_before + 20)) ] && echo yes || echo no)" yes

# Simulate a crash during initialization before a dataset was published.
sudo mkdir -p "$data/databases/.creating-interrupted"
sudo touch "$data/databases/.creating-interrupted/partial"
check 'interrupted creation is not published' "$(status "${auth[@]}" -X POST -H 'Content-Type: application/sparql-query' --data 'ASK {}' "$url/interrupted/query")" 404
check 'recreates an interrupted unpublished dataset' "$(status "${auth[@]}" -X POST "$url/\$/datasets" --data-urlencode dbName=interrupted -d dbType=tdb2)" 200
check 'interrupted scratch directory is gone' "$(sudo test -e "$data/databases/.creating-interrupted" && echo present || echo gone)" gone
check 'recovered dataset accepts writes' "$(status "${auth[@]}" -X POST -H 'Content-Type: application/sparql-update' --data 'INSERT DATA { <http://a/s> <http://a/p> "recovered" }' "$url/interrupted/update")" 204
check 'unrelated dataset remains intact' "$(ask)" '{"head":{},"boolean":true}'

# A new container on the same data, as a redeploy does
start -e ADMIN_PASSWORD="$password"
wait_ready
check 'the data survives a new container' "$(ask)" '{"head":{},"boolean":true}'
check 'recovered dataset survives read-only reopening' "$(curl -fs "${auth[@]}" -X POST -H 'Content-Type: application/sparql-query' -H 'Accept: application/sparql-results+json' --data 'ASK { <http://a/s> <http://a/p> "recovered" }' "$url/interrupted/query" | tr -d ' \n')" '{"head":{},"boolean":true}'
check 'deletes the Pod dataset' "$(status "${auth[@]}" -X DELETE "$url/\$/datasets/alice")" 200
check 'and its folder' "$(sudo test -e "$data/databases/alice" && echo present || echo gone)" gone
check 'the healthcheck passes' "$(docker exec oxigraph-smoke /usr/local/bin/oxigraph-server healthcheck && echo ok)" ok

if [ "$failures" -gt 0 ]; then
  echo "$failures check(s) failed"
  docker logs --tail 50 oxigraph-smoke
  exit 1
fi
echo 'All checks passed'
