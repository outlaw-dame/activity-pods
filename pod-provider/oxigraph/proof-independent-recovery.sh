#!/usr/bin/env bash
set -euo pipefail
[[ "${CI:-}" == true && "${PAPEL_OXIGRAPH_RECOVERY:-}" == confirmed ]] || { echo 'Disposable CI only' >&2; exit 1; }
image=ghcr.io/outlaw-dame/activitypods-oxigraph@sha256:a9c9201976e53ae58b7096113666d570a55ad8baf2b74e232f47f55be029032c
root="$(mktemp -d)"
src="ox-recovery-src-$(basename "$root")"
dst="ox-recovery-dst-$(basename "$root")"
out=measurements/oxigraph-recovery
mkdir -p "$out"
if docker container inspect "$src" >/dev/null 2>&1 || docker container inspect "$dst" >/dev/null 2>&1; then
  rmdir "$root"
  exit 1
fi
cleanup() {
  for n in "$src" "$dst"; do
    docker logs "$n" > "$out/$n.log" 2>&1 || true
    docker rm -f "$n" >/dev/null 2>&1 || true
  done
  sudo rm -rf -- "$root"
}
trap cleanup EXIT
mkdir "$root/source" "$root/target"
export STORE_PASSWORD="fixture-only-$(openssl rand -hex 16)"
export STORE_URL=http://127.0.0.1:3062/
export RECOVERY_EVIDENCE="$out"
docker pull "$image"
docker image inspect --format '{{json .RepoDigests}}' "$image" > "$out/image.json"
start() {
  docker run -d --name "$1" --ulimit nofile=1048576:1048576 \
    --publish 127.0.0.1:3062:3030 -e ADMIN_PASSWORD="$STORE_PASSWORD" \
    -v "$2:/data" "$image"
  for i in $(seq 1 45); do
    if curl --max-time 2 -fsS "$STORE_URL\$/ping" >/dev/null 2>&1; then return 0; fi
    sleep 1
  done
  return 1
}
start "$src" "$root/source"
timeout 90 node pod-provider/oxigraph/proof-independent-recovery.mjs prepare
# The deployed server did not complete a graceful SIGTERM within the first
# rehearsal's 30-second deadline. Explicitly test abrupt process loss instead.
# This remains a stopped-volume copy, not an online snapshot consistency proof.
docker kill --signal KILL "$src"
code="$(docker inspect -f '{{.State.ExitCode}}' "$src")"
[[ "$code" == 137 ]]
printf 'source_exit=%s\n' "$code" > "$out/source-stop.txt"
[[ "$(docker inspect -f '{{.State.OOMKilled}}' "$src")" == false ]]
sudo cp -a "$root/source/." "$root/target/"
# The original remains stopped; target is a distinct directory/volume.
start "$dst" "$root/target"
timeout 90 node pod-provider/oxigraph/proof-independent-recovery.mjs verify
