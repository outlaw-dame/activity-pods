#!/usr/bin/env bash
# Read only, exact OCI root and platform manifest; never accepts a tag.
set -euo pipefail
[[ $# == 3 ]]
image=$1
config=$2
out=$3
[[ "$image" =~ ^ghcr\.io/outlaw-dame/activitypods-hosted-helper@sha256:[a-f0-9]{64}$ ]]
[[ "$config" =~ ^sha256:[a-f0-9]{64}$ ]]
mkdir -p "$out"
digest="${image##*@}"
repo="${image%@*}"
docker buildx imagetools inspect --raw "$image" > "$out/root.json"
child="$(python3 -I -S pod-provider/backend/scripts/paper-hosted-helper-manifest.py select "$out/root.json" "$digest")"
[[ "$child" =~ ^sha256:[a-f0-9]{64}$ ]]
if [[ "$child" == "$digest" ]]; then
  cp "$out/root.json" "$out/platform-raw.json"
else
  docker buildx imagetools inspect --raw "$repo@$child" > "$out/platform-raw.json"
fi
python3 -I -S pod-provider/backend/scripts/paper-hosted-helper-manifest.py "$out/platform-raw.json" "$child" "$config" "$out/manifest.json"
printf 'Verified registry root=%s platform=%s config=%s\n' "$digest" "$child" "$config"
