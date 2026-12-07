#!/usr/bin/env bash
# NONACTIVATED: build and prove the exact local helper image, no credentials.
set -euo pipefail
readonly base='node@sha256:4e5e4d771c83a7427bf92fa7706b43a3bb0e0374ff2583319a4af2e46e05e694'
readonly image='paper-helper:ci'
[[ "${GITHUB_SHA:-}" =~ ^[a-f0-9]{40}$ ]]
[[ "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]]
[[ -z "$(git status --porcelain --untracked-files=all)" ]]
docker pull --platform linux/amd64 "$base"
docker build --platform linux/amd64 --build-arg NODE_IMAGE="$base" \
  --label "org.opencontainers.image.revision=$GITHUB_SHA" \
  --label 'org.opencontainers.image.source=https://github.com/outlaw-dame/activity-pods' \
  --label 'org.opencontainers.image.description=Nonactivated isolated hosted helper candidate' \
  -f pod-provider/docker/hosted-helper.dockerfile -t "$image" pod-provider
docker image inspect "$image" --format 'Candidate image ID={{.Id}} bytes={{.Size}} user={{.Config.User}}'
python3 -I -S pod-provider/backend/scripts/paper-hosted-image-proof.py
# Inventory the actual tested image; no network or runtime authorization.
docker run --rm --network=none --read-only --cap-drop=ALL \
  --security-opt=no-new-privileges --entrypoint /sbin/apk "$image" info -v
printf 'Reviewed base: %s\n' "$base"
