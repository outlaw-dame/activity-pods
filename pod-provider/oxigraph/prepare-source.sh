#!/usr/bin/env bash
# Prepares the build context of our Oxigraph image in DIR: the pinned upstream server, the RocksDB crate it uses
# (verified against its checksum) and our patches, applied in order. Then: docker build DIR
#
# Usage: pod-provider/oxigraph/prepare-source.sh DIR
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
dir="${1:?Usage: prepare-source.sh DIR}"
# shellcheck source=source.env
. "$here/source.env"

if [ -e "$dir" ]; then
  echo "$dir already exists; pass a new directory" >&2
  exit 1
fi

git init -q "$dir"
git -C "$dir" fetch -q --depth 1 "$OXIGRAPH_DOCKER_REPO" "$OXIGRAPH_DOCKER_COMMIT"
git -C "$dir" checkout -q FETCH_HEAD
actual="$(git -C "$dir" rev-parse HEAD)"
if [ "$actual" != "$OXIGRAPH_DOCKER_COMMIT" ]; then
  echo "Fetched $actual instead of $OXIGRAPH_DOCKER_COMMIT" >&2
  exit 1
fi

crate="$(mktemp)"
trap 'rm -f "$crate"' EXIT
curl -fsSL --retry 3 "https://crates.io/api/v1/crates/oxrocksdb-sys/${OXROCKSDB_SYS_VERSION}/download" -o "$crate"
echo "${OXROCKSDB_SYS_SHA256}  ${crate}" | sha256sum -c --quiet -
tar xzf "$crate" -C "$dir/vendor"
mv "$dir/vendor/oxrocksdb-sys-${OXROCKSDB_SYS_VERSION}" "$dir/vendor/oxrocksdb-sys"

for patch in "$here"/patches/*.patch; do
  echo "Applying $(basename "$patch")"
  git -C "$dir" apply --whitespace=nowarn "$patch"
done
git -C "$dir" diff --stat
