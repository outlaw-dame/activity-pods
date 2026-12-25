#!/bin/sh
# Type-checks the backend's TypeScript files (see ../tsconfig.json).
#
# The compiler and the type packages are pinned here rather than added to the
# backend's dependencies: nothing is compiled for production (Node strips the
# types itself), so they are only needed by this check. They are installed once
# into a cache directory keyed by these versions.
set -eu

TYPESCRIPT_VERSION=7.0.2
TYPES_NODE_VERSION=22.20.5
TYPES_JEST_VERSION=29.5.14

backend_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cache_root=${ACTIVITYPODS_TYPECHECK_CACHE:-${XDG_CACHE_HOME:-${HOME}/.cache}/activitypods-typecheck}
tools_dir="${cache_root}/typescript-${TYPESCRIPT_VERSION}_node-${TYPES_NODE_VERSION}_jest-${TYPES_JEST_VERSION}"

if [ ! -x "${tools_dir}/node_modules/.bin/tsc" ]; then
  mkdir -p "${tools_dir}"
  printf '{"private":true}\n' > "${tools_dir}/package.json"
  npm install --prefix "${tools_dir}" --no-save --no-audit --no-fund --ignore-scripts \
    "typescript@${TYPESCRIPT_VERSION}" \
    "@types/node@${TYPES_NODE_VERSION}" \
    "@types/jest@${TYPES_JEST_VERSION}" >&2
fi

exec "${tools_dir}/node_modules/.bin/tsc" \
  --project "${backend_dir}/tsconfig.json" \
  --typeRoots "${tools_dir}/node_modules/@types" \
  "$@"
