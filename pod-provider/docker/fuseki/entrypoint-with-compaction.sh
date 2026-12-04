#!/bin/bash
# Wraps the image's entrypoint: finishes or rolls back any interrupted compaction, optionally compacts grown
# TDB2 databases while Fuseki is still stopped, then starts Fuseki exactly as before.
# Recovery runs even with FUSEKI_COMPACT_ON_START=false, because Fuseki opens the highest Data-NNNN and would
# otherwise start on a partial copy left by a killed run. A compaction problem never stops Fuseki from
# starting; only a copy that could not be rolled back does (exit 3), since starting would serve partial data.
# FUSEKI_INNER_ENTRYPOINT lets another wrapper (for example a hardened shiro.ini entrypoint) run next.
set -u
COMPACT="$(cd "$(dirname "$0")" && pwd)/compact-on-start.sh"
if [ "${FUSEKI_COMPACT_ON_START:-false}" = "true" ]; then
  "${COMPACT}"
else
  "${COMPACT}" --recover-only
fi
rc=$?
if [ "${rc}" -eq 3 ]; then
  echo "[fuseki-compact] not starting Fuseki: see the messages above" >&2
  exit 3
fi
[ "${rc}" -eq 0 ] || echo "[fuseki-compact] skipped (see messages above); starting Fuseki"
exec ${FUSEKI_INNER_ENTRYPOINT:-/docker-entrypoint.sh} "$@"
