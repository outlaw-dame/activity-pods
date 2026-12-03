#!/bin/bash
# Wraps the image's entrypoint: optionally compacts grown TDB2 databases while Fuseki is still stopped,
# then starts Fuseki exactly as before. A compaction problem never stops Fuseki from starting.
# FUSEKI_INNER_ENTRYPOINT lets another wrapper (for example a hardened shiro.ini entrypoint) run next.
set -u
if [ "${FUSEKI_COMPACT_ON_START:-false}" = "true" ]; then
  /fuseki-maintenance/compact-on-start.sh || echo "[fuseki-compact] skipped (see messages above); starting Fuseki"
fi
exec ${FUSEKI_INNER_ENTRYPOINT:-/docker-entrypoint.sh} "$@"
