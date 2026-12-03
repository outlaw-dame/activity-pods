#!/bin/bash
# Wraps the image's entrypoint: optionally compacts grown TDB2 databases while Fuseki is still stopped,
# then starts Fuseki exactly as before. A compaction problem never stops Fuseki from starting.
set -u
if [ "${FUSEKI_COMPACT_ON_START:-false}" = "true" ]; then
  /fuseki-maintenance/compact-on-start.sh || echo "[fuseki-compact] skipped (see messages above); starting Fuseki"
fi
exec /docker-entrypoint.sh "$@"
