#!/bin/sh
# Readback does not mount source storage, use credentials or start Jena.
set -eu
fail(){ printf '%s\n' 'Scoped snapshot readback refused' >&2; exit 64; }
[ "$#" -eq 2 ] || fail
[ -z "${PAPER_FUSEKI_PROVISIONER_PASSWORD:-}${PAPER_FUSEKI_DATA_PASSWORD:-}${PAPER_FUSEKI_TLS_PASSWORD:-}${PAPER_FUSEKI_TLS_PKCS12_B64:-}" ] || fail
[ -z "${JAVA_TOOL_OPTIONS:-}${JDK_JAVA_OPTIONS:-}${_JAVA_OPTIONS:-}${CLASSPATH:-}${LD_PRELOAD:-}${LD_LIBRARY_PATH:-}" ] || fail
awk '$5=="/snapshot" {n++; if ($6 ~ /(^|,)ro(,|$)/) ro++} $5 ~ /^\/snapshot\// || $5=="/fuseki" {bad=1} END {exit !(n==1 && ro==1 && !bad)}' /proc/self/mountinfo || fail
[ -d /snapshot ] && [ ! -L /snapshot ] || fail
exec 8</snapshot
flock -s -n 8 || fail
exec /opt/java/openjdk/bin/java -XX:-UsePerfData -cp /opt/paper/native-classes org.activitypods.paper.storage.NativeSnapshotCapture "$1" "$2"
