#!/bin/sh
# Read-only local evidence inspection. Never start the server or acquire
# provisioning credentials. Requires a stopped, exclusively managed volume.
set -eu
fail() { printf '%s\n' 'Native evidence inspection refused' >&2; exit 64; }
[ "$#" -eq 2 ] || [ "$#" -eq 3 ] || fail
[ "${PAPER_NATIVE_GATE_MODE:-}" = hosted-native-claim-candidate ] || fail
[ -z "${PAPER_FUSEKI_PROVISIONER_PASSWORD:-}${PAPER_FUSEKI_DATA_PASSWORD:-}${PAPER_FUSEKI_TLS_PASSWORD:-}${PAPER_FUSEKI_TLS_PKCS12_B64:-}" ] || fail
[ -z "${JAVA_TOOL_OPTIONS:-}${JDK_JAVA_OPTIONS:-}${_JAVA_OPTIONS:-}${CLASSPATH:-}${LD_PRELOAD:-}${LD_LIBRARY_PATH:-}" ] || fail
[ -d /fuseki ] && [ ! -L /fuseki ] || fail
# Verify the mount itself is read-only; reject nested mounts.
awk '$5=="/fuseki" {n++; if ($6 ~ /(^|,)ro(,|$)/) ro++} $5 ~ /^\/fuseki\// {bad=1} END {exit !(n==1 && ro==1 && !bad)}' /proc/self/mountinfo || fail
# Share the exact current-launcher lock boundary. Refuse while a writer
# owns the mount; no queue and no retry. Advisory lock only.
exec 9</fuseki
flock -s -n 9 || fail
dataset="$1"; reservation="$2"; snapshot="${3:-}"
if [ "$#" -eq 3 ]; then
  [ -n "$snapshot" ] && [ -d /snapshot ] && [ ! -L /snapshot ] || fail
  # Destination must be a separate writable mount, never a redirected
  # subtree of the source. Distinct mounts do not prove independent custody.
  awk '$5=="/snapshot" {n++; if ($6 ~ /(^|,)rw(,|$)/) rw++} $5 ~ /^\/snapshot\// {bad=1} END {exit !(n==1 && rw==1 && !bad)}' /proc/self/mountinfo || fail
  # Same-device bind aliases and ancestor/descendant mount roots are
  # forbidden, even if the visible mountpoints differ.
  awk '
    $5=="/fuseki" {sd=$3; sr=$4}
    $5=="/snapshot" {dd=$3; dr=$4}
    END {if (sd==dd && (sr==dr || sr=="/" || dr=="/" ||
       index(sr,dr "/")==1 || index(dr,sr "/")==1)) exit 1}
  ' /proc/self/mountinfo || fail
  exec 8</snapshot
  flock -n 8 || fail
fi
jar=/jena-fuseki/fuseki-server.jar
if [ ! -f "$jar" ]; then
  set -- /jena-fuseki/jena-fuseki-server-*.jar
  [ "$#" -eq 1 ] && [ -f "$1" ] || fail
  jar="$1"
fi
if [ -n "$snapshot" ]; then
  exec /opt/java/openjdk/bin/java -XX:-UsePerfData -cp "/opt/paper/native-classes:$jar:/jena-fuseki/extra/*" org.activitypods.paper.storage.NativeClaimGate capture-snapshot "$dataset" "$reservation" "$snapshot"
fi
exec /opt/java/openjdk/bin/java -XX:-UsePerfData -cp "/opt/paper/native-classes:$jar:/jena-fuseki/extra/*" org.activitypods.paper.storage.NativeClaimGate inspect-event "$dataset" "$reservation"
