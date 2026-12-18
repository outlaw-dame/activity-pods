#!/usr/bin/env bash
# Disposable CI build only. Shared by native storage and real SQL proofs.
set -euo pipefail
case "${1:-}" in
  all)
    docker build -f pod-provider/docker/fuseki/hosted-native-java17.dockerfile \
      -t paper-fuseki-hosted:ci pod-provider
    ;;
  overlay) ;;
  *) echo 'Expected all or overlay' >&2; exit 64 ;;
esac
source=pod-provider/docker/fuseki/native-intent
classes=pod-provider/docker/fuseki/native-classes
work="$(mktemp -d)"
cid=''
cleanup() {
  if [ -n "$cid" ]; then docker rm -f "$cid" >/dev/null 2>&1 || true; fi
  rm -rf "$work" "$classes"
}
[ ! -e "$classes" ] && [ ! -L "$classes" ]
trap cleanup EXIT
cid="$(docker create paper-fuseki-hosted:ci)"
docker cp "$cid:/jena-fuseki" "$work/jena"
mkdir -p "$classes"
jar="$work/jena/fuseki-server.jar"
if [ ! -f "$jar" ]; then
  set -- "$work"/jena/jena-fuseki-server-*.jar
  test "$#" -eq 1 && test -f "$1"
  jar="$1"
fi
javac --release 17 -cp "$jar:$work/jena/extra/*" -d "$classes" \
  "$source/NativeCreationIntent.java" "$source/NativeClaimGate.java" "$source/NativeSaiReadFilter.java" "$source/NativeSaiScopedEvaluator.java" "$source/NativePhysicalLayout.java" "$source/NativeSnapshotCapture.java" "$source/ActionDatasets.java"
docker build -f pod-provider/docker/fuseki/hosted-native-gate.dockerfile \
  -t paper-fuseki-hosted-native:ci pod-provider
