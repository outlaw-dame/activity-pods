#!/usr/bin/env bash
# fuseki-memory-probe.sh
#
# Measurement-only helper for the apdm-fuseki-memory workflow. Prints where the disposable
# Fuseki's memory goes, split so page cache (reclaimable) is not mistaken for memory the JVM needs.
#
# Usage (from pod-provider/, with COMPOSE set to the docker compose command):
#   scripts/fuseki-memory-probe.sh snapshot <label>    one MEM line plus the JVM's own view
#   scripts/fuseki-memory-probe.sh gc                  force a full GC (live heap), when jcmd is reachable
#   scripts/fuseki-memory-probe.sh java-major          major Java version of the Fuseki image
#
# The JVM's own view (heap used/committed, native memory by category) needs jcmd. It is tried inside
# the Fuseki container first, then from a JDK sidecar container that shares the Fuseki container's
# process namespace. When neither works, the GC log (heap after each collection) is the heap source.

set -euo pipefail

: "${COMPOSE:?COMPOSE must hold the docker compose command}"
SERVICE="${FUSEKI_SERVICE:-fuseki_test}"
GC_LOG="${FUSEKI_GC_LOG:-/fuseki/gc.log}"

# Inside the container: the java process (comm, not cmdline, so a shell that mentions java is skipped).
FIND_JAVA='for p in /proc/[0-9]*; do [ "$(cat $p/comm 2>/dev/null)" = java ] && { echo ${p#/proc/}; break; }; done'

in_fuseki() { ${COMPOSE} exec -T "${SERVICE}" sh -c "$1"; }

java_major() {
  local version
  version=$(${COMPOSE} run --rm --no-deps -T --entrypoint java "${SERVICE}" -version 2>&1 | grep -Eo 'version "[^"]+"' | head -1 | tr -d '"' | awk '{print $2}')
  case "${version}" in
    1.*) echo "${version}" | cut -d. -f2 ;;
    *) echo "${version%%.*}" ;;
  esac
}

# Runs a JDK tool (jcmd, jstat) against the Fuseki JVM; prints nothing and fails when it cannot attach.
# Inside the Fuseki container first; otherwise from a JDK sidecar that shares the container's process
# namespace and its /tmp volume (where the JVM's attach socket and perf data live), as the same user.
jdk_tool() {
  local tool="$1"; shift
  local pid cid major uid
  pid=$(in_fuseki "${FIND_JAVA}" 2>/dev/null || true)
  [ -n "${pid}" ] || return 1
  if in_fuseki "command -v ${tool} >/dev/null 2>&1" 2>/dev/null; then
    ${COMPOSE} exec -T "${SERVICE}" "${tool}" "$@" 2>/dev/null && return 0
  fi
  cid=$(${COMPOSE} ps -q "${SERVICE}")
  major="${FUSEKI_JAVA_MAJOR:-}"
  [ -n "${cid}" ] && [ -n "${major}" ] || return 1
  uid=$(in_fuseki "awk '/^Uid:/{print \$2}' /proc/${pid}/status")
  docker run --rm --pid="container:${cid}" --volumes-from "${cid}" --user "${uid}" \
    --entrypoint "${tool}" "eclipse-temurin:${major}-jdk" "$@" 2>/dev/null
}

java_pid() { in_fuseki "${FIND_JAVA}" 2>/dev/null; }

snapshot() {
  local label="$1"
  # One line, key=value, sizes in MiB. RssFile is the mmap'd TDB files resident in memory: page cache
  # the kernel can reclaim. RssAnon is memory only the JVM can give back (heap, metaspace, threads,
  # direct buffers, code). cgroup inactive_file is page cache the kernel would reclaim first.
  local line
  line=$(in_fuseki "
    pid=\$(${FIND_JAVA})
    kb() { awk -v k=\"\$1:\" '\$1==k{printf \"%d\", \$2/1024}' /proc/\$pid/status; }
    st() { awk -v k=\"\$1\" '\$1==k{printf \"%d\", \$2/1048576}' /sys/fs/cgroup/memory.stat 2>/dev/null; }
    cur=\$(cat /sys/fs/cgroup/memory.current 2>/dev/null || echo 0)
    peak=\$(cat /sys/fs/cgroup/memory.peak 2>/dev/null || echo 0)
    dbs=\$(ls -1 /fuseki/databases 2>/dev/null | wc -l)
    disk=\$(du -sm /fuseki/databases 2>/dev/null | awk '{print \$1}')
    echo \"rss=\$(kb VmRSS) rss_anon=\$(kb RssAnon) rss_file=\$(kb RssFile) rss_shmem=\$(kb RssShmem) swap=\$(kb VmSwap)\" \
      \"threads=\$(awk '/^Threads:/{print \$2}' /proc/\$pid/status) fds=\$(ls /proc/\$pid/fd | wc -l) nofile_limit=\$(awk '/Max open files/{print \$4}' /proc/\$pid/limits) maps=\$(wc -l < /proc/\$pid/maps)\" \
      \"cg_current=\$((cur/1048576)) cg_peak=\$((peak/1048576)) cg_anon=\$(st anon) cg_file=\$(st file) cg_active_file=\$(st active_file) cg_inactive_file=\$(st inactive_file) cg_file_mapped=\$(st file_mapped) cg_kernel=\$(st kernel) cg_slab=\$(st slab)\" \
      \"datasets=\${dbs} disk_mb=\${disk} jvm_flags=\$(tr '\\0' '\\n' < /proc/\$pid/cmdline | grep -E '^-Xmx|NativeMemoryTracking|MaxDirectMemorySize|GC\$' | tr '\\n' ',')\"
  " 2>/dev/null || echo 'unavailable=1')
  echo "MEM label=${label} t=$(date -u +%T) ${line}"
  # Heap after the most recent collection, from the GC log (works without jcmd).
  local last_gc
  last_gc=$(in_fuseki "grep -E '\\[(Full )?GC|GC\\(|Pause' '${GC_LOG}' 2>/dev/null | tail -1" 2>/dev/null || true)
  [ -n "${last_gc}" ] && echo "MEM-GC label=${label} ${last_gc}"
  # Light mode (frequent sampling during a run) skips the JVM's own view, which costs a jcmd attach.
  [ "${FUSEKI_PROBE_LIGHT:-}" = 1 ] && return 0
  local pid heap
  pid=$(java_pid || true)
  if [ -n "${pid}" ] && heap=$(jdk_tool jstat -gc "${pid}"); then
    # KiB columns: S0C S1C S0U S1U EC EU OC OU MC MU ... ; heap = survivors + eden + old.
    echo "${heap}" | awk -v l="${label}" 'NR==1{for(i=1;i<=NF;i++)c[$i]=i} NR==2{
      com=$c["S0C"]+$c["S1C"]+$c["EC"]+$c["OC"]; use=$c["S0U"]+$c["S1U"]+$c["EU"]+$c["OU"];
      printf "MEM-HEAP label=%s heap_used_mb=%d heap_committed_mb=%d old_used_mb=%d metaspace_used_mb=%d metaspace_committed_mb=%d\n", l, use/1024, com/1024, $c["OU"]/1024, $c["MU"]/1024, $c["MC"]/1024}'
  fi
  local nmt
  if [ -n "${pid}" ] && nmt=$(jdk_tool jcmd "${pid}" VM.native_memory summary scale=MB); then
    echo "${nmt}" | grep -E '^(Total|-)|committed=' | grep -E '^Total|^-' | sed "s/^/MEM-NMT label=${label} /"
  fi
}

case "${1:-}" in
  snapshot) snapshot "${2:?label required}" ;;
  gc) pid=$(java_pid || true); { [ -n "${pid}" ] && jdk_tool jcmd "${pid}" GC.run >/dev/null && echo "MEM forced full GC"; } || echo "MEM no jcmd: GC not forced" ;;
  java-major) java_major ;;
  *) echo "Usage: $0 snapshot <label> | gc | java-major" >&2; exit 2 ;;
esac
