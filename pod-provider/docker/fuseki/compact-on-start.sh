#!/bin/bash
# compact-on-start.sh
#
# Reclaims the disk that TDB2 Pod datasets gain from copy-on-write updates, before Fuseki starts.
#
# Why: TDB2 never reuses a block. Every write transaction copies the changed index blocks, so a Pod that
# holds ~2,000 quads but received 200 small writes takes ~36 MB instead of ~0.7 MB (measured on the
# semapps/jena-fuseki-webacl image, Fuseki 3.17). Compaction copies the live data into a new Data-NNNN
# generation. Fuseki 3.17 cannot free the old generation while it runs (its files stay open after an online
# /$/compact until the JVM exits), so this script compacts while Fuseki is stopped and deletes an old
# generation only after the copy is verified (same quad counts before and after).
#
# Usage: compact-on-start.sh                 recover any interrupted run, then compact
#        compact-on-start.sh --recover-only  recover any interrupted run only (used when compaction is off)
#
# Exit codes: 0 done or nothing to do; 1 compaction skipped (data left as it was, safe to start Fuseki);
#             3 an interrupted or unverified copy could not be rolled back (do NOT start Fuseki on it).
#
# Environment (all optional):
#   FUSEKI_BASE                 Fuseki run area                              (default /fuseki)
#   FUSEKI_COMPACT_MIN_MB       compact a database whose newest generation is at least this size (default 8)
#   FUSEKI_COMPACT_MAX_DATABASES at most this many databases per start, largest first (default 0 = no limit)
#   FUSEKI_COMPACT_RESERVE_MB   minimum free space beyond estimated copy (default 256 MiB)
#   FUSEKI_COMPACT_BATCH        databases per compaction JVM                  (default 100)
#   FUSEKI_COMPACT_JVM_ARGS     JVM options for the compaction JVM            (default -Xmx512m)
#   FUSEKI_HOME                 Fuseki install with fuseki-server.jar         (default /jena-fuseki)
#
# Safety:
#   * An old generation is deleted only after a DONE ledger line with equal, non-empty quad counts and an
#     existing new generation.
#   * Anything else for a database that was started (START alone after a crash or kill, FAIL, or a DONE whose
#     counts differ or are missing) removes every generation newer than the one recorded at START, keeping the
#     original, so Fuseki (which opens the highest Data-NNNN) never starts on a partial or unverified copy.
#   * Recovery runs on every start, also with compaction switched off, and a ledger is kept until it has been
#     applied in full, so a failed recovery is retried on the next start.
#   * A compaction problem leaves the data as it was and the caller starts Fuseki; only a failed rollback
#     (exit 3) stops the start, because Fuseki would otherwise open a partial copy.

set -uo pipefail

FUSEKI_BASE="${FUSEKI_BASE:-/fuseki}"
FUSEKI_HOME="${FUSEKI_HOME:-/jena-fuseki}"
DB_ROOT="${FUSEKI_BASE}/databases"
WORK="${FUSEKI_BASE}/compaction"
LEDGER="${WORK}/ledger"
MIN_MB="${FUSEKI_COMPACT_MIN_MB:-8}"
MAX_DBS="${FUSEKI_COMPACT_MAX_DATABASES:-0}"
# Fuseki 3.17 keeps a compacted database's old files open until its JVM exits (about 43 per database),
# so one JVM per batch keeps open files bounded instead of growing with the number of databases.
BATCH="${FUSEKI_COMPACT_BATCH:-100}"
RESERVE_MB="${FUSEKI_COMPACT_RESERVE_MB:-256}"
JVM_ARGS_COMPACT="${FUSEKI_COMPACT_JVM_ARGS:--Xmx512m}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
MODE=compact
case "${1:-}" in
  "") ;;
  --recover-only) MODE=recover ;;
  *) echo "[fuseki-compact] unknown argument: $1" >&2; exit 1 ;;
esac

log() { echo "[fuseki-compact] $*"; }

[ -d "${DB_ROOT}" ] || { log "no ${DB_ROOT}; nothing to do"; exit 0; }

# Generations of one database, oldest first (Data-0001, Data-0002, ...).
generations() {
  local d
  for d in "$1"/Data-*; do
    [ -d "${d}" ] || continue
    d="${d##*/}"
    [[ "${d}" =~ ^Data-[0-9]+$ ]] && echo "${d}"
  done | sort -t- -k2,2n
}
newest() { generations "$1" | tail -1; }

# Applies a ledger. Idempotent; returns non-zero if a database could not be put back to a safe state.
#   START db old                           compaction of db began while generation `old` was live
#   DONE  db old new before after          copy finished; `before`/`after` are quad counts (all:default)
#   FAIL  db old message...                compaction threw
# A database stays pending rollback from its START until a DONE proves the new copy: new generation exists,
# differs from old, and both counts are present and equal. FAIL, a DONE that does not prove the copy, or no
# line after START all roll back to `old`.
apply_ledger() {
  local file="$1" kind db old new before after g rc=0
  [ -s "${file}" ] || return 0
  declare -A pending=()
  while read -r kind db old new before after _; do
    [ -n "${db:-}" ] || continue
    case "${kind}" in
      START) pending["${db}"]="${old}" ;;
      DONE)
        if [ -n "${new}" ] && [ "${new}" != "${old}" ] && [ -n "${before}" ] && [ "${before}" = "${after}" ] && [ -d "${db}/${new}" ]; then
          unset 'pending[$db]'
          # Every generation older than the verified new one is superseded.
          for g in $(generations "${db}"); do
            [ "${g}" = "${new}" ] && break
            rm -rf -- "${db:?}/${g}" || { log "could not delete old generation ${db}/${g}"; rc=1; }
          done
        else
          pending["${db}"]="${old}"
          log "copy of ${db} not verified (counts '${before}' -> '${after}', generations ${old} -> ${new}); keeping ${old}"
        fi ;;
      FAIL)
        pending["${db}"]="${old}"
        log "compaction failed for ${db}; keeping ${old}: ${new} ${before} ${after}" ;;
    esac
  done < "${file}"
  # Roll back every database without a verified copy: any generation newer than the recorded one is partial
  # or unverified. Never roll back if the recorded generation is missing, which would leave no data at all.
  for db in "${!pending[@]}"; do
    old="${pending[$db]}"
    if ! [[ "${old}" =~ ^Data-[0-9]+$ ]] || [ ! -d "${db}/${old}" ]; then
      log "cannot roll back ${db}: recorded generation '${old}' is not there; leaving it for an operator"
      rc=3
      continue
    fi
    for g in $(generations "${db}"); do
      if [ "$((10#${g#Data-}))" -gt "$((10#${old#Data-}))" ]; then
        log "removing unverified generation ${db}/${g} (interrupted or failed compaction)"
        rm -rf -- "${db:?}/${g}" || { log "could not remove ${db}/${g}"; rc=3; }
      fi
    done
    [ "$(newest "${db}")" = "${old}" ] || { log "${db} still has a generation newer than ${old}"; rc=3; }
  done
  return "${rc}"
}

# 1. Finish or roll back a previous run that was interrupted. Runs in both modes. The ledger is kept until it
#    applied cleanly, so a failed recovery is retried on the next start.
if [ -s "${LEDGER}" ]; then
  log "applying ledger left by an earlier run"
  apply_ledger "${LEDGER}"
  rc=$?
  if [ "${rc}" -eq 3 ]; then
    log "an interrupted compaction could not be rolled back; not starting Fuseki on it (ledger kept: ${LEDGER})"
    exit 3
  fi
  [ "${rc}" -eq 0 ] && mv -f "${LEDGER}" "${LEDGER}.$(date +%s).done"
fi
# Keep only the last 5 applied ledgers.
ls -1t "${WORK}"/ledger.*.done 2>/dev/null | tail -n +6 | xargs -r rm -f
[ "${MODE}" = recover ] && exit 0

[[ "${MIN_MB}" =~ ^[0-9]+$ ]] || { log "FUSEKI_COMPACT_MIN_MB must be a whole number"; exit 1; }
[[ "${MAX_DBS}" =~ ^[0-9]+$ ]] || { log "FUSEKI_COMPACT_MAX_DATABASES must be a whole number"; exit 1; }
[[ "${BATCH}" =~ ^[1-9][0-9]*$ ]] || { log "FUSEKI_COMPACT_BATCH must be a positive whole number"; exit 1; }
[[ "${RESERVE_MB}" =~ ^[1-9][0-9]{0,5}$ ]] && [ "${RESERVE_MB}" -ge 128 ] || { log "FUSEKI_COMPACT_RESERVE_MB must be 128-999999"; exit 1; }
# A copy can consume additional blocks before any old generation can be
# reclaimed. Reserve space for the ledger and database runtime as well.
available_kb() {
  local output available
  output=$(LC_ALL=C df -Pk "${DB_ROOT}") || return 1
  available=$(printf '%s\n' "${output}" | awk 'NR==2 {print $4}')
  [[ "${available}" =~ ^[0-9]{1,15}$ ]] || return 1
  printf '%s\n' "${available}"
}
free_kb=$(available_kb) || { log "cannot determine free space; skipping compaction"; exit 1; }
[ "${free_kb}" -gt $((RESERVE_MB * 1024)) ] || { log "insufficient free space reserve; skipping compaction"; exit 1; }
mkdir -p "${WORK}" || { log "cannot create maintenance work directory; skipping compaction"; exit 1; }

# 2. Candidates: databases whose newest generation is at least MIN_MB, largest first.
# Each run works in a fresh directory, so lists or batches left by an interrupted run are never executed.
# Only this script writes here, and Fuseki is stopped, so leftovers are safe to remove.
rm -rf -- "${WORK}"/run.* "${WORK}"/candidates "${WORK}"/candidates.*
RUN=$(mktemp -d "${WORK}/run.XXXXXX") || { log "cannot create a work directory in ${WORK}; skipping compaction"; exit 1; }
LIST="${RUN}/candidates"
: > "${LIST}.sized"
for db in "${DB_ROOT}"/*/; do
  db="${db%/}"
  g=$(newest "${db}")
  [ -n "${g}" ] || continue
  kb=$(du -sk "${db}/${g}" | cut -f1)
  [ "${kb}" -ge $((MIN_MB * 1024)) ] && echo "${kb} ${db}" >> "${LIST}.sized"
done
sort -rn "${LIST}.sized" | { if [ "${MAX_DBS}" -gt 0 ]; then head -n "${MAX_DBS}"; else cat; fi; } > "${LIST}.chosen"
n=$(wc -l < "${LIST}.chosen")
if [ "${n}" -eq 0 ]; then log "no database at or above ${MIN_MB} MB; nothing to compact"; rm -rf -- "${RUN}"; exit 0; fi
cut -d' ' -f2- "${LIST}.chosen" > "${LIST}"
before_kb=$(awk '{s+=$1} END {print s}' "${LIST}.chosen")
log "compacting ${n} database(s), ${before_kb} KB in their newest generations"

# 3. Compact in batches, one JVM each (Nashorn ships with the image's Java 8). Ledger lines are written
#    before and after each database; after each batch, verified old generations are deleted.
JJS="${JAVA_HOME:-/usr/lib/jvm/default-jvm/jre}/bin/jjs"
[ -x "${JJS}" ] || JJS=$(command -v jjs || true)
[ -n "${JJS}" ] || { log "no jjs (Nashorn) in this image; skipping compaction"; rm -rf -- "${RUN}"; exit 1; }
started_at=$(date +%s)
split -l "${BATCH}" "${LIST}" "${LIST}.batch."
for batch in "${LIST}".batch.*; do
  # Re-evaluate between batches. Budget twice the allocated size of the
  # current generations plus a fixed reserve. This is conservative planning,
  # not a guarantee of the actual JVM/filesystem allocation.
  batch_kb=0
  while IFS= read -r db; do
    g=$(newest "${db}")
    [ -n "${g}" ] || { log "missing generation; stopping compaction"; exit 1; }
    measured=$(du -sk "${db}/${g}") || { log "cannot measure generation; stopping compaction"; exit 1; }
    kb=$(printf '%s\n' "${measured}" | cut -f1)
    [[ "${kb}" =~ ^[0-9]{1,15}$ ]] || { log "invalid generation size; stopping compaction"; exit 1; }
    batch_kb=$((batch_kb + kb))
  done < "${batch}"
  free_kb=$(available_kb) || { log "cannot determine free space; stopping compaction"; exit 1; }
  if [ "${free_kb}" -lt $((RESERVE_MB * 1024 + 2 * batch_kb)) ]; then
    log "insufficient copy headroom for next batch; stopping compaction"
    break
  fi
  # shellcheck disable=SC2086
  "${JJS}" -J-Djava.awt.headless=true $(for a in ${JVM_ARGS_COMPACT}; do printf -- '-J%s ' "$a"; done) \
    -cp "${FUSEKI_HOME}/fuseki-server.jar" "${SCRIPT_DIR}/compact-databases.js" -- "${batch}" "${LEDGER}"
  rc=$?
  [ "${rc}" -eq 0 ] || log "a compaction JVM exited with ${rc}; verified databases are still cleaned up, the rest are left as they were"
  apply_ledger "${LEDGER}"
  if [ $? -eq 3 ]; then
    log "a failed compaction could not be rolled back; not starting Fuseki on it (ledger kept: ${LEDGER})"
    exit 3
  fi
done

# 4. Totals (apply_ledger already ran after each batch; it is idempotent).
done_n=$(grep -c '^DONE' "${LEDGER}" 2>/dev/null || true)
fail_n=$(grep -c '^FAIL' "${LEDGER}" 2>/dev/null || true)
[ ! -s "${LEDGER}" ] || mv -f "${LEDGER}" "${LEDGER}.$(date +%s).done"
after_kb=0
while read -r db; do g=$(newest "${db}"); [ -n "${g}" ] && after_kb=$((after_kb + $(du -sk "${db}" | cut -f1))); done < "${LIST}"
log "done in $(( $(date +%s) - started_at ))s: ${done_n} compacted, ${fail_n} failed; ${before_kb} KB -> ${after_kb} KB"
rm -rf -- "${RUN}"
exit 0
