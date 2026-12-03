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
# Environment (all optional):
#   FUSEKI_BASE                 Fuseki run area                              (default /fuseki)
#   FUSEKI_COMPACT_MIN_MB       compact a database whose newest generation is at least this size (default 8)
#   FUSEKI_COMPACT_MAX_DATABASES at most this many databases per start, largest first (default 0 = no limit)
#   FUSEKI_COMPACT_BATCH        databases per compaction JVM                  (default 100)
#   FUSEKI_COMPACT_JVM_ARGS     JVM options for the compaction JVM            (default -Xmx512m)
#   FUSEKI_HOME                 Fuseki install with fuseki-server.jar         (default /jena-fuseki)
#
# Safety:
#   * An old generation is deleted only after a DONE ledger line with equal counts.
#   * A START without DONE (crash or kill mid-copy) removes the partial new generation, keeping the old one,
#     so Fuseki (which opens the highest Data-NNNN) never starts on a partial copy.
#   * Any failure leaves the data as it was; the caller starts Fuseki regardless.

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
JVM_ARGS_COMPACT="${FUSEKI_COMPACT_JVM_ARGS:--Xmx512m}"
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"

log() { echo "[fuseki-compact] $*"; }

[[ "${MIN_MB}" =~ ^[0-9]+$ ]] || { log "FUSEKI_COMPACT_MIN_MB must be a whole number"; exit 1; }
[[ "${MAX_DBS}" =~ ^[0-9]+$ ]] || { log "FUSEKI_COMPACT_MAX_DATABASES must be a whole number"; exit 1; }
[[ "${BATCH}" =~ ^[1-9][0-9]*$ ]] || { log "FUSEKI_COMPACT_BATCH must be a positive whole number"; exit 1; }
[ -d "${DB_ROOT}" ] || { log "no ${DB_ROOT}; nothing to do"; exit 0; }
mkdir -p "${WORK}"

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

# Applies a ledger: deletes verified old generations, removes partial new generations. Idempotent.
apply_ledger() {
  local file="$1" kind db old new before after
  [ -s "${file}" ] || return 0
  declare -A started=()
  while read -r kind db old new before after _; do
    case "${kind}" in
      START) started["${db}"]="${old}" ;;
      DONE)
        unset 'started[$db]'
        if [ -n "${new}" ] && [ "${new}" != "${old}" ] && [ "${before}" = "${after}" ] && [ -d "${db}/${new}" ]; then
          # Every generation older than the verified new one is superseded.
          for g in $(generations "${db}"); do
            [ "${g}" = "${new}" ] && break
            rm -rf -- "${db:?}/${g}"
          done
        else
          log "NOT deleting old data for ${db}: counts ${before} -> ${after}, generations ${old} -> ${new}"
        fi ;;
      FAIL) unset 'started[$db]'; log "compaction failed for ${db}: ${new} ${before:-}" ;;
    esac
  done < "${file}"
  # Interrupted copies: any generation newer than the one recorded at START is partial.
  for db in "${!started[@]}"; do
    old="${started[$db]}"
    for g in $(generations "${db}"); do
      if [ "$((10#${g#Data-}))" -gt "$((10#${old#Data-}))" ]; then
        log "removing partial generation ${db}/${g} (interrupted compaction)"
        rm -rf -- "${db:?}/${g}"
      fi
    done
  done
}

# 1. Finish or roll back a previous run that was interrupted.
if [ -s "${LEDGER}" ]; then
  log "applying ledger left by an earlier run"
  apply_ledger "${LEDGER}"
  mv -f "${LEDGER}" "${LEDGER}.$(date +%s).done"
fi
# Keep only the last 5 applied ledgers.
ls -1t "${WORK}"/ledger.*.done 2>/dev/null | tail -n +6 | xargs -r rm -f

# 2. Candidates: databases whose newest generation is at least MIN_MB, largest first.
LIST="${WORK}/candidates"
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
if [ "${n}" -eq 0 ]; then log "no database at or above ${MIN_MB} MB; nothing to compact"; rm -f "${LIST}".*; exit 0; fi
cut -d' ' -f2- "${LIST}.chosen" > "${LIST}"
before_kb=$(awk '{s+=$1} END {print s}' "${LIST}.chosen")
log "compacting ${n} database(s), ${before_kb} KB in their newest generations"

# 3. Compact in batches, one JVM each (Nashorn ships with the image's Java 8). Ledger lines are written
#    before and after each database; after each batch, verified old generations are deleted.
JJS="${JAVA_HOME:-/usr/lib/jvm/default-jvm/jre}/bin/jjs"
[ -x "${JJS}" ] || JJS=$(command -v jjs || true)
[ -n "${JJS}" ] || { log "no jjs (Nashorn) in this image; skipping compaction"; exit 1; }
started_at=$(date +%s)
split -l "${BATCH}" "${LIST}" "${LIST}.batch."
for batch in "${LIST}".batch.*; do
  # shellcheck disable=SC2086
  "${JJS}" -J-Djava.awt.headless=true $(for a in ${JVM_ARGS_COMPACT}; do printf -- '-J%s ' "$a"; done) \
    -cp "${FUSEKI_HOME}/fuseki-server.jar" "${SCRIPT_DIR}/compact-databases.js" -- "${batch}" "${LEDGER}"
  rc=$?
  [ "${rc}" -eq 0 ] || log "a compaction JVM exited with ${rc}; verified databases are still cleaned up, the rest are left as they were"
  apply_ledger "${LEDGER}"
done

# 4. Totals (apply_ledger already ran after each batch; it is idempotent).
done_n=$(grep -c '^DONE' "${LEDGER}" 2>/dev/null || true)
fail_n=$(grep -c '^FAIL' "${LEDGER}" 2>/dev/null || true)
mv -f "${LEDGER}" "${LEDGER}.$(date +%s).done"
after_kb=0
while read -r db; do g=$(newest "${db}"); [ -n "${g}" ] && after_kb=$((after_kb + $(du -sk "${db}" | cut -f1))); done < "${LIST}"
log "done in $(( $(date +%s) - started_at ))s: ${done_n} compacted, ${fail_n} failed; ${before_kb} KB -> ${after_kb} KB"
rm -f "${LIST}" "${LIST}".*
exit 0
