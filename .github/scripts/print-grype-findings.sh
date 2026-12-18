#!/usr/bin/env bash
# Prints the high and critical findings of grype JSON reports to the job log and the step summary,
# so a failed scan can be read without downloading the report artifact.
set -euo pipefail
for report in "$@"; do
  if [[ ! -s "$report" ]]; then
    echo "No report at $report"
    continue
  fi
  rows=$(jq -r '
    [.matches[]?
      | select(.vulnerability.severity == "High" or .vulnerability.severity == "Critical")
      | [ .vulnerability.severity,
          .vulnerability.id,
          .artifact.type,
          .artifact.name,
          .artifact.version,
          (if .vulnerability.fix.state == "fixed" then (.vulnerability.fix.versions | join(" or ")) else "no fix" end),
          (.artifact.locations[0].path // "")
        ]
      | map(tostring | gsub("[|\n\r]"; " "))
      | "| " + join(" | ") + " |"]
    | unique | .[]' "$report")
  count=$(printf '%s' "$rows" | grep -c '^|' || true)
  {
    echo "### $(basename "$report"): $count high or critical"
    if [[ "$count" -gt 0 ]]; then
      echo
      echo "| Severity | Id | Type | Package | Installed | Fixed in | Path |"
      echo "| --- | --- | --- | --- | --- | --- | --- |"
      printf '%s\n' "$rows"
    fi
    echo
  } | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
done
