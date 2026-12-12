#!/usr/bin/env bash
# NONACTIVATED vulnerability assessment. No registry credentials reach Trivy.
set -euo pipefail
[[ $# == 3 ]]
image=$1
expected=$2
out=$3
[[ "$expected" =~ ^sha256:[a-f0-9]{64}$ || ( "$expected" == local && "$image" == paper-helper:ci ) ]]
local_id="$(docker image inspect "$image" --format '{{.Id}}')"
[[ "$(docker image inspect "$image" --format '{{.Os}}/{{.Architecture}}')" == linux/amd64 ]]
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$out" "$work/home"
out=$(realpath "$out")
readonly sha='c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6'
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --connect-timeout 15 --max-time 180 --retry 2 \
  https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz \
  -o "$work/trivy.tar.gz"
printf '%s  %s\n' "$sha" "$work/trivy.tar.gz" | sha256sum --check --status
tar -xzf "$work/trivy.tar.gz" -C "$work" trivy
docker save --platform linux/amd64 -o "$work/image.tar" "$image"
[[ "$(docker image inspect "$image" --format '{{.Id}}')" == "$local_id" ]]
config="$(python3 -I -S pod-provider/backend/scripts/paper-hosted-helper-manifest.py archive-config "$work/image.tar")"
[[ "$expected" == local || "$expected" == "$config" ]]
expected="$config"
printf 'Scanned config digest: %s\n' "$expected"
source_root="$(pwd)"
cd "$work"
# Blank config/ignore file, clean environment, no Docker socket or registry token passed.
env -i PATH=/usr/bin:/bin HOME="$work/home" "$work/trivy" --version > "$out/scanner-version.txt"
env -i PATH=/usr/bin:/bin HOME="$work/home" "$work/trivy" image \
  --input "$work/image.tar" --cache-dir "$work/cache" --scanners vuln \
  --pkg-types os,library --list-all-pkgs --ignorefile /dev/null \
  --disable-telemetry --skip-version-check --offline-scan --no-progress \
  --exit-on-eol 1 --timeout 6m --format json --output "$out/vulnerabilities.json" --exit-code 0 2>&1 | tee "$out/scanner.log"
# An empty, partial, wrong-image or unsupported-OS report is not a clean scan.
jq -e --arg id "$expected" '
  if .Metadata.ImageID != $id then error("scanner config digest mismatch") elif .Metadata.OS.Family != "alpine" then error("unexpected OS") else
  (.Metadata.OS.EOSL != true) and
  ([.Results[] | select(.Class=="os-pkgs") | (.Packages // [])[]] | length > 0) and
  ([.Results[] | select(.Class=="lang-pkgs") | (.Packages // [])[]] | length > 0) and
  ([.Results[] | (.Vulnerabilities // [])[] | .Severity |
    select(. != "UNKNOWN" and . != "LOW" and . != "MEDIUM" and . != "HIGH" and . != "CRITICAL")] | length == 0) end
' "$out/vulnerabilities.json" >/dev/null
cp "$work/cache/db/metadata.json" "$out/vulnerability-db.json"
jq -e '.UpdatedAt | type == "string"' "$out/vulnerability-db.json" >/dev/null
# Require recent database, not a stale cached or fabricated empty assessment.
python3 -I -S - "$out/vulnerability-db.json" <<'PY'
import datetime, json, sys
updated = datetime.datetime.fromisoformat(json.load(open(sys.argv[1]))["UpdatedAt"].replace("Z", "+00:00"))
now = datetime.datetime.now(datetime.timezone.utc)
assert datetime.timedelta(minutes=-10) <= now-updated <= datetime.timedelta(hours=48)
PY
jq --arg image "$image" --arg id "$expected" '
  [.Results[] | (.Vulnerabilities // [])[]] as $v |
  {schema:"paper.hosted-helper-vulnerability-assessment.v1",image:$image,configDigest:$id,
   critical:([$v[] | select(.Severity=="CRITICAL")] | length),
   high:([$v[] | select(.Severity=="HIGH")] | length),
   medium:([$v[] | select(.Severity=="MEDIUM")] | length),
   low:([$v[] | select(.Severity=="LOW")] | length),
   unknown:([$v[] | select(.Severity=="UNKNOWN")] | length),
   highCriticalGatePassed:([$v[] | select(.Severity=="HIGH" or .Severity=="CRITICAL")] | length == 0),
   deploymentAuthorized:false,independentCustodyVerified:false,releaseAccepted:false}
' "$out/vulnerabilities.json" > "$out/assessment.json"
cat "$out/assessment.json"
# Match vendor branch to the actual scanned OS, not a user-supplied URL.
branch="$(jq -er '.Metadata.OS.Name | capture("^(?<branch>3\\.[0-9]{1,2})\\.[0-9]{1,3}$").branch' "$out/vulnerabilities.json")"
[[ "$branch" =~ ^3\.[0-9]{1,2}$ ]]
for repo in main community; do
  curl --fail --silent --show-error --proto '=https' --connect-timeout 10 --max-time 60 --retry 2 --max-filesize 16777216 \
    "https://secdb.alpinelinux.org/v$branch/$repo.json" -o "$out/alpine-$repo.json"
done
cd "$source_root"
[[ "$(docker image inspect "$image" --format '{{.Id}}')" == "$local_id" ]]
python3 -I -S pod-provider/backend/scripts/paper-hosted-helper-alpine-coverage.py "$out/vulnerabilities.json" "$out/alpine-main.json" "$out/alpine-community.json" "$out/scanner.log" "$image" "$out/alpine-coverage.json"
[[ "$(docker image inspect "$image" --format '{{.Id}}')" == "$local_id" ]]
curl --fail --silent --show-error --proto '=https' --connect-timeout 10 --max-time 60 --retry 2 --max-filesize 4194304 \
  https://nodejs.org/dist/index.json -o "$out/node-release-index.json"
python3 -I -S pod-provider/backend/scripts/paper-hosted-helper-node-coverage.py "$image" "$expected" "$out/node-release-index.json" pod-provider/backend/scripts/paper-hosted-helper-node-review.json "$out/node-coverage.json"
[[ "$(docker image inspect "$image" --format '{{.Id}}')" == "$local_id" ]]
# Overall eligibility is intentionally stricter than a green scanner job.
jq --slurpfile coverage "$out/alpine-coverage.json" --slurpfile node "$out/node-coverage.json" '. + {nodeRuntimeSecurityGatePassed:$node[0].nodeRuntimeSecurityGatePassed,vendorKnownFixGatePassed:$coverage[0].vendorKnownFixGatePassed,scannerLifecycleKnown:$coverage[0].scannerLifecycleKnown,completeVulnerabilityCoverage:false,securityEvidenceGatePassed:(.highCriticalGatePassed and (.unknown == 0) and $coverage[0].vendorKnownFixGatePassed and $coverage[0].scannerLifecycleKnown and $node[0].nodeRuntimeSecurityGatePassed)}' "$out/assessment.json" > "$out/assessment-combined.json"
cat "$out/assessment-combined.json"
