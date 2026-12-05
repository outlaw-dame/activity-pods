#!/bin/sh
# Nonactivated hosted rehearsal ONLY: dedicated volume and fixed roles.
# Never run against the existing production Fuseki volume. The ordinary
# SemApps principal named admin is NOT a Fuseki administrator here.
set -eu
fail() { printf '%s\n' 'Hosted Fuseki bootstrap refused' >&2; exit 64; }
[ "$#" -eq 0 ] || fail
[ "${PAPER_FUSEKI_MODE:-}" = hosted-rehearsal ] || fail
[ -z "${ADMIN_PASSWORD:-}" ] || fail
[ "${FUSEKI_BASE:-/fuseki}" = /fuseki ] || fail
[ "${FUSEKI_HOME:-/jena-fuseki}" = /jena-fuseki ] || fail
[ -z "${FUSEKI_IMAGE_ENTRYPOINT:-}${FUSEKI_INNER_ENTRYPOINT:-}" ] || fail
[ -z "${JAVA_TOOL_OPTIONS:-}${JDK_JAVA_OPTIONS:-}${_JAVA_OPTIONS:-}" ] || fail
# Exact fixed volume namespace and independent 256-bit credentials.
valid_hex() {
  [ "${#1}" -eq 64 ] || return 1
  case "$1" in *[!0-9a-f]*) return 1;; esac
}
provisioner="${PAPER_FUSEKI_PROVISIONER_PASSWORD:-}"
data="${PAPER_FUSEKI_DATA_PASSWORD:-}"
generation="${PAPER_FUSEKI_GENERATION_ID:-}"
valid_hex "$provisioner" && valid_hex "$data" && [ "$provisioner" != "$data" ] || fail
printf '%s\n' "$generation" | grep -Eq '^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$' || fail
[ "${#generation}" -eq 36 ] || fail
# The generation label is an operator-selected mount guard, NOT
# independently observed generation identity or creation provenance.
[ -d /fuseki ] && [ ! -L /fuseki ] || fail
awk '$5=="/fuseki" {n++} END {exit n!=1}' /proc/self/mountinfo || fail
awk '$5=="/dev/shm" {n++; for(i=1;i<=NF;i++) if($i=="-" && $(i+1)=="tmpfs") t++} END {exit !(n==1 && t==1)}' /proc/self/mountinfo || fail
[ ! -L /dev/shm ] || fail
umask 077
marker=/fuseki/.paper-hosted-rehearsal-generation
private=/dev/shm/paper-fuseki
shiro=/fuseki/shiro.ini
# Never adopt an existing ordinary Fuseki volume, nor overwrite a preexisting
# configuration. Interrupted first initialization requires operator review.
if [ ! -e "$marker" ] && [ ! -L "$marker" ]; then
  [ -z "$(find /fuseki -mindepth 1 -maxdepth 1 -print -quit)" ] || fail
  (set -C; printf '%s\n' "$generation" > "$marker") || fail
else
  [ -f "$marker" ] && [ ! -L "$marker" ] || fail
  [ "$(wc -c < "$marker")" -eq 37 ] || fail
  [ "$(cat "$marker")" = "$generation" ] || fail
fi
mkdir -m 700 "$private" || fail
if [ ! -e /fuseki/extra ] && [ ! -L /fuseki/extra ]; then
  ln -s /jena-fuseki/extra /fuseki/extra || fail
fi
[ -L /fuseki/extra ] && [ "$(readlink /fuseki/extra)" = /jena-fuseki/extra ] || fail
if [ ! -e "$shiro" ] && [ ! -L "$shiro" ]; then
  ln -s "$private/shiro.ini" "$shiro" || fail
fi
[ -L "$shiro" ] && [ "$(readlink "$shiro")" = "$private/shiro.ini" ] || fail
# No secret is persisted in the data volume. No arbitrary rule interpolation.
(set -C; cat > "$private/shiro.ini" <<EOF
[main]
ssl.enabled = false
plainMatcher=org.apache.shiro.authc.credential.SimpleCredentialsMatcher
iniRealm.credentialsMatcher = \$plainMatcher
[users]
hosted-provisioner = $provisioner, admins
admin = $data, claim-pod-data
[urls]
/\$/ping = anon
/\$/** = authcBasic,roles[admins]
/claimtest-*/query = authcBasic,roles[claim-pod-data]
/claimtest-*/update = authcBasic,roles[claim-pod-data]
/** = authcBasic,roles[admins]
EOF
) || fail
chmod 600 "$private/shiro.ini" || fail
unset PAPER_FUSEKI_PROVISIONER_PASSWORD PAPER_FUSEKI_DATA_PASSWORD provisioner data
# Explicit private rehearsal launcher; no inherited admin installer and no
# automatic startup compaction before generation/restore qualification.
# TLS is intentionally NOT simulated by this local HTTP configuration.
export FUSEKI_BASE=/fuseki FUSEKI_HOME=/jena-fuseki
exec /jena-fuseki/fuseki-server --jetty-config=/opt/paper/jetty-small-output-buffer.xml
