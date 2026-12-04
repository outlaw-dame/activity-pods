#!/bin/sh
# Hardened start-up for the semapps/jena-fuseki-webacl image.
#
# The image's own /docker-entrypoint.sh copies a shiro.ini only on first run
# and then rewrites the admin line with sed. That leaves three problems:
#   - /$/status is anonymous and lists every dataset, i.e. every Pod username;
#   - without ADMIN_PASSWORD it generates one and prints it to the logs;
#   - sed breaks on passwords containing "/", "&" or "\".
# This wrapper fails fast without a strong password, rewrites shiro.ini on
# every start (so existing volumes are fixed too), then hands over to the
# image's entrypoint with ADMIN_PASSWORD removed so it changes nothing.
set -eu

FUSEKI_HOME="${FUSEKI_HOME:-/jena-fuseki}"
FUSEKI_BASE="${FUSEKI_BASE:-/fuseki}"
PASSWORD="${ADMIN_PASSWORD:-}"

fail() {
  echo "fuseki hardened entrypoint: $*" >&2
  exit 64
}

[ -n "$PASSWORD" ] || fail "ADMIN_PASSWORD is required (generate one with: openssl rand -base64 32)"
[ "${#PASSWORD}" -ge 16 ] || fail "ADMIN_PASSWORD must be at least 16 characters"
# shiro.ini reads "user = password, role, role": commas, spaces, quotes and
# comment characters would silently change the credential. Base64/hex only.
case "$PASSWORD" in
  *[!A-Za-z0-9._~+/=-]*) fail "ADMIN_PASSWORD may only contain A-Z a-z 0-9 . _ ~ + / = -" ;;
esac

# First run: do the image's initialisation here, so that its entrypoint never
# deletes our shiro.ini (it removes shiro.ini when $FUSEKI_BASE/extra is missing).
if [ ! -d "$FUSEKI_BASE/extra" ]; then
  mkdir -p "$FUSEKI_BASE/configuration"
  cp -r "$FUSEKI_HOME/extra" "$FUSEKI_BASE/"
fi

umask 077
tmp="$FUSEKI_BASE/.shiro.ini.$$"
cat > "$tmp" <<EOF
# Written by hardened-entrypoint.sh on every start. Do not edit in the volume.
[main]
ssl.enabled = false
plainMatcher=org.apache.shiro.authc.credential.SimpleCredentialsMatcher
iniRealm.credentialsMatcher = \$plainMatcher

[users]
admin=$PASSWORD

[roles]

[urls]
# Health check only. /\$/status, /\$/server and /\$/datasets list every dataset.
/\$/ping = anon
/\$/** = authcBasic,user[admin]
# Static UI shell only; its data calls go through the rules above and below.
/ = anon
/** = authcBasic,user[admin]
EOF
mv "$tmp" "$FUSEKI_BASE/shiro.ini"

unset ADMIN_PASSWORD PASSWORD
exec "${FUSEKI_IMAGE_ENTRYPOINT:-/docker-entrypoint.sh}" "$@"
