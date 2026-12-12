#!/bin/sh
# Nonactivated hosted rehearsal ONLY: dedicated volume and fixed roles.
# Never run against the existing production Fuseki volume. The ordinary
# SemApps principal named admin is NOT a Fuseki administrator here.
set -eu
fail() { printf '%s\n' 'Hosted Fuseki bootstrap refused' >&2; exit 64; }
[ "$#" -eq 0 ] || fail
protected=0
case "${PAPER_FUSEKI_MODE:-}" in
  hosted-rehearsal) ;;
  hosted-protected-rdf-rehearsal) protected=1 ;;
  *) fail ;;
esac
[ -z "${ADMIN_PASSWORD:-}" ] || fail
[ "${FUSEKI_BASE:-/fuseki}" = /fuseki ] || fail
[ "${FUSEKI_HOME:-/jena-fuseki}" = /jena-fuseki ] || fail
[ -z "${FUSEKI_IMAGE_ENTRYPOINT:-}${FUSEKI_INNER_ENTRYPOINT:-}" ] || fail
[ -z "${JAVA_TOOL_OPTIONS:-}${JDK_JAVA_OPTIONS:-}${_JAVA_OPTIONS:-}${JAVA:-}${JVM_ARGS:-}${CLASSPATH:-}${LD_PRELOAD:-}${LD_LIBRARY_PATH:-}" ] || fail
# Fixed container-aware heap budget; no caller-supplied JVM options.
export JVM_ARGS="-XX:+UseContainerSupport -XX:InitialRAMPercentage=25.0 -XX:MaxRAMPercentage=65.0 -XX:+ExitOnOutOfMemoryError"
# Exact fixed volume namespace and independent 256-bit credentials.
valid_hex() {
  [ "${#1}" -eq 64 ] || return 1
  case "$1" in *[!0-9a-f]*) return 1;; esac
}
provisioner="${PAPER_FUSEKI_PROVISIONER_PASSWORD:-}"
data="${PAPER_FUSEKI_DATA_PASSWORD:-}"
generation="${PAPER_FUSEKI_GENERATION_ID:-}"
tls_password="${PAPER_FUSEKI_TLS_PASSWORD:-}"
tls_bundle="${PAPER_FUSEKI_TLS_PKCS12_B64:-}"
projector="${PAPER_FUSEKI_PROJECTOR_PASSWORD:-}"
attestor="${PAPER_FUSEKI_ATTESTOR_PASSWORD:-}"
valid_hex "$tls_password" || fail
if [ "$protected" -eq 1 ]; then
  [ -z "$provisioner$data${PAPER_NATIVE_GATE_MODE:-}${PAPER_NATIVE_ISSUER_SPKI_B64:-}" ] || fail
  valid_hex "$projector" && valid_hex "$attestor" &&
    [ "$projector" != "$attestor" ] && [ "$tls_password" != "$projector" ] && [ "$tls_password" != "$attestor" ] || fail
else
  [ -z "$projector$attestor" ] || fail
  valid_hex "$provisioner" && valid_hex "$data" &&
    [ "$provisioner" != "$data" ] && [ "$tls_password" != "$data" ] && [ "$tls_password" != "$provisioner" ] || fail
fi
[ "${#tls_bundle}" -ge 128 ] && [ "${#tls_bundle}" -le 21848 ] || fail
case "$tls_bundle" in *[!A-Za-z0-9+/=]*) fail;; esac
printf '%s\n' "$generation" | grep -Eq '^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$' || fail
[ "${#generation}" -eq 36 ] || fail
# The generation label is an operator-selected mount guard, NOT
# independently observed generation identity or creation provenance.
[ -d /fuseki ] && [ ! -L /fuseki ] || fail
# No nested mounts, including same-device bind mounts, may redirect a
# database, journal or configuration subtree.
awk '$5=="/fuseki" {n++} $5 ~ /^\/fuseki\// {bad=1} END {exit !(n==1 && !bad)}' /proc/self/mountinfo || fail
# Both current launchers share the same advisory mount lock, even before
# the native journal exists. Never proceed without this primitive.
command -v flock >/dev/null 2>&1 || fail
exec 9</fuseki
flock -n 9 || fail
awk '$5=="/dev/shm" {n++; for(i=1;i<=NF;i++) if($i=="-" && $(i+1)=="tmpfs") t++} END {exit !(n==1 && t==1)}' /proc/self/mountinfo || fail
[ ! -L /dev/shm ] || fail
umask 077
native=0
if [ -d /opt/paper/native-classes ]; then
  [ "$protected" -eq 0 ] || fail
  [ "${PAPER_NATIVE_GATE_MODE:-}" = hosted-native-claim-candidate ] || fail
  [ -x /opt/java/openjdk/bin/java ] || fail
  native=1
else
  [ -z "${PAPER_NATIVE_GATE_MODE:-}" ] || fail
  # Refuse native journal volumes in the broad admin launcher.
  [ ! -e /fuseki/native-intent ] && [ ! -L /fuseki/native-intent ] || fail
fi
# Optional single-claim read-only rehearsal. Never install this principal in
# the legacy launcher or the separate protected RDF store.
sai_reader="${PAPER_NATIVE_SAI_READ_PASSWORD:-}"
sai_main=''
sai_user=''
sai_query_filter='roles[claim-pod-data]'
if [ -n "$sai_reader${PAPER_NATIVE_SAI_READ_DATASET:-}${PAPER_NATIVE_SAI_READ_RESERVATION:-}${PAPER_NATIVE_SAI_READ_QUERY_SHA256:-}${PAPER_NATIVE_SAI_READ_EXPIRES:-}" ]; then
  [ "$native" -eq 1 ] || fail
  valid_hex "$sai_reader" && valid_hex "${PAPER_NATIVE_SAI_READ_QUERY_SHA256:-}" || fail
  [ "$sai_reader" != "$data" ] && [ "$sai_reader" != "$provisioner" ] && [ "$sai_reader" != "$tls_password" ] || fail
  printf '%s\n' "${PAPER_NATIVE_SAI_READ_DATASET:-}" | grep -Eq '^claimtest-[a-z0-9]{8,24}$' || fail
  printf '%s\n' "${PAPER_NATIVE_SAI_READ_RESERVATION:-}" | grep -Eq '^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$' || fail
  printf '%s\n' "${PAPER_NATIVE_SAI_READ_EXPIRES:-}" | grep -Eq '^[0-9]{10}$' || fail
  now="$(date +%s)"
  [ "$PAPER_NATIVE_SAI_READ_EXPIRES" -gt "$now" ] && [ "$PAPER_NATIVE_SAI_READ_EXPIRES" -le "$((now+600))" ] || fail
  sai_main='paperSaiRead=org.activitypods.paper.storage.NativeSaiReadFilter'
  sai_user="hosted-native-sai-reader = $sai_reader, native-sai-reader"
  sai_query_filter=paperSaiRead
fi
fresh=existing
marker=/fuseki/.paper-hosted-rehearsal-generation
if [ "$protected" -eq 1 ]; then
  marker=/fuseki/.paper-protected-rdf-generation
  [ ! -e /fuseki/.paper-hosted-rehearsal-generation ] && [ ! -L /fuseki/.paper-hosted-rehearsal-generation ] || fail
else
  [ ! -e /fuseki/.paper-protected-rdf-generation ] && [ ! -L /fuseki/.paper-protected-rdf-generation ] || fail
fi
private=/dev/shm/paper-fuseki
shiro=/fuseki/shiro.ini
# Never adopt an existing ordinary Fuseki volume, nor overwrite a preexisting
# configuration. Interrupted first initialization requires operator review.
if [ ! -e "$marker" ] && [ ! -L "$marker" ]; then
  [ -z "$(find /fuseki -mindepth 1 -maxdepth 1 -print -quit)" ] || fail
  (set -C; printf '%s\n' "$generation" > "$marker") || fail
  fresh=fresh
else
  [ -f "$marker" ] && [ ! -L "$marker" ] || fail
  [ "$(wc -c < "$marker")" -eq 37 ] || fail
  [ "$(cat "$marker")" = "$generation" ] || fail
fi
mkdir -m 700 "$private" || fail
# Canonical bounded PKCS12 input, decoded only into the private tmpfs.
(set -C; printf '%s' "$tls_bundle" | base64 -d > "$private/server.p12") || fail
[ "$(wc -c < "$private/server.p12")" -le 16384 ] || fail
[ "$(base64 "$private/server.p12" | tr -d '\n')" = "$tls_bundle" ] || fail
# Fixed native TLS-only Jetty configuration. Password is never a JVM CLI
# argument or persistent volume file. No plaintext connector is configured.
(set -C; cat > "$private/jetty.xml" <<EOF
<?xml version="1.0"?>
<!DOCTYPE Configure PUBLIC "-//Jetty//Configure//EN" "http://www.eclipse.org/jetty/configure_9_3.dtd">
<Configure id="Fuseki" class="org.eclipse.jetty.server.Server">
  <New id="ssl" class="org.eclipse.jetty.util.ssl.SslContextFactory\$Server">
    <Set name="keyStorePath">/dev/shm/paper-fuseki/server.p12</Set>
    <Set name="keyStoreType">PKCS12</Set>
    <Set name="keyStorePassword">$tls_password</Set>
    <Set name="keyManagerPassword">$tls_password</Set>
    <Set name="includeProtocols"><Array type="String"><Item>TLSv1.2</Item><Item>TLSv1.3</Item></Array></Set>
    <Set name="includeCipherSuites"><Array type="String">
      <Item>TLS_ECDHE_(RSA|ECDSA)_WITH_AES_(128|256)_GCM_SHA(256|384)</Item>
      <Item>TLS_AES_(128|256)_GCM_SHA(256|384)</Item>
      <Item>TLS_CHACHA20_POLY1305_SHA256</Item>
    </Array></Set>
  </New>
  <New id="httpConfig" class="org.eclipse.jetty.server.HttpConfiguration">
    <Set name="outputBufferSize">32768</Set>
    <Set name="requestHeaderSize">8192</Set>
    <Set name="sendServerVersion">false</Set>
    <Set name="secureScheme">https</Set>
    <Set name="securePort">3443</Set>
    <Call name="addCustomizer"><Arg><New class="org.eclipse.jetty.server.SecureRequestCustomizer" /></Arg></Call>
  </New>
  <Call name="addConnector"><Arg>
    <New class="org.eclipse.jetty.server.ServerConnector">
      <Arg name="server"><Ref refid="Fuseki"/></Arg>
      <Arg name="factories"><Array type="org.eclipse.jetty.server.ConnectionFactory">
        <Item><New class="org.eclipse.jetty.server.SslConnectionFactory"><Arg><Ref refid="ssl"/></Arg><Arg>http/1.1</Arg></New></Item>
        <Item><New class="org.eclipse.jetty.server.HttpConnectionFactory"><Arg><Ref refid="httpConfig"/></Arg></New></Item>
      </Array></Arg>
      <Set name="port">3443</Set>
      <Set name="idleTimeout">15000</Set>
    </New>
  </Arg></Call>
</Configure>
EOF
) || fail
chmod 600 "$private/server.p12" "$private/jetty.xml" || fail
if [ ! -e /fuseki/extra ] && [ ! -L /fuseki/extra ]; then
  ln -s /jena-fuseki/extra /fuseki/extra || fail
fi
[ -L /fuseki/extra ] && [ "$(readlink /fuseki/extra)" = /jena-fuseki/extra ] || fail
if [ ! -e "$shiro" ] && [ ! -L "$shiro" ]; then
  ln -s "$private/shiro.ini" "$shiro" || fail
fi
[ -L "$shiro" ] && [ "$(readlink "$shiro")" = "$private/shiro.ini" ] || fail
# Refuse unexpected top-level symlinks in the dedicated mount rather than
# starting against redirected configuration/database/system paths.
for item in /fuseki/* /fuseki/.[!.]* /fuseki/..?*; do
  if [ -L "$item" ] && [ "$item" != "$shiro" ] && [ "$item" != /fuseki/extra ]; then fail; fi
done
# No secret is persisted in the data volume. No arbitrary rule interpolation.
if [ "$protected" -eq 1 ]; then
  # The independent store has no Pod, administration, upload or GSP route.
  # Projector credentials are never installed in the ordinary Pod service.
  (set -C; cat > "$private/shiro.ini" <<EOF
[main]
ssl.enabled = false
plainMatcher=org.apache.shiro.authc.credential.SimpleCredentialsMatcher
iniRealm.credentialsMatcher = \$plainMatcher
[users]
hosted-projector = $projector, projectors, protected-readers
hosted-attestor = $attestor, protected-readers
[urls]
/\$/ping = anon
/protected-proof/query = authcBasic,roles[protected-readers]
/protected-proof/update = authcBasic,roles[projectors]
/** = authcBasic,roles[paper-disabled]
EOF
  ) || fail
  # Fixed assembler generated from reviewed source, never from caller input.
  # Dedicated persistent TDB2 directory; no remote admin endpoint exists.
  (set -C; cat > "$private/protected.ttl" <<'EOF'
@prefix fuseki: <http://jena.apache.org/fuseki#> .
@prefix tdb2: <http://jena.apache.org/2016/tdb#> .
[] a fuseki:Server ; fuseki:services ( <#protected> ) .
<#protected> a fuseki:Service ;
  fuseki:name "protected-proof" ;
  fuseki:serviceQuery "query" ;
  fuseki:serviceUpdate "update" ;
  fuseki:dataset <#store> .
<#store> a tdb2:DatasetTDB2 ;
  tdb2:location "/fuseki/protected-data" .
EOF
  ) || fail
  # Refuse unexpected persisted assemblers and foreign/native data.
  # Fuseki 3.17 copies its bundled config.ttl if absent. Install the
  # exact reviewed assembler on FIRST boot and compare on EVERY restart.
  # Never accept a changed config or silently rewrite a persisted one.
  [ ! -L /fuseki/config.ttl ] || fail
  if [ "$fresh" = fresh ]; then
    (set -C; cat "$private/protected.ttl" > /fuseki/config.ttl) || fail
  fi
  [ -f /fuseki/config.ttl ] && cmp -s "$private/protected.ttl" /fuseki/config.ttl || fail
  if [ -e /fuseki/system_files ]; then
    [ -d /fuseki/system_files ] && [ ! -L /fuseki/system_files ] &&
      [ -z "$(find /fuseki/system_files -mindepth 1 -print -quit)" ] || fail
  fi
  if [ -e /fuseki/configuration ]; then
    [ -d /fuseki/configuration ] && [ ! -L /fuseki/configuration ] &&
      [ -z "$(find /fuseki/configuration -mindepth 1 -print -quit)" ] || fail
  fi
  [ ! -e /fuseki/protected-data ] || [ -d /fuseki/protected-data ] || fail
  [ ! -L /fuseki/protected-data ] || fail
else
# No secret is persisted in the data volume. No arbitrary rule interpolation.
(set -C; cat > "$private/shiro.ini" <<EOF
[main]
ssl.enabled = false
plainMatcher=org.apache.shiro.authc.credential.SimpleCredentialsMatcher
iniRealm.credentialsMatcher = \$plainMatcher
$sai_main
[users]
hosted-provisioner = $provisioner, admins
admin = $data, claim-pod-data
$sai_user
[urls]
/\$/ping = anon
/\$/datasets = authcBasic,roles[admins]
/\$/datasets/* = authcBasic,roles[admins]
/claimtest-*/query = authcBasic,$sai_query_filter
/claimtest-*/update = authcBasic,roles[claim-pod-data]
EOF
) || fail
if [ "$native" -eq 1 ]; then
  printf '%s\n' '/** = authcBasic,roles[paper-disabled]' >> "$private/shiro.ini" || fail
else
  printf '%s\n' '/** = authcBasic,roles[admins]' >> "$private/shiro.ini" || fail
fi
fi
chmod 600 "$private/shiro.ini" || fail
unset PAPER_FUSEKI_PROVISIONER_PASSWORD PAPER_FUSEKI_DATA_PASSWORD provisioner data
unset PAPER_NATIVE_SAI_READ_PASSWORD sai_reader sai_user
unset PAPER_FUSEKI_PROJECTOR_PASSWORD PAPER_FUSEKI_ATTESTOR_PASSWORD projector attestor
unset PAPER_FUSEKI_TLS_PKCS12_B64 PAPER_FUSEKI_TLS_PASSWORD tls_bundle tls_password
# Explicit private rehearsal launcher; no inherited admin installer and no
# automatic startup compaction before generation/restore qualification.
# Native TLS is mandatory; no default HTTP or proxy fallback.
export FUSEKI_BASE=/fuseki FUSEKI_HOME=/jena-fuseki
if [ "$native" -eq 1 ]; then
  # Fixed classpath ordering is necessary: the restricted action must load
  # ahead of the upstream action. Never use a caller-supplied classpath.
  jar=/jena-fuseki/fuseki-server.jar
  if [ ! -f "$jar" ]; then
    set -- /jena-fuseki/jena-fuseki-server-*.jar
    [ "$#" -eq 1 ] && [ -f "$1" ] || fail
    jar="$1"
  fi
  cp="/opt/paper/native-classes:$jar:/jena-fuseki/extra/*"
  /opt/java/openjdk/bin/java -cp "$cp" org.activitypods.paper.storage.NativeClaimGate "$fresh" || fail
  exec /opt/java/openjdk/bin/java $JVM_ARGS -cp "$cp" org.apache.jena.fuseki.cmd.FusekiCmd --jetty-config="$private/jetty.xml"
fi
if [ "$protected" -eq 1 ]; then
  exec /jena-fuseki/fuseki-server --config=/fuseki/config.ttl --jetty-config="$private/jetty.xml"
fi
exec /jena-fuseki/fuseki-server --jetty-config="$private/jetty.xml"
