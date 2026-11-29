#!/usr/bin/env bash
# Non-activated, read-only qualification of an existing Storj disposable bucket.
# No S3 mutations; no credential values or raw SDK errors written to logs.
set +x  # Do not emit locally read credential values even under `bash -x`.
set -euo pipefail

refuse() {
  printf 'REFUSED: %s\n' "$1" >&2
  exit 1
}

# Reject ambient identities, alternate endpoints and custom trust overrides.
for variable in AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN \
  AWS_PROFILE AWS_ENDPOINT_URL AWS_ENDPOINT_URL_S3 AWS_CA_BUNDLE \
  AWS_IGNORE_CONFIGURED_ENDPOINT_URLS AWS_SHARED_CREDENTIALS_FILE \
  AWS_CONFIG_FILE AWS_DATA_PATH AWS_ROLE_ARN AWS_WEB_IDENTITY_TOKEN_FILE \
  AWS_CONTAINER_CREDENTIALS_RELATIVE_URI AWS_CONTAINER_CREDENTIALS_FULL_URI \
  AWS_CONTAINER_AUTHORIZATION_TOKEN AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE \
  BOTO_CONFIG; do
  if [[ -n "${!variable:-}" ]]; then
    refuse 'STORJ_OPERATOR_ENVIRONMENT_UNSAFE'
  fi
done

# User-supplied S3 service models can turn a named GET operation into a
# different HTTP method. Reject the CLI's implicit custom-model search path.
if [[ -e "$HOME/.aws/models" || -L "$HOME/.aws/models" ]]; then
  refuse 'STORJ_OPERATOR_MODEL_OVERRIDE_UNSAFE'
fi

command -v aws >/dev/null 2>&1 || refuse 'STORJ_AWS_CLI_MISSING'
version_output=$(aws --version 2>&1) || refuse 'STORJ_AWS_CLI_INVALID'
[[ "$version_output" == aws-cli/2.* ]] || refuse 'STORJ_AWS_CLI_VERSION_UNSUPPORTED'

# Verify the selected profile has literal static S3 credentials, not a
# credential-process, role, web identity or SSO fallback. `configure get`
# reads local config only; its output is captured and never printed.
for field in role_arn source_profile credential_source credential_process \
  web_identity_token_file sso_session sso_start_url sso_account_id \
  sso_role_name; do
  config_value=$(aws configure get "$field" --profile storj-custody-reader \
    2>/dev/null) || config_value=''
  [[ -z "$config_value" ]] || refuse 'STORJ_STATIC_READER_PROFILE_UNVERIFIED'
done
config_value=$(aws configure get aws_access_key_id \
  --profile storj-custody-reader 2>/dev/null) || \
  refuse 'STORJ_STATIC_READER_PROFILE_UNVERIFIED'
[[ -n "$config_value" ]] || refuse 'STORJ_STATIC_READER_PROFILE_UNVERIFIED'
# Never capture or print the secret key: the first authenticated GET
# rejects an absent/mismatched secret without needing to read it here.
unset config_value field

# Explicit HTTPS endpoint, region and principal; no changes to default profiles.
# The only API operations below are reads; bounded standard retries apply.
options=(
  --bucket paper-worm-disposable
  --endpoint-url https://gateway.storjshare.io
  --region us-east-1
  --profile storj-custody-reader
  --cli-connect-timeout 10
  --cli-read-timeout 20
  --no-cli-auto-prompt
  --no-cli-pager
  --output text
)
export AWS_PAGER='' AWS_EC2_METADATA_DISABLED=true
export AWS_RETRY_MODE=standard AWS_MAX_ATTEMPTS=3

observed_versioning=$(aws s3api get-bucket-versioning \
  "${options[@]}" --query 'Status' 2>/dev/null) || \
  refuse 'STORJ_VERSIONING_READ_UNAVAILABLE'
[[ "$observed_versioning" == 'Enabled' ]] || \
  refuse 'STORJ_VERSIONING_NOT_VERIFIED'

# Object Lock, COMPLIANCE and duration are evaluated on the same read response.
# Exactly 400 Days qualifies. A whole-year rule needs at least two Years.
lock_pass=$(aws s3api get-object-lock-configuration \
  "${options[@]}" --query \
  'ObjectLockConfiguration.ObjectLockEnabled==`"Enabled"` && ObjectLockConfiguration.Rule.DefaultRetention.Mode==`"COMPLIANCE"` && (ObjectLockConfiguration.Rule.DefaultRetention.Days>=`400` || ObjectLockConfiguration.Rule.DefaultRetention.Years>=`2`)' \
  2>/dev/null) || refuse 'STORJ_OBJECT_LOCK_READ_UNAVAILABLE'
case "$lock_pass" in
  True|true) ;;
  *) refuse 'STORJ_DEFAULT_COMPLIANCE_400D_NOT_VERIFIED' ;;
esac

# Read-only configuration observation, NOT independent live custody certificate.
printf '%s\n' '{"schema":"paper.storj-custody.readonly-preflight.v1","provider":"storj","bucket":"paper-worm-disposable","versioning":"Enabled","objectLock":"Enabled","defaultRetentionMode":"COMPLIANCE","defaultRetentionAtLeastDays":400,"exactVersionRetentionVerified":false,"operatorIndependenceVerified":false,"monotonicLatestHeadVerified":false,"releaseAccepted":false}'
