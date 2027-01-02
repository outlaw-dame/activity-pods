/**
 * Fixture-only tests for the Storj AWS CLI local operator preflight.
 * No S3 network calls, account credentials, retained objects or mutations.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, chmodSync, readFileSync, rmSync, existsSync, mkdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const script = path.join(path.dirname(fileURLToPath(import.meta.url)), 'probe-storj-cli-readonly.sh');
const fake = String.raw`#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$MOCK_LOG"
if [[ "$1" == '--version' ]]; then
 case "$MOCK_CASE" in
  cli1) echo 'aws-cli/1.99.0 Python/3';;
  *) echo 'aws-cli/2.99.0 Python/3 Darwin/24';;
 esac
 exit 0
fi
if [[ "$1" == 'configure' && "$2" == 'get' ]]; then
 [[ "$*" == *'--profile storj-custody-reader'* ]] || exit 27
 case "$3" in
  aws_access_key_id) echo 'fixture-only-reader-key-id';;
  aws_secret_access_key) echo 'fixture-only-reader-secret';;
  role_arn)
   if [[ "$MOCK_CASE" == 'role' ]]; then
    echo 'arn:aws:iam::000000000000:role/forbidden';
   fi;;
  credential_process)
   if [[ "$MOCK_CASE" == 'process' ]]; then echo '/tmp/forbidden'; fi;;
  login_session)
   if [[ "$MOCK_CASE" == 'loginprofile' ]]; then echo 'foreign-login'; fi;;
  data_path)
   if [[ "$MOCK_CASE" == 'modelprofile' ]]; then echo '/tmp/custom-s3-models'; fi;;
 esac
 exit 0
fi
[[ "$1" == 's3api' ]] || exit 19
[[ "$*" == *'--bucket paper-worm-disposable'* ]] || exit 20
[[ "$*" == *'--endpoint-url https://gateway.storjshare.io'* ]] || exit 21
[[ "$*" == *'--region us-east-1'* ]] || exit 22
[[ "$*" == *'--profile storj-custody-reader'* ]] || exit 23
[[ "$*" == *'--no-cli-pager'* ]] || exit 24
[[ "$*" == *'--output text'* ]] || exit 25
[[ "$AWS_MAX_ATTEMPTS" == '3' ]] || exit 26
case "$2" in
 get-bucket-versioning)
  [[ "$*" == *'--query Status'* ]] || exit 28
  case "$MOCK_CASE" in
   badversion) echo 'Suspended';;
   emptyversion) echo 'None';;
   failversion) exit 42;;
   *) echo 'Enabled';;
  esac
  ;;
 get-object-lock-configuration)
  [[ "$*" == *'ObjectLockConfiguration.ObjectLockEnabled'* ]] || exit 29
  [[ "$*" == *'Rule.DefaultRetention.Mode'* ]] || exit 30
  if [[ "$(printenv PAPER_PORTABLE_WORM_RETENTION_PROFILE || true)" == disposable-30d ]]; then
   [[ "$*" == *'Days>='*'30'* ]] || exit 31
   [[ "$*" == *'Years>='*'1'* ]] || exit 32
  else
   [[ "$*" == *'Days>='*'400'* ]] || exit 31
   [[ "$*" == *'Years>='*'2'* ]] || exit 32
  fi
  case "$MOCK_CASE" in
   thirtyday) if [[ "$(printenv PAPER_PORTABLE_WORM_RETENTION_PROFILE || true)" == disposable-30d ]]; then echo 'True'; else echo 'False'; fi;;
   badlock|governance|noretention) echo 'False';;
   lockabsent) echo 'None';;
   faillock) exit 43;;
   *) echo 'True';;
  esac
  ;;
 *) echo 'FORBIDDEN_OPERATION' >> "$MOCK_LOG"; exit 45;;
esac
`;

function run(kind = 'pass', changes: Record<string, string> = {}) {
  const dir = mkdtempSync(path.join(tmpdir(), 'paper-storj-cli-proof-'));
  const log = path.join(dir, 'commands');
  const aws = path.join(dir, 'aws');
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    HOME: dir,
    PATH: dir + ':' + process.env.PATH,
    MOCK_LOG: log,
    MOCK_CASE: kind
  };
  for (const name of [
    'AWS_ACCESS_KEY_ID',
    'AWS_SECRET_ACCESS_KEY',
    'AWS_SESSION_TOKEN',
    'AWS_PROFILE',
    'AWS_ENDPOINT_URL',
    'AWS_ENDPOINT_URL_S3',
    'AWS_CA_BUNDLE',
    'AWS_IGNORE_CONFIGURED_ENDPOINT_URLS',
    'AWS_SHARED_CREDENTIALS_FILE',
    'AWS_CONFIG_FILE',
    'AWS_DATA_PATH',
    'AWS_ROLE_ARN',
    'AWS_WEB_IDENTITY_TOKEN_FILE',
    'AWS_CONTAINER_CREDENTIALS_RELATIVE_URI',
    'AWS_CONTAINER_CREDENTIALS_FULL_URI',
    'AWS_CONTAINER_AUTHORIZATION_TOKEN',
    'AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE',
    'BOTO_CONFIG',
    'PAPER_PORTABLE_WORM_RETENTION_PROFILE'
  ])
    delete env[name];
  Object.assign(env, changes);
  try {
    if (changes.TEST_MODEL_DIR) {
      mkdirSync(path.join(dir, '.aws', 'models'), { recursive: true });
      delete env.TEST_MODEL_DIR;
    }
    for (const [flag, filename] of [
      ['TEST_CONFIG_BODY', 'config'],
      ['TEST_CREDENTIALS_BODY', 'credentials']
    ] as [string, string][]) {
      if (changes[flag]) {
        mkdirSync(path.join(dir, '.aws'), { recursive: true });
        writeFileSync(path.join(dir, '.aws', filename), changes[flag]);
        delete env[flag];
      }
    }
    writeFileSync(aws, fake, { mode: 0o700 });
    chmodSync(aws, 0o700);
    const result = spawnSync('bash', [script], { env, encoding: 'utf8', timeout: 5000 });
    return {
      status: result.status,
      stdout: result.stdout,
      stderr: result.stderr,
      commands: existsSync(log) ? readFileSync(log, 'utf8').trim().split('\n') : ['']
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
test('successful read-only Storj preflight never asserts release acceptance', () => {
  const r = run();
  assert.equal(r.status, 0, r.stderr);
  const v = JSON.parse(r.stdout);
  assert.equal(v.schema, 'paper.storj-custody.readonly-preflight.v1');
  assert.equal(v.bucket, 'paper-worm-disposable');
  assert.equal(v.defaultRetentionAtLeastDays, 400);
  for (const field of [
    'exactVersionRetentionVerified',
    'operatorIndependenceVerified',
    'monotonicLatestHeadVerified',
    'releaseAccepted'
  ])
    assert.equal(v[field], false);
  assert.equal(r.commands.length, 15);
  assert.match(r.commands.at(-2)!, /get-bucket-versioning/u);
  assert.match(r.commands.at(-1)!, /get-object-lock-configuration/u);
  assert.ok(r.commands.slice(1, -2).every(c => c.startsWith('configure get ')));
  assert.ok(!r.commands.some(c => c.includes('aws_secret_access_key')));
  assert.ok(!r.stdout.includes('fixture-only-reader-secret'));

  assert.ok(r.commands.every(c => !/(put-object|delete-object|put-bucket)/u.test(c)));
});
for (const [kind, reason, count] of [
  ['badversion', 'STORJ_VERSIONING_NOT_VERIFIED', 14],
  ['emptyversion', 'STORJ_VERSIONING_NOT_VERIFIED', 14],
  ['failversion', 'STORJ_VERSIONING_READ_UNAVAILABLE', 14],
  ['badlock', 'STORJ_DEFAULT_COMPLIANCE_400D_NOT_VERIFIED', 15],
  ['governance', 'STORJ_DEFAULT_COMPLIANCE_400D_NOT_VERIFIED', 15],
  ['noretention', 'STORJ_DEFAULT_COMPLIANCE_400D_NOT_VERIFIED', 15],
  ['lockabsent', 'STORJ_DEFAULT_COMPLIANCE_400D_NOT_VERIFIED', 15],
  ['faillock', 'STORJ_OBJECT_LOCK_READ_UNAVAILABLE', 15],
  ['cli1', 'STORJ_AWS_CLI_VERSION_UNSUPPORTED', 1]
] as [string, string, number][])
  test('fails closed on ' + kind, () => {
    const r = run(kind);
    assert.notEqual(r.status, 0);
    assert.equal(r.stdout, '');
    assert.equal(r.stderr.trim(), 'REFUSED: ' + reason);
    assert.equal(r.commands.length, count);
    assert.ok(r.commands.every(c => !/(put-object|delete-object|put-bucket)/u.test(c)));
  });
for (const [variable, value] of [
  ['AWS_ACCESS_KEY_ID', 'dummy'],
  ['AWS_SECRET_ACCESS_KEY', 'dummy'],
  ['AWS_SESSION_TOKEN', 'dummy'],
  ['AWS_PROFILE', 'different-profile'],
  ['AWS_ENDPOINT_URL', 'http://example.invalid'],
  ['AWS_ENDPOINT_URL_S3', 'https://example.invalid'],
  ['AWS_CA_BUNDLE', '/tmp/ca.pem'],
  ['AWS_IGNORE_CONFIGURED_ENDPOINT_URLS', 'true'],
  ['AWS_SHARED_CREDENTIALS_FILE', '/tmp/alternate-keys'],
  ['AWS_CONFIG_FILE', '/tmp/alternate-config'],
  ['AWS_DATA_PATH', '/tmp/forged-s3-service-model'],
  ['AWS_ROLE_ARN', 'arn:aws:iam::000000000000:role/unknown'],
  ['AWS_WEB_IDENTITY_TOKEN_FILE', '/tmp/unknown-token'],
  ['AWS_CONTAINER_CREDENTIALS_RELATIVE_URI', '/tmp/credentials'],
  ['AWS_CONTAINER_CREDENTIALS_FULL_URI', 'https://example.invalid'],
  ['AWS_CONTAINER_AUTHORIZATION_TOKEN', 'unknown'],
  ['AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE', '/tmp/unknown'],
  ['BOTO_CONFIG', '/tmp/boto.cfg']
] as [string, string][])
  test('rejects ambient ' + variable + ' before AWS CLI execution', () => {
    const r = run('pass', { [variable]: value });
    assert.notEqual(r.status, 0);
    assert.equal(r.stdout, '');
    assert.equal(r.stderr.trim(), 'REFUSED: STORJ_OPERATOR_ENVIRONMENT_UNSAFE');
    assert.deepEqual(r.commands, ['']);
  });

test('rejects user-installed AWS service-model override before CLI starts', () => {
  const r = run('pass', { TEST_MODEL_DIR: 'yes' });
  assert.notEqual(r.status, 0);
  assert.equal(r.stdout, '');
  assert.equal(r.stderr.trim(), 'REFUSED: STORJ_OPERATOR_MODEL_OVERRIDE_UNSAFE');
  assert.deepEqual(r.commands, ['']);
});
for (const scenario of ['role', 'process', 'loginprofile', 'modelprofile'])
  test('rejects dynamic profile configuration ' + scenario + ' before S3 reads', () => {
    const r = run(scenario);
    assert.notEqual(r.status, 0);
    assert.equal(r.stdout, '');
    assert.equal(r.stderr.trim(), 'REFUSED: STORJ_STATIC_READER_PROFILE_UNVERIFIED');
    assert.ok(r.commands.every(c => !c.startsWith('s3api ')));
  });

for (const [source, body] of [
  ['TEST_CONFIG_BODY', '[default]\\ndata_path=/tmp/forged-s3-models\\n'],
  ['TEST_CONFIG_BODY', '[profile storj-custody-reader]\\nlogin_session = foreign-login\\n'],
  ['TEST_CREDENTIALS_BODY', '[default]\\nlogin_session: foreign-login\\n'],
  ['TEST_CREDENTIALS_BODY', '[storj-custody-reader]\\ndata_path = /tmp/forged-models\\n']
] as [string, string][])
  test('rejects on-disk ' + source + ' with model/login override', () => {
    const r = run('pass', { [source]: body.replaceAll('\\n', '\n') });
    assert.notEqual(r.status, 0);
    assert.equal(r.stderr.trim(), 'REFUSED: STORJ_OPERATOR_CONFIG_OVERRIDE_UNSAFE');
    assert.equal(r.stdout, '');
    assert.deepEqual(r.commands, ['']);
  });

test('rejects CR-only config before any AWS CLI invocation', () => {
  const r = run('pass', { TEST_CONFIG_BODY: '[default]\rdata_path=/tmp/forged-s3-models\r' });
  assert.notEqual(r.status, 0);
  assert.equal(r.stderr.trim(), 'REFUSED: STORJ_OPERATOR_CONFIG_ENCODING_UNSAFE');
  assert.equal(r.stdout, '');
  assert.deepEqual(r.commands, ['']);
});
for (const [name, body] of [
  ['nonbreaking-space', '[default]\n\u00a0data_path=/tmp/forged-s3-models\n'],
  ['form-feed', '[default]\n\fdata_path=/tmp/forged-s3-models\n'],
  ['CRLF', '[default]\r\nlogin_session=untrusted\r\n'],
  ['null-byte', '[default]\nlogin_session=untrusted\x00\n']
] as [string, string][])
  test('rejects ' + name + ' in AWS config before CLI startup', () => {
    const r = run('pass', { TEST_CONFIG_BODY: body });
    assert.notEqual(r.status, 0);
    assert.equal(r.stderr.trim(), 'REFUSED: STORJ_OPERATOR_CONFIG_ENCODING_UNSAFE');
    assert.equal(r.stdout, '');
    assert.deepEqual(r.commands, ['']);
  });
test('rejects non-ASCII credentials file before CLI startup', () => {
  const r = run('pass', { TEST_CREDENTIALS_BODY: '[storj-custody-reader]\naws_access_key_id=reader\u00a0\n' });
  assert.notEqual(r.status, 0);
  assert.equal(r.stderr.trim(), 'REFUSED: STORJ_OPERATOR_CONFIG_ENCODING_UNSAFE');
  assert.equal(r.stdout, '');
  assert.deepEqual(r.commands, ['']);
});

test('accepts repeated printable ASCII config without od duplicate compression', () => {
  const plain = '[default]\n#' + '-'.repeat(320) + '\n';
  const r = run('pass', { TEST_CONFIG_BODY: plain });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(JSON.parse(r.stdout).releaseAccepted, false);
  assert.ok(r.commands.some(c => c.startsWith('s3api get-bucket-versioning')));
  assert.ok(r.commands.some(c => c.startsWith('s3api get-object-lock-configuration')));
});

test('30-day Storj default is an explicit disposable-only observation, never archive-policy evidence', () => {
  const strict = run('thirtyday');
  assert.notEqual(strict.status, 0);
  assert.match(strict.stderr, /400D_NOT_VERIFIED/u);
  const short = run('thirtyday', { PAPER_PORTABLE_WORM_RETENTION_PROFILE: 'disposable-30d' });
  assert.equal(short.status, 0, short.stderr);
  const v = JSON.parse(short.stdout);
  assert.equal(v.schema, 'paper.storj-custody.disposable-readonly-preflight.v1');
  assert.equal(v.defaultRetentionAtLeastDays, 30);
  assert.equal(v.productionArchiveRetentionVerified, false);
  assert.equal(v.releaseAccepted, false);
  assert.ok(short.commands.every(c => !/(put-object|delete-object|put-bucket)/u.test(c)));
  const invalid = run('pass', { PAPER_PORTABLE_WORM_RETENTION_PROFILE: '1' });
  assert.notEqual(invalid.status, 0);
  assert.match(invalid.stderr, /STORJ_RETENTION_PROFILE_UNSAFE/u);
});
