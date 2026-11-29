/**
 * Fixture-only tests for the Storj AWS CLI local operator preflight.
 * No S3 network calls, account credentials, retained objects or mutations.
 */
import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,writeFileSync,chmodSync,readFileSync,rmSync,existsSync} from 'node:fs';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const script=path.join(path.dirname(fileURLToPath(import.meta.url)),
 'probe-storj-cli-readonly.sh');
const fake=String.raw`#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$MOCK_LOG"
if [[ "$1" == '--version' ]]; then
 case "$MOCK_CASE" in
  cli1) echo 'aws-cli/1.99.0 Python/3';;
  *) echo 'aws-cli/2.99.0 Python/3 Darwin/24';;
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
  [[ "$*" == *'Days>='*'400'* ]] || exit 31
  [[ "$*" == *'Years>='*'2'* ]] || exit 32
  case "$MOCK_CASE" in
   badlock|governance|noretention) echo 'False';;
   lockabsent) echo 'None';;
   faillock) exit 43;;
   *) echo 'True';;
  esac
  ;;
 *) echo 'FORBIDDEN_OPERATION' >> "$MOCK_LOG"; exit 45;;
esac
`;

function run(kind='pass',changes={}){
 const dir=mkdtempSync(path.join(tmpdir(),'paper-storj-cli-proof-'));
 const log=path.join(dir,'commands');
 const aws=path.join(dir,'aws');
 const env={...process.env,PATH:dir+':'+process.env.PATH,MOCK_LOG:log,MOCK_CASE:kind};
 for(const name of [
  'AWS_ACCESS_KEY_ID','AWS_SECRET_ACCESS_KEY','AWS_SESSION_TOKEN',
  'AWS_PROFILE','AWS_ENDPOINT_URL','AWS_ENDPOINT_URL_S3',
  'AWS_CA_BUNDLE','AWS_IGNORE_CONFIGURED_ENDPOINT_URLS'
 ])delete env[name];
 Object.assign(env,changes);
 try{
  writeFileSync(aws,fake,{mode:0o700});
  chmodSync(aws,0o700);
  const result=spawnSync('bash',[script],{env,encoding:'utf8',timeout:5000});
  return {
   status:result.status,stdout:result.stdout,stderr:result.stderr,
   commands:existsSync(log)?readFileSync(log,'utf8').trim().split('\n'):['']
  };
 }finally{rmSync(dir,{recursive:true,force:true})}
}
test('successful read-only Storj preflight never asserts release acceptance',()=>{
 const r=run();
 assert.equal(r.status,0,r.stderr);
 const v=JSON.parse(r.stdout);
 assert.equal(v.schema,'paper.storj-custody.readonly-preflight.v1');
 assert.equal(v.bucket,'paper-worm-disposable');
 assert.equal(v.defaultRetentionAtLeastDays,400);
 for(const field of [
  'exactVersionRetentionVerified','operatorIndependenceVerified',
  'monotonicLatestHeadVerified','releaseAccepted'
 ])assert.equal(v[field],false);
 assert.equal(r.commands.length,3);
 assert.match(r.commands[1],/get-bucket-versioning/u);
 assert.match(r.commands[2],/get-object-lock-configuration/u);
 assert.ok(r.commands.every(c=>!/(put-object|delete-object|put-bucket)/u.test(c)));
});
for(const [kind,reason,count] of [
 ['badversion','STORJ_VERSIONING_NOT_VERIFIED',2],
 ['emptyversion','STORJ_VERSIONING_NOT_VERIFIED',2],
 ['failversion','STORJ_VERSIONING_READ_UNAVAILABLE',2],
 ['badlock','STORJ_DEFAULT_COMPLIANCE_400D_NOT_VERIFIED',3],
 ['governance','STORJ_DEFAULT_COMPLIANCE_400D_NOT_VERIFIED',3],
 ['noretention','STORJ_DEFAULT_COMPLIANCE_400D_NOT_VERIFIED',3],
 ['lockabsent','STORJ_DEFAULT_COMPLIANCE_400D_NOT_VERIFIED',3],
 ['faillock','STORJ_OBJECT_LOCK_READ_UNAVAILABLE',3],
 ['cli1','STORJ_AWS_CLI_VERSION_UNSUPPORTED',1]
])test('fails closed on '+kind,()=>{
 const r=run(kind);
 assert.notEqual(r.status,0);
 assert.equal(r.stdout,'');
 assert.equal(r.stderr.trim(),'REFUSED: '+reason);
 assert.equal(r.commands.length,count);
 assert.ok(r.commands.every(c=>!/(put-object|delete-object|put-bucket)/u.test(c)));
});
for(const [variable,value] of [
 ['AWS_ACCESS_KEY_ID','dummy'],
 ['AWS_SECRET_ACCESS_KEY','dummy'],
 ['AWS_SESSION_TOKEN','dummy'],
 ['AWS_PROFILE','different-profile'],
 ['AWS_ENDPOINT_URL','http://example.invalid'],
 ['AWS_ENDPOINT_URL_S3','https://example.invalid'],
 ['AWS_CA_BUNDLE','/tmp/ca.pem'],
 ['AWS_IGNORE_CONFIGURED_ENDPOINT_URLS','true']
])test('rejects ambient '+variable+' before AWS CLI execution',()=>{
 const r=run('pass',{[variable]:value});
 assert.notEqual(r.status,0);
 assert.equal(r.stdout,'');
 assert.equal(r.stderr.trim(),'REFUSED: STORJ_OPERATOR_ENVIRONMENT_UNSAFE');
 assert.deepEqual(r.commands,['']);
});
