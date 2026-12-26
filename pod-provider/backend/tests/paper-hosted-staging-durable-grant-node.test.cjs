'use strict';

// This is a real verification token test, not a Boolean grant fixture. All
// authorities in this suite are synthetic and stay in a disposable test process.
const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const mode = require('../utils/paper-release-mode.mts').default;
const provider = require('../services/provider-capabilities.service.mts').ProviderCapabilitiesService;

const savedEnv = { ...process.env };
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'paper-hosted-grant-'));
const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
const spki = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');
const project = '93161ec9-89dc-49a2-82a4-45220f357245';
const environment = 'ec8fdfe3-31f3-4a77-8ef7-f9c7caa847df';
const origins = {
  provider: 'https://paper-provider-staging.up.railway.app',
  frontend: 'https://paper-frontend-staging.up.railway.app',
  callback: 'https://paper-callback-staging.up.railway.app',
  plc: 'https://paper-plc-staging.up.railway.app'
};
const appClientId = origins.callback + '/app';
const bearer = 'bounded-staging-app-bearer';
const verificationKey = crypto.randomBytes(32);
const fingerprint = crypto.randomBytes(32).toString('hex');
const username = 'claimtest-abcdefgh';

function setEnvironment(values) {
  for (const key of Object.keys(process.env)) delete process.env[key];
  Object.assign(process.env, { PATH: savedEnv.PATH }, values);
  mode._resetForTests({ trustedKeys: [spki] });
}
function hosted() {
  const now = Math.floor(Date.now() / 1000);
  const payload = Buffer.from(JSON.stringify({
    v: 1, mode: 'hosted-staging',
    railwayProjectId: project, railwayEnvironmentId: environment,
    origins, postgres: { host: 'postgres.railway.internal', database: 'paper' },
    fuseki: 'http://fuseki.railway.internal:3030',
    notBefore: now - 60, expiresAt: now + 3600
  }));
  const file = path.join(dir, 'signed-authorization.json');
  fs.writeFileSync(file, JSON.stringify({
    payload: payload.toString('base64url'),
    signature: crypto.sign(null, payload, privateKey).toString('base64url')
  }), { mode: 0o600 });
  setEnvironment({
    NODE_ENV: 'production', PAPER_RELEASE_MODE: 'hosted-staging',
    PAPER_STAGING_AUTHORIZATION_FILE: file,
    RAILWAY_PROJECT_ID: project, RAILWAY_ENVIRONMENT_ID: environment,
    SEMAPPS_HOME_URL: origins.provider + '/',
    SEMAPPS_FRONTEND_URL: origins.frontend + '/',
    APODS_ATPROTO_PLC_DIRECTORY_URL: origins.plc,
    APODS_ACCOUNT_VERIFICATION_HMAC_KEY: verificationKey.toString('base64url')
  });
  return file;
}
function input() {
  return {
    appClientId,
    authorization: 'Bearer ' + bearer,
    origin: origins.frontend,
    redirectUri: origins.callback + '/return',
    username,
    email: 'staging-owner@example.test',
    idempotencyKey: 'bounded-idempotency-0001',
    requestFingerprint: fingerprint,
    requestedProtocols: { solid: true, activitypub: true, atproto: true }
  };
}
function signedChallenge(scope, overrides = {}) {
  const now = Date.now();
  const payload = {
    version: 1,
    purpose: 'activitypods:new-account:v1',
    appClientId: scope.appClientId,
    username: scope.username,
    email: scope.email,
    origin: scope.origin,
    redirectUri: scope.redirectUri,
    idempotencyKey: scope.idempotencyKey,
    requestFingerprint: scope.requestFingerprint,
    issuedAtMs: now - 1000,
    expiresAtMs: now + 60000,
    nonce: crypto.randomUUID(),
    ...overrides
  };
  const bytes = Buffer.from(JSON.stringify(payload), 'utf8');
  const segment = bytes.toString('base64url');
  const mac = crypto.createHmac('sha256', verificationKey)
    .update('activitypods:durable-user-verification:v1\0', 'utf8')
    .update(segment, 'utf8').digest('base64url');
  return segment + '.' + mac;
}
function service(settings = {}) {
  const app = {
    clientId: appClientId,
    bearerTokens: [bearer],
    allowedOrigins: [origins.frontend],
    allowedRedirectUris: [origins.callback + '/return'],
    verificationTokens: [],
    allowUnsigned: false,
    allowAtproto: true
  };
  return Object.assign({
    settings: {
      ...provider.settings,
      accountProvisioningEnabled: true,
      atprotoEnabled: true,
      requiresApprovedApps: true,
      requireBearerToken: true,
      requiresUserVerification: true,
      allowTrustedVerification: false,
      approvedApps: [app],
      ...settings
    }
  }, provider.methods);
}
function authorize(overrides = {}, challengeOverrides = {}, settings = {}) {
  const scope = { ...input(), ...overrides };
  if (!scope.verification) {
    scope.verification = {
      method: 'provider-signed',
      challengeToken: signedChallenge(input(), challengeOverrides)
    };
  }
  return service(settings).authorizeDurableAccountProvisioning(scope);
}
after(() => {
  setEnvironment(savedEnv);
  mode._resetForTests();
  fs.rmSync(dir, { recursive: true, force: true });
});

test('normal production cannot authorize durable signup even with a valid signed challenge', () => {
  setEnvironment({
    NODE_ENV: 'production',
    APODS_ACCOUNT_VERIFICATION_HMAC_KEY: verificationKey.toString('base64url')
  });
  assert.equal(authorize().reasonCode, 'durable_account_coordinator_not_released');
});

test('signed, deployment-bound hosted staging admits only a fully scoped durable signup grant', () => {
  hosted();
  const decision = authorize();
  assert.equal(decision.allowed, true);
  assert.equal(decision.verifiedUser, true);
  assert.equal(decision.approvedApp, true);
  assert.equal(decision.appClientId, appClientId);
  assert.equal(decision.idempotencyKey, input().idempotencyKey);
  assert.equal(decision.requestFingerprint, fingerprint);
  assert.deepEqual(decision.requestedProtocols, input().requestedProtocols);
});

test('signed hosted staging still rejects wrong users, origins, apps, scopes, replays and insecure verification', () => {
  hosted();
  const reject = (result, code) => {
    assert.equal(result.allowed, false);
    assert.equal(result.reasonCode, code);
  };
  reject(authorize({ username: 'claimtest-different' }), 'user_verification_required');
  reject(authorize({ origin: 'https://other-origin.up.railway.app' }), 'unauthorized_app');
  reject(authorize({ redirectUri: origins.callback + '/other' }), 'unauthorized_app');
  reject(authorize({ authorization: 'Bearer wrong-app' }), 'unauthorized_app');
  reject(authorize({ idempotencyKey: 'different-request-id' }), 'user_verification_required');
  reject(authorize({ requestFingerprint: crypto.randomBytes(32).toString('hex') }),
    'user_verification_required');
  reject(authorize({ requestedProtocols: { solid: true, activitypub: true, atproto: false } }),
    'protocol_disabled');
  reject(authorize({ verification: { verified: true, method: 'trusted' } }),
    'user_verification_required');
  reject(authorize({}, { purpose: 'different-purpose' }), 'user_verification_required');
  reject(authorize({}, { expiresAtMs: Date.now() - 1 }), 'user_verification_required');
  reject(authorize({}, {}, { allowTrustedVerification: true }),
    'durable_account_policy_unsafe');
});

test('a durable grant request without its protocol list is turned down, not crashed', () => {
  hosted();
  for (const requestedProtocols of [undefined, null]) {
    const result = authorize({ requestedProtocols });
    assert.equal(result.allowed, false);
    assert.equal(result.reasonCode, 'protocol_disabled');
  }
});

test('removing hosted authorization closes the durable grant check immediately', () => {
  const file = hosted();
  assert.equal(authorize().allowed, true);
  fs.unlinkSync(file);
  assert.equal(authorize().reasonCode, 'durable_account_coordinator_not_released');
});

test('privileged ordinary provider or wrong Railway environment cannot issue a durable grant', () => {
  hosted();
  process.env.SEMAPPS_JENA_PASSWORD = 'invalid-provider-admin';
  assert.equal(authorize().reasonCode, 'durable_account_coordinator_not_released');
  delete process.env.SEMAPPS_JENA_PASSWORD;
  process.env.RAILWAY_ENVIRONMENT_ID = crypto.randomUUID();
  assert.equal(authorize().reasonCode, 'durable_account_coordinator_not_released');
});

// Exercise the same provider grant preparation used by the existing signup
// action, including its actual signed user challenge. Mock only transport
// here; the fixed mTLS peer transports have separate real database proofs.
test('hosted precompletion uses actual provider policy at each boundary and returns observation only',async()=>{
  hosted();
  process.env.APODS_ACCOUNT_REQUEST_FINGERPRINT_KEY=crypto.randomBytes(32).toString('base64url');
  const api=require('../services/unified-account-api.service.mts').UnifiedAccountApiService.methods;
  const {prepareCoordinatedSignupGrant,fingerprint:fp}=require('../services/utils/atproto-account-coordinated-signup.mts');
  const {makeHostedProviderPrecompletion}=await import('../candidates/atproto-signed-repo-proof/hosted-provider-precompletion.mjs');
  const wire=require('../services/utils/atproto-account-coordinator-client.mts');
  const params={username,email:input().email,password:'synthetic-password-only',appClientId,
    redirectUri:input().redirectUri,idempotencyKey:input().idempotencyKey};
  const account=api.normalizeAccountCreateParams(params);
  const requestFingerprint=fp({api,appClientId,redirectUri:params.redirectUri,accountParams:account,
    protocols:api.requestedProtocolsFromAccountParams(account),env:process.env});
  params.verification={method:'provider-signed',challengeToken:signedChallenge({...input(),requestFingerprint})};
  const stages=[];let policy=service(),withdraw=false,failAt;
  const ctx={params,meta:{$headers:{authorization:'Bearer '+bearer,origin:input().origin},untrusted:'not forwarded'},
    broker:{async call(action,data,opts){
      stages.push('authorize');assert.equal(action,'provider-capabilities.authorizeDurableAccountProvisioning');
      assert.deepEqual(opts.meta,{});assert.equal(opts.retries,0);assert.equal(data.password,undefined);
      return policy.authorizeDurableAccountProvisioning(data);
    }}};
  const scope=prepareCoordinatedSignupGrant({ctx,api});
  const reservationId=crypto.randomUUID(),ticket={claim:{reservationId,dataset:username}};
  const receipt={ticket,admission:{appScope:wire.appScopeForClientId(appClientId),username,
    reservationId,idempotencyKey:params.idempotencyKey,requestFingerprint}};
  const make=()=>makeHostedProviderPrecompletion({admit(){if(withdraw)throw Error('withdrawn');},
    coordinator:{async reserve({grant}){stages.push('reserve');assert.equal(grant.email,undefined);assert.equal(grant.password,undefined);
      if(failAt==='reserve')throw Error('uncertain reserve');if(failAt==='policy')policy=service({accountProvisioningEnabled:false});
      return receipt;},async consume(){stages.push('consume');if(failAt==='withdraw')withdraw=true;return {admitted:true};},close(){}},
    dataset:{async provision(value){stages.push('provision');assert.equal(value,ticket);return {outcome:'reconcile_required',observation:'present_active'};},close(){}}});
  const run=async()=>{const client=make();try{return await client.prepare({username,appClientId,authorize:scope.authorize});}finally{client.close();}};
  assert.deepEqual(await run(),{outcome:'reconcile_required',observation:'present_active',reservationId});
  assert.deepEqual(stages,['authorize','reserve','authorize','consume','authorize','provision','authorize']);
  for(const [failure,expected] of [['reserve',['authorize','reserve']],['policy',['authorize','reserve','authorize']],
    ['withdraw',['authorize','reserve','authorize','consume']]]){
    stages.length=0;policy=service();withdraw=false;failAt=failure;
    await assert.rejects(run(),e=>e?.code==='HOSTED_PRECOMPLETION_RECONCILIATION_REQUIRED');
    assert.deepEqual(stages,expected);
  }
  // Reusing the already prepared scope must not read mutated browser input.
  stages.length=0;policy=service();withdraw=false;failAt=undefined;
  ctx.params.username='claimtest-eviluser';ctx.meta.$headers.authorization='Bearer wrong';
  assert.deepEqual(await run(),{outcome:'reconcile_required',observation:'present_active',reservationId});
  stages.length=0;
  assert.throws(()=>prepareCoordinatedSignupGrant({ctx:{...ctx,params:{...params,datasetAdminTicket:{}}},api}));
  assert.equal(stages.length,0);
});

test('production capability discovery never advertises completed signup before release', () => {
  setEnvironment({ NODE_ENV: 'production' });
  assert.equal(service().buildAccountProvisioningCapability().status, 'disabled');
  hosted();
  assert.equal(service().buildAccountProvisioningCapability().status, 'disabled');
  assert.equal(authorize().allowed, true, 'precompletion grant is distinct from completed signup');
  setEnvironment({ NODE_ENV: 'test' });
  assert.equal(service().buildAccountProvisioningCapability().status, 'enabled');
  assert.equal(service({ accountProvisioningEnabled: false }).buildAccountProvisioningCapability().status, 'disabled');
});


test('native continuation reauthenticates the original normalized account and never accepts historical receipt as owner proof',async()=>{
  hosted();
  process.env.APODS_ACCOUNT_REQUEST_FINGERPRINT_KEY=crypto.randomBytes(32).toString('base64url');
  const api=require('../services/unified-account-api.service.mts').UnifiedAccountApiService.methods;
  const {fingerprint:fp}=require('../services/utils/atproto-account-coordinated-signup.mts');
  const {makeHostedNativeAccountContinuation}=await import('../candidates/atproto-signed-repo-proof/hosted-native-account-continuation.mjs');
  const {createRequire}=require('node:module');
  const bcrypt=createRequire(require.resolve('@semapps/auth'))('bcrypt');
  const params={username,email:input().email,password:'synthetic-native-password',appClientId,
    redirectUri:input().redirectUri,idempotencyKey:input().idempotencyKey};
  const account=api.normalizeAccountCreateParams(params);
  const requestFingerprint=fp({api,appClientId,redirectUri:params.redirectUri,accountParams:account,
    protocols:api.requestedProtocolsFromAccountParams(account),env:process.env});
  const challenge=signedChallenge({...input(),requestFingerprint});
  params.verification={method:'provider-signed',challengeToken:challenge};
  let policy=service(),stages=[],afterWrite=false,withdraw=false,mutate=false;
  const settlement={reservationId:crypto.randomUUID(),receiptSha256:crypto.randomBytes(32).toString('hex'),
    qualificationSha256:crypto.randomBytes(32).toString('hex')};
  const originalPassword=params.password,originalSettlement={...settlement};
  const ctx={params,meta:{$headers:{authorization:'Bearer '+bearer,origin:input().origin}},
    broker:{async call(action,data,opts){
      stages.push('authorize');assert.equal(action,'provider-capabilities.authorizeDurableAccountProvisioning');
      assert.deepEqual(opts.meta,{});assert.equal(opts.retries,0);assert.equal(data.password,undefined);
      const result=policy.authorizeDurableAccountProvisioning(data);
      if(mutate){ctx.params.password='different-password';settlement.receiptSha256='0'.repeat(64);}
      return result;
    }}};
  const resume=makeHostedNativeAccountContinuation({admit(){if(withdraw)throw Error('withdrawn');},
    writer:{async create(value){
      stages.push('write');assert.equal(value.grant.requestFingerprint,requestFingerprint);
      assert.deepEqual(value.settlement,originalSettlement);assert.equal(value.username,username);
      assert.equal(value.email,input().email);assert.equal(value.password,undefined);
      assert(await bcrypt.compare(originalPassword,value.hashedPassword));
      if(afterWrite)policy=service({accountProvisioningEnabled:false});
      return {outcome:'native_account_reserved',reservationId:originalSettlement.reservationId};
    }}});
  const denied={code:'HOSTED_NATIVE_ACCOUNT_RECONCILIATION_REQUIRED'};
  assert.deepEqual(await resume({ctx,api,settlement}),{outcome:'native_account_reserved',reservationId:settlement.reservationId});
  assert.deepEqual(stages,['authorize','authorize','write','authorize']);
  stages=[];ctx.params.password='wrong-original-password';
  await assert.rejects(resume({ctx,api,settlement}),denied);assert.deepEqual(stages,['authorize']);
  ctx.params.password=originalPassword;
  stages=[];ctx.params.verification={method:'provider-signed',challengeToken:signedChallenge({...input(),requestFingerprint},{expiresAtMs:Date.now()-1})};
  await assert.rejects(resume({ctx,api,settlement}),denied);assert.deepEqual(stages,['authorize']);
  ctx.params.verification={method:'provider-signed',challengeToken:challenge};
  stages=[];afterWrite=true;
  await assert.rejects(resume({ctx,api,settlement}),denied);assert.deepEqual(stages,['authorize','authorize','write','authorize']);
  policy=service();afterWrite=false;mutate=true;stages=[];
  assert.equal((await resume({ctx,api,settlement})).outcome,'native_account_reserved');
  assert.deepEqual(stages,['authorize','authorize','write','authorize']);
  mutate=false;withdraw=true;stages=[];
  await assert.rejects(resume({ctx,api,settlement}),denied);assert.equal(stages.length,0);
});


test('hosted identity continuation reuses auth signup sequence, exact WebID, AP and managed ATProto without account recreation or tokens',async()=>{
  hosted();
  process.env.APODS_ACCOUNT_REQUEST_FINGERPRINT_KEY=crypto.randomBytes(32).toString('base64url');
  const api=require('../services/unified-account-api.service.mts').UnifiedAccountApiService.methods;
  const {fingerprint:fp}=require('../services/utils/atproto-account-coordinated-signup.mts');
  const {makeHostedIdentityContinuation}=await import('../candidates/atproto-signed-repo-proof/hosted-native-account-continuation.mjs');
  const sha=value=>crypto.createHash('sha256').update(value).digest('hex');
  const sign=value=>{const bytes=Buffer.from(JSON.stringify(value));return JSON.stringify({
    payload:bytes.toString('base64url'),signature:crypto.sign(null,bytes,privateKey).toString('base64url')});};
  const baseFile=process.env.PAPER_STAGING_AUTHORIZATION_FILE;
  const base=JSON.parse(Buffer.from(JSON.parse(fs.readFileSync(baseFile,'utf8')).payload,'base64url'));
  base.v=2;base.postgresCaSha256=sha('disposable postgres CA identity');
  const signedBase=sign(base);fs.writeFileSync(baseFile,signedBase,{mode:0o600});
  const caFile=path.join(dir,'native-scope-ca.pem'),keyFile=path.join(dir,'native-scope-ca.key');
  require('node:child_process').execFileSync('openssl',['req','-x509','-newkey','ed25519','-nodes','-days','1',
    '-subj','/CN=Disposable native scope CA','-addext','basicConstraints=critical,CA:TRUE',
    '-addext','keyUsage=critical,keyCertSign,cRLSign','-keyout',keyFile,'-out',caFile],{stdio:'ignore'});
  fs.chmodSync(caFile,0o600);fs.unlinkSync(keyFile);
  const caPin=sha(new crypto.X509Certificate(fs.readFileSync(caFile)).raw);
  const password=crypto.randomBytes(32).toString('hex'),storageServiceId=crypto.randomUUID(),storageGenerationId=crypto.randomUUID();
  const role={v:1,mode:'hosted-native-pod-data',role:'native-pod-data',providerBaseSha256:sha(signedBase),
    storageOrigin:'https://fuseki.railway.internal:3443',storageServiceId,storageGenerationId,
    caSha256:caPin,certSha256:sha('unused disposable leaf pin'),credentialSha256:sha(password),
    notBefore:base.notBefore,expiresAt:base.expiresAt};
  const roleFile=path.join(dir,'native-scope-role.json'),credentialFile=path.join(dir,'native-scope-credential.json');
  fs.writeFileSync(roleFile,sign(role),{mode:0o600});fs.writeFileSync(credentialFile,JSON.stringify({password}),{mode:0o600});
  Object.assign(process.env,{PAPER_NATIVE_POD_AUTHORIZATION_FILE:roleFile,PAPER_NATIVE_POD_CREDENTIAL_FILE:credentialFile,PAPER_NATIVE_POD_CA_FILE:caFile});
  assert.equal(mode.isHostedStaging(),true);
  const params={username,email:input().email,password:'synthetic-native-password',profile:{displayName:'Pending Owner',summary:'Original profile'},
    appClientId,redirectUri:input().redirectUri,idempotencyKey:input().idempotencyKey};
  const account=api.normalizeAccountCreateParams(params);
  const requestFingerprint=fp({api,appClientId,redirectUri:params.redirectUri,accountParams:account,
    protocols:api.requestedProtocolsFromAccountParams(account),env:process.env});
  params.verification={method:'provider-signed',challengeToken:signedChallenge({...input(),requestFingerprint})};
  const native={outcome:'native_account_reserved',reservationId:crypto.randomUUID(),accountUri:'urn:AuthAccount:'+crypto.randomUUID()};
  const webId=origins.provider+'/'+username,did='did:plc:'+'a'.repeat(24);
  let stages=[],events=[],auth=service(),badWebid=false,badActor=false,badRepo=false,withdraw=false,failAt;
  const ctx={params,meta:{$headers:{authorization:'Bearer '+bearer,origin:input().origin},webId:'untrusted',dataset:'untrusted'},
    broker:{async call(action,data,opts){
      assert.equal(action,'provider-capabilities.authorizeDurableAccountProvisioning');
      assert.equal(data.requestFingerprint,requestFingerprint);assert.deepEqual(opts.meta,{});assert.equal(opts.retries,0);
      return auth.authorizeDurableAccountProvisioning(data);
    }}};
  const authService={settings:{atproto:{autoProvisionOnSignup:true,didMethod:'plc'}},
    logger:{error(){}},pickWebIdData(data){return data;},
    async _waitForKeyContainerWithTimeout(_ctx,id){stages.push('keys');assert.equal(id,webId);},
    broker:{async call(action,data,opts){
      stages.push(action);assert.equal(opts.retries,0);assert.equal(opts.meta.webId,undefined);assert.equal(opts.meta.dataset,undefined);
      if(action===failAt)throw Error('unknown remote outcome');
      if(action==='username-moderation.assertSafe')return true;
      if(action==='webid.createWebId'){
        assert.equal(data.nick,username);assert.equal(data.name,'Pending Owner');
        assert.equal(data.password,undefined);assert.equal(data.signupReservationId,undefined);
        if(withdraw)auth=service({accountProvisioningEnabled:false});
        return badWebid?'https://wrong.invalid/owner':webId;
      }
      if(action==='activitypub-provisioning.provisionForAccount'){
        assert.equal(data.canonicalAccountId,webId);assert.equal(data.profile.displayName,'Pending Owner');
        return {actorId:badActor?'https://wrong.invalid/owner':webId,handle:username+'@example.test'};
      }
      if(action==='atproto-provisioning.provisionForAccount'){
        assert.equal(data.activityPubActorId,webId);assert.equal(data.didMethod,'plc');assert.equal(data.requestedHandle,username);
        return {did,handle:username+'.example.test',repoInitialized:!badRepo,atprotoPdsUrl:origins.provider};
      }
      if(action==='auth.awaitBootstrapComplete')return {webId,complete:true};
      throw Error('unexpected mutation '+action);
    },async emit(name,payload,opts){stages.push('emit');events.push({name,payload,opts});}}};
  let claimed=false;
  const writer={async claim({grant,native:value}){
    stages.push('claim');assert.equal(grant.requestFingerprint,requestFingerprint);assert.deepEqual(value,native);
    if(claimed)throw Error('one-time claim consumed');claimed=true;
    return {accountData:{'@id':native.accountUri,username,email:params.email},expectedWebId:webId,reservationId:native.reservationId,
      async currentStorage(scope){assert.deepEqual(scope,{reservationId:native.reservationId,ownerWebId:webId,storageServiceId,storageGenerationId});return true;},
      async current(){},
      async attachWebId(data){stages.push('attach');assert.deepEqual(data,{accountUri:native.accountUri,webId});return {'@id':native.accountUri,username,email:params.email,webId};}};
  }};
  const ordinary=authService.broker;
  authService.broker={async call(action,data,opts){
    assert.equal(action,'username-moderation.assertSafe','ordinary broker must not dispatch native identity actions');
    return ordinary.call(action,data,opts);
  },emit(){assert.fail('ordinary broker must not dispatch registration events');}};
  let disposed=0;
  const composeNativeIdentity=async scope=>{
    assert.equal(scope.reservationId,native.reservationId);assert.equal(scope.ownerWebId,webId);
    assert.equal(scope.dataset,username);assert.equal(scope.storage.settings.mainDataset,username);
    await scope.storage.assertCurrent();
    return {call:(...args)=>ordinary.call(...args),emit:(...args)=>ordinary.emit(...args),
      async close(){disposed++;await assert.rejects(scope.storage.assertCurrent());}};
  };
  assert.throws(()=>makeHostedIdentityContinuation({writer,admit(){},authService}),{code:'HOSTED_NATIVE_ACCOUNT_RECONCILIATION_REQUIRED'});
  const run=makeHostedIdentityContinuation({writer,admit(){},authService,composeNativeIdentity});
  const denied={code:'HOSTED_NATIVE_ACCOUNT_RECONCILIATION_REQUIRED'};
  const result=await run({ctx,api,native});
  assert.equal(result.outcome,'identity_provisioned_pending_consent');assert.equal(result.webId,webId);
  assert.equal(result.activityPubActorId,webId);assert.equal(result.atprotoDid,did);assert.equal(result.atprotoRepoInitialized,true);
  assert.equal(result.token,undefined);assert.equal(result.completed,undefined);
  assert.deepEqual(stages,['username-moderation.assertSafe','claim','webid.createWebId','attach','emit','keys',
    'activitypub-provisioning.provisionForAccount','atproto-provisioning.provisionForAccount','auth.awaitBootstrapComplete']);
  assert.equal(events.length,1);assert.deepEqual(events[0].opts.meta,{webId:null,dataset:null});
  assert.equal(JSON.stringify(events).includes(params.password),false);
  assert.equal(JSON.stringify(events).includes(native.reservationId),false);
  stages=[];await assert.rejects(run({ctx,api,native}),denied);assert.deepEqual(stages,['username-moderation.assertSafe','claim']);
  const reset=()=>{claimed=false;stages=[];auth=service();badWebid=false;badActor=false;badRepo=false;withdraw=false;failAt=undefined;};
  reset();badWebid=true;await assert.rejects(run({ctx,api,native}),denied);assert.equal(stages.includes('attach'),false);
  reset();badActor=true;await assert.rejects(run({ctx,api,native}),denied);assert.equal(stages.includes('atproto-provisioning.provisionForAccount'),false);
  reset();badRepo=true;await assert.rejects(run({ctx,api,native}),denied);assert.equal(stages.includes('auth.awaitBootstrapComplete'),false);
  reset();withdraw=true;await assert.rejects(run({ctx,api,native}),denied);assert.equal(stages.includes('attach'),false);
  reset();failAt='atproto-provisioning.provisionForAccount';await assert.rejects(run({ctx,api,native}),denied);
  assert.equal(stages.filter(s=>s===failAt).length,1);
  assert.equal(stages.some(s=>/cleanup|remove|generateServerSignedToken/.test(s)),false);
  assert.equal(disposed,6,'all six admitted native scopes disposed; rejected replay opens none');
});

test('explicit native recovery requires a fresh exact signed challenge and never reenters credential creation',async()=>{
  hosted();
  process.env.APODS_ACCOUNT_REQUEST_FINGERPRINT_KEY=crypto.randomBytes(32).toString('base64url');
  const api=require('../services/unified-account-api.service.mts').UnifiedAccountApiService.methods;
  const {fingerprint:fp}=require('../services/utils/atproto-account-coordinated-signup.mts');
  const {makeHostedNativeAccountContinuation}=await import('../candidates/atproto-signed-repo-proof/hosted-native-account-continuation.mjs');
  const params={username,email:input().email,password:'synthetic-native-password',appClientId,
    redirectUri:input().redirectUri,idempotencyKey:input().idempotencyKey};
  const account=api.normalizeAccountCreateParams(params);
  const requestFingerprint=fp({api,appClientId,redirectUri:params.redirectUri,accountParams:account,
    protocols:api.requestedProtocolsFromAccountParams(account),env:process.env});
  const settlement={reservationId:crypto.randomUUID(),receiptSha256:crypto.randomBytes(32).toString('hex'),
    qualificationSha256:crypto.randomBytes(32).toString('hex')};
  const result={outcome:'native_account_reserved',reservationId:settlement.reservationId,accountUri:'urn:AuthAccount:'+crypto.randomUUID()};
  let reads=0,writes=0,withdrawAfter=false,policy=service();
  const fresh=()=>signedChallenge({...input(),requestFingerprint});
  params.verification={method:'provider-signed',challengeToken:signedChallenge({...input(),requestFingerprint},{expiresAtMs:Date.now()-1})};
  const ctx={params,meta:{$headers:{authorization:'Bearer '+bearer,origin:input().origin}},
    broker:{async call(action,data,opts){assert.equal(action,'provider-capabilities.authorizeDurableAccountProvisioning');
      assert.equal(opts.retries,0);return policy.authorizeDurableAccountProvisioning(data);}}};
  const resume=makeHostedNativeAccountContinuation({recoveryOnly:true,admit(){},writer:{
    async create(){writes++;throw Error('must not be called');},
    async recover(value){reads++;assert.equal(value.grant.requestFingerprint,requestFingerprint);
      assert.deepEqual(value.settlement,settlement);assert.equal(value.hashedPassword,undefined);
      assert.equal(value.password,undefined);
      if(withdrawAfter)policy=service({accountProvisioningEnabled:false});return result;}
  }});
  const denied={code:'HOSTED_NATIVE_ACCOUNT_RECONCILIATION_REQUIRED'};
  await assert.rejects(resume({ctx,api,settlement}),denied);assert.equal(reads,0);
  params.verification={method:'provider-signed',challengeToken:fresh()};
  assert.deepEqual(await resume({ctx,api,settlement}),result);assert.equal(reads,1);
  params.password='different-password';await assert.rejects(resume({ctx,api,settlement}),denied);assert.equal(reads,1);
  params.password='synthetic-native-password';withdrawAfter=true;
  await assert.rejects(resume({ctx,api,settlement}),denied);assert.equal(reads,2);
  assert.equal(writes,0);
});
