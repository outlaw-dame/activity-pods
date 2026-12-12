'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const crypto = require('node:crypto');
const policy = require('../utils/atproto-managed-repo-proof-policy.mts');
const { requireWithStubs } = require('./support/require-with-stubs.cjs');

const webId = 'https://paper.example.org/users/alice';
const did = 'did:plc:abcdefghijklmnopqrstuvwx';
const pds = 'https://pds.paper.example.org';
const handle = 'alice.paper.example.org';
const rootCid = 'bafyre' + 'b'.repeat(53);
const commitCid = 'bafyre' + 'a'.repeat(53);
const rev = '3jzfcijpj2z2a';
const proof = { verified: true, accountId: webId, did, pdsOrigin: pds,
  rootCid, commitCid, rev, outboxStatus: 'pending' };
const capability = 'candidate_' + 'x'.repeat(48);

class MoleculerError extends Error {
  constructor(message, code, type) { super(message); this.code = code; this.type = type; }
}
// The service is loaded with stand-ins for its imports, and any other import
// fails, as the vm sandbox this test used before did (crypto is a Node built-in).
const provisioningStubs = {
  moleculer: { Errors: { MoleculerError } },
  '../../utils/atproto-managed-repo-proof-policy.mts': policy,
  '../../utils/atproto-plc-directory-policy.mts': require('../utils/atproto-plc-directory-policy.mts'),
  // The real release-mode check: no hosted-staging authorization here, so production stays locked.
  '../../utils/paper-release-mode.js': require('../utils/paper-release-mode.js'),
  // Routes repository calls to the owning atproto-repo shard; here it records them.
  '../../lib/atproto-repo/repo-router.mts': {
    callRepo: (broker, caller, action, params) => caller.call(`atproto-repo.${action}`, params, { nodeID: 'repo-0' })
  }
};
function service() {
  const { AtprotoProvisioningService: schema } = requireWithStubs(
    path.resolve(__dirname, '../services/core/atproto-provisioning.mts'), provisioningStubs);
  return { ...schema.methods, actions: schema.actions, settings: {}, broker: {},
    _resolveLocalPdsUrl: () => pds, _signingCallMeta: () => ({}) };
}
async function env(values, fn) {
  const original = Object.fromEntries(Object.keys(values).map(k => [k, process.env[k]]));
  try {
    for (const [k,v] of Object.entries(values)) {
      if (v === undefined) delete process.env[k]; else process.env[k] = v;
    }
    return await fn();
  } finally {
    for (const [k,v] of Object.entries(original)) {
      if (v === undefined) delete process.env[k]; else process.env[k] = v;
    }
  }
}
const enabled = { NODE_ENV:'test', ATPROTO_REPO_PROOF_DISPOSABLE:'confirmed',
  APODS_ATPROTO_REQUIRE_VERIFIED_REPO:'true',
  APODS_ATPROTO_MANAGED_REPO_CAPABILITY:capability };
function binding() {
  return { webId, activityPubActorId:webId, atprotoDid:did,
    atprotoHandle:handle, atprotoSource:'local', atprotoManaged:true,
    atprotoPdsUrl:pds, repoInitialized:true, repoRootCid:rootCid, repoRev:rev,
    atSigningKeyRef:'commit-ref', atRotationKeyRef:'rotation-ref' };
}
test('raw signup input cannot hide an existing identity behind protocol overrides', () => {
  const source = fs.readFileSync(path.resolve(__dirname,
    '../services/unified-account-api.service.js'), 'utf8');
  const moduleMock = { exports: {} };
  const factory = vm.runInNewContext('(function(require,module){\n' + source + '\n})',
    { process, URL, Buffer, console, setTimeout, clearTimeout });
  factory(name => {
    if (name === 'crypto') return crypto;
    if (name === 'moleculer') return { Errors: { MoleculerError } };
    if (name === './utils/atproto-account-coordinated-signup') {
      return { coordinatedDisposableSignup: async () => {
        throw Error('Coordinator must not execute in normalization-only test');
      } };
    }
    if (name === '../utils/unified-identity-policy.mts') {
      return require('../utils/unified-identity-policy.mts');
    }
    // The signed hosted-staging authority; it opens nothing without a
    // verified authorization, and this test runs without one.
    if (name === '../utils/paper-release-mode') {
      return require('../utils/paper-release-mode');
    }
    throw Error('Unexpected API dependency ' + name);
  }, moduleMock);
  const methods = moduleMock.exports.methods;
  const base = { username:'alice', password:'local_fixture_password',
    protocols:{ atproto:{enabled:true}, activitypub:{enabled:true}, solid:{enabled:true} } };
  for(const shadow of [
    { atproto:{ existingDid:did } },
    { activitypub:{ activityPubActorId:webId } },
    { solid:{ existingWebId:webId } },
    { atproto:{ force:true } }
  ]) {
    assert.throws(() => methods.normalizeAccountCreateParams({ ...base, ...shadow }),
      e => e.type === 'UNIFIED_ACCOUNT_NEW_ONLY' && e.code === 400);
  }
  const accepted = methods.normalizeAccountCreateParams(base);
  assert.equal(accepted.atproto.enabled,true);
  assert.equal(accepted.protocols,undefined);
});

test('structured proof is scoped and strips unknown fields', () => {
  const clean = policy.requireVerifiedManagedRepoProof({
    canonicalAccountId:webId, did, expectedPdsOrigin:pds,
    proof:{ ...proof, extraneous:'not-persisted' }
  });
  assert.equal(clean.extraneous, undefined);
  assert.equal(Object.isFrozen(clean), true);
  for(const bad of [
    null, { ...proof, verified:false }, { ...proof, did:'did:plc:'+'z'.repeat(24) },
    { ...proof, pdsOrigin:'https://elsewhere.example.org' },
    { ...proof, commitCid:'placeholder' }, { ...proof, rev:'0' },
    { ...proof, outboxStatus:'blocked' }
  ]) assert.throws(() => policy.requireVerifiedManagedRepoProof({
    canonicalAccountId:webId, did, expectedPdsOrigin:pds, proof:bad
  }), e => e.code === 'ATPROTO_REPO_PROOF_INVALID');
});
test('production never permits disposable repository bridge', async () => {
  await env({...enabled, NODE_ENV:'production'}, async () => {
    let calls=0; const ctx={call:async()=>{calls++;}};
    await assert.rejects(service().initializeRepoState(ctx,
      {canonicalAccountId:webId,did,handle}), e=>e.type==='ATPROTO_PDS_REPOSITORY_NOT_READY');
    assert.equal(calls,0);
    // A caller invoking the Moleculer service directly must not create a
    // key or PLC genesis while the public signup release fuse is closed.
    await assert.rejects(service().actions.provisionForAccount.handler({
      params: { canonicalAccountId:webId, webId: webId, didMethod:'plc' },
      call: async () => { calls++; throw Error('identity mutation attempted'); }
    }), e => e.type === 'ATPROTO_PDS_REPOSITORY_NOT_READY' && e.code === 503);
    assert.equal(calls,0);
    await assert.rejects(service().verifyProvisionedState(ctx,
      {canonicalAccountId:webId, binding:binding(), didMethod:'plc'}),
      e=>e.type==='ATPROTO_PDS_REPOSITORY_NOT_READY');
    assert.equal(calls,0);
  });
});
test('missing provider capability refuses before binding write', async () => {
  await env({...enabled, APODS_ATPROTO_MANAGED_REPO_CAPABILITY:undefined}, async () => {
    let calls=0; const ctx={call:async()=>{calls++;}};
    await assert.rejects(service().initializeRepoState(ctx,
      {canonicalAccountId:webId,did,handle}), e=>e.type==='ATPROTO_REPO_PROOF_UNAVAILABLE');
    assert.equal(calls,0);
  });
});
test('bound signed repository is verified, sanitized and rechecked after write', async () => {
  await env(enabled, async () => {
    let persisted, checks=0;
    const ctx={call:async (action,params,options)=>{
      if(action==='atproto-managed-repository.bootstrapAndVerify') {
        assert.equal(options.meta.providerRepoCapability,capability);
        return {...proof,extra:'not-persisted'};
      }
      if(action==='identitybindings.upsertRepoBootstrap'){persisted=params;return {};}
      if(action==='atproto-managed-repository.verifyReady'){checks++;return proof;}
      if(action==='signing.getAtprotoPublicKey') return {};
      throw Error('Unexpected '+action);
    }};
    const methods=service();
    const state=await methods.initializeRepoState(ctx,{canonicalAccountId:webId,did,handle});
    assert.equal(state.rootCid,rootCid);
    assert.equal(persisted.canonicalAccountId, webId);
    assert.equal(persisted.did, did);
    assert.equal(persisted.handle, handle);
    assert.equal(persisted.repoInitialized, true);
    assert.equal(persisted.rootCid, rootCid);
    assert.equal(persisted.rev, rev);
    assert.equal(Object.keys(persisted).length, 6, 'no unverified fields persisted');
    await methods.verifyProvisionedState(ctx,{canonicalAccountId:webId,binding:binding(),didMethod:'plc'});
    assert.equal(checks,1);
    await assert.rejects(methods.verifyProvisionedState(ctx,{
      canonicalAccountId:webId,binding:{...binding(),repoRootCid:commitCid},didMethod:'plc'
    }),e=>e.type==='ATPROTO_REPO_BINDING_MISMATCH');
  });
});
test('untrusted signed repository response does not write a ready binding', async () => {
  await env(enabled, async () => {
    for (const bogus of [null, { ...proof, verified:false },
      { ...proof, pdsOrigin:'https://other.example.org' },
      { ...proof, rootCid:'bafyreigenesisplaceholder' }]) {
      let writes = 0;
      const request={call:async action => {
        if(action==='atproto-managed-repository.bootstrapAndVerify') return bogus;
        if(action==='identitybindings.upsertRepoBootstrap') writes++;
        throw Error('unexpected action');
      }};
      await assert.rejects(service().initializeRepoState(request,
        {canonicalAccountId:webId,did,handle}),
        e => e.type==='ATPROTO_REPO_PROOF_INVALID');
      assert.equal(writes,0,'untrusted proof must not become signed repo state');
    }
  });
});
test('ordinary development bootstrap creates the real genesis repository, never a placeholder', async () => {
  await env({NODE_ENV:'test',APODS_ATPROTO_REQUIRE_VERIFIED_REPO:undefined},async()=>{
    const calls=[];
    const state=await service().initializeRepoState({
      call:async(action,params,options)=>{
        calls.push(action);
        if(action==='atproto-repo.createRepo'){
          assert.equal(options.nodeID,'repo-0');
          assert.deepEqual(params,{did,canonicalAccountId:webId,handle});
          return {did,cid:rootCid,rev,created:true};
        }
        assert.equal(action,'identitybindings.upsertRepoBootstrap');
        assert.equal(params.rootCid,rootCid);
        assert.equal(params.rev,rev);
        return {};
      }
    },{canonicalAccountId:webId,did,handle});
    assert.deepEqual(calls,['atproto-repo.createRepo','identitybindings.upsertRepoBootstrap']);
    assert.equal(state.fixtureOnly,undefined);
    assert.equal(state.rootCid,rootCid);
  });
});
