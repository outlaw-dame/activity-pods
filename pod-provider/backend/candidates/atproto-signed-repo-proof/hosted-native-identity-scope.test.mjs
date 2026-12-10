import {test} from 'node:test';
import assert from 'node:assert/strict';
import {withHostedNativeIdentityScope,makeHostedIdentityContinuation} from './hosted-native-account-continuation.mjs';
import {openHostedNativeProviderRuntime} from './hosted-native-provider-runtime.mjs';
const owner='https://provider.example/claimtest-abcdefgh',username='claimtest-abcdefgh',email='example@example.test';
const claim={reservationId:'4b5eeae3-d913-4e93-81d3-6bab6d809ee9',expectedWebId:owner,accountData:{username,email}};
function fixture(){
  const calls=[],closes=[];
  let admitted=true,storageCurrent=true;
  const storage={settings:{mainDataset:username},async assertCurrent(){if(!storageCurrent)throw Error('storage withdrawn');},
    async close(){closes.push('storage');storageCurrent=false;}};
  const options={claim,storage,async checkpoint(){if(!admitted)throw Error('grant withdrawn');},
    async compose(scope){
      assert.equal(scope.reservationId,claim.reservationId);assert.equal(scope.ownerWebId,owner);
      assert.equal(scope.dataset,username);assert.equal(scope.storage,storage);
      assert.equal(scope.claim,undefined);
      return {async call(...args){calls.push(args);return 'result';},
        async emit(...args){calls.push(args);},async close(){closes.push('scope');}};
    }};
  return {options,calls,closes,withdraw(){admitted=false;},withdrawStorage(){storageCurrent=false;}};
}
test('missing composition refused before opening provider writers or native claim',async()=>{
  await assert.rejects(openHostedNativeProviderRuntime(),{code:'HOSTED_NATIVE_PROVIDER_RUNTIME_REFUSED'});
  assert.throws(()=>makeHostedIdentityContinuation({writer:{claim(){throw Error('must not claim');}},admit(){},
    authService:{pickWebIdData(){},_waitForKeyContainerWithTimeout(){},broker:{call(){}}}}),
    {code:'HOSTED_NATIVE_ACCOUNT_RECONCILIATION_REQUIRED'});
});
test('only exact native operations, fresh scope, clean metadata and awaited event are admitted',async()=>{
  const f=fixture();let retained;
  assert.equal(await withHostedNativeIdentityScope(f.options,async ctx=>{
    retained=ctx;
    await assert.rejects(ctx.call('triplestore.update',{dataset:username}));
    await assert.rejects(ctx.call('webid.createWebId',{nick:'claimtest-otheruser'},{meta:{isSignup:true}}));
    await assert.rejects(ctx.call('auth.awaitBootstrapComplete',{webId:'https://other.example/user'}));
    await assert.rejects(ctx.call('activitypub-provisioning.provisionForAccount',{webId:owner,canonicalAccountId:'wrong'}));
    await assert.rejects(ctx.call('atproto-provisioning.provisionForAccount',{webId:owner,canonicalAccountId:owner,activityPubActorId:'wrong'}));
    await assert.rejects(ctx.emit('auth.registered',{webId:owner,accountData:{username,webId:owner}},{meta:{webId:null,dataset:null}}));
    assert.equal(f.calls.length,0);
    assert.equal(await ctx.call('webid.createWebId',{nick:username},{retries:10,meta:{isSignup:true,webId:'wrong',dataset:'settings',secret:'no'}}),'result');
    assert.deepEqual(f.calls[0][2],{timeout:30000,retries:0,meta:{skipObjectsWatcher:true,isSignup:true}});
    await ctx.emit('auth.registered',{webId:owner,accountData:{username,webId:owner},profileData:{nick:username,email}},
      {meta:{webId:null,dataset:null,secret:'no'}});
    assert.deepEqual(f.calls[1][2],{meta:{webId:null,dataset:null}});
    return 'done';
  }),'done');
  assert.deepEqual(f.closes,['storage','scope']);
  await assert.rejects(retained.call('auth.awaitBootstrapComplete',{webId:owner}));
  assert.equal(f.calls.length,2);
});
test('scope withdrawal before dispatch and after an ambiguous side effect is terminal',async()=>{
  const f=fixture();
  await assert.rejects(withHostedNativeIdentityScope(f.options,async ctx=>{
    f.withdrawStorage();
    await ctx.call('auth.awaitBootstrapComplete',{webId:owner});
  }),/storage withdrawn/);
  assert.equal(f.calls.length,0);assert.deepEqual(f.closes,['storage','scope']);
  const g=fixture(),compose=g.options.compose;
  g.options.compose=async scope=>{
    const native=await compose(scope),call=native.call;
    native.call=async(...args)=>{const result=await call(...args);g.withdraw();return result;};
    return native;
  };
  await assert.rejects(withHostedNativeIdentityScope(g.options,ctx=>ctx.call('auth.awaitBootstrapComplete',{webId:owner})),/grant withdrawn/);
  assert.equal(g.calls.length,1);assert.deepEqual(g.closes,['storage','scope']);
});
test('failed composition or mismatched original dataset disposes transport without dispatch',async()=>{
  const f=fixture();f.options.compose=async()=>{throw Error('composition failure');};
  await assert.rejects(withHostedNativeIdentityScope(f.options,()=>{throw Error('must not execute');}),/composition failure/);
  assert.deepEqual(f.closes,['storage']);
  const g=fixture();g.options.storage.settings.mainDataset='settings';
  await assert.rejects(withHostedNativeIdentityScope(g.options,()=>{throw Error('must not execute');}));
  assert.equal(g.calls.length,0);assert.deepEqual(g.closes,['storage']);
});
