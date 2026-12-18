'use strict';
// Production-mode NEGATIVE acceptance; no real account, database or signing
// secrets. The middleware must close unscoped inherited data actions even
// when an internal broker caller spoofs privileged metadata.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const { ServiceBroker } = require('moleculer');
const { AccountEnrollmentMiddleware: AccountEnrollment } = require('../middlewares/account-enrollment.mts');

if (process.env.CI !== 'true' || process.env.NODE_ENV !== 'production')
  throw Error('Raw account closure proof requires isolated production CI mode');

test('closed production refuses all generic write and direct identity creation routes', async () => {
  const generic = ['insert','update','remove','create','attachWebId'];
  const attempts = [];
  const owner = 'https://provider.example/users/legacy';
  const actions = Object.fromEntries(generic.map(name => [name,{
    handler() {attempts.push(name);return {accepted:true};}
  }]));
  actions.findByWebId = {handler(ctx) {
    assert.deepEqual(ctx.meta,{});
    assert.equal(ctx.params.webId,owner);
    return {webId:owner,username:'legacy'};
  }};
  actions.updateAccountSettings = {handler() {
    attempts.push('settings');
    return {changed:true};
  }};
  actions.setPassword = {handler() {
    attempts.push('setPassword');
    return {changed:true};
  }};
  const broker=new ServiceBroker({
    logger:false,cacher:false,middlewares:[AccountEnrollment()]
  });
  broker.createService({name:'auth.account',actions});
  try{
    await broker.start();
    for (const name of generic) {
      await assert.rejects(
        broker.call('auth.account.'+name,{
          id:'urn:AuthAccount:unscoped',webId:owner,
          password:'untrusted',signupReservationId:'spoofed'
        },{meta:{
          isSystemCall:true,webId:owner,dataset:'attacker-dataset'
        }}),
        {type:'ACCOUNT_UNSCOPED_IDENTITY_WRITE_DENIED'}
      );
    }
    assert.deepEqual(attempts,[],'no direct identity write can run');
    const prior=process.env.NODE_ENV;
    process.env.NODE_ENV='test';
    try{
      // The production boundary is captured when middleware is created:
      // changing environment at runtime cannot unlock existing brokers.
      await assert.rejects(broker.call('auth.account.update',{
        id:'urn:AuthAccount:unscoped',webId:owner
      }),{type:'ACCOUNT_UNSCOPED_IDENTITY_WRITE_DENIED'});
    }finally{process.env.NODE_ENV=prior;}
    assert.deepEqual(attempts,[]);
    // Legacy approved account operations remain supported. Only the
    // unscoped generic actions and closed-signup create/attach are denied.
    assert.deepEqual(await broker.call('auth.account.updateAccountSettings',{
      currentPassword:'legacy',email:'example@invalid.test'
    },{meta:{webId:owner}}),{changed:true});
    assert.deepEqual(await broker.call('auth.account.setPassword',{
      webId:owner,password:'legacy'
    }),{changed:true});
    assert.deepEqual(attempts,['settings','setPassword']);
  }finally{await broker.stop();}
});

test('a released provider lets its own local auth.signup make the account, and nothing else', async () => {
  const writes = [];
  let released = true;
  const actions = Object.fromEntries(['insert','update','remove','create','attachWebId'].map(name => [name,{
    handler() {writes.push(name);return {'@id':'urn:AuthAccount:new',username:'newcomer'};}
  }]));
  const broker=new ServiceBroker({
    logger:false,cacher:false,middlewares:[AccountEnrollment({signupReleased:()=>released})]
  });
  broker.createService({name:'auth.account',actions});
  broker.createService({name:'auth',actions:{
    async signup(ctx) {
      const account=await ctx.call('auth.account.create',{username:'newcomer',password:'x'});
      await ctx.call('auth.account.attachWebId',{accountUri:account['@id'],webId:'https://provider.example/newcomer'});
      if (ctx.params.rollBack) await ctx.call('auth.account.remove',{id:account['@id']});
      // The generic writes stay closed even inside the signup.
      for (const name of ['insert','update'])
        await assert.rejects(ctx.call('auth.account.'+name,{id:account['@id']}),
          {type:'ACCOUNT_UNSCOPED_IDENTITY_WRITE_DENIED'});
      return account;
    }
  }});
  // Any other service, even one that claims to be the signup in metadata, stays closed.
  broker.createService({name:'other',actions:{
    async tryCreate(ctx) {
      return ctx.call('auth.account.create',{username:'intruder'},{meta:{caller:'auth.signup',isSystemCall:true}});
    }
  }});
  try{
    await broker.start();
    await broker.call('auth.signup',{rollBack:true});
    assert.deepEqual(writes,['create','attachWebId','remove']);
    writes.length=0;
    for (const name of ['create','attachWebId','remove','insert','update'])
      await assert.rejects(broker.call('auth.account.'+name,{}),{type:'ACCOUNT_UNSCOPED_IDENTITY_WRITE_DENIED'});
    await assert.rejects(broker.call('other.tryCreate'),{type:'ACCOUNT_UNSCOPED_IDENTITY_WRITE_DENIED'});
    // Work the signup leaves running after it has answered is outside it.
    let late;
    released=true;
    const lateBroker=new ServiceBroker({
      logger:false,cacher:false,middlewares:[AccountEnrollment({signupReleased:()=>true})]
    });
    lateBroker.createService({name:'auth.account',actions:{create(){writes.push('late-create');return {};}}});
    lateBroker.createService({name:'auth',actions:{signup() {
      late=new Promise(resolve=>setTimeout(resolve,20)).then(()=>lateBroker.call('auth.account.create',{}));
      return true;
    }}});
    await lateBroker.start();
    try{
      await lateBroker.call('auth.signup');
      await assert.rejects(late,{type:'ACCOUNT_UNSCOPED_IDENTITY_WRITE_DENIED'});
    }finally{await lateBroker.stop();}
    assert.deepEqual(writes,[]);
    // A provider that is not released (or no longer is) refuses inside the signup too.
    released=false;
    await assert.rejects(broker.call('auth.signup',{}),{type:'ACCOUNT_UNSCOPED_IDENTITY_WRITE_DENIED'});
    assert.deepEqual(writes,[]);
  }finally{await broker.stop();}
});
