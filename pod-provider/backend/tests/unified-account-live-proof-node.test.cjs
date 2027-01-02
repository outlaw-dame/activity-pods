'use strict';
const {test} = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {run, origin, validateIdentity, readEnrollmentFile} = require('../scripts/unified-account-live-proof.ts');

const username='proof-abcdefgh1234';
const did='did:plc:abcdefghijklmnopqrstuvwx';
const handle=username+'.example.test';
const args={confirmed:'confirmed-disposable',username,email:username+'@example.test',
 password:'synthetic-password-fixture-only',enrollment:{appClientId:'fixture-app',redirectUri:'https://example.test/return',
 bearer:'synthetic-bearer',origin:'https://example.test',idempotencyKey:'fixture-unique-1234',verification:{method:'provider-signed',challengeToken:'fixture'}}};
function identity(base) {
 const webId=base+'/'+username+'/profile/card#me';
 return {canonicalAccountId:webId,webId,solid:{webId},activitypub:{actorId:webId,handle:'@'+username+'@127.0.0.1',inbox:base+'/'+username+'/inbox',outbox:base+'/'+username+'/outbox'},
 atproto:{did,handle,repoInitialized:true,atprotoPdsUrl:base},provisioning:{state:'completed'}};
}
async function fixture(t, fault) {
 const calls=[];let posted;
 const server=http.createServer(async(req,res)=>{
  const u=new URL(req.url,'http://127.0.0.1');
  calls.push([req.method,u.pathname]);
  const chunks=[];for await(const c of req)chunks.push(c);
  const body=chunks.length?JSON.parse(Buffer.concat(chunks)):null;
  const base='http://127.0.0.1:'+server.address().port,created=identity(base);
  let value;
  if(u.pathname==='/api/accounts/create'){
   assert.equal(body.username,username);assert.equal(req.headers['idempotency-key'],args.enrollment.idempotencyKey);
   if(fault==='uncertain'){res.writeHead(503);res.end('{}');return;}
   value=created;if(fault==='precompletion')value.provisioning.state='reconcile_required';
  }else if(u.pathname.endsWith('/profile/card'))value={id:created.webId,preferredUsername:username,inbox:created.activitypub.inbox,outbox:created.activitypub.outbox};
  else if(u.pathname==='/.well-known/webfinger')value={links:[{rel:'self',href:created.webId}]};
  else if(u.pathname==='/xrpc/com.atproto.identity.resolveHandle')value={did:fault==='wrong-did'?'did:plc:wrong':did};
  else if(u.pathname==='/xrpc/com.atproto.server.createSession')value={did,handle,accessJwt:'synthetic-access'};
  else if(u.pathname==='/xrpc/com.atproto.repo.createRecord'){assert.equal(req.headers.authorization,'Bearer synthetic-access');posted=body.record;value={uri:'at://'+did+'/app.bsky.feed.post/test',cid:'fixture-cid'};}
  else if(u.pathname==='/xrpc/com.atproto.repo.getRecord')value={uri:'at://'+did+'/app.bsky.feed.post/test',cid:'fixture-cid',value:posted};
  else {res.writeHead(404);res.end('{}');return;}
  res.setHeader('Content-Type','application/json');res.end(JSON.stringify(value));
 });
 await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));t.after(()=>new Promise(resolve=>{server.closeAllConnections();server.close(resolve);}));
 return {base:'http://127.0.0.1:'+server.address().port,calls};
}
test('requires explicit loopback disposable scope',async()=>{
 assert.throws(()=>origin('https://example.com'));
 assert.throws(()=>origin('http://127.0.0.1@evil.test'));
 await assert.rejects(run({...args,base:'http://127.0.0.1',confirmed:''}));
});
test('requires completed consistent identity, never accepts precompletion',()=>{
 const base='http://127.0.0.1:3000',created=identity(base);
 created.provisioning.state='reconcile_required';assert.throws(()=>validateIdentity(created,username,base));
});
test('one enrollment, real HTTP contract, AP discovery and AT write/read without identity seeding',async t=>{
 const f=await fixture(t);
 const result=await run({...args,base:f.base});
 assert.equal(result.ok,true);assert.equal(result.apWriteAndRemoteFederation,false);
 assert.equal(f.calls.filter(([m,p])=>m==='POST'&&p==='/api/accounts/create').length,1);
 assert.equal(f.calls.length,7);
});
for(const fault of ['uncertain','precompletion','wrong-did'])test('fails closed without replay: '+fault,async t=>{
 const f=await fixture(t,fault);
 await assert.rejects(run({...args,base:f.base}));
 assert.equal(f.calls.filter(([m,p])=>m==='POST'&&p==='/api/accounts/create').length,1);
 assert.ok(!f.calls.some(([,p])=>p.endsWith('/createRecord')));
});


test('approved enrollment file must be private, bounded, regular and not a symlink', t=>{
 const dir=fs.mkdtempSync(path.join(os.tmpdir(),'paper-enrollment-'));
 t.after(()=>fs.rmSync(dir,{recursive:true,force:true}));
 const file=path.join(dir,'enrollment.json');
 const {username,email,password,enrollment}=args;
 const value={username,email,password,enrollment};
 fs.writeFileSync(file,JSON.stringify(value),{mode:0o600});
 assert.deepEqual(readEnrollmentFile(file),value);
 fs.chmodSync(file,0o644);assert.throws(()=>readEnrollmentFile(file));
 fs.chmodSync(file,0o600);
 const link=path.join(dir,'link.json');fs.symlinkSync(file,link);assert.throws(()=>readEnrollmentFile(link));
 assert.throws(()=>readEnrollmentFile(dir));
 assert.throws(()=>readEnrollmentFile('relative.json'));
 fs.writeFileSync(file,JSON.stringify({...value,unexpected:true}));assert.throws(()=>readEnrollmentFile(file));
 fs.writeFileSync(file,' '.repeat(1024*1024));assert.throws(()=>readEnrollmentFile(file));
});
