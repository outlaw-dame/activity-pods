import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import https from 'node:https';
import os from 'node:os';
import fs from 'node:fs/promises';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import transportLoader from '../../utils/paper-hosted-helper-transport.mts';
import { makeHostedDatasetProvisioner, makeHostedFusekiRequest, isPrivateFusekiAddress } from './hosted-fuseki-provisioning.mjs';
import { signScopedDatasetClaim } from './dataset-claim-codec.mjs';

const origin='https://provider.up.railway.app';
const keys=crypto.generateKeyPairSync('ed25519');
const dataset='claimtest-abcdefgh';
function ticket() {
  const now=Date.now(), id=crypto.randomUUID();
  return signScopedDatasetClaim({version:1,issuer:origin+'/provider',
    audience:'urn:activitypods:dataset-admin:v1',dataset,ownerWebid:origin+'/'+dataset,
    reservationId:id,nonce:id,issuedAtMs:now,expiresAtMs:now+60000},keys.privateKey,origin);
}
function setup({initial='not_found',loseAck=false}={}) {
  let present=initial, admitted=false, revoked=false, posts=0, reads=0;
  const config={credentials:{claimIssuerPublicKey:keys.publicKey},
    authorization:{origins:{provider:origin},expiresAt:Math.floor(Date.now()/1000)+300},
    assertCurrent(){if(revoked)throw Error('withdrawn');}};
  const authority={async consume(){if(admitted)return 'reconcile_required';admitted=true;return 'admitted';},
    async assertClaimCurrent(){return admitted&&!revoked;}};
  const request=async ({dataset:name,assembler,assertClaimCurrent})=>{
    assert.equal(name,dataset);
    await assertClaimCurrent();
    if(assembler===undefined){reads++;return present;}
    posts++; assert.equal(assembler,'secure '+dataset);
    present='present_active';
    if(loseAck)throw Error('lost ACK');
    return 'acknowledged';
  };
  const open=()=>makeHostedDatasetProvisioner({config,authority,request,template:'secure {dataset}',closeAuthority:async()=>{}});
  return {open,counts:()=>({posts,reads}),revoke:()=>{revoked=true;}};
}
test('only first durable admission can dispatch, replay across process instances only observes',async()=>{
  const s=setup(),t=ticket(),a=s.open(),b=s.open();
  const results=await Promise.all([a.provision(t),b.provision(t)]);
  assert(results.every(x=>x.outcome==='reconcile_required'));
  assert.equal(s.counts().posts,1);
  await a.close();await b.close();
  assert.deepEqual(await s.open().provision(t),{outcome:'reconcile_required',observation:'present_active'});
  assert.equal(s.counts().posts,1);
});
test('lost create acknowledgment cannot be retried or converted to account success',async()=>{
  const s=setup({loseAck:true}),t=ticket();
  await assert.rejects(s.open().provision(t),{code:'HOSTED_DATASET_RECONCILIATION_REQUIRED'});
  assert.deepEqual(await s.open().provision(t),{outcome:'reconcile_required',observation:'present_active'});
  assert.equal(s.counts().posts,1);
});
test('preexisting active or inactive datasets never adopted, forged and withdrawn claims never dispatch',async()=>{
  for(const initial of ['present_active','present_inactive']){
    const s=setup({initial}),t=ticket();
    assert.deepEqual(await s.open().provision(t),{outcome:'reconcile_required',observation:initial});
    await assert.rejects(s.open().provision({...t,signature:'A'.repeat(86)}));
    s.revoke();
    await assert.rejects(s.open().provision(t));
    assert.equal(s.counts().posts,0);
  }
});
test('rejects accessors and extra fields before SQL or network side effects',async()=>{
  const s=setup(),t=ticket();
  let invoked=0;
  const getter={claim:t.claim,get signature(){invoked++;return t.signature;}};
  const claim={...t.claim};
  Object.defineProperty(claim,'dataset',{enumerable:true,get(){invoked++;return dataset;}});
  for(const bad of [getter,{...t,claim},{...t,extra:true},
    {...t,claim:{...t.claim,extra:true}},{...t,[Symbol('extra')]:true}]){
    await assert.rejects(s.open().provision(bad),{code:'HOSTED_DATASET_RECONCILIATION_REQUIRED'});
    assert.deepEqual(s.counts(),{posts:0,reads:0});
  }
  assert.equal(invoked,0);
  assert.equal((await s.open().provision(t)).outcome,'reconcile_required');
  assert.equal(s.counts().posts,1);
});
test('private destination address classification denies loopback, mapped, link-local and public addresses',()=>{
  for(const ip of ['10.1.2.3','172.16.0.1','192.168.1.2','fd12::1','fc00::1'])assert.equal(isPrivateFusekiAddress(ip),true);
  for(const ip of ['127.0.0.1','::1','::ffff:10.1.2.3','169.254.169.254','fe80::1','172.32.0.1','8.8.8.8','0.0.0.0','::'])assert.equal(isPrivateFusekiAddress(ip),false);
});

test('pinned private HTTPS request sends no credentials or mutation after failed admission', {timeout:20000}, async()=>{
  const address=Object.values(os.networkInterfaces()).flat().find(x=>x&&!x.internal&&x.family==='IPv4'&&isPrivateFusekiAddress(x.address))?.address;
  assert(address,'CI requires a private interface for this network proof');
  const dir=await fs.mkdtemp(path.join(os.tmpdir(),'paper-fuseki-https-'));
  let server;
  const domain='fuseki.railway.internal';
  const file=name=>path.join(dir,name);
  const openssl=args=>execFileSync('openssl',args,{stdio:'ignore'});
  const digest=pem=>crypto.createHash('sha256').update(new crypto.X509Certificate(pem).raw).digest('hex');
  try {
    openssl(['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=Test CA',
      '-addext','basicConstraints=critical,CA:TRUE','-keyout',file('ca.key'),'-out',file('ca.pem')]);
    openssl(['req','-new','-newkey','rsa:2048','-nodes','-subj','/CN='+domain,
      '-keyout',file('server.key'),'-out',file('server.csr')]);
    await fs.writeFile(file('server.ext'),'basicConstraints=critical,CA:FALSE\nsubjectAltName=DNS:'+domain+'\nextendedKeyUsage=serverAuth\n');
    openssl(['x509','-req','-in',file('server.csr'),'-CA',file('ca.pem'),'-CAkey',file('ca.key'),
      '-set_serial','1','-days','1','-extfile',file('server.ext'),'-out',file('server.pem')]);
    await fs.chmod(file('ca.pem'),0o600);
    const ca=await fs.readFile(file('ca.pem')),cert=await fs.readFile(file('server.pem'));
    let calls=0,posts=0, mode='normal', current=true;
    server=https.createServer({key:await fs.readFile(file('server.key')),cert},(req,res)=>{
      calls++;
      assert.equal(req.headers.authorization,'Basic '+Buffer.from('probe:secret').toString('base64'));
      if(req.method==='POST'){
        posts++;assert.equal(req.url,'/$/datasets');req.resume();
        req.on('end',()=>{res.writeHead(201);res.end();});return;
      }
      assert.equal(req.url,'/$/datasets/'+dataset);
      if(mode==='redirect'){res.writeHead(302,{location:'https://outside.example'});res.end();return;}
      if(mode==='oversize'){res.writeHead(200,{'content-type':'application/json'});res.end('x'.repeat(17000));return;}
      if(mode==='wrong-name'){res.writeHead(200,{'content-type':'application/json'});res.end(JSON.stringify({'ds.name':'/other','ds.state':true,'ds.services':[]}));return;}
      if(mode==='retry'){res.writeHead(503);res.end();return;}
      res.writeHead(200,{'content-type':'application/json'});
      res.end(JSON.stringify({'ds.name':'/'+dataset,'ds.state':true,'ds.services':[]}));
    });
    await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,address,resolve);});
    const config={credentials:{fusekiAdminUsername:'probe',fusekiAdminPassword:'secret'},
      authorization:{role:'dataset-admin',fuseki:'https://'+domain+':'+server.address().port,
        fusekiTls:{caSha256:digest(ca),certSha256:digest(cert)}},
      assertCurrent(){if(!current)throw Error('withdrawn');}};
    const env={PAPER_HELPER_TRANSPORT_FILE:file('ca.pem')};
    const transport=transportLoader.loadHostedFusekiTransport(config,env);
    const lookup=async()=>[{address,family:4}];
    const request=makeHostedFusekiRequest({config,transport,lookup});
    const assertClaimCurrent=async()=>{if(!current)throw Error('withdrawn');};
    assert.equal(await request({dataset,assertClaimCurrent}),'present_active');
    assert.equal(await request({dataset,assembler:'test',assertClaimCurrent}),'acknowledged');
    assert.equal(posts,1);
    mode='retry';assert.equal(await request({dataset,assertClaimCurrent}),'read_retryable');
    for(const next of ['redirect','oversize','wrong-name']){
      mode=next;await assert.rejects(request({dataset,assertClaimCurrent}),{code:'HOSTED_DATASET_RECONCILIATION_REQUIRED'});
    }
    const before=calls;
    const mixed=makeHostedFusekiRequest({config,transport,lookup:async()=>[{address,family:4},{address:'8.8.8.8',family:4}]});
    await assert.rejects(mixed({dataset,assertClaimCurrent}));
    const wrong=transportLoader.loadHostedFusekiTransport({...config,authorization:{...config.authorization,
      fusekiTls:{...config.authorization.fusekiTls,certSha256:'a'.repeat(64)}}},env);
    await assert.rejects(makeHostedFusekiRequest({config,transport:wrong,lookup})({dataset,assembler:'test',assertClaimCurrent}));
    await assert.rejects(request({dataset,assembler:'test',assertClaimCurrent:async()=>{throw Error('SQL scope withdrawn');}}));
    current=false;
    await assert.rejects(request({dataset,assembler:'test',assertClaimCurrent}));
    assert.equal(calls,before);
    assert.equal(posts,1);
  } finally {
    if(server){server.closeAllConnections();await new Promise(resolve=>server.close(resolve));}
    await fs.rm(dir,{recursive:true,force:true});
  }
});
