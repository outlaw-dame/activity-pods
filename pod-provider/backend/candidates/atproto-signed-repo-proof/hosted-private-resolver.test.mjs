import {test} from 'node:test';
import assert from 'node:assert/strict';
import {makePrivateResolver,isPrivateAddress} from './hosted-private-resolver.mjs';
const domain='paper-peer.railway.internal';
const unavailable=()=>Object.assign(Error('Private resolution refused'),{code:'PRIVATE_RESOLUTION_REFUSED'});
const denied={code:'PRIVATE_RESOLUTION_REFUSED'};
test('only RFC1918 IPv4 and unique-local IPv6 are admitted',()=>{
  for(const ip of ['10.1.1.1','172.16.1.1','172.31.1.1','192.168.1.1','fd00::1','fc00::1'])assert.equal(isPrivateAddress(ip),true);
  for(const ip of ['127.0.0.1','::1','169.254.1.1','fe80::1','::ffff:10.1.1.1','100.64.1.1','172.15.1.1','172.32.1.1','192.169.1.1','8.8.8.8',null])assert.equal(isPrivateAddress(ip),false);
});
test('reject all mixed or oversized DNS answers, select only a local address for bind',async()=>{
  for(const records of [[],[{address:'10.0.0.1'},{address:'8.8.8.8'}],
    Array.from({length:33},()=>({address:'10.0.0.1'})),[null]]){
    const resolve=makePrivateResolver({unavailable,lookup:async()=>records});
    await assert.rejects(resolve(domain),denied);
  }
  let calls=0;
  const resolve=makePrivateResolver({unavailable,lookup:async()=>{calls++;return [{address:'10.0.0.1'},{address:'10.0.0.2'}];},
    interfaces:()=>({eth0:[{address:'10.0.0.2',internal:false}]})});
  assert.equal(await resolve(domain),'10.0.0.1');
  assert.equal(await resolve(domain,true),'10.0.0.2');
  await assert.rejects(resolve('outside.example'),denied);
  assert.equal(calls,2);
  const nonlocal=makePrivateResolver({unavailable,lookup:async()=>[{address:'10.0.0.1'}],interfaces:()=>({})});
  await assert.rejects(nonlocal(domain,true),denied);
});
test('timed-out DNS work retains its slot until it settles, then capacity recovers',async()=>{
  let calls=0,release;
  const resolve=makePrivateResolver({unavailable,maxPending:1,deadlineMs:20,lookup:()=>{
    calls++;return new Promise(r=>{release=r;});
  }});
  await assert.rejects(resolve(domain),denied);
  for(let i=0;i<10;i++)await assert.rejects(resolve(domain),denied);
  assert.equal(calls,1);
  release([{address:'10.0.0.1'}]);
  await Promise.resolve();await Promise.resolve();await Promise.resolve();
  const recovered=resolve(domain);
  await Promise.resolve();
  release([{address:'10.0.0.2'}]);
  assert.equal(await recovered,'10.0.0.2');
  assert.equal(calls,2);
});
