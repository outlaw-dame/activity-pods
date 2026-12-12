import {test} from 'node:test';
import assert from 'node:assert/strict';
import {makeHostedPeerClient,listenHostedPeer} from './hosted-peer-https.mjs';
const denied={code:'HOSTED_PEER_TRANSPORT_UNAVAILABLE'};
test('fixed channels and roles cannot be crossed',async()=>{
  const issuer={role:'coordinator',assertCurrent(){}};
  assert.throws(()=>makeHostedPeerClient('unknown',issuer),denied);
  assert.throws(()=>makeHostedPeerClient('coordinator',issuer),denied);
  assert.throws(()=>makeHostedPeerClient('dataset',{role:'provider',channel:'coordinator',assertCurrent(){}}),denied);
  await assert.rejects(listenHostedPeer('coordinator',{role:'coordinator',channel:'coordinator',assertCurrent(){}},{reserve(){}}),denied);
  const peer=makeHostedPeerClient('issuer',issuer);
  await assert.rejects(peer.request('provision',{}),denied);
  peer.close();
  await assert.rejects(peer.request('issue',{}),denied);
});
