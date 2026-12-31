import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { rootAdmissionIdentity } from '../lib/activitypub-root-admission-receipt.mts';
import { deriveManagedBirthIdentity, matchesManagedBirthPointers } from '../lib/activitypub-managed-birth-identity.mts';

const baseUrl='https://provider.example/terms/';
const owner=`${baseUrl}owner`,root=`${owner}/posts/root`,create=`${owner}/activities/create`;
const input={actorUri:owner,rootUri:root,activityUri:create,baseUrl,account:{username:'owner',webId:owner,group:false}};
const old=rootAdmissionIdentity(input);
const proposed=deriveManagedBirthIdentity(input);
assert.ok(old);assert.ok(proposed);
const ordinaryNote={id:root,type:'Note',attributedTo:owner,context:proposed.posts,contextHistory:old.history};
const ordinaryCreate={id:create,type:'Create',actor:owner,object:root,context:old.history};
const managedNote={...ordinaryNote,contextHistory:proposed.managedHistory};
const managedCreate={...ordinaryCreate,context:proposed.managedHistory};

test('same canonical root identity derives structurally separate versioned managed vs existing f228 scope/history/receipt IDs; no old identity mutation',()=>{
  assert.equal(proposed.ordinaryHistory,old.history);
  assert.notEqual(proposed.managedHistory,old.history);
  assert.notEqual(proposed.scopeId,old.scopeId);
  assert.notEqual(proposed.birthReceiptId,old.receiptId);
  assert.notEqual(proposed.rootAddId,old.addId);
  assert.equal(proposed.mode,'managed-container-v2');
  // Exact official context bytes from SWF mirror, not an arbitrary alias.
  const contextBytes=readFileSync(new URL('../tests/fixtures/fep-171b-conversation-context.json',import.meta.url));
  const blob=createHash('sha1').update(`blob ${contextBytes.length}\0`).update(contextBytes).digest('hex');
  assert.equal(blob,'dbb763892eb4d341ce32ac5b36c5b1fed23a78e6');
  assert.deepEqual(JSON.parse(contextBytes.toString())['@context'].contextHistory,{'@id':'https://w3id.org/fep/171b/contextHistory','@type':'@id'});
  assert.deepEqual(deriveManagedBirthIdentity(input),proposed);
  assert.deepEqual(rootAdmissionIdentity(input),old);
  const different=deriveManagedBirthIdentity({...input,activityUri:`${owner}/activities/other`});
  assert.ok(different);assert.notEqual(different.birthReceiptId,proposed.birthReceiptId);
  assert.equal(different.scopeId,proposed.scopeId);
  assert.notEqual(different.draftRoot,proposed.draftRoot);
  assert.notEqual(different.draftCreate,proposed.draftCreate);
  assert.ok(proposed.draftRoot.startsWith(`${owner}/managed-private-staging/draft-note-`));
  assert.ok(proposed.draftCreate.startsWith(`${owner}/managed-private-staging/draft-create-`));
});

test('pure managed birth pointer relation never treats ordinary old root/history/Create as managed',()=>{
  // This only qualifies pointer relation, not authenticated birth consent.
  assert.equal(matchesManagedBirthPointers(proposed,managedNote,managedCreate),true);
  assert.equal(matchesManagedBirthPointers(proposed,ordinaryNote,ordinaryCreate),false);
  assert.equal(matchesManagedBirthPointers(proposed,managedNote,ordinaryCreate),false);
  assert.equal(matchesManagedBirthPointers(proposed,ordinaryNote,managedCreate),false);
  assert.equal(matchesManagedBirthPointers(proposed,{...managedNote,contextHistory:undefined},managedCreate),false);
  assert.equal(matchesManagedBirthPointers(proposed,{...managedNote,context:old.history},managedCreate),false);
  assert.equal(matchesManagedBirthPointers(proposed,{...managedNote,inReplyTo:root},managedCreate),false);
  assert.equal(matchesManagedBirthPointers(proposed,managedNote,{...managedCreate,actor:`${baseUrl}foreign`}),false);
  assert.equal(matchesManagedBirthPointers(proposed,{...managedNote,'https://w3id.org/fep/f228#contextHistory':old.history},managedCreate),false);
  assert.equal(matchesManagedBirthPointers(proposed,{...managedNote,'https://w3id.org/fep/171b/contextHistory':proposed.managedHistory},managedCreate),false);
  assert.equal(matchesManagedBirthPointers(proposed,managedNote,{...managedCreate,'as:context':old.history}),false);
  assert.equal(matchesManagedBirthPointers(proposed,{...managedNote,'@context':{contextHistory:'https://wrong.example/history'}},managedCreate),false);
  assert.equal(matchesManagedBirthPointers({...proposed,scopeId:old.scopeId},managedNote,managedCreate),false);
  assert.equal(matchesManagedBirthPointers({...proposed,birthReceiptId:old.receiptId},managedNote,managedCreate),false);
});

test('foreign/group/colliding resources cannot derive a managed owner-Pod identity',()=>{
  assert.equal(deriveManagedBirthIdentity({...input,account:{...input.account,group:true}}),null);
  assert.equal(deriveManagedBirthIdentity({...input,account:{...input.account,username:'foreign'}}),null);
  assert.equal(deriveManagedBirthIdentity({...input,rootUri:`${baseUrl}foreign/posts/root`}),null);
  assert.equal(deriveManagedBirthIdentity({...input,activityUri:'https://remote.example/create'}),null);
  assert.equal(deriveManagedBirthIdentity({...input,activityUri:proposed.managedHistory}),null);
  assert.equal(deriveManagedBirthIdentity({...input,activityUri:proposed.ordinaryHistory}),null);
  assert.equal(deriveManagedBirthIdentity({...input,activityUri:proposed.posts}),null);
  assert.equal(deriveManagedBirthIdentity({...input,rootUri:`${root}/`}),null);
});
