import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createRequire } from 'node:module';
import { signStoredPublicRootCreateProof } from '../lib/activitypub-stored-create-proof.mts';

const require = createRequire(import.meta.url);
const AS = 'https://www.w3.org/ns/activitystreams';
const PUB = AS + '#Public';
const BASE = 'https://pods.example/';
const ACTOR = BASE + 'alice';
const ROOT = ACTOR + '/posts/root';
const CREATE = ACTOR + '/activities/create';
const PUBLIC_KEY = ACTOR + '/public-key/key';
const PRIVATE_KEY = ACTOR + '/key/key';
type RecordValue = Record<string, unknown>;
const input = { actorUri: ACTOR, rootUri: ROOT, activityUri: CREATE,
  baseUrl: BASE, account: { webId: ACTOR, username: 'alice', group: false } };

async function fixture() {
  const { KeysService } = require('@semapps/crypto') as {
    KeysService: { actions: { generateEd25519Key: { handler: () => Promise<RecordValue> } } }
  };
  const generated = await KeysService.actions.generateEd25519Key.handler();
  const other = await KeysService.actions.generateEd25519Key.handler();
  const publicKey: RecordValue = { id: PUBLIC_KEY, type: 'Multikey', controller: ACTOR, owner: ACTOR,
    publicKeyMultibase: generated.publicKeyMultibase };
  const privateKey: RecordValue = { ...publicKey, id: PRIVATE_KEY, 'rdfs:seeAlso': PUBLIC_KEY,
    secretKeyMultibase: generated.secretKeyMultibase };
  const root: RecordValue = { '@context': AS, id: ROOT, type: 'Note', attributedTo: ACTOR,
    to: PUB, content: 'public local root' };
  const activity: RecordValue = { '@context': AS, id: CREATE, type: 'Create', actor: ACTOR,
    object: ROOT, context: ROOT + '/context/history', to: PUB };
  const actor: RecordValue = { '@context': AS, type: 'Person', id: ACTOR, assertionMethod: [PUBLIC_KEY] };
  const state = { root, activity, actor, publicKey, privateKey, keyPresent: true, rootReadable: true, activityReadable: true,
    privateReads: 0, afterSecret: undefined as undefined | (() => void) };
  const ctx = { call: async (name: string, params: RecordValue, options?: { meta: RecordValue }) => {
    if (name === 'triplestore.query') {
      assert.equal(params.dataset, 'alice');
      assert.equal(params.webId, 'system');
      return String(params.query).includes('SELECT DISTINCT ?outbox')
        ? [{ outbox: { value: ACTOR + '/outbox' }, activity: { value: CREATE } }]
        : state.keyPresent ? [{ publicKey: { value: PUBLIC_KEY }, privateKey: { value: PRIVATE_KEY }, binding: { value: 'valid' } }] : [];
    }
    assert.equal(options?.meta.dataset, 'alice');
    assert.equal(options?.meta.$cache, false);
    if (name === 'ldp.resource.get') {
      assert.equal(params.webId, 'anon');
      assert.equal(options?.meta.webId, 'anon');
      if (params.resourceUri === ROOT && state.rootReadable) return structuredClone(state.root);
      if (params.resourceUri === CREATE && state.activityReadable) return structuredClone(state.activity);
      if (params.resourceUri === ACTOR) return structuredClone(state.actor);
      throw Object.assign(new Error('denied'), { code: 403 });
    }
    assert.equal(name, 'keys.container.get');
    if (params.resourceUri === PUBLIC_KEY) {
      assert.equal(params.webId, 'anon');
      return structuredClone(state.publicKey);
    }
    assert.equal(params.resourceUri, PRIVATE_KEY);
    assert.equal(params.webId, ACTOR);
    assert.equal(options?.meta.webId, ACTOR);
    state.privateReads += 1;
    const result = structuredClone(state.privateKey);
    state.afterSecret?.();
    return result;
  } };
  return { state, ctx, other };
}

test('real proof crypto signs the exact public stored-shaped Create without exporting a key', async () => {
  const f = await fixture();
  const result = await signStoredPublicRootCreateProof(f.ctx, input);
  assert.ok(result.ok, result.ok ? '' : result.error);
  assert.equal(f.state.privateReads, 1);
  assert.equal(result.activity.id, CREATE);
  const document = { ...result.activity };
  delete document.proof;
  assert.deepEqual(document, { ...f.state.activity, '@context': [AS, 'https://w3id.org/security/data-integrity/v2'] });
  assert.equal(JSON.stringify(result.activity).includes('secretKeyMultibase'), false);
  assert.equal(typeof result.activity.proof, 'object');
});
test('nonpublic or mismatched actual root/Create identity denies before secret access', async () => {
  const f = await fixture();
  const refused = async (override = input) => {
    const result = await signStoredPublicRootCreateProof(f.ctx, override);
    assert.equal(result.ok, false);
    assert.deepEqual(Object.keys(result).sort(), ['error', 'ok', 'retryable']);
    assert.equal(f.state.privateReads, 0);
  };
  await refused({ ...input, activityUri: CREATE + '-other' });
  f.state.root.to = ACTOR;
  await refused();
  f.state.root.to = PUB;
  f.state.rootReadable = false;
  await refused();
  f.state.rootReadable = true;
  f.state.activityReadable = false;
  await refused();
  f.state.activityReadable = true;
  f.state.actor.assertionMethod = [];
  await refused();
  f.state.actor.assertionMethod = [PUBLIC_KEY];
  f.state.publicKey.controller = ACTOR + '-different';
  await refused();
});
test('rotation, ACL loss or mismatched key during actual crypto denies and never emits a proof', async () => {
  for (const change of ['rotation', 'root ACL', 'secret mismatch', 'canonical future expiry'] as const) {
    const f = await fixture();
    if (change === 'rotation') f.state.afterSecret = () => { f.state.keyPresent = false; };
    if (change === 'root ACL') f.state.afterSecret = () => { f.state.rootReadable = false; };
    if (change === 'secret mismatch') f.state.privateKey.secretKeyMultibase = f.other.secretKeyMultibase;
    if (change === 'canonical future expiry') f.state.publicKey['https://w3id.org/security#expiration'] = '2099-01-01T00:00:00Z';
    const result = await signStoredPublicRootCreateProof(f.ctx, input);
    assert.equal(result.ok, false, change);
    assert.deepEqual(Object.keys(result).sort(), ['error', 'ok', 'retryable']);
    assert.equal(f.state.privateReads, change === 'canonical future expiry' ? 0 : 1);
  }
});
