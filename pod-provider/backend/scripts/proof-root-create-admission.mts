/**
 * Real disposable owner-Pod conditional receipt proof. No actual host/signup,
 * routes, receipt authorizing delivery, or external Add; uses the existing
 * signer and the actual same-store SPARQL transaction.
 */
import assert from 'node:assert/strict';
import { readFile, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { SigningService } from '../services/signing.service.mts';
import { rootAdmissionIdentity, mutateOwnerRootAdmissionEpoch, readOwnerRootAdmissionEpoch, observeRoutedManagedRootScope } from '../lib/activitypub-root-admission-receipt.mts';

const require = createRequire(import.meta.url);
const AS = 'https://www.w3.org/ns/activitystreams#';
const SEC = 'https://w3id.org/security#';
const NS = 'urn:apods:conversation-admission:v1:';
const GRAPH = '<urn:apods:conversation-admission:v1>';
type Resource = Record<string, unknown>;
interface Broker {
  call: (action: string, params: Resource, options?: { meta: Resource }) => Promise<unknown>;
}
interface Fixture { baseUrl: string; dataset: string }
const accountInput = ({ baseUrl, dataset }: Fixture) => {
  const actorUri = new URL(dataset, baseUrl).href + '/proof-signer';
  return { actorUri, rootUri: actorUri + '/posts/root', activityUri: actorUri + '/activities/create',
    account: { username: dataset, webId: actorUri, group: false }, baseUrl };
};
function context(broker: Broker, hook?: (action: string, params?: Resource, run?: () => Promise<unknown>) => Promise<unknown>) {
  return { params: {}, meta: {}, call: async <T = unknown,>(action: string, params?: Resource, opts?: { meta?: Resource }) => {
    const run = () => broker.call(action, params ?? {}, opts?.meta ? { meta: opts.meta } : undefined);
    return (hook ? await hook(action, params, run) : await run()) as T;
  } };
}
const signer = { ...SigningService.methods, settings: SigningService.settings };
const write = SigningService.methods._qualifyRootCreateAdmission;
const read = SigningService.methods._readRootCreateAdmission;
const display = (label: string) => console.log('ok   owner receipt: ' + label);
const expectedFile = () => process.env.ROOT_ADMISSION_PROOF_EVIDENCE || join(tmpdir(), 'apods-root-admission-proof.json');
export async function proveRootCreateAdmission(broker: Broker, fixture: Fixture, keys: {
  firstPublicKeyId: string; rotatedPublicKeyId: string
}) {
  const input = accountInput(fixture);
  const ids = rootAdmissionIdentity(input);
  assert.ok(ids);
  const { actorUri, rootUri, activityUri, baseUrl } = input;
  const { dataset } = fixture;
  let epoch = '1'.repeat(64);
  const laterEpoch = '3'.repeat(64);
  const meta = (webId: string) => ({ meta: { dataset, webId, $cache: false } });
  const update = (query: string) => broker.call('triplestore.update', { query, dataset, webId: 'system' }, meta('system'));
  const select = async (query: string) => {
    const result = await broker.call('triplestore.query', { query, dataset, webId: 'system',
      accept: 'application/sparql-results+json' }, meta('system'));
    assert.ok(Array.isArray(result));
    return result;
  };
  const insert = (value: string) => update('INSERT DATA { ' + value + ' }');
  const remove = (value: string) => update('DELETE DATA { ' + value + ' }');
  const scope = (token: string, history = ids.history) => 'GRAPH ' + GRAPH + ' { <' + ids.scopeId + '> ' +
    '<' + NS + 'owner> <' + ids.owner + '> ; <' + NS + 'root> <' + ids.root + '> ; <' + NS +
    'history> <' + history + '> ; <' + NS + 'mode> "enabled" ; <' + NS + 'epoch> "' + token + '" . }';
  // Fixture-only owner lifecycle: atomically remove the exact enabled scope
  // and retain a tombstone for this epoch. No production writer or route.
  const withdrawScope = (token: string) => update('DELETE { ' + scope(token) + ' } INSERT { GRAPH ' + GRAPH +
    ' { <' + ids.scopeId + ':withdrawn:' + token + '> <' + NS + 'scope> <' + ids.scopeId +
    '> ; <' + NS + 'epoch> "' + token + '" . } } WHERE { ' + scope(token) + ' }');
  const grant = () => broker.call('webacl.resource.addRights', { resourceUri: rootUri,
    additionalRights: { anon: { read: true } }, webId: 'system' }, meta('system'));
  const withdrawAcl = () => broker.call('webacl.resource.removeRights', { resourceUri: rootUri,
    rights: { anon: { read: true } }, webId: 'system' }, meta('system'));
  const attachment = (key: string) => '<' + actorUri + '> <' + SEC + 'assertionMethod> <' + key + '> .';
  const receiptRows = () => select('SELECT ?p ?o WHERE { GRAPH ' + GRAPH + ' { <' + ids.receiptId + '> ?p ?o . } }');
  let privateReads = 0, receiptAttempts = 0;
  let beforeCommit: (() => Promise<unknown>) | undefined;
  let loseResponse = false;
  const ctx = context(broker, async (action, params, run) => {
    assert.ok(run);
    if (action === 'keys.container.get' && params?.webId === actorUri) privateReads += 1;
    if (action === 'triplestore.update' && typeof params?.query === 'string' &&
        params.query.startsWith('INSERT { GRAPH ' + GRAPH)) {
      receiptAttempts += 1;
      await beforeCommit?.();
      const result = await run();
      if (loseResponse) { loseResponse = false; throw Error('disposable simulated lost response after actual commit'); }
      return result;
    }
    return run();
  });
  const qualify = (owner = actorUri, root = rootUri, create = activityUri) =>
    write.call(signer as unknown as ThisParameterType<typeof write>, ctx, owner, root, create);
  const readBack = (owner = actorUri, root = rootUri, create = activityUri) =>
    read.call(signer as unknown as ThisParameterType<typeof read>, ctx, owner, root, create);
  const refuse = async (label: string, error: string, expectedSecrets: number, expectedWrites: number,
    owner = actorUri, root = rootUri, create = activityUri) => {
    const a = privateReads, b = receiptAttempts;
    const result = await qualify(owner, root, create);
    assert.ok(!result.ok, label);
    if (!result.ok) assert.equal(result.error, error, label);
    assert.deepEqual(Object.keys(result).sort(), ['error', 'ok', 'retryable'], label);
    assert.equal(privateReads - a, expectedSecrets, label);
    assert.equal(receiptAttempts - b, expectedWrites, label);
    display(label);
  };
  assert.equal(process.env.SEMAPPS_HOME_URL, baseUrl, 'existing fixture owner configuration');
  await refuse('without explicit scope opt-in, no private read or write', 'NOT_OPTED_IN', 0, 0);
  await refuse('wrong owner identity refused before store receipt', 'NOT_AUTHORIZED', 0, 0, actorUri + '/wrong');
  await insert(scope(epoch, ids.history + '/foreign'));
  await refuse('wrong history opt-in rejected before proof', 'NOT_OPTED_IN', 0, 0);
  await remove(scope(epoch, ids.history + '/foreign'));
  await insert(scope(epoch));
  await refuse('different canonical Create cannot authorize this root', 'NOT_AUTHORIZED', 0, 0, actorUri, rootUri, activityUri + '-wrong');

  beforeCommit = () => withdrawScope(epoch);
  await refuse('scope withdrawn after proof before atomic write', 'CONDITION_CHANGED', 1, 1);
  assert.equal((await receiptRows()).length, 0);
  epoch = '2'.repeat(64);
  await insert(scope(epoch));
  const changedCreate = '<' + activityUri + '> <' + AS + 'summary> "added after proof" .';
  beforeCommit = () => insert(changedCreate);
  await refuse('actual stored Create changed after proof: complete RDF guard refuses', 'CONDITION_CHANGED', 1, 1);
  assert.equal((await receiptRows()).length, 0);
  await remove(changedCreate);
  beforeCommit = withdrawAcl;
  await refuse('anonymous root ACL withdrawn after proof: same atomic store refuses', 'CONDITION_CHANGED', 1, 1);
  assert.equal((await receiptRows()).length, 0);
  await grant();
  beforeCommit = async () => {
    await remove(attachment(keys.firstPublicKeyId));
    await insert(attachment(keys.rotatedPublicKeyId));
  };
  await refuse('actual assertion method rotates after proof: atomic key guard refuses', 'CONDITION_CHANGED', 1, 1);
  assert.equal((await receiptRows()).length, 0);
  await remove(attachment(keys.rotatedPublicKeyId));
  await insert(attachment(keys.firstPublicKeyId));
  const revoke = '<' + keys.firstPublicKeyId + '> <' + SEC + 'revoked> "2000-01-01T00:00:00Z"^^<http://www.w3.org/2001/XMLSchema#dateTime> .';
  beforeCommit = () => insert(revoke);
  await refuse('actual key revoked after proof: atomic key guard refuses', 'CONDITION_CHANGED', 1, 1);
  assert.equal((await receiptRows()).length, 0);
  await remove(revoke);
  beforeCommit = undefined;
  const addCollision = '<' + ids.addId + '> <' + AS + 'name> "foreign existing resource" .';
  await insert(addCollision);
  await refuse('reserved Add identity already exists: no receipt or overwrite', 'CONDITION_CHANGED', 1, 1);
  assert.equal((await receiptRows()).length, 0);
  assert.equal((await select('SELECT ?x WHERE { <' + ids.addId + '> <' + AS + 'name> ?x }')).length, 1);
  await remove(addCollision);
  const malformed = 'GRAPH ' + GRAPH + ' { <' + ids.receiptId + '> <' + NS + 'foreign> "retain" . }';
  await insert(malformed);
  await refuse('malformed receipt subject collision is not treated as an idempotent receipt', 'CONFLICT', 1, 0);
  assert.equal((await receiptRows()).length, 1);
  await remove(malformed);

  // Two independent requests each reach the same conditional update, with no
  // per-process lock. One response is lost after a genuine store update.
  let entered = 0, release: (() => void) | undefined;
  const gate = new Promise<void>(resolve => { release = resolve; });
  const timer = setTimeout(() => release?.(), 10000);
  beforeCommit = async () => { entered += 1; if (entered === 2) release?.(); await gate; };
  loseResponse = true;
  const beforeWrites = receiptAttempts;
  let pair;
  try { pair = await Promise.all([qualify(), qualify()]); }
  finally { clearTimeout(timer); beforeCommit = undefined; }
  assert.equal(entered, 2, 'both independently executed conditional insert');
  assert.equal(receiptAttempts - beforeWrites, 2);
  assert.equal(loseResponse, false, 'simulated network loss happened');
  const [a, b] = pair;
  assert.ok(a && b && a.ok && b.ok, 'valid concurrent receipts both converge');
  assert.deepEqual([a.status, b.status].sort(), ['existing', 'recorded']);
  assert.equal(a.receiptId, ids.receiptId);
  assert.equal(a.addId, ids.addId);
  assert.equal(b.receiptId, a.receiptId);
  assert.equal(b.addId, a.addId);
  assert.equal(b.createDigest, a.createDigest);
  assert.equal((await receiptRows()).length, 13, 'exactly one complete immutable receipt');
  assert.equal((await select('SELECT ?p ?o WHERE { <' + ids.addId + '> ?p ?o . }')).length, 0, 'no actual Add emitted');
  assert.equal((await select('SELECT ?p ?o WHERE { <' + ids.receiptId + '> ?p ?o . }')).length, 0, 'receipt not in public/default graph');
  display('concurrent duplicate plus uncertain update readback yields one receipt and same un-emitted Add identity');
  const beforeReplayWrites = receiptAttempts;
  const replay = await qualify();
  assert.ok(replay.ok);
  assert.equal(replay.status, 'existing');
  assert.equal(replay.createDigest, a.createDigest);
  assert.equal(receiptAttempts, beforeReplayWrites, 'ordinary persisted duplicate needs no write');
  display('subsequent exact Create retry reads existing receipt without another write');
  // Exercise the real store through a valid alternative SPARQL JSON encoding:
  // systems may return a plain xsd:string with no explicit datatype field.
  // Keep actual persisted values and query outcomes, altering only wire shape.
  const alternate = (mode: 'plain' | 'language' | 'typed') => context(broker, async (action, params, run) => {
    assert.ok(run);
    const value = await run();
    if (action !== 'triplestore.query' || typeof params?.query !== 'string' ||
        !params.query.includes(GRAPH) || !Array.isArray(value)) return value;
    return value.map(row => {
      if (!row || typeof row !== 'object') return row;
      const rewrite = (entry: unknown) => {
        if (!entry || typeof entry !== 'object' || !('value' in entry) ||
            typeof entry.value !== 'string') return entry;
        const binding = entry as Resource;
        if (binding.type !== 'literal' && binding.type !== 'typed-literal' && binding.termType !== 'Literal') return entry;
        if (mode === 'language') return { type: 'literal', value: binding.value, 'xml:lang': 'en' };
        if (mode === 'typed') return { type: 'literal', value: binding.value, datatype: 'http://www.w3.org/2001/XMLSchema#integer' };
        return { type: 'literal', value: binding.value };
      };
      return { ...row, ...('epoch' in row ? { epoch: rewrite(row.epoch) } : {}),
        ...('o' in row ? { o: rewrite(row.o) } : {}) };
    });
  });
  const readAlternate = (mode: 'plain' | 'language' | 'typed') =>
    read.call(signer as unknown as ThisParameterType<typeof read>, alternate(mode), actorUri, rootUri, activityUri);
  const qualifyAlternate = (mode: 'plain' | 'language' | 'typed') =>
    write.call(signer as unknown as ThisParameterType<typeof write>, alternate(mode), actorUri, rootUri, activityUri);
  const plain = await qualifyAlternate('plain');
  assert.ok(plain.ok && plain.status === 'existing' && plain.createDigest === a.createDigest);
  assert.deepEqual(await readAlternate('plain'), { receiptId: ids.receiptId, addId: ids.addId,
    createDigest: a.createDigest, scopeStillEnabled: true });
  assert.deepEqual(await qualifyAlternate('language'), { ok: false, error: 'NOT_OPTED_IN', retryable: false });
  assert.deepEqual(await qualifyAlternate('typed'), { ok: false, error: 'NOT_OPTED_IN', retryable: false });
  assert.equal(await readAlternate('language'), null);
  assert.equal(await readAlternate('typed'), null);
  assert.equal((await receiptRows()).length, 13, 'alternate encodings never mutate immutable receipt');
  display('plain SPARQL JSON literals accepted; language and non-string data type bindings denied');

  await insert(changedCreate);
  await refuse('same canonical Create ID with changed signed document conflicts without overwrite', 'CONFLICT', 1, 0);
  await remove(changedCreate);
  const published = await readBack();
  assert.deepEqual(published, { receiptId: ids.receiptId, addId: ids.addId, createDigest: a.createDigest, scopeStillEnabled: true });
  assert.equal(await readBack(actorUri + '/wrong'), null);
  let anonymousVisible = false;
  try {
    anonymousVisible = Boolean(await broker.call('ldp.resource.get', { resourceUri: ids.receiptId, webId: 'anon',
      accept: 'application/ld+json' }, meta('anon')));
  } catch { /* receipt is not a public LDP resource */ }
  assert.equal(anonymousVisible, false);
  display('owner historical read succeeds, wrong owner and anonymous LDP receipt read denied');
  await withdrawScope(epoch);
  await refuse('withdrawal prevents future admission attempts without deleting historical evidence', 'NOT_OPTED_IN', 0, 0);
  assert.deepEqual(await readBack(), { ...published, scopeStillEnabled: false });
  await insert(scope(epoch));
  await refuse('reinserted withdrawn epoch cannot revive historical receipt', 'NOT_OPTED_IN', 0, 0);
  assert.deepEqual(await readBack(), { ...published, scopeStillEnabled: false });
  await remove(scope(epoch));
  await insert(scope(laterEpoch));
  await refuse('new opt-in epoch cannot reuse earlier receipt as current authorization', 'CONFLICT', 1, 0);
  await withdrawScope(laterEpoch);
  assert.equal((await receiptRows()).length, 13);
  display('withdrawn receipt persists as history only, digest=' + a.createDigest);
  // Existing fixture account binding is synthetic; all lifecycle store and
  // WebACL checks are actual. Direct principal is trusted ctx metadata.
  const lifecycle = { ...ctx, meta: { webId: actorUri, dataset: 'wrong-caller-dataset' } };
  const scopeInput = { rootUri, activityUri };
  const enable = { ...scopeInput, operation: 'enable' as const, expectedEpoch: null };
  const lifecycleSecretReads = privateReads, beforeUnauthorizedWrites = receiptAttempts;
  for (const invalid of [
    { ...ctx, meta: { webId: 'anon' } },
    { ...ctx, meta: { webId: actorUri + '/foreign' } },
    { ...ctx, meta: { webId: actorUri, impersonatedUser: actorUri } }
  ]) assert.deepEqual(await mutateOwnerRootAdmissionEpoch(invalid, enable, baseUrl),
    { ok: false, error: 'NOT_AUTHORIZED' });
  assert.equal(receiptAttempts, beforeUnauthorizedWrites, 'unauthorized mutation never reaches the store write');
  assert.equal(privateReads, lifecycleSecretReads);
  display('native direct-owner lifecycle refuses anonymous, foreign and impersonated app principals');
  await withdrawAcl();
  assert.equal((await mutateOwnerRootAdmissionEpoch(lifecycle, enable, baseUrl)).ok, false);
  await grant();
  let lifecycleEntered = 0, releaseLifecycle: (() => void) | undefined;
  const lifecycleGate = new Promise<void>(resolve => { releaseLifecycle = resolve; });
  const lifecycleTimer = setTimeout(() => releaseLifecycle?.(), 10000);
  beforeCommit = async () => { lifecycleEntered += 1; if (lifecycleEntered === 2) releaseLifecycle?.(); await lifecycleGate; };
  let enabled;
  loseResponse = true;
  try {
    enabled = await Promise.all([mutateOwnerRootAdmissionEpoch(lifecycle, enable, baseUrl),
      mutateOwnerRootAdmissionEpoch(lifecycle, enable, baseUrl)]);
  } finally { clearTimeout(lifecycleTimer); beforeCommit = undefined; }
  assert.equal(lifecycleEntered, 2, 'both independently reach the owner epoch conditional update');
  assert.equal(loseResponse, false, 'owner epoch write acknowledgement was lost after actual store execution');
  assert.equal(enabled.filter(x => x.ok).length, 1);
  const current = enabled.find(x => x.ok);
  assert.ok(current?.ok && current.status === 'enabled');
  assert.equal(await readOwnerRootAdmissionEpoch(lifecycle, scopeInput, baseUrl), current.epoch);
  const removeCurrent = { ...scopeInput, operation: 'withdraw' as const, expectedEpoch: current.epoch };
  // Owner can withdraw even after the root stops being public.
  await withdrawAcl();
  const removed = await mutateOwnerRootAdmissionEpoch(lifecycle, removeCurrent, baseUrl);
  assert.deepEqual(removed, { ok: true, status: 'withdrawn', epoch: current.epoch });
  assert.equal(await readOwnerRootAdmissionEpoch(lifecycle, scopeInput, baseUrl), null);
  await grant();
  const fresh = await mutateOwnerRootAdmissionEpoch(lifecycle, enable, baseUrl);
  assert.ok(fresh.ok && fresh.status === 'enabled' && fresh.epoch !== current.epoch);
  assert.deepEqual(await mutateOwnerRootAdmissionEpoch(lifecycle, removeCurrent, baseUrl), removed);
  assert.equal(await readOwnerRootAdmissionEpoch(lifecycle, scopeInput, baseUrl), fresh.epoch);
  // This is explicitly a candidate observation, not proof verification or
  // admission. The sidecar's genuine peer proof is qualified separately.
  const remote = 'https://remote.example/bob', remoteCreate = remote + '/activities/create', remotePost = remote + '/posts/reply';
  // Generate a genuine disposable author JCS proof; the observation still
  // does not validate it or confer admission. The sidecar independently verifies.
  const multi = require('@digitalbazaar/ed25519-multikey');
  const generated = await multi.generate();
  const material = await generated.export({ publicKey: true, secretKey: true });
  const key = await multi.from({ '@context': 'https://w3id.org/security/multikey/v1', type: 'Multikey',
    id: remote + '/public-key/fixture', controller: remote, publicKeyMultibase: material.publicKeyMultibase,
    secretKeyMultibase: material.secretKeyMultibase });
  const { DataIntegrityProof } = require('@digitalbazaar/data-integrity');
  const { createSignCryptosuite } = require('@digitalbazaar/eddsa-jcs-2022-cryptosuite');
  const jsigs = require('jsonld-signatures');
  const candidate = await jsigs.sign({ '@context': [AS.slice(0, -1), 'https://w3id.org/security/data-integrity/v2'],
    id: remoteCreate, type: 'Create', actor: remote, context: ids.history, to: AS + 'Public',
    object: { id: remotePost, type: 'Note', attributedTo: remote, inReplyTo: rootUri, content: 'Disposable signed reply', to: AS + 'Public' } },
  { suite: new DataIntegrityProof({ signer: key.signer(), cryptosuite: createSignCryptosuite() }),
    purpose: new jsigs.purposes.AssertionProofPurpose(),
    documentLoader: async () => { throw Error('fixture must not crawl remote'); } }) as Resource;
  let beforeObservationRead: (() => Promise<unknown>) | undefined;
  const observationTrace: unknown[] = [];
  const readOnly = context(broker, async (action, params, run) => {
    assert.ok(run);
    assert.ok(!['triplestore.update', 'keys.container.get', 'ldp.remote.store', 'ldp.remote.get'].includes(action),
      'observation cannot write, sign or crawl remote');
    if (action === 'triplestore.query' && typeof params?.query === 'string' &&
        params.query.startsWith('SELECT ?epoch') && params.query.includes('http://joinmastodon.org/ns#canReply')) {
      await beforeObservationRead?.();
    }
    try {
      const result = await run();
      if (action === 'ldp.resource.get' || action === 'auth.account.findByWebId') {
        const r = result as Resource | null;
        observationTrace.push({ action, resourceUri: params?.resourceUri, rawKeys: r && Object.keys(r),
          id: r?.id, type: r?.type, inbox: r?.inbox, attributedTo: r?.attributedTo, inReplyTo: r?.inReplyTo,
          webId: r?.webId, username: r?.username, group: r?.group });
      } else observationTrace.push({ action, rows: Array.isArray(result) ? result.length : undefined });
      return result;
    } catch (error) {
      observationTrace.push({ action, code: (error as { code?: unknown }).code });
      throw error;
    }
  });
  const observation = { routedInboxUri: actorUri + '/inbox', transportActorUri: remote, activity: candidate, baseUrl };
  const observe = (params = observation) => observeRoutedManagedRootScope(readOnly, params);
  // Real SemApps AS compaction maps inbox to LDP; prove actual stored term,
  // not a synthetic AS alias before checking the same-snapshot scope query.
  const persistedInbox = await select('SELECT ?inbox WHERE { <' + actorUri +
    '> <http://www.w3.org/ns/ldp#inbox> ?inbox . }');
  assert.equal(persistedInbox.length, 1);
  assert.equal((persistedInbox[0] as { inbox?: { value?: unknown } })?.inbox?.value, actorUri + '/inbox');
  assert.equal((await select('SELECT ?inbox WHERE { <' + actorUri + '> <' + AS + 'inbox> ?inbox . }')).length, 0);
  const expectedObservation = { ownerUri: actorUri, rootUri, rootCreateUri: activityUri, historyUri: ids.history,
    parentUri: rootUri, activityUri: remoteCreate, objectUri: remotePost, authorUri: remote, epoch: fresh.epoch };
  const observed = await observe();
  // On failure only, disclose the disposable public shape/step counts; never proof material.
  assert.deepEqual(observed, expectedObservation, JSON.stringify({
    trace: observationTrace, candidate: { id: candidate.id, type: candidate.type, actor: candidate.actor,
      context: candidate.context, to: candidate.to, object: candidate.object,
      proof: { type: (candidate.proof as Resource)?.type, cryptosuite: (candidate.proof as Resource)?.cryptosuite,
        proofPurpose: (candidate.proof as Resource)?.proofPurpose, verificationMethod: (candidate.proof as Resource)?.verificationMethod } }
  }));
  assert.equal(await observe({ ...observation, routedInboxUri: baseUrl + 'inbox' }), null);
  assert.equal(await observe({ ...observation, routedInboxUri: actorUri + '/foreign/inbox' }), null);
  assert.equal(await observe({ ...observation, transportActorUri: remote + '/other' }), null);
  assert.equal(await observe({ ...observation, activity: { ...candidate, context: ids.history + '/wrong' } }), null);
  assert.equal(await observe({ ...observation, activity: { ...candidate, object: { ...(candidate.object as Resource), inReplyTo: rootUri + '/invented' } } }), null);
  const nonCanonicalInbox = '<' + actorUri + '> <' + AS + 'inbox> <' + actorUri + '/foreign/inbox> .';
  await insert(nonCanonicalInbox);
  assert.equal(await observe(), null, 'ambiguous noncanonical AS inbox alias cannot grant scope');
  await remove(nonCanonicalInbox);
  display('routed observation exact persisted LDP inbox owner, current root Create, immediate parent and epoch; no shared/foreign/context claim');
  const policyTriple = '<' + rootUri + '> <http://joinmastodon.org/ns#canReply> <' + AS + 'Public> .';
  await insert(policyTriple);
  assert.equal(await observe(), null, 'explicit reply policy awaits existing approval qualification, not bypassed');
  await remove(policyTriple);
  beforeObservationRead = () => insert(policyTriple);
  assert.equal(await observe(), null, 'actual reply policy changed after root read: same snapshot denies');
  beforeObservationRead = undefined;
  await remove(policyTriple);
  beforeObservationRead = withdrawAcl;
  assert.equal(await observe(), null, 'actual root ACL changed after root read: same snapshot denies');
  beforeObservationRead = undefined;
  await grant();
  assert.deepEqual(await observe(), expectedObservation);
  display('routed scope refuses explicit policy and in-flight policy/root ACL changes without writes or secret reads');

  assert.equal((await mutateOwnerRootAdmissionEpoch(lifecycle,
    { ...removeCurrent, expectedEpoch: fresh.epoch }, baseUrl)).ok, true);
  assert.equal(await readOwnerRootAdmissionEpoch(lifecycle, scopeInput, baseUrl), null);
  assert.equal(await observe(), null, 'withdrawn current epoch prevents observation');
  assert.equal((await receiptRows()).length, 13, 'lifecycle does not rewrite historical receipt');
  assert.equal(privateReads, lifecycleSecretReads, 'owner lifecycle never reads a signing key');
  await writeFile(expectedFile(), JSON.stringify({ digest: a.createDigest, epochs: [current.epoch, fresh.epoch] }), { mode: 0o600 });
  display('native lifecycle concurrent enable selects one epoch; withdrawal survives privacy change; stale retry never withdraws new epoch');
}

/** Called with a fresh broker after replacement of the actual store container;
 * no reset, opt-in or signature, and no writes through the read method. */
export async function verifyRootCreateAdmissionAfterRestart(broker: Broker, fixture: Fixture) {
  const input = accountInput(fixture);
  const ids = rootAdmissionIdentity(input);
  assert.ok(ids);
  const priorBase = process.env.SEMAPPS_HOME_URL;
  process.env.SEMAPPS_HOME_URL = fixture.baseUrl;
  let mutations = 0;
  const ctx = context(broker, async (action, _params, run) => {
    assert.ok(run);
    if (action === 'triplestore.update' || action === 'keys.container.get') mutations += 1;
    return run();
  });
  try {
    const readBack = (owner = input.actorUri) => read.call(signer as unknown as ThisParameterType<typeof read>,
      ctx, owner, input.rootUri, input.activityUri);
    const stored = await readBack();
    assert.ok(stored);
    assert.equal(stored.receiptId, ids.receiptId);
    assert.equal(stored.addId, ids.addId);
    const expected = JSON.parse(await readFile(expectedFile(), 'utf8')) as { digest: string; epochs: string[] };
    assert.equal(stored.createDigest, expected.digest, 'exact previously observed canonical receipt digest');
    assert.equal(expected.epochs.length, 2);
    for (const epoch of expected.epochs) {
      assert.match(epoch, /^[0-9a-f]{64}$/u);
      const rows = await broker.call('triplestore.query', { query: 'SELECT ?epoch WHERE { GRAPH ' + GRAPH +
        ' { <' + ids.scopeId + ':withdrawn:' + epoch + '> <' + NS + 'scope> <' + ids.scopeId +
        '> ; <' + NS + 'epoch> ?epoch . } }', dataset: fixture.dataset, webId: 'system',
        accept: 'application/sparql-results+json' });
      assert.ok(Array.isArray(rows) && rows.length === 1);
      assert.equal(rows[0]?.epoch?.value, epoch, 'exact prior epoch remains withdrawn after store replacement');
    }
    assert.equal(stored.scopeStillEnabled, false);
    assert.equal(await readBack(input.actorUri + '/wrong'), null);
    const denied = await write.call(signer as unknown as ThisParameterType<typeof write>,
      ctx, input.actorUri, input.rootUri, input.activityUri);
    assert.deepEqual(denied, { ok: false, error: 'NOT_OPTED_IN', retryable: false });
    assert.equal(await readOwnerRootAdmissionEpoch({ ...ctx, meta: { webId: input.actorUri } },
      { rootUri: input.rootUri, activityUri: input.activityUri }, fixture.baseUrl), null);
    assert.equal(mutations, 0, 'no secret read or write during restart readback and withdrawn retry');
    display('fresh broker/replaced store recovers exact withdrawn historical owner receipt without secret/write, digest=' + stored.createDigest);
  } finally {
    if (priorBase === undefined) delete process.env.SEMAPPS_HOME_URL;
    else process.env.SEMAPPS_HOME_URL = priorBase;
  }
}
