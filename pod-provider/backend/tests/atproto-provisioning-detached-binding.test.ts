/**
 * A binding whose linked external ATProto account was detached (account
 * linking retired) is "managed, no DID, no keys". Provisioning must treat it
 * as a fresh account it may provision, not refuse it as an incomplete
 * identity; a genuinely half-made identity is still refused.
 */
const { AtprotoProvisioningService: serviceDefinition } = require('../services/core/atproto-provisioning.mts');

const WEB_ID = 'https://pod.example/alice';
const PDS = 'https://pod.example';

function detachedBinding(extra = {}) {
  return {
    canonicalAccountId: WEB_ID,
    webId: WEB_ID,
    activityPubActorId: WEB_ID,
    activityPubHandle: 'alice@pod.example',
    atprotoDid: null,
    atprotoHandle: null,
    atprotoSource: 'local',
    atprotoManaged: true,
    atprotoPdsUrl: null,
    atSigningKeyRef: null,
    atRotationKeyRef: null,
    status: 'pending',
    repoInitialized: false,
    repoRootCid: null,
    repoRev: null,
    repoProjectionFence: null,
    ...extra
  };
}

/** An identity binding, as identitybindings stores it. */
type Binding = Record<string, unknown>;

function createHarness(initialBinding: Binding | null) {
  let binding = initialBinding;
  let keyCount = 0;
  // Each call the action made: its name and its Moleculer call parameters.
  const calls: [action: string, params: unknown][] = [];
  const ctx = {
    params: { canonicalAccountId: WEB_ID, webId: WEB_ID, didMethod: 'web' },
    call: jest.fn(async (action, params) => {
      calls.push([action, params]);
      if (action === 'identitybindings.getByCanonicalAccountId') return binding;
      if (action === 'keys.generateSecp256k1Key') {
        keyCount += 1;
        return { keyRef: `key-${keyCount}` };
      }
      if (action === 'identitybindings.upsert') {
        const defined = Object.fromEntries(Object.entries(params).filter(([, v]) => v !== undefined));
        binding = { ...(binding || {}), ...defined };
        return binding;
      }
      throw new Error(`unexpected call ${action}`);
    })
  };
  const service = {
    ...serviceDefinition.methods,
    settings: { ...serviceDefinition.settings, plcSubmissionEnabled: false },
    logger: { info: jest.fn(), warn: jest.fn() },
    _resolveLocalPdsUrl: () => PDS,
    resolveHandle: jest.fn(async () => 'alice.pod.example'),
    createDidWeb: jest.fn(async () => 'did:web:alice.pod.example'),
    createPlcDid: jest.fn(async () => {
      throw new Error('not used');
    }),
    initializeRepoState: jest.fn(async () => {
      binding = { ...binding, repoInitialized: true, repoRootCid: 'bafyreiroot', repoRev: '3rev' };
    }),
    verifyProvisionedState: jest.fn(async () => {})
  };
  const run = () => serviceDefinition.actions.provisionForAccount.handler.call(service, ctx);
  return { run, calls, service, current: () => binding };
}

describe('atproto-provisioning with a detached (unprovisioned) binding', () => {
  const savedEnv = process.env.NODE_ENV;
  beforeAll(() => {
    process.env.NODE_ENV = 'test';
  });
  afterAll(() => {
    process.env.NODE_ENV = savedEnv;
  });

  test('provisions it like a new account and keeps its ActivityPub fields', async () => {
    const { run, calls, current } = createHarness(detachedBinding());
    const result = await run();
    expect(result).toMatchObject({
      did: 'did:web:alice.pod.example',
      handle: 'alice.pod.example',
      atSigningKeyRef: 'key-1',
      atRotationKeyRef: 'key-2',
      atprotoPdsUrl: PDS,
      repoInitialized: true
    });
    expect(calls.filter(([a]) => a === 'keys.generateSecp256k1Key')).toHaveLength(2);
    expect(current()).toMatchObject({
      atprotoSource: 'local',
      atprotoManaged: true,
      status: 'active',
      activityPubHandle: 'alice@pod.example',
      activityPubActorId: WEB_ID
    });
  });

  test('a half-made identity (handle, no DID) is still refused as incomplete', async () => {
    const { run, calls } = createHarness(detachedBinding({ atprotoHandle: 'alice.pod.example' }));
    await expect(run()).rejects.toMatchObject({ type: 'ATPROTO_PROVISIONING_INCOMPLETE', code: 503 });
    expect(calls.filter(([a]) => a === 'keys.generateSecp256k1Key')).toHaveLength(0);
  });

  test('keys without a DID are still refused as incomplete', async () => {
    const { run } = createHarness(detachedBinding({ atSigningKeyRef: 'k1', atRotationKeyRef: 'k2' }));
    await expect(run()).rejects.toMatchObject({ type: 'ATPROTO_PROVISIONING_INCOMPLETE' });
  });

  test('_isUnprovisionedManagedBinding recognises only the managed, empty shape', () => {
    const is = (b: Binding | null) => serviceDefinition.methods._isUnprovisionedManagedBinding(b);
    expect(is(detachedBinding())).toBe(true);
    expect(is(detachedBinding({ status: null }))).toBe(true);
    expect(is(null)).toBe(false);
    expect(is(detachedBinding({ atprotoSource: 'external' }))).toBe(false);
    expect(is(detachedBinding({ atprotoManaged: false }))).toBe(false);
    expect(is(detachedBinding({ atprotoDid: 'did:plc:x' }))).toBe(false);
    expect(is(detachedBinding({ atprotoHandle: 'a.example' }))).toBe(false);
    expect(is(detachedBinding({ atSigningKeyRef: 'k' }))).toBe(false);
    expect(is(detachedBinding({ atRotationKeyRef: 'k' }))).toBe(false);
    expect(is(detachedBinding({ repoInitialized: true }))).toBe(false);
    expect(is(detachedBinding({ repoProjectionFence: '3' }))).toBe(false);
    expect(is(detachedBinding({ status: 'suspended' }))).toBe(false);
    expect(is(detachedBinding({ status: 'deactivated' }))).toBe(false);
  });
});

describe('identity projection of a detached binding', () => {
  test('reads as an account with no ATProto identity yet', () => {
    const {
      InternalIdentityProjectionService: projection
    } = require('../services/internal-identity-projection.service.mts');
    const { InternalIdentityChangesService: changes } = require('../services/internal-identity-changes.service.mts');
    for (const normalize of [projection.methods.normalize, changes.methods.normalize]) {
      const out = normalize.call(
        { normalizeStatus: projection.methods.normalizeStatus },
        detachedBinding({ createdAt: 'c', updatedAt: 'u' })
      );
      expect(out).toMatchObject({
        atprotoDid: null,
        atprotoHandle: null,
        atprotoSource: 'local',
        atprotoManaged: true,
        status: 'pending',
        repo: { initialized: false, rootCid: null, rev: null }
      });
    }
  });
});
