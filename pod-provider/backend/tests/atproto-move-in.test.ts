'use strict';

// An account that moves here with its DID (lib/atproto-move-in.mts): what provisioning does at the start and at the end
// of the move, what the account may sign meanwhile, and reading the identity log of an account from Bluesky's first months.

let mockHostedStaging = false;
jest.mock('../utils/paper-release-mode.mts', () => ({
  ...jest.requireActual('../utils/paper-release-mode.mts'),
  isHostedStagingProvider: () => mockHostedStaging
}));
const { Secp256k1Keypair }: typeof import('@atproto/crypto') = require('@atproto/crypto');
const {
  AtprotoProvisioningService
}: typeof import('../services/core/atproto-provisioning.mts') = require('../services/core/atproto-provisioning.mts');
const {
  AtprotoPlcIdentityService
}: typeof import('../services/atproto-plc-identity.service.mts') = require('../services/atproto-plc-identity.service.mts');
const { SigningService } = require('../services/signing.service.mts');
const {
  didForGenesisOperation,
  plcOperationBytes,
  plcOperationCid,
  validatePlcAuditLog
}: typeof import('../lib/atproto-plc-log.mts') = require('../lib/atproto-plc-log.mts');

const WEB_ID = 'https://pod.example/alice';
const PDS = 'https://pod.example';
const OLD_PDS = 'https://old.example';

type Binding = Record<string, unknown>;
type Keypair = Awaited<ReturnType<typeof Secp256k1Keypair.create>>;

async function signed(op: object, key: Keypair) {
  return { ...op, sig: Buffer.from(await key.sign(plcOperationBytes(op))).toString('base64url') };
}

function entry(did: string, operation: object) {
  return { did, operation, cid: plcOperationCid(operation), nullified: false, createdAt: '2024-05-01T00:00:00.000Z' };
}

/** An identity made at the old server, and a way to point it here. */
async function identity() {
  const rotation = await Secp256k1Keypair.create();
  const oldCommit = await Secp256k1Keypair.create();
  const operation = (commitKey: string, endpoint: string, prev: string | null) => ({
    type: 'plc_operation',
    rotationKeys: [rotation.did()],
    verificationMethods: { atproto: commitKey },
    alsoKnownAs: ['at://alice.example.com'],
    services: { atproto_pds: { type: 'AtprotoPersonalDataServer', endpoint } },
    prev
  });
  const genesis = await signed(operation(oldCommit.did(), OLD_PDS, null), rotation);
  const did = didForGenesisOperation(genesis);
  const log = [entry(did, genesis)];
  return {
    did,
    log,
    async point(commitKey: string, endpoint = PDS) {
      const prev = plcOperationCid(log[log.length - 1]!.operation);
      log.push(entry(did, await signed(operation(commitKey, endpoint, prev), rotation)));
    }
  };
}

async function harness({
  binding = null,
  others = [],
  handleProblem = null
}: { binding?: Binding | null; others?: Binding[]; handleProblem?: string | null } = {}) {
  const { did, log, point } = await identity();
  const commit = await Secp256k1Keypair.create();
  let current = binding;
  let keys = 0;
  const calls: [string, Record<string, unknown>][] = [];
  const plcIdentity = {
    ...AtprotoPlcIdentityService.methods,
    settings: AtprotoPlcIdentityService.settings,
    logger: { info: jest.fn(), warn: jest.fn(), error: jest.fn() }
  };
  const call = jest.fn(async (action: string, params: Record<string, unknown>): Promise<unknown> => {
    calls.push([action, params]);
    switch (action) {
      case 'atproto-plc-identity.assertNamesThisServer':
        return (
          AtprotoPlcIdentityService.actions.assertNamesThisServer.handler as (ctx: unknown) => Promise<unknown>
        ).call(plcIdentity, { params, call });
      case 'identitybindings.getByCanonicalAccountId':
        return current;
      case 'identitybindings.getByDid':
        return others.find(other => other.atprotoDid === params.atprotoDid) ?? null;
      case 'identitybindings.getByHandle':
        return others.find(other => other.atprotoHandle === params.atprotoHandle) ?? null;
      case 'identitybindings.upsert':
        current = {
          ...current,
          ...Object.fromEntries(Object.entries(params).filter(([, value]) => value !== undefined))
        };
        return current;
      case 'keys.generateSecp256k1Key':
        keys += 1;
        return { keyRef: `key-${keys}` };
      case 'signing.getAtprotoPublicKey':
        return { publicKeyMultibase: commit.did().replace('did:key:', '') };
      case 'atproto-handle.problemOf':
        return { handle: params.handle, problem: handleProblem };
      case 'atproto-repo.beginImport':
        return { did, importing: true };
      case 'atproto-repo.activateRepo':
        return { did, activated: true, cid: 'bafyreihead', rev: '3kabcdefghi2a' };
      default:
        throw new Error(`unexpected ${action}`);
    }
  });
  const node = { name: 'atproto-repo', nodeID: 'here', metadata: { atprotoRepo: { shardId: '0', ranges: '00-ff' } } };
  const service = {
    ...AtprotoProvisioningService.methods,
    settings: { ...AtprotoProvisioningService.settings, localPdsBaseUrl: '', handleDomain: 'pod.example.com' },
    broker: { registry: { getServiceList: () => [node] } },
    logger: { info: jest.fn(), warn: jest.fn() }
  };
  jest.spyOn(globalThis, 'fetch').mockImplementation(async () => new Response(JSON.stringify(log), { status: 200 }));
  const run = (
    action: 'prepareMoveIn' | 'completeMoveIn' | 'provisionForAccount',
    params: Record<string, unknown> = {}
  ) =>
    (AtprotoProvisioningService.actions[action].handler as (ctx: unknown) => Promise<unknown>).call(service, {
      params: { canonicalAccountId: WEB_ID, webId: WEB_ID, ...params },
      call
    });
  const called = (action: string) => calls.filter(([name]) => name === action).map(([, params]) => params);
  return { did, point, commit, run, called, current: () => current };
}

afterEach(() => {
  jest.restoreAllMocks();
});

describe('preparing a move in', () => {
  test('gives the account keys, a name and an empty repository, and makes no DID', async () => {
    const { did, run, called, current } = await harness();
    expect(await run('prepareMoveIn', { did, requestedHandle: 'alice' })).toEqual({
      did,
      handle: 'alice.pod.example.com',
      atprotoPdsUrl: PDS,
      movingIn: true
    });
    expect(current()).toMatchObject({
      atprotoDid: did,
      status: 'moving-in',
      atSigningKeyRef: 'key-1',
      atRotationKeyRef: 'key-2',
      atprotoManaged: true
    });
    expect(called('atproto-repo.beginImport')).toEqual([{ did, canonicalAccountId: WEB_ID }]);
    // Called again after an interruption: the same keys, not new ones.
    await run('prepareMoveIn', { did, requestedHandle: 'alice' });
    expect(called('keys.generateSecp256k1Key')).toHaveLength(2);
    expect(called('atproto-repo.beginImport')).toHaveLength(2);
  });

  test('keeps a handle on a domain of their own', async () => {
    const { did, run } = await harness();
    expect(
      await run('prepareMoveIn', { did, keepHandle: 'alice.example.com', requestedHandle: 'alice' })
    ).toMatchObject({
      handle: 'alice.example.com'
    });
  });

  test('keeps it on staging too, where names given out here stay under one domain', async () => {
    const env = { ...process.env };
    try {
      Object.assign(process.env, {
        NODE_ENV: 'production',
        PAPER_RELEASE_MODE: 'hosted-staging',
        APODS_ATPROTO_HANDLE_DOMAIN: 'pod.example.com'
      });
      mockHostedStaging = true;
      const { did, run, called } = await harness();
      expect(
        await run('prepareMoveIn', { did, keepHandle: 'alice.example.com', requestedHandle: 'alice' })
      ).toMatchObject({ handle: 'alice.example.com' });
      expect(called('atproto-handle.problemOf')).toEqual([{ handle: 'alice.example.com', did }]);
      const other = await harness();
      await expect(
        other.run('prepareMoveIn', { did: other.did, requestedHandle: 'alice.example.com' })
      ).rejects.toMatchObject({ type: 'ATPROTO_HANDLE_OUTSIDE_STAGING_DOMAIN' });
    } finally {
      mockHostedStaging = false;
      for (const name of ['NODE_ENV', 'PAPER_RELEASE_MODE', 'APODS_ATPROTO_HANDLE_DOMAIN']) {
        if (env[name] === undefined) delete process.env[name];
        else process.env[name] = env[name];
      }
    }
  });

  test('makes nothing when the domain does not name the account any more', async () => {
    const { did, run, called, current } = await harness({ handleProblem: 'another-account' });
    await expect(run('prepareMoveIn', { did, keepHandle: 'alice.example.com' })).rejects.toMatchObject({
      type: 'ATPROTO_HANDLE_NOT_PROVEN',
      code: 409
    });
    expect(called('keys.generateSecp256k1Key')).toEqual([]);
    expect(current()).toBeNull();
    const busy = await harness({ handleProblem: 'unreachable' });
    await expect(busy.run('prepareMoveIn', { did: busy.did, keepHandle: 'alice.example.com' })).rejects.toMatchObject({
      code: 503
    });
  });

  test('refuses what belongs to someone else, and an account that has an identity', async () => {
    const taken = await harness();
    const holder = { webId: 'https://pod.example/bob', atprotoDid: taken.did, atprotoHandle: 'bob.pod.example.com' };
    const sameDid = await harness({ others: [holder] });
    await expect(sameDid.run('prepareMoveIn', { did: taken.did })).rejects.toMatchObject({
      type: 'ATPROTO_DID_ALREADY_HOSTED'
    });
    const sameName = await harness({ others: [holder] });
    await expect(sameName.run('prepareMoveIn', { did: sameName.did, requestedHandle: 'bob' })).rejects.toMatchObject({
      type: 'ATPROTO_HANDLE_TAKEN'
    });
    const active = await harness({
      binding: { webId: WEB_ID, atprotoDid: taken.did, atprotoHandle: 'alice.pod.example.com', status: 'active' }
    });
    await expect(active.run('prepareMoveIn', { did: active.did })).rejects.toMatchObject({
      type: 'ATPROTO_IDENTITY_ALREADY_PROVISIONED'
    });
    for (const did of ['did:web:alice.example.com', 'did:plc:short', 'alice']) {
      await expect(taken.run('prepareMoveIn', { did })).rejects.toMatchObject({ code: 400 });
    }
    expect(taken.called('keys.generateSecp256k1Key')).toEqual([]);
  });

  test('ordinary provisioning leaves the account alone meanwhile', async () => {
    const { did, run } = await harness();
    await run('prepareMoveIn', { did, requestedHandle: 'alice' });
    await expect(run('provisionForAccount', { didMethod: 'plc' })).rejects.toMatchObject({
      type: 'ATPROTO_MOVE_IN_PROGRESS'
    });
  });
});

describe('completing a move in', () => {
  test('waits until the identity names this server and the key the account has here', async () => {
    const { did, point, commit, run, called, current } = await harness();
    await run('prepareMoveIn', { did, requestedHandle: 'alice' });
    const notYet = { type: 'ATPROTO_IDENTITY_NOT_MOVED' };
    await expect(run('completeMoveIn')).rejects.toMatchObject(notYet);
    await point((await Secp256k1Keypair.create()).did());
    await expect(run('completeMoveIn')).rejects.toMatchObject(notYet);
    await point(commit.did(), 'https://elsewhere.example');
    await expect(run('completeMoveIn')).rejects.toMatchObject(notYet);
    expect(called('atproto-repo.activateRepo')).toEqual([]);
    expect(current()).toMatchObject({ status: 'moving-in' });

    await point(commit.did());
    expect(await run('completeMoveIn')).toEqual({ did, handle: 'alice.pod.example.com', active: true });
    expect(called('atproto-repo.activateRepo')).toEqual([{ did, handle: 'alice.pod.example.com' }]);
    expect(current()).toMatchObject({
      status: 'active',
      repoInitialized: true,
      repoRootCid: 'bafyreihead',
      repoRev: '3kabcdefghi2a'
    });
    // Repeating it changes nothing.
    await run('completeMoveIn');
    expect(called('atproto-repo.activateRepo')).toHaveLength(1);
  });

  test('an account that is not moving in is refused', async () => {
    const { run } = await harness({ binding: { webId: WEB_ID, status: 'pending' } });
    await expect(run('completeMoveIn')).rejects.toMatchObject({ type: 'ATPROTO_NOT_MOVING_IN' });
  });
});

test('the signer signs repository commits for an account that is moving in, not for one that is held', async () => {
  const token = 'c'.repeat(64);
  const service = { settings: { ...SigningService.settings, auth: { bearerToken: token } }, ...SigningService.methods };
  const sign = (status: string) =>
    SigningService.actions.signAtprotoCommit.handler.call(service, {
      params: { canonicalAccountId: WEB_ID, did: 'did:plc:other', unsignedCommitBytesBase64: 'AA==', rev: 'x' },
      meta: { $headers: { authorization: `Bearer ${token}` } },
      call: async () => ({
        canonicalAccountId: WEB_ID,
        webId: WEB_ID,
        atprotoDid: 'did:plc:mine',
        atSigningKeyRef: 'key-1',
        status
      })
    });
  // Past the status check: refused only because this request names another DID.
  await expect(sign('moving-in')).rejects.toMatchObject({ type: 'INVALID_INPUT' });
  for (const status of ['pending', 'suspended', 'deactivated']) {
    await expect(sign(status)).rejects.toMatchObject({ type: 'IDENTITY_BINDING_INACTIVE' });
  }
});

describe('an identity that starts with the old create operation', () => {
  async function legacy() {
    const signing = await Secp256k1Keypair.create();
    const recovery = await Secp256k1Keypair.create();
    const genesis = await signed(
      {
        type: 'create',
        signingKey: signing.did(),
        recoveryKey: recovery.did(),
        handle: 'alice.bsky.social',
        service: 'bsky.social',
        prev: null
      },
      signing
    );
    return { signing, recovery, genesis, did: didForGenesisOperation(genesis) };
  }

  test('is read as the directory reads it, and later operations follow it', async () => {
    const { signing, recovery, genesis, did } = await legacy();
    const first = await validatePlcAuditLog(did, [entry(did, genesis)]);
    expect(first.operation).toMatchObject({
      rotationKeys: [recovery.did(), signing.did()],
      verificationMethods: { atproto: signing.did() },
      alsoKnownAs: ['at://alice.bsky.social'],
      services: { atproto_pds: { type: 'AtprotoPersonalDataServer', endpoint: 'https://bsky.social' } }
    });
    const unsigned: Record<string, unknown> = { ...first.operation };
    delete unsigned.sig;
    const update = await signed({ ...unsigned, alsoKnownAs: ['at://alice.example.com'], prev: first.cid }, recovery);
    const state = await validatePlcAuditLog(did, [entry(did, genesis), entry(did, update)]);
    expect(state.operation.alsoKnownAs).toEqual(['at://alice.example.com']);
    expect(state.valid[1]!.signedBy).toBe(recovery.did());
  });

  test('is refused when it is altered, unsigned or not the first operation', async () => {
    const { genesis, did, signing } = await legacy();
    const invalid = { type: 'PLC_AUDIT_LOG_INVALID' };
    await expect(validatePlcAuditLog(did, [entry(did, { ...genesis, handle: 'eve.example' })])).rejects.toMatchObject(
      invalid
    );
    const unsigned: Record<string, unknown> = { ...genesis };
    delete unsigned.sig;
    const stranger = await signed(unsigned, await Secp256k1Keypair.create());
    const other = didForGenesisOperation(stranger);
    await expect(validatePlcAuditLog(other, [entry(other, stranger)])).rejects.toMatchObject(invalid);
    const again = await signed({ ...unsigned, prev: plcOperationCid(genesis) }, signing);
    await expect(validatePlcAuditLog(did, [entry(did, genesis), entry(did, again)])).rejects.toMatchObject(invalid);
  });
});
