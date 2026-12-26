import type { Context, ServiceBroker as Broker } from 'moleculer';

const crypto: typeof import('node:crypto') = require('node:crypto');
const fs: typeof import('node:fs') = require('node:fs');
const os: typeof import('node:os') = require('node:os');
const path: typeof import('node:path') = require('node:path');

// The ATProto identity goes through the real provisioning, repository and signing code: a signed genesis commit in a
// real per-Pod SQLite repository, read back and verified. Only the PLC directory submitter is stubbed (no network);
// the directory is a loopback sandbox, never the public one. Read when the services load.
const TOKEN = 'u'.repeat(64);
const REPO_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'unified-account-repo-'));
process.env.ATPROTO_REPO_DIR = REPO_DIR;
process.env.ACTIVITYPODS_TOKEN = TOKEN;
process.env.APODS_ATPROTO_PLC_DIRECTORY_URL = 'http://127.0.0.1:2582';
// With real PLC submission a handle needs a public domain (reserved test TLDs are refused).
process.env.APODS_ATPROTO_HANDLE_DOMAIN = 'pod.example.org';
delete process.env.APODS_ATPROTO_LOCAL_PDS_BASE_URL;
delete process.env.ATPROTO_PLC_DIRECTORY_URL;
delete process.env.APODS_ATPROTO_ENABLE_PLC_SUBMISSION;
delete process.env.ATPROTO_REPO_SHARDS;
delete process.env.ATPROTO_REPO_SHARD_ID;
delete process.env.SEMAPPS_MOLECULER_MODE;

const { ServiceBroker }: typeof import('moleculer') = require('moleculer');
const { readCarWithRoot, verifyRepoCar } = require('@atproto/repo');
const signingSchema = require('../services/signing.service.mts').SigningService;
const { AtprotoRepoService } = require('../services/core/atproto-repo.service.mts');
const { callRepo } = require('../lib/atproto-repo/repo-router.mts');

// The unified-identity policy requires one canonical https WebID that is also the ActivityPub actor.
const WEBID = 'https://pod.example.org/alice';

/** What unified-account.create answers (the parts the tests read). */
interface UnifiedAccount {
  canonicalAccountId: string;
  webId: string;
  solid: { webId: string; podBaseUrl: string };
  activitypub: { actorId: string; handle: string };
  atproto: { did: string; handle: string; repoInitialized: boolean };
  provisioning: { state: string };
}
/** An identity binding as the fake identitybindings service keeps it. */
interface BindingRecord {
  createdAt?: string;
  [field: string]: unknown;
}
interface BindingParams {
  canonicalAccountId: string;
  [field: string]: unknown;
}

describe('unified-account service', () => {
  let broker: Broker;
  let accountCreateCalls = 0;
  const keyPairs = new Map<string, { privateKeyPem: string | Buffer; publicKeyPem: string | Buffer }>();
  const plcSubmissions: Record<string, unknown>[] = [];
  const bindingStore: Record<string, BindingRecord> = {};
  const approvedApp = {
    clientId: 'https://memory.example/app',
    bearerTokens: ['memory-signup-token'],
    verificationTokens: ['verified-user-token'],
    allowedOrigins: ['https://memory.example'],
    allowAtproto: true,
    maxAccountsPerDay: 100
  };
  const limitedApp = {
    clientId: 'https://limited.example/app',
    bearerTokens: ['limited-signup-token'],
    verificationTokens: ['limited-user-token'],
    allowedOrigins: ['https://limited.example'],
    allowAtproto: true,
    maxAccountsPerDay: 1
  };

  const createPayload = {
    username: 'alice',
    email: 'alice@example.com',
    password: 'Phase7LivePass123',
    profile: {
      displayName: 'Alice',
      summary: 'Unified test account'
    },
    solid: { enabled: true },
    activitypub: { enabled: true },
    atproto: { enabled: true, didMethod: 'plc' }
  };

  async function authorizeProvisioning(payload = createPayload) {
    return broker.call('provider-capabilities.authorizeAccountProvisioning', {
      appClientId: approvedApp.clientId,
      authorization: 'Bearer memory-signup-token',
      origin: 'https://memory.example',
      username: payload.username,
      email: payload.email,
      requestedProtocols: {
        solid: payload.solid?.enabled !== false,
        activitypub: payload.activitypub?.enabled !== false,
        atproto: payload.atproto?.enabled === true
      },
      verification: {
        method: 'email',
        challengeToken: 'verified-user-token'
      }
    });
  }

  beforeAll(async () => {
    broker = new ServiceBroker({ logger: false, nodeID: 'unified-account-test' });

    broker.createService({
      name: 'api',
      actions: {
        addRoute: async () => true
      }
    });

    const providerCapabilitiesService =
      require('../services/provider-capabilities.service.mts').ProviderCapabilitiesService;
    broker.createService({
      ...providerCapabilitiesService,
      settings: {
        ...providerCapabilitiesService.settings,
        accountProvisioningEnabled: true,
        atprotoEnabled: true,
        approvedApps: [approvedApp, limitedApp],
        requiresApprovedApps: true,
        requiresUserVerification: true,
        requireBearerToken: true
      }
    });

    broker.createService({
      name: 'account-provisioning-state',
      actions: {
        begin: async () => ({ provisioningId: 'prov-1' }),
        markPhase: async () => true,
        finalize: async () => true
      }
    });

    broker.createService({
      name: 'accounts',
      actions: {
        create: async (ctx: Context<{ username: string; email: string }>) => {
          accountCreateCalls += 1;
          return {
            canonicalAccountId: WEBID,
            username: ctx.params.username,
            email: ctx.params.email,
            createdAt: new Date().toISOString(),
            status: 'active'
          };
        }
      }
    });

    broker.createService({
      name: 'webid-provisioning',
      actions: {
        create: async () => ({
          webId: WEBID,
          podBaseUrl: 'https://pod.example.org/alice/'
        })
      }
    });

    broker.createService({
      name: 'activitypub-provisioning',
      actions: {
        provisionForAccount: async () => ({
          actorId: WEBID,
          handle: '@alice@pod.example.org',
          inbox: 'https://pod.example.org/alice/inbox',
          outbox: 'https://pod.example.org/alice/outbox'
        })
      }
    });

    // Real secp256k1 key pairs, held by reference like the keys service does.
    broker.createService({
      name: 'keys',
      actions: {
        generateSecp256k1Key: async () => {
          const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
          const keyRef = `key:${crypto.randomUUID()}`;
          keyPairs.set(keyRef, {
            privateKeyPem: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }),
            publicKeyPem: pair.publicKey.export({ type: 'spki', format: 'pem' })
          });
          return { keyRef };
        },
        getAtprotoKeyPair: async (ctx: Context<{ keyRef: string }>) => {
          const pair = keyPairs.get(ctx.params.keyRef);
          if (!pair) throw new Error('KEY_NOT_FOUND');
          return pair;
        }
      }
    });

    broker.createService({
      name: 'identitybindings',
      actions: {
        getByCanonicalAccountId: async (ctx: Context<BindingParams>) =>
          bindingStore[ctx.params.canonicalAccountId] || null,
        upsert: async (ctx: Context<BindingParams>) => {
          const now = new Date().toISOString();
          // Merges like the identity binding store: a partial upsert keeps the other fields.
          const previous: BindingRecord = bindingStore[ctx.params.canonicalAccountId] || {};
          const defined = Object.fromEntries(Object.entries(ctx.params).filter(([, value]) => value !== undefined));
          const rec = {
            ...previous,
            ...defined,
            id: `binding:${ctx.params.canonicalAccountId}`,
            createdAt: previous.createdAt || now,
            updatedAt: now
          };
          bindingStore[ctx.params.canonicalAccountId] = rec;
          return rec;
        },
        upsertRepoBootstrap: async (ctx: Context<BindingParams>) => {
          const existing = bindingStore[ctx.params.canonicalAccountId];
          if (!existing) throw new Error('IDENTITY_BINDING_NOT_FOUND');
          const updated = {
            ...existing,
            repoInitialized: ctx.params.repoInitialized,
            repoRootCid: ctx.params.rootCid,
            repoRev: ctx.params.rev
          };
          bindingStore[ctx.params.canonicalAccountId] = updated;
          return updated;
        }
      }
    });

    // The real signing handlers (the schema's started() registers HTTP routes, which this broker has no gateway for).
    const signingThis = () => ({
      settings: { ...signingSchema.settings, auth: { bearerToken: TOKEN } },
      ...signingSchema.methods,
      broker
    });
    broker.createService({
      name: 'signing',
      actions: {
        signAtprotoCommit: (ctx: Context) => signingSchema.actions.signAtprotoCommit.handler.call(signingThis(), ctx),
        getAtprotoPublicKey: (ctx: Context) =>
          signingSchema.actions.getAtprotoPublicKey.handler.call(signingThis(), ctx)
      }
    });

    // The PLC directory submitter (atproto-plc-submitter) builds and submits the signed genesis operation; its own
    // tests cover that against a directory. Here it answers a did:plc confirmed by the directory.
    broker.createService({
      name: 'atproto-plc-submitter',
      actions: {
        buildAndEnqueue: async (ctx: Context<{ canonicalAccountId: string }>) => {
          const digest = crypto.createHash('sha256').update(ctx.params.canonicalAccountId).digest();
          let did = 'did:plc:';
          for (let i = 0; did.length < 32; i += 1) did += 'abcdefghijklmnopqrstuvwxyz234567'[digest[i]! % 32];
          plcSubmissions.push({ ...ctx.params, did });
          return { did };
        },
        submit: async () => ({ status: 'confirmed' })
      }
    });

    broker.createService(AtprotoRepoService);

    broker.createService(require('../services/core/atproto-provisioning.mts').AtprotoProvisioningService);
    broker.createService(require('../services/unified-account.service.mts').UnifiedAccountService);
    broker.createService(require('../services/unified-account-api.service.mts').UnifiedAccountApiService);

    await broker.start();
  });

  afterAll(async () => {
    await broker.stop();
    fs.rmSync(REPO_DIR, { recursive: true, force: true });
  });

  test('creates one unified account usable for Solid, ActivityPub, and ATProto', async () => {
    const provisioningGrant = await authorizeProvisioning();
    const result: UnifiedAccount = await broker.call('unified-account.create', createPayload, {
      meta: { accountProvisioning: provisioningGrant }
    });

    expect(result).toBeDefined();
    expect(result.canonicalAccountId).toBe(WEBID);
    expect(result.webId).toBe(WEBID);

    expect(result.solid).toEqual({
      webId: WEBID,
      podBaseUrl: 'https://pod.example.org/alice/'
    });

    expect(result.activitypub.actorId).toBe(WEBID);
    expect(result.activitypub.handle).toBe('@alice@pod.example.org');

    expect(result.atproto.did).toMatch(/^did:plc:[a-z2-7]{24}$/);
    expect(result.atproto.handle).toBe('alice.pod.example.org');
    expect(result.atproto.repoInitialized).toBe(true);

    expect(result.provisioning.state).toBe('completed');

    // The genesis operation went to the PLC submitter with the Pod's PDS, and the repository is a real signed one.
    expect(plcSubmissions).toEqual([
      expect.objectContaining({ canonicalAccountId: result.canonicalAccountId, did: result.atproto.did })
    ]);
    expect(plcSubmissions[0]).toMatchObject({
      handle: 'alice.pod.example.org',
      pdsEndpoint: 'https://pod.example.org'
    });
    const binding = bindingStore[result.canonicalAccountId];
    expect(binding).toMatchObject({ atprotoDid: result.atproto.did, repoInitialized: true, status: 'active' });
    const chunks: Buffer[] = [];
    for await (const chunk of await callRepo(broker, broker, 'getRepo', { did: result.atproto.did })) {
      chunks.push(Buffer.from(chunk));
    }
    const bytes = Buffer.concat(chunks);
    const { root } = await readCarWithRoot(bytes);
    expect(root.toString()).toBe(binding!.repoRootCid);
    const commitKey: { publicKeyMultibase: string } = await broker.call(
      'signing.getAtprotoPublicKey',
      { canonicalAccountId: result.canonicalAccountId, purpose: 'commit' },
      { meta: { $headers: { authorization: `Bearer ${TOKEN}` } } }
    );
    const verified = await verifyRepoCar(bytes, result.atproto.did, `did:key:${commitKey.publicKeyMultibase}`);
    expect(verified.commit.rev).toBe(binding!.repoRev);
  });

  test('rejects orchestrator calls without an account provisioning grant', async () => {
    await expect(broker.call('unified-account.create', createPayload)).rejects.toMatchObject({
      code: 403,
      type: 'unauthorized_app'
    });
  });

  test('rejects public signup from an unapproved app before orchestration starts', async () => {
    await expect(
      broker.call('unified-account-api.create', {
        ...createPayload,
        appClientId: 'https://unknown.example/app',
        verification: {
          method: 'email',
          challengeToken: 'verified-user-token'
        }
      })
    ).rejects.toMatchObject({
      code: 403,
      type: 'unauthorized_app'
    });
  });

  test('rejects approved app signup without an Idempotency-Key', async () => {
    await expect(
      broker.call(
        'unified-account-api.create',
        {
          ...createPayload,
          username: 'alice-missing-key',
          email: 'alice-missing-key@example.com',
          appClientId: approvedApp.clientId,
          verification: {
            method: 'email',
            challengeToken: 'verified-user-token'
          }
        },
        {
          meta: {
            $headers: {
              authorization: 'Bearer memory-signup-token',
              origin: 'https://memory.example'
            }
          }
        }
      )
    ).rejects.toMatchObject({
      code: 400,
      type: 'idempotency_key_required'
    });
  });

  test('public signup accepts an approved app and provider verification', async () => {
    const result: UnifiedAccount = await broker.call(
      'unified-account-api.create',
      {
        ...createPayload,
        username: 'alice-api',
        email: 'alice-api@example.com',
        appClientId: approvedApp.clientId,
        verification: {
          method: 'email',
          challengeToken: 'verified-user-token'
        },
        protocols: {
          solid: true,
          activitypub: true,
          atproto: {
            enabled: true,
            didMethod: 'did:plc'
          }
        }
      },
      {
        meta: {
          $headers: {
            authorization: 'Bearer memory-signup-token',
            origin: 'https://memory.example',
            'idempotency-key': 'signup-proof-1'
          }
        }
      }
    );

    expect(result.canonicalAccountId).toBe(WEBID);
    expect(result.atproto.repoInitialized).toBe(true);
  });

  test('replays completed account creation for the same Idempotency-Key', async () => {
    const before = accountCreateCalls;
    const payload = {
      ...createPayload,
      username: 'alice-replay',
      email: 'alice-replay@example.com',
      appClientId: approvedApp.clientId,
      verification: {
        method: 'email',
        challengeToken: 'verified-user-token'
      }
    };
    const options = {
      meta: {
        $headers: {
          authorization: 'Bearer memory-signup-token',
          origin: 'https://memory.example',
          'idempotency-key': 'signup-replay-1'
        }
      }
    };

    const first = await broker.call('unified-account-api.create', payload, options);
    const second = await broker.call('unified-account-api.create', payload, options);

    expect(second).toEqual(first);
    expect(accountCreateCalls - before).toBe(1);
  });

  test('rejects reused Idempotency-Key with a different request payload', async () => {
    const options = {
      meta: {
        $headers: {
          authorization: 'Bearer memory-signup-token',
          origin: 'https://memory.example',
          'idempotency-key': 'signup-conflict-1'
        }
      }
    };

    await broker.call(
      'unified-account-api.create',
      {
        ...createPayload,
        username: 'alice-conflict-a',
        email: 'alice-conflict-a@example.com',
        appClientId: approvedApp.clientId,
        verification: {
          method: 'email',
          challengeToken: 'verified-user-token'
        }
      },
      options
    );

    await expect(
      broker.call(
        'unified-account-api.create',
        {
          ...createPayload,
          username: 'alice-conflict-b',
          email: 'alice-conflict-b@example.com',
          appClientId: approvedApp.clientId,
          verification: {
            method: 'email',
            challengeToken: 'verified-user-token'
          }
        },
        options
      )
    ).rejects.toMatchObject({
      code: 409,
      type: 'idempotency_key_conflict'
    });
  });

  test('enforces approved app daily account provisioning limit', async () => {
    const limitedPayload = {
      ...createPayload,
      username: 'limited-one',
      email: 'limited-one@example.com',
      appClientId: limitedApp.clientId,
      verification: {
        method: 'email',
        challengeToken: 'limited-user-token'
      }
    };

    await broker.call('unified-account-api.create', limitedPayload, {
      meta: {
        $headers: {
          authorization: 'Bearer limited-signup-token',
          origin: 'https://limited.example',
          'idempotency-key': 'limited-signup-1'
        }
      }
    });

    await expect(
      broker.call(
        'unified-account-api.create',
        {
          ...limitedPayload,
          username: 'limited-two',
          email: 'limited-two@example.com'
        },
        {
          meta: {
            $headers: {
              authorization: 'Bearer limited-signup-token',
              origin: 'https://limited.example',
              'idempotency-key': 'limited-signup-2'
            }
          }
        }
      )
    ).rejects.toMatchObject({
      code: 429,
      type: 'limit_exceeded'
    });
  });
});
