'use strict';

// POST /api/internal/signatures/ld: the Pod LD-signs a public activity it posted, for publishing through a relay,
// with the same actor and binding checks as HTTP signing, and declines anything else without signing.
const crypto = require('crypto');
const signingSchema = require('../services/signing.service.mts').SigningService;
const { createContextLoader, verifyRsaSignature2017 } = require('../lib/ld-signature.mts');

const ACTOR = 'http://localhost:3000/alice';
const MAIN_KEY_ID = `${ACTOR}#main-key`;
const PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' });

function makeService(overrides = {}) {
  const service = {
    settings: signingSchema.settings,
    logger: { warn: jest.fn(), info: jest.fn(), debug: jest.fn() },
    ...signingSchema.methods,
    _auth: jest.fn(),
    _validateLocalActor: jest.fn(async () => ({ ok: true, account: { username: 'alice' }, actor: { id: ACTOR } })),
    _resolveActivityPubSigningMaterial: jest.fn(async () => ({ ok: true, keyId: MAIN_KEY_ID, privateKeyPem })),
    _ldContextLoader: jest.fn(async () => createContextLoader()),
    ...overrides
  };
  return service;
}

function call(service: ReturnType<typeof makeService>, params: Record<string, unknown>) {
  return signingSchema.actions.signActivityLd.handler.call(service, { params, meta: {} });
}

function publicCreate(overrides = {}) {
  return {
    '@context': ['https://www.w3.org/ns/activitystreams', 'https://w3id.org/security/v1'],
    id: `${ACTOR}/activities/1`,
    type: 'Create',
    actor: ACTOR,
    to: [PUBLIC],
    object: { id: `${ACTOR}/notes/1`, type: 'Note', attributedTo: ACTOR, content: 'hi', to: [PUBLIC] },
    ...overrides
  };
}

describe('signActivityLd', () => {
  const env = process.env.APDM_RELAY_LD_SIGNATURES;
  afterEach(() => {
    if (env === undefined) delete process.env.APDM_RELAY_LD_SIGNATURES;
    else process.env.APDM_RELAY_LD_SIGNATURES = env;
  });

  test("signs the actor's public Create with its main key", async () => {
    const service = makeService();
    const result = await call(service, { actorUri: ACTOR, activity: publicCreate() });
    expect(service._auth).toHaveBeenCalled();
    expect(result.ok).toBe(true);
    expect(result.activity.signature).toMatchObject({ type: 'RsaSignature2017', creator: MAIN_KEY_ID });
    const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' });
    await expect(verifyRsaSignature2017(result.activity, publicKeyPem, createContextLoader())).resolves.toBe(true);
  });

  test('declines a followers-only activity before looking up any key', async () => {
    const service = makeService();
    const result = await call(service, {
      actorUri: ACTOR,
      activity: publicCreate({ to: [`${ACTOR}/followers`], object: { id: `${ACTOR}/notes/2`, type: 'Note' } })
    });
    expect(result).toMatchObject({ ok: false, error: { code: 'NOT_SIGNABLE' } });
    expect(service._resolveActivityPubSigningMaterial).not.toHaveBeenCalled();
  });

  test("declines another actor's activity", async () => {
    const service = makeService();
    const result = await call(service, {
      actorUri: ACTOR,
      activity: publicCreate({ actor: 'http://localhost:3000/bob' })
    });
    expect(result).toMatchObject({ ok: false, error: { code: 'ACTOR_MISMATCH' } });
    expect(service._resolveActivityPubSigningMaterial).not.toHaveBeenCalled();
  });

  test('declines for an actor that is not local', async () => {
    const service = makeService({
      _validateLocalActor: jest.fn(async () => ({
        ok: false,
        error: 'ACTOR_NOT_LOCAL',
        message: 'not local',
        retryable: false
      }))
    });
    const result = await call(service, { actorUri: ACTOR, activity: publicCreate() });
    expect(result).toMatchObject({ ok: false, error: { code: 'ACTOR_NOT_LOCAL', retryable: false } });
  });

  test('declines a context it may not load, without fetching it', async () => {
    const service = makeService();
    const result = await call(service, {
      actorUri: ACTOR,
      activity: publicCreate({ '@context': ['https://www.w3.org/ns/activitystreams', 'https://evil.example/ctx'] })
    });
    expect(result).toMatchObject({ ok: false, error: { code: 'UNSUPPORTED_CONTEXT' } });
  });

  test('APDM_RELAY_LD_SIGNATURES=false turns it off', async () => {
    process.env.APDM_RELAY_LD_SIGNATURES = 'false';
    const result = await call(makeService(), { actorUri: ACTOR, activity: publicCreate() });
    expect(result).toMatchObject({ ok: false, error: { code: 'DISABLED' } });
  });
});

describe('internal routes', () => {
  test('POST /api/internal/signatures/ld reaches signActivityLd', async () => {
    const routes: { path: string; aliases: Record<string, string> }[] = [];
    const service = {
      settings: signingSchema.settings,
      logger: { warn: jest.fn(), info: jest.fn() },
      broker: { call: jest.fn(async (action, params) => action === 'api.addRoute' && routes.push(params.route)) }
    };
    await signingSchema.started.call(service);
    const internal = routes.find(route => route.path === '/api/internal');
    expect(internal!.aliases['POST /signatures/ld']).toBe('signing.signActivityLd');
    // The alias names an action that exists.
    expect(signingSchema.actions.signActivityLd).toBeDefined();
  });
});
