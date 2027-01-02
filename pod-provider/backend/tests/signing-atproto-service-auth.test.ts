'use strict';

// signing.signAtprotoServiceAuth signs the short-lived token the PDS sends to
// the chat service (Bluesky direct messages). The signer builds the token
// itself: it must sign only for the bound DID, only for an allowlisted
// audience and only for a chat.bsky method, and the token must verify.

const crypto = require('crypto');
const signingSchema = require('../services/signing.service.mts').SigningService;

const TOKEN = 'c'.repeat(64);
const ACCOUNT = 'http://localhost:3000/alice';
const DID = 'did:plc:abcdefghijklmnopqrstuvwx';
const AUTH_META = { $headers: { authorization: `Bearer ${TOKEN}` } };

const pair = crypto.generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
const signingKey = {
  privateKeyPem: pair.privateKey.export({ type: 'pkcs8', format: 'pem' }),
  publicKeyPem: pair.publicKey.export({ type: 'spki', format: 'pem' })
};
// secp256k1 order / 2: a valid ATProto signature has s at or below this.
const HALF_N = BigInt('0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0');

const activeBinding = {
  canonicalAccountId: ACCOUNT,
  webId: ACCOUNT,
  atprotoSource: 'local',
  atprotoManaged: true,
  atSigningKeyRef: 'commit-key',
  atprotoDid: DID,
  status: 'active'
};

function sign(params: Record<string, unknown>, binding = activeBinding, keyReads: string[] = []) {
  const handler = signingSchema.actions.signAtprotoServiceAuth.handler;
  const service = { settings: { ...signingSchema.settings, auth: { bearerToken: TOKEN } }, ...signingSchema.methods };
  return handler.call(service, {
    params: {
      canonicalAccountId: ACCOUNT,
      did: DID,
      aud: 'did:web:api.bsky.chat',
      lxm: 'chat.bsky.convo.listConvos',
      ...params
    },
    meta: AUTH_META,
    async call(action: string, input: { keyRef: string }) {
      if (action === 'identitybindings.getByCanonicalAccountId') return binding;
      if (action === 'keys.getAtprotoKeyPair') {
        keyReads.push(input.keyRef);
        return signingKey;
      }
      throw new Error(`unexpected call ${action}`);
    }
  });
}

describe('signing.signAtprotoServiceAuth', () => {
  let savedAudiences: string | undefined;
  beforeAll(() => {
    savedAudiences = process.env.ATPROTO_SERVICE_AUTH_AUDIENCES;
    delete process.env.ATPROTO_SERVICE_AUTH_AUDIENCES;
  });
  afterAll(() => {
    if (savedAudiences === undefined) delete process.env.ATPROTO_SERVICE_AUTH_AUDIENCES;
    else process.env.ATPROTO_SERVICE_AUTH_AUDIENCES = savedAudiences;
  });

  test('signs a token to move the account to any server, for at most an hour', async () => {
    const now = Math.floor(Date.now() / 1000);
    const move = { aud: 'did:web:new-host.example', lxm: 'com.atproto.server.createAccount' };
    const payloadOf = (token: string) => JSON.parse(Buffer.from(token.split('.')[1]!, 'base64url').toString());
    const short = payloadOf((await sign(move)).token);
    expect(short).toMatchObject({ iss: DID, ...move });
    expect(short.exp - short.iat).toBe(60);
    expect(payloadOf((await sign({ ...move, exp: now + 1800 })).token).exp).toBe(now + 1800);

    const keyReads: string[] = [];
    await expect(sign({ ...move, exp: now + 3700 }, activeBinding, keyReads)).rejects.toMatchObject({ code: 400 });
    await expect(sign({ ...move, exp: now - 1 }, activeBinding, keyReads)).rejects.toMatchObject({ code: 400 });
    // No other token lives longer than a minute.
    await expect(sign({ exp: now + 1800 }, activeBinding, keyReads)).rejects.toMatchObject({ code: 400 });
    for (const aud of ['https://new-host.example', 'did:web:new-host.example#atproto_pds', 'did:web:a/b']) {
      await expect(sign({ ...move, aud }, activeBinding, keyReads)).rejects.toMatchObject({ code: 403 });
    }
    expect(keyReads).toEqual([]);
  });

  test('signs a 60-second ES256K token that verifies with the account key', async () => {
    const before = Math.floor(Date.now() / 1000);
    const { token, exp } = await sign({});
    const [h, p, s] = token.split('.');
    expect(JSON.parse(Buffer.from(h, 'base64url').toString())).toEqual({ typ: 'JWT', alg: 'ES256K' });
    const payload = JSON.parse(Buffer.from(p, 'base64url').toString());
    expect(payload).toMatchObject({ iss: DID, aud: 'did:web:api.bsky.chat', lxm: 'chat.bsky.convo.listConvos' });
    expect(payload.iat).toBeGreaterThanOrEqual(before);
    expect(payload.exp - payload.iat).toBe(60);
    expect(exp).toBe(payload.exp);
    expect(payload.jti).toMatch(/^[0-9a-f]{32}$/);

    const signature = Buffer.from(s, 'base64url');
    expect(signature).toHaveLength(64);
    expect(BigInt(`0x${signature.subarray(32).toString('hex')}`) <= HALF_N).toBe(true);
    const ok = crypto.verify(
      'sha256',
      Buffer.from(`${h}.${p}`, 'utf8'),
      { key: signingKey.publicKeyPem, dsaEncoding: 'ieee-p1363' },
      signature
    );
    expect(ok).toBe(true);
  });

  test('uses a fresh jti for every token', async () => {
    const a = JSON.parse(Buffer.from((await sign({})).token.split('.')[1], 'base64url').toString());
    const b = JSON.parse(Buffer.from((await sign({})).token.split('.')[1], 'base64url').toString());
    expect(a.jti).not.toBe(b.jti);
  });

  test('refuses another audience, a non-chat method and a DID that is not bound', async () => {
    const keyReads: string[] = [];
    await expect(sign({ aud: 'did:web:evil.example' }, activeBinding, keyReads)).rejects.toMatchObject({ code: 403 });
    await expect(sign({ lxm: 'com.atproto.server.deleteAccount' }, activeBinding, keyReads)).rejects.toMatchObject({
      code: 403
    });
    await expect(sign({ lxm: 'chat.bsky.convo' }, activeBinding, keyReads)).rejects.toMatchObject({ code: 403 });
    await expect(sign({ did: 'did:plc:someoneelseentirelyxxxx' }, activeBinding, keyReads)).rejects.toMatchObject({
      code: 400
    });
    expect(keyReads).toEqual([]);
  });

  test("signs app.bsky reads for Bluesky's AppView, and keeps each Bluesky service to its own methods", async () => {
    const { token } = await sign({ aud: 'did:web:api.bsky.app', lxm: 'app.bsky.feed.getTimeline' });
    expect(JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString())).toMatchObject({
      iss: DID,
      aud: 'did:web:api.bsky.app',
      lxm: 'app.bsky.feed.getTimeline'
    });
    const keyReads: string[] = [];
    await expect(
      sign({ aud: 'did:web:api.bsky.app', lxm: 'chat.bsky.convo.listConvos' }, activeBinding, keyReads)
    ).rejects.toMatchObject({ code: 403 });
    await expect(
      sign({ aud: 'did:web:api.bsky.chat', lxm: 'app.bsky.feed.getTimeline' }, activeBinding, keyReads)
    ).rejects.toMatchObject({ code: 403 });
    await expect(
      sign({ aud: 'did:web:api.bsky.app', lxm: 'com.atproto.server.getSession' }, activeBinding, keyReads)
    ).rejects.toMatchObject({ code: 403 });
    expect(keyReads).toEqual([]);
  });

  test.each(['app.bsky.feed.getFeedSkeleton', 'app.bsky.feed.sendInteractions'])(
    'signs %s for any feed server, and nothing else for it',
    async lxm => {
      for (const aud of ['did:web:feeds.example.com', 'did:plc:zyxwvutsrqponmlkjihgfedc']) {
        const { token } = await sign({ aud, lxm });
        expect(JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString())).toMatchObject({
          iss: DID,
          aud,
          lxm
        });
      }
      const keyReads: string[] = [];
      for (const params of [
        { aud: 'did:web:feeds.example.com', lxm: 'app.bsky.feed.getTimeline' },
        { aud: 'did:web:api.bsky.chat', lxm },
        { aud: 'did:web:feeds.example.com#bsky_fg', lxm },
        { aud: 'https://feeds.example.com', lxm }
      ]) {
        await expect(sign(params, activeBinding, keyReads)).rejects.toMatchObject({ code: 403 });
      }
      expect(keyReads).toEqual([]);
    }
  );

  test('signs com.atproto.space.notifyRepoUpdate for a space host, and nothing else for it', async () => {
    const aud = 'did:plc:zyxwvutsrqponmlkjihgfedc#atproto_pds';
    const { token } = await sign({ aud, lxm: 'com.atproto.space.notifyRepoUpdate' });
    const claims = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString());
    expect(claims).toMatchObject({ iss: DID, aud, lxm: 'com.atproto.space.notifyRepoUpdate' });
    const keyReads: string[] = [];
    // Another method for a space host, the space method for a bare DID or another service id, are refused.
    await expect(sign({ aud, lxm: 'chat.bsky.convo.listConvos' }, activeBinding, keyReads)).rejects.toMatchObject({
      code: 403
    });
    await expect(sign({ aud, lxm: 'com.atproto.space.getRecord' }, activeBinding, keyReads)).rejects.toMatchObject({
      code: 403
    });
    for (const other of [
      'did:plc:zyxwvutsrqponmlkjihgfedc',
      'did:plc:zyxwvutsrqponmlkjihgfedc#bsky_chat',
      'https://evil.example#atproto_pds'
    ]) {
      await expect(
        sign({ aud: other, lxm: 'com.atproto.space.notifyRepoUpdate' }, activeBinding, keyReads)
      ).rejects.toMatchObject({
        code: 403
      });
    }
    expect(keyReads).toEqual([]);
  });

  test('signs com.atproto.managedspace.checkAccess for a did#serviceId service only', async () => {
    const { token } = await sign({
      aud: 'did:web:forum.example.com#atproto_forum',
      lxm: 'com.atproto.managedspace.checkAccess'
    });
    const payload = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString());
    expect(payload).toMatchObject({
      iss: DID,
      aud: 'did:web:forum.example.com#atproto_forum',
      lxm: 'com.atproto.managedspace.checkAccess'
    });
    await expect(
      sign({ aud: 'https://forum.example.com', lxm: 'com.atproto.managedspace.checkAccess' })
    ).rejects.toMatchObject({
      code: 403
    });
  });

  test('refuses a binding that is not active', async () => {
    await expect(sign({}, { ...activeBinding, status: 'pending-plc' })).rejects.toBeTruthy();
  });

  test('the audience list can be replaced from the environment', async () => {
    process.env.ATPROTO_SERVICE_AUTH_AUDIENCES = 'did:web:chat.example.org';
    try {
      await expect(sign({})).rejects.toMatchObject({ code: 403 });
      const { token } = await sign({ aud: 'did:web:chat.example.org' });
      expect(JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString()).aud).toBe('did:web:chat.example.org');
    } finally {
      delete process.env.ATPROTO_SERVICE_AUTH_AUDIENCES;
    }
  });

  test('refuses a caller without the internal token', async () => {
    const handler = signingSchema.actions.signAtprotoServiceAuth.handler;
    const service = { settings: { ...signingSchema.settings, auth: { bearerToken: TOKEN } }, ...signingSchema.methods };
    await expect(
      handler.call(service, {
        params: {
          canonicalAccountId: ACCOUNT,
          did: DID,
          aud: 'did:web:api.bsky.chat',
          lxm: 'chat.bsky.convo.listConvos'
        },
        meta: { $headers: { authorization: 'Bearer wrong' } },
        call: async () => {
          throw new Error('must not be called');
        }
      })
    ).rejects.toBeTruthy();
  });
});

describe('signing.signAtprotoSpaceDelegation', () => {
  const SPACE = 'at:space/did:plc:zyxwvutsrqponmlkjihgfedc/com.example.group/self';

  function delegate(params: Record<string, unknown>, binding = activeBinding) {
    const handler = signingSchema.actions.signAtprotoSpaceDelegation.handler;
    const service = { settings: { ...signingSchema.settings, auth: { bearerToken: TOKEN } }, ...signingSchema.methods };
    return handler.call(service, {
      params: { canonicalAccountId: ACCOUNT, did: DID, space: SPACE, ...params },
      meta: AUTH_META,
      async call(action: string) {
        if (action === 'identitybindings.getByCanonicalAccountId') return binding;
        if (action === 'keys.getAtprotoKeyPair') return signingKey;
        throw new Error(`unexpected call ${action}`);
      }
    });
  }

  test('signs a delegation token that @atproto/space verifies, for the space host', async () => {
    const { verifySpaceToken } = require('@atproto/space');
    const { formatDidKey } = require('@atproto/crypto');
    const jwk = pair.publicKey.export({ format: 'jwk' });
    const y = Buffer.from(jwk.y, 'base64url');
    const compressed = Buffer.concat([Buffer.from([y[y.length - 1]! % 2 ? 3 : 2]), Buffer.from(jwk.x, 'base64url')]);
    const didKey = formatDidKey('ES256K', compressed);
    const { token } = await delegate({});
    const verified = await verifySpaceToken('delegation', token, { getSigningKey: async () => didKey });
    expect(verified.payload).toMatchObject({
      iss: DID,
      sub: SPACE,
      aud: 'did:plc:zyxwvutsrqponmlkjihgfedc#atproto_pds'
    });
    expect(verified.payload.exp - verified.payload.iat).toBe(60);
  });

  test('refuses a non-space subject, another DID and a caller without the internal token', async () => {
    for (const space of [
      'at://did:plc:zyxwvutsrqponmlkjihgfedc/app.bsky.feed.post/x',
      'https://evil.example',
      'at:space/x/y/z'
    ]) {
      await expect(delegate({ space })).rejects.toMatchObject({ code: 400 });
    }
    await expect(delegate({ did: 'did:plc:someoneelseentirelyxxxx' })).rejects.toMatchObject({ code: 400 });
    const handler = signingSchema.actions.signAtprotoSpaceDelegation.handler;
    const service = { settings: { ...signingSchema.settings, auth: { bearerToken: TOKEN } }, ...signingSchema.methods };
    await expect(
      handler.call(service, {
        params: { canonicalAccountId: ACCOUNT, did: DID, space: SPACE },
        meta: {},
        call: async () => activeBinding
      })
    ).rejects.toBeTruthy();
  });
});

describe('signing.signAtprotoSpaceCredential', () => {
  const OWN_SPACE = `at:space/${DID}/com.example.group/self`;

  function credential(params: Record<string, unknown>, binding = activeBinding) {
    const handler = signingSchema.actions.signAtprotoSpaceCredential.handler;
    const service = { settings: { ...signingSchema.settings, auth: { bearerToken: TOKEN } }, ...signingSchema.methods };
    return handler.call(service, {
      params: { canonicalAccountId: ACCOUNT, did: DID, space: OWN_SPACE, ...params },
      meta: AUTH_META,
      async call(action: string) {
        if (action === 'identitybindings.getByCanonicalAccountId') return binding;
        if (action === 'keys.getAtprotoKeyPair') return signingKey;
        throw new Error(`unexpected call ${action}`);
      }
    });
  }

  test('signs a credential that @atproto/space verifies, bound to the holder key, for its own space only', async () => {
    const { verifySpaceToken } = require('@atproto/space');
    const { P256Keypair, formatDidKey } = require('@atproto/crypto');
    const jwk = pair.publicKey.export({ format: 'jwk' });
    const y = Buffer.from(jwk.y, 'base64url');
    const compressed = Buffer.concat([Buffer.from([y[y.length - 1]! % 2 ? 3 : 2]), Buffer.from(jwk.x, 'base64url')]);
    const didKey = formatDidKey('ES256K', compressed);
    const holder = await P256Keypair.create();
    const { token } = await credential({ keyId: holder.did() });
    const verified = await verifySpaceToken('credential', token, { getSigningKey: async () => didKey });
    expect(verified.payload).toMatchObject({ iss: DID, sub: OWN_SPACE, cnf: { kid: holder.did() } });
    expect(verified.payload.exp - verified.payload.iat).toBe(600);
    await expect(
      credential({ keyId: holder.did(), space: 'at:space/did:plc:zyxwvutsrqponmlkjihgfedc/com.example.group/self' })
    ).rejects.toMatchObject({ code: 400 });
    await expect(credential({ keyId: didKey })).rejects.toMatchObject({ code: 400 });
  });
});

describe('signing internal routes', () => {
  test('the sidecar reaches the service-token and delegation signers at their internal paths', async () => {
    const routes: { name: string; aliases: Record<string, string> }[] = [];
    await signingSchema.started.call({
      settings: signingSchema.settings,
      logger: { info() {} },
      broker: {
        call: async (action: string, params: { route: { name: string; aliases: Record<string, string> } }) =>
          action === 'api.addRoute' ? routes.push(params.route) : undefined
      }
    });
    const internal = routes.find(route => route.name === 'signing-internal')!;
    expect(internal.aliases['POST /atproto/service-auth-sign']).toBe('signing.signAtprotoServiceAuth');
    expect(internal.aliases['POST /atproto/space-delegation-sign']).toBe('signing.signAtprotoSpaceDelegation');
    expect(internal.aliases['POST /atproto/space-credential-sign']).toBe('signing.signAtprotoSpaceCredential');
  });
});
