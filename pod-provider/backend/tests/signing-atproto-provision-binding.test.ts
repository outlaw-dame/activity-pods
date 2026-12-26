'use strict';

// signing.provisionAtprotoIdentity mints ATProto keys for an account. It must
// refuse a webId that is not the account's own HTTP(S) WebID, and must never
// overwrite an identity binding the account already has.

const signingSchema = require('../services/signing.service.mts').SigningService;

const TOKEN = 'a'.repeat(64);
const ACCOUNT = 'http://localhost:3000/alice';

function makeService() {
  return {
    settings: { ...signingSchema.settings, auth: { bearerToken: TOKEN } },
    ...signingSchema.methods
  };
}

// An identity binding as identitybindings.getByCanonicalAccountId returns it.
type IdentityBinding = Record<string, unknown>;

function makeCtx(params: Record<string, unknown>, existingBinding: IdentityBinding | null = null) {
  const calls: string[] = [];
  let keyCount = 0;
  return {
    calls,
    params,
    meta: { $headers: { authorization: `Bearer ${TOKEN}` } },
    async call(action: string, input: Record<string, unknown>) {
      calls.push(action);
      if (action === 'identitybindings.getByCanonicalAccountId') return existingBinding;
      if (action === 'keys.generateSecp256k1Key') return { keyRef: `key-${++keyCount}` };
      if (action === 'identitybindings.upsert') return { ...input };
      throw new Error(`unexpected call ${action}`);
    }
  };
}

function provision(ctx: ReturnType<typeof makeCtx>) {
  return signingSchema.actions.provisionAtprotoIdentity.handler.call(makeService(), ctx);
}

describe('signing.provisionAtprotoIdentity account binding', () => {
  // Mock identities exist only where real PLC submission (on by default) is switched off.
  let savedPlcSubmission: string | undefined;
  beforeAll(() => {
    savedPlcSubmission = process.env.APODS_ATPROTO_ENABLE_PLC_SUBMISSION;
    process.env.APODS_ATPROTO_ENABLE_PLC_SUBMISSION = 'false';
  });
  afterAll(() => {
    if (savedPlcSubmission === undefined) delete process.env.APODS_ATPROTO_ENABLE_PLC_SUBMISSION;
    else process.env.APODS_ATPROTO_ENABLE_PLC_SUBMISSION = savedPlcSubmission;
  });

  test('is refused while real PLC submission is on (the default)', async () => {
    delete process.env.APODS_ATPROTO_ENABLE_PLC_SUBMISSION;
    try {
      const ctx = makeCtx({ canonicalAccountId: ACCOUNT });
      await expect(provision(ctx)).rejects.toMatchObject({ code: 403, type: 'MOCK_IDENTITY_DISABLED' });
      expect(ctx.calls).toEqual([]);
    } finally {
      process.env.APODS_ATPROTO_ENABLE_PLC_SUBMISSION = 'false';
    }
  });

  test('is refused in production, where real accounts go through PLC provisioning', async () => {
    const before = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      const ctx = makeCtx({ canonicalAccountId: ACCOUNT });
      await expect(provision(ctx)).rejects.toMatchObject({ code: 403, type: 'MOCK_IDENTITY_DISABLED' });
      expect(ctx.calls).toEqual([]);
    } finally {
      process.env.NODE_ENV = before;
    }
  });

  test('refuses a webId that is not the canonical account', async () => {
    const ctx = makeCtx({ canonicalAccountId: ACCOUNT, webId: 'http://localhost:3000/mallory' });
    await expect(provision(ctx)).rejects.toMatchObject({ code: 403, type: 'ACCOUNT_BINDING_MISMATCH' });
    expect(ctx.calls).not.toContain('keys.generateSecp256k1Key');
    expect(ctx.calls).not.toContain('identitybindings.upsert');
  });

  test.each([['urn:example:alice'], ['http://user:pass@localhost:3000/alice'], ['ftp://localhost/alice']])(
    'refuses a canonicalAccountId that is not an HTTP(S) WebID: %s',
    async accountId => {
      const ctx = makeCtx({ canonicalAccountId: accountId });
      await expect(provision(ctx)).rejects.toMatchObject({ code: 400, type: 'INVALID_INPUT' });
      expect(ctx.calls).not.toContain('keys.generateSecp256k1Key');
    }
  );

  test.each([
    ['an active identity', { atprotoDid: 'did:plc:existing', atprotoHandle: 'alice.test', status: 'active' }],
    ['keys without a DID', { atSigningKeyRef: 'k1', atRotationKeyRef: 'k2', status: 'pending-plc' }],
    ['an external identity', { atprotoSource: 'external', atprotoManaged: false, status: 'active' }],
    ['a suspended account', { status: 'suspended' }]
  ])('does not overwrite an existing binding with %s', async (_label, existing) => {
    const ctx = makeCtx({ canonicalAccountId: ACCOUNT }, { canonicalAccountId: ACCOUNT, webId: ACCOUNT, ...existing });
    await expect(provision(ctx)).rejects.toMatchObject({ code: 409, type: 'IDENTITY_BINDING_EXISTS' });
    expect(ctx.calls).not.toContain('keys.generateSecp256k1Key');
    expect(ctx.calls).not.toContain('identitybindings.upsert');
  });

  test('provisions an account with no binding, or a managed binding with no ATProto identity yet', async () => {
    for (const existing of [null, { canonicalAccountId: ACCOUNT, webId: ACCOUNT, status: 'pending' }]) {
      const ctx = makeCtx({ canonicalAccountId: ACCOUNT }, existing);
      const result = await provision(ctx);
      expect(result).toMatchObject({ commitKeyRef: 'key-1', rotationKeyRef: 'key-2' });
      expect(ctx.calls.filter(action => action === 'identitybindings.upsert')).toHaveLength(1);
    }
  });
});
