'use strict';

// Test the actual signup action, not merely a regex over its source.
// Keep external SemApps objects isolated: the release refusal must happen
// before any trusted service RPC or irreversible identity side effect.
jest.mock('@semapps/auth', () => ({ AuthLocalService: {} }));
jest.mock('../config/config', () => ({
  BASE_URL: 'https://pods.example/',
  FRONTEND_URL: 'https://app.example/',
  AUTH_ACCOUNTS_DATASET: 'settings',
  AUTH_RESERVED_USER_NAMES: [],
  FROM_NAME: 'Test Provider',
  FROM_EMAIL: 'no-reply@example.invalid'
}));
jest.mock('../config/transport', () => ({}));

const { AuthService: schema } = require('../services/core/auth.mts');

describe('production new-account signed-PDS release fuse', () => {
  const saved = {
    nodeEnv: process.env.NODE_ENV,
    atprotoOptOut: process.env.APODS_AUTO_PROVISION_ATPROTO_ON_SIGNUP
  };
  afterAll(() => {
    if (saved.nodeEnv === undefined) delete process.env.NODE_ENV;
    else process.env.NODE_ENV = saved.nodeEnv;
    if (saved.atprotoOptOut === undefined) delete process.env.APODS_AUTO_PROVISION_ATPROTO_ON_SIGNUP;
    else process.env.APODS_AUTO_PROVISION_ATPROTO_ON_SIGNUP = saved.atprotoOptOut;
  });

  const params = {
    username: 'new-account',
    email: 'new-account@example.invalid',
    password: 'DisposableOnlyPassword123',
    birthDate: '1990-05-17'
  };

  test.each(['true', 'false', undefined])(
    'refuses production signup before all account/PLC side effects with ATProto opt-out=%p',
    async flag => {
      process.env.NODE_ENV = 'production';
      if (flag === undefined) delete process.env.APODS_AUTO_PROVISION_ATPROTO_ON_SIGNUP;
      else process.env.APODS_AUTO_PROVISION_ATPROTO_ON_SIGNUP = flag;
      const call = jest.fn();
      const emit = jest.fn();
      const logger = { info: jest.fn(), error: jest.fn() };
      await expect(
        schema.actions.signup.call(
          { logger },
          {
            params,
            meta: {},
            call,
            emit
          }
        )
      ).rejects.toMatchObject({
        code: 503,
        type: 'ATPROTO_PDS_REPOSITORY_NOT_READY',
        data: { retryable: false }
      });
      expect(call).not.toHaveBeenCalled();
      expect(emit).not.toHaveBeenCalled();
    }
  );

  describe('hosted staging', () => {
    const crypto: typeof import('node:crypto') = require('node:crypto');
    const fs: typeof import('node:fs') = require('node:fs');
    const os: typeof import('node:os') = require('node:os');
    const path: typeof import('node:path') = require('node:path');
    const mode = require('../utils/paper-release-mode.mts').default;
    const project = '93161ec9-89dc-49a2-82a4-45220f357245';
    const environment = 'ec8fdfe3-31f3-4a77-8ef7-f9c7caa847df';
    const origins = {
      provider: 'https://paper-provider-staging.up.railway.app',
      frontend: 'https://paper-frontend-staging.up.railway.app',
      callback: 'https://paper-callback-staging.up.railway.app',
      // The ordinary provider registers in the public PLC directory, with handles under its signed domain.
      plc: 'https://plc.directory',
      handleDomain: 'staging.paper.example.org'
    };
    const { privateKey, publicKey } = crypto.generateKeyPairSync('ed25519');
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'auth-hosted-signup-'));
    const savedEnv = { ...process.env };
    const authorization = (expiresIn = 3600) => {
      const now = Math.floor(Date.now() / 1000);
      const bytes = Buffer.from(
        JSON.stringify({
          v: 1,
          mode: 'hosted-staging',
          railwayProjectId: project,
          railwayEnvironmentId: environment,
          origins,
          postgres: { host: 'postgres.railway.internal', database: 'paper' },
          fuseki: 'http://fuseki.railway.internal:3030',
          notBefore: now - 120,
          expiresAt: now + expiresIn
        })
      );
      const file = path.join(directory, crypto.randomUUID() + '.json');
      fs.writeFileSync(
        file,
        JSON.stringify({
          payload: bytes.toString('base64url'),
          signature: crypto.sign(null, bytes, privateKey).toString('base64url')
        }),
        { mode: 0o600 }
      );
      return file;
    };
    const hostedProvider = (extra: Record<string, string | undefined> = {}, expiresIn?: number) => {
      for (const key of Object.keys(process.env)) delete process.env[key];
      Object.assign(process.env, {
        PATH: savedEnv.PATH,
        NODE_ENV: 'production',
        PAPER_RELEASE_MODE: 'hosted-staging',
        PAPER_STAGING_AUTHORIZATION_FILE: authorization(expiresIn),
        RAILWAY_PROJECT_ID: project,
        RAILWAY_ENVIRONMENT_ID: environment,
        SEMAPPS_HOME_URL: origins.provider + '/',
        SEMAPPS_FRONTEND_URL: origins.frontend + '/',
        APODS_ATPROTO_PLC_DIRECTORY_URL: origins.plc,
        APODS_ATPROTO_HANDLE_DOMAIN: origins.handleDomain,
        // The ordinary provider's own triplestore login, on the signed Fuseki.
        SEMAPPS_SPARQL_ENDPOINT: 'http://fuseki.railway.internal:3030/',
        SEMAPPS_JENA_PASSWORD: 'provider-admin-password',
        ...extra
      });
    };
    // Signup there is invitation-only: the invitation store knows one valid invitation.
    const invitationCode = 'a'.repeat(40);
    const signup = async (extra: { invitationCode?: string } = { invitationCode }) => {
      const call = jest.fn(async action => {
        if (action === 'user-settings-api.resolveInvitationForSignup') {
          return { id: '01JFAKEINVITATION000000001', maxUses: 1, expiresAt: null, revoked: false };
        }
        throw new Error('TEST_REACHED_MODERATION_BOUNDARY');
      });
      const logger = { info: jest.fn(), warn: jest.fn(), error: jest.fn() };
      const invitationRedis = () => ({ eval: async () => 1 });
      const outcome = await schema.actions.signup
        .call({ logger, invitationRedis }, { params: { ...params, ...extra }, meta: {}, call, emit: jest.fn() })
        .then(
          () => 'returned',
          (error: { type?: string; message: string }) => error.type || error.message
        );
      return { outcome, calls: call.mock.calls.map(([action]) => action) };
    };
    beforeEach(() =>
      mode._resetForTests({ trustedKeys: [publicKey.export({ type: 'spki', format: 'der' }).toString('base64')] })
    );
    afterAll(() => {
      for (const key of Object.keys(process.env)) delete process.env[key];
      Object.assign(process.env, savedEnv);
      mode._resetForTests();
      fs.rmSync(directory, { recursive: true, force: true });
    });

    test('opens production signup on the verified hosted-staging provider, by invitation only', async () => {
      hostedProvider();
      expect(await signup()).toEqual({
        outcome: 'TEST_REACHED_MODERATION_BOUNDARY',
        calls: ['user-settings-api.resolveInvitationForSignup', 'username-moderation.assertSafe']
      });
      expect(await signup({})).toEqual({ outcome: 'SIGNUP_INVITATION_REQUIRED', calls: [] });
    });

    test.each([
      [
        'a Railway-hosted PLC directory',
        { APODS_ATPROTO_PLC_DIRECTORY_URL: 'https://paper-plc-staging.up.railway.app' }
      ],
      ['a missing handle domain', { APODS_ATPROTO_HANDLE_DOMAIN: undefined }]
    ])('keeps production signup closed with %s', async (_name, extra) => {
      hostedProvider(extra);
      for (const [key, value] of Object.entries(extra)) if (value === undefined) delete process.env[key];
      expect(await signup()).toEqual({ outcome: 'ATPROTO_PDS_REPOSITORY_NOT_READY', calls: [] });
    });

    test.each<[string, [Record<string, string | undefined>, number?], (() => void) | null]>([
      ['an expired authorization', [{}, -1], null],
      ['an untrusted signing key', [{}], () => mode._resetForTests({ trustedKeys: [] })],
      ['a different Railway environment', [{ RAILWAY_ENVIRONMENT_ID: '00000000-0000-0000-0000-000000000000' }], null],
      ['a disposable test fuse', [{ APODS_ACCOUNT_RESERVATION_DISPOSABLE: 'confirmed' }], null],
      ['another privileged credential', [{ ACCOUNT_ISSUER_SIGNING_PEM_B64: 'unexpected-signing-material' }], null],
      [
        'a triplestore password for another store',
        [{ SEMAPPS_SPARQL_ENDPOINT: 'http://other.railway.internal:3030/' }],
        null
      ],
      [
        'no staging authorization',
        [{ PAPER_RELEASE_MODE: undefined, PAPER_STAGING_AUTHORIZATION_FILE: undefined }],
        null
      ]
    ])('keeps production signup closed with %s', async (_name, args, after) => {
      hostedProvider(...args);
      for (const [key, value] of Object.entries(args[0])) if (value === undefined) delete process.env[key];
      if (after) after();
      expect(await signup()).toEqual({ outcome: 'ATPROTO_PDS_REPOSITORY_NOT_READY', calls: [] });
    });
  });

  test('isolated test fixture still reaches username moderation', async () => {
    process.env.NODE_ENV = 'test';
    process.env.APODS_AUTO_PROVISION_ATPROTO_ON_SIGNUP = 'false';
    const call = jest.fn<Promise<never>, [string]>(async () => {
      throw new Error('TEST_REACHED_MODERATION_BOUNDARY');
    });
    const logger = { info: jest.fn(), error: jest.fn() };
    await expect(
      schema.actions.signup.call(
        { logger },
        {
          params,
          meta: {},
          call,
          emit: jest.fn()
        }
      )
    ).rejects.toThrow('TEST_REACHED_MODERATION_BOUNDARY');
    expect(call.mock.calls[0]![0]).toBe('username-moderation.assertSafe');
  });
});
