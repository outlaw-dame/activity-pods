'use strict';

import type { consumeCoordinatedSignup } from '../services/utils/atproto-account-coordinator-client.mts';

const crypto: typeof import('node:crypto') = require('node:crypto');
const consumeOnce = jest.fn<Promise<{ admitted: boolean }>, Parameters<typeof consumeCoordinatedSignup>>(async () => ({
  admitted: true
}));
beforeEach(() => consumeOnce.mockReset().mockResolvedValue({ admitted: true }));

// The real signup action, with its configuration and its side-effecting
// helpers replaced; the identity provisioning, release mode, invitation and
// password-reset modules are the real ones.
function loadSignup() {
  // The AuthService schema, loaded fresh with the stubs below.
  let service: any;
  jest.isolateModules(() => {
    jest.doMock('@semapps/auth', () => ({ AuthLocalService: {} }));
    jest.doMock('../config/config.js', () => ({
      BASE_URL: 'https://paper.example.org',
      AUTH_ACCOUNTS_DATASET: 'settings',
      AUTH_RESERVED_USER_NAMES: [],
      FRONTEND_URL: null,
      FROM_NAME: 'Paper',
      FROM_EMAIL: 'noreply@example.org'
    }));
    jest.doMock('../config/transport.js', () => ({}));
    jest.doMock('../services/utils/atproto-account-coordinator-client.mts', () => ({
      consumeCoordinatedSignup: consumeOnce
    }));
    jest.doMock('../utils/account-signup-rollback-policy.mts', () => ({
      mustPreserveFailedSignup: () => false
    }));
    jest.doMock('../utils/jwt-key-dir.mts', () => ({
      resolveJwtKeyDir: (_env: unknown, fallback: string) => fallback
    }));
    jest.doMock('../utils/credential-fence.mts', () => ({ raiseCredentialFence: async () => undefined }));
    service = require('../services/core/auth.mts').AuthService;
  });
  return service;
}
// Every runtime import of auth.mts. A new one must be stubbed or kept real on purpose above.
const SPECIFIERS = [
  '../../config/config.js',
  '../../config/transport.js',
  '../../lib/birth-date.mts',
  '../../utils/account-signup-rollback-policy.mts',
  '../../utils/credential-fence.mts',
  '../../utils/jwt-key-dir.mts',
  '../../utils/login-of-identity.mts',
  '../../utils/mail-language.mts',
  '../../utils/mail-texts.mts',
  '../../utils/paper-release-mode.mts',
  '../../utils/password-reset.mts',
  '../../utils/provider-invitations.mts',
  '../utils/atproto-account-coordinator-client.mts',
  '../utils/fast-container-wait.mts',
  '../utils/signup-identity-provisioning.mts',
  '@semapps/auth',
  'moleculer',
  'node:crypto',
  'node:module',
  'path',
  'url-join'
];
test('auth imports only the modules this test stands in for or keeps real', () => {
  const source = require('node:fs').readFileSync(
    require('node:path').join(__dirname, '../services/core/auth.mts'),
    'utf8'
  );
  const specifiers = [
    ...source.matchAll(/^(?!import type)[^\n]*?(?:\bfrom\s+'([^']+)'|\brequire\(\s*'([^']+)'\s*\))/gm)
  ]
    .map(match => match[1] || match[2])
    .sort();
  expect(specifiers).toEqual(SPECIFIERS);
});
async function withFlags<T>(values: Record<string, string | undefined>, fn: () => Promise<T>): Promise<T> {
  const keys = [
    'NODE_ENV',
    'APODS_ACCOUNT_RESERVATION_DISPOSABLE',
    'APODS_ACCOUNT_COORDINATOR_DISPOSABLE',
    'APODS_ATPROTO_DATASET_ADMIN_DELEGATION_DISPOSABLE'
  ];
  const prior = Object.fromEntries(keys.map(x => [x, process.env[x]]));
  try {
    for (const key of keys) {
      if (values[key] === undefined) delete process.env[key];
      else process.env[key] = values[key];
    }
    return await fn();
  } finally {
    for (const key of keys) {
      if (prior[key] === undefined) delete process.env[key];
      else process.env[key] = prior[key];
    }
  }
}
const ticket = () => ({
  claim: {
    version: 1,
    dataset: 'claimtest-abc123def456',
    ownerWebid: 'https://paper.example.org/claimtest-abc123def456',
    reservationId: crypto.randomUUID()
  },
  signature: 'A'.repeat(86)
});
type Ticket = ReturnType<typeof ticket>;
interface CoordinatorAdmission {
  appScope: string;
  username: string;
  idempotencyKey: string;
  requestFingerprint: string;
  reservationId: string;
}
// The tests also send malformed values for username and signupReservationId.
interface SignupParams {
  username: unknown;
  password: string;
  email: string;
  datasetAdminTicket: Ticket | undefined;
  accountCoordinatorAdmission: CoordinatorAdmission | undefined;
  name: string;
  signupReservationId?: unknown;
}
interface RecordedCall {
  name: string;
  params: any;
  opts: unknown;
}
interface RecordedEvent {
  name: string;
  payload: unknown;
  opts: unknown;
}
type PickData = jest.Mock<Record<string, unknown>, [Record<string, unknown>]>;
interface SignupState {
  settings: { atproto: { autoProvisionOnSignup: boolean } };
  logger: { info: jest.Mock; error: jest.Mock; warn: jest.Mock };
  pickAccountData: PickData;
  pickWebIdData: PickData;
  _waitForKeyContainerWithTimeout: jest.Mock;
  _cleanupPartialAtprotoArtifacts?: jest.Mock;
}
function ctxWithTicket(datasetAdminTicket: Ticket | undefined) {
  const accountCoordinatorAdmission: CoordinatorAdmission | undefined = datasetAdminTicket
    ? {
        appScope: 'a'.repeat(64),
        username: 'claimtest-abc123def456',
        idempotencyKey: 'durable-key-example',
        requestFingerprint: 'b'.repeat(64),
        reservationId: datasetAdminTicket.claim.reservationId
      }
    : undefined;
  const events: RecordedEvent[] = [],
    calls: RecordedCall[] = [];
  const ctx = {
    params: {
      username: 'claimtest-abc123def456',
      password: 'safe-password',
      email: 'person@example.org',
      datasetAdminTicket,
      accountCoordinatorAdmission,
      name: 'A Person'
    } as SignupParams,
    meta: { unrelated: 'preserved' },
    calls,
    events,
    call: jest.fn(async (name: string, params?: any, opts?: unknown): Promise<unknown> => {
      calls.push({ name, params, opts });
      if (name === 'username-moderation.assertSafe') return true;
      if (name === 'dataset-provisioning.ensureSecureDataset') return { created: true };
      if (name === 'triplestore.dataset.exist') return true;
      if (name === 'auth.account.create')
        return {
          '@id': 'urn:test:canonical',
          username: 'claimtest-abc123def456',
          email: 'person@example.org'
        };
      if (name === 'webid.createWebId') return 'https://paper.example.org/claimtest-abc123def456';
      if (name === 'auth.account.attachWebId')
        return {
          '@id': 'urn:test:canonical',
          username: 'claimtest-abc123def456'
        };
      if (name === 'activitypub-provisioning.provisionForAccount')
        return {
          actorId: 'https://paper.example.org/claimtest-abc123def456'
        };
      if (name === 'auth.jwt.generateServerSignedToken') return 'session-redacted';
      throw Error('Unexpected action ' + name);
    }),
    emit: jest.fn((name: string, payload?: unknown, opts?: unknown) => events.push({ name, payload, opts }))
  };
  const state: SignupState = {
    settings: { atproto: { autoProvisionOnSignup: false } },
    logger: { info: jest.fn(), error: jest.fn(), warn: jest.fn() },
    pickAccountData: jest.fn(rest => rest),
    pickWebIdData: jest.fn(rest => rest),
    _waitForKeyContainerWithTimeout: jest.fn().mockResolvedValue(undefined)
  };
  return { ctx, state };
}

test('signed claim is rejected outside the exact disposable gate before side effects', async () => {
  const service = loadSignup();
  await withFlags({ NODE_ENV: 'test' }, async () => {
    const { ctx, state } = ctxWithTicket(ticket());
    await expect(service.actions.signup.call(state, ctx)).rejects.toMatchObject({
      type: 'ACCOUNT_DATASET_CLAIM_NOT_RELEASED'
    });
    expect(ctx.call).not.toHaveBeenCalled();
  });
  await withFlags(
    {
      NODE_ENV: 'test',
      APODS_ATPROTO_DATASET_ADMIN_DELEGATION_DISPOSABLE: 'confirmed'
    },
    async () => {
      const { ctx, state } = ctxWithTicket(ticket());
      await expect(service.actions.signup.call(state, ctx)).rejects.toMatchObject({
        type: 'ACCOUNT_RESERVATION_REQUIRED'
      });
      expect(ctx.call).not.toHaveBeenCalled();
    }
  );
  await withFlags(
    {
      NODE_ENV: 'production',
      APODS_ACCOUNT_RESERVATION_DISPOSABLE: 'confirmed',
      APODS_ATPROTO_DATASET_ADMIN_DELEGATION_DISPOSABLE: 'confirmed'
    },
    async () => {
      const { ctx, state } = ctxWithTicket(ticket());
      await expect(service.actions.signup.call(state, ctx)).rejects.toMatchObject({
        type: 'ATPROTO_PDS_REPOSITORY_NOT_READY'
      });
      expect(ctx.call).not.toHaveBeenCalled();
    }
  );
});
test('no claim is refused before moderation, dataset creation, WebID or DID', async () => {
  const service = loadSignup();
  await withFlags(
    {
      NODE_ENV: 'test',
      APODS_ACCOUNT_RESERVATION_DISPOSABLE: 'confirmed',
      APODS_ATPROTO_DATASET_ADMIN_DELEGATION_DISPOSABLE: 'confirmed'
    },
    async () => {
      const { ctx, state } = ctxWithTicket(undefined);
      await expect(service.actions.signup.call(state, ctx)).rejects.toMatchObject({
        type: 'ACCOUNT_RESERVATION_REQUIRED'
      });
      expect(ctx.call).not.toHaveBeenCalled();
    }
  );
});
test('provider rejects a ticket for the legacy owner path before consuming admission', async () => {
  await withFlags(
    {
      NODE_ENV: 'test',
      APODS_ACCOUNT_RESERVATION_DISPOSABLE: 'confirmed',
      APODS_ACCOUNT_COORDINATOR_DISPOSABLE: 'confirmed',
      APODS_ATPROTO_DATASET_ADMIN_DELEGATION_DISPOSABLE: 'confirmed'
    },
    async () => {
      const claim = ticket();
      claim.claim.ownerWebid = 'https://paper.example.org/users/' + claim.claim.dataset;
      const { ctx, state } = ctxWithTicket(claim);
      await expect(loadSignup().actions.signup.call(state, ctx)).rejects.toMatchObject({
        type: 'ACCOUNT_DATASET_OWNER_MISMATCH'
      });
      expect(consumeOnce).not.toHaveBeenCalled();
      expect(ctx.call).not.toHaveBeenCalled();
    }
  );
});
test('real auth.signup passes ticket only as dataset action param, not account/WebID/profile/meta/event', async () => {
  const service = loadSignup();
  await withFlags(
    {
      NODE_ENV: 'test',
      APODS_ACCOUNT_RESERVATION_DISPOSABLE: 'confirmed',
      APODS_ACCOUNT_COORDINATOR_DISPOSABLE: 'confirmed',
      APODS_ATPROTO_DATASET_ADMIN_DELEGATION_DISPOSABLE: 'confirmed'
    },
    async () => {
      const claim = ticket(),
        { ctx, state } = ctxWithTicket(claim);
      const result = await service.actions.signup.call(state, ctx);
      expect(consumeOnce).toHaveBeenCalledTimes(1);
      expect(consumeOnce.mock.calls[0]![0]).toEqual({
        ticket: claim,
        admission: ctx.params.accountCoordinatorAdmission,
        dataset: 'claimtest-abc123def456'
      });
      expect(result).not.toHaveProperty('token');
      expect(ctx.calls.some(c => c.name === 'auth.jwt.generateServerSignedToken')).toBe(false);
      expect(ctx.calls.find(c => c.name === 'auth.account.create')!.params.signupReservationId).toBe(
        claim.claim.reservationId
      );
      expect(result.webId).toBe('https://paper.example.org/claimtest-abc123def456');
      const delegation = ctx.calls.filter(x => x.name === 'dataset-provisioning.ensureSecureDataset');
      expect(delegation).toHaveLength(1);
      expect(delegation[0]!.params).toEqual({
        dataset: 'claimtest-abc123def456',
        datasetAdminTicket: claim
      });
      expect(delegation[0]!.opts).toBeUndefined();
      expect(state.pickAccountData).toHaveBeenCalled();
      expect(state.pickAccountData.mock.calls[0]![0].datasetAdminTicket).toBeUndefined();
      expect(state.pickAccountData.mock.calls[0]![0].accountCoordinatorAdmission).toBeUndefined();
      expect(state.pickWebIdData).toHaveBeenCalled();
      expect(state.pickWebIdData.mock.calls[0]![0].datasetAdminTicket).toBeUndefined();
      expect(state.pickWebIdData.mock.calls[0]![0].accountCoordinatorAdmission).toBeUndefined();
      expect(ctx.meta).toEqual({ unrelated: 'preserved', skipObjectsWatcher: true });
      expect(JSON.stringify(ctx.events)).not.toContain(claim.signature);
      expect(JSON.stringify(ctx.events)).not.toContain('durable-key-example');
      expect(
        JSON.stringify(ctx.calls.filter(x => x.name !== 'dataset-provisioning.ensureSecureDataset'))
      ).not.toContain(claim.signature);
    }
  );
});

test('one-time PG invocation failure stops real signup before dataset/account/WebID/DID creation', async () => {
  const service = loadSignup();
  await withFlags(
    {
      NODE_ENV: 'test',
      APODS_ACCOUNT_RESERVATION_DISPOSABLE: 'confirmed',
      APODS_ACCOUNT_COORDINATOR_DISPOSABLE: 'confirmed',
      APODS_ATPROTO_DATASET_ADMIN_DELEGATION_DISPOSABLE: 'confirmed'
    },
    async () => {
      consumeOnce.mockRejectedValueOnce(
        Object.assign(Error('PG fence already consumed'), {
          code: 'ACCOUNT_COORDINATOR_INVOCATION_ALREADY_CLAIMED'
        })
      );
      const { ctx, state } = ctxWithTicket(ticket());
      await expect(service.actions.signup.call(state, ctx)).rejects.toMatchObject({
        code: 409,
        type: 'ACCOUNT_SIGNUP_ALREADY_CLAIMED',
        data: { retryable: false }
      });
      expect(ctx.call.mock.calls.map(c => c[0])).toEqual(['username-moderation.assertSafe']);
      expect(ctx.emit).not.toHaveBeenCalled();
      consumeOnce.mockRejectedValueOnce(Error('unknown PG result'));
      const second = ctxWithTicket(ticket());
      await expect(service.actions.signup.call(second.state, second.ctx)).rejects.toMatchObject({
        code: 503,
        type: 'ACCOUNT_SIGNUP_ADMISSION_UNCERTAIN'
      });
      expect(second.ctx.call.mock.calls.map(c => c[0])).toEqual(['username-moderation.assertSafe']);
    }
  );
});

test('client cannot inject or erase the provider-owned enrollment fence', async () => {
  const service = loadSignup();
  await withFlags({ NODE_ENV: 'test' }, async () => {
    for (const marker of [null, '', false, 'ready']) {
      const { ctx, state } = ctxWithTicket(undefined);
      ctx.params.signupReservationId = marker;
      await expect(service.actions.signup.call(state, ctx)).rejects.toMatchObject({
        type: 'ACCOUNT_ENROLLMENT_INPUT_DENIED'
      });
      expect(ctx.call).not.toHaveBeenCalled();
    }
  });
});

test('delegated signup requires a username before admission and account side effects', async () => {
  const service = loadSignup();
  await withFlags(
    {
      NODE_ENV: 'test',
      APODS_ACCOUNT_RESERVATION_DISPOSABLE: 'confirmed',
      APODS_ACCOUNT_COORDINATOR_DISPOSABLE: 'confirmed',
      APODS_ATPROTO_DATASET_ADMIN_DELEGATION_DISPOSABLE: 'confirmed'
    },
    async () => {
      for (const username of [undefined, null, '', false]) {
        const { ctx, state } = ctxWithTicket(ticket());
        ctx.params.username = username;
        await expect(service.actions.signup.call(state, ctx)).rejects.toMatchObject({
          type: 'ACCOUNT_RESERVATION_REQUIRED'
        });
        expect(ctx.call).not.toHaveBeenCalled();
        expect(consumeOnce).not.toHaveBeenCalled();
      }
    }
  );
});

test.each(['webid.createWebId', 'activitypub-provisioning.provisionForAccount'])(
  'keeps the coordinated account fenced after a lost reply from %s',
  async failedAction => {
    await withFlags(
      {
        NODE_ENV: 'test',
        APODS_ACCOUNT_RESERVATION_DISPOSABLE: 'confirmed',
        APODS_ACCOUNT_COORDINATOR_DISPOSABLE: 'confirmed',
        APODS_ATPROTO_DATASET_ADMIN_DELEGATION_DISPOSABLE: 'confirmed'
      },
      async () => {
        const { ctx, state } = ctxWithTicket(ticket());
        const dispatch = ctx.call;
        ctx.call = jest.fn(async (action, ...args) => {
          if (action === failedAction) throw new Error('Lost reply');
          return dispatch(action, ...args);
        });
        state._cleanupPartialAtprotoArtifacts = jest.fn();
        await expect(loadSignup().actions.signup.call(state, ctx)).rejects.toMatchObject({
          type: 'ACCOUNT_IDENTITY_RECONCILIATION_REQUIRED',
          data: { retryable: false }
        });
        expect(consumeOnce).toHaveBeenCalledTimes(1);
        expect(ctx.call.mock.calls.map(([action]) => action)).toContain('auth.account.create');
        expect(ctx.call.mock.calls.map(([action]) => action)).not.toContain('auth.account.remove');
        expect(state._cleanupPartialAtprotoArtifacts).not.toHaveBeenCalled();
      }
    );
  }
);

// A known address stores a token and sends an email, so waiting for either would tell it from an unknown one.
test('a password reset request answers without waiting for the account lookup or the email', async () => {
  const actions: string[] = [];
  const ctx = {
    params: { email: 'alice@mail.provider.net' },
    call: (action: string) => {
      actions.push(action);
      return new Promise(() => {});
    }
  };
  const service = { logger: { info() {}, warn() {} }, passwordResetRedis: async () => ({}) };
  await expect(loadSignup().actions.resetPassword.call(service, ctx)).resolves.toEqual({ ok: true });
  expect(actions).toEqual(['auth.account.findByEmail']);
});

describe('completing a password reset', () => {
  const token = 'a'.repeat(64);
  const webId = 'https://paper.example.org/alice';
  const account = { webId, email: 'alice@mail.provider.net', hashedPassword: 'old', resetPasswordToken: token };

  async function complete(failing?: string, failsAfterReset = false, others: string[] = []) {
    const { resetMarker } = require('../utils/password-reset.mts');
    const actions: string[] = [];
    const ctx = {
      params: { email: account.email, token, password: 'correct horse battery' },
      call: async (action: string) => {
        actions.push(action);
        if (action === 'auth.account.findByEmail') return account;
        if (action === failing && (!failsAfterReset || actions.includes('auth.account.setNewPassword')))
          throw new Error('sidecar down');
        if (action === 'login-identities.ofLogin') return others;
        return {};
      }
    };
    const service = {
      settings: {},
      logger: { warn() {} },
      passwordResetRedis: async () => ({ eval: async () => resetMarker(account) })
    };
    const outcome = await loadSignup()
      .actions.setNewPassword.call(service, ctx)
      .catch((error: unknown) => error);
    return { actions, outcome };
  }

  test('changes nothing when ATProto apps cannot be signed out', async () => {
    const { actions, outcome } = await complete('app-passwords-api.revokeAtprotoSessions');
    expect(outcome).toMatchObject({ code: 503, type: 'PASSWORD_RESET_UNAVAILABLE' });
    expect(actions).toEqual([
      'auth.account.findByEmail',
      'login-identities.ofLogin',
      'app-passwords-api.revokeAtprotoSessions'
    ]);
  });

  test('keeps the passkeys and the password when app passwords cannot be removed', async () => {
    const { actions, outcome } = await complete('app-passwords-api.removeAllForWebId');
    expect(outcome).toMatchObject({ code: 503, type: 'PASSWORD_RESET_UNAVAILABLE' });
    expect(actions).not.toContain('passkeys-api.removeAllForWebId');
    expect(actions).not.toContain('auth.account.setNewPassword');
  });

  const removals = ['app-passwords-api.removeAllForWebId', 'passkeys-api.removeAllForWebId'];

  test('removes credentials again once the old password is dead', async () => {
    const { actions, outcome } = await complete();
    expect(outcome).toEqual({ ok: true });
    expect(actions.slice(1)).toEqual([
      'login-identities.ofLogin',
      'app-passwords-api.revokeAtprotoSessions',
      ...removals,
      'auth.account.setNewPassword',
      ...removals
    ]);
  });

  test('covers every Pod that the sign-in opens', async () => {
    const { actions, outcome } = await complete(undefined, false, ['https://paper.example.org/studio']);
    expect(outcome).toEqual({ ok: true });
    const revoke = 'app-passwords-api.revokeAtprotoSessions';
    expect(actions.slice(2)).toEqual([
      revoke,
      revoke,
      ...removals,
      ...removals,
      'auth.account.setNewPassword',
      ...removals,
      ...removals
    ]);
  });

  test('changes nothing when the Pods of the sign-in are not known', async () => {
    const { actions, outcome } = await complete('login-identities.ofLogin');
    expect(outcome).toMatchObject({ code: 503, type: 'PASSWORD_RESET_UNAVAILABLE' });
    expect(actions).toEqual(['auth.account.findByEmail', 'login-identities.ofLogin']);
  });

  test('a failure after the password is set stops neither the reset nor the other removals', async () => {
    const { actions, outcome } = await complete('app-passwords-api.removeAllForWebId', true);
    expect(outcome).toEqual({ ok: true });
    expect(actions.slice(-2)).toEqual(removals);
  });
});
