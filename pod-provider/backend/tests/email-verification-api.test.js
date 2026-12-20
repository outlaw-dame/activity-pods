/**
 * The email verification routes: the owner's token reaches the session check, and the proven address is kept
 * in the settings dataset, since the generic account update is closed in production.
 */
jest.mock('../utils/owner-session.mts', () => ({
  verifyOwnerSession: jest.fn(async ctx => {
    if (ctx.meta.$headers?.authorization !== 'Bearer owner') {
      const error = new Error('Authentication required');
      error.code = 401;
      throw error;
    }
    return { webId: 'https://pods.example.org/alice' };
  })
}));
jest.mock('../utils/provider-invitations.mts', () => ({ providerInvitationRedis: () => null }));
// Interpolates like the real tag, so the queries carry their values.
jest.mock('@semapps/triplestore', () => ({
  sanitizeSparqlQuery: (strings, ...values) => strings.reduce((query, part, i) => query + part + (i < values.length ? values[i] : ''), '')
}), { virtual: true });
jest.mock('../config/config.js', () => ({ BASE_URL: 'https://pods.example.org/', INSTANCE_NAME: 'Pods' }));

const { EmailVerificationApiService: service } = require('../services/email-verification-api.service.mts');

const WEBID = 'https://pods.example.org/alice';

function harness() {
  const triples = new Map();
  const calls = [];
  const state = { accountId: 'urn:account:alice' };
  const self = {
    settings: { dailyLimit: 50, instanceName: 'Pods', color: '#000' },
    logger: { warn: jest.fn() },
    broker: { call: jest.fn() }
  };
  for (const [name, fn] of Object.entries(service.methods)) self[name] = fn.bind(self);
  const ctx = {
    params: {},
    meta: {},
    call: jest.fn(async (action, params) => {
      calls.push(action);
      if (action === 'auth.account.findByWebId') return { '@id': state.accountId, webId: WEBID, email: 'alice@mail.example.co' };
      if (action === 'auth.account.update') throw Object.assign(new Error('denied'), { code: 403 });
      if (action === 'triplestore.update') {
        expect(params).toMatchObject({ dataset: 'settings', webId: 'system' });
        const email = /apods:verifiedEmail "([^"]+)"/.exec(params.query)?.[1];
        const at = /apods:verifiedAt "([^"]+)"/.exec(params.query)?.[1];
        const accountId = /apods:accountId "([^"]+)"/.exec(params.query)?.[1];
        expect(params.query).toContain(`apods:webId ${JSON.stringify(WEBID)}`);
        triples.set('proof', { email, at, accountId });
        return null;
      }
      if (action === 'triplestore.query') {
        const proof = triples.get('proof');
        const asked = /apods:accountId "([^"]+)"/.exec(params.query)?.[1];
        return proof && proof.accountId === asked ? [{ email: { value: proof.email }, at: { value: proof.at } }] : [];
      }
      throw new Error(`unexpected ${action}`);
    })
  };
  return { self, ctx, calls, triples, state };
}

describe('email verification routes', () => {
  test('the route passes request headers to the session check', async () => {
    const added = [];
    const broker = { call: jest.fn(async (_action, params) => added.push(params.route)) };
    await service.started.call({ broker });
    const route = added[0];
    const ctx = { meta: {} };
    const headers = {};
    route.onBeforeCall(ctx, route, { headers: { authorization: 'Bearer owner' } }, { setHeader: (k, v) => { headers[k] = v; } });
    expect(ctx.meta.$headers).toEqual({ authorization: 'Bearer owner' });
    expect(headers['Cache-Control']).toBe('no-store');
  });

  test('status needs the owner token', async () => {
    const { self, ctx } = harness();
    await expect(service.actions.status.call(self, ctx)).rejects.toMatchObject({ code: 401 });
    ctx.meta.$headers = { authorization: 'Bearer owner' };
    await expect(service.actions.status.call(self, ctx)).resolves.toMatchObject({ verified: false });
  });

  test('the proof is saved in the settings dataset, not by the closed account update', async () => {
    const { self, ctx, calls } = harness();
    ctx.meta.$headers = { authorization: 'Bearer owner' };
    await self.saveProof(ctx, WEBID, 'urn:account:alice', 'alice@mail.example.co', '2026-12-20T01:00:00.000Z');
    const account = await self.findAccount(ctx, WEBID);
    expect(account).toMatchObject({ emailVerified: 'alice@mail.example.co', emailVerifiedAt: '2026-12-20T01:00:00.000Z' });
    await expect(service.actions.status.call(self, ctx)).resolves.toMatchObject({ verified: true });
    expect(calls).not.toContain('auth.account.update');
  });

  test('a new account with the same WebID does not inherit an old proof', async () => {
    const { self, ctx, state } = harness();
    ctx.meta.$headers = { authorization: 'Bearer owner' };
    await self.saveProof(ctx, WEBID, 'urn:account:alice', 'alice@mail.example.co', '2026-12-20T01:00:00.000Z');
    state.accountId = 'urn:account:alice-again';
    await expect(service.actions.status.call(self, ctx)).resolves.toMatchObject({ verified: false });
  });
});
