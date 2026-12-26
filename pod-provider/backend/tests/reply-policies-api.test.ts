/**
 * POST /api/reply-policies/resolve and /reply: the account that replies is the caller, or the user behind an app's
 * token, never the app itself.
 */
const { ReplyPoliciesApiService: service } = require('../services/reply-policies-api.service.mts');

const BASE = 'http://localhost:3000/';
const ALICE = 'http://localhost:3000/alice';
const APP = 'https://memory.example/activitypods/app';
const TARGET = 'https://remote.example/notes/1';

interface Caller {
  webId: string;
  impersonatedUser?: string;
  objectUri?: string;
  registered?: boolean;
  rights?: string[];
}

const ctxFor = ({
  webId,
  impersonatedUser,
  objectUri = TARGET,
  registered = true,
  rights = ['apods:PostOutbox']
}: Caller) => ({
  params: { objectUri, content: 'Hi' },
  meta: { webId, impersonatedUser },
  call: jest.fn(async (action: string) => {
    if (action === 'app-registrations.isRegistered') return registered;
    if (action === 'access-authorizations.getSpecialRights') return rights;
    return { pendingApproval: false };
  })
});
const run = (action: string, ctx: ReturnType<typeof ctxFor>) =>
  service.actions[action].handler.call({ toApiError: service.methods.toApiError }, ctx);

let previousHome: string | undefined;
beforeAll(() => {
  previousHome = process.env.SEMAPPS_HOME_URL;
  process.env.SEMAPPS_HOME_URL = BASE;
});
afterAll(() => {
  if (previousHome === undefined) delete process.env.SEMAPPS_HOME_URL;
  else process.env.SEMAPPS_HOME_URL = previousHome;
});

describe.each([
  ['resolve', 'reply-policies.resolveOutboundReplyPolicy'],
  ['reply', 'reply-policies.submitReply']
])('%s', (action, called) => {
  test('an account acts as itself', async () => {
    const ctx = ctxFor({ webId: ALICE });
    await run(action, ctx);
    expect(ctx.call).toHaveBeenCalledWith(
      called,
      expect.objectContaining({ objectUri: TARGET, replierActorUri: ALICE, webId: ALICE })
    );
  });

  test('a registered app with PostOutbox acts as the user behind its token', async () => {
    const ctx = ctxFor({ webId: APP, impersonatedUser: ALICE });
    await run(action, ctx);
    expect(ctx.call).toHaveBeenCalledWith(called, expect.objectContaining({ replierActorUri: ALICE, webId: ALICE }));
  });

  test.each([
    ['an app the user did not register', { webId: APP, impersonatedUser: ALICE, registered: false }, 403],
    ['an app without PostOutbox', { webId: APP, impersonatedUser: ALICE, rights: ['apods:ReadOutbox'] }, 403],
    ['nobody signed in', { webId: 'anon' }, 401]
  ])('refuses %s', async (_name, who, code) => {
    const ctx = ctxFor(who);
    await expect(run(action, ctx)).rejects.toMatchObject({ code });
    expect(ctx.call).not.toHaveBeenCalledWith(called, expect.anything());
  });

  test("a post on this provider is a valid target whatever the provider's address is", async () => {
    const ctx = ctxFor({ webId: ALICE, objectUri: 'http://localhost:3000/bob/data/1' });
    await run(action, ctx);
    expect(ctx.call).toHaveBeenCalledWith(
      called,
      expect.objectContaining({ objectUri: 'http://localhost:3000/bob/data/1' })
    );
  });

  test.each([
    'http://localhost:3001/bob/data/1',
    'http://remote.example/1',
    'https://127.0.0.1/1',
    'https://a:b@localhost:3000/x'
  ])('refuses %s', async objectUri => {
    await expect(run(action, ctxFor({ webId: ALICE, objectUri }))).rejects.toMatchObject({ code: 400 });
  });
});
