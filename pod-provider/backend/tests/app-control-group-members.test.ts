// An app adds members only to WebACL groups it may change (the ones it created), as itself: never as 'system', which
// let it add anyone, itself included, to any group of the Pod (the owner's contacts, another app's groups, the groups
// that hold each app's rights on what it added).
jest.mock('@semapps/activitypub', () => ({ FULL_ACTIVITY_TYPES: {}, FULL_ACTOR_TYPES: {} }));
jest.mock('@semapps/ldp', () => ({
  arrayOf: (value: unknown) => (value == null ? [] : ([] as unknown[]).concat(value)),
  getWebIdFromUri: (uri: string) => uri
}));
const { AppControlMiddleware } = require('../middlewares/app-control.mts');

const baseUrl = 'https://provider.example/';
const owner = 'https://provider.example/alice';
const app = 'https://app.example/client';

function run({ webId = app, registered = true, rights = ['apods:CreateWacGroup'] } = {}) {
  const seen: { webId?: string }[] = [];
  const next = jest.fn(async (ctx: { meta: { webId?: string } }) => {
    seen.push({ webId: ctx.meta.webId });
    return 'ok';
  });
  const ctx = {
    meta: { webId },
    params: { username: 'alice', id: 'contacts', memberUri: app },
    call: jest.fn(async (name: string) => {
      if (name === 'app-registrations.isRegistered') return registered;
      if (name === 'access-authorizations.getSpecialRights') return rights;
      throw new Error(`Unexpected call ${name}`);
    })
  };
  const handler = AppControlMiddleware({ baseUrl }).localAction(next, { name: 'webacl.group.api_addMember' });
  return { promise: handler(ctx), seen, ctx };
}

describe('webacl.group.api_addMember for apps', () => {
  test('a registered app with apods:CreateWacGroup adds as itself, so SemApps checks its rights on the group', async () => {
    const { promise, seen, ctx } = run();
    await expect(promise).resolves.toBe('ok');
    expect(seen).toEqual([{ webId: app }]);
    expect(ctx.meta.webId).toBe(app);
  });

  test('without apods:CreateWacGroup it is refused', async () => {
    const { promise, seen } = run({ rights: [] });
    await expect(promise).rejects.toMatchObject({ code: 403 });
    expect(seen).toEqual([]);
  });

  test('the owner and other callers keep their own identity', async () => {
    const asOwner = run({ webId: owner });
    await asOwner.promise;
    expect(asOwner.seen).toEqual([{ webId: owner }]);

    const other = run({ webId: 'https://someone.example/me', registered: false });
    await other.promise;
    expect(other.seen).toEqual([{ webId: 'https://someone.example/me' }]);
  });
});
