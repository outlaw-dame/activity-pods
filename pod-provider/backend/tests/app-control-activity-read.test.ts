// An app reads one of the owner's activities only through the collection its right covers: apods:ReadOutbox the
// activities in the outbox, apods:ReadInbox those in the inbox. Before, either right gave read on the whole activities
// container, which holds both what the owner sent and what they received.
jest.mock('@semapps/activitypub', () => ({
  FULL_ACTIVITY_TYPES: { CREATE: 'https://www.w3.org/ns/activitystreams#Create' },
  FULL_ACTOR_TYPES: { PERSON: 'https://www.w3.org/ns/activitystreams#Person' }
}));
jest.mock('@semapps/ldp', () => ({
  arrayOf: (value: unknown) => (value == null ? [] : ([] as unknown[]).concat(value)),
  getParentContainerUri: (uri: string) => uri.slice(0, uri.lastIndexOf('/')),
  // As on a Pod provider: the WebID is the provider's URL and the first path segment.
  getWebIdFromUri: (uri: string) => {
    const match = /^(https:\/\/[^/]+\/[^/]+)/u.exec(uri);
    return match ? match[1] : undefined;
  }
}));
const { AppControlMiddleware } = require('../middlewares/app-control.mts');

const baseUrl = 'https://provider.example/';
const owner = baseUrl + 'alice';
const other = baseUrl + 'bob';
const app = 'https://app.example/client';
// As on this provider (resourcesWithContainerPath: false): resources are not named after their container.
const SENT = `${owner}/data/0b1c`;
const RECEIVED = `${owner}/data/7d2e`;
const NEITHER = `${owner}/data/9f3a`;
const NOTE = `${owner}/data/4c5d`;

const outbox = new Set([SENT]);
const inbox = new Set([RECEIVED]);

type ServiceCall = [name: string, args: any];
interface ReadOptions {
  rights?: string[];
  webId?: string;
  paramsWebId?: string;
  registered?: boolean;
}
function read(resourceUri: string, options: ReadOptions = {}) {
  const { rights = [], paramsWebId, registered = true } = options;
  // An explicit `webId: undefined` is a request with no identity.
  const webId = 'webId' in options ? options.webId : app;
  const next = jest.fn(async (ctx: any) => ctx.params.webId);
  const ctx = {
    meta: { webId } as Record<string, unknown>,
    params: { resourceUri, ...(paramsWebId ? { webId: paramsWebId } : {}) } as Record<string, unknown>,
    call: jest.fn<Promise<unknown>, ServiceCall>(async (name, args) => {
      switch (name) {
        case 'triplestore.query': {
          const holding = /as:items <([^>]+)>/u.exec(args.query)?.[1] ?? '';
          return [
            ...(outbox.has(holding) ? [{ collection: { value: `${owner}/outbox` } }] : []),
            ...(inbox.has(holding) ? [{ collection: { value: `${owner}/inbox` } }] : [])
          ];
        }
        case 'app-registrations.isRegistered':
          return registered && args.appUri === app && args.podOwner === owner;
        case 'access-authorizations.getSpecialRights':
          return rights;
        default:
          throw new Error(`Unexpected call ${name}`);
      }
    })
  };
  const handler = AppControlMiddleware({ baseUrl }).localAction(next, { name: 'ldp.resource.get' });
  return { result: handler(ctx), ctx, next };
}

/** The identity the WebACL check then runs with: `system` when the app's right covers the activity. */
const readsAs = async (...args: Parameters<typeof read>) => {
  const { result, ctx } = read(...args);
  await result;
  return ctx.params.webId ?? ctx.meta.webId;
};

describe("an app reading one of the owner's activities", () => {
  test('apods:ReadOutbox reads the activities the owner sent, not those they received', async () => {
    expect(await readsAs(SENT, { rights: ['apods:ReadOutbox'] })).toBe('system');
    expect(await readsAs(RECEIVED, { rights: ['apods:ReadOutbox'] })).toBe(app);
  });

  test('apods:ReadInbox reads the activities the owner received, not those they sent', async () => {
    expect(await readsAs(RECEIVED, { rights: ['apods:ReadInbox'] })).toBe('system');
    expect(await readsAs(SENT, { rights: ['apods:ReadInbox'] })).toBe(app);
  });

  test("with both rights, both collections; an activity in neither keeps the app's own rights", async () => {
    const both = ['apods:ReadInbox', 'apods:ReadOutbox'];
    expect(await readsAs(SENT, { rights: both })).toBe('system');
    expect(await readsAs(RECEIVED, { rights: both })).toBe('system');
    expect(await readsAs(NEITHER, { rights: both })).toBe(app);
  });

  test('no right, or an app the owner has not registered, reads with its own rights', async () => {
    expect(await readsAs(SENT, { rights: [] })).toBe(app);
    expect(await readsAs(SENT, { rights: ['apods:ReadOutbox'], registered: false })).toBe(app);
  });

  test("the collections are read once, as system, in the Pod's own dataset", async () => {
    const { result, ctx } = read(SENT, { rights: ['apods:ReadOutbox'] });
    await result;
    const queries = ctx.call.mock.calls.filter(([name]) => name === 'triplestore.query');
    expect(queries).toHaveLength(1);
    const query = queries[0]?.[1];
    expect(query).toMatchObject({ dataset: 'alice', webId: 'system' });
    expect(query?.query).toContain(`<${owner}/outbox>`);
    expect(query?.query).toContain(`<${owner}/inbox>`);
  });

  test('a resource in neither collection costs one query, and other Pods and remote URIs none of the rights', async () => {
    const { result, ctx } = read(NOTE, { rights: ['apods:ReadOutbox'] });
    await result;
    expect(ctx.params.webId).toBeUndefined();
    expect(ctx.call.mock.calls.map(([name]) => name)).toEqual(['triplestore.query']);

    // Bob's outbox does not list it, and the app is not registered on Bob's Pod
    const bobs = read(`${other}/data/1a2b`, { rights: ['apods:ReadOutbox'] });
    await bobs.result;
    expect(bobs.ctx.params.webId).toBeUndefined();

    const remote = read('https://remote.example/activities/1', { rights: ['apods:ReadInbox'] });
    await remote.result;
    expect(remote.ctx.call).not.toHaveBeenCalled();
  });

  test('a URI that cannot be written into a query as it is goes unread by the check', async () => {
    for (const uri of [`${owner}/data/x> } ; DROP ALL ; { <a`, `${owner}/data/a b`, `${owner}/data/"x"`]) {
      const { result, ctx } = read(uri, { rights: ['apods:ReadOutbox'] });
      await result;
      expect(ctx.call).not.toHaveBeenCalled();
      expect(ctx.params.webId).toBeUndefined();
    }
  });

  test('the owner, system, anonymous readers and calls made for someone else are not touched', async () => {
    for (const webId of [owner, 'system', 'anon', undefined]) {
      const { result, ctx } = read(SENT, { rights: ['apods:ReadOutbox'], webId });
      await result;
      expect(ctx.call).not.toHaveBeenCalled();
      expect(ctx.params.webId).toBeUndefined();
    }
    const forOther = read(SENT, { rights: ['apods:ReadOutbox'], paramsWebId: 'https://someone.example/me' });
    await forOther.result;
    expect(forOther.ctx.call).not.toHaveBeenCalled();
    expect(forOther.ctx.params.webId).toBe('https://someone.example/me');
  });
});
