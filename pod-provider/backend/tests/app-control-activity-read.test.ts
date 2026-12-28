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
const ACTIVITIES = `${owner}/data/as/activity`;
const SENT = `${ACTIVITIES}/sent-dm`;
const RECEIVED = `${ACTIVITIES}/received`;
const NEITHER = `${ACTIVITIES}/accept`;
const NOTE = `${owner}/data/as/object/note`;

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
        case 'activitypub.activity.getContainerUri':
          return `${args.webId}/data/as/activity`;
        case 'app-registrations.isRegistered':
          return registered && args.appUri === app && args.podOwner === owner;
        case 'access-authorizations.getSpecialRights':
          return rights;
        case 'activitypub.collection.includes':
          if (args.collectionUri === `${owner}/outbox`) return outbox.has(args.itemUri);
          if (args.collectionUri === `${owner}/inbox`) return inbox.has(args.itemUri);
          return false;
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

  test('resources outside the activities container, and other Pods, are left alone', async () => {
    const { result, ctx } = read(NOTE, { rights: ['apods:ReadOutbox'] });
    await result;
    expect(ctx.params.webId).toBeUndefined();
    expect(ctx.call).toHaveBeenCalledTimes(1); // the container lookup only

    const bobs = read(`${other}/data/as/activity/x`, { rights: ['apods:ReadOutbox'] });
    await bobs.result;
    expect(bobs.ctx.params.webId).toBeUndefined();

    const remote = read('https://remote.example/activities/1', { rights: ['apods:ReadInbox'] });
    await remote.result;
    expect(remote.ctx.call).not.toHaveBeenCalled();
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

  test('the container itself is not an activity', async () => {
    expect(await readsAs(ACTIVITIES, { rights: ['apods:ReadOutbox'] })).toBe(app);
  });
});
