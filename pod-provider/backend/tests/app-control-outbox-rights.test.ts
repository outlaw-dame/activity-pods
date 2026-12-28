// An app sends activities through the owner's outbox only with the right for what each one does. Before,
// apods:PostOutbox alone let it follow, like, boost, block, report and undo any of them as the owner.
const AS = 'https://www.w3.org/ns/activitystreams#';
jest.mock('@semapps/activitypub', () => ({
  FULL_ACTIVITY_TYPES: {
    CREATE: 'https://www.w3.org/ns/activitystreams#Create',
    UPDATE: 'https://www.w3.org/ns/activitystreams#Update',
    DELETE: 'https://www.w3.org/ns/activitystreams#Delete'
  },
  FULL_ACTOR_TYPES: { PERSON: 'https://www.w3.org/ns/activitystreams#Person' }
}));
jest.mock('@semapps/ldp', () => ({
  arrayOf: (value: unknown) => (value == null ? [] : ([] as unknown[]).concat(value)),
  getParentContainerUri: (uri: string) => uri.slice(0, uri.lastIndexOf('/')),
  getWebIdFromUri: (uri: string) => uri
}));
const { AppControlMiddleware } = require('../middlewares/app-control.mts');
const rules = require('../lib/app-outbox-rights.mts');

const baseUrl = 'https://provider.example/';
const owner = baseUrl + 'alice';
const app = 'https://app.example/client';
const NOTE = AS + 'Note';
const bob = 'https://remote.example/users/bob';
const FORBIDDEN = { code: 403 };

// What the Pod holds: activities of the owner, a follow request bob sent, a contact offer.
const stored: Record<string, Record<string, unknown>> = {
  [owner + '/data/note']: { type: NOTE },
  [owner + '/outbox/like']: { type: 'Like', actor: owner, object: 'https://remote.example/notes/1' },
  [owner + '/outbox/follow']: { type: 'Follow', actor: owner, object: bob },
  [owner + '/outbox/block']: { type: 'Block', actor: owner, object: bob },
  [owner + '/outbox/undo']: { type: 'Undo', actor: owner, object: owner + '/outbox/like' },
  [owner + '/outbox/note']: { type: 'Create', actor: owner, object: owner + '/data/note' },
  [owner + '/inbox/follow']: { type: 'Follow', actor: bob, object: owner },
  [owner + '/inbox/offer']: { type: 'Offer', actor: bob, object: owner },
  [owner + '/inbox/quote-request']: { type: 'QuoteRequest', actor: bob, object: owner + '/data/note' },
  'https://provider.example/bob/outbox/like': { type: 'Like', actor: baseUrl + 'bob', object: owner }
};

// A JSON-LD expansion stand-in: bare names and as: names in the ActivityStreams context.
const expand = (types: unknown[]) =>
  types.map(t =>
    typeof t === 'string' && t.startsWith('as:')
      ? AS + t.slice(3)
      : typeof t === 'string' && /^[A-Za-z]+$/.test(t)
        ? AS + t
        : t
  );

type ServiceCall = [name: string, args: any];
function post(activity: Record<string, unknown>, rights: string[]) {
  const next = jest.fn(async () => 'posted');
  const ctx = {
    meta: { webId: app } as Record<string, unknown>,
    params: { collectionUri: owner + '/outbox', ...activity },
    call: jest.fn<Promise<unknown>, ServiceCall>(async (name, args) => {
      if (name === 'app-registrations.isRegistered') return true;
      if (name === 'access-authorizations.getSpecialRights') return rights;
      if (name === 'data-authorizations.getForApp')
        return [
          {
            'interop:scopeOfAuthorization': 'interop:All',
            'interop:accessMode': ['acl:Read', 'acl:Write'],
            'interop:registeredShapeTree': 'https://shapes.example/notes'
          }
        ];
      if (name === 'ldp.resource.get') {
        if (!(args.resourceUri in stored)) throw Object.assign(new Error('Not found'), { code: 404 });
        return stored[args.resourceUri];
      }
      if (name === 'shape-trees.getShapeUri') return 'https://shapes.example/shape';
      if (name === 'shacl.getTypes') return [NOTE];
      if (name === 'jsonld.parser.expandTypes') return expand([].concat(args.types ?? []));
      throw Error('Unexpected service call ' + name);
    })
  };
  const middleware = AppControlMiddleware({ baseUrl, assertSafeTarget: async () => [] });
  return { next, ctx, promise: middleware.localAction(next, { name: 'activitypub.outbox.post' })(ctx) };
}
const allowed = async (activity: Record<string, unknown>, rights: string[]) => {
  const f = post(activity, rights);
  await expect(f.promise).resolves.toBe('posted');
  expect(f.next).toHaveBeenCalledTimes(1);
};
const refused = async (activity: Record<string, unknown>, rights: string[]) => {
  const f = post(activity, rights);
  await expect(f.promise).rejects.toMatchObject(FORBIDDEN);
  expect(f.next).not.toHaveBeenCalled();
};

const follow = { type: 'Follow', object: bob };
const like = { type: 'Like', object: 'https://remote.example/notes/1' };
const announce = { type: 'Announce', object: 'https://remote.example/notes/1' };
const block = { type: 'Block', object: bob };
const flag = { type: 'Flag', object: bob, content: 'spam' };

describe('blocks and reports need their own rights', () => {
  test.each([
    ['a Block', block],
    ['a Block written as:Block', { ...block, type: 'as:Block' }],
    ['a Block written as the full IRI', { ...block, type: AS + 'Block' }],
    ['a Flag', flag],
    ['an Undo of a stored Block', { type: 'Undo', object: owner + '/outbox/block' }],
    ['an Undo of a Block written out', { type: 'Undo', object: { type: 'Block', actor: owner, object: bob } }]
  ])('posting permission alone no longer sends %s', async (_label, activity) => {
    await refused(activity, ['apods:PostOutbox']);
  });

  test('a block needs apods:WriteBlocks, as in Settings', async () => {
    await allowed(block, ['apods:WriteBlocks']);
    await allowed({ type: 'Undo', object: owner + '/outbox/block' }, ['apods:WriteBlocks']);
    // The expanded form of the right counts too.
    await allowed(block, ['http://activitypods.org/ns/core#WriteBlocks']);
  });

  test('a report needs apods:WriteModeration', async () => {
    await allowed(flag, ['apods:WriteModeration']);
    await refused(flag, ['apods:WriteBlocks', 'apods:Follow', 'apods:Interact']);
  });
});

describe('follows, likes and boosts', () => {
  test('need apods:Follow or apods:Interact, without posting permission', async () => {
    await allowed(follow, ['apods:Follow']);
    await allowed(like, ['apods:Interact']);
    await allowed(announce, ['apods:Interact']);
    await allowed({ type: 'EmojiReact', object: 'https://remote.example/notes/1', content: '🔥' }, ['apods:Interact']);
    await allowed({ type: 'Undo', object: owner + '/outbox/like' }, ['apods:Interact']);
    await allowed({ type: 'Undo', object: { type: 'Follow', actor: owner, object: bob } }, ['apods:Follow']);
  });

  test('each right covers only its own kind', async () => {
    await refused(follow, ['apods:Interact']);
    await refused(like, ['apods:Follow']);
    await refused({ type: 'Undo', object: owner + '/outbox/follow' }, ['apods:Interact']);
    await refused({ type: ['Follow', 'Like'], object: bob }, ['apods:Follow']);
  });

  test('posting permission no longer covers them', async () => {
    expect(rules.POST_OUTBOX_COVERS_FOLLOWS_AND_INTERACTIONS).toBe(false);
    await refused(follow, ['apods:PostOutbox']);
    await refused(like, ['apods:PostOutbox']);
    await refused(announce, ['apods:PostOutbox']);
    await refused({ type: 'Undo', object: owner + '/outbox/like' }, ['apods:PostOutbox']);
    await refused({ type: 'Undo', object: { type: 'Follow', actor: owner, object: bob } }, ['apods:PostOutbox']);
    await refused({ type: 'Accept', object: owner + '/inbox/follow' }, ['apods:PostOutbox']);
  });

  test('the refusal names the right the app should ask its owner for', async () => {
    expect(rules.rightToAskFor('follow')).toBe('apods:Follow');
    expect(rules.rightToAskFor('interact')).toBe('apods:Interact');
    expect(rules.rightToAskFor('block')).toBe('apods:WriteBlocks');
    expect(rules.rightToAskFor('report')).toBe('apods:WriteModeration');
    expect(rules.rightToAskFor('post')).toBe('apods:PostOutbox');
    expect(rules.rightToAskFor('move')).toBeUndefined();
    const followed = post(follow, ['apods:PostOutbox']);
    await expect(followed.promise).rejects.toMatchObject({ code: 403, data: { missingRight: 'apods:Follow' } });
    const boosted = post(announce, ['apods:PostOutbox', 'apods:Follow']);
    await expect(boosted.promise).rejects.toMatchObject({ code: 403, data: { missingRight: 'apods:Interact' } });
  });

  test('nothing covers them without a right', async () => {
    await refused(follow, ['apods:ReadInbox', 'apods:WriteMutes']);
    await refused(like, []);
  });
});

describe('an Undo counts as what it undoes', () => {
  test('the stored activity decides, not an inline copy', async () => {
    // A Block stored under that id, called a Like inline.
    await refused({ type: 'Undo', object: { id: owner + '/outbox/block', type: 'Like' } }, ['apods:Interact']);
  });

  test("never undoes someone else's activity, or one that doesn't exist", async () => {
    await refused({ type: 'Undo', object: 'https://provider.example/bob/outbox/like' }, ['apods:Interact']);
    await refused({ type: 'Undo', object: owner + '/outbox/missing' }, ['apods:PostOutbox', 'apods:Interact']);
    await refused({ type: 'Undo', object: {} }, ['apods:PostOutbox']);
  });

  test('never undoes an Undo', async () => {
    await refused({ type: 'Undo', object: owner + '/outbox/undo' }, ['apods:PostOutbox', 'apods:Interact']);
  });

  test('an Undo of a post needs posting permission', async () => {
    await allowed({ type: 'Undo', object: owner + '/outbox/note' }, ['apods:PostOutbox']);
    await refused({ type: 'Undo', object: owner + '/outbox/note' }, ['apods:Interact', 'apods:Follow']);
  });
});

describe('answering a follow request', () => {
  test('Accept and Reject of a stored follow request need apods:Follow', async () => {
    await allowed({ type: 'Accept', object: owner + '/inbox/follow' }, ['apods:Follow']);
    await allowed({ type: 'Reject', object: owner + '/inbox/follow' }, ['apods:Follow']);
    await refused({ type: 'Accept', object: owner + '/inbox/follow' }, ['apods:Interact']);
  });

  test('anything else they answer needs posting permission, as before', async () => {
    await allowed({ type: 'Accept', object: owner + '/inbox/offer' }, ['apods:PostOutbox']);
    // A stored offer, called a Follow inline, is still an offer.
    await refused({ type: 'Accept', object: { id: owner + '/inbox/offer', type: 'Follow' } }, ['apods:Follow']);
  });
});

test('posts and other activities still need posting permission', async () => {
  await allowed({ type: 'Create', object: { type: NOTE } }, ['apods:PostOutbox']);
  await refused({ type: 'Create', object: { type: NOTE } }, ['apods:Follow', 'apods:Interact', 'apods:WriteBlocks']);
  await allowed({ type: 'as:Create', object: { type: NOTE } }, ['apods:PostOutbox']);
  await allowed({ type: 'Add', object: owner + '/data/note', target: owner + '/featured' }, ['apods:PostOutbox']);
  await refused({ type: 'Add', object: owner + '/data/note' }, ['apods:Follow']);
});

test('an account move is refused however it is written', async () => {
  for (const type of ['Move', 'as:Move', AS + 'Move', ['Create', 'Move']]) {
    await refused({ type, object: owner, target: 'https://elsewhere.example/alice' }, [
      'apods:PostOutbox',
      'apods:Follow',
      'apods:Interact',
      'apods:WriteBlocks',
      'apods:WriteModeration'
    ]);
  }
});

test("apods:Follow and apods:Interact alone open none of the owner's data", () => {
  // access-authorizations.mts counts them as capability-only, like the block and mute rights: no files or
  // collections rights come with them.
  for (const right of ['apods:Follow', 'apods:Interact', 'http://activitypods.org/ns/core#Follow']) {
    expect(rules.isOutboxCapabilityRight(right)).toBe(true);
  }
  for (const right of ['apods:PostOutbox', 'apods:ReadInbox', 'apods:Followers', undefined]) {
    expect(rules.isOutboxCapabilityRight(right)).toBe(false);
  }
});

// The Pod answers quote requests itself (services/quote-authorization.service.mts), as the owner. That
// answer passes; an app that sends the same answer without the right to post is still refused.
describe('answers to quote requests', () => {
  const answer = { type: 'Accept', object: owner + '/inbox/quote-request' };

  test('an app without posting permission may not answer a quote request', async () => {
    await refused(answer, []);
    await refused(answer, ['apods:Follow', 'apods:Interact']);
    await refused({ type: 'Reject', object: owner + '/inbox/quote-request' }, []);
  });

  test("the Pod's own answer, sent as the owner with no app token, passes", async () => {
    const next = jest.fn(async () => 'posted');
    const call = jest.fn(async () => {
      throw Error('the owner is not checked');
    });
    const ctx = {
      meta: { webId: owner, impersonatedUser: undefined } as Record<string, unknown>,
      params: { collectionUri: owner + '/outbox', ...answer },
      call
    };
    const middleware = AppControlMiddleware({ baseUrl, assertSafeTarget: async () => [] });
    await expect(middleware.localAction(next, { name: 'activitypub.outbox.post' })(ctx)).resolves.toBe('posted');
    expect(next).toHaveBeenCalledTimes(1);
    expect(call).not.toHaveBeenCalled();
  });

  test("'system' and anonymous callers are refused, as before", async () => {
    for (const webId of ['system', 'anon']) {
      const next = jest.fn(async () => 'posted');
      const ctx = { meta: { webId }, params: { collectionUri: owner + '/outbox', ...answer }, call: jest.fn() };
      const middleware = AppControlMiddleware({ baseUrl, assertSafeTarget: async () => [] });
      await expect(middleware.localAction(next, { name: 'activitypub.outbox.post' })(ctx)).rejects.toBeTruthy();
      expect(next).not.toHaveBeenCalled();
    }
  });
});
