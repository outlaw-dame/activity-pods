'use strict';

jest.mock('@semapps/crypto', () => ({ credentialsContext: [] }));

const { assertModuleSyntax } = require('../scripts/lib/semapps-dist-patch.ts');
const embed = require('../scripts/patch-semapps-activitypub-embed-answered-follow.ts');
const unreadable = require('../scripts/patch-semapps-activitypub-collection-unreadable-remote-items.ts');
const {
  ALICE,
  ACTIVITY_ID,
  pristine,
  patchedChain,
  loadPatchedModule,
  createOutboxHarness
} = require('./support/apdm-semapps-1.3.6');

// A WAFRN user's Follow of Alice, as WAFRN sends it.
const FOLLOW = {
  '@context': 'https://www.w3.org/ns/activitystreams',
  id: 'https://wafrn.example/fediverse/follows/1/2',
  type: 'Follow',
  actor: 'https://wafrn.example/fediverse/blog/interop',
  object: ALICE
};

// The patched SemApps modules loadPatchedModule gives, as far as these tests use them.
interface OutboxModule {
  actions: { post: { handler(this: unknown, ctx: unknown): Promise<unknown> } };
}
interface CollectionGetModule {
  handler(this: unknown, ctx: unknown): Promise<{ orderedItems: { id: string; [key: string]: unknown }[] }>;
}

// A job the outbox harness queued; its activity is the JSON-LD the Pod delivers.
interface QueuedJob {
  queue: string;
  data: { activity: any };
}

describe('embed the answered Follow in a delivered Accept or Reject', () => {
  test('patches the chained outbox into a valid module, verifies on a second run and refuses drift', () => {
    const chained = patchedChain({ until: 'remoteFederation:keys' }).outbox;
    const result = embed.patchOutbox(chained);
    expect(result.changed).toBe(true);
    expect(() => assertModuleSyntax(result.source)).not.toThrow();
    expect(embed.patchOutbox(result.source)).toEqual({ source: result.source, changed: false });
    expect(() => embed.patchOutbox(result.source.replace('var apdmPostedObject', 'var apdmOther'))).toThrow(/drifted/u);
    expect(() => embed.patchOutbox(chained.replace(embed.PERSIST_BEFORE, ''))).toThrow(/refusing/u);
    // It also applies to the pristine file, so it does not depend on the earlier patches' text.
    expect(embed.patchOutbox(pristine('outbox')).changed).toBe(true);
  });

  describe('outbox.post', () => {
    let outbox: OutboxModule;
    beforeAll(() => {
      outbox = loadPatchedModule('outbox', patchedChain().outbox);
    });
    afterEach(() => {
      delete process.env[embed.ENV];
    });

    // The read-back after persisting gives the Follow, which the Pod does not store, as its id.
    const post = async ({
      type = 'Accept',
      object = FOLLOW
    }: { type?: string; object?: typeof FOLLOW | string } = {}) => {
      const { service, jobs, ctx } = createOutboxHarness(outbox, {
        recipients: [FOLLOW.actor],
        respond: {
          'activitypub.activity.get': () => ({
            id: ACTIVITY_ID,
            type,
            actor: ALICE,
            object: typeof object === 'object' ? object.id : object,
            to: FOLLOW.actor
          })
        }
      });
      const previous = process.env.NODE_ENV;
      process.env.NODE_ENV = 'production';
      try {
        await outbox.actions.post.handler.call(
          service,
          ctx({ collectionUri: `${ALICE}/outbox`, '@context': 'c', type, actor: ALICE, object, to: FOLLOW.actor })
        );
      } finally {
        process.env.NODE_ENV = previous;
      }
      const remote = jobs.filter((job: QueuedJob) => job.queue === 'remotePost');
      expect(remote).toHaveLength(1);
      return remote[0].data.activity;
    };

    test('an Accept is delivered with the Follow it answers, without its @context', async () => {
      // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the @context is taken off
      const { '@context': ignored, ...follow } = FOLLOW;
      expect((await post()).object).toEqual(follow);
    });

    test('a Reject is delivered with the Follow too', async () => {
      expect((await post({ type: 'Reject' })).object).toMatchObject({ id: FOLLOW.id, type: 'Follow' });
    });

    test('other activities, an object posted as an id, and the kill switch keep the read-back', async () => {
      expect((await post({ type: 'Announce' })).object).toBe(FOLLOW.id);
      expect((await post({ object: FOLLOW.id })).object).toBe(FOLLOW.id);
      process.env[embed.ENV] = 'false';
      expect((await post()).object).toBe(FOLLOW.id);
    });
  });
});

describe('embed the undone activity in a delivered Undo', () => {
  // Alice's own Follow of a Misskey user, as the Pod stored it.
  const MISSKEY = 'https://misskey.example/users/9x1';
  const OWN_FOLLOW_ID = `${ALICE}/data/as/activity/follow-1`;
  const OWN_FOLLOW = {
    '@context': 'https://www.w3.org/ns/activitystreams',
    id: OWN_FOLLOW_ID,
    type: 'Follow',
    actor: ALICE,
    object: MISSKEY,
    to: MISSKEY
  };
  let outbox: OutboxModule;
  beforeAll(() => {
    outbox = loadPatchedModule('outbox', patchedChain().outbox);
  });
  afterEach(() => {
    delete process.env[embed.UNDO_ENV];
  });

  test('the patched outbox verifies on a second run and refuses an older patch', () => {
    const chained = patchedChain({ until: 'remoteFederation:keys' }).outbox;
    const result = embed.patchOutbox(chained);
    expect(embed.patchOutbox(result.source).changed).toBe(false);
    expect(() => embed.patchOutbox(result.source.replace(embed.UNDO_MARKER, 'APDM_OTHER'))).toThrow(/drifted/u);
  });

  // The read-back gives the undone activity as its id; `stored` is what the Pod's activity store returns for it.
  const undo = async ({
    stored = OWN_FOLLOW,
    object = OWN_FOLLOW_ID,
    type = 'Undo',
    transient
  }: { stored?: unknown; object?: string; type?: string; transient?: boolean } = {}) => {
    const { service, jobs, ctx } = createOutboxHarness(outbox, {
      recipients: [MISSKEY],
      respond: {
        'activitypub.activity.get': (params: { resourceUri: string }) => {
          if (params.resourceUri === ACTIVITY_ID) return { id: ACTIVITY_ID, type, actor: ALICE, object, to: MISSKEY };
          if (stored instanceof Error) throw stored;
          return stored;
        }
      }
    });
    const previous = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      await outbox.actions.post.handler.call(
        service,
        ctx({ collectionUri: `${ALICE}/outbox`, '@context': 'c', type, actor: ALICE, object, to: MISSKEY, transient })
      );
    } finally {
      process.env.NODE_ENV = previous;
    }
    const remote = jobs.filter((job: QueuedJob) => job.queue === 'remotePost');
    expect(remote).toHaveLength(1);
    return remote[0].data.activity;
  };

  test('an Undo of the Pod’s own Follow is delivered with that Follow, without its @context', async () => {
    // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the @context is taken off
    const { '@context': ignored, ...follow } = OWN_FOLLOW;
    expect((await undo()).object).toEqual(follow);
  });

  test('an Undo of a Like, Announce or Block is delivered with it too', async () => {
    for (const type of ['Like', 'Announce', 'Block']) {
      expect((await undo({ stored: { ...OWN_FOLLOW, type } })).object).toMatchObject({ id: OWN_FOLLOW_ID, type });
    }
  });

  test('someone else’s activity, another type, a different id, a remote id or a failed read keep the id', async () => {
    expect((await undo({ stored: { ...OWN_FOLLOW, actor: MISSKEY } })).object).toBe(OWN_FOLLOW_ID);
    expect((await undo({ stored: { ...OWN_FOLLOW, actor: { id: MISSKEY } } })).object).toBe(OWN_FOLLOW_ID);
    expect((await undo({ stored: { ...OWN_FOLLOW, type: 'Create' } })).object).toBe(OWN_FOLLOW_ID);
    expect((await undo({ stored: { ...OWN_FOLLOW, id: `${ALICE}/data/as/activity/other` } })).object).toBe(
      OWN_FOLLOW_ID
    );
    expect((await undo({ object: 'https://misskey.example/follows/1' })).object).toBe(
      'https://misskey.example/follows/1'
    );
    expect((await undo({ stored: new Error('not found') })).object).toBe(OWN_FOLLOW_ID);
  });

  test('an actor given as an object still counts as the Pod’s own', async () => {
    expect((await undo({ stored: { ...OWN_FOLLOW, actor: { id: ALICE } } })).object).toMatchObject({
      id: OWN_FOLLOW_ID
    });
  });

  test('other activities and the kill switch keep the read-back', async () => {
    expect((await undo({ type: 'Delete' })).object).toBe(OWN_FOLLOW_ID);
    process.env[embed.UNDO_ENV] = 'false';
    expect((await undo()).object).toBe(OWN_FOLLOW_ID);
  });
});

describe('embed the public quoting post in a delivered QuoteRequest', () => {
  const MASTODON = 'https://mastodon.example/users/bob';
  const QUOTED = 'https://mastodon.example/users/bob/statuses/1';
  const POST_ID = `${ALICE}/data/notes/quote-1`;
  const POST = {
    '@context': 'https://www.w3.org/ns/activitystreams',
    id: POST_ID,
    type: 'Note',
    attributedTo: ALICE,
    content: '<p>Look at this</p>',
    published: '2026-12-27T18:00:00Z',
    to: ['as:Public'],
    cc: [`${ALICE}/followers`],
    quote: QUOTED,
    'apods:privateNote': 'not copied'
  };
  let outbox: OutboxModule;
  beforeAll(() => {
    outbox = loadPatchedModule('outbox', patchedChain().outbox);
  });
  afterEach(() => {
    delete process.env[embed.QUOTE_ENV];
  });

  test('the patched outbox verifies on a second run and refuses an older patch', () => {
    const chained = patchedChain({ until: 'remoteFederation:keys' }).outbox;
    const result = embed.patchOutbox(chained);
    expect(embed.patchOutbox(result.source).changed).toBe(false);
    expect(() => embed.patchOutbox(result.source.replace(embed.QUOTE_MARKER, 'APDM_OTHER'))).toThrow(/drifted/u);
  });

  // `stored` is what the Pod returns for the quoting post.
  const request = async ({
    stored = POST as unknown,
    instrument = POST_ID,
    object = QUOTED,
    type = 'QuoteRequest'
  }: { stored?: unknown; instrument?: string; object?: string; type?: string } = {}) => {
    const reads: { resourceUri: string; webId: string }[] = [];
    const { service, jobs, ctx } = createOutboxHarness(outbox, {
      recipients: [MASTODON],
      respond: {
        'activitypub.activity.get': () => ({
          '@context': ['https://www.w3.org/ns/activitystreams', { QuoteRequest: 'https://w3id.org/fep/044f#QuoteRequest' }],
          id: ACTIVITY_ID,
          type,
          actor: ALICE,
          object,
          instrument,
          to: MASTODON
        }),
        'ldp.resource.get': (params: { resourceUri: string; webId: string }) => {
          reads.push(params);
          if (stored instanceof Error) throw stored;
          return stored;
        }
      }
    });
    const previous = process.env.NODE_ENV;
    process.env.NODE_ENV = 'production';
    try {
      await outbox.actions.post.handler.call(
        service,
        ctx({ collectionUri: `${ALICE}/outbox`, '@context': 'c', type, actor: ALICE, object, instrument, to: MASTODON })
      );
    } finally {
      process.env.NODE_ENV = previous;
    }
    const remote = jobs.filter((job: QueuedJob) => job.queue === 'remotePost');
    expect(remote).toHaveLength(1);
    return { activity: remote[0].data.activity, reads };
  };

  test('a QuoteRequest for a public post is delivered with that post, its quote link and terms that define it', async () => {
    const { activity, reads } = await request();
    expect(activity.instrument).toEqual({
      id: POST_ID,
      type: 'Note',
      attributedTo: ALICE,
      content: '<p>Look at this</p>',
      published: '2026-12-27T18:00:00Z',
      to: ['as:Public'],
      cc: [`${ALICE}/followers`],
      quote: QUOTED,
      quoteUri: QUOTED,
      _misskey_quote: QUOTED
    });
    expect(activity['@context'][0]).toBe('https://www.w3.org/ns/activitystreams');
    expect(activity['@context']).toContainEqual(
      expect.objectContaining({ quote: { '@id': 'https://w3id.org/fep/044f#quote', '@type': '@id' } })
    );
    expect(reads).toEqual([expect.objectContaining({ resourceUri: POST_ID, webId: 'system' })]);
  });

  test('the public address given in full or as an object, and a prefixed quote link, count too', async () => {
    const full = { ...POST, to: [{ id: 'https://www.w3.org/ns/activitystreams#Public' }] };
    expect((await request({ stored: full })).activity.instrument).toMatchObject({ id: POST_ID, quote: QUOTED });
    const { quote, ...unquoted } = POST;
    const prefixed = { ...unquoted, 'fedibird:quoteUri': quote };
    expect((await request({ stored: prefixed })).activity.instrument).toMatchObject({ id: POST_ID, quote: QUOTED });
  });

  test('a followers-only or direct post, someone else’s post, another quote or a failed read keep the id', async () => {
    const followersOnly = { ...POST, to: [`${ALICE}/followers`], cc: [] };
    const direct = { ...POST, to: [MASTODON], cc: [] };
    for (const stored of [
      followersOnly,
      direct,
      { ...POST, attributedTo: MASTODON },
      { ...POST, quote: 'https://mastodon.example/users/bob/statuses/2' },
      { ...POST, id: `${ALICE}/data/notes/other` },
      new Error('not found')
    ]) {
      expect((await request({ stored })).activity.instrument).toBe(POST_ID);
    }
  });

  test('a remote instrument, another activity and the kill switch are not read', async () => {
    const remote = await request({ instrument: 'https://mastodon.example/users/bob/statuses/9' });
    expect(remote.activity.instrument).toBe('https://mastodon.example/users/bob/statuses/9');
    expect(remote.reads).toEqual([]);
    expect((await request({ type: 'Announce' })).reads).toEqual([]);
    process.env[embed.QUOTE_ENV] = 'false';
    const off = await request();
    expect(off.activity.instrument).toBe(POST_ID);
    expect(off.reads).toEqual([]);
  });
});

describe('collection pages skip unreadable items on other servers', () => {
  test('patches the pristine collection get into a valid module, verifies on a second run and refuses drift', () => {
    const result = unreadable.patchGet(pristine('collectionGet'));
    expect(result.changed).toBe(true);
    expect(() => assertModuleSyntax(result.source)).not.toThrow();
    expect(unreadable.patchGet(result.source)).toEqual({ source: result.source, changed: false });
    expect(() => unreadable.patchGet(result.source.replace(unreadable.AFTER, unreadable.BEFORE))).toThrow(/drifted/u);
    expect(() => unreadable.patchGet(pristine('collectionGet').replace(unreadable.BEFORE, ''))).toThrow(/refusing/u);
  });

  describe('collection.get', () => {
    const COLLECTION = `${ALICE}/inbox`;
    const LOCAL = `${ALICE}/data/as/activity/1`;
    const PEERTUBE_ACCEPT = 'https://peertube.example/accepts/follows/1';
    let schema: CollectionGetModule;
    beforeAll(() => {
      schema = loadPatchedModule('collectionGet', patchedChain().collectionGet);
    });
    afterEach(() => {
      delete process.env[unreadable.ENV];
    });

    const failure = (code: number, message: string) => Object.assign(new Error(message), { code });

    // A page that starts at the local item; `fail` maps an item to the error its read throws.
    const page = async (fail: Record<string, Error>, stored: Record<string, unknown> = {}, calls: unknown[] = []) => {
      const service = { getCollectionDataset: () => 'alice' };
      const ctx = {
        service,
        params: { resourceUri: COLLECTION, afterEq: LOCAL, webId: 'system' },
        meta: {},
        broker: { logger: { debug() {} } },
        call: async (action: string, params: any, opts?: { meta?: unknown }) => {
          switch (action) {
            case 'jsonld.context.get':
              return {};
            case 'triplestore.query':
              // The cursor check, the collection's metadata, then its items.
              if (/\?itemExists/u.test(params.query)) return [{ itemExists: { value: 'true' } }];
              if (/\?dereferenceItems/u.test(params.query)) {
                const bool = (value: string) => ({
                  value,
                  datatype: { value: 'http://www.w3.org/2001/XMLSchema#boolean' }
                });
                return [
                  {
                    ordered: bool('true'),
                    dereferenceItems: bool('true'),
                    itemsPerPage: { value: '10', datatype: { value: 'http://www.w3.org/2001/XMLSchema#integer' } }
                  }
                ];
              }
              return [{ itemUri: { value: LOCAL } }, { itemUri: { value: PEERTUBE_ACCEPT } }];
            case 'ldp.resource.get':
              if (fail[params.resourceUri]) throw fail[params.resourceUri];
              return { id: params.resourceUri, type: 'Create' };
            case 'ldp.remote.getStored':
              calls.push({ params, meta: opts && opts.meta });
              if (stored[params.resourceUri] instanceof Error) throw stored[params.resourceUri];
              return stored[params.resourceUri];
            case 'jsonld.parser.compact':
              return params.input;
            default:
              return undefined;
          }
        }
      };
      return schema.handler.call(service, ctx);
    };

    test('an item another server will not serve is skipped instead of failing the page', async () => {
      const result = await page({ [PEERTUBE_ACCEPT]: failure(406, 'Not Acceptable') });
      expect(result.orderedItems.map(item => item.id)).toEqual([LOCAL]);
    });

    test('an unreadable item on the collection’s own server, and the kill switch, still fail the page', async () => {
      await expect(page({ [LOCAL]: failure(500, 'Fuseki is down') })).rejects.toThrow('Fuseki is down');
      process.env[unreadable.ENV] = 'false';
      await expect(page({ [PEERTUBE_ACCEPT]: failure(401, 'Unauthorized') })).rejects.toThrow('Unauthorized');
    });

    test('the Pod’s stored copy of an item its server will not serve is listed when it is public', async () => {
      const calls: unknown[] = [];
      const copy = {
        '@context': 'https://www.w3.org/ns/activitystreams',
        id: PEERTUBE_ACCEPT,
        type: 'Note',
        to: ['as:Public'],
        cc: 'https://peertube.example/followers'
      };
      const result = await page(
        { [PEERTUBE_ACCEPT]: failure(401, 'Unauthorized') },
        { [PEERTUBE_ACCEPT]: copy },
        calls
      );
      expect(result.orderedItems.map(item => item.id)).toEqual([LOCAL, PEERTUBE_ACCEPT]);
      expect(result.orderedItems[1]!['@context']).toBeUndefined();
      expect(calls).toEqual([
        {
          params: expect.objectContaining({ resourceUri: PEERTUBE_ACCEPT, webId: 'system' }),
          meta: { dataset: 'alice', webId: 'system' }
        }
      ]);
      const full = await page(
        { [PEERTUBE_ACCEPT]: failure(401, 'Unauthorized') },
        { [PEERTUBE_ACCEPT]: { ...copy, to: [{ id: 'https://www.w3.org/ns/activitystreams#Public' }] } }
      );
      expect(full.orderedItems.map(item => item.id)).toEqual([LOCAL, PEERTUBE_ACCEPT]);
    });

    test('a stored copy that is not public, another id, a failed read or the kill switch is never listed', async () => {
      const fail = { [PEERTUBE_ACCEPT]: failure(401, 'Unauthorized') };
      const followersOnly = { id: PEERTUBE_ACCEPT, type: 'Note', to: ['https://peertube.example/followers'] };
      for (const stored of [
        { [PEERTUBE_ACCEPT]: followersOnly },
        { [PEERTUBE_ACCEPT]: { id: 'https://peertube.example/other', type: 'Note', to: ['as:Public'] } },
        { [PEERTUBE_ACCEPT]: failure(500, 'store down') },
        {}
      ]) {
        const result = await page(fail, stored);
        expect(result.orderedItems.map(item => item.id)).toEqual([LOCAL]);
      }
      process.env[unreadable.ENV] = 'false';
      await expect(page(fail, { [PEERTUBE_ACCEPT]: { id: PEERTUBE_ACCEPT, to: ['as:Public'] } })).rejects.toThrow(
        'Unauthorized'
      );
    });
  });
});
