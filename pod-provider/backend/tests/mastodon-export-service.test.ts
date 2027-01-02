'use strict';

// The lists someone takes along to another fediverse server (services/mastodon-export.service.mts).

const { MastodonExportService: definition, addressOfActor } = require('../services/mastodon-export.service.mts');

const ALICE = 'https://pod.example/alice';
type CallParams = Record<string, any>;

function createHarness({
  following = [],
  settings = {},
  actors = {},
  rateLimited = false
}: {
  following?: string[];
  settings?: Record<string, Record<string, unknown>[]>;
  actors?: Record<string, Record<string, unknown>>;
  rateLimited?: boolean;
} = {}) {
  const queries: string[] = [];
  const call = async (action: string, params: CallParams): Promise<unknown> => {
    switch (action) {
      case 'rate-limiter.check':
        return { allowed: !rateLimited };
      case 'auth.account.findByWebId':
        return { username: 'alice' };
      case 'activitypub.actor.get':
        return { id: ALICE, following: `${ALICE}/following` };
      case 'triplestore.query': {
        queries.push(params.query);
        const after = JSON.parse(/STR\(\?item\) > ("[^"]*")/.exec(params.query)![1]!);
        return [...following]
          .sort()
          .filter(item => item > after)
          .slice(0, 101)
          .map(value => ({ item: { value } }));
      }
      case 'user-settings-api.list':
        return { data: settings[params.container] ?? [] };
      case 'fediverse-move.resolveActor': {
        const actor = actors[params.identifier];
        if (!actor) throw new Error('unreachable');
        return { actorUri: params.identifier, actor };
      }
      default:
        throw new Error(`unexpected call ${action}`);
    }
  };
  const service = { ...definition.methods, logger: { info() {}, warn() {} } };
  const page = (type: string, after?: string, webId: string = ALICE) =>
    definition.actions.page.handler.call(service, { params: { type, after }, meta: { webId }, call });
  return { page, queries };
}

describe('mastodon-export', () => {
  test('writes the accounts someone follows as addresses, a page at a time', async () => {
    const following = Array.from({ length: 130 }, (_, i) => `https://one.example/users/u${String(i).padStart(3, '0')}`);
    const actors = Object.fromEntries(following.map(uri => [uri, { preferredUsername: uri.split('/').pop() }]));
    const { page } = createHarness({ following, actors });
    const first = await page('following');
    expect(first.rows).toHaveLength(100);
    expect(first.rows[0]).toBe('u000@one.example');
    expect(first.next).toBe('https://one.example/users/u099');
    const second = await page('following', first.next);
    expect(second.rows).toHaveLength(30);
    expect(second.next).toBeNull();
  });

  test('says whose server did not answer', async () => {
    const gone = 'https://gone.example/u/c';
    const here = 'https://two.example/u/b';
    const { page } = createHarness({ following: [gone, here], actors: { [here]: { preferredUsername: 'bo' } } });
    expect(await page('following')).toEqual({ rows: ['bo@two.example'], unnamed: [gone], next: null });
  });

  test('a cursor that is no URL reaches no query', async () => {
    const { page, queries } = createHarness();
    await page('following', '") } DROP ALL #');
    expect(queries[0]).toContain('STR(?item) > ""');
  });

  test('blocked and muted accounts of the fediverse only, and blocked domains', async () => {
    const ana = 'https://one.example/users/ana';
    const { page } = createHarness({
      actors: { [ana]: { preferredUsername: 'ana' } },
      settings: {
        blocks: [
          { subjectProtocol: 'ap', subjectCanonicalId: ana },
          { subjectProtocol: 'ap', subjectCanonicalId: '@bo@two.example' },
          { subjectProtocol: 'at', subjectCanonicalId: 'did:plc:abcdefghijklmnopqrstuvwx' }
        ],
        'trust-sources': [
          { sourceType: 'domain-blocklist', source: 'Bad.example' },
          { sourceType: 'domain-blocklist', source: 'not a domain' },
          { sourceType: 'labeler', source: 'labels.example' }
        ]
      }
    });
    expect((await page('blocks')).rows.sort()).toEqual(['ana@one.example', 'bo@two.example']);
    expect(await page('domain_blocks')).toEqual({ rows: ['bad.example'], unnamed: [], next: null });
  });

  test('is for the signed-in owner, and limited', async () => {
    await expect(createHarness().page('following', undefined, 'anon')).rejects.toMatchObject({ code: 401 });
    await expect(createHarness({ rateLimited: true }).page('blocks')).rejects.toMatchObject({ code: 429 });
  });
});

describe('addressOfActor', () => {
  test('takes the address a server states over the one its URL suggests', () => {
    const uri = 'https://social.example.com/users/ana';
    expect(addressOfActor(uri, { preferredUsername: 'ana' })).toBe('ana@social.example.com');
    expect(addressOfActor(uri, { preferredUsername: 'ana', webfinger: 'ana@example.com' })).toBe('ana@example.com');
  });

  test('never lets a name break out of its column', () => {
    for (const preferredUsername of ['=cmd|x', 'a,b', 'a\nb', '', undefined]) {
      expect(addressOfActor('https://x.example/u/1', { preferredUsername })).toBeNull();
    }
  });
});
