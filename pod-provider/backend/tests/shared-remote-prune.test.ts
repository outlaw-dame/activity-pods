/**
 * Pruning the shared store: whole threads, untouched for 90 days, none a local user interacted with.
 */
import type { Store as OxigraphStore } from 'oxigraph';

const prune = require('../services/shared-remote-prune.service.mts');
const shared = require('../middlewares/shared-remote-store.mts');

describe('the pruning queries', () => {
  const cutoff = new Date('2026-09-22T00:00:00Z');

  test('a thread goes only when every post is dated, all before the cutoff, and none is kept', () => {
    const query = prune.candidatesQuery(cutoff, 100);
    expect(query).toContain('GROUP BY ?thread');
    expect(query).toContain('COUNT(?kept) = 0');
    expect(query).toContain('SUM(IF(BOUND(?opened), 0, 1)) = 0');
    expect(query).toContain('2026-09-22T00:00:00.000Z');
    expect(query).toContain('GRAPH ?g { ?p a ?type');
    expect(query).toContain(shared.META_GRAPH);
    expect(query).toMatch(/LIMIT 100$/);
  });

  test('undated posts are dated today rather than never pruned', () => {
    const query = prune.backfillQuery(new Date('2026-12-21T00:00:00Z'));
    expect(query).toContain('FILTER NOT EXISTS');
    expect(query).toContain('2026-12-21T00:00:00.000Z');
  });

  test('90 days by default, and the switches', () => {
    expect(prune.pruneDays({})).toBe(90);
    expect(prune.pruneDays({ POD_SHARED_REMOTE_PRUNE_DAYS: '30' })).toBe(30);
    expect(prune.pruneDays({ POD_SHARED_REMOTE_PRUNE_DAYS: '0' })).toBe(90);
    expect(prune.isEnabled({})).toBe(true);
    expect(prune.isEnabled({ POD_SHARED_REMOTE_PRUNE: 'false' })).toBe(false);
    expect(prune.isEnabled({ POD_SHARED_REMOTE_STORE: 'false' })).toBe(false);
  });
});

// A call the fake broker received, with the SPARQL it was given.
interface BrokerCall {
  action: string;
  params: { query: string; dataset?: string };
}

describe('a pruning pass', () => {
  const POST = 'https://remote.example/notes/1';
  const run = async ({ exists = true, posts = [POST] } = {}) => {
    const calls: BrokerCall[] = [];
    const broker = {
      call: jest.fn(async (action: string, params: BrokerCall['params']) => {
        calls.push({ action, params });
        if (action === 'triplestore.dataset.exist') return exists;
        if (action === 'triplestore.query') {
          if (params.query.startsWith('ASK')) return false;
          return posts.map(value => ({ post: { value }, thread: { value } }));
        }
        return undefined;
      })
    };
    const service = { broker, logger: { info: jest.fn(), warn: jest.fn() } };
    const result = await prune.SharedRemotePruneService.methods.runPrune.call(service, 90, 100);
    return { result, calls };
  };

  test('removes each pruned post, what it carries under its id, and its dates and marks', async () => {
    shared.defaultState.recent.remember(POST, 'h');
    const { result, calls } = await run();
    expect(result).toEqual({ posts: 1 });
    const deletes = calls.filter(c => c.action === 'triplestore.update' && c.params.query.includes('DELETE'));
    expect(deletes).toHaveLength(1);
    expect(deletes[0]!.params.query).toContain(`<${POST}>`);
    expect(deletes[0]!.params.query).toContain(shared.BODY_OF);
    expect(deletes[0]!.params.query).toContain(shared.META_GRAPH);
    expect(deletes[0]!.params.query).toContain(shared.KEPT);
    expect(deletes[0]!.params.query).toContain(shared.LAST_OPENED);
    expect(deletes[0]!.params.dataset).toBe(shared.SHARED_DATASET);
    expect(shared.defaultState.recent.isCurrent(POST, 'h')).toBe(false);
  });

  test('does nothing before the shared store exists', async () => {
    const { result, calls } = await run({ exists: false });
    expect(result).toEqual({ posts: 0 });
    expect(
      calls.filter(c => c.action.startsWith('triplestore.') && c.action !== 'triplestore.dataset.exist')
    ).toHaveLength(0);
  });
});

describe('the pruning queries, run on Oxigraph', () => {
  const oxigraph = require('oxigraph');
  const AS = 'https://www.w3.org/ns/activitystreams#';
  const XSD = 'http://www.w3.org/2001/XMLSchema#dateTime';
  const post = (uri: string, { context, opened, kept }: { context?: string; opened?: string; kept?: boolean } = {}) => {
    const graph = shared.bodyGraphOf(uri, '');
    let update = `INSERT DATA { GRAPH <${graph}> { <${uri}> a <${AS}Note> ${context ? `; <${AS}context> <${context}>` : ''} . } }`;
    update += ` ; INSERT DATA { GRAPH <${shared.META_GRAPH}> { <${graph}> <${shared.BODY_OF}> <${uri}> } }`;
    if (opened)
      update += ` ; INSERT DATA { GRAPH <${shared.META_GRAPH}> { <${uri}> <${shared.LAST_OPENED}> "${opened}"^^<${XSD}> } }`;
    if (kept) update += ` ; INSERT DATA { GRAPH <${shared.META_GRAPH}> { <${uri}> <${shared.KEPT}> true } }`;
    return update;
  };

  test('only whole threads untouched since the cutoff, with nothing kept, are candidates', () => {
    const store = new oxigraph.Store();
    const old = '2026-01-01T00:00:00Z';
    const recent = '2026-12-20T00:00:00Z';
    store.update(post('https://a.example/1', { context: 'https://a.example/t1', opened: old }));
    store.update(post('https://a.example/2', { context: 'https://a.example/t1', opened: old }));
    store.update(post('https://a.example/3', { context: 'https://a.example/t2', opened: old }));
    store.update(post('https://a.example/4', { context: 'https://a.example/t2', opened: recent }));
    store.update(post('https://a.example/5', { opened: old, kept: true }));
    store.update(post('https://a.example/6', { opened: old }));
    store.update(post('https://a.example/7')); // no date yet
    store.update(prune.backfillQuery(new Date('2026-12-21T00:00:00Z')));
    const cutoff = new Date('2026-09-22T00:00:00Z');
    const found = [...store.query(prune.candidatesQuery(cutoff, 100))].map(b => b.get('post').value).sort();
    expect(found).toEqual(['https://a.example/1', 'https://a.example/2', 'https://a.example/6']);
  });

  test('a thread named by a tag: counts as its posts alone, and answers to our own posts stay', () => {
    const store = new oxigraph.Store();
    const old = '2026-01-01T00:00:00Z';
    const cutoff = new Date('2026-09-22T00:00:00Z');
    const context = 'tag:a.example,2026:objectType=Conversation';
    store.update(post('https://a.example/1', { context, opened: old }));
    store.update(post('https://a.example/2', { opened: old }));
    store.update(
      `INSERT DATA { GRAPH <${shared.bodyGraphOf('https://a.example/2', '')}> { <https://a.example/2> <${AS}inReplyTo> <https://pods.example/alice/data/1> } }`
    );
    const found = (baseUrl?: string) =>
      [...store.query(prune.candidatesQuery(cutoff, 100, baseUrl))]
        .map(b => [b.get('post').value, b.get('thread').value])
        .sort();
    expect(found('https://pods.example/')).toEqual([['https://a.example/1', 'https://a.example/1']]);
    expect(found()).toHaveLength(2);
    store.update(prune.pruneUpdate('https://a.example/1', 'https://a.example/1', cutoff));
    expect(found('https://pods.example/')).toEqual([]);
  });
});

test('a pruning pass on Oxigraph removes the bodies, their records and the dates, and nothing else', async () => {
  const oxigraph = require('oxigraph');
  const store = new oxigraph.Store();
  const AS = 'https://www.w3.org/ns/activitystreams#';
  const XSD = 'http://www.w3.org/2001/XMLSchema#dateTime';
  for (const [uri, opened] of [
    ['https://a.example/old', '2026-01-01T00:00:00Z'],
    ['https://a.example/new', '2026-12-20T00:00:00Z']
  ]) {
    store.update(
      shared.replaceUnlessNewerUpdate(
        uri,
        `<${uri}> a <${AS}Note> .\n<${uri}> <${AS}tag> _:t .\n_:t <${AS}name> "x" .`,
        null,
        shared.bodyGraphOf(uri, '')
      )
    );
    store.update(
      `INSERT DATA { GRAPH <${shared.META_GRAPH}> { <${uri}> <${shared.LAST_OPENED}> "${opened}"^^<${XSD}> } }`
    );
  }
  const before = store.size;
  const broker = {
    call: async (action: string, params: BrokerCall['params']) => {
      if (action === 'triplestore.dataset.exist') return true;
      if (action === 'triplestore.update') return store.update(params.query);
      const answer = store.query(params.query);
      if (typeof answer === 'boolean') return answer;
      return [...answer].map(b => Object.fromEntries([...b.entries()].map(([k, v]) => [k, { value: v.value }])));
    }
  };
  const result = await prune.SharedRemotePruneService.methods.runPrune.call(
    { broker, logger: { info: jest.fn(), warn: jest.fn() } },
    90,
    100
  );
  expect(result).toEqual({ posts: 1 });
  expect(store.size).toBe(before / 2);
  expect(store.query(`ASK { GRAPH ?g { <https://a.example/new> ?p ?o } }`)).toBe(true);
  expect(store.query(`ASK { GRAPH ?g { <https://a.example/old> ?p ?o } }`)).toBe(false);
});

test('a post opened or kept after it was picked is not pruned, nor anything in its thread', () => {
  const oxigraph = require('oxigraph');
  const AS = 'https://www.w3.org/ns/activitystreams#';
  const XSD = 'http://www.w3.org/2001/XMLSchema#dateTime';
  const cutoff = new Date('2026-09-22T00:00:00Z');
  const thread = 'https://a.example/t1';
  const setUp = () => {
    const store = new oxigraph.Store();
    for (const uri of ['https://a.example/1', 'https://a.example/2']) {
      store.update(
        shared.replaceUnlessNewerUpdate(
          uri,
          `<${uri}> a <${AS}Note> .\n<${uri}> <${AS}context> <${thread}> .`,
          null,
          shared.bodyGraphOf(uri, '')
        )
      );
      store.update(
        `INSERT DATA { GRAPH <${shared.META_GRAPH}> { <${uri}> <${shared.LAST_OPENED}> "2026-01-01T00:00:00Z"^^<${XSD}> } }`
      );
    }
    return store;
  };
  const bodies = (store: OxigraphStore) =>
    store.query(`ASK { GRAPH <${shared.META_GRAPH}> { ?g <${shared.BODY_OF}> <https://a.example/1> } }`);

  // Still untouched: it goes.
  let store = setUp();
  store.update(prune.pruneUpdate('https://a.example/1', thread, cutoff));
  expect(bodies(store)).toBe(false);

  // Another post in its thread was bookmarked meanwhile: it stays.
  store = setUp();
  store.update(`INSERT DATA { GRAPH <${shared.META_GRAPH}> { <https://a.example/2> <${shared.KEPT}> true } }`);
  store.update(prune.pruneUpdate('https://a.example/1', thread, cutoff));
  expect(bodies(store)).toBe(true);

  // It was opened meanwhile: it stays, with its new date.
  store = setUp();
  store.update(
    `DELETE WHERE { GRAPH <${shared.META_GRAPH}> { <https://a.example/1> <${shared.LAST_OPENED}> ?d } } ;
     INSERT DATA { GRAPH <${shared.META_GRAPH}> { <https://a.example/1> <${shared.LAST_OPENED}> "2026-12-22T00:00:00Z"^^<${XSD}> } }`
  );
  store.update(prune.pruneUpdate('https://a.example/1', thread, cutoff));
  expect(bodies(store)).toBe(true);
  expect(store.query(`ASK { GRAPH <${shared.META_GRAPH}> { <https://a.example/1> <${shared.LAST_OPENED}> ?d } }`)).toBe(
    true
  );
});
