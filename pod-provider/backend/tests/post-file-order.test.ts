/**
 * The files of a post keep the order the poster put them.
 *
 * SemApps' own create, put and get run here in a real broker, over an Oxigraph store. A store gives the triples of one
 * property in any order, so each answer is shuffled, as reads on a busy Pod are.
 */
import type { Store as OxigraphStore } from 'oxigraph';

const path = require('node:path');
const oxigraph = require('oxigraph');
const { ServiceBroker } = require('moleculer');

const semapps = (file: string) => require(path.join(__dirname, '../node_modules/@semapps', file));
const LdpResource = semapps('ldp/dist/services/resource/index.js').default;
const JsonldParser = semapps('jsonld/dist/services/parser/index.js').default;

const { PostAttachmentOrderMiddleware } = require('../middlewares/post-attachment-order.mts');
const { PostEditHistoryMiddleware, readHistory } = require('../middlewares/post-edit-history.mts');
const { numberPostFiles, presentPostFiles, sortPostFiles } = require('../utils/post-attachment-order.mts');

const BASE = 'http://localhost:3000/';
const POST = `${BASE}alice/data/1`;
const JSON_LD = 'application/ld+json';
const CONTEXT = {
  '@vocab': 'https://www.w3.org/ns/activitystreams#',
  as: 'https://www.w3.org/ns/activitystreams#',
  apods: 'http://activitypods.org/ns/core#',
  schema: 'http://schema.org/',
  id: '@id',
  type: '@type',
  url: { '@type': '@id' },
  attributedTo: { '@type': '@id' }
};
const file = (type: string, name: string) => ({ type, name, url: `https://media.example/${name}` });
const FILES = [
  file('Video', 'stripes'),
  file('Video', 'square'),
  file('Image', 'oval'),
  file('Audio', 'voice'),
  file('Image', 'last')
];
const note = (attachment: unknown, more: object = {}) => ({
  '@context': CONTEXT,
  id: POST,
  type: 'Note',
  content: 'One post',
  attachment,
  ...more
});
const namesOf = (post: any): string[] => post.attachment.map((item: any) => item.name);

let store: OxigraphStore;
let broker: any;
// Changes the order of the store's answer from one read to the next, the same way on each run.
let turn = 0;
const shuffle = <T>(items: T[]): T[] => {
  turn += 1;
  const at = turn % Math.max(items.length, 1);
  return [...items.slice(at), ...items.slice(0, at)].reverse();
};
const positions = () => (store.match(null, oxigraph.namedNode('http://schema.org/position')) as unknown[]).length;

beforeAll(async () => {
  broker = new ServiceBroker({
    logger: false,
    middlewares: [PostAttachmentOrderMiddleware(), PostEditHistoryMiddleware({ baseUrl: BASE })]
  });
  const empty = (name: string, actions: object) => broker.createService({ name, actions });
  empty('triplestore', {
    query: (ctx: any) => {
      const answer = store.query(ctx.params.query);
      const nquads = shuffle(answer as unknown[])
        .map(quad => `${quad} .`)
        .join('\n');
      return ctx.call('jsonld.parser.fromRDF', { dataset: nquads, options: { format: 'application/n-quads' } });
    },
    update: (ctx: any) => store.update(ctx.params.query)
  });
  empty('jsonld', {});
  empty('jsonld.document-loader', { loadWithCache: () => null });
  empty('jsonld.context', { get: () => CONTEXT });
  broker.createService(JsonldParser);
  empty('ontologies', { getRdfPrefixes: () => '' });
  empty('ldp.remote', { isRemote: () => false });
  empty('ldp.registry', { getByUri: () => ({}) });
  broker.createService({
    ...LdpResource,
    settings: { ...LdpResource.settings, baseUrl: BASE },
    actions: {
      ...LdpResource.actions,
      exist: (ctx: any) => store.query(`ASK { <${ctx.params.resourceUri}> ?p ?o }`)
    }
  });
  // An HTTP read, and the activity that is sent out.
  empty('ldp.api', { get: (ctx: any) => ctx.call('ldp.resource.get', { ...ctx.params, webId: 'system' }) });
  await broker.start();
});
afterAll(() => broker.stop());
beforeEach(() => {
  store = new oxigraph.Store();
});

const create = (resource: object) =>
  broker.call('ldp.resource.create', { resource, contentType: JSON_LD, webId: 'system' });
const put = (resource: object) => broker.call('ldp.resource.put', { resource, contentType: JSON_LD, webId: 'system' });
const inside = (resourceUri = POST) =>
  broker.call('ldp.resource.get', { resourceUri, accept: JSON_LD, webId: 'system' });
const overHttp = (resourceUri = POST) => broker.call('ldp.api.get', { resourceUri, accept: JSON_LD });

describe('the files of a post in a real store', () => {
  test('come back in the order they were put in, on every read', async () => {
    await create(note(FILES));
    for (let read = 0; read < 8; read += 1) {
      const post = await overHttp();
      expect(namesOf(post)).toEqual(['stripes', 'square', 'oval', 'voice', 'last']);
      expect(JSON.stringify(post)).not.toContain('position');
      expect(namesOf(await inside())).toEqual(namesOf(post));
    }
  });

  test('an edit that moves and removes files leaves nothing behind', async () => {
    await create(note(FILES));
    expect(positions()).toBe(5);
    const read = await overHttp();
    await put({ ...read, attachment: [read.attachment[3], read.attachment[0]] });
    expect(namesOf(await overHttp())).toEqual(['voice', 'stripes']);
    expect(positions()).toBe(2);
    await put(note([FILES[1]]));
    expect(positions()).toBe(0);
  });

  test('saving a post as it was is no edit, and moving a file is one', async () => {
    await create(note(FILES, { published: '2027-01-02T12:00:00Z' }));
    await put(await overHttp());
    expect((await overHttp()).updated).toBeUndefined();
    const read = await overHttp();
    await put({ ...read, attachment: [...read.attachment].reverse() });
    const moved = await overHttp();
    expect(namesOf(moved)).toEqual(['last', 'voice', 'oval', 'square', 'stripes']);
    expect(moved.updated).toBeDefined();
    const [before] = readHistory(moved);
    expect(namesOf(before)).toEqual(['stripes', 'square', 'oval', 'voice', 'last']);
    expect(JSON.stringify(before)).not.toContain('position');
  });

  test('a file moved by code that read the post inside the Pod is an edit too', async () => {
    await create(note(FILES, { published: '2027-01-02T12:00:00Z' }));
    const read = await inside();
    expect(JSON.stringify(read)).toContain('position');
    await put(read);
    expect((await overHttp()).updated).toBeUndefined();
    await put({ ...read, attachment: [...read.attachment].reverse() });
    const moved = await overHttp();
    expect(namesOf(moved)).toEqual(['last', 'voice', 'oval', 'square', 'stripes']);
    expect(moved.updated).toBeDefined();
    expect(readHistory(moved)).toHaveLength(1);
  });

  test('keep their order in the Create that carries the post', async () => {
    const { '@context': context, id, ...copy } = note(FILES);
    const CREATE = `${BASE}alice/data/2`;
    await create({ '@context': context, id: CREATE, type: 'Create', object: { ...copy, 'as:current': { id } } });
    for (let read = 0; read < 4; read += 1)
      expect(namesOf((await overHttp(CREATE)).object)).toEqual(namesOf(note(FILES)));
  });

  test('a post stored before, without numbers, still reads and is numbered when it is next saved', async () => {
    store.update(`PREFIX as: <https://www.w3.org/ns/activitystreams#> INSERT DATA {
      <${POST}> a as:Note ; as:content "Old" ; as:attachment [ a as:Image ; as:name "a" ], [ a as:Image ; as:name "b" ] }`);
    const old = await overHttp();
    expect(namesOf(old).sort()).toEqual(['a', 'b']);
    await put({ ...old, content: 'Edited' });
    for (let read = 0; read < 4; read += 1) expect(namesOf(await overHttp())).toEqual(namesOf(old));
  });
});

describe('what is written and read elsewhere', () => {
  const run = async (name: string, params: object, answer?: unknown) => {
    let given: any;
    const ctx = { params };
    const result = await PostAttachmentOrderMiddleware().localAction(
      async (seen: any) => {
        given = seen.params;
        return answer;
      },
      { name }
    )(ctx);
    return { given, result: result as any };
  };
  const numbers = (post: any) => post.attachment.map((item: any) => item['http://schema.org/position']);

  test('a received post is numbered by each way of storing it', async () => {
    const received = note(FILES);
    for (const name of ['ldp.remote.store', 'apdm.local-write.storeAndLink']) {
      expect(numbers((await run(name, { resource: received })).given.resource)).toEqual([0, 1, 2, 3, 4]);
    }
    const like = { resource: { id: `${BASE}3`, type: 'Like', object: POST } };
    const { given } = await run('apdm.local-write.storeAndLinkMany', { items: [{ resource: received }, like] });
    expect(numbers(given.items[0].resource)).toEqual([0, 1, 2, 3, 4]);
    expect(given.items[1]).toBe(like);
    expect(JSON.stringify(received)).not.toContain('position');
    const body = (await run('ldp.resource.put', { body: JSON.stringify(received) })).given.body;
    expect(numbers(JSON.parse(body))).toEqual([0, 1, 2, 3, 4]);
  });

  test('an outbox page and a text answer are in order, without the numbers', async () => {
    const stored: any = numberPostFiles({ type: 'Create', object: note(FILES) });
    stored.object.attachment.reverse();
    const page = { type: 'OrderedCollectionPage', orderedItems: [stored] };
    const { result } = await run('ldp.api.get', {}, page);
    expect(namesOf(result.orderedItems[0].object)).toEqual(namesOf(note(FILES)));
    expect(JSON.stringify(result)).not.toContain('position');
    const container = (await run('ldp.api.get', {}, { type: 'ldp:Container', 'ldp:contains': [stored.object] })).result;
    expect(namesOf(container['ldp:contains'][0])).toEqual(namesOf(note(FILES)));
    const text = (await run('ldp.api.get', {}, JSON.stringify(stored))).result;
    expect(namesOf(JSON.parse(text).object)).toEqual(namesOf(note(FILES)));
    const sent = (await run('activitypub.activity.get', {}, stored)).result;
    expect(JSON.stringify(sent)).not.toContain('position');
  });

  test('leaves alone profiles, and what has nothing to put in order', async () => {
    const actor = { id: `${BASE}alice`, type: ['Person', 'foaf:Person'], attachment: FILES };
    const one = note([FILES[0]]);
    const addresses = note(['https://media.example/a', 'https://media.example/b']);
    for (const document of [actor, one, note(undefined), 'not json', '{"a":1}', Buffer.from('{}'), null, undefined]) {
      expect(numberPostFiles(document)).toBe(document);
      expect(sortPostFiles(document)).toBe(document);
      expect(presentPostFiles(document)).toBe(document);
    }
    expect(presentPostFiles(addresses)).toBe(addresses);
  });
});
