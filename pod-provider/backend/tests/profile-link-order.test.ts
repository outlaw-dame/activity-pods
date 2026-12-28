export {};

const { numberAttachments, orderAttachments } = require('../utils/actor-attachment-order.mts');
const { ActorMetadataMiddleware } = require('../middlewares/actor-metadata.mts');
const { ActorMainKeyMiddleware } = require('../middlewares/actor-main-key.mts');

const ID = 'https://pods.example/alice';
const link = (name: string) => ({ type: 'Link', name, href: `https://${name}.example/` });
const actor = (names: string[]) => ({ id: ID, type: ['Person', 'foaf:Person'], attachment: names.map(link) });
const namesOf = (read: any) => read.attachment.map((item: any) => item.name);

describe('the order of the links on a profile', () => {
  const write = async (params: object) => {
    let stored: any;
    const ctx = { params, call: async () => null };
    await ActorMainKeyMiddleware().localAction(async (given: any) => (stored = given.params), {
      name: 'ldp.resource.put'
    })(ctx);
    return stored;
  };
  const read = (stored: object | string, accept = 'application/ld+json') =>
    ActorMainKeyMiddleware().localAction(async () => stored, { name: 'ldp.api.get' })({
      meta: { headers: { accept } }
    });
  const shuffled = (stored: any) => ({ ...stored, attachment: [2, 0, 1].map(at => stored.attachment[at]) });

  test('is the one they were saved in, however the store gives them back', async () => {
    const { resource } = await write({ resource: actor(['c', 'a', 'b']) });
    const back = (await read(shuffled(resource))) as any;
    expect(namesOf(back)).toEqual(['c', 'a', 'b']);
    expect(JSON.stringify(back)).not.toContain('position');
    // Moved, and saved again from what was read.
    const moved = await write({ body: JSON.stringify({ ...back, attachment: [...back.attachment].reverse() }) });
    expect(namesOf(await read(shuffled(JSON.parse(moved.body))))).toEqual(['b', 'a', 'c']);
  });

  test('is also the one other servers get, in both forms of a link', async () => {
    const { resource } = await write({ resource: actor(['c', 'a', 'b']) });
    const sent = JSON.parse((await read(JSON.stringify(shuffled(resource)), 'application/activity+json')) as string);
    expect(namesOf(sent)).toEqual(['c', 'a', 'b', 'c', 'a', 'b']);
    expect(JSON.stringify(sent)).not.toContain('position');
  });

  test('is kept where the entries are rebuilt, as in an edit sent to followers', async () => {
    const { resource } = await write({ resource: actor(['c', 'a', 'b']) });
    const rebuilt = (await ActorMetadataMiddleware().localAction(async () => shuffled(resource), {
      name: 'activitypub.actor.get'
    })({ params: {}, call: async () => null })) as any;
    expect(namesOf(rebuilt)).toEqual(['c', 'a', 'b']);
    expect(JSON.stringify(rebuilt)).not.toContain('position');
  });

  test('leaves alone what has no numbers, other resources, and what is not a profile', async () => {
    const old = actor(['b', 'a']);
    expect(orderAttachments(old)).toBe(old);
    const image = { id: `${ID}/data/1`, type: 'Image' };
    expect(numberAttachments({ ...old, attachment: [image, link('a')] }).attachment[0]).toBe(image);
    const note = { resource: { id: `${ID}/data/2`, type: 'Note', attachment: [link('a'), link('b')] } };
    expect(await write(note)).toBe(note);
    // Shortened by the context, or as a typed value; one without a number comes last.
    const mixed = [
      link('x'),
      { ...link('b'), 'schema:position': '10' },
      { ...link('a'), 'http://schema.org/position': { '@value': '9' } }
    ];
    expect(namesOf(orderAttachments({ ...old, attachment: mixed }))).toEqual(['a', 'b', 'x']);
  });
});
