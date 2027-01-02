'use strict';

/**
 * A content object posted to an outbox without attributedTo gets the outbox owner as its author, through the
 * real SemApps outbox (the same Pod stand-in as actor-binding.test.js).
 */
const jsonld = require('jsonld');
const { fillAttributedTo, isFillEnabled, FILL_ENV } = require('../lib/author-fill.mts');

const AS = 'https://www.w3.org/ns/activitystreams#';
const AS_URL = 'https://www.w3.org/ns/activitystreams';
const ALICE = 'http://localhost:3000/alice';
const CAROL = 'http://localhost:3000/carol';

const documentLoader = async url => {
  if (url.replace(/\/$/u, '') === AS_URL) {
    return {
      documentUrl: url,
      document: {
        '@context': {
          '@vocab': AS,
          id: '@id',
          type: '@type',
          as: AS,
          attributedTo: { '@id': `${AS}attributedTo`, '@type': '@id' },
          author: { '@id': `${AS}attributedTo`, '@type': '@id' },
          object: { '@id': `${AS}object`, '@type': '@id' },
          inReplyTo: { '@id': `${AS}inReplyTo`, '@type': '@id' }
        }
      }
    };
  }
  throw new Error(`no document ${url}`);
};
const expand = input => jsonld.expand({ '@context': AS_URL, ...input }, { documentLoader });

describe('fillAttributedTo', () => {
  test('a Note in a Create, a bare Note and every kind of content get the owner', async () => {
    const create = { type: 'Create', object: { type: 'Note', content: 'hi' } };
    expect(fillAttributedTo(create, ALICE, await expand(create)).object).toEqual({
      type: 'Note',
      content: 'hi',
      attributedTo: ALICE
    });
    const bare = { type: 'Note', content: 'hi' };
    expect(fillAttributedTo(bare, ALICE, await expand(bare))).toEqual({ ...bare, attributedTo: ALICE });
    for (const type of ['Article', 'Question', 'Image', 'Video', 'Audio', 'Event', 'Page', 'Document', 'as:Note']) {
      const update = { type: 'Update', object: [{ id: `${ALICE}/data/1`, type }] };
      expect(fillAttributedTo(update, ALICE, null).object).toEqual([{ id: `${ALICE}/data/1`, type, attributedTo: ALICE }]);
    }
  });

  test('an author already given, in any form, is left as it is', async () => {
    for (const object of [
      { type: 'Note', attributedTo: ALICE },
      { type: 'Note', 'as:attributedTo': ALICE },
      { type: 'Note', [`${AS}attributedTo`]: { '@id': ALICE } }
    ]) {
      expect(fillAttributedTo({ type: 'Create', object }, ALICE, null)).toBeNull();
    }
    // An alias in the poster's own context: JSON-LD reads it as as:attributedTo.
    const aliased = { type: 'Create', object: { type: 'Note', author: CAROL } };
    expect(fillAttributedTo(aliased, ALICE, await expand(aliased))).toBeNull();
  });

  test('an inline parent naming its own author does not stop the reply getting one', async () => {
    const reply = { type: 'Create', object: { type: 'Note', inReplyTo: { id: 'https://x.example/1', type: 'Note', attributedTo: CAROL } } };
    expect(fillAttributedTo(reply, ALICE, await expand(reply)).object.attributedTo).toBe(ALICE);
  });

  test('actors, collections, other activities and objects given by id are not touched', () => {
    for (const activity of [
      { type: 'Update', object: { type: 'Person', name: 'Alice' } },
      { type: 'Create', object: { type: 'OrderedCollection' } },
      { type: 'Create', object: `${ALICE}/data/1` },
      { type: 'Like', object: { type: 'Note', id: 'https://x.example/1' } },
      { type: 'Announce', object: { type: 'Note', id: 'https://x.example/1' } },
      { type: 'Follow', object: CAROL }
    ]) {
      expect(fillAttributedTo(activity, ALICE, null)).toBeNull();
    }
  });

  test('a poster context without Activity Streams gets the expanded property', () => {
    const filled = fillAttributedTo(
      { '@context': { ex: 'https://example.org/' }, '@type': `${AS}Note` },
      ALICE,
      null
    );
    expect(filled[`${AS}attributedTo`]).toEqual({ '@id': ALICE });
    const withAs = fillAttributedTo({ '@context': [AS_URL, { ex: 'x' }], type: 'Note' }, ALICE, null);
    expect(withAs.attributedTo).toBe(ALICE);
  });

  test('the off switch', () => {
    expect(isFillEnabled({})).toBe(true);
    expect(isFillEnabled({ [FILL_ENV]: 'false' })).toBe(false);
  });
});
