'use strict';

// Two items stored in one SPARQL update must not share blank node labels: Jena rejects a request that
// reuses a label across INSERT DATA operations. This uses real jsonld output, where every toRDF call
// numbers its blank nodes from _:b0 (a Create's embedded object and a Note's tags both produce them).
const jsonld = require('jsonld');
const { relabelBlankNodes } = require('../services/apdm-local-write.service.mts');

const CONTEXT = { '@vocab': 'https://www.w3.org/ns/activitystreams#', id: '@id', type: '@type' };
const note = {
  '@context': CONTEXT,
  id: 'https://remote.example/notes/1',
  type: 'Note',
  content: 'literal mentioning _:b0 must stay as written',
  tag: [
    { type: 'Hashtag', name: '#fediverse' },
    { type: 'Mention', name: '@bob' }
  ]
};
const create = {
  '@context': CONTEXT,
  id: 'https://remote.example/activities/1',
  type: 'Create',
  object: { type: 'Note', content: 'embedded' }
};

const labels = (nquads: string) => new Set([...nquads.matchAll(/(?:^|\s)(_:[A-Za-z0-9_]+)/gu)].map(match => match[1]));

describe('relabelBlankNodes', () => {
  test('real jsonld output of two items shares labels until each item is relabelled', async () => {
    const first = await jsonld.toRDF(note, { format: 'application/n-quads' });
    const second = await jsonld.toRDF(create, { format: 'application/n-quads' });
    const shared = [...labels(first)].filter(label => labels(second).has(label));
    expect(shared.length).toBeGreaterThan(0); // the collision the relabelling exists for

    const relabelled = relabelBlankNodes(second, 'i1_');
    expect([...labels(first)].filter(label => labels(relabelled).has(label))).toEqual([]);
    expect(relabelled.split('\n').length).toBe(second.split('\n').length);
    expect(relabelled.replace(/_:i1_/gu, '_:')).toBe(second);
  });

  test('leaves IRIs and literals untouched, including text that looks like a blank node', () => {
    const input =
      '_:b0 <https://ex.example/p_:x> "say \\"_:b0\\" here"@en .\n' +
      '<https://ex.example/s> <https://ex.example/p> _:b1 <https://ex.example/g_:b2> .\n';
    expect(relabelBlankNodes(input, 'i1_')).toBe(
      '_:i1_b0 <https://ex.example/p_:x> "say \\"_:b0\\" here"@en .\n' +
        '<https://ex.example/s> <https://ex.example/p> _:i1_b1 <https://ex.example/g_:b2> .\n'
    );
  });

  test('the first item keeps its labels', () => {
    expect(relabelBlankNodes('_:b0 <p> "x" .', '')).toBe('_:b0 <p> "x" .');
  });
});
