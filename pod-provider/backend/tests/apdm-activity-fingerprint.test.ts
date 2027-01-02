'use strict';

const { activityFingerprint } = require('../utils/apdm-activity-fingerprint.mts');
const { FINGERPRINT_FN } = require('../scripts/patch-semapps-activitypub-combined-local-write.ts');

// The fingerprint the patched SemApps outbox, inbox and synchronizer compute.
// eslint-disable-next-line no-new-func
const patchedFingerprint = new Function(`${FINGERPRINT_FN} return apdmFingerprint;`)();

const samples = [
  {
    '@context': 'https://www.w3.org/ns/activitystreams',
    id: 'https://remote.example/activities/1',
    type: 'Create',
    actor: 'https://remote.example/users/a',
    to: ['https://www.w3.org/ns/activitystreams#Public'],
    object: {
      id: 'https://remote.example/notes/1',
      type: 'Note',
      content: 'hi',
      tag: [{ type: 'Hashtag', name: '#x' }]
    }
  },
  { id: 'x', type: 'Create', object: { b: 1, a: [{ z: 1, y: undefined }] }, capability: 'cap', published: new Date(0) },
  {
    id: 'y',
    type: 'Like',
    object: 'https://remote.example/notes/2',
    nested: { capability: 'kept below the top level' }
  },
  null,
  {}
];

describe('activity fingerprint', () => {
  test('the service helper and the patched SemApps code compute the same fingerprint', () => {
    for (const sample of samples) expect(activityFingerprint(sample)).toBe(patchedFingerprint(sample));
  });

  test('key order, undefined values and the top-level capability do not change it', () => {
    const a = { id: 'x', type: 'Create', object: { b: 1, a: [{ z: 1, y: undefined }] }, capability: 'c' };
    const b = { object: { a: [{ z: 1 }], b: 1 }, type: 'Create', id: 'x' };
    expect(activityFingerprint(a)).toBe(activityFingerprint(b));
  });

  test('any change of body changes it, including a nested capability', () => {
    // The first sample is the Create whose object is a Note.
    const base = samples[0] as { object: object };
    expect(activityFingerprint({ ...base, object: { ...base.object, content: 'other' } })).not.toBe(
      activityFingerprint(base)
    );
    expect(activityFingerprint({ ...samples[2], nested: { capability: 'changed' } })).not.toBe(
      activityFingerprint(samples[2])
    );
  });
});
