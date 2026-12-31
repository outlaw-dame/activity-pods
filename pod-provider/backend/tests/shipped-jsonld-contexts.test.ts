'use strict';

/**
 * The JSON-LD contexts the Pod itself needs come with it, so signing up and reading other servers' actors don't
 * depend on w3id.org answering.
 */
jest.mock('../config/config.js', () => ({ BASE_URL: 'https://pod.example/' }));
jest.mock('@semapps/jsonld', () => ({ JsonLdService: {} }));

const fs: typeof import('fs') = require('fs');
const { ProviderJsonLdService }: typeof import('../services/core/jsonld.mts') = require('../services/core/jsonld.mts');

interface ContextDocument {
  '@context': Record<string, unknown>;
}

const shipped = new Map<string, ContextDocument>(
  ProviderJsonLdService.settings.cachedContextFiles.map(({ uri, file }) => [
    uri,
    JSON.parse(fs.readFileSync(file, 'utf8'))
  ])
);

test.each([
  'https://www.w3.org/ns/activitystreams',
  'https://w3id.org/security/v1',
  'https://w3id.org/security/multikey/v1'
])('%s comes with the Pod, as a plain context document', uri => {
  // SemApps' loader keeps a document for good only when @context is all it has.
  expect(Object.keys(shipped.get(uri) ?? {})).toEqual(['@context']);
});

test('the shipped security contexts define the terms actor keys use', () => {
  expect(shipped.get('https://w3id.org/security/multikey/v1')?.['@context']).toHaveProperty('Multikey');
  expect(shipped.get('https://w3id.org/security/v1')?.['@context']).toMatchObject({
    publicKey: { '@id': 'sec:publicKey', '@type': '@id' },
    publicKeyPem: 'sec:publicKeyPem'
  });
});
