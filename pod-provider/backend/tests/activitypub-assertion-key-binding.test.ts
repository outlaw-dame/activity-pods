'use strict';

const { resolveStoredAssertionKeyBinding } = require('../lib/activitypub-assertion-key-binding.mts');

const BASE = 'https://pods.example/';
const DATASET = 'alice';
const ACTOR = `${BASE}${DATASET}/profile/card#me`;
const PUBLIC_KEY = `${BASE}${DATASET}/data/public-key/1#ed25519`;
const PRIVATE_KEY = `${BASE}${DATASET}/data/key/1`;
const row = {
  publicKey: { value: PUBLIC_KEY },
  privateKey: { value: PRIVATE_KEY },
  binding: { value: 'valid' }
};
const authority = { actorUri: ACTOR, baseUrl: BASE, account: { webId: ACTOR, username: DATASET, group: false } };

describe('stored personal Ed25519 assertion key lookup (not signing authorization)', () => {
  test('uses one bounded actor-dataset SELECT and returns only key resource IDs', async () => {
    const call = jest.fn(async (action: string, params: Record<string, unknown>) => {
      expect(action).toBe('triplestore.query');
      expect(params).toMatchObject({ dataset: DATASET, webId: 'system' });
      return [row];
    });
    const result = await resolveStoredAssertionKeyBinding({ call }, authority);
    expect(result).toEqual({ publicKeyId: PUBLIC_KEY, privateKeyId: PRIVATE_KEY });
    expect(call).toHaveBeenCalledTimes(1);
    const [action, params] = call.mock.calls[0]!;
    expect(action).toBe('triplestore.query');
    expect(params).toMatchObject({ dataset: DATASET, webId: 'system' });
    expect(params.query).toContain(`<${ACTOR}> a as:Person ; sec:assertionMethod ?publicKey`);
    expect(params.query).toContain('SELECT DISTINCT ?publicKey ?privateKey ?binding');
    expect(params.query).toContain('!sameTerm(?other, ?material)');
    expect(params.query).toMatch(/LIMIT 2$/);
    expect(params.query).not.toMatch(/secretKeyMultibase|privateKeyPem/);
  });

  test.each([
    ['wrong WebID', { ...authority, account: { ...authority.account, webId: ACTOR + '-other' } }],
    ['wrong dataset', { ...authority, account: { ...authority.account, username: 'bob' } }],
    ['group account', { ...authority, account: { ...authority.account, group: true } }],
    ['SPARQL metacharacters', { ...authority, actorUri: ACTOR + '> . ?s ?p ?o', account: { ...authority.account, webId: ACTOR + '> . ?s ?p ?o' } }],
    ['credential-bearing URL', { ...authority, actorUri: 'https://user:pass@pods.example/alice/profile/card#me',
      account: { ...authority.account, webId: 'https://user:pass@pods.example/alice/profile/card#me' } }]
  ])('rejects %s before reading the store', async (_label, input) => {
    const call = jest.fn();
    expect(await resolveStoredAssertionKeyBinding({ call }, input)).toBeNull();
    expect(call).not.toHaveBeenCalled();
  });

  test.each([
    ['no attachment', []],
    ['ambiguous attachment', [row, { ...row, publicKey: { value: PUBLIC_KEY + '2' } }]],
    ['ambiguous private link', [row, { ...row, privateKey: { value: PRIVATE_KEY + '2' } }]],
    ['invalid binding', [{ ...row, binding: { value: 'invalid' } }]],
    ['foreign public-key URI', [{ ...row, publicKey: { value: BASE + 'bob/data/public-key/1' } }]],
    ['foreign private-key URI', [{ ...row, privateKey: { value: BASE + 'bob/data/key/1' } }]],
    ['private resource fragment', [{ ...row, privateKey: { value: PRIVATE_KEY + '#secret' } }]],
    ['same public and private resource', [{ ...row, publicKey: { value: PRIVATE_KEY } }]],
    ['key ID equals actor', [{ ...row, publicKey: { value: ACTOR } }]]
  ])('returns no key for %s', async (_label, candidates) => {
    const call = jest.fn(async () => candidates);
    expect(await resolveStoredAssertionKeyBinding({ call }, authority)).toBeNull();
    expect(call).toHaveBeenCalledTimes(1);
  });

  test('does not mistake a store failure for a permanent absent key', async () => {
    const call = jest.fn(async () => { throw new Error('store unavailable'); });
    await expect(resolveStoredAssertionKeyBinding({ call }, authority)).rejects.toThrow('store unavailable');
  });
});
