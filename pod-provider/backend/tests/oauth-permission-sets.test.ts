const { Secp256k1Keypair } = require('@atproto/crypto');
const { MemoryBlockstore, Repo, WriteOpAction, getRecords } = require('@atproto/repo');
const { PermissionSetError, PermissionSetResolver, atprotoSigningKey } = require('../utils/oauth-permission-sets.mts');
const { grantableScope } = require('../utils/oauth-permissions.mts');

const LEX_DID = `did:plc:${'a'.repeat(24)}`;

const PERMISSION_SET = {
  id: 'app.example.basic',
  defs: {
    main: {
      type: 'permission-set',
      title: 'Example',
      permissions: [
        { type: 'permission', resource: 'repo', collection: ['app.example.declaration'] },
        // Outside the set's own namespace: dropped, as IncludeScope limits it.
        { type: 'permission', resource: 'repo', collection: ['app.bsky.feed.post'] }
      ]
    }
  }
};
const NOT_A_SET = { id: 'app.example.thing', defs: { main: { type: 'record', key: 'tid' } } };

async function publisher(lexicons: Record<string, unknown>[], forger?: unknown) {
  const keypair = await Secp256k1Keypair.create();
  const storage = new MemoryBlockstore();
  const repo = await Repo.create(
    storage,
    LEX_DID,
    forger ?? keypair,
    lexicons.map(record => ({
      action: WriteOpAction.Create,
      collection: 'com.atproto.lexicon.schema',
      rkey: record.id,
      record: { $type: 'com.atproto.lexicon.schema', lexicon: 1, ...record }
    }))
  );
  const doc = {
    id: LEX_DID,
    verificationMethod: [
      { id: '#atproto', type: 'Multikey', publicKeyMultibase: keypair.did().slice('did:key:'.length) }
    ],
    service: [{ id: '#atproto_pds', type: 'AtprotoPersonalDataServer', serviceEndpoint: 'https://pds.lex.example' }]
  };
  const fetchCar = jest.fn(async (url: string) => {
    const rkey = new URL(url).searchParams.get('rkey');
    const chunks: Uint8Array[] = [];
    for await (const chunk of getRecords(storage, repo.cid, [{ collection: 'com.atproto.lexicon.schema', rkey }])) {
      chunks.push(chunk);
    }
    return new Uint8Array(Buffer.concat(chunks));
  });
  const resolver = new PermissionSetResolver({
    resolveDidDocument: async () => doc,
    resolveTxtRecords: async (name: string) => (name === '_lexicon.example.app' ? [[`did=${LEX_DID}`]] : []),
    fetchCar
  });
  return { resolver, fetchCar };
}

describe('permission sets', () => {
  it('replaces a set with the permissions it lists in its own namespace, so the request can be granted', async () => {
    const { resolver } = await publisher([PERMISSION_SET]);
    const scopes = await resolver.expand(['atproto', 'include:app.example.basic']);
    expect(scopes).toContain('atproto');
    expect(scopes.join(' ')).toContain('repo:app.example.declaration');
    expect(scopes.join(' ')).not.toContain('app.bsky.feed.post');
    expect(scopes.join(' ')).not.toContain('include:');
    expect(grantableScope(scopes).refusal).toBeUndefined();
  });

  it('looks a set up once, and leaves scopes without sets untouched', async () => {
    const { resolver, fetchCar } = await publisher([PERMISSION_SET]);
    await resolver.expand(['atproto', 'include:app.example.basic']);
    await resolver.expand(['atproto', 'include:app.example.basic']);
    expect(fetchCar).toHaveBeenCalledTimes(1);
    expect(await resolver.expand(['atproto', 'transition:generic'])).toEqual(['atproto', 'transition:generic']);
  });

  it('refuses a set not signed by its publisher, a lexicon that is not a set, and one with no DNS record', async () => {
    const forged = await publisher([PERMISSION_SET], await Secp256k1Keypair.create());
    await expect(forged.resolver.expand(['atproto', 'include:app.example.basic'])).rejects.toThrow(/not signed/);
    const wrong = await publisher([NOT_A_SET]);
    await expect(wrong.resolver.expand(['atproto', 'include:app.example.thing'])).rejects.toThrow(
      /not a permission set/
    );
    await expect(wrong.resolver.expand(['atproto', 'include:org.other.set'])).rejects.toBeInstanceOf(
      PermissionSetError
    );
  });

  it('refuses too many sets in one request', async () => {
    const { resolver } = await publisher([PERMISSION_SET]);
    const many = Array.from({ length: 9 }, (_, i) => `include:app.example.set${i}`);
    await expect(resolver.expand(['atproto', ...many])).rejects.toThrow(/at most 8/);
  });

  it('reads the #atproto key from a DID document', () => {
    expect(atprotoSigningKey({ verificationMethod: [{ id: '#atproto', publicKeyMultibase: 'zQ3sh' }] }, LEX_DID)).toBe(
      'did:key:zQ3sh'
    );
    expect(
      atprotoSigningKey({ verificationMethod: [{ id: '#other', publicKeyMultibase: 'zQ3sh' }] }, LEX_DID)
    ).toBeNull();
  });
});
