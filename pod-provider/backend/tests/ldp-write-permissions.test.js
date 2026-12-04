const LdpWritePermissionsMiddleware = require('../middlewares/ldp-write-permissions');

const { requiredMode, isOwnPod } = LdpWritePermissionsMiddleware;
const BASE = 'https://pods.example/';
const ALICE = 'https://pods.example/alice';

// The LDP API service as SemApps 1.3.6 builds it in Pod-provider mode
const action = name => ({
  name,
  service: { getUriFromSlugParts: (slugParts, username) => `${BASE}${[username, ...(slugParts || [])].join('/')}` }
});

const run = async ({ name = 'ldp.api.put', webId, rights = {}, params = {}, meta = {}, enabled = true }) => {
  const calls = [];
  const next = jest.fn(async () => 'handled');
  const ctx = {
    params: { username: 'alice', slugParts: ['data', 'note', '1'], ...params },
    meta: { webId, ...meta },
    call: jest.fn(async (actionName, callParams) => {
      calls.push([actionName, callParams]);
      return rights;
    })
  };
  const handler = LdpWritePermissionsMiddleware({ enabled }).localAction(next, action(name));
  try {
    const result = await handler(ctx);
    return { result, next, calls };
  } catch (error) {
    return { error, next, calls };
  }
};

describe('LDP write permissions middleware', () => {
  test('leaves other actions alone', () => {
    const next = jest.fn();
    expect(LdpWritePermissionsMiddleware().localAction(next, action('ldp.api.get'))).toBe(next);
    expect(LdpWritePermissionsMiddleware().localAction(next, action('ldp.resource.put'))).toBe(next);
  });

  test('is on by default and can be turned off', () => {
    const next = jest.fn();
    const previous = process.env.APODS_LDP_WRITE_CHECKS;
    delete process.env.APODS_LDP_WRITE_CHECKS;
    expect(LdpWritePermissionsMiddleware().localAction(next, action('ldp.api.put'))).not.toBe(next);
    process.env.APODS_LDP_WRITE_CHECKS = 'false';
    expect(LdpWritePermissionsMiddleware().localAction(next, action('ldp.api.put'))).toBe(next);
    if (previous === undefined) delete process.env.APODS_LDP_WRITE_CHECKS;
    else process.env.APODS_LDP_WRITE_CHECKS = previous;
  });

  test('refuses an anonymous write without asking for owner bypass', async () => {
    const { error, next } = await run({ webId: undefined, name: 'ldp.api.patch' });
    expect(error.code).toBe(403);
    expect(next).not.toHaveBeenCalled();
  });

  test.each(['ldp.api.put', 'ldp.api.delete', 'ldp.api.patch', 'ldp.api.post'])(
    'refuses %s by another user without rights',
    async name => {
      const { error, next, calls } = await run({ name, webId: 'https://pods.example/bob' });
      expect(error.code).toBe(403);
      expect(next).not.toHaveBeenCalled();
      expect(calls[0][0]).toBe('webacl.resource.hasRights');
      expect(calls[0][1]).toMatchObject({ resourceUri: `${ALICE}/data/note/1`, webId: 'https://pods.example/bob' });
    }
  );

  test('lets the Pod owner and system write without a WebACL lookup', async () => {
    for (const webId of [ALICE, 'system']) {
      const { result, calls } = await run({ webId, name: 'ldp.api.delete' });
      expect(result).toBe('handled');
      expect(calls).toHaveLength(0);
    }
  });

  test('does not treat a WebID that only shares a prefix as the owner', async () => {
    expect(isOwnPod('https://pods.example/al', `${ALICE}/data/note/1`)).toBe(false);
    expect(isOwnPod(ALICE, `${ALICE}/data/note/1`)).toBe(true);
    expect(isOwnPod(ALICE, ALICE)).toBe(true);
    expect(isOwnPod(ALICE, 'https://pods.example/alicebob/x')).toBe(false);
    const { error } = await run({ webId: 'https://pods.example/al', name: 'ldp.api.put' });
    expect(error.code).toBe(403);
  });

  test('checks the application of a Solid-OIDC token, not the user it acts for', async () => {
    const { error, calls } = await run({
      webId: 'https://app.example/app',
      meta: { impersonatedUser: ALICE },
      name: 'ldp.api.put'
    });
    expect(error.code).toBe(403);
    expect(calls[0][1].webId).toBe('https://app.example/app');
  });

  test('accepts acl:Write for PUT and DELETE, and Write or Append for POST', async () => {
    expect((await run({ webId: 'https://app.example/app', rights: { write: true } })).result).toBe('handled');
    expect((await run({ webId: 'https://app.example/app', rights: { append: true } })).error.code).toBe(403);
    expect(
      (await run({ webId: 'https://app.example/app', name: 'ldp.api.post', rights: { append: true } })).result
    ).toBe('handled');
    expect(
      (await run({ webId: 'https://app.example/app', name: 'ldp.api.delete', rights: { append: true } })).error.code
    ).toBe(403);
  });

  test('a PATCH that only inserts needs Append; one that deletes needs Write', async () => {
    const insert = 'INSERT DATA { <https://pods.example/alice/data/note/1> <https://ex/p> "x" }';
    const remove = 'DELETE DATA { <https://pods.example/alice/data/note/1> <https://ex/p> "x" }';
    const both = `${remove} ; ${insert}`;
    const meta = { parser: 'sparql' };
    const app = 'https://app.example/app';
    expect(
      (await run({ webId: app, name: 'ldp.api.patch', params: { body: insert }, meta, rights: { append: true } }))
        .result
    ).toBe('handled');
    expect(
      (await run({ webId: app, name: 'ldp.api.patch', params: { body: remove }, meta, rights: { append: true } })).error
        .code
    ).toBe(403);
    expect(
      (await run({ webId: app, name: 'ldp.api.patch', params: { body: both }, meta, rights: { append: true } })).error
        .code
    ).toBe(403);
    expect(
      (await run({ webId: app, name: 'ldp.api.patch', params: { body: both }, meta, rights: { write: true } })).result
    ).toBe('handled');
  });

  test('an unreadable or non-SPARQL PATCH body needs Write', () => {
    const ctx = body => ({ params: { body }, meta: { parser: 'sparql' } });
    expect(requiredMode('ldp.api.patch', ctx('not sparql'))).toBe('write');
    expect(requiredMode('ldp.api.patch', { params: { body: 'INSERT DATA {}' }, meta: {} })).toBe('write');
    expect(requiredMode('ldp.api.patch', ctx('SELECT * WHERE { ?s ?p ?o }'))).toBe('write');
    expect(requiredMode('ldp.api.patch', ctx('INSERT { <a:b> <a:c> ?o } WHERE { <a:b> <a:d> ?o }'))).toBe('append');
    expect(
      requiredMode(
        'ldp.api.patch',
        ctx('DELETE { <a:b> <a:c> ?o } INSERT { <a:b> <a:c> "1" } WHERE { <a:b> <a:c> ?o }')
      )
    ).toBe('write');
  });
});
