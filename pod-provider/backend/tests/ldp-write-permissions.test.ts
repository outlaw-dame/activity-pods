const { LdpWritePermissionsMiddleware, requiredMode, isOwnPod } = require('../middlewares/ldp-write-permissions.mts');

const BASE = 'https://pods.example/';
const ALICE = 'https://pods.example/alice';

// The LDP API service as SemApps 1.3.6 builds it in Pod-provider mode
const action = (name: string) => ({
  name,
  service: {
    getUriFromSlugParts: (slugParts: string[] | undefined, username: string) =>
      `${BASE}${[username, ...(slugParts || [])].join('/')}`
  }
});

// A handler answers one action the middleware calls; its params are Moleculer call params.
type CallHandler = (params: any) => unknown;
type Call = [actionName: string, callParams: any];
interface RunOptions {
  name?: string;
  webId: string | undefined;
  rights?: Record<string, boolean>;
  params?: Record<string, unknown>;
  meta?: Record<string, unknown>;
  enabled?: boolean;
  handlers?: Record<string, CallHandler>;
}
/** What run() saw: the handler's result, or the error the middleware threw (a refusal carries its HTTP code). */
interface RunOutcome {
  result?: unknown;
  error?: { code: number };
  next: jest.Mock<Promise<string>, []>;
  calls: Call[];
}

const run = async ({
  name = 'ldp.api.put',
  webId,
  rights = {},
  params = {},
  meta = {},
  enabled = true,
  handlers = {}
}: RunOptions): Promise<RunOutcome> => {
  const calls: Call[] = [];
  const next = jest.fn(async () => 'handled');
  const ctx = {
    params: { username: 'alice', slugParts: ['data', 'note', '1'], ...params },
    meta: { webId, ...meta },
    call: jest.fn(async (actionName: string, callParams: any) => {
      calls.push([actionName, callParams]);
      if (handlers[actionName]) return handlers[actionName](callParams);
      return rights;
    })
  };
  const handler = LdpWritePermissionsMiddleware({ enabled }).localAction(next, action(name));
  try {
    const result = await handler(ctx);
    return { result, next, calls };
  } catch (error) {
    return { error: error as RunOutcome['error'], next, calls };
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
    expect(error!.code).toBe(403);
    expect(next).not.toHaveBeenCalled();
  });

  test.each(['ldp.api.put', 'ldp.api.delete', 'ldp.api.patch', 'ldp.api.post'])(
    'refuses %s by another user without rights',
    async name => {
      const { error, next, calls } = await run({ name, webId: 'https://pods.example/bob' });
      expect(error!.code).toBe(403);
      expect(next).not.toHaveBeenCalled();
      expect(calls[0]![0]).toBe('webacl.resource.hasRights');
      expect(calls[0]![1]).toMatchObject({ resourceUri: `${ALICE}/data/note/1`, webId: 'https://pods.example/bob' });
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
    expect(error!.code).toBe(403);
  });

  test('checks the application of a Solid-OIDC token, not the user it acts for', async () => {
    const { error, calls } = await run({
      webId: 'https://app.example/app',
      meta: { impersonatedUser: ALICE },
      name: 'ldp.api.put'
    });
    expect(error!.code).toBe(403);
    expect(calls[0]![1].webId).toBe('https://app.example/app');
  });

  test('accepts acl:Write for PUT and DELETE, and Write or Append for POST', async () => {
    expect((await run({ webId: 'https://app.example/app', rights: { write: true } })).result).toBe('handled');
    expect((await run({ webId: 'https://app.example/app', rights: { append: true } })).error!.code).toBe(403);
    expect(
      (await run({ webId: 'https://app.example/app', name: 'ldp.api.post', rights: { append: true } })).result
    ).toBe('handled');
    expect(
      (await run({ webId: 'https://app.example/app', name: 'ldp.api.delete', rights: { append: true } })).error!.code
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
      (await run({ webId: app, name: 'ldp.api.patch', params: { body: remove }, meta, rights: { append: true } }))
        .error!.code
    ).toBe(403);
    expect(
      (await run({ webId: app, name: 'ldp.api.patch', params: { body: both }, meta, rights: { append: true } })).error!
        .code
    ).toBe(403);
    expect(
      (await run({ webId: app, name: 'ldp.api.patch', params: { body: both }, meta, rights: { write: true } })).result
    ).toBe('handled');
  });

  test('an unreadable or non-SPARQL PATCH body needs Write', () => {
    const ctx = (body: string) => ({ params: { body }, meta: { parser: 'sparql' } });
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

  describe('POST by an application whose SAI grant predates container Append', () => {
    const app = 'https://app.example/app';
    const container = `${ALICE}/data/note`;
    const post = (handlers: Record<string, CallHandler>) =>
      run({ name: 'ldp.api.post', webId: app, params: { slugParts: ['data', 'note'] }, rights: {}, handlers });
    const grant = (modes: string | string[], registered = container) => ({
      'data-authorizations.getForApp': () => [
        {
          'interop:accessMode': modes,
          'interop:registeredShapeTree': 'https://shapes.example/note',
          'interop:scopeOfAuthorization': 'interop:All',
          'interop:hasDataRegistration': registered
        }
      ],
      'data-registrations.getByShapeTree': () => registered
    });

    test('is allowed for its own container and the container right is repaired', async () => {
      const { result, calls } = await post(grant(['acl:Read', 'acl:Append']));
      expect(result).toBe('handled');
      expect(calls.find(([n]) => n === 'data-authorizations.getForApp')![1]).toEqual({ appUri: app, podOwner: ALICE });
      expect(calls.find(([n]) => n === 'webacl.resource.addRights')![1]).toEqual({
        resourceUri: container,
        additionalRights: { user: { uri: app, append: true } },
        webId: 'system'
      });
    });

    test('is refused for another container, without Append, or when the lookup fails', async () => {
      expect((await post(grant(['acl:Append'], `${ALICE}/data/other`))).error!.code).toBe(403);
      expect((await post(grant('acl:Read'))).error!.code).toBe(403);
      const failing = await post({
        'data-authorizations.getForApp': () => {
          throw new Error('down');
        }
      });
      expect(failing.error!.code).toBe(403);
      for (const outcome of [failing]) {
        expect(outcome.calls.some(([n]) => n === 'webacl.resource.addRights')).toBe(false);
      }
    });

    test('does not repair container rights from selected, absent, contradictory or mismatched scope', async () => {
      const base = {
        'interop:accessMode': ['acl:Append'],
        'interop:registeredShapeTree': 'https://shapes.example/note',
        'interop:hasDataRegistration': container
      };
      for (const patch of [
        {},
        { 'interop:scopeOfAuthorization': 'interop:SelectedFromRegistry' },
        { 'interop:scopeOfAuthorization': ['interop:All', 'interop:SelectedFromRegistry'] },
        { 'interop:scopeOfAuthorization': 'interop:All', 'interop:hasDataInstance': ALICE + '/data/one' },
        { 'interop:scopeOfAuthorization': 'interop:All', 'interop:hasDataRegistration': ALICE + '/data/other' },
        {
          'interop:scopeOfAuthorization': 'interop:All',
          'http://www.w3.org/ns/solid/interop#scopeOfAuthorization': 'interop:SelectedFromRegistry'
        }
      ]) {
        const outcome = await post({
          'data-authorizations.getForApp': () => [{ ...base, ...patch }],
          'data-registrations.getByShapeTree': () => container
        });
        expect(outcome.error!.code).toBe(403);
        expect(outcome.calls.some(([n]) => n === 'webacl.resource.addRights')).toBe(false);
      }
    });
    test('is never looked up for anonymous callers or other methods', async () => {
      const anon = await run({ name: 'ldp.api.post', webId: undefined, handlers: grant(['acl:Append']) });
      expect(anon.error!.code).toBe(403);
      expect(anon.calls.some(([n]) => n === 'data-authorizations.getForApp')).toBe(false);
      const put = await run({ name: 'ldp.api.put', webId: app, handlers: grant(['acl:Append']) });
      expect(put.error!.code).toBe(403);
      expect(put.calls.some(([n]) => n === 'data-authorizations.getForApp')).toBe(false);
    });
  });
});
