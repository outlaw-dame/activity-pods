/**
 * App profile pictures: an app's own avatar and banner, kept in the Pod, falling back to the Pod's.
 */
jest.mock('@semapps/ldp', () => ({ getDatasetFromUri: (uri: string) => new URL(uri).pathname.split('/')[1] }));

const svc = require('../services/app-profiles.service.mts');

const BASE = 'https://pod.example';
const ALICE = `${BASE}/alice`;
const APP = 'https://app.example/app';
const OTHER_APP = 'https://other.example/app';
const ICON = `${ALICE}/data/files/cat.jpg`;
const BANNER = `${ALICE}/data/files/sky.jpg`;
const POD_ICON = `${ALICE}/data/files/me.jpg`;

/** A service instance: the schema's settings plus its methods bound to it. */
interface ServiceInstance {
  settings: Record<string, unknown>;
  knownCollections: Set<string>;
  broker: { call: jest.Mock };
  [method: string]: unknown;
}

/** A stored app profile, as the SPARQL stub answers it. */
interface ProfileEntry {
  app: string;
  icon?: string;
  image?: string;
}

interface FakeCtxOptions {
  params?: Record<string, unknown>;
  meta?: Record<string, unknown>;
  exists?: boolean;
  entries?: ProfileEntry[];
  publicFiles?: string[];
  registered?: boolean;
  rights?: string[];
}

const instance = () => {
  const service = svc.default;
  const self: ServiceInstance = {
    settings: { ...service.settings, enabled: true, baseUrl: BASE },
    knownCollections: new Set(),
    broker: { call: jest.fn() }
  };
  for (const [name, fn] of Object.entries(service.methods as Record<string, (...args: unknown[]) => unknown>))
    self[name] = fn.bind(self);
  return self;
};
const run = (self: ServiceInstance, action: string, ctx: ReturnType<typeof fakeCtx>) =>
  svc.default.actions[action].handler.call(self, ctx);

/** A fake broker: `exists` for the collection, `entries` answered from SPARQL, public files in `publicFiles`. */
const fakeCtx = ({
  params = {},
  meta = { webId: ALICE },
  exists = true,
  entries = [],
  publicFiles = [ICON, BANNER],
  registered = true,
  rights = ['apods:PostOutbox']
}: FakeCtxOptions = {}) => {
  // Moleculer action params: each action takes its own shape.
  const calls: [action: string, params: any][] = [];
  return {
    calls,
    params,
    meta,
    call: jest.fn(async (action, p) => {
      calls.push([action, p]);
      if (action === 'activitypub.collection.exist') return exists;
      if (action === 'app-registrations.isRegistered') return registered;
      if (action === 'access-authorizations.getSpecialRights') return rights;
      if (action === 'ldp.resource.get') {
        if (p.resourceUri !== ALICE) return { id: p.resourceUri, type: 'Note', icon: 'https://pod.example/x.jpg' };
        return { id: ALICE, type: ['Person', 'vcard:Individual'], icon: { type: 'Image', url: POD_ICON } };
      }
      if (action === 'webacl.resource.hasRights') {
        if (!publicFiles.includes(p.resourceUri)) {
          const error: Error & { code?: number } = new Error('Not found');
          error.code = 404;
          throw error;
        }
        return { read: p.webId === 'anon' };
      }
      if (action === 'triplestore.query') {
        return entries
          .filter(e => !/FILTER\(\?app = </.test(p.query) || p.query.includes(`<${e.app}>`))
          .map(e => ({
            app: { value: e.app },
            ...(e.icon ? { icon: { value: e.icon } } : {}),
            ...(e.image ? { image: { value: e.image } } : {}),
            updated: { value: '2026-12-20T10:00:00.000Z' }
          }));
      }
      return undefined;
    })
  };
};
const appMeta = { webId: APP, impersonatedUser: ALICE };

describe('pure helpers', () => {
  test('isInPod keeps pictures inside the account Pod', () => {
    expect(svc.isInPod(ALICE, ICON)).toBe(true);
    expect(svc.isInPod(ALICE, `${BASE}/bob/data/files/x.jpg`)).toBe(false);
    expect(svc.isInPod(ALICE, `${BASE}/alicex/data/x.jpg`)).toBe(false);
    expect(svc.isInPod(ALICE, 'https://evil.example/alice/x.jpg')).toBe(false);
  });

  test('isHttpIri refuses values that could break out of a SPARQL IRI', () => {
    expect(svc.isHttpIri(ICON)).toBe(true);
    expect(svc.isHttpIri('https://x.example/a> } ; DROP ALL')).toBe(false);
    expect(svc.isHttpIri('javascript:alert(1)')).toBe(false);
    expect(svc.isHttpIri('https://user:pw@x.example/a')).toBe(false);
  });

  test('setUpdate replaces the entry, and only deletes when both pictures are empty', () => {
    const coll = `${ALICE}/app-profiles`;
    const set = svc.setUpdate(coll, APP, ICON, null, '2026-12-20T10:00:00.000Z');
    expect(set).toContain('DELETE');
    expect(set).toContain('INSERT');
    expect(set).toContain(`<${ICON}>`);
    expect(set).not.toContain('activitystreams#image>');
    const cleared = svc.setUpdate(coll, APP, null, null, '2026-12-20T10:00:00.000Z');
    expect(cleared).toContain('DELETE');
    expect(cleared).not.toContain('INSERT');
    expect(svc.entryUri(coll, APP)).not.toBe(svc.entryUri(coll, OTHER_APP));
  });

  test('resolveProfile falls back to the Pod picture field by field', () => {
    const defaults = { icon: POD_ICON, image: null };
    expect(svc.resolveProfile(defaults, null)).toEqual({
      icon: POD_ICON,
      image: null,
      source: { icon: 'pod', image: 'pod' }
    });
    expect(svc.resolveProfile(defaults, { app: APP, icon: null, image: BANNER, updated: null })).toEqual({
      icon: POD_ICON,
      image: BANNER,
      source: { icon: 'pod', image: 'app' }
    });
  });
});

describe('an app sets its own pictures', () => {
  test('writes its own entry, for the user behind its token', async () => {
    const self = instance();
    const ctx = fakeCtx({ meta: appMeta, params: { icon: ICON } });
    await expect(run(self, 'set', ctx)).resolves.toEqual({ app: APP, icon: ICON, image: null });
    const update = ctx.calls.find(([a]) => a === 'triplestore.update')![1];
    expect(update.dataset).toBe('alice');
    expect(update.query).toContain(`<${APP}>`);
  });

  test('cannot change another app’s pictures', async () => {
    const ctx = fakeCtx({ meta: appMeta, params: { app: OTHER_APP, icon: ICON } });
    await expect(run(instance(), 'set', ctx)).rejects.toMatchObject({ code: 403 });
    expect(ctx.calls.some(([a]) => a === 'triplestore.update')).toBe(false);
  });

  test('needs the right to publish', async () => {
    const ctx = fakeCtx({ meta: appMeta, params: { icon: ICON }, rights: [] });
    await expect(run(instance(), 'set', ctx)).rejects.toMatchObject({ code: 403 });
  });

  test('refuses a file outside the Pod, or one that is not public', async () => {
    const outside = fakeCtx({ meta: appMeta, params: { icon: `${BASE}/bob/data/files/x.jpg` } });
    await expect(run(instance(), 'set', outside)).rejects.toMatchObject({ code: 400, type: 'INVALID_PICTURE' });
    const privateFile = fakeCtx({ meta: appMeta, params: { icon: `${ALICE}/data/files/private.jpg` } });
    await expect(run(instance(), 'set', privateFile)).rejects.toMatchObject({ code: 400, type: 'PICTURE_NOT_PUBLIC' });
    // The Pod never grants access to a file on the app's word.
    expect(privateFile.calls.some(([a]) => /addRights|setRights/.test(a))).toBe(false);
  });

  test('needs at least one picture', async () => {
    const ctx = fakeCtx({ meta: appMeta, params: {} });
    await expect(run(instance(), 'set', ctx)).rejects.toMatchObject({ code: 400, type: 'NOTHING_TO_SET' });
  });

  test('makes the collection on the first override only', async () => {
    const self = instance();
    const ctx = fakeCtx({ meta: appMeta, params: { image: BANNER }, exists: false });
    await run(self, 'set', ctx);
    expect(ctx.calls.filter(([a]) => a === 'activitypub.collections-registry.createAndAttachCollection')).toHaveLength(
      1
    );
  });
});

describe('reading and clearing', () => {
  test('anyone gets the app picture where set and the Pod one for the rest', async () => {
    const ctx = fakeCtx({ meta: {}, params: { actor: ALICE, app: APP }, entries: [{ app: APP, image: BANNER }] });
    await expect(run(instance(), 'resolve', ctx)).resolves.toEqual({
      icon: POD_ICON,
      image: BANNER,
      source: { icon: 'pod', image: 'app' }
    });
  });

  test('the public read is for this provider’s accounts only', async () => {
    const ctx = fakeCtx({ meta: {}, params: { actor: 'https://remote.example/users/bob', app: APP } });
    await expect(run(instance(), 'resolve', ctx)).rejects.toMatchObject({ code: 400 });
  });

  test('the public read only answers for an account, never another resource of the Pod', async () => {
    // A deeper path (a note, a private file) is refused before anything is read.
    const nested = fakeCtx({ meta: {}, params: { actor: `${ALICE}/data/notes/n1`, app: APP } });
    await expect(run(instance(), 'resolve', nested)).rejects.toMatchObject({ code: 400 });
    expect(nested.calls.some(([a]) => a === 'ldp.resource.get')).toBe(false);
    for (const actor of [`${ALICE}?x=1`, `${ALICE}#k`, `${BASE}/`, `${BASE}/..`]) {
      await expect(
        run(instance(), 'resolve', fakeCtx({ meta: {}, params: { actor, app: APP } }))
      ).rejects.toMatchObject({
        code: 400
      });
    }
    // A top-level resource that is not an actor reads as missing, so neither its pictures nor its existence leak.
    const notActor = fakeCtx({ meta: {}, params: { actor: `${BASE}/settings`, app: APP } });
    await expect(run(instance(), 'resolve', notActor)).rejects.toMatchObject({ code: 404 });
  });

  test('isActorDocument wants the actor itself, with an actor type', () => {
    expect(svc.isActorDocument({ id: ALICE, type: 'Person' }, ALICE)).toBe(true);
    expect(svc.isActorDocument({ id: ALICE, type: ['as:Service'] }, ALICE)).toBe(true);
    expect(svc.isActorDocument({ id: ALICE, type: 'Note' }, ALICE)).toBe(false);
    expect(svc.isActorDocument({ id: `${ALICE}/other`, type: 'Person' }, ALICE)).toBe(false);
  });

  test('another app sees the Pod pictures', async () => {
    const ctx = fakeCtx({ meta: {}, params: { actor: ALICE, app: OTHER_APP }, entries: [{ app: APP, icon: ICON }] });
    await expect(run(instance(), 'resolve', ctx)).resolves.toMatchObject({ icon: POD_ICON, source: { icon: 'pod' } });
  });

  test('clearing removes the entry, and writes nothing when there never was one', async () => {
    const ctx = fakeCtx({ meta: appMeta });
    await run(instance(), 'clear', ctx);
    const update = ctx.calls.find(([a]) => a === 'triplestore.update')![1];
    expect(update.query).not.toContain('INSERT');
    const none = fakeCtx({ meta: appMeta, exists: false });
    await run(instance(), 'clear', none);
    expect(none.calls.some(([a]) => a === 'triplestore.update')).toBe(false);
  });

  test('the account lists every app and can clear any; an app cannot list', async () => {
    const owner = fakeCtx({
      entries: [
        { app: APP, icon: ICON },
        { app: OTHER_APP, image: BANNER }
      ]
    });
    const { profiles } = await run(instance(), 'list', owner);
    expect(profiles.map((p: ProfileEntry) => p.app)).toEqual([APP, OTHER_APP]);
    const clear = fakeCtx({ params: { app: OTHER_APP } });
    await expect(run(instance(), 'clear', clear)).resolves.toEqual({ app: OTHER_APP, cleared: true });
    await expect(run(instance(), 'list', fakeCtx({ meta: appMeta }))).rejects.toMatchObject({ code: 403 });
  });

  test('the account must say which app it means', async () => {
    await expect(run(instance(), 'set', fakeCtx({ params: { icon: ICON } }))).rejects.toMatchObject({ code: 400 });
  });
});
