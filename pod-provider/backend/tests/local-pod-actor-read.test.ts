'use strict';

const { LocalPodActorReadMiddleware } = require('../middlewares/local-pod-actor-read.mts');

const BASE = 'https://pods.example/';
const ALICE = 'https://pods.example/alice';
const BOB = 'https://pods.example/bob';
const REMOTE = 'https://mastodon.example/users/carol';
const ACTION = 'activitypub.actor.get';

type CallParams = Record<string, unknown>;
interface CallOptions {
  meta?: Record<string, unknown>;
}
type Read = (callParams: CallParams, opts?: CallOptions) => unknown;
interface ContextOptions {
  dataset?: string;
  caller?: string | null;
  read?: Read;
}

function wrap(options = {}, actionName = ACTION) {
  const middleware = LocalPodActorReadMiddleware({ baseUrl: BASE, ...options });
  const next = jest.fn(async () => 'semapps-result');
  return { next, handler: middleware.localAction(next, { name: actionName }) };
}

function context(params: CallParams, { dataset = 'bob', caller = 'activitypub.follow', read }: ContextOptions = {}) {
  const meta: { dataset?: string; webId: string; [key: string]: unknown } = { dataset, webId: BOB };
  const ctx = {
    params,
    meta,
    caller,
    call: jest.fn(async (action: string, callParams: CallParams, opts?: CallOptions) => {
      if (action !== 'ldp.resource.get') throw new Error(`unexpected call ${action}`);
      // Moleculer merges a child call's meta back into the caller's.
      Object.assign(meta, opts?.meta || {});
      return read
        ? read(callParams, opts)
        : { id: callParams.resourceUri, followers: `${callParams.resourceUri}/followers` };
    })
  };
  return ctx;
}

describe('LocalPodActorReadMiddleware', () => {
  test('leaves other actions alone, and everything when off', () => {
    const other = wrap({}, 'activitypub.actor.getProfile');
    expect(other.handler).toBe(other.next);
    const off = wrap({ enabled: false });
    expect(off.handler).toBe(off.next);
  });

  test('reads another Pod on this provider from its own Pod, for the follow service', async () => {
    const { next, handler } = wrap();
    const ctx = context({ actorUri: ALICE, webId: BOB });
    const actor = await handler(ctx);
    expect(actor).toEqual({ id: ALICE, followers: `${ALICE}/followers` });
    expect(next).not.toHaveBeenCalled();
    expect(ctx.call).toHaveBeenCalledWith(
      'ldp.resource.get',
      { resourceUri: ALICE, accept: 'application/ld+json', webId: BOB },
      { meta: { dataset: 'alice' } }
    );
    // The caller's Pod is put back after the read.
    expect(ctx.meta.dataset).toBe('bob');
  });

  test('restores a missing dataset as missing', async () => {
    const { handler } = wrap();
    const ctx = context({ actorUri: ALICE });
    delete ctx.meta.dataset;
    await handler(ctx);
    expect(Object.prototype.hasOwnProperty.call(ctx.meta, 'dataset')).toBe(false);
  });

  test('keeps SemApps path for other callers, the same Pod, and remote actors', async () => {
    for (const [params, opts] of [
      [{ actorUri: ALICE }, { caller: 'signature' }],
      [{ actorUri: ALICE }, { caller: null }],
      [{ actorUri: BOB }, {}],
      [{ actorUri: REMOTE }, {}],
      [{}, {}]
    ] satisfies [CallParams, ContextOptions][]) {
      const { next, handler } = wrap();
      const ctx = context(params, opts);
      await expect(handler(ctx)).resolves.toBe('semapps-result');
      expect(ctx.call).not.toHaveBeenCalled();
      expect(next).toHaveBeenCalledWith(ctx);
    }
  });

  test('falls back to SemApps when the local read fails or finds nothing, and still restores the Pod', async () => {
    for (const read of [
      () => {
        throw new Error('forbidden');
      },
      () => null
    ]) {
      const { next, handler } = wrap();
      const ctx = context({ actorUri: ALICE }, { read });
      await expect(handler(ctx)).resolves.toBe('semapps-result');
      expect(next).toHaveBeenCalledWith(ctx);
      expect(ctx.meta.dataset).toBe('bob');
    }
  });
});
