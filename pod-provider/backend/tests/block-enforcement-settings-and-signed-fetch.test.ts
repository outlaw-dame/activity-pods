// The dashboard "blocks" list sends the Block / Undo through activitypub.block-enforcement, and the API gateway
// marks identities that came from an HTTP signature (for the 404 on signed fetches).
jest.mock('@semapps/ldp', () => ({
  getDatasetFromUri: (uri: string) => new URL(uri).pathname.split('/')[1],
  getWebIdFromUri: (uri: string) => {
    const url = new URL(uri);
    return `${url.origin}/${url.pathname.split('/')[1]}`;
  }
}));

jest.mock('../config/config', () => ({
  BASE_URL: 'https://pod.example/',
  PORT: 3000,
  FRONTEND_URL: 'https://app.example/'
}));

const { UserSettingsApiService: userSettings } = require('../services/dashboard/user-settings-api.service.mts');

const ALICE = 'https://pod.example/alice';
const MALLORY = 'https://evil.example/users/mallory';
const ENTRY_URI = `${ALICE}/data/block-1`;

/** A Settings entry as the Pod stores it (JSON-LD). */
type SettingsEntry = Record<string, unknown>;

interface CreateCtxOptions {
  params?: Record<string, unknown>;
  entry?: SettingsEntry;
  blockSync?: (action: string, callParams: unknown) => unknown;
}

interface CallOptions {
  meta?: Record<string, unknown>;
}

/** A Moleculer context whose call() is a mock; call params are each action's own shape. */
interface MockCallContext {
  call: jest.Mock<Promise<unknown>, [action: string, callParams: any, opts?: CallOptions]>;
}

interface AppContext extends MockCallContext {
  meta: Record<string, unknown>;
  params: Record<string, unknown>;
}

/** What the API gateway sets on a request's meta. */
interface GatewayMeta {
  webId?: string;
  httpSignatureActor?: string;
}

function createService(overrides = {}) {
  return {
    settings: {},
    logger: { warn: jest.fn(), info: jest.fn(), error: jest.fn(), debug: jest.fn() },
    ...userSettings.methods,
    listByContainer: jest.fn().mockResolvedValue([]),
    ...overrides
  };
}

function createCtx({ params, entry, blockSync }: CreateCtxOptions = {}) {
  let stored: SettingsEntry | null = null;
  return {
    meta: { webId: ALICE },
    params,
    call: jest.fn(async (action: string, callParams: any) => {
      if (action === 'ldp.container.post') {
        stored = callParams.resource;
        return ENTRY_URI;
      }
      if (action === 'ldp.resource.get') return entry || { id: ENTRY_URI, ...stored };
      if (action === 'ldp.resource.delete') return undefined;
      if (action === 'ldp.resource.put') return undefined;
      if (action.startsWith('activitypub.block-enforcement.')) {
        if (blockSync) return blockSync(action, callParams);
        return { sent: true };
      }
      // ATProto side (see atproto-block-settings.test.ts): no linked account here.
      if (action === 'atproto.block-enforcement.findLinkedSubject') return null;
      if (action.startsWith('atproto.block-enforcement.')) return { written: true };
      throw new Error(`unexpected call ${action}`);
    })
  };
}

function blockSyncCalls(ctx: MockCallContext) {
  return ctx.call.mock.calls.filter(([action]) => action.startsWith('activitypub.block-enforcement.'));
}

describe('dashboard blocks list and the outbox', () => {
  test('creating an ActivityPub block entry answers at once; the Block is asked for after, once', async () => {
    const service = createService();
    let release: (() => void) | undefined;
    const ctx = createCtx({
      params: { container: 'blocks', data: { subjectCanonicalId: MALLORY, subjectProtocol: 'ap' } },
      blockSync: () =>
        new Promise(resolve => {
          release = () => resolve({ sent: true, actorUri: MALLORY });
        })
    });

    // The request does not wait for WebFinger or the outbox.
    await expect(userSettings.actions.create.call(service, ctx)).resolves.toMatchObject({ data: { id: ENTRY_URI } });
    await new Promise(resolve => setImmediate(resolve));
    expect(blockSyncCalls(ctx)).toEqual([
      [
        'activitypub.block-enforcement.blockFromSettings',
        { ownerUri: ALICE, subjectCanonicalId: MALLORY, subjectProtocol: 'ap' }
      ]
    ]);
    // Set when the block was asked for, which the test awaited.
    release!();
    await service.flushBlockSyncs();
  });

  test('the resolved actor is stored on the entry (subjectActorUri), once', async () => {
    const service = createService();
    const ctx = createCtx({
      params: { container: 'blocks', data: { subjectCanonicalId: '@mallory@evil.example', subjectProtocol: 'ap' } },
      blockSync: async () => ({ sent: true, actorUri: MALLORY })
    });

    await userSettings.actions.create.call(service, ctx);
    await service.flushBlockSyncs();

    const puts = ctx.call.mock.calls.filter(([action]) => action === 'ldp.resource.put');
    expect(puts).toHaveLength(1);
    expect(puts[0]![1]).toMatchObject({
      resourceUri: ENTRY_URI,
      resource: expect.objectContaining({ subjectCanonicalId: '@mallory@evil.example', subjectActorUri: MALLORY })
    });
  });

  test('a subjectActorUri in the request is ignored (the server sets it)', async () => {
    const service = createService();
    const ctx = createCtx({
      params: {
        container: 'blocks',
        data: {
          subjectCanonicalId: MALLORY,
          subjectProtocol: 'ap',
          subjectActorUri: 'https://good.example/users/carol'
        }
      }
    });
    await userSettings.actions.create.call(service, ctx);
    await service.flushBlockSyncs();
    const [, posted] = ctx.call.mock.calls.find(([action]) => action === 'ldp.container.post')!;
    expect(posted.resource.subjectActorUri).toBeUndefined();
    expect(blockSyncCalls(ctx)[0]![1]).not.toHaveProperty('subjectActorUri');
  });

  test('an ATProto block entry, and other containers, send no ActivityPub Block', async () => {
    const service = createService();
    const atproto = createCtx({
      params: { container: 'blocks', data: { subjectCanonicalId: 'did:plc:abc', subjectProtocol: 'atproto' } }
    });
    await userSettings.actions.create.call(service, atproto);
    const mute = createCtx({
      params: { container: 'mutes', data: { subjectCanonicalId: MALLORY, subjectProtocol: 'ap' } }
    });
    await userSettings.actions.create.call(service, mute);
    await service.flushBlockSyncs();

    expect(blockSyncCalls(atproto)).toEqual([]);
    expect(blockSyncCalls(mute)).toEqual([]);
    // The ATProto entry writes its record instead (atproto.block-enforcement); the mute does nothing.
    expect(atproto.call).toHaveBeenCalledWith('atproto.block-enforcement.blockFromSettings', {
      ownerUri: ALICE,
      subjectCanonicalId: 'did:plc:abc',
      subjectProtocol: 'atproto'
    });
    expect(mute.call.mock.calls.filter(([action]) => action.startsWith('atproto.'))).toEqual([]);
  });

  test('the entry is kept when sending the Block fails', async () => {
    const service = createService();
    const ctx = createCtx({
      params: { container: 'blocks', data: { subjectCanonicalId: MALLORY, subjectProtocol: 'ap' } },
      blockSync: async () => {
        throw new Error('outbox down');
      }
    });

    await expect(userSettings.actions.create.call(service, ctx)).resolves.toMatchObject({
      data: { id: ENTRY_URI }
    });
    await service.flushBlockSyncs();
    expect(service.logger.warn).toHaveBeenCalled();
  });

  test('the owner’s own session (no app) adds blocks that take effect', async () => {
    const service = createService({
      requireDelegatedModerationAccess: jest.fn().mockResolvedValue({ ownerWebId: ALICE, clientId: null })
    });
    const ctx = {
      meta: {},
      params: { data: { subjectCanonicalId: MALLORY, subjectProtocol: 'ap' } },
      call: jest.fn().mockResolvedValue({ data: {} })
    };
    await userSettings.actions.createAppModerationBlock.call(service, ctx);
    expect(ctx.call).toHaveBeenCalledWith(
      'user-settings-api.create',
      { container: 'blocks', data: { subjectCanonicalId: MALLORY, subjectProtocol: 'ap' } },
      { meta: { webId: ALICE } }
    );
  });

  test('a block an app adds is recorded in Settings only: no Block, no Undo', async () => {
    const service = createService({
      requireDelegatedModerationAccess: jest
        .fn()
        .mockResolvedValue({ ownerWebId: ALICE, clientId: 'https://app.example/client' })
    });
    const ctx = {
      meta: {},
      params: { data: { subjectCanonicalId: MALLORY, subjectProtocol: 'ap', enforcement: 'pod' } },
      call: jest.fn().mockResolvedValue({ data: {} })
    };

    await userSettings.actions.createAppModerationBlock.call(service, ctx);

    expect(ctx.call).toHaveBeenCalledWith(
      'user-settings-api.create',
      {
        container: 'blocks',
        data: { subjectCanonicalId: MALLORY, subjectProtocol: 'ap', enforcement: 'settings-only' }
      },
      { meta: { webId: ALICE } }
    );

    // What create then does with it.
    const created = createCtx({ params: ctx.call.mock.calls[0][1] });
    await userSettings.actions.create.call(service, created);
    const removed = createCtx({
      params: { resourceUri: ENTRY_URI },
      entry: {
        id: ENTRY_URI,
        type: 'apods:Block',
        subjectCanonicalId: MALLORY,
        subjectProtocol: 'ap',
        enforcement: 'settings-only'
      }
    });
    await userSettings.actions.remove.call(service, removed);
    await service.flushBlockSyncs();
    expect(blockSyncCalls(created)).toEqual([]);
    expect(blockSyncCalls(removed)).toEqual([]);
  });

  test('deleting an ActivityPub block entry asks for the Undo, with the stored actor', async () => {
    const service = createService();
    const ctx = createCtx({
      params: { resourceUri: ENTRY_URI },
      entry: {
        id: ENTRY_URI,
        type: 'apods:Block',
        subjectCanonicalId: '@mallory@evil.example',
        subjectProtocol: 'ap',
        subjectActorUri: MALLORY
      }
    });

    await expect(userSettings.actions.remove.call(service, ctx)).resolves.toEqual({ deleted: true });
    await service.flushBlockSyncs();

    expect(blockSyncCalls(ctx)).toEqual([
      [
        'activitypub.block-enforcement.unblockFromSettings',
        {
          ownerUri: ALICE,
          subjectCanonicalId: '@mallory@evil.example',
          subjectProtocol: 'ap',
          subjectActorUri: MALLORY
        }
      ]
    ]);
  });

  test('no Undo while another entry still lists the same actor (typed or resolved)', async () => {
    for (const other of [
      // Scheme and host are case-insensitive, and so is a default port.
      { subjectCanonicalId: 'HTTPS://EVIL.EXAMPLE:443/users/mallory', subjectProtocol: 'activitypub' },
      { subjectCanonicalId: '@mallory@evil.example', subjectProtocol: 'ap', subjectActorUri: MALLORY }
    ]) {
      const service = createService({ listByContainer: jest.fn().mockResolvedValue([other]) });
      const ctx = createCtx({
        params: { resourceUri: ENTRY_URI },
        entry: { id: ENTRY_URI, type: 'apods:Block', subjectCanonicalId: MALLORY, subjectProtocol: 'ap' }
      });

      // eslint-disable-next-line no-await-in-loop
      await userSettings.actions.remove.call(service, ctx);
      // eslint-disable-next-line no-await-in-loop
      await service.flushBlockSyncs();

      expect(blockSyncCalls(ctx)).toEqual([]);
    }
  });

  test('two actors whose URIs differ only in path case are two blocks: removing one sends its Undo', async () => {
    const MALLORY_CAPITAL = 'https://evil.example/users/Mallory';
    for (const [removed, other] of [
      // Typed only (not resolved yet).
      [
        { subjectCanonicalId: MALLORY, subjectProtocol: 'ap' },
        { subjectCanonicalId: MALLORY_CAPITAL, subjectProtocol: 'ap' }
      ],
      // Resolved, both ways round.
      [
        { subjectCanonicalId: MALLORY, subjectProtocol: 'ap', subjectActorUri: MALLORY },
        { subjectCanonicalId: MALLORY_CAPITAL, subjectProtocol: 'ap', subjectActorUri: MALLORY_CAPITAL }
      ],
      [
        { subjectCanonicalId: MALLORY_CAPITAL, subjectProtocol: 'ap', subjectActorUri: MALLORY_CAPITAL },
        { subjectCanonicalId: MALLORY, subjectProtocol: 'ap', subjectActorUri: MALLORY }
      ],
      // A query keeps its case too.
      [
        { subjectCanonicalId: `${MALLORY}?id=A`, subjectProtocol: 'ap' },
        { subjectCanonicalId: `${MALLORY}?id=a`, subjectProtocol: 'ap' }
      ]
    ]) {
      const service = createService({
        listByContainer: jest.fn().mockResolvedValue([{ id: `${ALICE}/data/block-2`, ...other }])
      });
      const ctx = createCtx({
        params: { resourceUri: ENTRY_URI },
        entry: { id: ENTRY_URI, type: 'apods:Block', ...removed }
      });

      // eslint-disable-next-line no-await-in-loop
      await userSettings.actions.remove.call(service, ctx);
      // eslint-disable-next-line no-await-in-loop
      await service.flushBlockSyncs();

      expect(blockSyncCalls(ctx)).toEqual([
        ['activitypub.block-enforcement.unblockFromSettings', expect.objectContaining(removed)]
      ]);
    }
  });

  test('a handle is compared without case or leading @', async () => {
    const service = createService({
      listByContainer: jest
        .fn()
        .mockResolvedValue([{ subjectCanonicalId: 'Mallory@EVIL.example', subjectProtocol: 'ap' }])
    });
    const ctx = createCtx({
      params: { resourceUri: ENTRY_URI },
      entry: { id: ENTRY_URI, type: 'apods:Block', subjectCanonicalId: '@mallory@evil.example', subjectProtocol: 'ap' }
    });
    await userSettings.actions.remove.call(service, ctx);
    await service.flushBlockSyncs();
    expect(blockSyncCalls(ctx)).toEqual([]);
  });

  test('an entry an app made does not keep the block listed', async () => {
    const service = createService({
      listByContainer: jest
        .fn()
        .mockResolvedValue([{ subjectCanonicalId: MALLORY, subjectProtocol: 'ap', enforcement: 'settings-only' }])
    });
    const ctx = createCtx({
      params: { resourceUri: ENTRY_URI },
      entry: { id: ENTRY_URI, type: 'apods:Block', subjectCanonicalId: MALLORY, subjectProtocol: 'ap' }
    });
    await userSettings.actions.remove.call(service, ctx);
    await service.flushBlockSyncs();
    expect(blockSyncCalls(ctx)).toHaveLength(1);
  });

  test('an unblock never overtakes its block (same owner and subject)', async () => {
    const service = createService();
    const order: string[] = [];
    let release: (() => void) | undefined;
    const blockSync = (action: string) =>
      action.endsWith('.blockFromSettings')
        ? new Promise(resolve => {
            release = () => {
              order.push('block');
              resolve({ sent: true });
            };
          })
        : (order.push('unblock'), Promise.resolve({ sent: 1 }));
    const create = createCtx({
      params: { container: 'blocks', data: { subjectCanonicalId: MALLORY, subjectProtocol: 'ap' } },
      blockSync
    });
    const remove = createCtx({
      params: { resourceUri: ENTRY_URI },
      entry: { id: ENTRY_URI, type: 'apods:Block', subjectCanonicalId: MALLORY, subjectProtocol: 'ap' },
      blockSync
    });
    await userSettings.actions.create.call(service, create);
    await userSettings.actions.remove.call(service, remove);
    await new Promise(resolve => setImmediate(resolve));
    // Set when the block was asked for, which the test awaited.
    release!();
    await service.flushBlockSyncs();
    expect(order).toEqual(['block', 'unblock']);
  });

  test('the subject of a blocks entry cannot be changed in place', async () => {
    const service = createService();
    const ctx = {
      meta: { webId: ALICE },
      params: { resourceUri: ENTRY_URI, data: { subjectCanonicalId: 'https://good.example/users/carol' } },
      call: jest.fn(async action => {
        if (action === 'ldp.resource.get') {
          return { id: ENTRY_URI, type: 'apods:Block', subjectCanonicalId: MALLORY, subjectProtocol: 'ap' };
        }
        throw new Error(`unexpected call ${action}`);
      })
    };
    await expect(userSettings.actions.update.call(service, ctx)).rejects.toThrow('subjectCanonicalId is immutable');
  });

  test('deleting an ATProto block entry sends no ActivityPub Undo', async () => {
    const service = createService();
    const ctx = createCtx({
      params: { resourceUri: ENTRY_URI },
      entry: { id: ENTRY_URI, type: 'apods:Block', subjectCanonicalId: 'did:plc:abc', subjectProtocol: 'atproto' }
    });

    await userSettings.actions.remove.call(service, ctx);
    await service.flushBlockSyncs();

    expect(blockSyncCalls(ctx)).toEqual([]);
    expect(ctx.call).toHaveBeenCalledWith('atproto.block-enforcement.unblockFromSettings', {
      ownerUri: ALICE,
      subjectCanonicalId: 'did:plc:abc',
      subjectProtocol: 'atproto'
    });
  });
});

describe('app endpoints (write:moderation) never federate a Block or its Undo', () => {
  const APP = 'https://app.example/client';
  const OWNER_BLOCK = {
    id: ENTRY_URI,
    type: 'apods:Block',
    subjectCanonicalId: MALLORY,
    subjectProtocol: 'ap',
    subjectActorUri: MALLORY
  };
  const APP_BLOCK = { ...OWNER_BLOCK, enforcement: 'settings-only' };

  function appService() {
    return createService({
      requireDelegatedModerationAccess: jest.fn().mockResolvedValue({ ownerWebId: ALICE, clientId: APP })
    });
  }

  // An app's request: the endpoint's inner call runs the real update / remove action as the owner, the way
  // Moleculer does it (meta merged into the child context).
  function appCtx(
    service: ReturnType<typeof createService>,
    { params, entry }: { params: Record<string, unknown>; entry: SettingsEntry }
  ) {
    const ctx: AppContext = {
      meta: { webId: APP, impersonatedUser: ALICE },
      params,
      call: jest.fn(async (action: string, callParams: any, opts: CallOptions = {}) => {
        if (action === 'user-settings-api.remove' || action === 'user-settings-api.update') {
          const child = { ...ctx, meta: { ...ctx.meta, ...(opts.meta || {}) }, params: callParams };
          const name = action === 'user-settings-api.remove' ? 'remove' : 'update';
          return userSettings.actions[name].call(service, child);
        }
        if (action === 'ldp.resource.get') return entry;
        if (action === 'ldp.resource.delete' || action === 'ldp.resource.put') return undefined;
        if (action.startsWith('activitypub.block-enforcement.')) return { sent: true };
        throw new Error(`unexpected call ${action}`);
      })
    };
    return ctx;
  }

  function writes(ctx: MockCallContext) {
    return ctx.call.mock.calls.filter(([action]) => action === 'ldp.resource.delete' || action === 'ldp.resource.put');
  }

  test('an owner block given to the filters endpoint is refused, and no Undo is sent', async () => {
    const service = appService();
    const ctx = appCtx(service, { params: { resourceUri: ENTRY_URI }, entry: OWNER_BLOCK });

    await expect(userSettings.actions.removeAppModerationFilter.call(service, ctx)).rejects.toMatchObject({
      code: 403,
      type: 'RESOURCE_TYPE_MISMATCH'
    });
    await service.flushBlockSyncs();
    expect(writes(ctx)).toEqual([]);
    expect(blockSyncCalls(ctx)).toEqual([]);
  });

  test('no app endpoint may remove or change a block, whoever made it', async () => {
    const endpoints = [
      'removeAppModerationFilter',
      'removeAppModerationPreference',
      'removeAppTrustSource',
      'updateAppModerationFilter',
      'updateAppModerationPreference',
      'updateAppTrustSource'
    ];
    for (const entry of [OWNER_BLOCK, APP_BLOCK]) {
      for (const endpoint of endpoints) {
        const service = appService();
        const ctx = appCtx(service, { params: { resourceUri: ENTRY_URI, data: { pattern: 'x' } }, entry });
        // eslint-disable-next-line no-await-in-loop
        await expect(userSettings.actions[endpoint].call(service, ctx)).rejects.toMatchObject({ code: 403 });
        // eslint-disable-next-line no-await-in-loop
        await service.flushBlockSyncs();
        expect(writes(ctx)).toEqual([]);
        expect(blockSyncCalls(ctx)).toEqual([]);
      }
    }
  });

  test('a filter is still removed through the filters endpoint', async () => {
    const service = appService();
    const ctx = appCtx(service, {
      params: { resourceUri: ENTRY_URI },
      entry: { id: ENTRY_URI, type: 'apods:Filter', pattern: 'spam' }
    });
    await expect(userSettings.actions.removeAppModerationFilter.call(service, ctx)).resolves.toEqual({
      deleted: true
    });
    expect(writes(ctx)).toEqual([['ldp.resource.delete', { resourceUri: ENTRY_URI, webId: ALICE }, expect.anything()]]);
  });

  test('an app-made (settings-only) block removed on an app’s behalf is deleted and sends nothing', async () => {
    const service = createService();
    const ctx = createCtx({ params: { resourceUri: ENTRY_URI, delegatedContainer: 'blocks' }, entry: APP_BLOCK });
    await expect(userSettings.actions.remove.call(service, ctx)).resolves.toEqual({ deleted: true });
    await service.flushBlockSyncs();
    expect(ctx.call).toHaveBeenCalledWith('ldp.resource.delete', expect.anything(), expect.anything());
    expect(blockSyncCalls(ctx)).toEqual([]);
  });

  test('an owner block is never removed on an app’s behalf', async () => {
    const service = createService();
    const ctx = createCtx({ params: { resourceUri: ENTRY_URI, delegatedContainer: 'blocks' }, entry: OWNER_BLOCK });
    await expect(userSettings.actions.remove.call(service, ctx)).rejects.toMatchObject({
      code: 403,
      type: 'BLOCK_NOT_APP_MANAGED'
    });
    await service.flushBlockSyncs();
    expect(ctx.call).not.toHaveBeenCalledWith('ldp.resource.delete', expect.anything(), expect.anything());
    expect(blockSyncCalls(ctx)).toEqual([]);
  });

  test('a type in the request does not make an app’s filter a block', async () => {
    const service = appService();
    const ctx: AppContext = {
      meta: { webId: APP, impersonatedUser: ALICE },
      params: {
        data: { pattern: 'x', type: 'apods:Block', subjectCanonicalId: MALLORY, subjectProtocol: 'ap', id: ENTRY_URI }
      },
      call: jest.fn(async (action: string, callParams: any, opts: CallOptions = {}) => {
        if (action === 'user-settings-api.create') {
          const child = { ...ctx, meta: { ...ctx.meta, ...(opts.meta || {}) }, params: callParams };
          return userSettings.actions.create.call(service, child);
        }
        if (action === 'ldp.container.post') return ENTRY_URI;
        if (action === 'ldp.resource.get') return {};
        throw new Error(`unexpected call ${action}`);
      })
    };
    await userSettings.actions.createAppModerationFilter.call(service, ctx);
    await service.flushBlockSyncs();
    const [, posted] = ctx.call.mock.calls.find(([action]) => action === 'ldp.container.post')!;
    expect(posted.resource.type).toBe('apods:Filter');
    expect(posted.resource).not.toHaveProperty('id');
    expect(blockSyncCalls(ctx)).toEqual([]);
  });
});

describe('API gateway: identities from an HTTP signature are marked', () => {
  const { ApiService: api } = require('../services/api.mts');

  function gateway() {
    return { ...api.methods };
  }

  test('a valid signature marks the signer', async () => {
    const ctx = {
      meta: {} as GatewayMeta,
      call: jest.fn(async () => {
        ctx.meta.webId = MALLORY;
      })
    };
    await api.methods.authenticate.call(gateway(), ctx, {}, { headers: { signature: 'keyId="x"' } }, {});
    expect(ctx.meta.httpSignatureActor).toBe(MALLORY);

    const authorizeCtx = {
      meta: {} as GatewayMeta,
      call: jest.fn(async () => {
        authorizeCtx.meta.webId = MALLORY;
      })
    };
    await api.methods.authorize.call(gateway(), authorizeCtx, {}, { headers: { signature: 'keyId="x"' } }, {});
    expect(authorizeCtx.meta.httpSignatureActor).toBe(MALLORY);
  });

  test('an unsigned request is not marked', async () => {
    const ctx = { meta: {} as GatewayMeta, call: jest.fn() };
    await api.methods.authenticate.call(gateway(), ctx, {}, { headers: {} }, {});
    expect(ctx.meta.webId).toBe('anon');
    expect(ctx.meta.httpSignatureActor).toBeUndefined();
  });

  test('an invalid signature is still refused, unmarked', async () => {
    const ctx = {
      meta: {} as GatewayMeta,
      call: jest.fn(async () => {
        ctx.meta.webId = 'anon';
        throw new Error('invalid signature');
      })
    };
    await expect(
      api.methods.authenticate.call(gateway(), ctx, {}, { headers: { signature: 'keyId="x"' } }, {})
    ).rejects.toThrow('invalid signature');
    expect(ctx.meta.httpSignatureActor).toBeUndefined();
  });

  test('a read whose signature cannot be verified is answered as anonymous; a write is still refused', async () => {
    const refusing = () => {
      const ctx = {
        meta: {} as GatewayMeta,
        call: jest.fn(async () => {
          ctx.meta.webId = 'anon';
          throw Object.assign(new Error('Unauthorized'), { code: 401, type: 'INVALID_TOKEN' });
        })
      };
      return ctx;
    };
    const signed = (method: string) => ({ method, originalUrl: '/alice', headers: { signature: 'keyId="x"' } });

    const read = refusing();
    await expect(api.methods.authenticate.call(gateway(), read, {}, signed('GET'), {})).resolves.toBeNull();
    expect(read.meta.webId).toBe('anon');
    expect(read.meta.httpSignatureActor).toBeUndefined();
    const head = refusing();
    await expect(api.methods.authenticate.call(gateway(), head, {}, signed('HEAD'), {})).resolves.toBeNull();

    const write = refusing();
    await expect(api.methods.authenticate.call(gateway(), write, {}, signed('POST'), {})).rejects.toMatchObject({
      code: 401
    });
    // Anything but a refused signature (say, the store being down) still fails a read.
    const broken = {
      meta: {} as GatewayMeta,
      call: jest.fn(async () => {
        throw new Error('store down');
      })
    };
    await expect(api.methods.authenticate.call(gateway(), broken, {}, signed('GET'), {})).rejects.toThrow('store down');
  });
});
