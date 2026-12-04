// The dashboard "blocks" list sends the Block / Undo through activitypub.block-enforcement, and the API gateway
// marks identities that came from an HTTP signature (for the 404 on signed fetches).
jest.mock('@semapps/ldp', () => ({
  getDatasetFromUri: uri => new URL(uri).pathname.split('/')[1],
  getWebIdFromUri: uri => {
    const url = new URL(uri);
    return `${url.origin}/${url.pathname.split('/')[1]}`;
  }
}));

jest.mock('../config/config', () => ({
  BASE_URL: 'https://pod.example/',
  PORT: 3000,
  FRONTEND_URL: 'https://app.example/'
}));

const userSettings = require('../services/dashboard/user-settings-api.service');

const ALICE = 'https://pod.example/alice';
const MALLORY = 'https://evil.example/users/mallory';
const ENTRY_URI = `${ALICE}/data/block-1`;

function createService(overrides = {}) {
  return {
    settings: {},
    logger: { warn: jest.fn(), info: jest.fn(), error: jest.fn(), debug: jest.fn() },
    ...userSettings.methods,
    listByContainer: jest.fn().mockResolvedValue([]),
    ...overrides
  };
}

function createCtx({ params, entry, blockSync } = {}) {
  return {
    meta: { webId: ALICE },
    params,
    call: jest.fn(async (action, callParams) => {
      if (action === 'ldp.container.post') return ENTRY_URI;
      if (action === 'ldp.resource.get') return entry || { id: ENTRY_URI, ...callParams };
      if (action === 'ldp.resource.delete') return undefined;
      if (action.startsWith('activitypub.block-enforcement.')) {
        if (blockSync) return blockSync(action, callParams);
        return { sent: true };
      }
      // ATProto side (see atproto-block-settings.test.js): no linked account here.
      if (action === 'atproto.block-enforcement.findLinkedSubject') return null;
      if (action.startsWith('atproto.block-enforcement.')) return { written: true };
      throw new Error(`unexpected call ${action}`);
    })
  };
}

function blockSyncCalls(ctx) {
  return ctx.call.mock.calls.filter(([action]) => action.startsWith('activitypub.block-enforcement.'));
}

describe('dashboard blocks list and the outbox', () => {
  test('creating an ActivityPub block entry asks for the Block once', async () => {
    const service = createService();
    const ctx = createCtx({
      params: { container: 'blocks', data: { subjectCanonicalId: MALLORY, subjectProtocol: 'ap' } }
    });

    await userSettings.actions.create.call(service, ctx);

    expect(blockSyncCalls(ctx)).toEqual([
      [
        'activitypub.block-enforcement.blockFromSettings',
        { ownerUri: ALICE, subjectCanonicalId: MALLORY, subjectProtocol: 'ap' }
      ]
    ]);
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
    expect(service.logger.warn).toHaveBeenCalled();
  });

  test('app-moderation blocks use the same container and so the same path', async () => {
    const service = createService({
      requireDelegatedModerationAccess: jest.fn().mockResolvedValue({ ownerWebId: ALICE })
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

  test('deleting an ActivityPub block entry asks for the Undo', async () => {
    const service = createService();
    const ctx = createCtx({
      params: { resourceUri: ENTRY_URI },
      entry: { id: ENTRY_URI, type: 'apods:Block', subjectCanonicalId: MALLORY, subjectProtocol: 'ap' }
    });

    await expect(userSettings.actions.remove.call(service, ctx)).resolves.toEqual({ deleted: true });

    expect(blockSyncCalls(ctx)).toEqual([
      [
        'activitypub.block-enforcement.unblockFromSettings',
        { ownerUri: ALICE, subjectCanonicalId: MALLORY, subjectProtocol: 'ap' }
      ]
    ]);
  });

  test('no Undo while another entry still lists the same actor', async () => {
    const service = createService({
      listByContainer: jest
        .fn()
        .mockResolvedValue([{ subjectCanonicalId: MALLORY.toUpperCase(), subjectProtocol: 'activitypub' }])
    });
    const ctx = createCtx({
      params: { resourceUri: ENTRY_URI },
      entry: { id: ENTRY_URI, type: 'apods:Block', subjectCanonicalId: MALLORY, subjectProtocol: 'ap' }
    });

    await userSettings.actions.remove.call(service, ctx);

    expect(blockSyncCalls(ctx)).toEqual([]);
  });

  test('deleting an ATProto block entry sends no ActivityPub Undo', async () => {
    const service = createService();
    const ctx = createCtx({
      params: { resourceUri: ENTRY_URI },
      entry: { id: ENTRY_URI, type: 'apods:Block', subjectCanonicalId: 'did:plc:abc', subjectProtocol: 'atproto' }
    });

    await userSettings.actions.remove.call(service, ctx);

    expect(blockSyncCalls(ctx)).toEqual([]);
    expect(ctx.call).toHaveBeenCalledWith('atproto.block-enforcement.unblockFromSettings', {
      ownerUri: ALICE,
      subjectCanonicalId: 'did:plc:abc',
      subjectProtocol: 'atproto'
    });
  });
});

describe('API gateway: identities from an HTTP signature are marked', () => {
  const api = require('../services/api');

  function gateway() {
    return { ...api.methods };
  }

  test('a valid signature marks the signer', async () => {
    const ctx = {
      meta: {},
      call: jest.fn(async () => {
        ctx.meta.webId = MALLORY;
      })
    };
    await api.methods.authenticate.call(gateway(), ctx, {}, { headers: { signature: 'keyId="x"' } }, {});
    expect(ctx.meta.httpSignatureActor).toBe(MALLORY);

    const authorizeCtx = {
      meta: {},
      call: jest.fn(async () => {
        authorizeCtx.meta.webId = MALLORY;
      })
    };
    await api.methods.authorize.call(gateway(), authorizeCtx, {}, { headers: { signature: 'keyId="x"' } }, {});
    expect(authorizeCtx.meta.httpSignatureActor).toBe(MALLORY);
  });

  test('an unsigned request is not marked', async () => {
    const ctx = { meta: {}, call: jest.fn() };
    await api.methods.authenticate.call(gateway(), ctx, {}, { headers: {} }, {});
    expect(ctx.meta.webId).toBe('anon');
    expect(ctx.meta.httpSignatureActor).toBeUndefined();
  });

  test('an invalid signature is still refused, unmarked', async () => {
    const ctx = {
      meta: {},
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
});
