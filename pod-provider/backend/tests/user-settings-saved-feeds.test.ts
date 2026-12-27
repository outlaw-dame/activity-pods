const { UserSettingsApiService: serviceDefinition } = require('../services/dashboard/user-settings-api.service.mts');
const {
  AtprotoBlockEnforcementService: enforcementDefinition
} = require('../services/atproto-block-enforcement.service.mts');
const { KNOWN_CONSENT_SCOPES, validateAppConsent } = require('../lib/user-settings-validators.mts');

const ALICE = 'http://localhost:3000/alice/profile/card#me';
const FEED = 'at://did:plc:creator/app.bsky.feed.generator/cats';

function createService() {
  return {
    settings: {},
    logger: { warn: jest.fn(), info: jest.fn(), error: jest.fn() },
    ...serviceDefinition.methods
  };
}

function createCtx(params: Record<string, unknown>, answer: (action: string, callParams: unknown) => Promise<unknown>) {
  return {
    meta: { webId: ALICE },
    params,
    call: jest.fn(async (action: string, callParams: unknown) => answer(action, callParams))
  };
}

describe('user-settings saved feeds', () => {
  it('lists the saved feeds kept with the ATProto preferences', async () => {
    const items = [{ id: '1', type: 'timeline', value: 'following', pinned: true }];
    const ctx = createCtx({}, async action => {
      expect(action).toBe('atproto.block-enforcement.getSavedFeeds');
      return { did: 'did:plc:alice', items };
    });
    const result = await serviceDefinition.actions.listSavedFeeds.call(createService(), ctx);
    expect(result).toEqual({ data: { items } });
    expect(ctx.call).toHaveBeenCalledWith('atproto.block-enforcement.getSavedFeeds', { ownerUri: ALICE });
  });

  it('pins, unpins and removes one feed for the signed-in owner only', async () => {
    const ctx = createCtx(
      { data: { type: 'feed', value: ` ${FEED} `, pinned: true, ownerUri: 'http://evil/x' } },
      async () => ({
        items: [],
        changed: true
      })
    );
    await serviceDefinition.actions.updateSavedFeed.call(createService(), ctx);
    expect(ctx.call).toHaveBeenCalledWith('atproto.block-enforcement.updateSavedFeed', {
      ownerUri: ALICE,
      type: 'feed',
      value: FEED,
      pinned: true
    });
    const removeCtx = createCtx({ data: { type: 'feed', value: FEED, remove: true, pinned: true } }, async () => ({
      items: [],
      changed: true
    }));
    await serviceDefinition.actions.updateSavedFeed.call(createService(), removeCtx);
    expect(removeCtx.call).toHaveBeenCalledWith('atproto.block-enforcement.updateSavedFeed', {
      ownerUri: ALICE,
      type: 'feed',
      value: FEED,
      remove: true
    });
  });

  it('refuses bad input before asking the sidecar', async () => {
    for (const data of [
      { type: 'post', value: FEED, pinned: true },
      { type: 'feed', value: '', pinned: true },
      { type: 'feed', value: FEED }
    ]) {
      const ctx = createCtx({ data }, async () => ({}));
      await expect(serviceDefinition.actions.updateSavedFeed.call(createService(), ctx)).rejects.toMatchObject({
        code: 400
      });
      expect(ctx.call).not.toHaveBeenCalled();
    }
  });

  it("an app acting for the owner reads and pins the owner's feeds, not its own", async () => {
    const APP = 'https://memory.example/app';
    const appCtx = (scope: string, data?: Record<string, unknown>) => ({
      meta: { webId: APP, impersonatedUser: ALICE, tokenPayload: { scope } },
      params: data ? { data } : {},
      call: jest.fn(async (action: string) => {
        if (action.startsWith('atproto.block-enforcement.')) return { items: [], changed: true };
        return null;
      })
    });
    const service = createService();
    service.findAppConsentForClient = jest.fn(async () => null);
    service.appSpecialRightPermissions = jest.fn(async () => []);

    const reader = appCtx('openid webid write:feeds');
    await serviceDefinition.actions.listSavedFeeds.call(service, reader);
    expect(reader.call).toHaveBeenCalledWith('atproto.block-enforcement.getSavedFeeds', { ownerUri: ALICE });

    const writer = appCtx('openid webid write:feeds', { type: 'feed', value: FEED, pinned: true });
    await serviceDefinition.actions.updateSavedFeed.call(service, writer);
    expect(writer.call).toHaveBeenCalledWith('atproto.block-enforcement.updateSavedFeed', {
      ownerUri: ALICE,
      type: 'feed',
      value: FEED,
      pinned: true
    });

    const readOnly = appCtx('openid webid read:feeds', { type: 'feed', value: FEED, pinned: true });
    await expect(serviceDefinition.actions.updateSavedFeed.call(service, readOnly)).rejects.toMatchObject({
      code: 403
    });
    const none = appCtx('openid webid');
    await expect(serviceDefinition.actions.listSavedFeeds.call(service, none)).rejects.toMatchObject({ code: 403 });
    expect(none.call).not.toHaveBeenCalledWith('atproto.block-enforcement.getSavedFeeds', expect.anything());
  });

  it('an app the owner approved for its preferences reads and pins feeds, each with its own right', async () => {
    const appCtx = (data?: Record<string, unknown>) => ({
      meta: {
        webId: 'https://memory.example/app',
        impersonatedUser: ALICE,
        tokenPayload: { scope: 'openid profile offline_access webid' }
      },
      params: data ? { data } : {},
      call: jest.fn(async () => ({ items: [], changed: true }))
    });
    const holding = (...scopes: string[]) => {
      const service = createService();
      service.findAppConsentForClient = jest.fn(async () => null);
      service.appSpecialRightPermissions = jest.fn(async () => scopes);
      return service;
    };
    const pin = { type: 'feed', value: FEED, pinned: true };

    const reads = appCtx();
    await serviceDefinition.actions.listSavedFeeds.call(holding('read:moderation'), reads);
    expect(reads.call).toHaveBeenCalledWith('atproto.block-enforcement.getSavedFeeds', { ownerUri: ALICE });

    const pins = appCtx(pin);
    await serviceDefinition.actions.updateSavedFeed.call(holding('write:moderation'), pins);
    expect(pins.call).toHaveBeenCalledWith(
      'atproto.block-enforcement.updateSavedFeed',
      expect.objectContaining({ ownerUri: ALICE, pinned: true })
    );

    for (const scope of ['read:moderation', 'write:blocks', 'write:mutes']) {
      const refused = appCtx(pin);
      await expect(serviceDefinition.actions.updateSavedFeed.call(holding(scope), refused)).rejects.toMatchObject({
        code: 403
      });
      expect(refused.call).not.toHaveBeenCalled();
    }
  });

  it('the owner can grant an app the feed permissions in its app consent', async () => {
    expect(KNOWN_CONSENT_SCOPES.has('read:feeds')).toBe(true);
    expect(KNOWN_CONSENT_SCOPES.has('write:feeds')).toBe(true);
    const app = 'https://memory.example/app';
    expect(validateAppConsent({ clientId: app, permissions: ['read:feeds', 'write:feeds'] })).toBeNull();
    expect(validateAppConsent({ clientId: app, permissions: ['read:feeds'] })).toBeNull();
    expect(validateAppConsent({ clientId: app, permissions: ['write:feeds'] })).toMatch(/requires read:feeds/);
    const APP = 'https://memory.example/app';
    const service = createService();
    service.findAppConsentForClient = jest.fn(async () => ({ permissions: ['read:feeds', 'write:feeds'] }));
    service.appSpecialRightPermissions = jest.fn(async () => []);
    const ctx = {
      meta: { webId: APP, impersonatedUser: ALICE, tokenPayload: { scope: 'openid profile offline_access webid' } },
      params: { data: { type: 'feed', value: FEED, pinned: true } },
      call: jest.fn(async () => ({ items: [], changed: true }))
    };
    await serviceDefinition.actions.updateSavedFeed.call(service, ctx);
    expect(service.findAppConsentForClient).toHaveBeenCalledWith(ctx, ALICE, APP);
    expect(ctx.call).toHaveBeenCalledWith(
      'atproto.block-enforcement.updateSavedFeed',
      expect.objectContaining({ ownerUri: ALICE })
    );
  });

  it('turns sidecar errors into answers an app can act on', async () => {
    const failing = (status?: number, code?: string) => async () => {
      const error: Error & { status?: number | undefined; code?: string | undefined } = new Error('nope');
      error.status = status;
      error.code = code;
      throw error;
    };
    const run = (status: number, code?: string) =>
      serviceDefinition.actions.updateSavedFeed.call(
        createService(),
        createCtx({ data: { type: 'feed', value: FEED, pinned: true } }, failing(status, code))
      );
    await expect(run(400, 'InvalidRequest')).rejects.toMatchObject({ code: 400, type: 'INVALID_SAVED_FEED' });
    await expect(run(404, 'AccountNotFound')).rejects.toMatchObject({ code: 409, type: 'NO_ATPROTO_ACCOUNT' });
    // A sidecar without the saved-feeds routes yet answers a plain 404: unavailable, not a missing account.
    await expect(run(404, 'HttpError')).rejects.toMatchObject({ code: 503, type: 'SAVED_FEEDS_UNAVAILABLE' });
    await expect(run(403, 'AccountInactive')).rejects.toMatchObject({ code: 503, type: 'SAVED_FEEDS_UNAVAILABLE' });
    await expect(run(502)).rejects.toMatchObject({ code: 503, type: 'SAVED_FEEDS_UNAVAILABLE' });
    await expect(
      serviceDefinition.actions.listSavedFeeds.call(createService(), {
        ...createCtx({}, failing(undefined)),
        meta: { webId: 'anon' }
      })
    ).rejects.toMatchObject({ code: 401 });
  });

  it('sends one change at a time to the sidecar', async () => {
    const service: { settings: object; logger: { warn: jest.Mock }; sidecarRequest?: jest.Mock } = {
      settings: {},
      logger: { warn: jest.fn() }
    };
    service.sidecarRequest = jest.fn(async () => ({ items: [], changed: true }));
    await enforcementDefinition.actions.updateSavedFeed.handler.call(service, {
      params: { ownerUri: ALICE, type: 'feed', value: FEED, pinned: false }
    });
    expect(service.sidecarRequest).toHaveBeenCalledWith('POST', '/api/internal/atproto/preferences/saved-feeds', {
      canonicalAccountId: ALICE,
      type: 'feed',
      value: FEED,
      pinned: false
    });
    await enforcementDefinition.actions.getSavedFeeds.handler.call(service, { params: { ownerUri: ALICE } });
    expect(service.sidecarRequest).toHaveBeenLastCalledWith(
      'GET',
      `/api/internal/atproto/preferences/saved-feeds?canonicalAccountId=${encodeURIComponent(ALICE)}`
    );
  });
});
