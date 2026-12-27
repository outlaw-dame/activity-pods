'use strict';

// Only getDatasetFromUri / sanitizeSparqlQuery are used at module scope; stub
// the SemApps packages so this test does not load their native image deps.
jest.mock('@semapps/ldp', () => ({ getDatasetFromUri: () => 'alice' }));
jest.mock('@semapps/triplestore', () => ({
  sanitizeSparqlQuery: (strings: TemplateStringsArray, ...values: unknown[]) => String.raw(strings, ...values)
}));

const { UserSettingsApiService: serviceDefinition } = require('../services/dashboard/user-settings-api.service.mts');

const WEB_ID = 'https://pod.example/alice';
const PREF_URI = 'https://pod.example/alice/data/preferences/atproto-sync';

function createService(prefValue: Record<string, unknown> | undefined) {
  const service = {
    settings: {},
    logger: { warn: jest.fn(), info: jest.fn(), error: jest.fn(), debug: jest.fn() },
    ...serviceDefinition.methods,
    listByContainer: jest.fn(async () =>
      prefValue === undefined
        ? []
        : [{ '@id': PREF_URI, category: 'atproto-moderation-sync', value: prefValue, updatedAt: 'u0' }]
    ),
    createSettingsResource: jest.fn(async () => {
      throw new Error('must not create a new config');
    })
  };
  const ctx = {
    params: { webId: WEB_ID },
    call: jest.fn<Promise<undefined>, [action: string, params: any]>(async () => undefined)
  };
  const run = () => serviceDefinition.actions.clearAtprotoSyncConfigInternal.call(service, ctx);
  return { run, ctx, service };
}

describe('user-settings-api.clearAtprotoSyncConfigInternal', () => {
  test('turns sync off and drops the outside account sign-in, keeping the rest', async () => {
    const { run, ctx } = createService({
      enabled: true,
      replace: true,
      intervalHours: 12,
      pdsUrl: 'https://bsky.social',
      identifier: 'alice.bsky.social',
      encryptedSecret: 'ciphertext-of-app-password',
      lastSyncAt: '2026-11-30T00:00:00.000Z',
      lastSyncError: 'old error'
    });
    const result = await run();
    expect(result).toEqual({ cleared: true });
    expect(JSON.stringify(result)).not.toContain('ciphertext');
    expect(ctx.call).toHaveBeenCalledTimes(1);
    const [action, params] = ctx.call.mock.calls[0]!;
    expect(action).toBe('ldp.resource.put');
    expect(params.resourceUri).toBe(PREF_URI);
    expect(params.webId).toBe(WEB_ID);
    expect(params.resource.category).toBe('atproto-moderation-sync');
    expect(typeof params.resource.value).toBe('string');
    expect(JSON.parse(params.resource.value)).toMatchObject({
      enabled: false,
      replace: true,
      intervalHours: 12,
      pdsUrl: null,
      identifier: null,
      encryptedSecret: null,
      lastSyncAt: '2026-11-30T00:00:00.000Z',
      lastSyncError: null
    });
  });

  test('does nothing when no sync config is stored', async () => {
    const { run, ctx, service } = createService(undefined);
    expect(await run()).toEqual({ cleared: false, reason: 'not_configured' });
    expect(ctx.call).not.toHaveBeenCalled();
    expect(service.createSettingsResource).not.toHaveBeenCalled();
  });

  test('does nothing when the stored config is already clear', async () => {
    const { run, ctx } = createService({ enabled: false, intervalHours: 6 });
    expect(await run()).toEqual({ cleared: false, reason: 'already_clear' });
    expect(ctx.call).not.toHaveBeenCalled();
  });

  test('requires a valid webId', async () => {
    const { service } = createService(undefined);
    await expect(
      serviceDefinition.actions.clearAtprotoSyncConfigInternal.call(service, { params: {}, call: jest.fn() })
    ).rejects.toMatchObject({ type: 'VALIDATION_ERROR' });
  });

  test('has no HTTP alias', () => {
    const source = require('fs').readFileSync(
      require('path').join(__dirname, '../services/dashboard/user-settings-api.service.mts'),
      'utf8'
    );
    expect(source).not.toMatch(/'[A-Z]+ [^']*': 'user-settings-api\.clearAtprotoSyncConfigInternal'/);
  });
});
