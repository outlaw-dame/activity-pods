'use strict';

const {
  ADULT_CONTENT_WEB_ONLY,
  DEFAULT_LABEL_SETTINGS,
  LABEL_PREFERENCES_CATEGORY,
  MAX_LABEL_PREFERENCES,
  applyLabelChanges,
  atprotoDiffersFrom,
  describeGlobalLabels,
  effectiveLabelVisibility,
  fromAtprotoPreferences,
  mergeAtprotoLabelPreferences,
  readLabelPreferences,
  serializeLabelPreferences,
  toAtprotoModerationPreferences
} = require('../lib/label-preferences.mts');
const { validatePreference } = require('../lib/user-settings-validators.mts');
const { UserSettingsApiService: serviceDefinition } = require('../services/dashboard/user-settings-api.service.mts');

const OWNER = 'https://pod.example/users/bob#me';
const APP = 'https://pod.example/apps/memory#me';
const LABELER = 'did:plc:labeler111';
const OTHER_LABELER = 'did:plc:labeler222';
const PREFS_URI = 'https://pod.example/users/bob/data/settings/prefs-1';
const EMPTY = { labels: [], adultContentEnabled: false };

describe('label preferences: defaults and the effective rule', () => {
  test('defaults are Bluesky DEFAULT_LABEL_SETTINGS', () => {
    expect(DEFAULT_LABEL_SETTINGS).toEqual({ porn: 'hide', sexual: 'warn', nudity: 'ignore', 'graphic-media': 'warn' });
  });

  test('adult content is off when nothing is stored, and only an explicit true turns it on', () => {
    expect(readLabelPreferences(undefined)).toEqual(EMPTY);
    expect(readLabelPreferences('not json')).toEqual(EMPTY);
    expect(readLabelPreferences(JSON.stringify({ adultContentEnabled: 'true' })).adultContentEnabled).toBe(false);
    expect(readLabelPreferences(JSON.stringify({ adultContentEnabled: true })).adultContentEnabled).toBe(true);
  });

  test('while adult content is off, adult-only labels hide whatever their setting', () => {
    const state = {
      adultContentEnabled: false,
      labels: [
        { labeler: null, label: 'porn', visibility: 'ignore' },
        { labeler: null, label: 'sexual', visibility: 'ignore' },
        { labeler: null, label: 'graphic-media', visibility: 'ignore' }
      ]
    };
    expect(effectiveLabelVisibility({ label: 'porn' }, state)).toBe('hide');
    expect(effectiveLabelVisibility({ label: 'sexual' }, state)).toBe('hide');
    expect(effectiveLabelVisibility({ label: 'graphic-media' }, state)).toBe('hide');
    // Non-sexual nudity is not adult-only in Bluesky: it keeps its default (ignore).
    expect(effectiveLabelVisibility({ label: 'nudity' }, EMPTY)).toBe('ignore');
    // A labeler's own label that it declares adultOnly hides too.
    const definition = { identifier: 'nsfl', adultOnly: true, defaultSetting: 'warn' };
    expect(effectiveLabelVisibility({ label: 'nsfl', labeler: LABELER, definition }, state)).toBe('hide');
  });

  test('with adult content on: labeler preference, then global, then the default', () => {
    const state = {
      adultContentEnabled: true,
      labels: [
        { labeler: null, label: 'sexual', visibility: 'ignore' },
        { labeler: LABELER, label: 'sexual', visibility: 'hide' }
      ]
    };
    expect(effectiveLabelVisibility({ label: 'porn' }, state)).toBe('hide');
    expect(effectiveLabelVisibility({ label: 'sexual', labeler: LABELER }, state)).toBe('hide');
    expect(effectiveLabelVisibility({ label: 'sexual', labeler: OTHER_LABELER }, state)).toBe('ignore');
    expect(effectiveLabelVisibility({ label: 'graphic-media' }, state)).toBe('warn');
    // Old names count as the new ones.
    expect(effectiveLabelVisibility({ label: 'suggestive' }, state)).toBe('ignore');
  });

  test('system labels are fixed and unknown labels are ignored', () => {
    const state = { adultContentEnabled: true, labels: [{ labeler: null, label: 'porn', visibility: 'ignore' }] };
    expect(effectiveLabelVisibility({ label: '!hide' }, state)).toBe('hide');
    expect(effectiveLabelVisibility({ label: '!warn' }, state)).toBe('warn');
    expect(effectiveLabelVisibility({ label: '!no-unauthenticated' }, state)).toBe('ignore');
    expect(effectiveLabelVisibility({ label: 'something-else', labeler: LABELER }, state)).toBe('ignore');
    const custom = { identifier: 'rude', defaultSetting: 'warn' };
    expect(effectiveLabelVisibility({ label: 'rude', labeler: LABELER, definition: custom }, state)).toBe('warn');
    const fixed = { identifier: 'spam', configurable: false, defaultSetting: 'hide' };
    const owned = { ...state, labels: [{ labeler: LABELER, label: 'spam', visibility: 'ignore' }] };
    expect(effectiveLabelVisibility({ label: 'spam', labeler: LABELER, definition: fixed }, owned)).toBe('hide');
  });

  test('describeGlobalLabels gives the default, the setting and the effective result', () => {
    const rows = describeGlobalLabels({
      adultContentEnabled: false,
      labels: [{ labeler: null, label: 'nudity', visibility: 'warn' }]
    });
    expect(rows).toEqual([
      { label: 'porn', adultOnly: true, defaultVisibility: 'hide', visibility: null, effective: 'hide' },
      { label: 'sexual', adultOnly: true, defaultVisibility: 'warn', visibility: null, effective: 'hide' },
      { label: 'nudity', adultOnly: false, defaultVisibility: 'ignore', visibility: 'warn', effective: 'warn' },
      { label: 'graphic-media', adultOnly: true, defaultVisibility: 'warn', visibility: null, effective: 'hide' }
    ]);
  });
});

describe('label preferences: validation of changes', () => {
  test('sets, replaces and removes preferences', () => {
    const first = applyLabelChanges(EMPTY, [
      { labeler: null, label: 'sexual', visibility: 'hide' },
      { labeler: LABELER, label: 'rude', visibility: 'warn' }
    ]);
    expect(first.error).toBeNull();
    expect(first.changed).toBe(true);
    const second = applyLabelChanges(first.state, [
      { labeler: LABELER, label: 'rude', visibility: null },
      { labeler: null, label: 'sexual', visibility: 'hide' }
    ]);
    expect(second.state.labels).toEqual([{ labeler: null, label: 'sexual', visibility: 'hide' }]);
    expect(applyLabelChanges(second.state, [{ labeler: null, label: 'sexual', visibility: 'hide' }]).changed).toBe(
      false
    );
  });

  test.each([
    [[{ labeler: 'not-a-did', label: 'porn', visibility: 'hide' }], /labeler must be a DID/],
    [[{ labeler: null, label: 'Porn', visibility: 'hide' }], /label must be a label value/],
    [[{ labeler: null, label: '!hide', visibility: 'ignore' }], /label must be a label value/],
    [[{ labeler: null, label: 'porn', visibility: 'show' }], /visibility must be ignore, warn or hide/],
    [['porn'], /must be an object/],
    ['porn', /labels must be an array/]
  ])('refuses %j', (changes, message) => {
    const result = applyLabelChanges(EMPTY, changes);
    expect(result.error).toMatch(message);
    expect(result.state).toBe(EMPTY);
  });

  test('limits the number of preferences', () => {
    const many = Array.from({ length: MAX_LABEL_PREFERENCES + 1 }, (_, i) => ({
      labeler: `did:plc:l${i}`,
      label: 'rude',
      visibility: 'warn'
    }));
    expect(applyLabelChanges(EMPTY, many).error).toMatch(/at most/);
  });

  test('the preferences validator checks the stored value and the Mastodon-style settings', () => {
    const value = serializeLabelPreferences(
      { labels: [{ labeler: LABELER, label: 'rude', visibility: 'warn' }], adultContentEnabled: false },
      '2026-12-22T00:00:00.000Z'
    );
    expect(validatePreference({ category: LABEL_PREFERENCES_CATEGORY, value })).toBeNull();
    expect(
      validatePreference({ category: LABEL_PREFERENCES_CATEGORY, value: JSON.stringify({ adultContentEnabled: 1 }) })
    ).toMatch(/adultContentEnabled/);
    expect(
      validatePreference({
        category: LABEL_PREFERENCES_CATEGORY,
        value: JSON.stringify({ labels: [{ label: 'x', visibility: 'blur' }] })
      })
    ).toMatch(/visibility/);
    expect(validatePreference({ category: 'sensitive-media-display', value: 'warn' })).toBeNull();
    expect(validatePreference({ category: 'sensitive-media-display', value: 'blur' })).toMatch(/hide, warn or off/);
    expect(validatePreference({ category: 'sensitive-expand-cw', value: 'yes' })).toMatch(/true or false/);
  });
});

describe('label preferences: ATProto preferences, both ways', () => {
  test('Settings -> ATProto writes contentLabelPref items (with the legacy copies) and the adultContentPref', () => {
    const out = toAtprotoModerationPreferences({
      adultContentEnabled: false,
      labels: [
        { labeler: null, label: 'porn', visibility: 'warn' },
        { labeler: LABELER, label: 'rude', visibility: 'hide' }
      ]
    });
    expect(out).toEqual({
      contentLabelPrefs: [
        { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'porn', visibility: 'warn' },
        { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'nsfw', visibility: 'warn' },
        { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'rude', visibility: 'hide', labelerDid: LABELER }
      ],
      adultContentPref: { $type: 'app.bsky.actor.defs#adultContentPref', enabled: false }
    });
  });

  test('ATProto -> Settings reads them as Bluesky does', () => {
    const read = fromAtprotoPreferences([
      { $type: 'app.bsky.actor.defs#labelersPref', labelers: [{ did: LABELER }] },
      { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'gore', visibility: 'show' },
      { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'nsfw', visibility: 'ignore' },
      { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'porn', visibility: 'warn' },
      { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'rude', visibility: 'hide', labelerDid: LABELER },
      { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'BAD', visibility: 'hide' },
      { $type: 'app.bsky.actor.defs#adultContentPref', enabled: true }
    ]);
    expect(read.adultContentEnabled).toBe(true);
    expect(read.labels).toEqual(
      expect.arrayContaining([
        { labeler: null, label: 'graphic-media', visibility: 'ignore' },
        { labeler: null, label: 'porn', visibility: 'warn' },
        { labeler: LABELER, label: 'rude', visibility: 'hide' }
      ])
    );
    expect(read.labels).toHaveLength(3);
    expect(fromAtprotoPreferences([]).adultContentEnabled).toBeNull();
  });

  test('an ATProto app may turn adult content off, never on', () => {
    const on = { labels: [], adultContentEnabled: true };
    const off = mergeAtprotoLabelPreferences(on, [{ $type: 'app.bsky.actor.defs#adultContentPref', enabled: false }]);
    expect(off).toMatchObject({ changed: true, refusedAdultEnable: false, state: { adultContentEnabled: false } });

    const refused = mergeAtprotoLabelPreferences(EMPTY, [
      { $type: 'app.bsky.actor.defs#adultContentPref', enabled: true },
      { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'sexual', visibility: 'ignore' }
    ]);
    expect(refused.refusedAdultEnable).toBe(true);
    expect(refused.state.adultContentEnabled).toBe(false);
    expect(refused.state.labels).toEqual([{ labeler: null, label: 'sexual', visibility: 'ignore' }]);
  });

  test('atprotoDiffersFrom compares labels and the adult setting', () => {
    const state = { labels: [{ labeler: null, label: 'porn', visibility: 'warn' }], adultContentEnabled: false };
    const same = toAtprotoModerationPreferences(state);
    expect(atprotoDiffersFrom(state, [...same.contentLabelPrefs, same.adultContentPref])).toBe(false);
    expect(atprotoDiffersFrom(EMPTY, [])).toBe(false);
    expect(atprotoDiffersFrom(state, [])).toBe(true);
  });
});

describe('label preferences: the routes', () => {
  function createService(overrides = {}) {
    const stored = { preferences: [], trustSources: [] };
    const service = {
      settings: {
        blueskyDefaultLabelerDid: 'did:plc:ar7c4by46qjdydhdevvrndac',
        blueskyDefaultLabelerHandle: 'moderation.bsky.app'
      },
      logger: { warn: jest.fn(), info: jest.fn(), error: jest.fn(), debug: jest.fn() },
      ...serviceDefinition.methods,
      findAppConsentForClient: jest.fn().mockResolvedValue(null),
      appSpecialRightPermissions: jest.fn().mockResolvedValue([]),
      listByContainer: jest.fn(async (_ctx, _webId, container) =>
        container === 'preferences' ? stored.preferences : stored.trustSources
      ),
      resourceTypeForContainer: jest.fn(() => 'apods:Preference'),
      createSettingsResource: jest.fn(async (_ctx, _webId, _container, data) => {
        stored.preferences.push({ id: PREFS_URI, updatedAt: new Date().toISOString(), ...data });
        return PREFS_URI;
      }),
      getAtprotoBindingForWebId: jest.fn().mockResolvedValue({ atprotoDid: 'did:plc:bob' }),
      isExternalAtprotoBinding: jest.fn(() => false),
      ...overrides
    };
    service.stored = stored;
    return service;
  }

  function createCtx({ app = true, params = {}, scopes = [] } = {}) {
    return {
      meta: {
        webId: app ? APP : OWNER,
        impersonatedUser: OWNER,
        tokenPayload: { scope: scopes.join(' ') }
      },
      params,
      call: jest.fn(async () => ({ ok: true }))
    };
  }

  const { actions } = serviceDefinition;

  test('reading needs read:moderation', async () => {
    const service = createService();
    await expect(actions.getAppLabelPreferences.call(service, createCtx())).rejects.toMatchObject({
      code: 403,
      type: 'APP_CONSENT_REQUIRED'
    });
  });

  test('an app with read:moderation reads labelers, label preferences, adult and the Mastodon-style settings', async () => {
    const service = createService();
    service.stored.trustSources.push(
      { id: 'https://pod.example/t/1', source: LABELER, sourceType: 'atproto-labeler', name: 'Labeler One' },
      { id: 'https://pod.example/t/2', source: 'https://relay.example', sourceType: 'relay' }
    );
    service.stored.preferences.push(
      { id: 'https://pod.example/p/1', category: 'sensitive-media-display', value: 'hide' },
      { id: 'https://pod.example/p/2', category: 'sensitive-expand-cw', value: true }
    );
    const { data } = await actions.getAppLabelPreferences.call(service, createCtx({ scopes: ['read:moderation'] }));
    expect(data).toMatchObject({
      labelers: [{ did: LABELER, name: 'Labeler One', enabled: true, default: false }],
      labels: [],
      defaults: DEFAULT_LABEL_SETTINGS,
      adultContentEnabled: false,
      adultContentChangeable: false,
      sensitiveMedia: 'hide',
      expandContentWarnings: true
    });
    expect(data.globalLabels.find(row => row.label === 'porn').effective).toBe('hide');
  });

  test('changing needs write:moderation (read:moderation is not enough)', async () => {
    const service = createService();
    const ctx = createCtx({ scopes: ['read:moderation'], params: { labels: [] } });
    await expect(actions.updateAppLabelPreferences.call(service, ctx)).rejects.toMatchObject({
      code: 403,
      type: 'APP_CONSENT_REQUIRED'
    });
  });

  test('an app that sends adultContentEnabled is refused and nothing changes', async () => {
    const service = createService();
    for (const adultContentEnabled of [true, false]) {
      const ctx = createCtx({
        scopes: ['read:moderation', 'write:moderation'],
        params: { adultContentEnabled, labels: [{ labeler: null, label: 'porn', visibility: 'ignore' }] }
      });
      await expect(actions.updateAppLabelPreferences.call(service, ctx)).rejects.toMatchObject({
        code: 403,
        type: ADULT_CONTENT_WEB_ONLY
      });
      expect(ctx.call).not.toHaveBeenCalled();
    }
    expect(service.createSettingsResource).not.toHaveBeenCalled();
  });

  test('an app changes label preferences and the Mastodon-style settings; ATProto preferences follow', async () => {
    const service = createService();
    const ctx = createCtx({
      scopes: ['write:moderation'],
      params: {
        data: {
          labels: [{ labeler: LABELER, label: 'rude', visibility: 'hide' }],
          sensitiveMedia: 'off',
          expandContentWarnings: true
        }
      }
    });
    const { data } = await actions.updateAppLabelPreferences.call(service, ctx);
    expect(data.labels).toEqual([{ labeler: LABELER, label: 'rude', visibility: 'hide' }]);
    expect(data.adultContentEnabled).toBe(false);
    const labelsEntry = service.createSettingsResource.mock.calls.find(
      call => call[3].category === LABEL_PREFERENCES_CATEGORY
    );
    expect(JSON.parse(labelsEntry[3].value)).toMatchObject({ labels: data.labels, adultContentEnabled: false });
    expect(service.createSettingsResource).toHaveBeenCalledWith(ctx, OWNER, 'preferences', {
      category: 'sensitive-media-display',
      value: 'off'
    });
    expect(service.createSettingsResource).toHaveBeenCalledWith(ctx, OWNER, 'preferences', {
      category: 'sensitive-expand-cw',
      value: true
    });
    expect(ctx.call).toHaveBeenCalledWith('atproto.block-enforcement.setModerationPreferences', {
      ownerUri: OWNER,
      contentLabelPrefs: [
        { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'rude', visibility: 'hide', labelerDid: LABELER }
      ],
      adultContentEnabled: false
    });
  });

  test('an app subscribes to and unsubscribes from labelers', async () => {
    const service = createService();
    service.stored.trustSources.push({
      id: 'https://pod.example/t/old',
      source: OTHER_LABELER,
      sourceType: 'atproto-labeler'
    });
    const ctx = createCtx({
      scopes: ['write:moderation'],
      params: { labelers: { add: [LABELER], remove: [OTHER_LABELER] } }
    });
    await actions.updateAppLabelPreferences.call(service, ctx);
    expect(ctx.call).toHaveBeenCalledWith(
      'user-settings-api.create',
      { container: 'trust-sources', data: expect.objectContaining({ source: LABELER, sourceType: 'atproto-labeler' }) },
      { meta: { webId: OWNER } }
    );
    expect(ctx.call).toHaveBeenCalledWith(
      'user-settings-api.remove',
      { resourceUri: 'https://pod.example/t/old', delegatedContainer: 'trust-sources' },
      { meta: { webId: OWNER } }
    );
  });

  test.each([
    [{ labels: [{ labeler: null, label: 'porn', visibility: 'blur' }] }, /visibility/],
    [{ sensitiveMedia: 'blur' }, /sensitiveMedia/],
    [{ expandContentWarnings: 'yes' }, /expandContentWarnings/],
    [{ labelers: { add: ['@someone'] } }, /labelers.add/],
    [{ labelers: { add: [LABELER], remove: [LABELER] } }, /added and removed/],
    [{ labelers: { add: Array.from({ length: 21 }, (_, i) => `did:plc:x${i}`) } }, /at most 20/],
    [{ somethingElse: true }, /unknown field/]
  ])('refuses %j with 400', async (params, message) => {
    const service = createService();
    const ctx = createCtx({ scopes: ['write:moderation'], params });
    await expect(actions.updateAppLabelPreferences.call(service, ctx)).rejects.toMatchObject({
      code: 400,
      type: 'INVALID_LABEL_PREFERENCES',
      message: expect.stringMatching(message)
    });
    expect(ctx.call).not.toHaveBeenCalled();
  });

  test('the owner, on the Settings page, turns adult content on', async () => {
    const service = createService();
    const ctx = createCtx({ app: false, params: { data: { adultContentEnabled: true } } });
    const { data } = await actions.updateOwnerLabelPreferences.call(service, ctx);
    expect(data.adultContentEnabled).toBe(true);
    expect(data.adultContentChangeable).toBe(true);
    expect(data.globalLabels.find(row => row.label === 'porn').effective).toBe('hide');
    expect(data.globalLabels.find(row => row.label === 'sexual').effective).toBe('warn');
    expect(ctx.call).toHaveBeenCalledWith(
      'atproto.block-enforcement.setModerationPreferences',
      expect.objectContaining({ ownerUri: OWNER, adultContentEnabled: true })
    );
  });

  test('the owner route refuses an app', async () => {
    const service = createService();
    const ctx = createCtx({ scopes: ['read:moderation', 'write:moderation'], params: { adultContentEnabled: true } });
    await expect(actions.updateOwnerLabelPreferences.call(service, ctx)).rejects.toMatchObject({
      code: 403,
      type: 'OWNER_SESSION_REQUIRED'
    });
    await expect(actions.getOwnerLabelPreferences.call(service, createCtx())).rejects.toMatchObject({
      code: 403,
      type: 'OWNER_SESSION_REQUIRED'
    });
  });

  test('the generic app preferences endpoint cannot write the label preferences entry', async () => {
    const service = createService();
    const ctx = createCtx({
      scopes: ['write:moderation'],
      params: { data: { category: LABEL_PREFERENCES_CATEGORY, value: '{"adultContentEnabled":true}' } }
    });
    await expect(actions.createAppModerationPreference.call(service, ctx)).rejects.toMatchObject({
      code: 403,
      type: 'LABEL_PREFERENCES_ROUTE_ONLY'
    });
    expect(() =>
      service.assertDelegatedTarget({ category: LABEL_PREFERENCES_CATEGORY }, 'preferences', 'preferences')
    ).toThrow(expect.objectContaining({ type: 'LABEL_PREFERENCES_ROUTE_ONLY' }));
    expect(() =>
      service.assertDelegatedTarget({ category: 'sensitive-media-display' }, 'preferences', 'preferences')
    ).not.toThrow();
  });

  test('a Bluesky app turning adult content on is not followed, and the Pod value is put back', async () => {
    const service = createService();
    const ctx = createCtx({ app: false });
    const result = await service.syncAtprotoLabelPreferencesIntoSettings(ctx, OWNER, [
      { $type: 'app.bsky.actor.defs#adultContentPref', enabled: true },
      { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'graphic-media', visibility: 'hide' }
    ]);
    expect(result).toEqual({ changed: true, refusedAdultEnable: true });
    const stored = readLabelPreferences(service.stored.preferences[0].value);
    expect(stored).toEqual({
      adultContentEnabled: false,
      labels: [{ labeler: null, label: 'graphic-media', visibility: 'hide' }]
    });
    expect(ctx.call).toHaveBeenCalledWith(
      'atproto.block-enforcement.setModerationPreferences',
      expect.objectContaining({ ownerUri: OWNER, adultContentEnabled: false })
    );
  });

  test('nothing is written or pushed when both sides already agree', async () => {
    const service = createService();
    const ctx = createCtx({ app: false });
    const result = await service.syncAtprotoLabelPreferencesIntoSettings(ctx, OWNER, [
      { $type: 'app.bsky.actor.defs#labelersPref', labelers: [] }
    ]);
    expect(result).toEqual({ changed: false, refusedAdultEnable: false });
    expect(service.createSettingsResource).not.toHaveBeenCalled();
    expect(ctx.call).not.toHaveBeenCalled();
  });

  test('POD_LABEL_PREFERENCES_ATPROTO_SYNC=false keeps the settings on the Pod only', async () => {
    process.env.POD_LABEL_PREFERENCES_ATPROTO_SYNC = 'false';
    try {
      const service = createService();
      const ctx = createCtx({
        app: false,
        params: { labels: [{ labeler: null, label: 'nudity', visibility: 'warn' }] }
      });
      await actions.updateOwnerLabelPreferences.call(service, ctx);
      expect(service.createSettingsResource).toHaveBeenCalled();
      expect(ctx.call).not.toHaveBeenCalled();
    } finally {
      delete process.env.POD_LABEL_PREFERENCES_ATPROTO_SYNC;
    }
  });
});
