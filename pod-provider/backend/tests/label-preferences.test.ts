'use strict';

const {
  ADULT_CONTENT_WEB_ONLY,
  DEFAULT_LABEL_SETTINGS,
  LABEL_PREFERENCES_CATEGORY,
  MAX_ATPROTO_CONTENT_LABEL_PREFS,
  MAX_LABEL_PREFERENCES,
  applyLabelChanges,
  atprotoDiffersFrom,
  describeGlobalLabels,
  effectiveLabelVisibility,
  fromAtprotoPreferences,
  isAdultOnlyLabel,
  isLabelValue,
  labelerDefaultSetting,
  markPendingLabelChanges,
  mergeAtprotoLabelPreferences,
  planAtprotoLabelPush,
  readLabelPreferences,
  readLabelPreferencesSync,
  reconcileAtprotoLabelPreferences,
  serializeLabelPreferences,
  toAtprotoModerationPreferences
} = require('../lib/label-preferences.mts');
const {
  ADULT_CONTENT_UNDER_AGE,
  BIRTH_DATE_CATEGORY,
  BIRTH_DATE_CHANGED_RECENTLY,
  BIRTH_DATE_OWNER_ONLY,
  BIRTH_DATE_REQUIRED,
  ageOn,
  parseBirthDate,
  readBirthDate,
  serializeBirthDate
} = require('../lib/birth-date.mts');
const { validatePreference } = require('../lib/user-settings-validators.mts');
const { UserSettingsApiService: serviceDefinition } = require('../services/dashboard/user-settings-api.service.mts');

/** A JSON-LD settings resource, an ATProto preference or Moleculer call parameters, as the fakes pass them. */
type Doc = Record<string, any>;

/** The settings resources the fake service keeps, by container. */
interface StoredSettings {
  preferences: Doc[];
  trustSources: Doc[];
}

/** A row of describeGlobalLabels, as the routes answer it. */
interface GlobalLabelRow {
  label: string;
  effective: string;
}

/**
 * The action context createCtx makes; upstream is what the sidecar holds for the ATProto preferences. Its call takes
 * whatever Moleculer call parameters the service sends.
 */
interface FakeCtx {
  meta: { webId: string; impersonatedUser: string; tokenPayload: { scope: string } };
  params: Doc;
  upstream: Doc[] | null;
  call: jest.Mock<Promise<unknown>, any>;
}

const OWNER = 'https://pod.example/users/bob#me';
const APP = 'https://pod.example/apps/memory#me';
const LABELER = 'did:plc:labeler111';
const OTHER_LABELER = 'did:plc:labeler222';
const PREFS_URI = 'https://pod.example/users/bob/data/settings/prefs-1';
const BIRTH_URI = 'https://pod.example/users/bob/data/settings/birth-1';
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

  test("a labeler's label with no default of its own warns, as @atproto/api's interpretLabelValueDefinition reads it", () => {
    const adultOn = { adultContentEnabled: true, labels: [] };
    const missing = { identifier: 'rude' };
    expect(labelerDefaultSetting(missing)).toBe('warn');
    expect(effectiveLabelVisibility({ label: 'rude', labeler: LABELER, definition: missing }, EMPTY)).toBe('warn');
    // A defaultSetting that is not a visibility counts as none.
    for (const defaultSetting of ['show', 'blur', '', null, 1]) {
      const definition = { identifier: 'rude', defaultSetting };
      expect(effectiveLabelVisibility({ label: 'rude', labeler: LABELER, definition }, EMPTY)).toBe('warn');
    }
    // hide and ignore are kept as the labeler gives them.
    for (const defaultSetting of ['hide', 'ignore', 'warn']) {
      const definition = { identifier: 'rude', defaultSetting };
      expect(effectiveLabelVisibility({ label: 'rude', labeler: LABELER, definition }, EMPTY)).toBe(defaultSetting);
    }
    // Named like a global label, the labeler's own label still warns with no default (not the global ignore).
    const nudity = { identifier: 'nudity' };
    expect(effectiveLabelVisibility({ label: 'nudity', labeler: LABELER, definition: nudity }, adultOn)).toBe('warn');
    // Adult-only with adult content off still hides; on, it warns with no default.
    const adult = { identifier: 'nsfl', adultOnly: true };
    expect(effectiveLabelVisibility({ label: 'nsfl', labeler: LABELER, definition: adult }, EMPTY)).toBe('hide');
    expect(effectiveLabelVisibility({ label: 'nsfl', labeler: LABELER, definition: adult }, adultOn)).toBe('warn');
    // The owner's preference still comes first.
    const owned = { adultContentEnabled: false, labels: [{ labeler: LABELER, label: 'rude', visibility: 'ignore' }] };
    expect(effectiveLabelVisibility({ label: 'rude', labeler: LABELER, definition: missing }, owned)).toBe('ignore');
    // A label nothing defines is still ignored.
    expect(effectiveLabelVisibility({ label: 'rude', labeler: LABELER }, EMPTY)).toBe('ignore');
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

describe('label preferences: labels named like Object members and labelers own definitions', () => {
  const NAMES = ['constructor', '__proto__', 'toString', 'hasOwnProperty', 'valueOf'];

  test('a label named like an Object member is a label like any other, never an inherited value', () => {
    const adultOn = { adultContentEnabled: true, labels: [] };
    for (const name of NAMES) {
      expect(effectiveLabelVisibility({ label: name }, EMPTY)).toBe('ignore');
      expect(effectiveLabelVisibility({ label: name, labeler: LABELER }, adultOn)).toBe('ignore');
      expect(isAdultOnlyLabel(name)).toBe(false);
    }
    // Set by the owner, the preference is what counts.
    const state = { adultContentEnabled: false, labels: [{ labeler: null, label: 'constructor', visibility: 'warn' }] };
    expect(effectiveLabelVisibility({ label: 'constructor' }, state)).toBe('warn');
  });

  test('a global preference for constructor syncs as one well-formed contentLabelPref, with no legacy copy', () => {
    const set = applyLabelChanges(EMPTY, [{ labeler: null, label: 'constructor', visibility: 'hide' }]);
    expect(set.error).toBeNull();
    const out = toAtprotoModerationPreferences(set.state);
    expect(out.contentLabelPrefs).toEqual([
      { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'constructor', visibility: 'hide' }
    ]);
    for (const item of out.contentLabelPrefs) expect(typeof item.label).toBe('string');
    expect(() => JSON.stringify(out)).not.toThrow();
    // And back: constructor is not taken for an old name of a global label.
    const back = fromAtprotoPreferences(out.contentLabelPrefs);
    expect(back.labels).toEqual([{ labeler: null, label: 'constructor', visibility: 'hide' }]);
    // __proto__ and toString are no label values at all.
    for (const name of ['__proto__', 'toString']) {
      expect(isLabelValue(name)).toBe(false);
      expect(applyLabelChanges(EMPTY, [{ label: name, visibility: 'hide' }]).error).toMatch(/label must be/);
      expect(
        fromAtprotoPreferences([{ $type: 'app.bsky.actor.defs#contentLabelPref', label: name, visibility: 'hide' }])
          .labels
      ).toEqual([]);
    }
  });

  test('a labeler that defines gore, nsfw or suggestive without adultOnly is not held to the adult rule', () => {
    const state = {
      adultContentEnabled: false,
      labels: [
        { labeler: LABELER, label: 'gore', visibility: 'ignore' },
        { labeler: LABELER, label: 'nsfw', visibility: 'ignore' },
        { labeler: LABELER, label: 'suggestive', visibility: 'ignore' }
      ]
    };
    for (const label of ['gore', 'nsfw', 'suggestive']) {
      const definition = { identifier: label, defaultSetting: 'warn' };
      expect(isAdultOnlyLabel(label, definition)).toBe(false);
      // The labeler's own preference (ignore) holds while adult content is off.
      expect(effectiveLabelVisibility({ label, labeler: LABELER, definition }, state)).toBe('ignore');
      // With no preference, the definition's own default, not the global label's.
      expect(effectiveLabelVisibility({ label, labeler: OTHER_LABELER, definition }, EMPTY)).toBe('warn');
      // Declared adultOnly, it hides while adult content is off.
      const adult = { ...definition, adultOnly: true };
      expect(effectiveLabelVisibility({ label, labeler: LABELER, definition: adult }, state)).toBe('hide');
      // With no definition the old name still counts as the global adult label.
      expect(effectiveLabelVisibility({ label, labeler: OTHER_LABELER }, EMPTY)).toBe('hide');
    }
    // The same for a labeler's own label named like a current global label: not adult-only, and with no default of
    // its own it warns (Bluesky's default for a labeler's label), not the global label's hide.
    const porn = { identifier: 'porn' };
    expect(effectiveLabelVisibility({ label: 'porn', labeler: LABELER, definition: porn }, EMPTY)).toBe('warn');
    expect(effectiveLabelVisibility({ label: 'porn' }, EMPTY)).toBe('hide');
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
    [[{ labeler: null, label: '2fast', visibility: 'ignore' }], /label must be a label value/],
    [[{ labeler: null, label: 'under_score', visibility: 'ignore' }], /label must be a label value/],
    [[{ labeler: null, label: 'porn', visibility: 'show' }], /visibility must be ignore, warn or hide/],
    [['porn'], /must be an object/],
    ['porn', /labels must be an array/]
  ])('refuses %j', (changes, message) => {
    const result = applyLabelChanges(EMPTY, changes);
    expect(result.error).toMatch(message);
    expect(result.state).toBe(EMPTY);
  });

  test('label values are checked as the sidecar and Memory check them (digits, ! system labels)', () => {
    for (const value of ['test2', 'rude', 'graphic-media', '!hide', '!no-unauthenticated', 'a'.repeat(128)]) {
      expect(isLabelValue(value)).toBe(true);
    }
    for (const value of ['', '2fast', '-x', 'Test2', 'under_score', 'a b', 'a'.repeat(129)]) {
      expect(isLabelValue(value)).toBe(false);
    }
    const result = applyLabelChanges(EMPTY, [{ labeler: LABELER, label: 'test2', visibility: 'warn' }]);
    expect(result.error).toBeNull();
    expect(result.state.labels).toEqual([{ labeler: LABELER, label: 'test2', visibility: 'warn' }]);
    const value = serializeLabelPreferences(result.state, '2026-12-22T00:00:00.000Z');
    expect(validatePreference({ category: LABEL_PREFERENCES_CATEGORY, value })).toBeNull();
    expect(readLabelPreferences(value).labels).toEqual(result.state.labels);
    // A system label still keeps its fixed visibility, whatever is stored for it.
    const state = { adultContentEnabled: true, labels: [{ labeler: null, label: '!hide', visibility: 'ignore' }] };
    expect(effectiveLabelVisibility({ label: '!hide' }, state)).toBe('hide');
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

  test("old global label names are renamed only for global preferences, not a labeler's own labels", () => {
    const set = applyLabelChanges(EMPTY, [
      { labeler: null, label: 'nsfw', visibility: 'warn' },
      { labeler: LABELER, label: 'gore', visibility: 'hide' },
      { labeler: LABELER, label: 'suggestive', visibility: 'warn' }
    ]);
    expect(set.error).toBeNull();
    expect(set.state.labels).toEqual(
      expect.arrayContaining([
        { labeler: null, label: 'porn', visibility: 'warn' },
        { labeler: LABELER, label: 'gore', visibility: 'hide' },
        { labeler: LABELER, label: 'suggestive', visibility: 'warn' }
      ])
    );
    expect(set.state.labels).toHaveLength(3);

    // Read back from the stored value: still the labeler's own names.
    const stored = readLabelPreferences(serializeLabelPreferences(set.state, '2026-12-22T00:00:00.000Z'));
    expect(stored.labels).toEqual(expect.arrayContaining([{ labeler: LABELER, label: 'gore', visibility: 'hide' }]));

    // The labeler's custom label is the one configured, with or without the labeler's definition.
    const customGore = { identifier: 'gore', defaultSetting: 'ignore', adultOnly: false };
    const adultOn = { ...set.state, adultContentEnabled: true };
    expect(effectiveLabelVisibility({ label: 'gore', labeler: LABELER, definition: customGore }, adultOn)).toBe('hide');
    expect(effectiveLabelVisibility({ label: 'gore', labeler: LABELER }, adultOn)).toBe('hide');
    // A custom label named like an old adult label is not hidden as adult content when the labeler defines it.
    expect(
      effectiveLabelVisibility(
        { label: 'suggestive', labeler: LABELER, definition: { identifier: 'suggestive', adultOnly: false } },
        set.state
      )
    ).toBe('warn');

    // Settings -> ATProto writes the labeler's label under its own name, with no legacy copy.
    const out = toAtprotoModerationPreferences(set.state);
    expect(out.contentLabelPrefs).toEqual(
      expect.arrayContaining([
        { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'gore', visibility: 'hide', labelerDid: LABELER }
      ])
    );
    expect(
      out.contentLabelPrefs.filter((item: Doc) => item.labelerDid === LABELER && item.label === 'graphic-media')
    ).toEqual([]);
  });

  test('an ATProto labeler-specific preference named like an old global label is kept under that name', () => {
    const upstream = [
      { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'nsfw', visibility: 'hide', labelerDid: LABELER },
      { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'porn', visibility: 'warn', labelerDid: LABELER },
      { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'gore', visibility: 'warn' }
    ];
    const read = fromAtprotoPreferences(upstream);
    expect(read.labels).toEqual(
      expect.arrayContaining([
        { labeler: LABELER, label: 'nsfw', visibility: 'hide' },
        { labeler: LABELER, label: 'porn', visibility: 'warn' },
        { labeler: null, label: 'graphic-media', visibility: 'warn' }
      ])
    );
    expect(read.labels).toHaveLength(3);

    // Reconciliation does not replace the labeler's porn preference with its nsfw one.
    const state = { labels: [{ labeler: LABELER, label: 'porn', visibility: 'warn' }], adultContentEnabled: false };
    const merged = mergeAtprotoLabelPreferences(state, upstream);
    expect(merged.state.labels).toEqual(
      expect.arrayContaining([
        { labeler: LABELER, label: 'porn', visibility: 'warn' },
        { labeler: LABELER, label: 'nsfw', visibility: 'hide' }
      ])
    );
    const reconciled = reconcileAtprotoLabelPreferences(state, upstream, {
      pending: true,
      baseline: null,
      pendingLabels: [{ labeler: LABELER, label: 'porn' }],
      pendingAdult: false,
      localUpdatedAt: null,
      pushedAt: null
    });
    expect(reconciled.state.labels).toEqual(
      expect.arrayContaining([{ labeler: LABELER, label: 'porn', visibility: 'warn' }])
    );
    expect(atprotoDiffersFrom(merged.state, upstream)).toBe(false);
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

  test('against a baseline, only values changed on the ATProto side since the last sync count as edits there', () => {
    const baseline = { labels: [{ labeler: null, label: 'sexual', visibility: 'ignore' }], adultContentEnabled: false };
    const local = {
      adultContentEnabled: true,
      labels: [{ labeler: null, label: 'sexual', visibility: 'hide' }]
    };
    const upstream = [
      { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'sexual', visibility: 'ignore' },
      { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'graphic-media', visibility: 'hide' },
      { $type: 'app.bsky.actor.defs#adultContentPref', enabled: false }
    ];
    const merged = mergeAtprotoLabelPreferences(local, upstream, baseline);
    // sexual and adult are as they were at the last sync: the Pod's values stand. graphic-media is new there.
    expect(merged.state.adultContentEnabled).toBe(true);
    expect(merged.state.labels).toEqual(
      expect.arrayContaining([
        { labeler: null, label: 'sexual', visibility: 'hide' },
        { labeler: null, label: 'graphic-media', visibility: 'hide' }
      ])
    );
    expect(merged.state.labels).toHaveLength(2);
    // Without a baseline the ATProto value wins, as before.
    expect(mergeAtprotoLabelPreferences(local, upstream).state).toMatchObject({ adultContentEnabled: false });
    // A change pending with no baseline: what it touched (sexual, adult) keeps the Pod's value; graphic-media,
    // which it did not touch, is taken from the ATProto side.
    const sync = {
      pending: true,
      pendingLabels: [{ labeler: null, label: 'sexual' }],
      pendingAdult: true,
      localUpdatedAt: '2026-12-22T00:00:00.000Z',
      pushedAt: null,
      baseline: null
    };
    const reconciled = reconcileAtprotoLabelPreferences(local, upstream, sync);
    expect(reconciled.state.adultContentEnabled).toBe(true);
    expect(reconciled.state.labels).toEqual([
      { labeler: null, label: 'sexual', visibility: 'hide' },
      { labeler: null, label: 'graphic-media', visibility: 'hide' }
    ]);
    expect(reconciled.changed).toBe(true);
  });

  test('with no baseline, a pending change keeps only the preferences it touched; the rest come from ATProto', () => {
    const local = { labels: [{ labeler: null, label: 'nudity', visibility: 'warn' }], adultContentEnabled: false };
    const sync = markPendingLabelChanges(
      { pending: false, pendingLabels: [], pendingAdult: false, localUpdatedAt: null, pushedAt: null, baseline: null },
      { labels: [{ labeler: null, label: 'nudity' }], adult: false },
      '2026-12-22T00:00:00.000Z'
    );
    expect(sync).toMatchObject({
      pending: true,
      pendingLabels: [{ labeler: null, label: 'nudity' }],
      pendingAdult: false
    });
    const upstream = [
      { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'nudity', visibility: 'ignore' },
      { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'spam', labelerDid: LABELER, visibility: 'hide' },
      { $type: 'app.bsky.actor.defs#adultContentPref', enabled: false }
    ];
    const reconciled = reconcileAtprotoLabelPreferences(local, upstream, sync);
    expect(reconciled.state.labels).toEqual([
      { labeler: null, label: 'nudity', visibility: 'warn' },
      { labeler: LABELER, label: 'spam', visibility: 'hide' }
    ]);
    // The push that follows carries both, so the ATProto side loses nothing.
    expect(toAtprotoModerationPreferences(reconciled.state).contentLabelPrefs).toEqual([
      { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'nudity', visibility: 'warn' },
      { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'spam', visibility: 'hide', labelerDid: LABELER }
    ]);
    // A removal made on the Pod while pending is kept too: the ATProto copy of it is not read back.
    const removed = markPendingLabelChanges(sync, { labels: [{ labeler: LABELER, label: 'spam' }], adult: false }, 'x');
    expect(removed.pendingLabels).toHaveLength(2);
    expect(reconcileAtprotoLabelPreferences(local, upstream, removed).state.labels).toEqual(local.labels);
    // Adult content turned off in an ATProto app is still followed while only labels are pending.
    const off = reconcileAtprotoLabelPreferences(
      { ...local, adultContentEnabled: true },
      [{ $type: 'app.bsky.actor.defs#adultContentPref', enabled: false }],
      sync
    );
    expect(off.state.adultContentEnabled).toBe(false);
    // ...but not when the pending change was to adult content itself.
    const heldAdult = markPendingLabelChanges(sync, { labels: [], adult: true }, 'x');
    expect(
      reconcileAtprotoLabelPreferences(
        { ...local, adultContentEnabled: true },
        [{ $type: 'app.bsky.actor.defs#adultContentPref', enabled: false }],
        heldAdult
      ).state.adultContentEnabled
    ).toBe(true);
    // With the ATProto sync off nothing is pending.
    expect(markPendingLabelChanges(sync, { labels: [], adult: true }, 'x', false)).toMatchObject({
      pending: false,
      pendingLabels: [],
      pendingAdult: false
    });
  });

  test('an entry kept as pending before per-preference tracking keeps the Pod values but takes new ones', () => {
    const local = { labels: [{ labeler: null, label: 'nudity', visibility: 'warn' }], adultContentEnabled: true };
    const value = JSON.stringify({
      version: 1,
      labels: local.labels,
      adultContentEnabled: true,
      atprotoSync: { pending: true, localUpdatedAt: null, pushedAt: null, baseline: null }
    });
    const sync = readLabelPreferencesSync(value);
    expect(sync).toMatchObject({ pending: true, pendingLabels: null, pendingAdult: true });
    const reconciled = reconcileAtprotoLabelPreferences(
      local,
      [
        { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'nudity', visibility: 'ignore' },
        { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'spam', labelerDid: LABELER, visibility: 'hide' },
        { $type: 'app.bsky.actor.defs#adultContentPref', enabled: false }
      ],
      sync
    );
    expect(reconciled.state).toEqual({
      adultContentEnabled: true,
      labels: [
        { labeler: null, label: 'nudity', visibility: 'warn' },
        { labeler: LABELER, label: 'spam', visibility: 'hide' }
      ]
    });
  });

  test('the sync state is kept in the stored value', () => {
    const sync = {
      pending: true,
      pendingLabels: [{ labeler: LABELER, label: 'rude' }],
      pendingAdult: false,
      localUpdatedAt: '2026-12-22T01:00:00.000Z',
      pushedAt: '2026-12-21T01:00:00.000Z',
      baseline: { labels: [{ labeler: LABELER, label: 'rude', visibility: 'warn' }], adultContentEnabled: null }
    };
    const value = serializeLabelPreferences(EMPTY, '2026-12-22T01:00:00.000Z', sync);
    expect(readLabelPreferencesSync(value)).toEqual(sync);
    expect(readLabelPreferences(value)).toEqual(EMPTY);
    expect(validatePreference({ category: LABEL_PREFERENCES_CATEGORY, value })).toBeNull();
    expect(readLabelPreferencesSync(serializeLabelPreferences(EMPTY, '2026-12-22T01:00:00.000Z'))).toEqual({
      pending: false,
      pendingLabels: [],
      pendingAdult: false,
      localUpdatedAt: null,
      pushedAt: null,
      baseline: null
    });
  });

  test('atprotoDiffersFrom compares labels and the adult setting', () => {
    const state = { labels: [{ labeler: null, label: 'porn', visibility: 'warn' }], adultContentEnabled: false };
    const same = toAtprotoModerationPreferences(state);
    expect(atprotoDiffersFrom(state, [...same.contentLabelPrefs, same.adultContentPref])).toBe(false);
    expect(atprotoDiffersFrom(EMPTY, [])).toBe(false);
    expect(atprotoDiffersFrom(state, [])).toBe(true);
  });

  // n distinct preferences of one labeler, as an ATProto app writes them.
  const labelerPrefs = (n: number) =>
    Array.from({ length: n }, (_, i) => ({
      $type: 'app.bsky.actor.defs#contentLabelPref',
      labelerDid: LABELER,
      label: `label-${i}`,
      visibility: 'hide'
    }));

  test('a push carries the ATProto preferences past the Pod limit instead of deleting them', () => {
    const upstream = labelerPrefs(MAX_LABEL_PREFERENCES + 1);
    const merged = reconcileAtprotoLabelPreferences(EMPTY, upstream, {
      pending: false,
      pendingLabels: [],
      pendingAdult: false,
      localUpdatedAt: null,
      pushedAt: null,
      baseline: null
    });
    expect(merged.state.labels).toHaveLength(MAX_LABEL_PREFERENCES);
    // Only the adult setting changes on the Pod: the push still holds all 151 preferences.
    const state = { ...merged.state, adultContentEnabled: true };
    const plan = planAtprotoLabelPush(state, upstream);
    expect(plan.error).toBeNull();
    expect(plan.carried).toBe(1);
    expect(plan.adultContentEnabled).toBe(true);
    expect(plan.contentLabelPrefs).toHaveLength(MAX_LABEL_PREFERENCES + 1);
    expect(plan.contentLabelPrefs).toEqual(expect.arrayContaining(upstream));
    // The one the Pod could not keep is no difference to push for.
    expect(atprotoDiffersFrom(merged.state, upstream)).toBe(false);
  });

  test('a push leaves out only what the Pod removed, and keeps old global names as written', () => {
    const state = { labels: [{ labeler: null, label: 'porn', visibility: 'hide' }], adultContentEnabled: false };
    const kept = { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'gore', visibility: 'warn' };
    const removedPref = { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'nudity', visibility: 'warn' };
    const upstream = [
      { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'porn', visibility: 'warn' },
      { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'nsfw', visibility: 'warn' },
      kept,
      removedPref
    ];
    const removed = [{ labeler: null, label: 'nudity' }];
    const plan = planAtprotoLabelPush(state, upstream, removed);
    expect(plan.error).toBeNull();
    expect(plan.contentLabelPrefs).toEqual([
      { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'porn', visibility: 'hide' },
      { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'nsfw', visibility: 'hide' },
      kept
    ]);
    expect(atprotoDiffersFrom({ ...state, labels: [...state.labels] }, upstream, removed)).toBe(true);
  });

  test('a push is refused when the ATProto side holds a preference the Pod cannot read', () => {
    const unreadable = { $type: 'app.bsky.actor.defs#contentLabelPref', label: 'Not-A-Label', visibility: 'hide' };
    const plan = planAtprotoLabelPush({ ...EMPTY, adultContentEnabled: true }, [unreadable]);
    expect(plan.error).toMatch(/cannot read/u);
  });

  test('a push is refused when what it must carry passes the sidecar limit', () => {
    const upstream = labelerPrefs(MAX_ATPROTO_CONTENT_LABEL_PREFS + 1);
    const state = { labels: fromAtprotoPreferences(upstream).labels, adultContentEnabled: true };
    const plan = planAtprotoLabelPush(state, upstream);
    expect(plan.contentLabelPrefs).toHaveLength(MAX_ATPROTO_CONTENT_LABEL_PREFS + 1);
    expect(plan.error).toMatch(/more than the 160/u);
    expect(planAtprotoLabelPush(state, upstream.slice(0, MAX_ATPROTO_CONTENT_LABEL_PREFS)).error).toBeNull();
  });
});

describe('label preferences: the routes', () => {
  function createService(overrides: Doc = {}) {
    const stored: StoredSettings = { preferences: [], trustSources: [] };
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
        const id = data.category === BIRTH_DATE_CATEGORY ? BIRTH_URI : PREFS_URI;
        stored.preferences.push({ id, updatedAt: new Date().toISOString(), ...data });
        return id;
      }),
      getAtprotoBindingForWebId: jest.fn().mockResolvedValue({ atprotoDid: 'did:plc:bob' }),
      isExternalAtprotoBinding: jest.fn(() => false),
      ...overrides
    };
    service.stored = stored;
    return service;
  }

  /** The fake user-settings-api service createService makes (its methods are the real ones). */
  type FakeService = ReturnType<typeof createService>;

  function createCtx({
    app = true,
    params = {},
    scopes = []
  }: { app?: boolean; params?: Doc; scopes?: string[] } = {}) {
    const ctx: FakeCtx = {
      meta: {
        webId: app ? APP : OWNER,
        impersonatedUser: OWNER,
        tokenPayload: { scope: scopes.join(' ') }
      },
      params,
      // The account's ATProto preferences as the sidecar holds them (none set yet); null makes the read fail.
      upstream: [],
      call: jest.fn(async (action: string) =>
        action === 'atproto.block-enforcement.getPreferences' ? upstreamOf(ctx) : { ok: true }
      )
    };
    return ctx;
  }
  // What the sidecar answers for the ATProto preferences: ctx.upstream, set by mirror() or a push.
  const upstreamOf = (ctx: FakeCtx) =>
    Array.isArray(ctx.upstream) ? { labelers: [], preferences: ctx.upstream } : null;
  // A mirror run with the ATProto side holding `preferences`; the label sync reads them inside the owner's lock.
  const mirror = (service: FakeService, ctx: FakeCtx, preferences: Doc[] | null) => {
    ctx.upstream = preferences;
    return service.syncAtprotoLabelPreferencesIntoSettings(ctx, OWNER);
  };

  const { actions } = serviceDefinition;

  const DAY = 24 * 60 * 60 * 1000;
  /** The birth date of someone who turns `years` today (plus `days`: still that many days to go). */
  const bornYearsAgo = (years: number, days = 0) => {
    const date = new Date(Date.now() + days * DAY);
    date.setUTCFullYear(date.getUTCFullYear() - years);
    return date.toISOString().slice(0, 10);
  };
  /** The owner gave this birth date `daysAgo` days ago. */
  const giveBirthDate = (service: FakeService, birthDate = '1990-05-17', daysAgo = 30) =>
    service.stored.preferences.push({
      id: BIRTH_URI,
      category: BIRTH_DATE_CATEGORY,
      value: serializeBirthDate(birthDate, Date.now() - daysAgo * DAY)
    });
  const storedBirth = (service: FakeService) =>
    readBirthDate(service.stored.preferences.find((item: Doc) => item.category === BIRTH_DATE_CATEGORY)?.value);
  const storedAdult = (service: FakeService) =>
    readLabelPreferences(
      service.stored.preferences.find((item: Doc) => item.category === LABEL_PREFERENCES_CATEGORY)?.value
    ).adultContentEnabled;
  const ask = (service: FakeService, data: Doc) =>
    actions.updateOwnerLabelPreferences.call(service, createCtx({ app: false, params: { data } }));

  test('adult content needs a birth date, and nothing changes without one', async () => {
    const service = createService();
    await expect(ask(service, { adultContentEnabled: true })).rejects.toMatchObject({
      code: 403,
      type: BIRTH_DATE_REQUIRED
    });
    expect(service.stored.preferences).toEqual([]);
  });

  test('the birth date and adult content can be given together by someone who is 18 today', async () => {
    const service = createService();
    const birthDate = bornYearsAgo(18);
    const { data } = await ask(service, { adultContentEnabled: true, birthDate });
    expect(data).toMatchObject({ adultContentEnabled: true, adultAge: 'over', birthDate });
    expect(Date.parse(data.birthDateChangeableAt)).toBeGreaterThan(Date.now() + 47 * 60 * 60 * 1000);
    expect(storedBirth(service).birthDate).toBe(birthDate);
  });

  test('someone who turns 18 tomorrow has the date kept, adult content off, and is refused it after', async () => {
    const service = createService();
    const { data } = await ask(service, { adultContentEnabled: true, birthDate: bornYearsAgo(18, 1) });
    expect(data).toMatchObject({ adultContentEnabled: false, adultAge: 'under' });
    expect(storedAdult(service)).toBe(false);
    await expect(ask(service, { adultContentEnabled: true })).rejects.toMatchObject({ type: ADULT_CONTENT_UNDER_AGE });
  });

  test('a birth date is not changed twice within 48 hours, and sending the same one again is no change', async () => {
    const service = createService();
    giveBirthDate(service, bornYearsAgo(15), 1);
    await expect(ask(service, { adultContentEnabled: true, birthDate: '1990-05-17' })).rejects.toMatchObject({
      code: 409,
      type: BIRTH_DATE_CHANGED_RECENTLY
    });
    expect(storedBirth(service).birthDate).toBe(bornYearsAgo(15));
    await expect(ask(service, { birthDate: bornYearsAgo(15) })).resolves.toMatchObject({ data: { adultAge: 'under' } });
  });

  test('correcting the date to under 18 turns adult content off in the stored setting and on the ATProto side', async () => {
    const service = createService();
    giveBirthDate(service);
    await ask(service, { adultContentEnabled: true });
    expect(storedAdult(service)).toBe(true);
    const fix = createCtx({ app: false, params: { data: { birthDate: bornYearsAgo(16) } } });
    // What ldp.resource.put does, for the fake.
    fix.call.mockImplementation(async (action: string, params: Doc) => {
      if (action === 'atproto.block-enforcement.getPreferences') {
        return { preferences: [{ $type: 'app.bsky.actor.defs#adultContentPref', enabled: true }] };
      }
      if (action === 'ldp.resource.put') {
        const entry = service.stored.preferences.find((item: Doc) => item.id === params.resourceUri);
        Object.assign(entry as Doc, { value: params.resource.value });
      }
      return { ok: true };
    });
    const { data } = await actions.updateOwnerLabelPreferences.call(service, fix);
    expect(data).toMatchObject({ adultAge: 'under', adultContentEnabled: false });
    expect(storedAdult(service)).toBe(false);
    expect(fix.call).toHaveBeenCalledWith(
      'atproto.block-enforcement.setModerationPreferences',
      expect.objectContaining({ adultContentEnabled: false })
    );
  });

  test('adult content turned on before the birth date was asked reads as off until it is given', async () => {
    const service = createService();
    service.stored.preferences.push({
      id: PREFS_URI,
      category: LABEL_PREFERENCES_CATEGORY,
      value: JSON.stringify({ labels: [], adultContentEnabled: true })
    });
    const read = () => actions.getAppLabelPreferences.call(service, createCtx({ scopes: ['read:moderation'] }));
    const { data } = await read();
    expect(data).toMatchObject({ adultContentEnabled: false, adultAge: 'unknown' });
    expect(data.globalLabels.find((row: GlobalLabelRow) => row.label === 'sexual').effective).toBe('hide');
    giveBirthDate(service);
    expect((await read()).data).toMatchObject({ adultContentEnabled: true, adultAge: 'over' });
  });

  test('the date given at sign-up is kept once, never over another, and no route reaches it', async () => {
    const service = createService();
    const keep = (birthDate: string) =>
      actions.keepSignupBirthDate.call(service, createCtx({ app: false, params: { webId: OWNER, birthDate } }));
    await expect(keep('1990-05-17')).resolves.toEqual({ kept: true });
    expect(storedBirth(service).birthDate).toBe('1990-05-17');
    await expect(keep('1980-01-01')).resolves.toEqual({ kept: false });
    expect(storedBirth(service).birthDate).toBe('1990-05-17');
    const source = require('fs').readFileSync(
      require('path').join(__dirname, '../services/dashboard/user-settings-api.service.mts'),
      'utf8'
    );
    expect(source).not.toMatch(/'[A-Z]+ [^']*':\s*'user-settings-api\.keepSignupBirthDate'/);
  });

  test('an app never reads or writes the birth date', async () => {
    const service = createService();
    giveBirthDate(service);
    const scopes = ['read:moderation', 'write:moderation'];
    const { data } = await actions.getAppLabelPreferences.call(service, createCtx({ scopes }));
    expect(data.adultAge).toBe('over');
    expect(JSON.stringify(data)).not.toContain('1990');
    const listed = await actions.listAppModerationPreferences.call(service, createCtx({ scopes }));
    expect(listed.data).toEqual([]);
    await expect(
      actions.updateAppLabelPreferences.call(service, createCtx({ scopes, params: { birthDate: '1980-01-01' } }))
    ).rejects.toMatchObject({ code: 403, type: BIRTH_DATE_OWNER_ONLY });
    const create = createCtx({ scopes, params: { data: { category: BIRTH_DATE_CATEGORY, value: '{}' } } });
    await expect(actions.createAppModerationPreference.call(service, create)).rejects.toMatchObject({
      type: BIRTH_DATE_OWNER_ONLY
    });
    expect(() =>
      service.assertDelegatedTarget({ category: BIRTH_DATE_CATEGORY }, 'preferences', 'preferences')
    ).toThrow(expect.objectContaining({ type: BIRTH_DATE_OWNER_ONLY }));
  });

  test('a date is not written when an entry could not be read', async () => {
    const service = createService({
      listByContainer: jest.fn(async (_ctx: unknown, _webId: string, _container: string, options?: Doc) => {
        if (options?.unread) options.unread.count += 1;
        return [];
      })
    });
    await expect(ask(service, { birthDate: '1990-05-17' })).rejects.toMatchObject({ code: 503 });
    expect(service.createSettingsResource).not.toHaveBeenCalled();
  });

  test('only real dates of people alive are taken, and birthdays count from the day itself', () => {
    const now = Date.parse('2027-01-01T12:00:00Z');
    for (const bad of ['2001-02-30', '2027-01-02', '1900-01-01', '01/02/1990', '1990-1-2', '', null, 19900102]) {
      expect(parseBirthDate(bad, now)).toBeNull();
    }
    expect(parseBirthDate('2004-02-29', now)).toBe('2004-02-29');
    expect(ageOn('2009-01-01', now)).toBe(18);
    expect(ageOn('2009-01-02', now)).toBe(17);
    expect(ageOn('2008-02-29', Date.parse('2026-02-28T23:00:00Z'))).toBe(17);
    expect(ageOn('2008-02-29', Date.parse('2026-03-01T00:00:00Z'))).toBe(18);
  });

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
    expect(data.globalLabels.find((row: GlobalLabelRow) => row.label === 'porn').effective).toBe('hide');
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
      (call: [ctx: unknown, webId: string, container: string, data: Doc]) =>
        call[3].category === LABEL_PREFERENCES_CATEGORY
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
    giveBirthDate(service);
    const ctx = createCtx({ app: false, params: { data: { adultContentEnabled: true } } });
    const { data } = await actions.updateOwnerLabelPreferences.call(service, ctx);
    expect(data.adultContentEnabled).toBe(true);
    expect(data.adultContentChangeable).toBe(true);
    expect(data.globalLabels.find((row: GlobalLabelRow) => row.label === 'porn').effective).toBe('hide');
    expect(data.globalLabels.find((row: GlobalLabelRow) => row.label === 'sexual').effective).toBe('warn');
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
    const result = await mirror(service, ctx, [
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
    const result = await mirror(service, ctx, [{ $type: 'app.bsky.actor.defs#labelersPref', labelers: [] }]);
    expect(result).toEqual({ changed: false, refusedAdultEnable: false });
    expect(service.createSettingsResource).not.toHaveBeenCalled();
    expect(ctx.call.mock.calls.map(([action]) => action)).toEqual(['atproto.block-enforcement.getPreferences']);
  });

  // A ctx whose ldp.resource.put writes the stored entry, and whose sidecar push can be made to fail or wait; a push
  // that goes through replaces ctx.upstream's label preferences, as the sidecar does.
  function createSyncCtx(
    service: FakeService,
    {
      pushFails = () => false,
      beforePush = async () => {}
    }: { pushFails?: () => boolean; beforePush?: () => Promise<unknown> | undefined } = {}
  ) {
    const ctx = createCtx({ app: false });
    ctx.call = jest.fn(async (action: string, params: Doc) => {
      if (action === 'ldp.resource.put') {
        const index = service.stored.preferences.findIndex((item: Doc) => item.id === params.resourceUri);
        service.stored.preferences[index] = { ...params.resource };
        return { ok: true };
      }
      if (action === 'atproto.block-enforcement.getPreferences') return upstreamOf(ctx);
      if (action === 'atproto.block-enforcement.setModerationPreferences') {
        await beforePush();
        if (pushFails()) throw new Error('sidecar unavailable');
        const others = (ctx.upstream || []).filter(
          item =>
            item.$type !== 'app.bsky.actor.defs#contentLabelPref' &&
            item.$type !== 'app.bsky.actor.defs#adultContentPref'
        );
        ctx.upstream = [...others, ...params.contentLabelPrefs, adultPref(params.adultContentEnabled)];
      }
      return { ok: true };
    });
    return ctx;
  }
  const pushes = (ctx: FakeCtx) =>
    ctx.call.mock.calls.filter(([action]) => action === 'atproto.block-enforcement.setModerationPreferences');
  const storedValue = (service: FakeService) =>
    service.stored.preferences.find((item: Doc) => item.category === LABEL_PREFERENCES_CATEGORY);
  const contentLabel = (label: string, visibility: string) => ({
    $type: 'app.bsky.actor.defs#contentLabelPref',
    label,
    visibility
  });
  const adultPref = (enabled: boolean) => ({ $type: 'app.bsky.actor.defs#adultContentPref', enabled });

  // The account as last synced: sexual ignore, adult off, on both sides.
  function syncedService() {
    const service = createService();
    const state = { labels: [{ labeler: null, label: 'sexual', visibility: 'ignore' }], adultContentEnabled: false };
    service.stored.preferences.push({
      id: PREFS_URI,
      category: LABEL_PREFERENCES_CATEGORY,
      createdAt: '2026-12-20T00:00:00.000Z',
      value: serializeLabelPreferences(state, '2026-12-20T00:00:00.000Z', {
        pending: false,
        localUpdatedAt: '2026-12-20T00:00:00.000Z',
        pushedAt: '2026-12-20T00:00:00.000Z',
        baseline: { labels: state.labels, adultContentEnabled: false }
      })
    });
    return service;
  }
  const UNCHANGED_UPSTREAM = [contentLabel('sexual', 'ignore'), contentLabel('suggestive', 'ignore'), adultPref(false)];

  test('a Settings change that reached the ATProto side is recorded as synced', async () => {
    const service = syncedService();
    const ctx = createSyncCtx(service);
    ctx.upstream = UNCHANGED_UPSTREAM;
    ctx.params = { data: { labels: [{ labeler: null, label: 'sexual', visibility: 'hide' }] } };
    await actions.updateOwnerLabelPreferences.call(service, ctx);
    const value = storedValue(service).value;
    expect(readLabelPreferences(value).labels).toEqual([{ labeler: null, label: 'sexual', visibility: 'hide' }]);
    expect(readLabelPreferencesSync(value)).toMatchObject({
      pending: false,
      baseline: { labels: [{ labeler: null, label: 'sexual', visibility: 'hide' }], adultContentEnabled: false }
    });
  });

  test('a Settings change whose push failed is pushed again by the next mirror, not reverted', async () => {
    const service = syncedService();
    let failing = true;
    const ctx = createSyncCtx(service, { pushFails: () => failing });
    ctx.upstream = UNCHANGED_UPSTREAM;
    ctx.params = { data: { labels: [{ labeler: null, label: 'sexual', visibility: 'hide' }] } };
    await actions.updateOwnerLabelPreferences.call(service, ctx);
    expect(pushes(ctx)).toHaveLength(1);
    expect(readLabelPreferencesSync(storedValue(service).value).pending).toBe(true);

    // The mirror reads the unchanged ATProto side while the sidecar is still down: nothing is reverted.
    await mirror(service, ctx, UNCHANGED_UPSTREAM);
    expect(pushes(ctx)).toHaveLength(2);
    let value = storedValue(service).value;
    expect(readLabelPreferences(value).labels).toEqual([{ labeler: null, label: 'sexual', visibility: 'hide' }]);
    expect(readLabelPreferencesSync(value).pending).toBe(true);

    // The sidecar is back: the next mirror pushes the Pod's value, and it is synced.
    failing = false;
    await mirror(service, ctx, UNCHANGED_UPSTREAM);
    expect(pushes(ctx)).toHaveLength(3);
    expect(pushes(ctx)[2][1].contentLabelPrefs).toEqual([
      contentLabel('sexual', 'hide'),
      contentLabel('suggestive', 'hide')
    ]);
    value = storedValue(service).value;
    expect(readLabelPreferences(value).labels).toEqual([{ labeler: null, label: 'sexual', visibility: 'hide' }]);
    expect(readLabelPreferencesSync(value)).toMatchObject({ pending: false, baseline: { adultContentEnabled: false } });
  });

  test('adult content turned on in Settings stays on when its push failed', async () => {
    const service = syncedService();
    giveBirthDate(service);
    let failing = true;
    const ctx = createSyncCtx(service, { pushFails: () => failing });
    ctx.upstream = UNCHANGED_UPSTREAM;
    ctx.params = { data: { adultContentEnabled: true } };
    await actions.updateOwnerLabelPreferences.call(service, ctx);
    await mirror(service, ctx, UNCHANGED_UPSTREAM);
    expect(readLabelPreferences(storedValue(service).value).adultContentEnabled).toBe(true);
    failing = false;
    await mirror(service, ctx, UNCHANGED_UPSTREAM);
    expect(pushes(ctx).pop()[1].adultContentEnabled).toBe(true);
    expect(readLabelPreferences(storedValue(service).value).adultContentEnabled).toBe(true);
    expect(readLabelPreferencesSync(storedValue(service).value).pending).toBe(false);
  });

  test('while a Settings change is pending, a newer edit made in an ATProto app is still taken', async () => {
    const service = syncedService();
    const ctx = createSyncCtx(service, { pushFails: () => true });
    ctx.upstream = UNCHANGED_UPSTREAM;
    ctx.params = { data: { labels: [{ labeler: null, label: 'sexual', visibility: 'hide' }] } };
    await actions.updateOwnerLabelPreferences.call(service, ctx);
    // Set in a Bluesky app since the last sync: graphic-media hide. sexual and adult are as they were then.
    const result = await mirror(service, ctx, [...UNCHANGED_UPSTREAM, contentLabel('graphic-media', 'hide')]);
    expect(result.changed).toBe(true);
    const value = storedValue(service).value;
    expect(readLabelPreferences(value).labels).toEqual(
      expect.arrayContaining([
        { labeler: null, label: 'sexual', visibility: 'hide' },
        { labeler: null, label: 'graphic-media', visibility: 'hide' }
      ])
    );
    expect(readLabelPreferencesSync(value)).toMatchObject({ pending: true });
  });

  test('a first Settings change made while the ATProto side could not be read is kept and pushed later', async () => {
    const service = createService();
    let failing = true;
    const ctx = createSyncCtx(service, { pushFails: () => failing });
    ctx.upstream = null;
    ctx.params = { data: { labels: [{ labeler: null, label: 'nudity', visibility: 'warn' }] } };
    await actions.updateOwnerLabelPreferences.call(service, ctx);
    expect(readLabelPreferencesSync(storedValue(service).value)).toMatchObject({ pending: true, baseline: null });
    failing = false;
    await mirror(service, ctx, [contentLabel('nudity', 'ignore')]);
    expect(readLabelPreferences(storedValue(service).value).labels).toEqual([
      { labeler: null, label: 'nudity', visibility: 'warn' }
    ]);
    expect(pushes(ctx).pop()[1].contentLabelPrefs).toEqual([contentLabel('nudity', 'warn')]);
    expect(readLabelPreferencesSync(storedValue(service).value).pending).toBe(false);
  });

  test('a first Settings change made while the ATProto side could not be read does not drop preferences it did not touch', async () => {
    const service = createService();
    let failing = true;
    const ctx = createSyncCtx(service, { pushFails: () => failing });
    ctx.upstream = null;
    ctx.params = { data: { labels: [{ labeler: null, label: 'nudity', visibility: 'warn' }] } };
    await actions.updateOwnerLabelPreferences.call(service, ctx);
    expect(readLabelPreferencesSync(storedValue(service).value)).toMatchObject({
      pending: true,
      pendingLabels: [{ labeler: null, label: 'nudity' }],
      pendingAdult: false,
      baseline: null
    });
    // Set in a Bluesky app, never seen by the Pod: spam from a labeler hides. nudity is still the old value there.
    const spam = { ...contentLabel('spam', 'hide'), labelerDid: LABELER };
    await mirror(service, ctx, [contentLabel('nudity', 'ignore'), spam, adultPref(false)]);
    expect(readLabelPreferences(storedValue(service).value).labels).toEqual([
      { labeler: null, label: 'nudity', visibility: 'warn' },
      { labeler: LABELER, label: 'spam', visibility: 'hide' }
    ]);
    // The sidecar is back: the push carries both, so the ATProto side loses nothing.
    failing = false;
    await mirror(service, ctx, [contentLabel('nudity', 'ignore'), spam, adultPref(false)]);
    expect(pushes(ctx).pop()[1].contentLabelPrefs).toEqual([contentLabel('nudity', 'warn'), spam]);
    expect(readLabelPreferencesSync(storedValue(service).value)).toMatchObject({
      pending: false,
      pendingLabels: [],
      baseline: {
        labels: [
          { labeler: null, label: 'nudity', visibility: 'warn' },
          { labeler: LABELER, label: 'spam', visibility: 'hide' }
        ]
      }
    });
  });

  test('a first Settings save keeps the preferences an ATProto app set that the Pod never mirrored', async () => {
    const service = createService();
    const ctx = createSyncCtx(service);
    // Set in a Bluesky app, never mirrored: spam from a labeler hides. The Pod's list is empty.
    const spam = { ...contentLabel('spam', 'hide'), labelerDid: LABELER };
    ctx.upstream = [spam, adultPref(false)];
    ctx.params = { data: { labels: [{ labeler: null, label: 'nudity', visibility: 'warn' }] } };
    const { data } = await actions.updateOwnerLabelPreferences.call(service, ctx);
    expect(pushes(ctx)).toHaveLength(1);
    expect(pushes(ctx)[0][1].contentLabelPrefs).toEqual([spam, contentLabel('nudity', 'warn')]);
    const expected = [
      { labeler: LABELER, label: 'spam', visibility: 'hide' },
      { labeler: null, label: 'nudity', visibility: 'warn' }
    ];
    expect(data.labels).toEqual(expected);
    expect(readLabelPreferencesSync(storedValue(service).value)).toMatchObject({
      pending: false,
      baseline: { labels: expected, adultContentEnabled: false }
    });
  });

  test('a Settings save keeps an edit made in an ATProto app since the last mirror', async () => {
    const service = syncedService();
    const ctx = createSyncCtx(service);
    // graphic-media hide was set in a Bluesky app after the last sync.
    ctx.upstream = [...UNCHANGED_UPSTREAM, contentLabel('graphic-media', 'hide')];
    ctx.params = { data: { labels: [{ labeler: null, label: 'sexual', visibility: 'hide' }] } };
    await actions.updateOwnerLabelPreferences.call(service, ctx);
    expect(pushes(ctx)).toHaveLength(1);
    expect(pushes(ctx)[0][1].contentLabelPrefs).toEqual(
      expect.arrayContaining([contentLabel('sexual', 'hide'), contentLabel('graphic-media', 'hide')])
    );
    const value = storedValue(service).value;
    expect(readLabelPreferences(value).labels).toEqual([
      { labeler: null, label: 'sexual', visibility: 'hide' },
      { labeler: null, label: 'graphic-media', visibility: 'hide' }
    ]);
    expect(readLabelPreferencesSync(value).pending).toBe(false);
  });

  test('a Settings save that cannot read the ATProto side pushes nothing and keeps the change pending', async () => {
    const service = createService();
    const ctx = createSyncCtx(service);
    const read = ctx.call.getMockImplementation();
    let readable = false;
    ctx.call.mockImplementation(async (action, params) => {
      if (action === 'atproto.block-enforcement.getPreferences' && !readable) throw new Error('sidecar unavailable');
      return read!(action, params);
    });
    const spam = { ...contentLabel('spam', 'hide'), labelerDid: LABELER };
    ctx.upstream = [spam, adultPref(false)];
    ctx.params = { data: { labels: [{ labeler: null, label: 'nudity', visibility: 'warn' }] } };
    const { data } = await actions.updateOwnerLabelPreferences.call(service, ctx);
    expect(data.labels).toEqual([{ labeler: null, label: 'nudity', visibility: 'warn' }]);
    expect(pushes(ctx)).toHaveLength(0);
    expect(readLabelPreferencesSync(storedValue(service).value)).toMatchObject({
      pending: true,
      pendingLabels: [{ labeler: null, label: 'nudity' }],
      baseline: null
    });
    expect(ctx.upstream).toEqual([spam, adultPref(false)]);
    // Readable again: the mirror pushes the change with what the ATProto side held.
    readable = true;
    await mirror(service, ctx, [spam, adultPref(false)]);
    expect(pushes(ctx)).toHaveLength(1);
    expect(pushes(ctx)[0][1].contentLabelPrefs).toEqual([contentLabel('nudity', 'warn'), spam]);
    expect(readLabelPreferencesSync(storedValue(service).value).pending).toBe(false);
  });

  test('a later Settings save keeps an earlier change still pending, and what the ATProto side holds', async () => {
    const service = createService();
    const ctx = createSyncCtx(service);
    ctx.upstream = null;
    ctx.params = { data: { labels: [{ labeler: null, label: 'nudity', visibility: 'warn' }] } };
    await actions.updateOwnerLabelPreferences.call(service, ctx);
    expect(pushes(ctx)).toHaveLength(0);
    // The ATProto side is readable again and still holds the old nudity value, and spam set in a Bluesky app.
    const spam = { ...contentLabel('spam', 'hide'), labelerDid: LABELER };
    ctx.upstream = [contentLabel('nudity', 'ignore'), spam, adultPref(false)];
    ctx.params = { data: { labels: [{ labeler: null, label: 'graphic-media', visibility: 'warn' }] } };
    await actions.updateOwnerLabelPreferences.call(service, ctx);
    expect(pushes(ctx)).toHaveLength(1);
    expect(pushes(ctx)[0][1].contentLabelPrefs).toEqual([
      contentLabel('nudity', 'warn'),
      spam,
      contentLabel('graphic-media', 'warn'),
      contentLabel('gore', 'warn')
    ]);
    expect(readLabelPreferencesSync(storedValue(service).value)).toMatchObject({ pending: false, pendingLabels: [] });
  });

  test('a mirror waiting on a Settings save reads the ATProto side after it, not a snapshot from before', async () => {
    const service = syncedService();
    let release!: (value?: unknown) => void;
    const gate = new Promise(resolve => {
      release = resolve;
    });
    let holdPush = true;
    const ctx = createSyncCtx(service, { beforePush: () => (holdPush ? gate : undefined) });
    ctx.upstream = UNCHANGED_UPSTREAM;
    service.syncAtprotoLabelersIntoTrustSources = jest.fn(async () => undefined);
    // The Settings save takes the owner's lock and waits on its push.
    ctx.params = { data: { labels: [{ labeler: null, label: 'sexual', visibility: 'hide' }] } };
    const save = actions.updateOwnerLabelPreferences.call(service, ctx);
    await new Promise(resolve => setImmediate(resolve));
    expect(pushes(ctx)).toHaveLength(1);
    // An ATProto preferences change arrives meanwhile: its labeler read sees the old value (sexual ignore).
    const change = actions.applyAtprotoPreferencesChange.handler.call(service, { ...ctx, params: { webId: OWNER } });
    await new Promise(resolve => setImmediate(resolve));
    const reads = () => ctx.call.mock.calls.filter(([action]) => action === 'atproto.block-enforcement.getPreferences');
    // The save's own read (before its push) and the change's labeler read.
    expect(reads()).toHaveLength(2);
    // The push goes through (the ATProto side now holds sexual hide); the label sync then reads it inside the lock.
    holdPush = false;
    release();
    await save;
    await change;
    expect(reads()).toHaveLength(3);
    const value = storedValue(service).value;
    expect(readLabelPreferences(value).labels).toEqual([{ labeler: null, label: 'sexual', visibility: 'hide' }]);
    expect(readLabelPreferencesSync(value)).toMatchObject({
      pending: false,
      baseline: { labels: [{ labeler: null, label: 'sexual', visibility: 'hide' }] }
    });
    expect(pushes(ctx)).toHaveLength(1);
  });

  const manyLabelerPrefs = (n: number) =>
    Array.from({ length: n }, (_, i) => ({ ...contentLabel(`label-${i}`, 'hide'), labelerDid: LABELER }));

  test('turning adult content on keeps every ATProto preference, past the Pod limit too', async () => {
    const service = createService();
    giveBirthDate(service);
    const ctx = createSyncCtx(service);
    const upstream = manyLabelerPrefs(MAX_LABEL_PREFERENCES + 1);
    ctx.upstream = [...upstream, adultPref(false)];
    await mirror(service, ctx, ctx.upstream);
    ctx.params = { data: { adultContentEnabled: true } };
    await actions.updateOwnerLabelPreferences.call(service, ctx);
    const pushed = pushes(ctx).pop()[1];
    expect(pushed.adultContentEnabled).toBe(true);
    expect(pushed.contentLabelPrefs).toHaveLength(MAX_LABEL_PREFERENCES + 1);
    expect(pushed.contentLabelPrefs).toEqual(expect.arrayContaining(upstream));
    expect(readLabelPreferencesSync(storedValue(service).value).pending).toBe(false);
  });

  test('a removal made in Settings is pushed; what it did not touch stays on the ATProto side', async () => {
    const service = createService();
    const ctx = createSyncCtx(service);
    const upstream = manyLabelerPrefs(MAX_LABEL_PREFERENCES + 1);
    ctx.upstream = [...upstream, adultPref(false)];
    await mirror(service, ctx, ctx.upstream);
    ctx.params = { data: { labels: [{ labeler: LABELER, label: 'label-0', visibility: null }] } };
    await actions.updateOwnerLabelPreferences.call(service, ctx);
    const pushed = pushes(ctx).pop()[1].contentLabelPrefs;
    expect(pushed).toHaveLength(MAX_LABEL_PREFERENCES);
    expect(pushed).toEqual(expect.arrayContaining(upstream.slice(1)));
    expect(pushed).not.toContainEqual(upstream[0]);
  });

  test('an ATProto preference the Pod cannot read is never deleted by a push: the change stays pending', async () => {
    const service = createService();
    giveBirthDate(service);
    const ctx = createSyncCtx(service);
    const unreadable = contentLabel('Not-A-Label', 'hide');
    ctx.upstream = [unreadable, adultPref(false)];
    ctx.params = { data: { adultContentEnabled: true } };
    await actions.updateOwnerLabelPreferences.call(service, ctx);
    expect(pushes(ctx)).toHaveLength(0);
    expect(service.logger.warn).toHaveBeenCalledWith(expect.stringContaining('not pushed'), expect.any(String));
    expect(readLabelPreferencesSync(storedValue(service).value)).toMatchObject({ pending: true, pendingAdult: true });
    expect(readLabelPreferences(storedValue(service).value).adultContentEnabled).toBe(true);
    // The mirror keeps the change pending and the ATProto side as it is, until the item is gone there.
    await mirror(service, ctx, [unreadable, adultPref(false)]);
    expect(pushes(ctx)).toHaveLength(0);
    expect(ctx.upstream).toEqual([unreadable, adultPref(false)]);
    await mirror(service, ctx, [adultPref(false)]);
    expect(pushes(ctx)).toHaveLength(1);
    expect(readLabelPreferencesSync(storedValue(service).value).pending).toBe(false);
  });

  test('a push that would pass the sidecar limit is refused and the change stays pending', async () => {
    const service = createService();
    giveBirthDate(service);
    const ctx = createSyncCtx(service);
    ctx.upstream = [...manyLabelerPrefs(MAX_ATPROTO_CONTENT_LABEL_PREFS + 1), adultPref(false)];
    ctx.params = { data: { adultContentEnabled: true } };
    await actions.updateOwnerLabelPreferences.call(service, ctx);
    expect(pushes(ctx)).toHaveLength(0);
    expect(service.logger.warn).toHaveBeenCalledWith(expect.stringContaining('not pushed'), expect.any(String));
    expect(readLabelPreferencesSync(storedValue(service).value).pending).toBe(true);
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
