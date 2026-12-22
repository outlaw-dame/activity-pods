// Label preferences of a Pod owner: what to do with content that a subscribed labeler labels, kept the way Bluesky
// keeps them (app.bsky.actor.defs#contentLabelPref and #adultContentPref) so Bluesky apps and ActivityPods apps
// read the same settings.
//
//  - a list of { labeler, label, visibility }: labeler is the DID of the labeler the preference is for, or null for
//    a preference that holds for every labeler (Bluesky's global content filters: porn, sexual, nudity,
//    graphic-media); visibility is ignore (show), warn (behind a warning) or hide.
//  - adultContentEnabled: off unless the owner turns it on, on the Pod's own Settings page. While it is off every
//    adult-only label (porn, sexual, graphic-media, and any label a labeler declares adultOnly) hides, whatever its
//    own setting says, as Bluesky does.
//
// Nothing here reads labels on posts: apps apply them with effectiveLabelVisibility, the Pod keeps the settings.
// The defaults and the adult rule follow @atproto/api 0.34 (moderation/const/labels and moderation/decision).

export type LabelVisibility = 'ignore' | 'warn' | 'hide';

export interface LabelPreference {
  labeler: string | null;
  label: string;
  visibility: LabelVisibility;
}

export interface LabelPreferencesState {
  labels: LabelPreference[];
  adultContentEnabled: boolean;
}

/** What the account's ATProto preferences held, read with fromAtprotoPreferences (adult null: no adultContentPref). */
export interface LabelPreferencesSnapshot {
  labels: LabelPreference[];
  adultContentEnabled: boolean | null;
}

/**
 * Where the Pod's copy stands against the account's ATProto preferences, kept in the same entry:
 *  - pending: a change made on the Pod has not reached the ATProto preferences yet (the push failed or did not run);
 *    the next mirror pushes it again instead of reading the unchanged ATProto side as a new edit;
 *  - localUpdatedAt: when that change was made on the Pod; pushedAt: the last push that went through;
 *  - baseline: what the ATProto side held at the last push that went through, or at the last mirror. A value there
 *    that still equals the baseline is not an edit made in an ATProto app, so it never overwrites the Pod's value.
 */
export interface LabelPreferencesSync {
  pending: boolean;
  localUpdatedAt: string | null;
  pushedAt: string | null;
  baseline: LabelPreferencesSnapshot | null;
}

export const EMPTY_LABEL_PREFERENCES_SYNC: Readonly<LabelPreferencesSync> = Object.freeze({
  pending: false,
  localUpdatedAt: null,
  pushedAt: null,
  baseline: null
});

/** A label value definition, as a labeler declares it (com.atproto.label.defs#labelValueDefinition) or built in. */
export interface LabelDefinition {
  identifier: string;
  adultOnly?: boolean;
  defaultSetting?: LabelVisibility;
  configurable?: boolean;
}

export const LABEL_VISIBILITIES: readonly LabelVisibility[] = ['ignore', 'warn', 'hide'];
/** The Settings "preferences" entry that holds the label preferences and adultContentEnabled. */
export const LABEL_PREFERENCES_CATEGORY = 'content-label-preferences';
export const LABEL_PREFERENCES_VERSION = 1;
// The sidecar keeps at most 200 ATProto preference items per account; this leaves room for the others (labelers,
// feeds, muted words, the legacy copies of the global labels).
export const MAX_LABEL_PREFERENCES = 150;
export const MAX_LABEL_CHANGES_PER_REQUEST = 150;
export const MAX_LABELER_CHANGES_PER_REQUEST = 20;
/** The refusal an app gets when it tries to change adultContentEnabled. */
export const ADULT_CONTENT_WEB_ONLY = 'ADULT_CONTENT_WEB_ONLY';

export const CONTENT_LABEL_PREF = 'app.bsky.actor.defs#contentLabelPref';
export const ADULT_CONTENT_PREF = 'app.bsky.actor.defs#adultContentPref';

/** Bluesky's DEFAULT_LABEL_SETTINGS. */
export const DEFAULT_LABEL_SETTINGS: Readonly<Record<string, LabelVisibility>> = Object.freeze({
  porn: 'hide',
  sexual: 'warn',
  nudity: 'ignore',
  'graphic-media': 'warn'
});

/** Bluesky's configurable global labels (LABELS without the system ones), with the flags that matter here. */
export const GLOBAL_LABEL_DEFINITIONS: Readonly<Record<string, LabelDefinition>> = Object.freeze({
  porn: { identifier: 'porn', adultOnly: true, defaultSetting: 'hide', configurable: true },
  sexual: { identifier: 'sexual', adultOnly: true, defaultSetting: 'warn', configurable: true },
  nudity: { identifier: 'nudity', adultOnly: false, defaultSetting: 'ignore', configurable: true },
  'graphic-media': { identifier: 'graphic-media', adultOnly: true, defaultSetting: 'warn', configurable: true }
});

/** System labels: never configurable. !no-unauthenticated only hides from signed-out viewers. */
const SYSTEM_LABELS: Readonly<Record<string, LabelVisibility>> = Object.freeze({
  '!hide': 'hide',
  '!warn': 'warn',
  '!no-unauthenticated': 'ignore'
});

/** Old names of the global labels; Bluesky still writes a copy under them and reads them as the new ones. */
const LEGACY_TO_GLOBAL: Readonly<Record<string, string>> = Object.freeze({
  gore: 'graphic-media',
  nsfw: 'porn',
  suggestive: 'sexual'
});
const GLOBAL_TO_LEGACY: Readonly<Record<string, string>> = Object.freeze({
  'graphic-media': 'gore',
  porn: 'nsfw',
  sexual: 'suggestive'
});

// A label value, as the sidecar and Memory check it: a lower-case letter or ! (system labels such as !hide), then
// lower-case letters, digits and hyphens, at most 128 characters.
export const LABEL_VALUE_RE = /^[a-z!][a-z0-9-]{0,127}$/u;
const DID_RE = /^did:[a-z]+:[a-zA-Z0-9._:%-]*[a-zA-Z0-9._-]$/u;

export function isLabelerDid(value: unknown): value is string {
  return typeof value === 'string' && value.length <= 2048 && DID_RE.test(value);
}

export function isLabelValue(value: unknown): value is string {
  return typeof value === 'string' && LABEL_VALUE_RE.test(value);
}

export function isLabelVisibility(value: unknown): value is LabelVisibility {
  return typeof value === 'string' && (LABEL_VISIBILITIES as readonly string[]).includes(value);
}

/** The current name of a global label given under its old name; any other value as it is. */
export function canonicalLabel(label: string): string {
  return (Object.prototype.hasOwnProperty.call(LEGACY_TO_GLOBAL, label) && LEGACY_TO_GLOBAL[label]) || label;
}

export function isAdultOnlyLabel(label: string, definition?: LabelDefinition | null): boolean {
  if (definition && typeof definition.adultOnly === 'boolean') return definition.adultOnly;
  return Boolean(GLOBAL_LABEL_DEFINITIONS[canonicalLabel(label)]?.adultOnly);
}

function keyOf(pref: { labeler: string | null; label: string }): string {
  return `${pref.labeler || ''}\n${pref.label}`;
}

/**
 * Check one preference an app or the owner sent: { labeler?: DID | null, label, visibility }. Returns the
 * preference as stored, or an error message.
 */
export function parseLabelPreference(input: unknown): { pref: LabelPreference | null; error: string | null } {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { pref: null, error: 'each label preference must be an object' };
  }
  const raw = input as Record<string, unknown>;
  const labelerRaw = raw.labeler ?? raw.labelerDid ?? null;
  if (labelerRaw !== null && labelerRaw !== undefined && labelerRaw !== '' && !isLabelerDid(labelerRaw)) {
    return { pref: null, error: 'labeler must be a DID, or null for every labeler' };
  }
  if (!isLabelValue(raw.label)) {
    return {
      pref: null,
      error:
        'label must be a label value (a lower-case letter or !, then lower-case letters, digits and hyphens, at most 128)'
    };
  }
  if (!isLabelVisibility(raw.visibility)) {
    return { pref: null, error: 'visibility must be ignore, warn or hide' };
  }
  const labeler = typeof labelerRaw === 'string' && labelerRaw ? labelerRaw : null;
  return { pref: { labeler, label: canonicalLabel(raw.label), visibility: raw.visibility }, error: null };
}

function parseStoredObject(raw: unknown): Record<string, unknown> {
  let value = raw;
  if (typeof value === 'string') {
    try {
      value = JSON.parse(value);
    } catch {
      value = null;
    }
  }
  return value && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
}

function readLabelList(raw: unknown): LabelPreference[] {
  const byKey = new Map<string, LabelPreference>();
  for (const item of Array.isArray(raw) ? raw : []) {
    const { pref } = parseLabelPreference(item);
    if (pref) byKey.set(keyOf(pref), pref);
  }
  return [...byKey.values()].slice(0, MAX_LABEL_PREFERENCES);
}

function plainLabels(labels: LabelPreference[]) {
  return labels.map(pref => ({ labeler: pref.labeler, label: pref.label, visibility: pref.visibility }));
}

/** The stored state, read from a preferences entry's value (a JSON string or object); defaults where unset. */
export function readLabelPreferences(raw: unknown): LabelPreferencesState {
  const object = parseStoredObject(raw);
  return {
    labels: readLabelList(object.labels),
    // Only an explicit true turns adult content on.
    adultContentEnabled: object.adultContentEnabled === true
  };
}

/** The ATProto sync state kept in a preferences entry's value; nothing pending and no baseline where unset. */
export function readLabelPreferencesSync(raw: unknown): LabelPreferencesSync {
  const sync = parseStoredObject(parseStoredObject(raw).atprotoSync);
  const stamp = (value: unknown) => (typeof value === 'string' && value.length <= 64 ? value : null);
  const baselineRaw = sync.baseline;
  let baseline: LabelPreferencesSnapshot | null = null;
  if (baselineRaw && typeof baselineRaw === 'object' && !Array.isArray(baselineRaw)) {
    const object = baselineRaw as Record<string, unknown>;
    baseline = {
      labels: readLabelList(object.labels),
      adultContentEnabled: typeof object.adultContentEnabled === 'boolean' ? object.adultContentEnabled : null
    };
  }
  return {
    pending: sync.pending === true,
    localUpdatedAt: stamp(sync.localUpdatedAt),
    pushedAt: stamp(sync.pushedAt),
    baseline
  };
}

/** The value a preferences entry stores (with the ATProto sync state, when there is one). */
export function serializeLabelPreferences(
  state: LabelPreferencesState,
  updatedAt: string,
  sync: LabelPreferencesSync | null = null
): string {
  const value: Record<string, unknown> = {
    version: LABEL_PREFERENCES_VERSION,
    labels: plainLabels(state.labels),
    adultContentEnabled: state.adultContentEnabled === true,
    updatedAt
  };
  if (sync && (sync.pending || sync.baseline || sync.pushedAt || sync.localUpdatedAt)) {
    value.atprotoSync = {
      pending: sync.pending === true,
      localUpdatedAt: sync.localUpdatedAt,
      pushedAt: sync.pushedAt,
      baseline: sync.baseline
        ? { labels: plainLabels(sync.baseline.labels), adultContentEnabled: sync.baseline.adultContentEnabled }
        : null
    };
  }
  return JSON.stringify(value);
}

/** The ATProto side as it is once the state has been pushed there. */
export function snapshotOfState(state: LabelPreferencesState): LabelPreferencesSnapshot {
  return { labels: plainLabels(state.labels), adultContentEnabled: state.adultContentEnabled === true };
}

/** Do two snapshots hold the same preferences (order aside)? null equals only null. */
export function sameLabelSnapshot(a: LabelPreferencesSnapshot | null, b: LabelPreferencesSnapshot | null): boolean {
  if (!a || !b) return a === b;
  if (a.adultContentEnabled !== b.adultContentEnabled || a.labels.length !== b.labels.length) return false;
  const byKey = new Map(a.labels.map(pref => [keyOf(pref), pref.visibility]));
  return b.labels.every(pref => byKey.get(keyOf(pref)) === pref.visibility);
}

/**
 * Apply changes to the stored list: each change sets one preference, or removes it with visibility null (the
 * label then follows the labeler's or Bluesky's default again). Errors name the first bad change.
 */
export function applyLabelChanges(
  state: LabelPreferencesState,
  changes: unknown
): { state: LabelPreferencesState; changed: boolean; error: string | null } {
  if (!Array.isArray(changes)) return { state, changed: false, error: 'labels must be an array' };
  if (changes.length > MAX_LABEL_CHANGES_PER_REQUEST) {
    return { state, changed: false, error: `at most ${MAX_LABEL_CHANGES_PER_REQUEST} label changes at once` };
  }
  const byKey = new Map(state.labels.map(pref => [keyOf(pref), pref]));
  let changed = false;
  for (const change of changes) {
    const isRemoval = change && typeof change === 'object' && (change as Record<string, unknown>).visibility === null;
    const { pref, error } = parseLabelPreference(isRemoval ? { ...change, visibility: 'ignore' } : change);
    if (!pref) return { state, changed: false, error };
    const key = keyOf(pref);
    if (isRemoval) {
      if (byKey.delete(key)) changed = true;
      continue;
    }
    if (byKey.get(key)?.visibility !== pref.visibility) changed = true;
    byKey.set(key, pref);
  }
  if (byKey.size > MAX_LABEL_PREFERENCES) {
    return { state, changed: false, error: `at most ${MAX_LABEL_PREFERENCES} label preferences` };
  }
  return { state: { ...state, labels: [...byKey.values()] }, changed, error: null };
}

/**
 * What to do with content carrying `label` from `labeler`, for this owner: Bluesky's rule
 * (moderation/decision.ts). System labels (!hide, !warn) are fixed; while adult content is off an adult-only label
 * hides whatever its setting; otherwise the preference for that labeler, then the one for every labeler, then the
 * label's default. A label nothing defines and the owner set nothing for is ignored, as Bluesky ignores it.
 */
export function effectiveLabelVisibility(
  {
    label,
    labeler = null,
    definition = null
  }: { label: string; labeler?: string | null; definition?: LabelDefinition | null },
  state: LabelPreferencesState
): LabelVisibility {
  const system = Object.prototype.hasOwnProperty.call(SYSTEM_LABELS, label) ? SYSTEM_LABELS[label] : undefined;
  if (system) return system;
  const identifier = canonicalLabel(label);
  const def = definition || GLOBAL_LABEL_DEFINITIONS[identifier] || null;
  if (def && def.configurable === false) return def.defaultSetting || 'hide';
  if (isAdultOnlyLabel(identifier, def) && state.adultContentEnabled !== true) return 'hide';
  const own = labeler ? state.labels.find(pref => pref.labeler === labeler && pref.label === identifier) : undefined;
  if (own) return own.visibility;
  const global = state.labels.find(pref => pref.labeler === null && pref.label === identifier);
  if (global) return global.visibility;
  if (def) return def.defaultSetting || DEFAULT_LABEL_SETTINGS[identifier] || 'ignore';
  return 'ignore';
}

/** The global labels with their default, the owner's setting and the effective result, for a Settings screen. */
export function describeGlobalLabels(state: LabelPreferencesState) {
  return Object.values(GLOBAL_LABEL_DEFINITIONS).map(def => {
    const own = state.labels.find(pref => pref.labeler === null && pref.label === def.identifier);
    return {
      label: def.identifier,
      adultOnly: def.adultOnly === true,
      defaultVisibility: def.defaultSetting as LabelVisibility,
      visibility: own ? own.visibility : null,
      effective: effectiveLabelVisibility({ label: def.identifier }, state)
    };
  });
}

/**
 * Settings -> ATProto: the contentLabelPref items for the state (with Bluesky's legacy copies of the global labels,
 * as its apps write them) and the adultContentPref.
 */
export function toAtprotoModerationPreferences(state: LabelPreferencesState) {
  const contentLabelPrefs: Record<string, unknown>[] = [];
  for (const pref of state.labels) {
    const item: Record<string, unknown> = { $type: CONTENT_LABEL_PREF, label: pref.label, visibility: pref.visibility };
    if (pref.labeler) item.labelerDid = pref.labeler;
    contentLabelPrefs.push(item);
    const legacy = !pref.labeler ? GLOBAL_TO_LEGACY[pref.label] : undefined;
    if (legacy) contentLabelPrefs.push({ $type: CONTENT_LABEL_PREF, label: legacy, visibility: pref.visibility });
  }
  return {
    contentLabelPrefs,
    adultContentPref: { $type: ADULT_CONTENT_PREF, enabled: state.adultContentEnabled === true }
  };
}

/**
 * ATProto -> Settings: the label preferences and the adult setting an ATProto preferences array holds, read as
 * Bluesky's agent reads them (the last item of a kind wins, "show" means ignore, an old label name counts as the
 * new one unless the new one is set too). adultContentEnabled is null when the array has no adultContentPref.
 */
export function fromAtprotoPreferences(preferences: unknown): {
  labels: LabelPreference[];
  adultContentEnabled: boolean | null;
} {
  const items = Array.isArray(preferences) ? preferences : [];
  const current = new Map<string, LabelPreference>();
  const legacy = new Map<string, LabelPreference>();
  let adultContentEnabled: boolean | null = null;
  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    const record = item as Record<string, unknown>;
    if (record.$type === ADULT_CONTENT_PREF) {
      adultContentEnabled = record.enabled === true;
      continue;
    }
    if (record.$type !== CONTENT_LABEL_PREF) continue;
    const visibility = record.visibility === 'show' ? 'ignore' : record.visibility;
    const isLegacy =
      typeof record.label === 'string' &&
      !record.labelerDid &&
      Object.prototype.hasOwnProperty.call(LEGACY_TO_GLOBAL, record.label);
    const { pref } = parseLabelPreference({ labeler: record.labelerDid ?? null, label: record.label, visibility });
    if (!pref) continue;
    (isLegacy ? legacy : current).set(keyOf(pref), pref);
  }
  for (const [key, pref] of legacy) if (!current.has(key)) current.set(key, pref);
  return { labels: [...current.values()].slice(0, MAX_LABEL_PREFERENCES), adultContentEnabled };
}

/**
 * Fold what an ATProto app set into the stored state. Label preferences it sets replace the stored ones (none is
 * removed: Bluesky's apps never remove one either). Adult content may be turned off from there, never on: it is
 * turned on only on the Pod's own Settings page, so an attempt to turn it on is reported (refusedAdultEnable) for
 * the caller to put the Pod's value back. With a baseline (what the ATProto side held at the last sync), only what
 * changed there since counts as set in an ATProto app; a value still equal to the baseline leaves the Pod's alone.
 */
export function mergeAtprotoLabelPreferences(
  state: LabelPreferencesState,
  preferences: unknown,
  baseline: LabelPreferencesSnapshot | null = null
): { state: LabelPreferencesState; changed: boolean; refusedAdultEnable: boolean } {
  const incoming = fromAtprotoPreferences(preferences);
  const byKey = new Map(state.labels.map(pref => [keyOf(pref), pref]));
  const before = baseline ? new Map(baseline.labels.map(pref => [keyOf(pref), pref.visibility])) : null;
  let changed = false;
  for (const pref of incoming.labels) {
    const key = keyOf(pref);
    if (before && before.get(key) === pref.visibility) continue;
    if (byKey.get(key)?.visibility === pref.visibility) continue;
    if (!byKey.has(key) && byKey.size >= MAX_LABEL_PREFERENCES) continue;
    byKey.set(key, pref);
    changed = true;
  }
  let adultContentEnabled = state.adultContentEnabled === true;
  let refusedAdultEnable = false;
  // A value equal to the baseline is not an edit made in an ATProto app: the Pod's value stands (and is pushed back
  // if the two differ).
  const adultEdited = baseline === null || incoming.adultContentEnabled !== baseline.adultContentEnabled;
  if (adultEdited && incoming.adultContentEnabled === false && adultContentEnabled) {
    adultContentEnabled = false;
    changed = true;
  } else if (adultEdited && incoming.adultContentEnabled === true && !adultContentEnabled) {
    refusedAdultEnable = true;
  }
  return { state: { labels: [...byKey.values()], adultContentEnabled }, changed, refusedAdultEnable };
}

/**
 * ATProto -> Settings with the sync state: while a change made on the Pod is pending and there is no baseline to
 * tell an edit made in an ATProto app from the unchanged old value, the Pod's state stands (the caller pushes it
 * again); otherwise mergeAtprotoLabelPreferences against the baseline. `upstream` is what the ATProto side holds.
 */
export function reconcileAtprotoLabelPreferences(
  state: LabelPreferencesState,
  preferences: unknown,
  sync: LabelPreferencesSync
): { state: LabelPreferencesState; changed: boolean; refusedAdultEnable: boolean; upstream: LabelPreferencesSnapshot } {
  const upstream = fromAtprotoPreferences(preferences);
  if (sync.pending && !sync.baseline) return { state, changed: false, refusedAdultEnable: false, upstream };
  return { ...mergeAtprotoLabelPreferences(state, preferences, sync.baseline), upstream };
}

/** Does the ATProto side differ from the state (so the Pod should write its state there)? */
export function atprotoDiffersFrom(state: LabelPreferencesState, preferences: unknown): boolean {
  const there = fromAtprotoPreferences(preferences);
  if ((there.adultContentEnabled === true) !== (state.adultContentEnabled === true)) return true;
  if (there.labels.length !== state.labels.length) return true;
  const byKey = new Map(there.labels.map(pref => [keyOf(pref), pref.visibility]));
  return state.labels.some(pref => byKey.get(keyOf(pref)) !== pref.visibility);
}
