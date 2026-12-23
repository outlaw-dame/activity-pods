/** A settings resource as the API receives it: any JSON object. */
export type SettingsData = Record<string, unknown>;
export interface PrepareResult {
  data: SettingsData | null | undefined;
  error: string | null;
}

export const CURRENT_SCHEMA_VERSION = 1;
// Same value as FEATURES_PREFERENCE_CATEGORY in lib/starter-packs.mts (kept literal: this module imports nothing).
export const STARTER_PACK_FEATURES_CATEGORY = 'starter-pack-features';
// Same values as LABEL_PREFERENCES_CATEGORY in lib/label-preferences.mts and the categories the labels endpoint
// changes (services/dashboard/user-settings-api.service.mts).
export const LABEL_PREFERENCES_CATEGORY = 'content-label-preferences';
export const SENSITIVE_MEDIA_CATEGORY = 'sensitive-media-display';
export const EXPAND_CW_CATEGORY = 'sensitive-expand-cw';
// "Share keyword filters with other apps" (off unless true): while on, the readable filters in Settings go to
// Bluesky apps as muted words (services/dashboard/user-settings-api.service.mts, pushMutedWordsToPreferences).
export const FILTER_SHARING_CATEGORY = 'keyword-filter-sharing';

// write:blocks and write:mutes (lib/app-block-permissions.mts) are separate from write:moderation, which never
// federates a block: an app's block is real on every protocol only with write:blocks.
export const KNOWN_CONSENT_SCOPES: ReadonlySet<string> = new Set([
  'read:moderation',
  'write:moderation',
  'app:overrides',
  'read:trust',
  'write:trust',
  'write:blocks',
  'write:mutes',
  // The owner's saved and pinned feeds (GET and POST /api/dashboard/feeds/saved).
  'read:feeds',
  'write:feeds',
  // Encrypted Chat (GET and POST /api/chat): the owner's MLS messages, sending them, and the history vault. The
  // Pod holds only ciphertext, so read:chat shows who wrote to whom and when, never what was said.
  'read:chat',
  'write:chat'
]);
export const TRUST_SOURCE_TYPES: ReadonlySet<string> = new Set([
  'relay',
  'curator',
  'list',
  'algorithmic',
  'atproto-labeler',
  'domain-blocklist',
  'fediseer'
]);
export const TRUST_SOURCE_SCOPES: ReadonlySet<string> = new Set([
  'filter:content',
  'filter:actor',
  'label:content',
  'label:actor',
  'rank:down',
  'rank:up'
]);

// hide, warn and blur are Mastodon's filter actions (blur hides attached media and keeps the text). filter is kept
// for entries made before; apps treat it as hide.
export const FILTER_ACTIONS: ReadonlySet<string> = new Set(['hide', 'warn', 'filter', 'blur']);
export const FILTER_MATCH_TYPES: ReadonlySet<string> = new Set(['word', 'phrase']);
export const FILTER_DURATIONS: ReadonlySet<string> = new Set(['indefinite', '12h', '1d', '1w', '1m']);
const FILTER_DURATION_MS: Readonly<Record<string, number>> = {
  '12h': 12 * 60 * 60 * 1000,
  '1d': 24 * 60 * 60 * 1000,
  '1w': 7 * 24 * 60 * 60 * 1000,
  '1m': 30 * 24 * 60 * 60 * 1000
};
// Where a filter applies; none listed means everywhere. home, notifications, public, thread and account are
// Mastodon's contexts; feeds (subscribed custom feeds), search and messages cover the rest of what apps show.
export const FILTER_CONTEXTS: ReadonlySet<string> = new Set([
  'home',
  'notifications',
  'public',
  'feeds',
  'thread',
  'account',
  'search',
  'messages'
]);
// How an app that can should show a warned post. Apps that can't show it as warn.
export const FILTER_PRESENTATIONS: ReadonlySet<string> = new Set(['dim', 'tag']);
// What a filter reads: the post's text and its hashtags, or only its hashtags.
export const FILTER_SCOPES: ReadonlySet<string> = new Set(['text', 'tags']);
// How far the owner asked an app to widen the terms: as typed, related wording, or broader meaning.
export const FILTER_REACH: ReadonlySet<string> = new Set(['exact', 'related', 'broader']);
const FILTER_TITLE_MAX = 100;

/**
 * Returns an error message string if validation fails, or null if valid.
 * All validators are pure functions with no side effects.
 */

function withSchemaVersion<T extends SettingsData>(data: T | null | undefined): T & { schemaVersion: unknown } {
  return {
    ...(data || ({} as T)),
    schemaVersion: data?.schemaVersion ?? CURRENT_SCHEMA_VERSION
  };
}

function normalizeString(value: unknown): unknown {
  return typeof value === 'string' ? value.trim() : value;
}

function normalizePermissions(permissions: unknown): unknown[] {
  const scopeList: unknown[] = Array.isArray(permissions) ? permissions : permissions ? [permissions] : [];
  return [...new Set(scopeList.map(scope => normalizeString(scope)).filter(Boolean))];
}

function normalizeStringArray(values: unknown): unknown[] {
  const list: unknown[] = Array.isArray(values) ? values : values ? [values] : [];
  return [...new Set(list.map(value => normalizeString(value)).filter(Boolean))];
}

function isHttpUrl(value: unknown): boolean {
  try {
    const url = new URL(value as string);
    return ['http:', 'https:'].includes(url.protocol);
  } catch {
    return false;
  }
}

function isAtprotoDid(value: unknown): boolean {
  return typeof value === 'string' && /^did:[a-z0-9]+:[A-Za-z0-9._:%-]+$/i.test(value.trim());
}

function isDomainPattern(value: unknown): boolean {
  return (
    typeof value === 'string' &&
    /^(\*\.)?(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(value.trim())
  );
}

function validateSchemaVersion(data: { schemaVersion: unknown }): string | null {
  if (!Number.isInteger(data.schemaVersion)) {
    return 'schemaVersion must be an integer';
  }
  if (data.schemaVersion !== CURRENT_SCHEMA_VERSION) {
    return `unsupported schemaVersion: ${data.schemaVersion}`;
  }
  return null;
}

function prepareFilter(data: SettingsData | null | undefined): PrepareResult {
  const prepared = withSchemaVersion({
    ...(data || {}),
    pattern: normalizeString(data?.pattern),
    action: normalizeString(data?.action),
    matchType: normalizeString(data?.matchType),
    includeHashtagVariants: data?.includeHashtagVariants,
    duration: normalizeString(data?.duration),
    expiresAt: normalizeString(data?.expiresAt),
    terms: normalizeStringArray(data?.terms),
    ...(data?.contexts !== undefined ? { contexts: normalizeStringArray(data.contexts) } : {}),
    ...(data?.presentation !== undefined ? { presentation: normalizeString(data.presentation) } : {}),
    ...(data?.scope !== undefined ? { scope: normalizeString(data.scope) } : {}),
    ...(data?.reach !== undefined ? { reach: normalizeString(data.reach) } : {}),
    ...(data?.title !== undefined ? { title: normalizeString(data.title) } : {})
  });

  if (!prepared.pattern && prepared.terms.length > 0) {
    prepared.pattern = prepared.terms[0];
  }

  if (prepared.terms.length === 0 && prepared.pattern) {
    prepared.terms = [prepared.pattern];
  }

  if (prepared.includeHashtagVariants === undefined) {
    prepared.includeHashtagVariants = true;
  }

  if (!prepared.matchType) {
    prepared.matchType = 'word';
  }

  if (!prepared.duration) {
    prepared.duration = 'indefinite';
  }

  // An explicit null or empty end date clears it: the filter no longer ends, so its duration is indefinite too (an
  // update merges the change over the stored filter, whose timed duration would otherwise give it a new end date).
  if (prepared.expiresAt === null || prepared.expiresAt === '') {
    delete prepared.expiresAt;
    prepared.duration = 'indefinite';
  }

  // A duration with no end date gets one, counted from now, so a filter an app sends with only a duration ends.
  // Only a known duration counts: a name such as `constructor` must fall through to validation, not to an
  // inherited property.
  const durationMs =
    typeof prepared.duration === 'string' && Object.hasOwn(FILTER_DURATION_MS, prepared.duration)
      ? FILTER_DURATION_MS[prepared.duration]
      : undefined;
  if (!prepared.expiresAt && durationMs !== undefined) {
    prepared.expiresAt = new Date(Date.now() + durationMs).toISOString();
  }

  // An empty title or presentation clears it.
  for (const key of ['title', 'presentation', 'scope', 'reach'] as const) {
    if (prepared[key] === '' || prepared[key] === null) delete prepared[key];
  }

  return { data: prepared, error: validateFilter(prepared) };
}

function prepareMuteOrBlock(data: SettingsData | null | undefined): PrepareResult {
  const prepared = withSchemaVersion({
    ...(data || {}),
    subjectCanonicalId: normalizeString(data?.subjectCanonicalId),
    subjectProtocol: normalizeString(data?.subjectProtocol)
  });

  return { data: prepared, error: validateMuteOrBlock(prepared) };
}

function preparePreference(data: SettingsData | null | undefined): PrepareResult {
  const prepared = withSchemaVersion({
    ...(data || {}),
    category: normalizeString(data?.category)
  });

  return { data: prepared, error: validatePreference(prepared) };
}

export function prepareAppConsent(data: SettingsData | null | undefined): PrepareResult {
  const prepared = withSchemaVersion({
    ...(data || {}),
    clientId: normalizeString(data?.clientId),
    permissions: normalizePermissions(data?.permissions)
  });

  return { data: prepared, error: validateAppConsent(prepared) };
}

function prepareTrustSource(data: SettingsData | null | undefined): PrepareResult {
  const prepared: SettingsData = withSchemaVersion({
    ...(data || {}),
    source: normalizeString(data?.source),
    sourceType: normalizeString(data?.sourceType),
    enabled: data?.enabled ?? true,
    weight: data?.weight ?? 1,
    scopes: normalizeStringArray(data?.scopes),
    name: normalizeString(data?.name),
    description: normalizeString(data?.description),
    icon: normalizeString(data?.icon)
  });

  if (data?.priority !== undefined) {
    prepared.priority = Number(data.priority);
  }

  return { data: prepared, error: validateTrustSource(prepared) };
}

export function validateFilter(data: SettingsData | null | undefined): string | null {
  if (!data) {
    return 'filter requires a non-empty pattern or terms';
  }
  const schemaError = validateSchemaVersion(withSchemaVersion(data));
  if (schemaError) {
    return schemaError;
  }
  const hasPattern = typeof data.pattern === 'string' && data.pattern.trim().length > 0;
  const hasTerms = Array.isArray(data.terms) && data.terms.length > 0;

  if (!hasPattern && !hasTerms) {
    return 'filter requires a non-empty pattern or terms';
  }
  if (data.action !== undefined && !FILTER_ACTIONS.has(data.action as string)) {
    return `filter action must be one of: ${[...FILTER_ACTIONS].join(', ')}`;
  }
  if (data.matchType !== undefined && !FILTER_MATCH_TYPES.has(data.matchType as string)) {
    return `filter matchType must be one of: ${[...FILTER_MATCH_TYPES].join(', ')}`;
  }
  if (data.includeHashtagVariants !== undefined && typeof data.includeHashtagVariants !== 'boolean') {
    return 'filter includeHashtagVariants must be boolean';
  }
  if (data.duration !== undefined && !FILTER_DURATIONS.has(data.duration as string)) {
    return `filter duration must be one of: ${[...FILTER_DURATIONS].join(', ')}`;
  }
  if (data.expiresAt !== undefined) {
    const expiresAt = Date.parse(data.expiresAt as string);
    if (Number.isNaN(expiresAt)) {
      return 'filter expiresAt must be an ISO date string';
    }
  }
  if (data.enabled !== undefined && typeof data.enabled !== 'boolean') {
    return 'filter enabled must be boolean';
  }
  if (data.contexts !== undefined) {
    if (!Array.isArray(data.contexts) || data.contexts.some(context => !FILTER_CONTEXTS.has(context as string))) {
      return `filter contexts must be some of: ${[...FILTER_CONTEXTS].join(', ')}`;
    }
  }
  if (data.presentation !== undefined && !FILTER_PRESENTATIONS.has(data.presentation as string)) {
    return `filter presentation must be one of: ${[...FILTER_PRESENTATIONS].join(', ')}`;
  }
  if (data.presentation !== undefined && data.action !== 'warn') {
    return 'filter presentation applies to warn filters only';
  }
  if (data.scope !== undefined && !FILTER_SCOPES.has(data.scope as string)) {
    return `filter scope must be one of: ${[...FILTER_SCOPES].join(', ')}`;
  }
  if (data.reach !== undefined && !FILTER_REACH.has(data.reach as string)) {
    return `filter reach must be one of: ${[...FILTER_REACH].join(', ')}`;
  }
  if (data.title !== undefined && (typeof data.title !== 'string' || data.title.length > FILTER_TITLE_MAX)) {
    return `filter title must be text of at most ${FILTER_TITLE_MAX} characters`;
  }
  return null;
}

export function validateMuteOrBlock(data: SettingsData | null | undefined): string | null {
  if (!data) {
    return 'mute/block requires a non-empty subjectCanonicalId';
  }
  const schemaError = validateSchemaVersion(withSchemaVersion(data));
  if (schemaError) {
    return schemaError;
  }
  if (typeof data.subjectCanonicalId !== 'string' || data.subjectCanonicalId.trim().length === 0) {
    return 'mute/block requires a non-empty subjectCanonicalId';
  }
  if (!data.subjectProtocol || typeof data.subjectProtocol !== 'string') {
    return 'mute/block requires a non-empty subjectProtocol';
  }
  return null;
}

export function validatePreference(data: SettingsData | null | undefined): string | null {
  if (!data) {
    return 'preference requires a non-empty category';
  }
  const schemaError = validateSchemaVersion(withSchemaVersion(data));
  if (schemaError) {
    return schemaError;
  }
  if (typeof data.category !== 'string' || data.category.trim().length === 0) {
    return 'preference requires a non-empty category';
  }
  // Whether being featured in someone's starter pack needs the owner's approval (services/starter-packs.service.mts).
  if (data.category === STARTER_PACK_FEATURES_CATEGORY && !['automatic', 'manual'].includes(data.value as string)) {
    return `${STARTER_PACK_FEATURES_CATEGORY} value must be automatic or manual`;
  }
  if (data.category === SENSITIVE_MEDIA_CATEGORY && !['hide', 'warn', 'off'].includes(data.value as string)) {
    return `${SENSITIVE_MEDIA_CATEGORY} value must be hide, warn or off`;
  }
  if (data.category === EXPAND_CW_CATEGORY && typeof data.value !== 'boolean') {
    return `${EXPAND_CW_CATEGORY} value must be true or false`;
  }
  if (data.category === FILTER_SHARING_CATEGORY && typeof data.value !== 'boolean') {
    return `${FILTER_SHARING_CATEGORY} value must be true or false`;
  }
  if (data.category === LABEL_PREFERENCES_CATEGORY) return validateLabelPreferencesValue(data.value);
  return null;
}

// The stored label preferences: { labels: [{ labeler, label, visibility }], adultContentEnabled }, as JSON.
function validateLabelPreferencesValue(raw: unknown): string | null {
  let value = raw;
  if (typeof value === 'string') {
    try {
      value = JSON.parse(value);
    } catch {
      return `${LABEL_PREFERENCES_CATEGORY} value must be JSON`;
    }
  }
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    return `${LABEL_PREFERENCES_CATEGORY} value must be an object`;
  }
  const object = value as Record<string, unknown>;
  if (object.adultContentEnabled !== undefined && typeof object.adultContentEnabled !== 'boolean') {
    return 'adultContentEnabled must be true or false';
  }
  if (object.labels === undefined) return null;
  if (!Array.isArray(object.labels) || object.labels.length > 150) {
    return 'labels must be a list of at most 150 label preferences';
  }
  for (const item of object.labels) {
    const pref = item as Record<string, unknown> | null;
    if (
      !pref ||
      typeof pref !== 'object' ||
      typeof pref.label !== 'string' ||
      !/^[a-z!][a-z0-9-]{0,127}$/u.test(pref.label) ||
      !['ignore', 'warn', 'hide'].includes(pref.visibility as string) ||
      !(
        pref.labeler === null ||
        pref.labeler === undefined ||
        (typeof pref.labeler === 'string' && /^did:[a-z]+:/u.test(pref.labeler))
      )
    ) {
      return 'each label preference needs a label, a visibility (ignore, warn or hide) and a labeler DID or null';
    }
  }
  return null;
}

export function validateAppConsent(data: SettingsData | null | undefined): string | null {
  if (!data) {
    return 'app consent requires a non-empty clientId';
  }
  const schemaError = validateSchemaVersion(withSchemaVersion(data));
  if (schemaError) {
    return schemaError;
  }
  if (typeof data.clientId !== 'string' || data.clientId.trim().length === 0) {
    return 'app consent requires a non-empty clientId';
  }
  const perms = data.permissions;
  if (!perms || (Array.isArray(perms) && perms.length === 0)) {
    return 'app consent requires at least one scope in permissions';
  }
  const scopeList = normalizePermissions(perms);
  const unknown = scopeList.filter(s => !KNOWN_CONSENT_SCOPES.has(s as string));
  if (unknown.length > 0) {
    return `unknown consent scope(s): ${unknown.join(', ')}. Allowed: ${[...KNOWN_CONSENT_SCOPES].join(', ')}`;
  }
  if (scopeList.includes('write:moderation') && !scopeList.includes('read:moderation')) {
    return 'write:moderation requires read:moderation';
  }
  if (scopeList.includes('write:trust') && !scopeList.includes('read:trust')) {
    return 'write:trust requires read:trust';
  }
  if (scopeList.includes('write:feeds') && !scopeList.includes('read:feeds')) {
    return 'write:feeds requires read:feeds';
  }
  if (scopeList.includes('write:chat') && !scopeList.includes('read:chat')) {
    return 'write:chat requires read:chat';
  }
  return null;
}

export function validateTrustSource(data: SettingsData | null | undefined): string | null {
  if (!data) {
    return 'trust source requires a source';
  }
  const schemaError = validateSchemaVersion(withSchemaVersion(data));
  if (schemaError) {
    return schemaError;
  }
  if (typeof data.source !== 'string' || data.source.trim().length === 0) {
    return 'trust source requires a non-empty source';
  }
  if (!TRUST_SOURCE_TYPES.has(data.sourceType as string)) {
    return `trust source sourceType must be one of: ${[...TRUST_SOURCE_TYPES].join(', ')}`;
  }
  if (data.sourceType === 'atproto-labeler') {
    if (!isAtprotoDid(data.source) && !isHttpUrl(data.source)) {
      return 'ATProto labeler sources must be a DID or an http(s) declaration URL';
    }
  } else if (data.sourceType === 'fediseer') {
    if (!isDomainPattern(data.source) && !isHttpUrl(data.source)) {
      return 'Fediseer trust sources must be a fediverse domain or an http(s) URL';
    }
  } else if (data.sourceType === 'domain-blocklist') {
    if (!isDomainPattern(data.source) && !isHttpUrl(data.source)) {
      return 'domain blocklist sources must be a domain, wildcard domain, or http(s) URL';
    }
  } else if (!isHttpUrl(data.source)) {
    return 'trust source source must be an http(s) URI';
  }
  if (typeof data.enabled !== 'boolean') {
    return 'trust source enabled must be boolean';
  }
  if (typeof data.weight !== 'number' || Number.isNaN(data.weight)) {
    return 'trust source weight must be a number';
  }
  if (data.weight < 0 || data.weight > 1) {
    return 'trust source weight must be between 0 and 1';
  }
  if (!Array.isArray(data.scopes) || data.scopes.length === 0) {
    return 'trust source requires at least one scope';
  }
  const invalidScopes = data.scopes.filter(scope => !TRUST_SOURCE_SCOPES.has(scope));
  if (invalidScopes.length > 0) {
    return `invalid trust source scope(s): ${invalidScopes.join(', ')}`;
  }
  if (data.scopes.includes('filter:content') && !data.scopes.includes('label:content')) {
    return 'filter:content requires label:content';
  }
  if (data.scopes.includes('filter:actor') && !data.scopes.includes('label:actor')) {
    return 'filter:actor requires label:actor';
  }
  if (data.priority !== undefined && (!Number.isInteger(data.priority) || (data.priority as number) < 0)) {
    return 'trust source priority must be a non-negative integer';
  }
  if (data.icon !== undefined) {
    try {
      const url = new URL(data.icon as string);
      if (!['http:', 'https:'].includes(url.protocol)) {
        return 'trust source icon must be an http(s) URI';
      }
    } catch {
      return 'trust source icon must be a valid URI';
    }
  }
  return null;
}

const PREPARERS_BY_CONTAINER: Record<string, (data: SettingsData | null | undefined) => PrepareResult> = {
  filters: prepareFilter,
  mutes: prepareMuteOrBlock,
  blocks: prepareMuteOrBlock,
  preferences: preparePreference,
  'app-consents': prepareAppConsent,
  'trust-sources': prepareTrustSource
};

/**
 * Returns an error message if data is invalid for the given container, or null if valid.
 */
export function validateForContainer(container: unknown, data: SettingsData | null | undefined): string | null {
  return prepareForContainer(container, data).error;
}

export function prepareForContainer(container: unknown, data: SettingsData | null | undefined): PrepareResult {
  const fn = PREPARERS_BY_CONTAINER[container as string];
  if (!fn) {
    return { data, error: null };
  }
  return fn(data);
}
