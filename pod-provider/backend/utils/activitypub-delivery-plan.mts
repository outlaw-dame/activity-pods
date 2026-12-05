import crypto from 'crypto';

type JsonObject = Record<string, unknown>;
export type DeliveryVisibility = 'public' | 'unlisted' | 'followers' | 'direct';
export interface ContextState {
  prefixes: Map<string, string>;
  aliases: Map<string, string>;
}
export interface DeliveryPlanIntentInput {
  activityId: unknown;
  actorUri: unknown;
  localRecipientUris?: unknown[];
  remoteRecipientUris?: unknown[];
}
export interface LocalDeliveryTarget {
  actorUri: string;
  dataset: string;
  inboxUri: string;
}
export interface RemoteDeliveryTarget {
  actorUri: string;
  inboxUrl: string;
  sharedInboxUrl?: string;
  targetDomain: string;
}
export interface DeliveryPlanMeta {
  visibility: DeliveryVisibility;
  isPublicActivity: boolean;
  isPublicIndexable?: boolean;
  searchConsent?: JsonObject | null;
}
export interface DeliveryPlanV1 {
  schema: typeof DELIVERY_PLAN_SCHEMA;
  intentId: string;
  activityId: string;
  actorUri: string;
  activity: JsonObject;
  localRecipients: LocalDeliveryTarget[];
  remoteRecipients: RemoteDeliveryTarget[];
  meta: DeliveryPlanMeta;
}

export const DELIVERY_PLAN_SCHEMA = 'ap.delivery-plan.v1';
export const DELIVERY_PLAN_FIXTURE_SHA256 = '0d38040d212f781deb71fc8a62c9f4a6bef60ef977414369e9b8a41df0d1b09a';
export const DELIVERY_PLAN_JSON_SCHEMA_SHA256 = '36ca416cc862c895ca87ff00a85facdd9ad171d9e214e9d0685e4c46fef5d6af';
const VISIBILITIES = new Set(['public', 'unlisted', 'followers', 'direct']);
const PLAN_KEYS = new Set(['schema', 'intentId', 'activityId', 'actorUri', 'activity', 'localRecipients', 'remoteRecipients', 'meta']);
const LOCAL_TARGET_KEYS = new Set(['actorUri', 'dataset', 'inboxUri']);
const REMOTE_TARGET_KEYS = new Set(['actorUri', 'inboxUrl', 'sharedInboxUrl', 'targetDomain']);
const META_KEYS = new Set(['visibility', 'isPublicActivity', 'isPublicIndexable', 'searchConsent']);
export const APDM_INTENT_ID_PATTERN = /^apdm-v1-[a-f0-9]{64}$/u;
const ACTIVITYSTREAMS_NAMESPACE = 'https://www.w3.org/ns/activitystreams#';
const ADDRESSING_TERMS = new Set(['to', 'bto', 'cc', 'bcc', 'audience']);
const PUBLIC_ADDRESSES = new Set([`${ACTIVITYSTREAMS_NAMESPACE}Public`, 'as:Public', 'Public']);
// eslint-disable-next-line no-control-regex -- Deliberately match individual control or ignorable code points at this input boundary.
const UNSAFE_TOKEN_PATTERN = /[\s\u0000-\u001f\u007f]/u;

function isNonEmptyString(value: unknown): boolean {
  return typeof value === 'string' && value.length > 0;
}

function isCleanString(value: unknown): boolean {
  return isNonEmptyString(value) && !UNSAFE_TOKEN_PATTERN.test(value as string);
}

function hasOnlyKeys(value: object, allowed: Set<string>): boolean {
  return Object.keys(value).every(key => allowed.has(key));
}

function assertDenseArray(value: unknown[], label: string): void {
  for (let index = 0; index < value.length; index += 1) {
    if (!Object.prototype.hasOwnProperty.call(value, index)) {
      throw new TypeError(`Cannot ${label} sparse array`);
    }
  }
}

function parseHttpUrl(value: unknown): URL | null {
  if (!isCleanString(value)) return null;
  try {
    const parsed = new URL(value as string);
    if (!['http:', 'https:'].includes(parsed.protocol)) return null;
    if (parsed.username || parsed.password) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function parseDeliveryEndpointUrl(value: unknown): URL | null {
  const parsed = parseHttpUrl(value);
  if (!parsed || (value as string).includes('#')) return null;
  return normalizeDeliveryTargetDomain(parsed.hostname) ? parsed : null;
}

export function normalizeDeliveryTargetDomain(value: unknown): string | null {
  if (!isCleanString(value)) return null;
  const normalized = (value as string).toLowerCase().replace(/\.+$/u, '');
  return normalized.length > 0 ? normalized : null;
}

function isHttpUrl(value: unknown): boolean {
  return Boolean(parseHttpUrl(value));
}

function normalizeId(value: unknown): unknown {
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object' && !Array.isArray(value)) return (value as JsonObject).id || (value as JsonObject)['@id'] || null;
  return null;
}

function normalizeAddresses(value: unknown): string[] {
  const values: unknown[] = Array.isArray(value) ? value : [value];
  return values.map(normalizeId).filter((item): item is string => typeof item === 'string');
}

function resolveAddressingDefinition(definition: unknown, prefixes: Map<string, string>): string | null {
  const raw = typeof definition === 'string'
    ? definition
    : definition && typeof definition === 'object' && !Array.isArray(definition)
      ? (definition as JsonObject)['@id']
      : null;
  if (typeof raw !== 'string') return null;
  if (raw.startsWith(ACTIVITYSTREAMS_NAMESPACE)) {
    const term = raw.slice(ACTIVITYSTREAMS_NAMESPACE.length);
    return ADDRESSING_TERMS.has(term) ? term : null;
  }
  const separator = raw.indexOf(':');
  if (separator > 0) {
    const prefix = raw.slice(0, separator);
    const suffix = raw.slice(separator + 1);
    if (prefixes.get(prefix) === ACTIVITYSTREAMS_NAMESPACE && ADDRESSING_TERMS.has(suffix)) return suffix;
  }
  return ADDRESSING_TERMS.has(raw) ? raw : null;
}

function buildContextState(context: unknown, inherited?: ContextState): ContextState {
  const prefixes = new Map<string, string>(inherited?.prefixes || [['as', ACTIVITYSTREAMS_NAMESPACE]]);
  const aliases = new Map<string, string>(inherited?.aliases || []);
  const entries: unknown[] = Array.isArray(context) ? context : context === undefined ? [] : [context];

  for (const entry of entries) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
    for (const [key, definition] of Object.entries(entry)) {
      const raw = typeof definition === 'string'
        ? definition
        : definition && typeof definition === 'object' && !Array.isArray(definition)
          ? (definition as JsonObject)['@id']
          : null;
      if (raw === ACTIVITYSTREAMS_NAMESPACE) prefixes.set(key, ACTIVITYSTREAMS_NAMESPACE);
    }
    for (const [key, definition] of Object.entries(entry)) {
      const term = resolveAddressingDefinition(definition, prefixes);
      if (term) aliases.set(key, term);
    }
  }
  return { prefixes, aliases };
}

function canonicalAddressingTerm(key: string, state: ContextState): string | null {
  if (ADDRESSING_TERMS.has(key)) return key;
  if (key.startsWith(ACTIVITYSTREAMS_NAMESPACE)) {
    const term = key.slice(ACTIVITYSTREAMS_NAMESPACE.length);
    return ADDRESSING_TERMS.has(term) ? term : null;
  }
  const separator = key.indexOf(':');
  if (separator > 0) {
    const prefix = key.slice(0, separator);
    const suffix = key.slice(separator + 1);
    if (state.prefixes.get(prefix) === ACTIVITYSTREAMS_NAMESPACE && ADDRESSING_TERMS.has(suffix)) return suffix;
  }
  return state.aliases.get(key) || null;
}

export function addressingValues(activity: unknown, term: string): string[] {
  if (!activity || typeof activity !== 'object' || Array.isArray(activity)) return [];
  const state = buildContextState((activity as JsonObject)['@context']);
  const values: string[] = [];
  for (const [key, value] of Object.entries(activity)) {
    if (canonicalAddressingTerm(key, state) === term) values.push(...normalizeAddresses(value));
  }
  return values;
}

export function isActorFollowersAddress(value: unknown, actorUri: unknown): boolean {
  if (typeof value !== 'string' || typeof actorUri !== 'string') return false;
  try {
    const address = new URL(value);
    const actor = new URL(actorUri);
    if (actor.search || actor.hash || address.search || address.hash) return false;
    if (address.origin !== actor.origin) return false;
    const actorPath = actor.pathname.replace(/\/+$/u, '');
    const addressPath = address.pathname.replace(/\/+$/u, '');
    return addressPath === `${actorPath}/followers`;
  } catch {
    return false;
  }
}

export function determineActivityVisibility(activity: unknown): DeliveryVisibility {
  const to = addressingValues(activity, 'to');
  const cc = addressingValues(activity, 'cc');
  if (to.some(value => PUBLIC_ADDRESSES.has(value))) return 'public';
  if (cc.some(value => PUBLIC_ADDRESSES.has(value))) return 'unlisted';
  const actorUri = normalizeId((activity as JsonObject | null | undefined)?.actor);
  if (actorUri && to.some(value => isActorFollowersAddress(value, actorUri))) return 'followers';
  return 'direct';
}

export function hasSenderFollowersAudience(activity: unknown): boolean {
  const actorUri = normalizeId((activity as JsonObject | null | undefined)?.actor);
  return Boolean(actorUri && addressingValues(activity, 'audience').some(value => isActorFollowersAddress(value, actorUri)));
}

export function getExplicitConcreteRecipientUris(activity: unknown): string[] {
  const actorUri = normalizeId((activity as JsonObject | null | undefined)?.actor);
  const addresses = [...ADDRESSING_TERMS].flatMap(term => addressingValues(activity, term));
  return [...new Set(addresses.filter(value => {
    if (PUBLIC_ADDRESSES.has(value)) return false;
    if (actorUri && isActorFollowersAddress(value, actorUri)) return false;
    return true;
  }))];
}

export function containsBlindAudienceFields(value: unknown, seen = new WeakSet<object>(), inheritedContext?: ContextState): boolean {
  if (!value || typeof value !== 'object') return false;
  if (seen.has(value)) return false;
  seen.add(value);
  if (Array.isArray(value)) return value.some(item => containsBlindAudienceFields(item, seen, inheritedContext));
  const state = buildContextState((value as JsonObject)['@context'], inheritedContext);
  if (Object.keys(value).some(key => {
    const term = canonicalAddressingTerm(key, state);
    return term === 'bto' || term === 'bcc';
  })) return true;
  return Object.values(value).some(item => containsBlindAudienceFields(item, seen, state));
}

export function sanitizeDeliveryActivity(value: unknown, seen = new WeakSet<object>(), inheritedContext?: ContextState): unknown {
  if (value === null) return null;
  if (Array.isArray(value)) {
    assertDenseArray(value, 'sanitize');
    if (seen.has(value)) throw new TypeError('Cannot sanitize cyclic ActivityPub delivery payload');
    seen.add(value);
    const output = value.map(item => sanitizeDeliveryActivity(item, seen, inheritedContext));
    seen.delete(value);
    return output;
  }

  switch (typeof value) {
    case 'string':
    case 'boolean':
      return value;
    case 'number':
      if (!Number.isFinite(value)) throw new TypeError('Cannot sanitize non-finite ActivityPub delivery value');
      return value;
    case 'object': {
      const prototype = Object.getPrototypeOf(value);
      if (prototype !== Object.prototype && prototype !== null) {
        throw new TypeError('Cannot sanitize non-JSON ActivityPub delivery object');
      }
      if (seen.has(value)) throw new TypeError('Cannot sanitize cyclic ActivityPub delivery payload');
      seen.add(value);
      const state = buildContextState((value as JsonObject)['@context'], inheritedContext);
      const output: JsonObject = {};
      for (const [key, item] of Object.entries(value)) {
        const term = canonicalAddressingTerm(key, state);
        if (term === 'bto' || term === 'bcc') continue;
        // SemApps reattaches optional `capability` after persistence even when it
        // was absent, producing an own property whose value is undefined. Its
        // native remote transport serializes with JSON.stringify(), which omits
        // undefined object properties. Preserve that incumbent wire semantic
        // without weakening arrays or other unsupported JSON values below.
        if (item === undefined) continue;
        output[key] = sanitizeDeliveryActivity(item, seen, state);
      }
      seen.delete(value);
      return output;
    }
    default:
      throw new TypeError(`Cannot sanitize unsupported ${typeof value} ActivityPub delivery value`);
  }
}

function validateLocalRecipient(target: unknown): boolean {
  const t = target as JsonObject;
  return Boolean(
    target &&
      typeof target === 'object' &&
      !Array.isArray(target) &&
      hasOnlyKeys(target, LOCAL_TARGET_KEYS) &&
      isHttpUrl(t.actorUri) &&
      isCleanString(t.dataset) &&
      parseDeliveryEndpointUrl(t.inboxUri)
  );
}

function validateRemoteRecipient(target: unknown): boolean {
  const t = target as JsonObject;
  if (!(
    target &&
    typeof target === 'object' &&
    !Array.isArray(target) &&
    hasOnlyKeys(target, REMOTE_TARGET_KEYS) &&
    isHttpUrl(t.actorUri) &&
    parseDeliveryEndpointUrl(t.inboxUrl) &&
    (t.sharedInboxUrl === undefined || parseDeliveryEndpointUrl(t.sharedInboxUrl)) &&
    isCleanString(t.targetDomain)
  )) return false;

  const deliveryUrl = t.sharedInboxUrl || t.inboxUrl;
  const parsed = parseDeliveryEndpointUrl(deliveryUrl);
  const expectedDomain = parsed && normalizeDeliveryTargetDomain(parsed.hostname);
  return Boolean(expectedDomain && t.targetDomain === expectedDomain);
}

export function canonicalize(value: unknown): string {
  if (value === null) return 'null';
  if (Array.isArray(value)) {
    assertDenseArray(value, 'canonicalize');
    return `[${value.map(canonicalize).join(',')}]`;
  }

  switch (typeof value) {
    case 'string':
    case 'boolean':
      return JSON.stringify(value);
    case 'number':
      if (!Number.isFinite(value)) throw new TypeError('Cannot canonicalize non-finite number');
      return JSON.stringify(value);
    case 'object': {
      const prototype = Object.getPrototypeOf(value);
      if (prototype !== Object.prototype && prototype !== null) {
        throw new TypeError('Cannot canonicalize non-JSON object');
      }
      return `{${Object.keys(value)
        .sort()
        .map(key => `${JSON.stringify(key)}:${canonicalize((value as JsonObject)[key])}`)
        .join(',')}}`;
    }
    default:
      throw new TypeError(`Cannot canonicalize unsupported ${typeof value} value`);
  }
}

export function computeDeliveryPlanIntentId({ activityId, actorUri, localRecipientUris = [], remoteRecipientUris = [] }: DeliveryPlanIntentInput): string {
  const material = canonicalize({
    schema: DELIVERY_PLAN_SCHEMA,
    activityId,
    actorUri,
    localRecipientUris: [...new Set(localRecipientUris)].sort(),
    remoteRecipientUris: [...new Set(remoteRecipientUris)].sort()
  });
  return `apdm-v1-${crypto.createHash('sha256').update(material).digest('hex')}`;
}

function hasDuplicate(values: unknown[]): boolean {
  return new Set(values).size !== values.length;
}

function validateSemanticInvariants(plan: DeliveryPlanV1): boolean {
  const embeddedActivityId = normalizeId(plan.activity.id || plan.activity['@id']);
  const embeddedActorUri = normalizeId(plan.activity.actor);
  if (embeddedActivityId !== plan.activityId || embeddedActorUri !== plan.actorUri) return false;
  if (containsBlindAudienceFields(plan.activity)) return false;
  if (hasSenderFollowersAudience(plan.activity)) return false;

  const expectedVisibility = determineActivityVisibility(plan.activity);
  if (plan.meta.visibility !== expectedVisibility) return false;
  const expectedPublic = expectedVisibility === 'public' || expectedVisibility === 'unlisted';
  if (plan.meta.isPublicActivity !== expectedPublic) return false;
  if (plan.meta.isPublicIndexable === true && !expectedPublic) return false;

  const localUris = plan.localRecipients.map(target => target.actorUri);
  const remoteUris = plan.remoteRecipients.map(target => target.actorUri);
  if (hasDuplicate(localUris) || hasDuplicate(remoteUris)) return false;
  const localSet = new Set(localUris);
  if (remoteUris.some(uri => localSet.has(uri))) return false;

  const plannedRecipients = new Set([...localUris, ...remoteUris]);
  const explicitRecipients = getExplicitConcreteRecipientUris(plan.activity);
  if (explicitRecipients.some(uri => !plannedRecipients.has(uri))) return false;

  const expectedIntentId = computeDeliveryPlanIntentId({
    activityId: plan.activityId,
    actorUri: plan.actorUri,
    localRecipientUris: localUris,
    remoteRecipientUris: remoteUris
  });
  return plan.intentId === expectedIntentId;
}

export function validateDeliveryPlanV1(input: unknown): boolean {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return false;
  const plan = input as DeliveryPlanV1;
  if (!hasOnlyKeys(plan, PLAN_KEYS)) return false;
  if (plan.schema !== DELIVERY_PLAN_SCHEMA) return false;
  if (!APDM_INTENT_ID_PATTERN.test(plan.intentId || '')) return false;
  if (!isHttpUrl(plan.activityId) || !isHttpUrl(plan.actorUri)) return false;
  if (!plan.activity || typeof plan.activity !== 'object' || Array.isArray(plan.activity)) return false;
  if (!Array.isArray(plan.localRecipients) || !plan.localRecipients.every(validateLocalRecipient)) return false;
  if (!Array.isArray(plan.remoteRecipients) || !plan.remoteRecipients.every(validateRemoteRecipient)) return false;
  if (!plan.meta || typeof plan.meta !== 'object' || Array.isArray(plan.meta)) return false;
  if (!hasOnlyKeys(plan.meta, META_KEYS)) return false;
  if (!VISIBILITIES.has(plan.meta.visibility)) return false;
  if (typeof plan.meta.isPublicActivity !== 'boolean') return false;
  if (plan.meta.isPublicIndexable !== undefined && typeof plan.meta.isPublicIndexable !== 'boolean') return false;
  if (
    plan.meta.searchConsent !== undefined &&
    plan.meta.searchConsent !== null &&
    (typeof plan.meta.searchConsent !== 'object' || Array.isArray(plan.meta.searchConsent))
  ) {
    return false;
  }
  return validateSemanticInvariants(plan);
}

export function deliveryPlanFingerprint(value: unknown): string {
  return crypto.createHash('sha256').update(canonicalize(value)).digest('hex');
}
