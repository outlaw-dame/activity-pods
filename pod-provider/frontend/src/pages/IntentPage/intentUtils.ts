const CLOSE_TOKEN = '(close)';
const MAX_PARAM_LENGTH = 4096;
const PUBLIC_URI = 'https://www.w3.org/ns/activitystreams#Public';
const INTENT_TYPES = new Set(['Follow', 'Announce', 'Create', 'Object']);
const URL_PARAMS = new Set(['object', 'attachment', 'tag', 'describes']);
const CREATE_PARAMS = new Set([
  'type',
  'name',
  'summary',
  'content',
  'attachment',
  'tag',
  'startTime',
  'endTime',
  'describes'
]);

/** The query parameters an intent kept, by name ('object', 'content', 'on-success'...). */
export type IntentParams = Record<string, string>;

export type ParsedIntent =
  | { ok: false; error: string; params?: undefined }
  | { ok: true; params: IntentParams; error?: undefined };

export interface IntentActivity {
  type: string;
  actor: string;
  object: unknown;
  to?: string;
  cc?: string[];
}

export type WorkflowAction = { kind: 'none' } | { kind: 'close' } | { kind: 'confirm-navigation'; target: string };

export function isAbsoluteHttpUrl(value: unknown): value is string {
  if (typeof value !== 'string' || value.length === 0 || value.length > MAX_PARAM_LENGTH) return false;
  try {
    const parsed = new URL(value);
    return (
      (parsed.protocol === 'http:' || parsed.protocol === 'https:') && parsed.username === '' && parsed.password === ''
    );
  } catch {
    return false;
  }
}

export function parseIntentSearch(type: string, searchParams: URLSearchParams): ParsedIntent {
  if (!INTENT_TYPES.has(type)) return { ok: false, error: 'Unsupported Activity Intent' };

  const params: IntentParams = {};
  for (const [key, value] of searchParams.entries()) {
    if (value.length > MAX_PARAM_LENGTH) return { ok: false, error: `Parameter "${key}" is too long` };
    if (value.length === 0) continue;
    if (key === 'on-success' || key === 'on-cancel') {
      if (value !== CLOSE_TOKEN && !isAbsoluteHttpUrl(value)) {
        return { ok: false, error: `Invalid ${key} workflow target` };
      }
      params[key] = value;
      continue;
    }

    const allowed = type === 'Create' ? CREATE_PARAMS.has(key) : key === 'object';
    if (!allowed) continue;
    if (URL_PARAMS.has(key) && !isAbsoluteHttpUrl(value)) {
      return { ok: false, error: `Invalid URL for parameter "${key}"` };
    }
    params[key] = value;
  }

  if (type !== 'Create' && !params.object) {
    return { ok: false, error: 'Missing required parameter "object"' };
  }
  return { ok: true, params };
}

function followersCollection(actor: string) {
  return `${actor.replace(/\/+$/, '')}/followers`;
}

export function buildIntentActivity(
  type: string,
  params: IntentParams,
  actor: unknown,
  options: { followRecipient?: unknown } = {}
): IntentActivity | null {
  if (!actor || typeof actor !== 'string') throw new Error('Authenticated outbox owner is unavailable');
  if (type === 'Object') return null;

  if (type === 'Follow') {
    const recipient = options.followRecipient;
    if (!isAbsoluteHttpUrl(recipient)) {
      throw new Error('Follow target has not been resolved to a deliverable actor');
    }
    return {
      type: 'Follow',
      actor,
      // Keep the requested followable resource as the semantic Follow object.
      object: params.object,
      // SemApps recipient discovery needs the owning actor here. For an actor
      // target this is the same URI; for a Note/other followable object it is
      // the attributedTo actor resolved by the backend followable service.
      to: recipient
    };
  }

  const publicRecipients = {
    to: PUBLIC_URI,
    cc: [followersCollection(actor)]
  };

  if (type === 'Create') {
    // This is an already-formed Create Activity rather than a bare object for
    // SemApps to wrap, so retain authorship explicitly on the embedded object.
    const object: Record<string, string | string[]> = { type: params.type || 'Note', attributedTo: actor };
    for (const key of CREATE_PARAMS) {
      if (key === 'type') continue;
      if (params[key] !== undefined && params[key] !== '') object[key] = params[key];
    }
    // Receivers derive a created object's visibility from its own addressing,
    // and SemApps does not copy the Create audience onto the object. Address
    // the object exactly like its Create, as the backend Create builders do.
    object.to = publicRecipients.to;
    object.cc = [...publicRecipients.cc];
    return {
      type: 'Create',
      actor,
      object,
      ...publicRecipients
    };
  }

  if (type === 'Announce') {
    return {
      type: 'Announce',
      actor,
      object: params.object,
      ...publicRecipients
    };
  }

  throw new Error(`Unsupported executable Activity Intent: ${type}`);
}

export function getWorkflowAction(params: IntentParams | undefined, outcome: 'success' | 'cancel'): WorkflowAction {
  const key = outcome === 'success' ? 'on-success' : 'on-cancel';
  const target = params?.[key];
  if (!target) return { kind: 'none' };
  if (target === CLOSE_TOKEN) return { kind: 'close' };
  if (isAbsoluteHttpUrl(target)) return { kind: 'confirm-navigation', target };
  return { kind: 'none' };
}

export { CLOSE_TOKEN, MAX_PARAM_LENGTH, PUBLIC_URI };
