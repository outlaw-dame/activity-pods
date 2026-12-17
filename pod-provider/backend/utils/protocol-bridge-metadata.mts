/**
 * The protocol bridge metadata the fedify-sidecar attaches to an activity it projected from an ATProto commit
 * of one of our own users (ActivityPubBridgeMetadata in the sidecar's src/protocol-bridge/events). ActivityPub
 * and ATProto are both first-class here: the same post exists on both networks under one identity, and this
 * metadata only records which network the user wrote it on, so that the sidecar does not send the Pod's copy
 * back to the network it came from.
 */

export type ProtocolName = 'activitypub' | 'atproto';

export interface ProtocolBridgeProvenance {
  originProtocol: ProtocolName;
  originEventId: string;
  originAccountId?: string | null;
  mirroredFromCanonicalIntentId?: string | null;
  projectionMode: 'native' | 'mirrored';
}

export interface ProtocolBridgeMetadata {
  canonicalIntentId: string;
  sourceProtocol: ProtocolName;
  provenance: ProtocolBridgeProvenance;
  activityPubHints?: { noteLinkPreviewUrls?: string[] };
}

const PROTOCOLS = new Set<string>(['activitypub', 'atproto']);
const PROJECTION_MODES = new Set<string>(['native', 'mirrored']);
export const MAX_INTENT_ID_LENGTH = 512;
const MAX_EVENT_ID_LENGTH = 2048;
const MAX_ACCOUNT_ID_LENGTH = 512;
const MAX_PREVIEW_URLS = 4;
const MAX_URL_LENGTH = 2048;

// No control characters, so that the value is safe in logs and Redis keys.
// eslint-disable-next-line no-control-regex
const CONTROL_CHARACTERS = /[\u0000-\u001f\u007f]/;

function boundedString(value: unknown, max: number): string | null {
  if (typeof value !== 'string') return null;
  if (value.length === 0 || value.length > max || value.trim() !== value) return null;
  if (CONTROL_CHARACTERS.test(value)) return null;
  return value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function isHttpUrl(value: string) {
  try {
    const { protocol } = new URL(value);
    return protocol === 'https:' || protocol === 'http:';
  } catch {
    return false;
  }
}

/**
 * A copy of the bridge metadata holding only the fields of the contract, each checked and bounded, or null
 * when a required field is missing or malformed. Unknown fields are dropped.
 */
export function sanitizeProtocolBridge(value: unknown): ProtocolBridgeMetadata | null {
  if (!isRecord(value)) return null;
  const canonicalIntentId = boundedString(value.canonicalIntentId, MAX_INTENT_ID_LENGTH);
  const sourceProtocol = typeof value.sourceProtocol === 'string' && PROTOCOLS.has(value.sourceProtocol)
    ? (value.sourceProtocol as ProtocolName)
    : null;
  const provenance = value.provenance;
  if (!canonicalIntentId || !sourceProtocol || !isRecord(provenance)) return null;

  const originProtocol = typeof provenance.originProtocol === 'string' && PROTOCOLS.has(provenance.originProtocol)
    ? (provenance.originProtocol as ProtocolName)
    : null;
  const originEventId = boundedString(provenance.originEventId, MAX_EVENT_ID_LENGTH);
  const projectionMode = typeof provenance.projectionMode === 'string' && PROJECTION_MODES.has(provenance.projectionMode)
    ? (provenance.projectionMode as 'native' | 'mirrored')
    : null;
  if (!originProtocol || !originEventId || !projectionMode) return null;

  const clean: ProtocolBridgeMetadata = {
    canonicalIntentId,
    sourceProtocol,
    provenance: { originProtocol, originEventId, projectionMode }
  };
  for (const key of ['originAccountId', 'mirroredFromCanonicalIntentId'] as const) {
    const raw = provenance[key];
    if (raw === null) clean.provenance[key] = null;
    else if (raw !== undefined) {
      const bounded = boundedString(raw, key === 'originAccountId' ? MAX_ACCOUNT_ID_LENGTH : MAX_INTENT_ID_LENGTH);
      if (!bounded) return null;
      clean.provenance[key] = bounded;
    }
  }

  const hints = value.activityPubHints;
  if (isRecord(hints) && Array.isArray(hints.noteLinkPreviewUrls)) {
    const urls = hints.noteLinkPreviewUrls
      .map(url => boundedString(url, MAX_URL_LENGTH))
      .filter((url): url is string => Boolean(url) && isHttpUrl(url as string))
      .slice(0, MAX_PREVIEW_URLS);
    if (urls.length > 0) clean.activityPubHints = { noteLinkPreviewUrls: urls };
  }
  return clean;
}

/** What the receive endpoint puts in the meta of its activitypub.outbox.post call. */
export interface ProtocolBridgePostMeta {
  protocolBridge?: unknown;
  protocolBridgeActorUri?: unknown;
  protocolBridgeActivityType?: unknown;
}

function idOf(value: unknown): string | null {
  if (typeof value === 'string') return value;
  if (isRecord(value)) {
    const id = value.id ?? value['@id'];
    return typeof id === 'string' ? id : null;
  }
  return null;
}

function typesOf(value: unknown): string[] {
  if (!isRecord(value)) return [];
  const type = value.type ?? value['@type'];
  return (Array.isArray(type) ? type : [type]).filter((t): t is string => typeof t === 'string');
}

/**
 * The bridge metadata of an activity the outbox just posted, or null.
 *
 * Moleculer copies a caller's meta into every context below it, so the meta the receive endpoint gave
 * activitypub.outbox.post also reaches anything that outbox.post causes further down, such as an activity
 * another Pod's inbox posts in reply within the same call chain. The metadata is therefore only taken for the
 * activity it was given with: the same actor and the same activity type the endpoint posted.
 */
export function bridgeForPostedActivity(meta: unknown, activity: unknown): ProtocolBridgeMetadata | null {
  if (!isRecord(meta) || !isRecord(activity)) return null;
  const { protocolBridge, protocolBridgeActorUri, protocolBridgeActivityType } = meta as ProtocolBridgePostMeta;
  if (protocolBridge === undefined || protocolBridge === null) return null;
  const bridge = sanitizeProtocolBridge(protocolBridge);
  if (!bridge) return null;
  if (typeof protocolBridgeActorUri !== 'string' || idOf(activity.actor) !== protocolBridgeActorUri) return null;
  if (typeof protocolBridgeActivityType !== 'string' || !typesOf(activity).includes(protocolBridgeActivityType)) {
    return null;
  }
  return bridge;
}
