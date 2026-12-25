import crypto from 'crypto';
import net from 'net';
import nodeFetch from 'node-fetch';
import type { Response } from 'node-fetch';
import moleculer from 'moleculer';
import moleculerWeb from 'moleculer-web';
import { MIME_TYPES } from '@semapps/mime-types';
import { guardedWebAgent, requestDeadline } from '../utils/oauth-http.mts';
import { podDatasetOf } from '../utils/pod-dataset-of.mts';
import { isOnThisProvider, providerBaseUrl } from '../lib/local-account.mts';

/**
 * moleculer-web's errors, as the route hook uses them. Its declarations give UnAuthorizedError two parameters;
 * the hook passes a third, which the constructor ignores.
 */
interface WebErrorsUsed {
  UnAuthorizedError: new (type: string, data: unknown, message: string) => Error;
  ERR_INVALID_TOKEN: string;
}

const { MoleculerError } = moleculer.Errors;
const { Errors: WebErrors } = moleculerWeb as unknown as { Errors: WebErrorsUsed };

// Most inboxes one batched inbound delivery may name (apdm.inbound-batch accepts up to 2,000).
const MAX_BATCH_INBOXES = 1000;

// ---------------------------------------------------------------------------
// Media resolution helpers (inline — these run inside the activity-pods
// process; the fedify-sidecar bridge clients POST mediaUrl here and expect
// back { mediaUrl, mimeType, bytesBase64, size }).
// ---------------------------------------------------------------------------

const ATTACHMENT_ACCEPT_HEADER = [
  'video/mp4',
  'video/webm',
  'video/quicktime',
  'image/avif',
  'image/webp',
  'image/png',
  'image/jpeg',
  'image/gif',
  'video/*;q=0.9',
  'image/*;q=0.8',
  '*/*;q=0.1'
].join(', ');

const PROFILE_ACCEPT_HEADER = [
  'image/avif',
  'image/webp',
  'image/png',
  'image/jpeg',
  'image/gif',
  'image/*;q=0.8',
  '*/*;q=0.1'
].join(', ');

const ALLOWED_ATTACHMENT_MIME_TYPES = new Set([
  'image/jpeg',
  'image/png',
  'image/gif',
  'image/webp',
  'video/mp4',
  'video/webm',
  'video/quicktime'
]);

const ALLOWED_PROFILE_MIME_TYPES = new Set(['image/jpeg', 'image/png', 'image/gif', 'image/webp']);

/** An error of a media fetch, with the code and HTTP status the endpoints answer. */
type MediaError = Error & { code?: string; statusCode?: number };
/** Picks the MIME type of fetched media from its Content-Type header and its sniffed type. */
type ChooseMimeType = (headerMime: string | null, sniffedMime: string | null) => string | null;
/** What a media fetch is asked for. */
interface MediaFetchOptions {
  mediaUrl: string;
  acceptHeader: string;
  maxBytes: number;
  sniffFn: (buf: Buffer) => string | null;
  chooseMimeFn: ChooseMimeType;
  label: string;
}
/** An error as node-fetch, the guarded agent or a Moleculer call throws it. */
interface ErrorLike {
  message?: string;
  code?: unknown;
  type?: unknown;
  reason?: unknown;
}

/** Parse a Content-Length header value into a number, or null. */
function parseContentLengthHeader(value: string | null) {
  if (typeof value !== 'string' || !value.trim()) return null;
  const n = Number.parseInt(value, 10);
  return Number.isFinite(n) && n >= 0 ? n : null;
}

/** Normalise a Content-Type header to a bare MIME type string. */
function normalizeMimeTypeHeader(value: string | null) {
  if (typeof value !== 'string' || !value.trim()) return null;
  return (value.split(';')[0] as string).trim().toLowerCase();
}

/** Choose the canonical MIME type from header + sniffed values. */
function chooseAttachmentMimeType(headerMime: string | null, sniffedMime: string | null) {
  if (sniffedMime && headerMime && headerMime !== 'application/octet-stream' && sniffedMime !== headerMime) {
    return null; // mismatch → reject
  }
  const candidate = sniffedMime || headerMime;
  if (!candidate || !ALLOWED_ATTACHMENT_MIME_TYPES.has(candidate)) return null;
  return candidate;
}

function chooseProfileMimeType(headerMime: string | null, sniffedMime: string | null) {
  if (sniffedMime && headerMime && sniffedMime !== headerMime) return null;
  const candidate = sniffedMime || headerMime;
  if (!candidate || !ALLOWED_PROFILE_MIME_TYPES.has(candidate)) return null;
  return candidate;
}

/** Magic-byte MIME sniffing for images and common video containers. */
function sniffMediaMimeType(buf: Buffer) {
  const b = buf;
  // JPEG
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'image/jpeg';
  // PNG
  if (
    b.length >= 8 &&
    b[0] === 0x89 &&
    b[1] === 0x50 &&
    b[2] === 0x4e &&
    b[3] === 0x47 &&
    b[4] === 0x0d &&
    b[5] === 0x0a &&
    b[6] === 0x1a &&
    b[7] === 0x0a
  )
    return 'image/png';
  // GIF
  if (b.length >= 6) {
    const sig = b.subarray(0, 6).toString('ascii');
    if (sig === 'GIF87a' || sig === 'GIF89a') return 'image/gif';
  }
  // WebP
  if (b.length >= 12 && b.subarray(0, 4).toString('ascii') === 'RIFF' && b.subarray(8, 12).toString('ascii') === 'WEBP')
    return 'image/webp';
  // MP4 / QuickTime (ftyp box)
  if (b.length >= 12 && b.subarray(4, 8).toString('ascii') === 'ftyp') {
    const brand = b.subarray(8, 12).toString('ascii');
    return brand === 'qt  ' ? 'video/quicktime' : 'video/mp4';
  }
  // WebM
  if (b.length >= 4 && b[0] === 0x1a && b[1] === 0x45 && b[2] === 0xdf && b[3] === 0xa3) return 'video/webm';
  return null;
}

function sniffImageMimeType(buf: Buffer) {
  const b = buf;
  if (b.length >= 3 && b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) return 'image/jpeg';
  if (
    b.length >= 8 &&
    b[0] === 0x89 &&
    b[1] === 0x50 &&
    b[2] === 0x4e &&
    b[3] === 0x47 &&
    b[4] === 0x0d &&
    b[5] === 0x0a &&
    b[6] === 0x1a &&
    b[7] === 0x0a
  )
    return 'image/png';
  if (b.length >= 6) {
    const sig = b.subarray(0, 6).toString('ascii');
    if (sig === 'GIF87a' || sig === 'GIF89a') return 'image/gif';
  }
  if (b.length >= 12 && b.subarray(0, 4).toString('ascii') === 'RIFF' && b.subarray(8, 12).toString('ascii') === 'WEBP')
    return 'image/webp';
  return null;
}

/**
 * Fetch a remote media URL and return { mediaUrl, mimeType, bytesBase64, size }.
 * Throws with { code, statusCode } on failure.
 */
const MAX_MEDIA_REDIRECTS = 3;
const MEDIA_FETCH_TIMEOUT_MS = 20_000;

function clampMaxBytes(requested: unknown, limit: number) {
  const value = Number(requested);
  return Number.isFinite(value) && value > 0 ? Math.min(Math.floor(value), limit) : limit;
}

function isLocalDevelopmentUrl(mediaUrl: string) {
  try {
    const { protocol, hostname } = new URL(mediaUrl);
    return protocol === 'http:' && (hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '[::1]');
  } catch {
    return false;
  }
}

async function fetchRemoteMedia(options: MediaFetchOptions) {
  // One deadline for headers and body; on every early exit the unread body's
  // connection is closed instead of being left on the shared agent.
  const deadline = requestDeadline(MEDIA_FETCH_TIMEOUT_MS);
  const state: { response: Response | undefined } = { response: undefined };
  try {
    return await fetchRemoteMediaWith(options, deadline.signal, state);
  } finally {
    deadline.release(state.response);
  }
}

async function fetchRemoteMediaWith(
  { mediaUrl, acceptHeader, maxBytes, sniffFn, chooseMimeFn, label }: MediaFetchOptions,
  signal: AbortSignal,
  state: { response: Response | undefined }
) {
  let response: Response;
  try {
    // Remote media: every address of every redirect hop must be public
    // (guardedWebAgent is asked again for each hop), at most 3 hops, and the
    // body is cut off at maxBytes while it streams in. Only the explicit
    // localhost development URLs normalizeMediaUrl allows skip the guard.
    response = await nodeFetch(mediaUrl, {
      method: 'GET',
      headers: { Accept: acceptHeader },
      follow: MAX_MEDIA_REDIRECTS,
      timeout: MEDIA_FETCH_TIMEOUT_MS,
      signal,
      size: maxBytes + 1,
      ...(isLocalDevelopmentUrl(mediaUrl) ? {} : { agent: guardedWebAgent })
    });
    state.response = response;
  } catch (err) {
    const blocked =
      (err as ErrorLike | null | undefined)?.code === 'UNSAFE_TARGET' ||
      (err as ErrorLike | null | undefined)?.reason === 'private_address';
    const e: MediaError = new Error(
      `Failed to fetch remote ${label}: ${(err as ErrorLike | null | undefined)?.message || String(err)}`
    );
    e.code = blocked ? 'resolution_failed' : 'upstream_unavailable';
    e.statusCode = blocked ? 422 : 503;
    throw e;
  }

  if (response.status === 404) {
    const e: MediaError = new Error(`Remote ${label} could not be resolved.`);
    e.code = 'not_found';
    e.statusCode = 404;
    throw e;
  }

  if (!response.ok) {
    const transient = response.status === 429 || response.status >= 500;
    const e: MediaError = new Error(`Remote ${label} lookup returned HTTP ${response.status}.`);
    e.code = transient ? 'upstream_unavailable' : 'resolution_failed';
    e.statusCode = transient ? 503 : 502;
    throw e;
  }

  const declaredLength = parseContentLengthHeader(response.headers.get('content-length'));
  if (declaredLength != null && declaredLength > maxBytes) {
    const e: MediaError = new Error(`Remote ${label} exceeded ${maxBytes} bytes.`);
    e.code = 'payload_too_large';
    e.statusCode = 422;
    throw e;
  }

  let bytes: Buffer;
  try {
    bytes = await response.buffer();
  } catch (err) {
    const tooLarge = (err as ErrorLike | null | undefined)?.type === 'max-size';
    const e: MediaError = new Error(
      tooLarge ? `Remote ${label} exceeded ${maxBytes} bytes.` : `Remote ${label} could not be read.`
    );
    e.code = tooLarge ? 'payload_too_large' : 'upstream_unavailable';
    e.statusCode = tooLarge ? 422 : 503;
    throw e;
  }

  if (bytes.byteLength === 0) {
    const e: MediaError = new Error(`Remote ${label} response was empty.`);
    e.code = 'invalid_media';
    e.statusCode = 422;
    throw e;
  }

  if (bytes.byteLength > maxBytes) {
    const e: MediaError = new Error(`Remote ${label} exceeded ${maxBytes} bytes.`);
    e.code = 'payload_too_large';
    e.statusCode = 422;
    throw e;
  }

  const headerMime = normalizeMimeTypeHeader(response.headers.get('content-type'));
  const sniffedMime = sniffFn(bytes);
  const mimeType = chooseMimeFn(headerMime, sniffedMime);

  if (!mimeType) {
    const e: MediaError = new Error(`Remote ${label} has an unsupported or mismatched MIME type.`);
    e.code = 'unsupported_media_type';
    e.statusCode = 415;
    throw e;
  }

  return {
    mediaUrl,
    mimeType,
    bytesBase64: bytes.toString('base64'),
    size: bytes.byteLength
  };
}

const RECIPIENT_FIELDS = ['to', 'cc', 'bto', 'bcc'];

/**
 * Activity types resolve-activity answers for (ActivityStreams 2.0 Activity and IntransitiveActivity types, and the
 * extension activities this provider stores).
 */
const ACTIVITY_TYPES = new Set([
  'Accept', 'Add', 'Announce', 'Arrive', 'Block', 'Create', 'Delete', 'Dislike', 'Flag', 'Follow', 'Ignore', 'Invite',
  'Join', 'Leave', 'Like', 'Listen', 'Move', 'Offer', 'Question', 'Read', 'Reject', 'Remove', 'TentativeAccept',
  'TentativeReject', 'Travel', 'Undo', 'Update', 'View', 'EmojiReact', 'QuoteRequest'
]);
const MAX_RESOLVE_URI_LENGTH = 2048;

// Limit concurrent remote actor resolution to avoid overwhelming the remote-fetch pool
const MAX_CONCURRENT_RESOLUTIONS = 10;

/** An activity, as the actions and the methods read it. */
type Activity = Record<string, unknown> & { id?: unknown; type?: unknown; actor?: unknown };
/** A delivery to a remote server, as resolveOutbound answers it. */
interface Delivery {
  actor: string;
  targetDomain: string;
  recipients: string[];
  sharedInbox?: string;
}
/** A remote actor, as activitypub.actor.get answers it. */
interface ActorDocument {
  inbox?: string;
  endpoints?: { sharedInbox?: string };
}
/** The result of one inbox of a batched inbound delivery. */
interface InboxResult {
  targetInbox: string;
  status: number;
  error?: string;
  benchmarkAccepted?: boolean;
  reason?: string;
}
/** The parameters of the actions. */
interface BridgeParams {
  targetInbox?: unknown;
  targetInboxes?: unknown;
  activity?: Activity;
  verifiedActorUri?: unknown;
  receivedAt?: unknown;
  remoteIp?: unknown;
  benchmark?: unknown;
  actorUri?: unknown;
  activityId?: unknown;
  expectedActorUri?: unknown;
  mediaUrl?: unknown;
  maxBytes?: unknown;
}
/** Options of a Moleculer call, as the service passes them. */
interface CallOptions {
  meta: Record<string, unknown>;
}
/** The parts of a Moleculer Context the actions and the methods use. */
interface BridgeContext {
  params?: BridgeParams;
  meta: { $statusCode?: number; $responseHeaders?: Record<string, string> };
  call: <T = unknown>(action: string, params: Record<string, unknown>, opts?: CallOptions) => Promise<T>;
}
/** An HTTP request, as the route hook reads it. */
interface RouteRequest {
  headers: Record<string, string | undefined>;
}
/** What receiveInboundBatch delivers. */
interface BatchInput {
  targetInboxes: unknown[];
  activity: Activity;
  verifiedActorUri: string;
  remoteIp: string;
  benchmarkMode: boolean;
}
/** The parts of the service the actions, the methods and started() use. */
interface BridgeServiceThis {
  settings: {
    auth: { bearerToken: string };
    routePath: string;
    maxRecipientUris: number;
    maxDeliveries: number;
    maxActivityBytes: number;
    localInboxOrigins: string;
    baseUrl: string;
  };
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  logger: {
    info: (message: string, details?: Record<string, unknown>) => void;
    warn: (message: string, details?: Record<string, unknown>) => void;
    error: (message: string, details?: Record<string, unknown>) => void;
  };
  isMissingInboxOwnerError: (err: ErrorLike | null | undefined) => boolean;
  parseBooleanLike: (value: unknown) => boolean;
  extractActivityActorUri: (activity: Activity) => string | null;
  hashRemoteIp: (remoteIp: string) => string;
  getAllowedInboxOrigins: () => Set<string>;
  receiveInboundBatch: (ctx: BridgeContext, input: BatchInput) => Promise<unknown>;
  receiveSharedInbox: (
    ctx: BridgeContext,
    input: { activity: Activity; verifiedActorUri: string; remoteIp: string }
  ) => Promise<unknown>;
  normalizeTrustedInboxUrl: (value: unknown) => string | null;
  parseBearerToken: (authHeader: string) => string | null;
  safeTokenEquals: (expected: string, provided: string | null) => boolean;
  normalizeMediaUrl: (value: unknown) => string | null;
  normalizeAbsoluteUrl: (value: unknown, fieldName: string) => string;
  extractRecipientUris: (activity: Activity) => string[];
  resolveRemoteDeliveries: (ctx: BridgeContext, recipientUris: string[]) => Promise<Delivery[]>;
  normalizeOptionalAbsoluteUrl: (value: unknown) => string | undefined;
  isFollowActivity: (activity: Activity) => boolean;
  resolveFollowDeliveries: (ctx: BridgeContext, actorUri: string, activity: Activity) => Promise<Delivery[]>;
  isLikelyLocalDelivery: (actorUri: string, delivery: Delivery) => boolean;
}

export const InternalActivityPubBridgeApiService = {
  name: 'internal-activitypub-bridge-api',

  dependencies: ['api', 'activitypub.actor', 'followable'],

  settings: {
    auth: {
      // Only the sidecar -> ActivityPods credential. SIDECAR_TOKEN authenticates
      // the opposite direction and INTERNAL_API_TOKEN is a legacy alias: neither
      // is accepted here.
      bearerToken: process.env.ACTIVITYPODS_TOKEN || ''
    },
    routePath: '/api/internal/activitypub-bridge',
    maxRecipientUris: Number(process.env.AP_BRIDGE_MAX_RECIPIENT_URIS || 1000),
    maxDeliveries: Number(process.env.AP_BRIDGE_MAX_DELIVERIES || 500),
    maxActivityBytes: Number(process.env.AP_BRIDGE_MAX_ACTIVITY_BYTES || 262144),
    localInboxOrigins: String(process.env.AP_BRIDGE_LOCAL_INBOX_ORIGINS || ''),
    baseUrl: process.env.SEMAPPS_HOME_URL || ''
  },

  async started(this: BridgeServiceThis) {
    const bearerToken = this.settings.auth.bearerToken;

    if (!bearerToken) {
      this.logger.warn('[ActivityPubBridgeApi] No internal bearer token configured; all requests will be rejected');
      if (process.env.SIDECAR_TOKEN || process.env.INTERNAL_API_TOKEN) {
        this.logger.warn(
          '[ActivityPubBridgeApi] SIDECAR_TOKEN / INTERNAL_API_TOKEN are no longer accepted by the bridge: ' +
            'set ACTIVITYPODS_TOKEN to the value the sidecar sends'
        );
      }
    }

    await this.broker.call('api.addRoute', {
      route: {
        name: 'activitypub-bridge-internal',
        path: this.settings.routePath,
        authorization: false,
        authentication: false,
        bodyParsers: { json: { strict: false, limit: '512kb' } },
        onBeforeCall: (ctx: BridgeContext, route: unknown, req: RouteRequest) => {
          const authHeader = (req.headers.authorization || req.headers.Authorization || '').trim();
          const token = this.parseBearerToken(authHeader);
          if (!this.safeTokenEquals(bearerToken, token)) {
            throw new WebErrors.UnAuthorizedError(WebErrors.ERR_INVALID_TOKEN, null, 'Unauthorized');
          }
          ctx.meta.$responseHeaders = {
            ...(ctx.meta.$responseHeaders || {}),
            'Cache-Control': 'no-store',
            Pragma: 'no-cache',
            'X-Content-Type-Options': 'nosniff',
            'X-Frame-Options': 'DENY'
          };
        },
        aliases: {
          'POST /resolve-outbound': 'internal-activitypub-bridge-api.resolveOutbound',
          'POST /resolve-activity': 'internal-activitypub-bridge-api.resolveActivity',
          'POST /resolve-media': 'internal-activitypub-bridge-api.resolveMedia',
          'POST /resolve-profile-media': 'internal-activitypub-bridge-api.resolveProfileMedia',
          'POST /inbox/receive': 'internal-activitypub-bridge-api.receiveInbound'
        }
      },
      toBottom: false
    });

    this.logger.info(
      '[ActivityPubBridgeApi] Internal routes registered under /api/internal/activitypub-bridge: resolve-outbound, resolve-activity, resolve-media, resolve-profile-media, inbox/receive'
    );
  },

  actions: {
    receiveInbound: {
      async handler(this: BridgeServiceThis, ctx: BridgeContext) {
        const {
          targetInbox,
          targetInboxes,
          activity,
          verifiedActorUri,
          receivedAt,
          remoteIp,
          benchmark
        }: BridgeParams = ctx.params || {};
        const benchmarkMode = this.parseBooleanLike(benchmark);

        // A batch (targetInboxes) is one activity delivered to several local inboxes; each inbox gets
        // its own result so the sidecar can acknowledge, retry or drop each delivery on its own.
        const batch = Array.isArray(targetInboxes);
        if (batch && (targetInboxes.length === 0 || targetInboxes.length > MAX_BATCH_INBOXES)) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: `targetInboxes must hold 1 to ${MAX_BATCH_INBOXES} inbox URLs` };
        }
        const normalizedTargetInbox = batch ? null : this.normalizeTrustedInboxUrl(targetInbox);
        if (!batch && !normalizedTargetInbox) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'targetInbox must be a trusted local inbox URL' };
        }
        if (!activity || typeof activity !== 'object' || Array.isArray(activity)) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'activity is required' };
        }
        const activityBytes = Buffer.byteLength(JSON.stringify(activity), 'utf8');
        if (activityBytes > this.settings.maxActivityBytes) {
          ctx.meta.$statusCode = 413;
          return { error: 'payload_too_large', message: `activity exceeds ${this.settings.maxActivityBytes} bytes` };
        }
        if (!verifiedActorUri || typeof verifiedActorUri !== 'string') {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'verifiedActorUri is required' };
        }
        if (!Number.isFinite(receivedAt) || (receivedAt as number) <= 0) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'receivedAt must be a number (timestamp)' };
        }
        if (!remoteIp || typeof remoteIp !== 'string' || net.isIP(remoteIp.trim()) === 0) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'remoteIp is required' };
        }

        const activityActorUri = this.extractActivityActorUri(activity);
        if (!activityActorUri || activityActorUri !== verifiedActorUri) {
          ctx.meta.$statusCode = 400;
          return { error: 'actor_mismatch', message: 'activity.actor does not match verifiedActorUri' };
        }

        if (batch)
          return this.receiveInboundBatch(ctx, { targetInboxes, activity, verifiedActorUri, remoteIp, benchmarkMode });

        // The provider's shared inbox names no Pod: work out which Pods it is for and write it to each.
        if (new URL(normalizedTargetInbox as string).pathname === '/inbox')
          return this.receiveSharedInbox(ctx, { activity, verifiedActorUri, remoteIp });

        this.logger.info(
          `[ActivityPubBridgeApi] ${activity.type || 'Activity'} from ${verifiedActorUri} -> ${normalizedTargetInbox}`,
          { activityId: activity.id, remoteIpHash: this.hashRemoteIp(remoteIp) }
        );

        try {
          await ctx.call(
            'activitypub.inbox.post',
            { collectionUri: normalizedTargetInbox, ...activity },
            { meta: { webId: verifiedActorUri, skipSignatureValidation: true } }
          );
          ctx.meta.$statusCode = 202;
          return { success: true };
        } catch (err) {
          if (benchmarkMode && this.isMissingInboxOwnerError(err as ErrorLike)) {
            this.logger.warn('[ActivityPubBridgeApi] Benchmark inbound accepted despite missing inbox owner', {
              activityId: activity.id,
              targetInbox: normalizedTargetInbox
            });
            ctx.meta.$statusCode = 202;
            return { success: true, benchmarkAccepted: true, reason: 'not_found' };
          }

          this.logger.error('[ActivityPubBridgeApi] Failed to deliver inbound activity', {
            error: (err as ErrorLike).message,
            activityId: activity.id,
            targetInbox: normalizedTargetInbox
          });

          if ((err as ErrorLike).code === 404 || (err as ErrorLike).type === 'NOT_FOUND') {
            ctx.meta.$statusCode = 404;
            return { success: false, error: 'not_found', message: (err as ErrorLike).message };
          }

          ctx.meta.$statusCode = 500;
          return { success: false, error: 'processing_error', message: (err as ErrorLike).message };
        }
      }
    },

    resolveOutbound: {
      async handler(this: BridgeServiceThis, ctx: BridgeContext) {
        const actorUri = this.normalizeAbsoluteUrl(ctx.params?.actorUri, 'actorUri');
        const activity = ctx.params?.activity;

        if (!actorUri) {
          throw new MoleculerError('Missing actorUri', 400, 'INVALID_INPUT');
        }
        if (!activity || typeof activity !== 'object' || Array.isArray(activity)) {
          throw new MoleculerError('Missing activity object', 400, 'INVALID_INPUT');
        }

        const deliveries = this.isFollowActivity(activity)
          ? await this.resolveFollowDeliveries(ctx, actorUri, activity)
          : await this.resolveRemoteDeliveries(ctx, this.extractRecipientUris(activity));

        return {
          actorUri,
          deliveries,
          resolvedAt: new Date().toISOString()
        };
      }
    },

    /**
     * An activity of a local Pod, read from that Pod as system: `{ activityId, expectedActorUri? }` ->
     * `{ activityId, activity }`. The sidecar uses it to find the Follow a Pod's `Undo { object: <Follow id> }`
     * undoes. 400 for bad input, 404 for an activity that is not in a local Pod or does not exist, 422 for a
     * resource that is not an activity, 409 when its actor is not expectedActorUri; the sidecar reads all four as
     * "not found". bto and bcc are never returned.
     */
    resolveActivity: {
      async handler(this: BridgeServiceThis, ctx: BridgeContext) {
        const activityId = ctx.params?.activityId;
        const expectedActorUri = ctx.params?.expectedActorUri;
        if (typeof activityId !== 'string' || activityId.length === 0 || activityId.length > MAX_RESOLVE_URI_LENGTH) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'activityId is required' };
        }
        if (
          expectedActorUri !== undefined &&
          expectedActorUri !== null &&
          (typeof expectedActorUri !== 'string' || expectedActorUri.length === 0 || expectedActorUri.length > MAX_RESOLVE_URI_LENGTH)
        ) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'expectedActorUri must be a URI' };
        }
        try {
          const { protocol } = new URL(activityId);
          if (protocol !== 'https:' && protocol !== 'http:') throw new Error('not http');
        } catch {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'activityId must be an http(s) URI' };
        }

        const dataset = podDatasetOf(activityId, this.settings.baseUrl);
        if (!dataset) {
          ctx.meta.$statusCode = 404;
          return { error: 'not_found', message: 'activityId is not in a Pod of this provider' };
        }

        let resource: Activity | null;
        try {
          resource = await ctx.call<Activity | null>(
            'ldp.resource.get',
            { resourceUri: activityId, accept: MIME_TYPES.JSON, webId: 'system' },
            { meta: { webId: 'system', dataset } }
          );
        } catch (err) {
          const code = (err as ErrorLike).code;
          if (code === 404 || code === 403 || (err as ErrorLike).type === 'NOT_FOUND') {
            ctx.meta.$statusCode = 404;
            return { error: 'not_found', message: 'activity not found' };
          }
          this.logger.error('[ActivityPubBridgeApi] Activity resolution failed', {
            activityId,
            error: (err as ErrorLike).message
          });
          ctx.meta.$statusCode = 503;
          return { error: 'unavailable', message: 'activity could not be read' };
        }
        if (!resource || typeof resource !== 'object' || Array.isArray(resource)) {
          ctx.meta.$statusCode = 404;
          return { error: 'not_found', message: 'activity not found' };
        }

        const rawType = resource.type ?? resource['@type'];
        const types = (Array.isArray(rawType) ? rawType : [rawType]).filter((t): t is string => typeof t === 'string');
        const actorUri = this.extractActivityActorUri(resource);
        if (!actorUri || !types.some(type => ACTIVITY_TYPES.has(type))) {
          ctx.meta.$statusCode = 422;
          return { error: 'not_an_activity', message: 'the resource is not an activity' };
        }
        if (typeof expectedActorUri === 'string' && actorUri !== expectedActorUri) {
          ctx.meta.$statusCode = 409;
          return { error: 'actor_mismatch', message: 'the activity has another actor' };
        }

        const activity: Activity = { ...resource };
        delete activity.bto;
        delete activity.bcc;
        ctx.meta.$statusCode = 200;
        return { activityId, activity, resolvedAt: new Date().toISOString() };
      }
    },

    resolveMedia: {
      async handler(this: BridgeServiceThis, ctx: BridgeContext) {
        const mediaUrl = this.normalizeMediaUrl(ctx.params?.mediaUrl);
        if (!mediaUrl) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'mediaUrl must be a valid https URL or localhost http URL' };
        }

        // The caller may ask for less than the default, never more.
        const maxBytes = clampMaxBytes(ctx.params?.maxBytes, 50 * 1024 * 1024);

        try {
          const result = await fetchRemoteMedia({
            mediaUrl,
            acceptHeader: ATTACHMENT_ACCEPT_HEADER,
            maxBytes,
            sniffFn: sniffMediaMimeType,
            chooseMimeFn: chooseAttachmentMimeType,
            label: 'attachment media'
          });
          ctx.meta.$statusCode = 200;
          return { ...result, resolvedAt: new Date().toISOString() };
        } catch (err) {
          const code = (err as MediaError).code || 'processing_error';
          const statusCode = (err as MediaError).statusCode || 500;
          if (statusCode < 500) {
            this.logger.warn('[ActivityPubBridgeApi] Attachment media resolution rejected', {
              mediaUrl,
              code,
              error: (err as MediaError).message
            });
          } else {
            this.logger.error('[ActivityPubBridgeApi] Unexpected attachment media resolution failure', {
              mediaUrl,
              error: (err as MediaError).message
            });
          }
          ctx.meta.$statusCode = statusCode;
          return { error: code, message: (err as MediaError).message };
        }
      }
    },

    resolveProfileMedia: {
      async handler(this: BridgeServiceThis, ctx: BridgeContext) {
        const mediaUrl = this.normalizeMediaUrl(ctx.params?.mediaUrl);
        if (!mediaUrl) {
          ctx.meta.$statusCode = 400;
          return { error: 'invalid_request', message: 'mediaUrl must be a valid https URL or localhost http URL' };
        }

        const maxBytes = clampMaxBytes(ctx.params?.maxBytes, 5 * 1024 * 1024);

        try {
          const result = await fetchRemoteMedia({
            mediaUrl,
            acceptHeader: PROFILE_ACCEPT_HEADER,
            maxBytes,
            sniffFn: sniffImageMimeType,
            chooseMimeFn: chooseProfileMimeType,
            label: 'profile media'
          });
          ctx.meta.$statusCode = 200;
          return { ...result, resolvedAt: new Date().toISOString() };
        } catch (err) {
          const code = (err as MediaError).code || 'processing_error';
          const statusCode = (err as MediaError).statusCode || 500;
          if (statusCode < 500) {
            this.logger.warn('[ActivityPubBridgeApi] Profile media resolution rejected', {
              mediaUrl,
              code,
              error: (err as MediaError).message
            });
          } else {
            this.logger.error('[ActivityPubBridgeApi] Unexpected profile media resolution failure', {
              mediaUrl,
              error: (err as MediaError).message
            });
          }
          ctx.meta.$statusCode = statusCode;
          return { error: code, message: (err as MediaError).message };
        }
      }
    }
  },

  methods: {
    isMissingInboxOwnerError(err: ErrorLike | null | undefined) {
      if (!err) return false;
      if (err.code === 404 || err.type === 'NOT_FOUND') return true;
      const message = String(err.message || '');
      if (/dataset\s+.+\s+doesn't\s+exist/i.test(message)) return true;
      if (/owner\s+.*\s+not\s+found/i.test(message)) return true;
      if (/inbox\s+.*\s+not\s+found/i.test(message)) return true;
      return false;
    },

    parseBooleanLike(value: unknown) {
      if (value === true || value === 1) return true;
      if (typeof value !== 'string') return false;
      const normalized = value.trim().toLowerCase();
      return normalized === '1' || normalized === 'true' || normalized === 'yes';
    },

    extractActivityActorUri(activity: Activity) {
      if (typeof activity?.actor === 'string' && activity.actor.length > 0) {
        return activity.actor;
      }

      if (
        activity?.actor &&
        typeof activity.actor === 'object' &&
        typeof (activity.actor as { id?: unknown }).id === 'string' &&
        (activity.actor as { id: string }).id.length > 0
      ) {
        return (activity.actor as { id: string }).id;
      }

      return null;
    },

    hashRemoteIp(remoteIp: string) {
      return crypto
        .createHash('sha256')
        .update(String(remoteIp || ''), 'utf8')
        .digest('hex')
        .slice(0, 16);
    },

    getAllowedInboxOrigins(this: BridgeServiceThis) {
      const fromEnv = String(this.settings.localInboxOrigins || '')
        .split(',')
        .map(value => value.trim())
        .filter(Boolean);

      const defaults = [
        process.env.ACTIVITYPODS_URL,
        process.env.SEMAPPS_HOME_URL,
        'http://localhost:3000',
        'https://localhost:3000'
      ]
        .map(value => String(value || '').trim())
        .filter(Boolean);

      const allowed = new Set<string>();
      for (const origin of [...defaults, ...fromEnv]) {
        try {
          const parsed = new URL(origin);
          if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
            allowed.add(parsed.origin);
          }
        } catch {
          // Ignore malformed origins.
        }
      }

      return allowed;
    },

    /**
     * One verified activity for several local inboxes (APDM inbound batch). Untrusted inbox URLs get
     * their own 400 result; the rest go to apdm.inbound-batch.deliver, which looks the accounts up and
     * runs the side-effects job once, and still writes each recipient's Pod. Returns HTTP 200 with a
     * result per inbox, each with its own status, keyed by the URL exactly as the sidecar sent it.
     */
    async receiveInboundBatch(
      this: BridgeServiceThis,
      ctx: BridgeContext,
      { targetInboxes, activity, verifiedActorUri, remoteIp, benchmarkMode }: BatchInput
    ) {
      const results: InboxResult[] = [];
      const trusted: { value: unknown; normalized: string }[] = [];
      for (const value of targetInboxes) {
        const normalized = this.normalizeTrustedInboxUrl(value);
        if (normalized && new URL(normalized).pathname === '/inbox')
          results.push({
            targetInbox: String(value),
            status: 400,
            error: 'the shared inbox takes one activity per call'
          });
        else if (normalized) trusted.push({ value, normalized });
        else results.push({ targetInbox: String(value), status: 400, error: 'not a trusted local inbox URL' });
      }
      this.logger.info(
        `[ActivityPubBridgeApi] ${activity.type || 'Activity'} from ${verifiedActorUri} -> ${trusted.length} inboxes (batch)`,
        { activityId: activity.id, remoteIpHash: this.hashRemoteIp(remoteIp) }
      );
      if (trusted.length > 0) {
        try {
          const delivered = await ctx.call<{ results?: InboxResult[] } | null | undefined>(
            'apdm.inbound-batch.deliver',
            { collectionUris: trusted.map(item => item.normalized), activity },
            { meta: { webId: verifiedActorUri, skipSignatureValidation: true } }
          );
          const byInbox = new Map(((delivered && delivered.results) || []).map(result => [result.targetInbox, result]));
          for (const { value, normalized } of trusted) {
            const result = byInbox.get(normalized) || { status: 500, error: 'no result for this inbox' };
            const accepted = benchmarkMode && result.status === 404;
            results.push(
              accepted
                ? { targetInbox: value as string, status: 202, benchmarkAccepted: true, reason: 'not_found' }
                : { ...result, targetInbox: value as string }
            );
          }
        } catch (err) {
          this.logger.error('[ActivityPubBridgeApi] Failed to deliver inbound batch', {
            error: (err as ErrorLike).message,
            activityId: activity.id,
            inboxes: trusted.length
          });
          const status =
            Number((err as ErrorLike).code) >= 400 && Number((err as ErrorLike).code) < 600
              ? Number((err as ErrorLike).code)
              : 500;
          for (const { value } of trusted)
            results.push({ targetInbox: value as string, status, error: (err as ErrorLike).message });
        }
      }
      ctx.meta.$statusCode = 200;
      return { success: results.every(result => result.status < 300), batch: true, results };
    },

    async receiveSharedInbox(
      this: BridgeServiceThis,
      ctx: BridgeContext,
      { activity, verifiedActorUri, remoteIp }: { activity: Activity; verifiedActorUri: string; remoteIp: string }
    ) {
      this.logger.info(
        `[ActivityPubBridgeApi] ${activity.type || 'Activity'} from ${verifiedActorUri} -> shared inbox`,
        { activityId: activity.id, remoteIpHash: this.hashRemoteIp(remoteIp) }
      );
      try {
        const result = await ctx.call<{ recipients: number; failed?: number }>(
          'activitypub-shared-inbox.deliverVerified',
          { activity, verifiedActorUri }
        );
        ctx.meta.$statusCode = 202;
        return { success: true, recipients: result?.recipients ?? 0, failed: result?.failed ?? 0 };
      } catch (err) {
        const e = err as ErrorLike;
        const code = Number(e.code);
        // A refused activity is final; a failure on our side is worth a retry.
        const status = code >= 400 && code < 500 ? code : code === 503 ? 503 : 500;
        if (status >= 500) {
          this.logger.error('[ActivityPubBridgeApi] Shared inbox delivery failed', {
            error: e.message,
            activityId: activity.id
          });
        }
        ctx.meta.$statusCode = status;
        return { success: false, error: status >= 500 ? 'processing_error' : 'rejected', message: e.message };
      }
    },

    normalizeTrustedInboxUrl(this: BridgeServiceThis, value: unknown) {
      const normalized = String(value || '').trim();
      if (!normalized) return null;

      let parsed: URL;
      try {
        parsed = new URL(normalized);
      } catch {
        return null;
      }

      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
      if (!parsed.pathname.endsWith('/inbox')) return null;

      const allowedOrigins = this.getAllowedInboxOrigins();
      if (!allowedOrigins.has(parsed.origin)) return null;

      return parsed.toString();
    },

    parseBearerToken(authHeader: string) {
      if (!authHeader || typeof authHeader !== 'string') return null;
      // Case-insensitive scheme matching; single non-whitespace token value
      const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
      if (!match) return null;
      return match[1] as string;
    },

    safeTokenEquals(expected: string, provided: string | null) {
      if (!expected || !provided) return false;
      const exp = Buffer.from(String(expected), 'utf8');
      const got = Buffer.from(String(provided), 'utf8');
      // Reject if lengths differ (fail fast without timing info leakage)
      if (exp.length !== got.length) return false;
      // Compare content in constant time
      return crypto.timingSafeEqual(exp, got);
    },

    /**
     * Normalise a media URL for resolve-media / resolve-profile-media.
     * Allows https:// anywhere and http:// only on localhost.
     */
    normalizeMediaUrl(value: unknown) {
      const normalized = String(value || '').trim();
      if (!normalized) return null;
      let parsed: URL;
      try {
        parsed = new URL(normalized);
      } catch {
        return null;
      }
      if (parsed.protocol === 'https:') return parsed.toString();
      if (parsed.protocol === 'http:') {
        const h = parsed.hostname;
        if (h === 'localhost' || h === '127.0.0.1' || h === '[::1]') return parsed.toString();
      }
      return null;
    },

    normalizeAbsoluteUrl(value: unknown, fieldName: string) {
      const normalized = String(value || '').trim();
      if (!normalized) return '';
      let parsed: URL;
      try {
        parsed = new URL(normalized);
      } catch {
        throw new MoleculerError(`Invalid ${fieldName} URL`, 400, 'INVALID_INPUT');
      }
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        throw new MoleculerError(`Invalid ${fieldName} protocol`, 400, 'INVALID_INPUT');
      }
      return parsed.toString();
    },

    extractRecipientUris(this: BridgeServiceThis, activity: Activity) {
      const values = new Set<string>();

      for (const field of RECIPIENT_FIELDS) {
        const raw = activity?.[field];
        if (!raw) continue;

        const array = Array.isArray(raw) ? raw : [raw];
        for (const value of array) {
          if (typeof value !== 'string') continue;
          const trimmed = value.trim();
          if (!trimmed) continue;
          if (!trimmed.startsWith('http://') && !trimmed.startsWith('https://')) continue;
          values.add(trimmed);
          if (values.size >= this.settings.maxRecipientUris) {
            throw new MoleculerError('Too many recipient URIs in activity', 400, 'INVALID_INPUT');
          }
        }
      }

      return [...values];
    },

    async resolveRemoteDeliveries(this: BridgeServiceThis, ctx: BridgeContext, recipientUris: string[]) {
      const grouped = new Map<
        string,
        { actor: string; targetDomain: string; recipients: Set<string>; sharedInbox: string | undefined }
      >();

      // Process in bounded concurrent batches to avoid overwhelming the actor-fetch pool
      for (let i = 0; i < recipientUris.length; i += MAX_CONCURRENT_RESOLUTIONS) {
        const batch = recipientUris.slice(i, i + MAX_CONCURRENT_RESOLUTIONS);

        await Promise.all(
          batch.map(async recipientUri => {
            try {
              // Local recipients get the activity from the Pod itself, not over the network.
              if (isOnThisProvider(recipientUri, providerBaseUrl())) return;

              const actorDoc = await ctx.call<ActorDocument | null | undefined>('activitypub.actor.get', {
                actorUri: recipientUri
              });
              if (!actorDoc) return;

              const rawInbox = actorDoc.endpoints?.sharedInbox || actorDoc.inbox;
              if (!rawInbox) return;

              const inbox = this.normalizeAbsoluteUrl(rawInbox, 'recipient inbox');
              if (!inbox) return;

              const targetDomain = new URL(inbox).hostname;
              const sharedInbox = this.normalizeOptionalAbsoluteUrl(actorDoc.endpoints?.sharedInbox);
              const key = sharedInbox || inbox;

              const bucket = grouped.get(key) || {
                actor: recipientUri,
                targetDomain,
                recipients: new Set(),
                sharedInbox: sharedInbox || undefined
              };
              bucket.recipients.add(inbox);
              grouped.set(key, bucket);
            } catch (error) {
              this.logger.warn('[ActivityPubBridgeApi] Failed to resolve recipient', {
                recipientUri,
                error: (error as ErrorLike | null | undefined)?.message || String(error)
              });
            }
          })
        );
      }

      const deliveries: Delivery[] = [];
      for (const item of grouped.values()) {
        deliveries.push({
          actor: item.actor,
          targetDomain: item.targetDomain,
          recipients: [...item.recipients],
          sharedInbox: item.sharedInbox
        });
      }

      if (deliveries.length > this.settings.maxDeliveries) {
        throw new MoleculerError('Resolved delivery set is too large', 413, 'TOO_MANY_DELIVERIES');
      }

      return deliveries;
    },

    normalizeOptionalAbsoluteUrl(this: BridgeServiceThis, value: unknown) {
      if (!value) return undefined;
      try {
        return this.normalizeAbsoluteUrl(value, 'url');
      } catch {
        return undefined;
      }
    },

    isFollowActivity(activity: Activity) {
      const type = activity?.type || activity?.['@type'];
      return type === 'Follow';
    },

    async resolveFollowDeliveries(this: BridgeServiceThis, ctx: BridgeContext, actorUri: string, activity: Activity) {
      const resolved = await ctx.call<{ delivery: Delivery }>('followable.resolveFollowActivityDelivery', {
        activity,
        recursionLimit: 1,
        requireFollowersCollection: true,
        webId: 'system'
      });

      if (this.isLikelyLocalDelivery(actorUri, resolved.delivery)) {
        return [];
      }

      return [resolved.delivery];
    },

    isLikelyLocalDelivery(actorUri: string, delivery: Delivery) {
      try {
        const actorOrigin = new URL(actorUri).origin;
        const inboxOrigin = new URL(delivery.recipients[0] as string).origin;
        return actorOrigin === inboxOrigin;
      } catch {
        return false;
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default InternalActivityPubBridgeApiService;
