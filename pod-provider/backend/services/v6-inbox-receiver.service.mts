import crypto from 'crypto';
import net from 'net';
import moleculerWeb from 'moleculer-web';

/**
 * Sidecar Inbox Receiver — Moleculer Service
 *
 * Receives verified inbound activities from the fedify-sidecar and forwards
 * them to ActivityPods via activitypub.inbox.post.
 *
 * The sidecar has already verified the HTTP signature, so we skip
 * signature validation and trust the verifiedActorUri.
 *
 * Route: POST /api/internal/inbox/receive
 * Auth:  Bearer ${SIDECAR_TOKEN}  (same secret as ACTIVITYPODS_TOKEN on sidecar)
 */

/**
 * moleculer-web's errors, as the route hook uses them. Its declarations give UnAuthorizedError two parameters;
 * the hook passes a third, which the constructor ignores.
 */
interface WebErrorsUsed {
  UnAuthorizedError: new (type: string, data: unknown, message: string) => Error;
  ERR_NO_TOKEN: string;
}
/** An activity, as the action and the methods read it. */
type Activity = Record<string, unknown> & { id?: unknown; type?: unknown; actor?: unknown };
/** The parameters of sidecar.inbox-receiver.receive. */
interface ReceiveParams {
  targetInbox?: unknown;
  activity?: Activity;
  verifiedActorUri?: unknown;
  receivedAt?: unknown;
  remoteIp?: unknown;
}
/** An error as a Moleculer call throws it. */
interface ErrorLike {
  message: string;
  code?: unknown;
  type?: unknown;
}
/** The parts of a Moleculer Context the action and the route hook use. */
interface ReceiverContext {
  params: ReceiveParams;
  meta: { $statusCode?: number; $responseHeaders?: Record<string, string> };
  call: (action: string, params: Record<string, unknown>, opts?: { meta: Record<string, unknown> }) => Promise<unknown>;
}
/** An HTTP request, as the route hook reads it. */
interface RouteRequest {
  headers: Record<string, string | undefined>;
}
/** The parts of the service the action, the methods and started() use. */
interface ReceiverServiceThis {
  settings: { sidecarToken: string; maxActivityBytes: number; localInboxOrigins: string };
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  logger: {
    info: (message: string, details?: Record<string, unknown>) => void;
    warn: (message: string) => void;
    error: (message: string, details: Record<string, unknown>) => void;
  };
  parseBearerToken: (authHeader: string) => string | null;
  safeTokenEquals: (expected: string, provided: string | null) => boolean;
  extractActivityActorUri: (activity: Activity) => string | null;
  hashRemoteIp: (remoteIp: string) => string;
  getAllowedInboxOrigins: () => Set<string>;
  normalizeTrustedInboxUrl: (value: unknown) => string | null;
}

const { Errors: E } = moleculerWeb as unknown as { Errors: WebErrorsUsed };

export const V6InboxReceiverService = {
  name: 'sidecar.inbox-receiver',

  dependencies: ['api'],

  settings: {
    // Must match ACTIVITYPODS_TOKEN in the sidecar's environment
    sidecarToken: process.env.SIDECAR_TOKEN || '',
    maxActivityBytes: Number(process.env.AP_BRIDGE_MAX_ACTIVITY_BYTES || 262144),
    localInboxOrigins: String(process.env.AP_BRIDGE_LOCAL_INBOX_ORIGINS || '')
  },

  async started(this: ReceiverServiceThis) {
    const sidecarToken = this.settings.sidecarToken;

    if (!sidecarToken) {
      this.logger.warn('[SidecarInbox] SIDECAR_TOKEN is not set — all requests will be rejected');
    }

    // api.addRoute is a local call — functions survive without serialization
    await this.broker.call('api.addRoute', {
      route: {
        path: '/api/internal/inbox',
        authorization: false,
        authentication: false,
        bodyParsers: { json: { strict: false } },
        onBeforeCall: (ctx: ReceiverContext, route: unknown, req: RouteRequest) => {
          const authHeader = (req.headers['authorization'] || '').trim();
          const token = this.parseBearerToken(authHeader);
          if (!this.safeTokenEquals(sidecarToken, token)) {
            throw new E.UnAuthorizedError(E.ERR_NO_TOKEN, null, 'Invalid sidecar token');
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
          'POST /receive': 'sidecar.inbox-receiver.receive'
        }
      }
    });

    this.logger.info('[SidecarInbox] Route POST /api/internal/inbox/receive registered');
  },

  actions: {
    /**
     * Receive a verified inbound activity from the sidecar.
     *
     * Params: { targetInbox, activity, verifiedActorUri, receivedAt, remoteIp }
     */
    async receive(this: ReceiverServiceThis, ctx: ReceiverContext) {
      const { targetInbox, activity, verifiedActorUri, receivedAt, remoteIp } = ctx.params;

      // Validate required fields
      const normalizedTargetInbox = this.normalizeTrustedInboxUrl(targetInbox);
      if (!normalizedTargetInbox) {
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

      // Actor in the activity must match the verified actor
      const activityActorUri = this.extractActivityActorUri(activity);
      if (!activityActorUri || activityActorUri !== verifiedActorUri) {
        ctx.meta.$statusCode = 400;
        return { error: 'actor_mismatch', message: 'activity.actor does not match verifiedActorUri' };
      }

      this.logger.info(`[SidecarInbox] ${activity.type} from ${verifiedActorUri} -> ${normalizedTargetInbox}`, {
        activityId: activity.id,
        remoteIpHash: this.hashRemoteIp(remoteIp)
      });

      try {
        // activitypub.inbox.post destructures { collectionUri, ...activity } from params.
        // Setting skipSignatureValidation skips the HTTP-sig re-check — the sidecar
        // already verified it. Setting webId = verifiedActorUri satisfies the
        // actor === webId guard inside inbox.post.
        await ctx.call(
          'activitypub.inbox.post',
          { collectionUri: normalizedTargetInbox, ...activity },
          { meta: { webId: verifiedActorUri, skipSignatureValidation: true } }
        );

        ctx.meta.$statusCode = 202;
        return { success: true };
      } catch (err) {
        this.logger.error('[SidecarInbox] Failed to deliver activity', {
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

  methods: {
    parseBearerToken(authHeader: string) {
      if (!authHeader || typeof authHeader !== 'string') return null;
      const match = /^Bearer\s+(\S+)$/i.exec(authHeader.trim());
      if (!match) return null;
      return match[1] as string;
    },

    safeTokenEquals(expected: string, provided: string | null) {
      if (!expected || !provided) return false;
      const exp = Buffer.from(String(expected), 'utf8');
      const got = Buffer.from(String(provided), 'utf8');
      const maxLen = Math.max(exp.length, got.length);
      const expPadded = Buffer.alloc(maxLen, 0);
      const gotPadded = Buffer.alloc(maxLen, 0);
      exp.copy(expPadded);
      got.copy(gotPadded);
      return exp.length === got.length && crypto.timingSafeEqual(expPadded, gotPadded);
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

    getAllowedInboxOrigins(this: ReceiverServiceThis) {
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

    normalizeTrustedInboxUrl(this: ReceiverServiceThis, value: unknown) {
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
    }
  }
};

// Moleculer's service loader reads the default export.
export default V6InboxReceiverService;
