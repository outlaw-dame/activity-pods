// The provider's ActivityPub shared inbox: POST /inbox.
//
// Every Pod's actor document names `${BASE_URL}/inbox` as its `endpoints.sharedInbox`
// (utils/activitypub-main-key.mts adds it), so a server that follows several Pods sends each
// activity once to the provider instead of once to each Pod. This service checks that one copy once
// (HTTP signature and digest, the signer is the activity's actor, the id is on the actor's server),
// works out once which Pods it is for (utils/activitypub-shared-inbox.mts), and still makes one write per
// Pod through activitypub.inbox.post, so every per-Pod inbox check and middleware runs as before.
//
// The sidecar uses the same resolution: resolveRecipients answers which inboxes an activity it took at
// its own /inbox is for.
//
// Kill switch: APDM_SHARED_INBOX=false stops advertising the shared inbox; this route then only answers
// servers that still remember it.
import moleculer from 'moleculer';
import { parseHeader } from '@semapps/middlewares';
import { getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { describeSignature, idOf, localOwnerOf, planSharedInboxRecipients } from '../utils/activitypub-shared-inbox.mts';
import { signatureKeyId } from '../middlewares/signer-key-cache.mts';
import { serverBlocks } from '../utils/server-blocks.mts';

const { MoleculerError } = moleculer.Errors;

type Activity = Record<string, unknown>;

/** Pods written to at once for one activity. */
const DELIVERY_CONCURRENCY = 8;
/** The most Pods one activity is delivered to through the shared inbox. */
const MAX_RECIPIENTS = 50_000;
/** Inbox lookups in flight at once. */
const LOOKUP_CONCURRENCY = 8;
/** Parameters the HTTP layer adds next to the activity's own fields. */
const NON_ACTIVITY_PARAMS = new Set(['username', 'files', 'body']);

interface SignatureCheck {
  isValid: boolean;
  actorUri?: string;
  /** No key could be had for the keyId (not found, or refused). */
  keysUnavailable?: boolean;
  /** Whether the key fetch could be signed as a local Pod (set by verifySignature). */
  signedFetch?: boolean;
}

interface InboxResult {
  targetInbox: string;
  status: number;
  error?: string | null;
}

interface SharedInboxContext {
  params: Record<string, unknown>;
  meta: {
    rawBody?: string;
    originalHeaders?: Record<string, string>;
    $statusCode?: number;
    webId?: string;
  };
  call: <T = unknown>(action: string, params: Record<string, unknown>, opts?: Record<string, unknown>) => Promise<T>;
}

interface SharedInboxServiceThis {
  settings: { baseUrl: string; origin: string };
  logger: {
    info: (message: string, details?: Record<string, unknown>) => void;
    warn: (message: string, details?: Record<string, unknown>) => void;
    error: (message: string, details?: Record<string, unknown>) => void;
  };
  broker: { call: (action: string, params: Record<string, unknown>) => Promise<unknown> };
  resolveInboxes: (ctx: SharedInboxContext, activity: Activity, senderUri: string) => Promise<string[]>;
  fanOut: (
    ctx: SharedInboxContext,
    activity: Activity,
    senderUri: string
  ) => Promise<{ accepted: boolean; recipients: number; failed?: number }>;
  deliver: (
    ctx: SharedInboxContext,
    activity: Activity,
    senderUri: string,
    inboxes: string[]
  ) => Promise<InboxResult[]>;
  localFollowerInboxes: (ctx: SharedInboxContext, senderUri: string) => Promise<string[]>;
  verifySignature: (
    ctx: SharedInboxContext,
    activity: Activity,
    headers: Record<string, string>
  ) => Promise<SignatureCheck>;
  inboxOf: (ctx: SharedInboxContext, actorUri: string) => Promise<string | null>;
  lookupInbox: (ctx: SharedInboxContext, actorUri: string) => Promise<{ inbox: string | null; gone: boolean }>;
}

function isGoneError(err: unknown): boolean {
  const e = err as { code?: unknown; type?: unknown };
  const code = Number(e?.code);
  return code === 404 || code === 410 || e?.type === 'NOT_FOUND' || e?.type === 'GONE';
}

function sameOrigin(a: string, b: string): boolean {
  try {
    return new URL(a).origin === new URL(b).origin;
  } catch {
    return false;
  }
}

async function mapWithConcurrency<T, R>(items: T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let next = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const index = next++;
      out[index] = await fn(items[index] as T);
    }
  });
  await Promise.all(workers);
  return out;
}

/** The largest activity read: well above any real post, well below what would strain memory. */
const MAX_BODY_BYTES = 1024 * 1024;
/** ActivityPub's media types; JSON-LD may carry a profile parameter, which SemApps' own parser refuses. */
const ACTIVITY_CONTENT_TYPE = /^application\/(?:activity\+json|ld\+json|json)\b/i;

interface BodyRequest {
  headers: Record<string, string | undefined>;
  on: (event: string, listener: (chunk?: Buffer) => void) => void;
  destroy: () => void;
  $params: Record<string, unknown>;
  $ctx: { meta: Record<string, unknown> };
}

// Keeps the exact bytes for the digest check and parses them as the activity.
function readActivityBody(req: BodyRequest, _res: unknown, next: (err?: unknown) => void) {
  if (!ACTIVITY_CONTENT_TYPE.test(String(req.headers['content-type'] || ''))) {
    next(new MoleculerError('An ActivityPub JSON body is required', 415, 'UNSUPPORTED_MEDIA_TYPE'));
    return;
  }
  const chunks: Buffer[] = [];
  let size = 0;
  let done = false;
  req.on('data', chunk => {
    if (done || !chunk) return;
    size += chunk.length;
    if (size > MAX_BODY_BYTES) {
      done = true;
      req.destroy();
      next(new MoleculerError('Activity too large', 413, 'PAYLOAD_TOO_LARGE'));
      return;
    }
    chunks.push(chunk);
  });
  req.on('end', () => {
    if (done) return;
    done = true;
    const body = Buffer.concat(chunks).toString('utf8');
    let parsed: unknown;
    try {
      parsed = JSON.parse(body);
    } catch {
      next(new MoleculerError('The body is not JSON', 400, 'INVALID_JSON'));
      return;
    }
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
      next(new MoleculerError('The body is not an activity', 400, 'INVALID_ACTIVITY'));
      return;
    }
    req.$params = { ...(parsed as Record<string, unknown>) };
    req.$ctx.meta.rawBody = body;
    next();
  });
  req.on('error', () => {
    if (done) return;
    done = true;
    next(new MoleculerError('Could not read the body', 400, 'BODY_READ_FAILED'));
  });
}

const baseUrl = String(process.env.SEMAPPS_HOME_URL || '').replace(/\/+$/, '');

/**
 * An Update or Delete the sidecar built after reading the post again from its own server (origin reconciliation).
 * It has no id of its own on the author's server, so the sidecar names it `urn:fedify-sidecar:origin-reconcile:…`.
 * It comes only through the token-protected bridge (never the public /inbox), and the post it carries must be on
 * its author's server, as the sidecar checked when it read it.
 */
export const ORIGIN_RECONCILE_ID_PREFIX = 'urn:fedify-sidecar:origin-reconcile:';

export function isOriginConfirmed(activity: Activity, senderUri: string): boolean {
  if (typeof activity.id !== 'string' || !activity.id.startsWith(ORIGIN_RECONCILE_ID_PREFIX)) return false;
  if (!/^[0-9a-f]{64}$/u.test(activity.id.slice(ORIGIN_RECONCILE_ID_PREFIX.length))) return false;
  const type = (activity as { type?: unknown }).type;
  if (type !== 'Update' && type !== 'Delete') return false;
  const objectId = idOf((activity as { object?: unknown }).object as Activity['actor']);
  return Boolean(objectId) && sameOrigin(objectId as string, senderUri);
}

export const ActivityPubSharedInboxService = {
  name: 'activitypub-shared-inbox',

  dependencies: ['api', 'activitypub.actor', 'activitypub.inbox', 'signature', 'local-follow-index'],

  settings: {
    baseUrl,
    origin: (() => {
      try {
        return new URL(baseUrl).origin;
      } catch {
        return '';
      }
    })()
  },

  async started(this: SharedInboxServiceThis & { broker: { call: (a: string, p: unknown) => Promise<unknown> } }) {
    if (!this.settings.origin) {
      this.logger.warn('[SharedInbox] SEMAPPS_HOME_URL is not set; the shared inbox is not served');
      return;
    }
    await this.broker.call('api.addRoute', {
      route: {
        name: 'activitypub-shared-inbox',
        path: '/inbox',
        // Read the body ourselves: the digest is checked against the exact bytes received.
        bodyParsers: false,
        authorization: false,
        authentication: false,
        // Only the alias below: any other address under /inbox is never mapped to an action.
        mappingPolicy: 'restrict',
        aliases: {
          'POST /': [parseHeader, readActivityBody, 'activitypub-shared-inbox.receive']
        }
      },
      toBottom: false
    });
    this.logger.info(`[SharedInbox] Serving the shared inbox at ${this.settings.baseUrl}/inbox`);
  },

  actions: {
    receive: {
      async handler(this: SharedInboxServiceThis, ctx: SharedInboxContext) {
        const { rawBody, originalHeaders } = ctx.meta;
        if (!rawBody || !originalHeaders) {
          throw new MoleculerError('An ActivityPub JSON body is required', 415, 'UNSUPPORTED_MEDIA_TYPE');
        }
        const activity: Activity = {};
        for (const [key, value] of Object.entries(ctx.params || {})) {
          if (!NON_ACTIVITY_PARAMS.has(key)) activity[key] = value;
        }

        const validDigest = await ctx.call<boolean>('signature.verifyDigest', {
          body: rawBody,
          headers: originalHeaders
        });
        if (!validDigest) {
          this.logger.warn('[SharedInbox] Refused a delivery', {
            reason: 'digest_mismatch',
            ...describeSignature(originalHeaders, activity)
          });
          throw new MoleculerError('Invalid HTTP signature', 401, 'INVALID_SIGNATURE');
        }
        const check = await this.verifySignature(ctx, activity, originalHeaders);
        const { isValid, actorUri } = check;
        if (!isValid || !actorUri) {
          this.logger.warn('[SharedInbox] Refused a delivery', {
            reason: check.keysUnavailable ? 'signer_key_unavailable' : 'signature_not_verified',
            signedKeyFetch: Boolean(check.signedFetch),
            ...describeSignature(originalHeaders, activity)
          });
          throw new MoleculerError('Invalid HTTP signature', 401, 'INVALID_SIGNATURE');
        }
        // Only the activity's own actor may sign it here: a copy passed on by someone else proves
        // nothing about its author.
        const senderUri = idOf(activity.actor);
        if (!senderUri || senderUri !== actorUri) {
          throw new MoleculerError('The signer is not the activity actor', 401, 'ACTOR_MISMATCH');
        }
        const activityId = typeof activity.id === 'string' ? activity.id : null;
        if (activityId && !sameOrigin(activityId, senderUri)) {
          throw new MoleculerError("The activity id is not on its actor's server", 400, 'ID_ORIGIN_MISMATCH');
        }

        // What the sidecar takes in at its own /inbox passes its blocks, rules and listed words; this copy came here.
        const verdict = await serverBlocks().screen(activity, senderUri);
        if ('unavailable' in verdict) {
          throw new MoleculerError('Service temporarily unavailable, try again later', 503, 'MODERATION_UNAVAILABLE');
        }
        if (!verdict.accepted) {
          this.logger.info('[SharedInbox] Dropped an activity this provider does not take', {
            activityId,
            sender: senderUri,
            by: verdict.by
          });
          ctx.meta.$statusCode = 202;
          return { accepted: true, recipients: 0 };
        }

        return this.fanOut(ctx, activity, senderUri);
      }
    },

    // For an activity the sidecar has already verified at its own /inbox and passed on through the
    // token-protected bridge: the same checks after the signature, the same fan-out to each Pod.
    deliverVerified: {
      params: {
        activity: { type: 'object' },
        verifiedActorUri: { type: 'string' }
      },
      async handler(this: SharedInboxServiceThis, ctx: SharedInboxContext) {
        const activity = ctx.params.activity as Activity;
        const senderUri = ctx.params.verifiedActorUri as string;
        if (idOf(activity.actor) !== senderUri) {
          throw new MoleculerError('activity.actor does not match verifiedActorUri', 400, 'ACTOR_MISMATCH');
        }
        if (typeof activity.id === 'string' && !sameOrigin(activity.id, senderUri) && !isOriginConfirmed(activity, senderUri)) {
          throw new MoleculerError("The activity id is not on its actor's server", 400, 'ID_ORIGIN_MISMATCH');
        }
        return this.fanOut(ctx, activity, senderUri);
      }
    },

    // For the sidecar's own /inbox: which local inboxes an activity it has already verified is for.
    resolveRecipients: {
      params: {
        activity: { type: 'object' },
        verifiedActorUri: { type: 'string' }
      },
      async handler(this: SharedInboxServiceThis, ctx: SharedInboxContext) {
        const activity = ctx.params.activity as Activity;
        const senderUri = ctx.params.verifiedActorUri as string;
        if (idOf(activity.actor) !== senderUri) {
          throw new MoleculerError('activity.actor does not match verifiedActorUri', 400, 'ACTOR_MISMATCH');
        }
        return { inboxes: await this.resolveInboxes(ctx, activity, senderUri) };
      }
    }
  },

  methods: {
    // Checks the signature. A server with authorized fetch (Mastodon in secure mode, GoToSocial, Bonfire)
    // answers an unsigned fetch of its actor with 401, so the signer's key is fetched signed as a Pod the
    // activity is for: a local actor it names, or else (only when the key could not be had otherwise) one
    // of the sender's local followers. The activity is not trusted yet; it only picks which Pod signs a GET.
    async verifySignature(
      this: SharedInboxServiceThis,
      ctx: SharedInboxContext,
      activity: Activity,
      headers: Record<string, string>
    ) {
      const url = `${this.settings.baseUrl}/inbox`;
      const claimedSender = idOf(activity.actor);
      const addressed = claimedSender
        ? planSharedInboxRecipients(activity, claimedSender, null, this.settings.origin).candidateActors
        : [];
      // A Pod signs only a fetch to the sender's own server, so a forged keyId elsewhere can't learn
      // which Pods here follow someone.
      const keyId = signatureKeyId(headers);
      const signable = Boolean(claimedSender && keyId && sameOrigin(keyId, claimedSender));
      const signAs = signable
        ? (addressed.map(uri => localOwnerOf(uri, this.settings.origin)).find(Boolean) ?? null)
        : null;
      const result = await ctx.call<SignatureCheck>('signature.verifyHttpSignature', {
        url,
        method: 'POST',
        headers,
        signAs
      });
      if (result.isValid || !result.keysUnavailable || signAs || !signable || !claimedSender) {
        return { ...result, signedFetch: Boolean(signAs) };
      }
      let follower: string | null = null;
      try {
        const followers = await ctx.call<string[]>('local-follow-index.followersOf', { remoteActorUri: claimedSender });
        follower = (followers || []).map(uri => localOwnerOf(uri, this.settings.origin)).find(Boolean) ?? null;
      } catch {
        follower = null;
      }
      if (!follower) return { ...result, signedFetch: false };
      const retry = await ctx.call<SignatureCheck>('signature.verifyHttpSignature', {
        url,
        method: 'POST',
        headers,
        signAs: follower
      });
      return { ...retry, signedFetch: true };
    },

    async fanOut(this: SharedInboxServiceThis, ctx: SharedInboxContext, activity: Activity, senderUri: string) {
      const activityId = typeof activity.id === 'string' ? activity.id : null;
      const inboxes = await this.resolveInboxes(ctx, activity, senderUri);
      if (inboxes.length === 0) {
        this.logger.info('[SharedInbox] Activity is for no local Pod', {
          activityId,
          type: activity.type,
          sender: senderUri
        });
        ctx.meta.$statusCode = 202;
        return { accepted: true, recipients: 0 };
      }

      const results = await this.deliver(ctx, activity, senderUri, inboxes);
      const failed = results.filter(result => result.status >= 500);
      if (failed.length === results.length) {
        // Nothing was written: let the sender try again.
        throw new MoleculerError('Delivery failed for every recipient', 500, 'DELIVERY_FAILED');
      }
      if (failed.length > 0) {
        // Pods that took it keep it; a retry by the sender would write it to them twice.
        this.logger.warn('[SharedInbox] Some recipients failed', {
          activityId,
          failed: failed.length,
          recipients: results.length
        });
      }
      ctx.meta.$statusCode = 202;
      return { accepted: true, recipients: results.length, failed: failed.length };
    },

    async resolveInboxes(this: SharedInboxServiceThis, ctx: SharedInboxContext, activity: Activity, senderUri: string) {
      let senderFollowers: string | null = null;
      try {
        const sender = await ctx.call<Record<string, unknown> | null>('activitypub.actor.get', {
          actorUri: senderUri,
          webId: 'system'
        });
        senderFollowers = sender ? idOf(sender.followers) : null;
      } catch (err) {
        this.logger.warn('[SharedInbox] Could not read the sender actor', {
          sender: senderUri,
          error: (err as Error).message
        });
      }

      const plan = planSharedInboxRecipients(activity, senderUri, senderFollowers, this.settings.origin);
      const inboxes = new Set<string>();
      const candidates = plan.candidateActors.filter(uri => uri !== senderUri);
      const found = await mapWithConcurrency(candidates, LOOKUP_CONCURRENCY, uri => this.inboxOf(ctx, uri));
      for (const inbox of found) if (inbox) inboxes.add(inbox);
      if (plan.includeSenderFollowers) {
        for (const inbox of await this.localFollowerInboxes(ctx, senderUri)) inboxes.add(inbox);
      }

      const list = [...inboxes];
      if (list.length > MAX_RECIPIENTS) {
        this.logger.error('[SharedInbox] Too many recipients; delivering to the first ones only', {
          activityId: activity.id,
          recipients: list.length,
          max: MAX_RECIPIENTS
        });
        return list.slice(0, MAX_RECIPIENTS);
      }
      return list;
    },

    async inboxOf(this: SharedInboxServiceThis, ctx: SharedInboxContext, actorUri: string) {
      return (await this.lookupInbox(ctx, actorUri)).inbox;
    },

    // Read a local actor from its own Pod. `gone` is true only when the Pod confirms the actor is not
    // there: a 404 or 410 from the Pod, or no account for that WebID. Any other failure (triplestore
    // busy, timeout) is thrown as a 503, so the sender retries and nothing is forgotten on a blip.
    async lookupInbox(this: SharedInboxServiceThis, ctx: SharedInboxContext, actorUri: string) {
      let actor: Record<string, unknown> | null | undefined;
      try {
        actor = await ctx.call<Record<string, unknown> | null>(
          'ldp.resource.get',
          { resourceUri: actorUri, accept: MIME_TYPES.JSON, webId: 'system' },
          { meta: { dataset: getDatasetFromUri(actorUri), webId: 'system' } }
        );
      } catch (err) {
        if (isGoneError(err)) return { inbox: null, gone: true };
        let account: unknown;
        try {
          account = await ctx.call('auth.account.findByWebId', { webId: actorUri });
        } catch {
          account = undefined;
        }
        if (account === null) return { inbox: null, gone: true };
        this.logger.warn('[SharedInbox] Could not read a local actor', {
          actor: actorUri,
          error: (err as Error).message
        });
        throw new MoleculerError('Could not read a local recipient', 503, 'RECIPIENT_UNAVAILABLE');
      }
      if (!actor) return { inbox: null, gone: false };
      const inbox = idOf(actor.inbox);
      return { inbox: inbox && sameOrigin(inbox, this.settings.origin) ? inbox : null, gone: false };
    },

    // The inboxes of the local actors that follow the sender. Each Pod keeps its `following` in its
    // own dataset, so no single query can find them: local-follow-index keeps the answer.
    async localFollowerInboxes(this: SharedInboxServiceThis, ctx: SharedInboxContext, senderUri: string) {
      let actors: string[];
      try {
        actors = await ctx.call<string[]>('local-follow-index.followersOf', { remoteActorUri: senderUri });
      } catch (err) {
        this.logger.error('[SharedInbox] Could not find the local followers of the sender', {
          sender: senderUri,
          error: (err as Error).message
        });
        // Answer 503 so the sender tries again: a late write is better than a missing one.
        throw new MoleculerError('Could not resolve local followers', 503, 'FOLLOWERS_UNAVAILABLE');
      }
      const local = (actors || []).filter(actor => sameOrigin(actor, this.settings.origin));
      const inboxes = await mapWithConcurrency(local, LOOKUP_CONCURRENCY, async actor => {
        const { inbox, gone } = await this.lookupInbox(ctx, actor);
        if (gone) {
          // The Pod confirmed the actor is gone: stop looking it up for this sender.
          await ctx
            .call('local-follow-index.forget', { remoteActorUri: senderUri, localActorUri: actor })
            .catch(() => undefined);
        }
        return inbox;
      });
      return inboxes.filter((inbox): inbox is string => Boolean(inbox));
    },

    // One activitypub.inbox.post per Pod: each Pod gets its own write, and every inbox middleware
    // (reply policies, block checks, attribution, media, quotes, polls, search consent) runs for it, as
    // for a copy sent to its own inbox. apdm.inbound-batch.deliver is cheaper but skips most of those.
    async deliver(
      this: SharedInboxServiceThis,
      ctx: SharedInboxContext,
      activity: Activity,
      senderUri: string,
      inboxes: string[]
    ) {
      return mapWithConcurrency(inboxes, DELIVERY_CONCURRENCY, async (inbox): Promise<InboxResult> => {
        try {
          await ctx.call(
            'activitypub.inbox.post',
            { collectionUri: inbox, ...activity },
            // The dataset is named here: reading the recipients leaves that of the last one read in ctx.meta.
            { meta: { dataset: getDatasetFromUri(inbox), webId: senderUri, skipSignatureValidation: true } }
          );
          return { targetInbox: inbox, status: 202 };
        } catch (err) {
          const e = err as { code?: unknown; type?: unknown; message?: string };
          const status = e.code === 404 || e.type === 'NOT_FOUND' ? 404 : Number(e.code) === 403 ? 403 : 500;
          if (status >= 500) {
            this.logger.error('[SharedInbox] Delivery to a Pod failed', {
              activityId: activity.id,
              inbox,
              error: e.message
            });
          }
          return { targetInbox: inbox, status, error: e.message ?? null };
        }
      });
    }
  }
};

export default ActivityPubSharedInboxService;
