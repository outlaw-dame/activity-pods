/**
 * ATProto record writes for the signed-in account's own apps: POST /api/atproto/records (create),
 * POST /api/atproto/records/update (posts only) and POST /api/atproto/records/delete. A post's pictures and video come
 * first, through POST /api/atproto/records/media.
 *
 * An app signs in to the Pod with Solid-OIDC and holds no ATProto credential, yet a reply, like or repost of a
 * Bluesky post has to be written to the account's ATProto repo. This route lets it do that without ever calling
 * the sidecar's internal routes itself: the Pod checks who is asking, then mints a short-lived session for the
 * account from the sidecar (the same trusted mint the dashboard uses) and writes through the sidecar's own XRPC
 * createRecord / putRecord / deleteRecord, so the sidecar's write policy, canonical intents and projections all apply.
 *
 * Who may write:
 *  - the account itself (its own Pod session), or
 *  - an app the account registered that holds `apods:PostOutbox`: an ATProto post, like or repost is as public as
 *    an outbox post, so it takes the same right. The account is the token's `webid`, never one the app names.
 * What may be written: app.bsky.feed.post, app.bsky.feed.like, app.bsky.feed.repost and app.bsky.graph.follow
 * records, in the account's own repo (the DID the mint returns), with a `$type` that matches the collection. A follow
 * is the same right as an ActivityPub Follow through /api/followable (the same acting-account check): it is how an
 * app follows an account that has only a Bluesky identity. The sidecar turns it into one canonical follow, so an
 * account on both networks is followed once, not twice. A follow's subject must be a DID, never the account's own.
 * Only a post can be updated: a like, repost or follow is made or ended, never changed. The sidecar edits the post's
 * fediverse version with it, and refuses the edit where AT_POST_EDITING=false.
 *
 * Media: `{ url }` names a file on the account's own Pod (one the app uploaded there). The answer is the blob to put in
 * the record's embed, `{ blob, width, height, presentation }`, made by the media pipeline as for a fediverse post: no
 * location or other metadata, within Bluesky's limits, and a GIF as a video with presentation "gif". The pipeline reads
 * the file from the Pod itself, so nothing passes through the app. An address outside the account's Pod is refused:
 * the file is read with the server's own rights, so another account's private file must never be named here.
 *
 * Off switch: APP_ATPROTO_RECORDS=false.
 */
import moleculer from 'moleculer';
import { resolveActingAccount, type ActingAccountContext } from '../utils/app-acting-account.mts';

const { MoleculerError } = moleculer.Errors;

export const WRITABLE_COLLECTIONS = new Set([
  'app.bsky.feed.post',
  'app.bsky.feed.like',
  'app.bsky.feed.repost',
  'app.bsky.graph.follow'
]);
const EDITABLE_COLLECTION = 'app.bsky.feed.post';
const FOLLOW_SUBJECT = /^did:(plc:[a-z2-7]{24}|web:[A-Za-z0-9.-]{1,253}(%3A[0-9]{1,5})?)$/u;
const RECORD_KEY = /^[A-Za-z0-9._:~-]{1,512}$/u;
const DEFAULT_UPSTREAM = 'http://fedify-sidecar:8080';
const TIMEOUT_MS = 15_000;
/** A video may have to be converted first; the sidecar gives the pipeline 150 seconds. */
const MEDIA_TIMEOUT_MS = 170_000;

interface ApiContext {
  params: Record<string, unknown>;
  meta: Record<string, unknown> & {
    webId?: string;
    impersonatedUser?: string;
    $statusCode?: number;
    $responseHeaders?: Record<string, string>;
  };
  call: <T = unknown>(action: string, params?: object, opts?: object) => Promise<T>;
}

interface ServiceThis {
  settings: { path: string; enabled: boolean; baseUrl: string; upstream: string; token: string };
  broker: { call: (action: string, params?: object) => Promise<unknown> };
  logger: { warn: (...args: unknown[]) => void };
  resolveWriter: (ctx: ApiContext) => Promise<string>;
  mintSession: (canonicalAccountId: string) => Promise<{ accessJwt: string; did: string }>;
  recordExists: (repo: string, collection: string, rkey: string) => Promise<boolean>;
  xrpc: (nsid: string, accessJwt: string, body: object) => Promise<{ status: number; body: Record<string, unknown> }>;
}

export function upstreamFromEnv(env: NodeJS.ProcessEnv = process.env): string {
  const upstream = new URL(env.ATPROTO_XRPC_UPSTREAM_URL || DEFAULT_UPSTREAM);
  if (upstream.protocol !== 'http:' && upstream.protocol !== 'https:')
    throw new Error('ATPROTO_XRPC_UPSTREAM_URL must be http(s)');
  return upstream.origin;
}

/** The collection and record key of a request, or a 400. */
export function validateTarget(params: Record<string, unknown>): { collection: string; rkey: string } {
  const collection = typeof params.collection === 'string' ? params.collection : '';
  const rkey = typeof params.rkey === 'string' ? params.rkey : '';
  if (!WRITABLE_COLLECTIONS.has(collection)) {
    throw new MoleculerError('This collection cannot be written by apps', 400, 'InvalidRequest');
  }
  if (!RECORD_KEY.test(rkey) || rkey === '.' || rkey === '..') {
    throw new MoleculerError('Invalid record key', 400, 'InvalidRequest');
  }
  return { collection, rkey };
}

export function validateRecord(collection: string, record: unknown): Record<string, unknown> {
  if (!record || typeof record !== 'object' || Array.isArray(record)) {
    throw new MoleculerError('record must be an object', 400, 'InvalidRequest');
  }
  if ((record as Record<string, unknown>).$type !== collection) {
    throw new MoleculerError('record.$type must match the collection', 400, 'InvalidRequest');
  }
  if (collection === 'app.bsky.graph.follow') {
    const subject = (record as Record<string, unknown>).subject;
    if (typeof subject !== 'string' || !FOLLOW_SUBJECT.test(subject)) {
      throw new MoleculerError('A follow needs a did:plc or did:web subject', 400, 'InvalidRequest');
    }
    const createdAt = (record as Record<string, unknown>).createdAt;
    if (typeof createdAt !== 'string' || Number.isNaN(Date.parse(createdAt))) {
      throw new MoleculerError('A follow needs a createdAt date', 400, 'InvalidRequest');
    }
  }
  return record as Record<string, unknown>;
}

/** A file on the account's own Pod, or a 400/403. Compared as a parsed address, so `..` can't leave the Pod. */
export function validateOwnFile(value: unknown, account: string): string {
  let url: URL;
  try {
    url = new URL(typeof value === 'string' && value.length <= 2048 ? value : '');
  } catch {
    throw new MoleculerError('url must be the address of a file on the Pod', 400, 'InvalidRequest');
  }
  const own = new URL(account);
  const pod = `${own.pathname.replace(/\/$/u, '')}/`;
  if (
    url.origin !== own.origin ||
    !url.pathname.startsWith(pod) ||
    /%2e|%2f|%5c/iu.test(url.pathname) ||
    url.username ||
    url.password
  ) {
    throw new MoleculerError('Only a file on the account’s own Pod can be used', 403, 'Forbidden');
  }
  return `${url.origin}${url.pathname}`;
}

const noStore = (ctx: ApiContext) => {
  ctx.meta.$responseHeaders = {
    ...(ctx.meta.$responseHeaders || {}),
    'Cache-Control': 'no-store',
    Pragma: 'no-cache',
    'X-Content-Type-Options': 'nosniff'
  };
};

/** Passes the sidecar's XRPC answer on: its status and its { error, message } (or the record result). */
function relay(ctx: ApiContext, result: { status: number; body: Record<string, unknown> }) {
  ctx.meta.$statusCode = result.status;
  if (result.status >= 400) {
    return {
      error: typeof result.body.error === 'string' ? result.body.error : 'InternalServerError',
      message: typeof result.body.message === 'string' ? result.body.message : 'The record could not be written'
    };
  }
  return result.body;
}

const AppAtprotoRecordsApiService = {
  name: 'app-atproto-records-api',
  dependencies: ['api'],
  settings: {
    path: '/api/atproto/records',
    enabled: process.env.APP_ATPROTO_RECORDS !== 'false',
    baseUrl: String(process.env.SEMAPPS_HOME_URL || '').replace(/\/$/u, ''),
    upstream: upstreamFromEnv(),
    token: String(process.env.ACTIVITYPODS_TOKEN || '').trim()
  },
  async started(this: ServiceThis) {
    if (!this.settings.enabled) return;
    if (!this.settings.token)
      this.logger.warn('[app-atproto-records-api] No ACTIVITYPODS_TOKEN: app ATProto writes are refused');
    await this.broker.call('api.addRoute', {
      route: {
        name: 'app-atproto-records',
        path: this.settings.path,
        authorization: true,
        authentication: true,
        bodyParsers: { json: { strict: true, limit: '32kb' } },
        onBeforeCall: (ctx: ApiContext) => noStore(ctx),
        aliases: {
          'POST /': 'app-atproto-records-api.create',
          'POST /media': 'app-atproto-records-api.media',
          'POST /update': 'app-atproto-records-api.update',
          'POST /delete': 'app-atproto-records-api.remove'
        }
      },
      toBottom: false
    });
  },
  actions: {
    create: {
      async handler(this: ServiceThis, ctx: ApiContext) {
        const { collection, rkey } = validateTarget(ctx.params);
        const record = validateRecord(collection, ctx.params.record);
        const account = await this.resolveWriter(ctx);
        const session = await this.mintSession(account);
        if (collection === 'app.bsky.graph.follow' && record.subject === session.did) {
          throw new MoleculerError('An account cannot follow itself', 400, 'InvalidRequest');
        }
        return relay(
          ctx,
          await this.xrpc('com.atproto.repo.createRecord', session.accessJwt, {
            repo: session.did,
            collection,
            rkey,
            record
          })
        );
      }
    },
    media: {
      async handler(this: ServiceThis, ctx: ApiContext) {
        const account = await this.resolveWriter(ctx);
        const url = validateOwnFile(ctx.params.url, account);
        // The file is read with the server's own access, so an app must be able to read it itself: an upload of the
        // owner's or of another app is closed to it, though it is on the same Pod.
        const caller = String(ctx.meta.webId || '').trim();
        if (caller !== account) {
          const rights = await ctx.call<{ read?: unknown } | null>('webacl.resource.hasRights', {
            resourceUri: url,
            rights: { read: true },
            webId: caller
          });
          if (rights?.read !== true)
            throw new MoleculerError('The application may not read this file', 403, 'Forbidden');
        }
        if (!this.settings.token) throw new MoleculerError('ATProto writes are unavailable', 503, 'Unavailable');
        const response = await fetch(new URL('/api/internal/atproto/media', this.settings.upstream), {
          method: 'POST',
          headers: {
            accept: 'application/json',
            'content-type': 'application/json',
            authorization: `Bearer ${this.settings.token}`
          },
          body: JSON.stringify({ canonicalAccountId: account, url }),
          redirect: 'error',
          signal: AbortSignal.timeout(MEDIA_TIMEOUT_MS)
        });
        const body = (await response.json().catch(() => ({}))) as Record<string, unknown>;
        // A 401 here is between the servers; an app would take it for its own sign-in having ended.
        return relay(ctx, { status: response.status === 401 ? 502 : response.status, body });
      }
    },
    update: {
      async handler(this: ServiceThis, ctx: ApiContext) {
        const { collection, rkey } = validateTarget(ctx.params);
        if (collection !== EDITABLE_COLLECTION) {
          throw new MoleculerError('Only posts can be updated', 400, 'InvalidRequest');
        }
        const record = validateRecord(collection, ctx.params.record);
        const account = await this.resolveWriter(ctx);
        const session = await this.mintSession(account);
        // A post that is gone answers a plain 404. One deleted after this look isn't brought back either: for a post,
        // the sidecar's putRecord commits an update, which the repository refuses when the record isn't there.
        if (!(await this.recordExists(session.did, collection, rkey))) {
          throw new MoleculerError('There is no such post', 404, 'RecordNotFound');
        }
        return relay(
          ctx,
          await this.xrpc('com.atproto.repo.putRecord', session.accessJwt, {
            repo: session.did,
            collection,
            rkey,
            record
          })
        );
      }
    },
    remove: {
      async handler(this: ServiceThis, ctx: ApiContext) {
        const { collection, rkey } = validateTarget(ctx.params);
        const account = await this.resolveWriter(ctx);
        const session = await this.mintSession(account);
        return relay(
          ctx,
          await this.xrpc('com.atproto.repo.deleteRecord', session.accessJwt, { repo: session.did, collection, rkey })
        );
      }
    }
  },
  methods: {
    /** The local account the write is for: the caller itself, or the user behind an app's token. */
    async resolveWriter(this: ServiceThis, ctx: ApiContext): Promise<string> {
      return resolveActingAccount(ctx as unknown as ActingAccountContext, this.settings.baseUrl);
    },
    async mintSession(this: ServiceThis, canonicalAccountId: string) {
      if (!this.settings.token) throw new MoleculerError('ATProto writes are unavailable', 503, 'Unavailable');
      const response = await fetch(new URL('/api/internal/atproto/session', this.settings.upstream), {
        method: 'POST',
        headers: {
          accept: 'application/json',
          'content-type': 'application/json',
          authorization: `Bearer ${this.settings.token}`
        },
        body: JSON.stringify({ canonicalAccountId }),
        redirect: 'error',
        signal: AbortSignal.timeout(TIMEOUT_MS)
      });
      const payload = (await response.json().catch(() => ({}))) as { accessJwt?: unknown; did?: unknown };
      if (response.status === 404) throw new MoleculerError('This account has no ATProto identity', 404, 'NotFound');
      if (response.status === 403)
        throw new MoleculerError('This account cannot write ATProto records here', 403, 'Forbidden');
      if (!response.ok || typeof payload.accessJwt !== 'string' || typeof payload.did !== 'string') {
        throw new MoleculerError('ATProto writes are unavailable', 502, 'UpstreamFailure');
      }
      return { accessJwt: payload.accessJwt, did: payload.did };
    },
    async recordExists(this: ServiceThis, repo: string, collection: string, rkey: string) {
      const url = new URL('/xrpc/com.atproto.repo.getRecord', this.settings.upstream);
      url.search = new URLSearchParams({ repo, collection, rkey }).toString();
      const response = await fetch(url, {
        headers: { accept: 'application/json' },
        redirect: 'error',
        signal: AbortSignal.timeout(TIMEOUT_MS)
      });
      if (response.ok) return true;
      const { error } = (await response.json().catch(() => ({}))) as { error?: unknown };
      if (error === 'RecordNotFound') return false;
      throw new MoleculerError('ATProto writes are unavailable', 502, 'UpstreamFailure');
    },
    async xrpc(this: ServiceThis, nsid: string, accessJwt: string, body: object) {
      const response = await fetch(new URL(`/xrpc/${nsid}`, this.settings.upstream), {
        method: 'POST',
        headers: {
          accept: 'application/json',
          'content-type': 'application/json',
          authorization: `Bearer ${accessJwt}`
        },
        body: JSON.stringify(body),
        redirect: 'error',
        signal: AbortSignal.timeout(TIMEOUT_MS)
      });
      const payload = (await response.json().catch(() => ({}))) as Record<string, unknown>;
      return { status: response.status, body: payload && typeof payload === 'object' ? payload : {} };
    }
  }
};

export default AppAtprotoRecordsApiService;
export { AppAtprotoRecordsApiService };
