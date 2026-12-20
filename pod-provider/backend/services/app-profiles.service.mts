/**
 * App profile pictures: an app can show its own avatar and banner for an account, inside that app only.
 *
 * The Pod's own profile picture and banner (the actor's `icon` and `image`, and the avatar and banner of the
 * account's Bluesky profile) stay the default everywhere. An app the account registered may set its own pair, which
 * it shows to its own users; it never changes the actor, the Bluesky profile or what any other app shows.
 *
 *  - Kept in the Pod, so it moves with the Pod: one entry per app in an owner-only `/app-profiles` collection,
 *    made on the first override, so accounts that never use one cost nothing.
 *  - The pictures must be files in the same Pod that anyone can already read. The Pod never widens access to a file
 *    on an app's word, so an app can't use this to publish a private file.
 *  - An app sets and clears only its own entry, and needs `apods:PostOutbox` like any other public write, since the
 *    pictures are shown to other people. The account itself can list every app's entry and clear any of them.
 *  - Anyone can read an account's picture for one app (GET /api/app-profile/public?actor=…&app=…): the override where
 *    the app set one, the Pod default for the rest, so an app always has a picture to show.
 *
 * Off switch: APP_PROFILES=false.
 */
import crypto from 'crypto';
import urlJoin from 'url-join';
import moleculer from 'moleculer';
import { getDatasetFromUri } from '@semapps/ldp';
import { MIME_TYPES } from '@semapps/mime-types';
import { sanitizeSparqlQuery } from '@semapps/triplestore';
import { resolveActingAccount, type ActingAccountContext } from '../utils/app-acting-account.mts';
import { imageUrlOf } from '../middlewares/remote-profile-media.mts';

const { MoleculerError } = moleculer.Errors;

const AS = 'https://www.w3.org/ns/activitystreams#';
const APODS = 'http://activitypods.org/ns/core#';
export const APP_PROFILES_PREDICATE = `${APODS}appProfiles`;
const XSD_DATETIME = 'http://www.w3.org/2001/XMLSchema#dateTime';
// No character that could end an IRI in SPARQL, or that the stores would refuse.
const IRI_BODY = /^[^\s<>"{}|\\^`]+$/;

export type PictureSource = 'app' | 'pod';
export interface AppProfile {
  app: string;
  icon: string | null;
  image: string | null;
  updated: string | null;
}
export interface ResolvedProfile {
  icon: string | null;
  image: string | null;
  source: { icon: PictureSource; image: PictureSource };
}

interface CallOpts {
  meta?: Record<string, unknown>;
}
interface Caller {
  call: <T = unknown>(action: string, params?: object, opts?: CallOpts) => Promise<T>;
}
interface ApiContext extends Caller {
  params: Record<string, unknown>;
  meta: Record<string, unknown> & {
    webId?: string;
    impersonatedUser?: string;
    $statusCode?: number;
    $responseHeaders?: Record<string, string>;
  };
}
interface ServiceThis {
  settings: {
    enabled: boolean;
    baseUrl: string;
    collectionOptions: Record<string, unknown> & { path: string };
  };
  knownCollections: Set<string>;
  broker: { call: (action: string, params?: object) => Promise<unknown> };
  collectionUri: (actorUri: string) => string;
  collectionExists: (ctx: Caller, actorUri: string) => Promise<boolean>;
  ensureCollection: (ctx: Caller, actorUri: string) => Promise<string>;
  readEntry: (ctx: Caller, actorUri: string, appUri: string) => Promise<AppProfile | null>;
  readDefaults: (ctx: Caller, actorUri: string) => Promise<{ icon: string | null; image: string | null }>;
  requirePicture: (ctx: Caller, actorUri: string, value: unknown, field: string) => Promise<string | null>;
  requireLocalActor: (value: unknown) => string;
  whoIsAsking: (ctx: ApiContext) => Promise<{ account: string; app: string | null }>;
  appFor: (ctx: ApiContext, asker: { account: string; app: string | null }) => string;
}

/** An http(s) URI that is safe to write into a SPARQL update. */
export function isHttpIri(value: unknown): value is string {
  if (typeof value !== 'string' || value.length > 2048 || !IRI_BODY.test(value)) return false;
  try {
    const url = new URL(value);
    return (url.protocol === 'https:' || url.protocol === 'http:') && Boolean(url.hostname) && !url.username && !url.password;
  } catch {
    return false;
  }
}

/** Whether a URL names a resource inside the account's own Pod (below the actor, as Pod files are). */
export function isInPod(actorUri: string, url: string): boolean {
  const base = actorUri.replace(/\/$/u, '');
  if (!url.startsWith(`${base}/`)) return false;
  // No climbing out of the Pod through dot segments.
  try {
    return new URL(url).href.startsWith(`${base}/`) && !/\/\.\.?(\/|$)/u.test(new URL(url).pathname);
  } catch {
    return false;
  }
}

const ACTOR_TYPES = new Set(['Person', 'Service', 'Organization', 'Group', 'Application']);

/** An account URI of this provider: the base URL and one path segment, with no query or fragment. */
export function isAccountUri(baseUrl: string, value: string): boolean {
  const base = String(baseUrl || '').replace(/\/$/u, '');
  if (!base || !value.startsWith(`${base}/`)) return false;
  try {
    const url = new URL(value);
    const baseUrlObj = new URL(base);
    if (url.origin !== baseUrlObj.origin || url.search || url.hash) return false;
    const rest = url.pathname.slice(baseUrlObj.pathname.replace(/\/$/u, '').length);
    return /^\/[^/]+$/u.test(rest) && !/^\/\.\.?$/u.test(rest);
  } catch {
    return false;
  }
}

/** Whether a document is the actor itself: its own id, with an ActivityStreams actor type. */
export function isActorDocument(doc: Record<string, unknown>, actorUri: string): boolean {
  const id = doc.id ?? doc['@id'];
  if (id !== undefined && id !== actorUri) return false;
  const raw = doc.type ?? doc['@type'];
  const types = (Array.isArray(raw) ? raw : [raw]).map(t => String(t ?? '').replace(/^(as:|https:\/\/www\.w3\.org\/ns\/activitystreams#)/u, ''));
  return types.some(t => ACTOR_TYPES.has(t));
}

/** The entry that holds one app's pictures, named from the app's URI. */
export function entryUri(collectionUri: string, appUri: string): string {
  return `${collectionUri}#p-${crypto.createHash('sha256').update(appUri).digest('hex').slice(0, 32)}`;
}

/** One write: the app's entry replaced by the new pictures (or only removed when both are empty). */
export function setUpdate(
  collectionUri: string,
  appUri: string,
  icon: string | null,
  image: string | null,
  updated: string
): string {
  const entry = entryUri(collectionUri, appUri);
  const insert =
    icon || image
      ? `INSERT {
      <${collectionUri}> <${AS}items> <${entry}> .
      <${entry}> a <${APODS}AppProfile> ;
        <${APODS}appProfileFor> <${appUri}> ;
        <${AS}updated> "${updated}"^^<${XSD_DATETIME}> .
      ${icon ? `<${entry}> <${AS}icon> <${icon}> .` : ''}
      ${image ? `<${entry}> <${AS}image> <${image}> .` : ''}
    }`
      : '';
  return sanitizeSparqlQuery`
    DELETE {
      <${collectionUri}> <https://www.w3.org/ns/activitystreams#items> <${entry}> .
      <${entry}> ?p ?o .
    }
    ${insert}
    WHERE {
      OPTIONAL { <${entry}> ?p ?o . }
    }
  `;
}

/** The pictures of every app (or of one app), newest first. */
export function listQuery(collectionUri: string, appUri?: string): string {
  const only = appUri ? `FILTER(?app = <${appUri}>)` : '';
  return `
    SELECT ?app ?icon ?image ?updated
    WHERE {
      <${collectionUri}> <${AS}items> ?entry .
      ?entry <${APODS}appProfileFor> ?app .
      OPTIONAL { ?entry <${AS}icon> ?icon . }
      OPTIONAL { ?entry <${AS}image> ?image . }
      OPTIONAL { ?entry <${AS}updated> ?updated . }
      ${only}
    }
    ORDER BY DESC(?updated) STR(?app)
    LIMIT 200
  `;
}

export function rowsToProfiles(rows: unknown): AppProfile[] {
  return (Array.isArray(rows) ? rows : [])
    .filter(row => typeof row?.app?.value === 'string')
    .map(row => ({
      app: row.app.value as string,
      icon: typeof row.icon?.value === 'string' ? row.icon.value : null,
      image: typeof row.image?.value === 'string' ? row.image.value : null,
      updated: typeof row.updated?.value === 'string' ? row.updated.value : null
    }));
}

/** The app's picture where it set one, the Pod default for the rest. */
export function resolveProfile(
  defaults: { icon: string | null; image: string | null },
  override: AppProfile | null
): ResolvedProfile {
  return {
    icon: override?.icon ?? defaults.icon,
    image: override?.image ?? defaults.image,
    source: { icon: override?.icon ? 'app' : 'pod', image: override?.image ? 'app' : 'pod' }
  };
}

const noStore = (ctx: ApiContext) => {
  ctx.meta.$responseHeaders = {
    ...(ctx.meta.$responseHeaders || {}),
    'Cache-Control': 'no-store',
    Pragma: 'no-cache',
    'X-Content-Type-Options': 'nosniff'
  };
};

const AppProfilesService = {
  name: 'app-profiles',
  dependencies: ['api', 'activitypub.collection', 'activitypub.collections-registry', 'triplestore'],
  settings: {
    enabled: process.env.APP_PROFILES !== 'false',
    baseUrl: String(process.env.SEMAPPS_HOME_URL || '').replace(/\/$/u, ''),
    collectionOptions: {
      path: '/app-profiles',
      attachPredicate: APP_PROFILES_PREDICATE,
      ordered: false,
      dereferenceItems: false,
      // Owner only. Each app's pictures are read through the routes below, one app at a time.
      permissions: {}
    }
  },
  created(this: ServiceThis) {
    this.knownCollections = new Set();
  },
  async started(this: ServiceThis) {
    if (!this.settings.enabled) return;
    await this.broker.call('api.addRoute', {
      route: {
        name: 'app-profile',
        path: '/api/app-profile',
        authorization: true,
        authentication: true,
        bodyParsers: { json: { strict: true, limit: '8kb' } },
        onBeforeCall: (ctx: ApiContext) => noStore(ctx),
        aliases: {
          'GET /': 'app-profiles.mine',
          'POST /': 'app-profiles.set',
          'POST /clear': 'app-profiles.clear',
          'GET /all': 'app-profiles.list'
        }
      },
      toBottom: false
    });
    await this.broker.call('api.addRoute', {
      route: {
        name: 'app-profile-public',
        path: '/api/app-profile/public',
        authorization: false,
        authentication: false,
        aliases: { 'GET /': 'app-profiles.resolve' }
      },
      toBottom: false
    });
  },
  actions: {
    /** Anyone: an account's pictures for one app. */
    resolve: {
      async handler(this: ServiceThis, ctx: ApiContext): Promise<ResolvedProfile> {
        const actorUri = this.requireLocalActor(ctx.params.actor);
        const appUri = ctx.params.app;
        if (!isHttpIri(appUri)) throw new MoleculerError('app must be the URI of an app', 400, 'INVALID_APP');
        const defaults = await this.readDefaults(ctx, actorUri);
        return resolveProfile(defaults, await this.readEntry(ctx, actorUri, appUri));
      }
    },
    /** The account or one of its apps: the pictures that app shows. */
    mine: {
      async handler(this: ServiceThis, ctx: ApiContext): Promise<ResolvedProfile & { app: string }> {
        const asker = await this.whoIsAsking(ctx);
        const app = this.appFor(ctx, asker);
        const defaults = await this.readDefaults(ctx, asker.account);
        return { app, ...resolveProfile(defaults, await this.readEntry(ctx, asker.account, app)) };
      }
    },
    /** The account or one of its apps: set that app's pictures. */
    set: {
      async handler(this: ServiceThis, ctx: ApiContext) {
        const asker = await this.whoIsAsking(ctx);
        const app = this.appFor(ctx, asker);
        const icon = await this.requirePicture(ctx, asker.account, ctx.params.icon, 'icon');
        const image = await this.requirePicture(ctx, asker.account, ctx.params.image, 'image');
        if (!icon && !image) throw new MoleculerError('Give an icon, an image or both, or use clear', 400, 'NOTHING_TO_SET');
        const collectionUri = await this.ensureCollection(ctx, asker.account);
        await ctx.call('triplestore.update', {
          query: setUpdate(collectionUri, app, icon, image, new Date().toISOString()),
          dataset: getDatasetFromUri(asker.account),
          webId: 'system'
        });
        return { app, icon, image };
      }
    },
    /** The account or one of its apps: go back to the Pod pictures in that app. */
    clear: {
      async handler(this: ServiceThis, ctx: ApiContext) {
        const asker = await this.whoIsAsking(ctx);
        const app = this.appFor(ctx, asker);
        // Never overridden: nothing to clear, and no write.
        if (await this.collectionExists(ctx, asker.account)) {
          await ctx.call('triplestore.update', {
            query: setUpdate(this.collectionUri(asker.account), app, null, null, new Date().toISOString()),
            dataset: getDatasetFromUri(asker.account),
            webId: 'system'
          });
        }
        return { app, cleared: true };
      }
    },
    /** The account only: every app that has its own pictures. */
    list: {
      async handler(this: ServiceThis, ctx: ApiContext): Promise<{ profiles: AppProfile[] }> {
        const asker = await this.whoIsAsking(ctx);
        if (asker.app) throw new MoleculerError('Only the account itself can list every app', 403, 'Forbidden');
        if (!(await this.collectionExists(ctx, asker.account))) return { profiles: [] };
        const rows = await ctx.call('triplestore.query', {
          query: listQuery(this.collectionUri(asker.account)),
          accept: MIME_TYPES.JSON,
          dataset: getDatasetFromUri(asker.account),
          webId: 'system'
        });
        return { profiles: rowsToProfiles(rows) };
      }
    }
  },
  methods: {
    collectionUri(this: ServiceThis, actorUri: string) {
      return urlJoin(actorUri, this.settings.collectionOptions.path);
    },
    async collectionExists(this: ServiceThis, ctx: Caller, actorUri: string) {
      const uri = this.collectionUri(actorUri);
      if (this.knownCollections.has(uri)) return true;
      const exists = await ctx.call<boolean>(
        'activitypub.collection.exist',
        { resourceUri: uri },
        { meta: { webId: 'system', dataset: getDatasetFromUri(actorUri) } }
      );
      if (exists) this.knownCollections.add(uri);
      return Boolean(exists);
    },
    async ensureCollection(this: ServiceThis, ctx: Caller, actorUri: string) {
      const uri = this.collectionUri(actorUri);
      if (await this.collectionExists(ctx, actorUri)) return uri;
      await ctx.call(
        'activitypub.collections-registry.createAndAttachCollection',
        { objectUri: actorUri, collection: this.settings.collectionOptions },
        { meta: { webId: actorUri, dataset: getDatasetFromUri(actorUri) } }
      );
      this.knownCollections.add(uri);
      return uri;
    },
    async readEntry(this: ServiceThis, ctx: Caller, actorUri: string, appUri: string) {
      if (!(await this.collectionExists(ctx, actorUri))) return null;
      const rows = await ctx.call('triplestore.query', {
        query: listQuery(this.collectionUri(actorUri), appUri),
        accept: MIME_TYPES.JSON,
        dataset: getDatasetFromUri(actorUri),
        webId: 'system'
      });
      return rowsToProfiles(rows)[0] ?? null;
    },
    async readDefaults(this: ServiceThis, ctx: Caller, actorUri: string) {
      const actor = await ctx
        .call<Record<string, unknown> | null>(
          'ldp.resource.get',
          { resourceUri: actorUri, accept: MIME_TYPES.JSON },
          { meta: { webId: 'system', dataset: getDatasetFromUri(actorUri) } }
        )
        .catch(() => null);
      // Only an actor's own pictures, never another resource's: anything that isn't an actor reads as missing.
      if (!actor || !isActorDocument(actor, actorUri)) throw new MoleculerError('No such account', 404, 'NotFound');
      return { icon: imageUrlOf(actor.icon), image: imageUrlOf(actor.image) };
    },
    /** A picture an app may use: a file in the account's own Pod that anyone can already read, or nothing. */
    async requirePicture(this: ServiceThis, ctx: Caller, actorUri: string, value: unknown, field: string) {
      if (value === undefined || value === null || value === '') return null;
      if (!isHttpIri(value) || !isInPod(actorUri, value)) {
        throw new MoleculerError(`${field} must be a file in this account's Pod`, 400, 'INVALID_PICTURE');
      }
      const rights = await ctx
        .call<{ read?: unknown } | null>('webacl.resource.hasRights', {
          resourceUri: value,
          rights: { read: true },
          webId: 'anon'
        })
        .catch(() => null);
      if (rights?.read !== true) {
        throw new MoleculerError(`${field} must be a public file in this account's Pod`, 400, 'PICTURE_NOT_PUBLIC');
      }
      return value;
    },
    requireLocalActor(this: ServiceThis, value: unknown) {
      const base = this.settings.baseUrl;
      if (!isHttpIri(value) || !isAccountUri(base, value)) {
        throw new MoleculerError('actor must be an account of this provider', 400, 'INVALID_ACTOR');
      }
      return value;
    },
    /** The account, and the app when an app is asking (never one the app names). */
    async whoIsAsking(this: ServiceThis, ctx: ApiContext) {
      const account = await resolveActingAccount(ctx as unknown as ActingAccountContext, this.settings.baseUrl);
      const caller = String(ctx.meta.webId || '').trim();
      return { account, app: caller !== account ? caller : null };
    },
    /** An app acts for itself only; the account names the app it means. */
    appFor(this: ServiceThis, ctx: ApiContext, asker: { account: string; app: string | null }) {
      const named = ctx.params.app;
      if (asker.app) {
        if (named !== undefined && named !== asker.app) {
          throw new MoleculerError('An app can only change its own pictures', 403, 'Forbidden');
        }
        return asker.app;
      }
      if (!isHttpIri(named)) throw new MoleculerError('app must be the URI of an app', 400, 'INVALID_APP');
      return named;
    }
  }
};

export default AppProfilesService;
export { AppProfilesService };
