import fetch from 'node-fetch';
import { isBaredomain } from './fep-612d-dns-resolver.mts';

const JSON_LD = 'application/ld+json';
const ACTIVITY_STREAMS_CONTEXT = 'https://www.w3.org/ns/activitystreams';
const XRD_CONTEXT = {
  xrd: 'http://docs.oasis-open.org/ns/xri/xrd-1.0#',
  aliases: {
    '@id': 'xrd:Alias',
    '@type': '@id',
    '@container': '@set'
  }
};

/** An ActivityPub actor, as activitypub.actor.get answers. */
type Actor = Record<string, unknown> & {
  id?: string;
  '@id'?: string;
  '@context'?: unknown;
  alsoKnownAs?: unknown;
  aliases?: unknown;
};
/** A WebFinger resource (JRD), as webfinger.get or a remote server answers. */
interface WebfingerResource {
  links?: unknown;
}
/** A link of a WebFinger resource. */
interface WebfingerLink {
  type?: unknown;
  rel?: unknown;
  href?: unknown;
}
/** The parts of a Moleculer Context the actions and the methods use. */
interface Fep4adbDereferencerContext {
  params: {
    identifier?: unknown;
    contextDomain?: string | null;
    actorId?: string;
    alias?: string;
  };
  call: <T = unknown>(action: string, params: Record<string, unknown>, opts?: { meta: { dataset: string } }) => Promise<T>;
}
/** The parts of the service the actions and the methods use. */
interface Fep4adbDereferencerServiceThis {
  settings: { baseUrl: string; requestTimeoutMs: number };
  logger: { warn: (message: string) => void };
  normalizeUri: (uri: unknown) => string | null;
  getAliases: (actor: Actor | null | undefined) => string[];
  ensureXrdContext: (rawContext: unknown) => unknown[];
  getActor: (ctx: Fep4adbDereferencerContext, actorId: string) => Promise<Actor>;
  extractDomain: (identifier: string, contextDomain: string | null | undefined) => string | null;
  webfingerLookup: (ctx: Fep4adbDereferencerContext, identifier: string, domain: string) => Promise<string | null>;
  extractActivityPubHref: (resource: WebfingerResource | null | undefined) => string | null;
  persistLocalActor: (ctx: Fep4adbDereferencerContext, actorId: string, actorData: Actor) => Promise<void>;
}

export const Fep4adbDereferencerService = {
  name: 'fep-4adb-dereferencer',
  dependencies: ['webfinger', 'activitypub.actor', 'auth.account', 'ldp.resource', 'fep-612d-dns-resolver'],

  settings: {
    baseUrl: process.env.SEMAPPS_HOME_URL || '',
    requestTimeoutMs: 5000
  },

  actions: {
    async dereferenceIdentifier(this: Fep4adbDereferencerServiceThis, ctx: Fep4adbDereferencerContext) {
      const { identifier, contextDomain } = ctx.params;

      if (!identifier || typeof identifier !== 'string') {
        throw new Error('Identifier is required');
      }

      if (identifier.startsWith('http://') || identifier.startsWith('https://')) {
        return ctx.call('activitypub.actor.get', { actorUri: identifier, webId: 'system' });
      }

      // FEP-612d: bare domain names are resolved via DNS _apobjid TXT records.
      if (isBaredomain(identifier)) {
        return ctx.call('fep-612d-dns-resolver.resolveByDomain', { domain: identifier });
      }

      const domain = this.extractDomain(identifier, contextDomain);
      if (!domain) {
        throw new Error(`Cannot determine domain for identifier: ${identifier}`);
      }

      const actorUri = await this.webfingerLookup(ctx, identifier, domain);
      if (!actorUri) {
        throw new Error(`Webfinger lookup failed for identifier: ${identifier}`);
      }

      return ctx.call('activitypub.actor.get', { actorUri, webId: 'system' });
    },

    async addAlias(this: Fep4adbDereferencerServiceThis, ctx: Fep4adbDereferencerContext) {
      const { actorId, alias } = ctx.params;
      if (!actorId || !alias) throw new Error('Actor ID and alias are required');

      const actor = await this.getActor(ctx, actorId);
      const currentAliases = this.getAliases(actor);
      if (currentAliases.includes(alias)) return { success: true, aliases: currentAliases };

      const nextAliases = [...currentAliases, alias];
      const nextActor = {
        ...actor,
        alsoKnownAs: nextAliases,
        aliases: nextAliases,
        '@context': this.ensureXrdContext(actor['@context'])
      };

      await this.persistLocalActor(ctx, actorId, nextActor);
      return { success: true, aliases: nextAliases };
    },

    async removeAlias(this: Fep4adbDereferencerServiceThis, ctx: Fep4adbDereferencerContext) {
      const { actorId, alias } = ctx.params;
      if (!actorId || !alias) throw new Error('Actor ID and alias are required');

      const actor = await this.getActor(ctx, actorId);
      const nextAliases = this.getAliases(actor).filter(a => a !== alias);
      const nextActor = {
        ...actor,
        alsoKnownAs: nextAliases,
        aliases: nextAliases,
        '@context': this.ensureXrdContext(actor['@context'])
      };

      await this.persistLocalActor(ctx, actorId, nextActor);
      return { success: true, aliases: nextAliases };
    },

    async listAliases(this: Fep4adbDereferencerServiceThis, ctx: Fep4adbDereferencerContext) {
      const { actorId } = ctx.params;
      if (!actorId) throw new Error('Actor ID is required');

      const actor = await this.getActor(ctx, actorId);
      return this.getAliases(actor);
    },

    async verifyIdentifier(this: Fep4adbDereferencerServiceThis, ctx: Fep4adbDereferencerContext) {
      const { identifier, actorId, contextDomain } = ctx.params;
      if (!identifier || !actorId) return false;

      try {
        const dereferenced = await ctx.call<Actor | null>('fep-4adb-dereferencer.dereferenceIdentifier', {
          identifier,
          contextDomain
        });
        const resolved = this.normalizeUri(dereferenced?.id || dereferenced?.['@id']);
        const expected = this.normalizeUri(actorId);
        return Boolean(resolved && expected && resolved === expected);
      } catch (e) {
        this.logger.warn(`FEP-4adb verification failed for ${identifier}: ${(e as Error).message}`);
        return false;
      }
    }
  },

  methods: {
    normalizeUri(uri: unknown) {
      if (!uri || typeof uri !== 'string') return null;
      return uri.endsWith('/') ? uri.slice(0, -1) : uri;
    },

    getAliases(actor: Actor | null | undefined) {
      const alsoKnownAs = Array.isArray(actor?.alsoKnownAs) ? actor.alsoKnownAs : [];
      const aliases = Array.isArray(actor?.aliases) ? actor.aliases : [];
      return [...new Set([...alsoKnownAs, ...aliases].filter((v): v is string => typeof v === 'string'))];
    },

    ensureXrdContext(rawContext: unknown) {
      const context: unknown[] = Array.isArray(rawContext) ? [...rawContext] : [rawContext || ACTIVITY_STREAMS_CONTEXT];

      if (!context.includes(ACTIVITY_STREAMS_CONTEXT)) {
        context.unshift(ACTIVITY_STREAMS_CONTEXT);
      }

      const hasXrdContext = context.some(c => typeof c === 'object' && c && (c as { xrd?: unknown }).xrd === XRD_CONTEXT.xrd);

      if (!hasXrdContext) {
        context.push(XRD_CONTEXT);
      }

      return context;
    },

    async getActor(ctx: Fep4adbDereferencerContext, actorId: string) {
      const actor = await ctx.call<Actor | null>('activitypub.actor.get', { actorUri: actorId, webId: 'system' });
      if (!actor) throw new Error(`Actor not found: ${actorId}`);
      return actor;
    },

    extractDomain(identifier: string, contextDomain: string | null | undefined) {
      if (identifier.startsWith('acct:')) {
        const account = identifier.slice('acct:'.length);
        const parts = account.split('@');
        return parts.length === 2 ? parts[1] : null;
      }

      if (identifier.startsWith('mailto:')) {
        const address = identifier.slice('mailto:'.length);
        const parts = address.split('@');
        return parts.length === 2 ? parts[1] : null;
      }

      if (identifier.startsWith('did:')) {
        return contextDomain || null;
      }

      if (identifier.startsWith('http://') || identifier.startsWith('https://')) {
        try {
          return new URL(identifier).hostname;
        } catch {
          return null;
        }
      }

      // FEP-612d bare domain: the domain itself is the identifier.
      if (isBaredomain(identifier)) {
        return identifier;
      }

      return contextDomain || null;
    },

    async webfingerLookup(this: Fep4adbDereferencerServiceThis, ctx: Fep4adbDereferencerContext, identifier: string, domain: string) {
      const localHost = this.settings.baseUrl ? new URL(this.settings.baseUrl).host : null;
      const accountMatch = identifier.match(/^acct:([^@]+)@(.+)$/);

      if (accountMatch && localHost && domain === localHost) {
        const localResource = await ctx.call<WebfingerResource>('webfinger.get', { resource: identifier }).catch(() => null);
        const localHref = this.extractActivityPubHref(localResource);
        if (localHref) return localHref;
      }

      const candidates = [
        `https://${domain}/.well-known/webfinger?resource=${encodeURIComponent(identifier)}`,
        `http://${domain}/.well-known/webfinger?resource=${encodeURIComponent(identifier)}`
      ];

      const errors: string[] = [];
      for (const url of candidates) {
        try {
          const response = await fetch(url, {
            headers: { Accept: 'application/jrd+json, application/json' },
            timeout: this.settings.requestTimeoutMs
          });
          if (!response.ok) continue;

          const body = (await response.json()) as WebfingerResource;
          const href = this.extractActivityPubHref(body);
          if (href) return href;
        } catch (e) {
          errors.push(`${url}: ${(e as Error).message}`);
        }
      }
      if (errors.length > 0) {
        this.logger.warn(
          `FEP-4adb webfinger lookup failed for ${identifier} at ${domain}. Tried: ${errors.join('; ')}`
        );
      }

      if (accountMatch) {
        const account = `${accountMatch[1]}@${accountMatch[2]}`;
        const remoteUri = await ctx.call<string | null>('webfinger.getRemoteUri', { account }).catch(() => null);
        if (remoteUri) return remoteUri;
      }

      return null;
    },

    extractActivityPubHref(resource: WebfingerResource | null | undefined) {
      const links: (WebfingerLink | null | undefined)[] = Array.isArray(resource?.links) ? resource.links : [];
      const link =
        links.find(l => l?.type === 'application/activity+json' && typeof l?.href === 'string') ||
        links.find(l => l?.rel === 'self' && typeof l?.href === 'string');
      return (link?.href as string | undefined) || null;
    },

    async persistLocalActor(this: Fep4adbDereferencerServiceThis, ctx: Fep4adbDereferencerContext, actorId: string, actorData: Actor) {
      if (!this.settings.baseUrl || !actorId.startsWith(this.settings.baseUrl)) {
        throw new Error('Only local actors can be updated');
      }

      const account = await ctx.call<{ username?: string } | null>('auth.account.findByWebId', { webId: actorId }).catch(() => null);
      const options = account?.username ? { meta: { dataset: account.username } } : undefined;

      await ctx.call(
        'ldp.resource.put',
        {
          resourceUri: actorId,
          resource: actorData,
          contentType: JSON_LD,
          webId: 'system'
        },
        options
      );
    }
  }
};

// Moleculer's service loader reads the default export.
export default Fep4adbDereferencerService;
