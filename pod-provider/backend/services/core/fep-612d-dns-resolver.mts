/**
 * FEP-612d: Identifying ActivityPub Objects through DNS
 *
 * This service implements FEP-612d, which allows a bare domain name to be
 * resolved to an ActivityPub object via a DNS TXT record.
 *
 * Algorithm:
 *   1. Given a domain name (e.g. "mymath.rocks"), perform a DNS TXT lookup
 *      for "_apobjid.<domain>" (e.g. "_apobjid.mymath.rocks").
 *   2. The TXT record value is the URI of the ActivityPub object.
 *   3. Fetch that URI with an Accept: application/activity+json header and
 *      return the resulting object.
 *
 * The resolved object URI may also be added to the actor's alsoKnownAs so
 * the domain acts as a verified alias per the FEP discussion notes.
 *
 * @see https://codeberg.org/fediverse/fep/src/branch/main/fep/612d/fep-612d.md
 */

import dnsModule from 'dns';

const dns = dnsModule.promises;

// Regex for a "bare" domain name: no scheme, no path, no @-sign.
// Matches things like "example.com", "sub.example.co.uk", etc.
const BARE_DOMAIN_RE = /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$/;

/** Return true if the string looks like a bare domain name. */
export function isBaredomain(str: unknown): boolean {
  return typeof str === 'string' && BARE_DOMAIN_RE.test(str);
}

/** An ActivityPub object, as activitypub.actor.get or a direct fetch answers. */
type ApObject = Record<string, unknown> & { id?: string; '@id'?: string; alsoKnownAs?: unknown };
/** The parts of a Moleculer Context the actions use. */
interface Fep612dContext {
  params: { domain?: string; actorId?: string };
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}
/** The settings of the service. */
interface Fep612dSettings {
  txtPrefix: string;
  dnsTimeoutMs: number;
  addToAlsoKnownAs: boolean;
}
/** The parts of the service the actions and the methods use. */
interface Fep612dServiceThis {
  settings: Fep612dSettings;
  logger: {
    info: (message: string) => void;
    warn: (message: string) => void;
    debug: (message: string) => void;
  };
  broker: { call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T> };
  lookupTxtRecord: (domain: string) => Promise<string | null>;
  fetchActivityPubObject: (uri: string) => Promise<unknown>;
}

export const Fep612dDnsResolverService = {
  name: 'fep-612d-dns-resolver',

  settings: {
    // DNS TXT record prefix defined by FEP-612d
    txtPrefix: '_apobjid',

    // Timeout in ms for DNS queries
    dnsTimeoutMs: 5000,

    // Whether to add the resolved domain to the actor's alsoKnownAs
    addToAlsoKnownAs: true
  },

  actions: {
    /**
     * Look up the _apobjid TXT record for a domain and return the raw URI
     * string found in that record, or null if none is found.
     *
     * @param {string} domain - Bare domain name, e.g. "mymath.rocks"
     * @returns {string|null} The ActivityPub object URI from DNS, or null
     */
    async lookupDnsTxtRecord(this: Fep612dServiceThis, ctx: Fep612dContext) {
      const { domain } = ctx.params;

      if (!isBaredomain(domain)) {
        throw new Error(`Invalid domain: "${domain}"`);
      }

      return this.lookupTxtRecord(domain as string);
    },

    /**
     * Resolve a bare domain name to an ActivityPub object using FEP-612d.
     *
     * Steps:
     *   1. Look up "_apobjid.<domain>" TXT record.
     *   2. Fetch the ActivityPub object at the URI found in that record.
     *
     * @param {string} domain - Bare domain name, e.g. "mymath.rocks"
     * @returns {object} The ActivityPub object
     */
    async resolveByDomain(this: Fep612dServiceThis, ctx: Fep612dContext) {
      const { domain } = ctx.params;

      if (!isBaredomain(domain)) {
        throw new Error(`"${domain}" is not a valid bare domain name`);
      }

      const objectUri = await this.lookupTxtRecord(domain as string);

      if (!objectUri) {
        throw new Error(`No ${this.settings.txtPrefix}.${domain} TXT record found`);
      }

      this.logger.info(`[FEP-612d] ${this.settings.txtPrefix}.${domain} → ${objectUri}`);

      return this.fetchActivityPubObject(objectUri);
    },

    /**
     * Resolve a bare domain to an ActivityPub object and, if addToAlsoKnownAs
     * is enabled, add the domain to the resolved actor's alsoKnownAs list.
     *
     * @param {string} domain  - Bare domain name
     * @param {string} actorId - (optional) actor URI to update; if omitted the
     *                           id of the resolved object is used
     * @returns {object} { object, alsoKnownAsUpdated }
     */
    async resolveAndLink(this: Fep612dServiceThis, ctx: Fep612dContext) {
      const { domain, actorId } = ctx.params;

      const object = await ctx.call<ApObject>('fep-612d-dns-resolver.resolveByDomain', {
        domain
      });

      const targetId = actorId || object.id || object['@id'];
      let alsoKnownAsUpdated = false;

      if (this.settings.addToAlsoKnownAs && targetId) {
        try {
          await ctx.call('fep-612d-dns-resolver.addDomainToAlsoKnownAs', {
            actorId: targetId,
            domain
          });
          alsoKnownAsUpdated = true;
        } catch (err) {
          this.logger.warn(`[FEP-612d] Could not add domain "${domain}" to alsoKnownAs of ${targetId}: ${(err as Error).message}`);
        }
      }

      return { object, alsoKnownAsUpdated };
    },

    /**
     * Add a domain name to an actor's alsoKnownAs array.
     *
     * The domain is stored as a plain string (not a URI) because FEP-612d
     * identifies objects by domain name, not by a URI scheme.  Consumers
     * that need the full ActivityPub URI should call resolveByDomain first.
     *
     * @param {string} actorId - The actor's HTTP(S) URI
     * @param {string} domain  - The bare domain name to record
     * @returns {{ success: boolean, alsoKnownAs: string[] }}
     */
    async addDomainToAlsoKnownAs(this: Fep612dServiceThis, ctx: Fep612dContext) {
      const { actorId, domain } = ctx.params;

      if (!actorId || !domain) {
        throw new Error('actorId and domain are required');
      }

      const actor = await ctx.call<ApObject>('activitypub.actor.get', { id: actorId });

      let alsoKnownAs = (actor.alsoKnownAs || []) as unknown[];
      if (!Array.isArray(alsoKnownAs)) {
        alsoKnownAs = [alsoKnownAs];
      }

      if (!alsoKnownAs.includes(domain)) {
        alsoKnownAs = [...alsoKnownAs, domain];

        await ctx.call('activitypub.actor.update', {
          id: actorId,
          data: { ...actor, alsoKnownAs }
        });

        this.logger.info(`[FEP-612d] Added domain "${domain}" to alsoKnownAs of ${actorId}`);
      }

      return { success: true, alsoKnownAs };
    },

    /**
     * Remove a domain name from an actor's alsoKnownAs array.
     *
     * @param {string} actorId - The actor's HTTP(S) URI
     * @param {string} domain  - The bare domain name to remove
     */
    async removeDomainFromAlsoKnownAs(ctx: Fep612dContext) {
      const { actorId, domain } = ctx.params;

      if (!actorId || !domain) {
        throw new Error('actorId and domain are required');
      }

      const actor = await ctx.call<ApObject>('activitypub.actor.get', { id: actorId });

      let alsoKnownAs = (actor.alsoKnownAs || []) as unknown[];
      if (!Array.isArray(alsoKnownAs)) {
        alsoKnownAs = [alsoKnownAs];
      }

      alsoKnownAs = alsoKnownAs.filter(a => a !== domain);

      await ctx.call('activitypub.actor.update', {
        id: actorId,
        data: { ...actor, alsoKnownAs }
      });

      return { success: true, alsoKnownAs };
    }
  },

  methods: {
    /**
     * Perform the DNS TXT lookup for "_apobjid.<domain>".
     *
     * Returns the first non-empty TXT string value found, or null.
     *
     * @private
     */
    async lookupTxtRecord(this: Fep612dServiceThis, domain: string) {
      const fqdn = `${this.settings.txtPrefix}.${domain}`;

      let records: string[][];
      try {
        // dns.resolveTxt returns string[][] – each record is an array of
        // chunks that should be concatenated per RFC 4408 §3.1.3.
        records = await Promise.race([
          dns.resolveTxt(fqdn),
          new Promise<never>((_, reject) =>
            setTimeout(() => reject(new Error(`DNS timeout for ${fqdn}`)), this.settings.dnsTimeoutMs)
          )
        ]);
      } catch (err) {
        if (
          (err as NodeJS.ErrnoException).code === 'ENOTFOUND' ||
          (err as NodeJS.ErrnoException).code === 'ENODATA' ||
          (err as NodeJS.ErrnoException).code === 'ESERVFAIL'
        ) {
          this.logger.debug(`[FEP-612d] No TXT record at ${fqdn}: ${(err as NodeJS.ErrnoException).code}`);
          return null;
        }
        throw err;
      }

      for (const chunks of records) {
        const value = chunks.join('').trim();
        if (value) {
          return value;
        }
      }

      return null;
    },

    /**
     * Fetch an ActivityPub object by URI.
     *
     * Sends an Accept: application/activity+json header.  Falls back to a
     * direct fetch when the broker's activitypub.actor service is
     * unavailable.
     *
     * @private
     */
    async fetchActivityPubObject(this: Fep612dServiceThis, uri: string) {
      // Prefer the broker's actor service so that caching/signing is applied.
      try {
        return await this.broker.call('activitypub.actor.get', { id: uri });
      } catch (err) {
        // If the actor service doesn't know about this URI (e.g. it's a
        // non-Actor object), fall back to a plain HTTP fetch.
        this.logger.debug(
          `Broker activitypub.actor.get failed for ${uri}, falling back to direct fetch: ${(err as Error).message}`
        );
      }

      const response = await fetch(uri, {
        headers: {
          Accept: 'application/activity+json, application/ld+json; profile="https://www.w3.org/ns/activitystreams"'
        }
      });

      if (!response.ok) {
        throw new Error(`Failed to fetch ActivityPub object at ${uri}: HTTP ${response.status}`);
      }

      return response.json();
    }
  },

  // Export the bare-domain predicate so other services can reuse it (the schema
  // has always carried it too).
  isBaredomain
};

// Moleculer's service loader reads the default export.
export default Fep612dDnsResolverService;
