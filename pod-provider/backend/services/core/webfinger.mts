import { createRequire } from 'node:module';
import { WebfingerService } from '@semapps/webfinger';

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../../config/config.js') as { BASE_URL: string };

/** A WebFinger resource (JRD), as the upstream get action answers. */
interface WebfingerResponse {
  subject?: unknown;
  aliases?: unknown;
  links?: unknown;
}
/** The parts of a Moleculer Context the hook uses. */
interface WebfingerContext {
  params?: { resource?: unknown };
  locals?: { subject?: string };
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}
/** The parts of the service the hook uses. */
interface WebfingerServiceThis {
  settings?: { domainName?: string | null };
  logger: { debug: (message: string) => void };
}

export const ProviderWebfingerService = {
  mixins: [WebfingerService],
  settings: {
    baseUrl: CONFIG.BASE_URL
  },
  // The upstream action answers for acct: addresses only; a question about an actor's own address is turned into one.
  //
  // Addresses on a domain of a person's own (services/fediverse-address.service.mts): the upstream action knows this
  // server's domain only, so the question is put to it in those terms, and the answer names the present address.
  //
  // FEP-3B86 §3 — append Activity Intent link templates to every WebFinger
  // response without forking the upstream @semapps/webfinger action.
  hooks: {
    before: {
      async get(this: WebfingerServiceThis, ctx: WebfingerContext) {
        const asked = ctx.params?.resource;
        const host = this.settings?.domainName;
        if (typeof asked !== 'string' || !host) return;
        let resource = asked;
        // Asked about the account's permanent address, as Iceshrimp.NET does to learn what people call the account.
        if (asked.startsWith(`${new URL(CONFIG.BASE_URL).origin}/`)) {
          const account = (await ctx.call('auth.account.findByWebId', { webId: asked })) as {
            username?: string;
            deletedAt?: string | null;
          } | null;
          if (!account?.username || account.deletedAt) return;
          resource = `acct:${account.username}@${host}`;
          ctx.params = { ...ctx.params, resource };
        }
        if (!resource.startsWith('acct:')) return;
        const own = (await ctx.call('fediverse-address.forWebfinger', { resource, host }).catch(error => {
          // The addresses of this server go on working without that service.
          this.logger.debug(`Own addresses unavailable: ${(error as Error).message}`);
          return null;
        })) as { resource: string; subject: string } | null;
        if (!own) return;
        ctx.params = { ...ctx.params, resource: own.resource };
        ctx.locals = { ...ctx.locals, subject: own.subject };
      }
    },
    after: {
      async get(this: WebfingerServiceThis, ctx: WebfingerContext, res: WebfingerResponse | null | undefined) {
        if (!res || !Array.isArray(res.links)) return res;
        if (ctx.locals?.subject) res.subject = ctx.locals.subject;
        try {
          const intentLinks = await ctx.call('fep-3b86-activity-intents.getLinks', {});
          if (Array.isArray(intentLinks) && intentLinks.length > 0) {
            res.links.push(...intentLinks);
          }
        } catch (e) {
          // Activity Intents are advisory; WebFinger remains available if the
          // companion intent service is unavailable.
          this.logger.debug(`FEP-3B86 intent links unavailable: ${(e as Error).message}`);
        }
        return res;
      }
    }
  }
};

// Moleculer's service loader reads the default export.
export default ProviderWebfingerService;
