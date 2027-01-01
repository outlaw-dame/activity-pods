/**
 * An account's fediverse address: `@alice@<this server>`, or `@alice@` on a domain of the person's own.
 *
 * For the owner, signed in on this provider's own pages (an app's token is not enough):
 *   GET    /api/fediverse-address                  the address now, and the one of this server
 *   POST   /api/fediverse-address/check {domain}   whether the domain leads to this account, and what to add if not
 *   POST   /api/fediverse-address {domain}         use it
 *   DELETE /api/fediverse-address                  go back to this server's address
 *
 * Only the address people see and type changes. The account's permanent address (WebID and actor) stays, and with it
 * followers, posts and keys; so does the address of this server, which goes on working for good. WebFinger
 * (services/core/webfinger.mts) answers for both and names the present one; the actor states it too (FEP-2c59), and
 * an Update tells followers' servers to look again.
 *
 * A domain is looked at again once a day. When it has not led here for three days, the account goes back to this
 * server's address and its owner gets a mail.
 *
 * Needs Postgres (NOTIFICATIONS_PG_URL or DATABASE_URL). FEDIVERSE_OWN_DOMAINS=false turns it off.
 */
import { createRequire } from 'node:module';
import { getDatasetFromUri } from '@semapps/ldp';
import moleculer from 'moleculer';
import { isPublicHandle, tidyOwnHandle } from '../lib/atproto-own-handle.mts';
import { ownAddressProblem, parseAcct } from '../lib/fediverse-own-address.mts';
import type { AddressProblem } from '../lib/fediverse-own-address.mts';
import { FediverseAddressesStore } from '../utils/fediverse-addresses-store.mts';
import type { PoolLike } from '../utils/notifications-store.mts';
import { mailboxOf } from '../utils/login-of-identity.mts';
import { mailLanguage, pickTranslation } from '../utils/mail-language.mts';
import { fediverseAddressLostMail } from '../utils/mail-texts.mts';
import { verifyOwnerSession } from '../utils/owner-session.mts';
import { enforceUserRateLimit } from '../utils/user-rate-limit.mts';
import { WEBFINGER_PREDICATE } from '../utils/webfinger-jsonld-terms.mts';

const { MoleculerError } = moleculer.Errors;
const require = createRequire(import.meta.url);
// Read with require(), as in management.mts: under Jest a default import of an ES module package gets the whole module.
const rdf = (require('@rdfjs/data-model').default || require('@rdfjs/data-model')) as {
  quad: (subject: unknown, predicate: unknown, object: unknown) => unknown;
  namedNode: (value: string) => unknown;
  literal: (value: string) => unknown;
};

const PATH = '/api/fediverse-address';
const AS_CONTEXT = 'https://www.w3.org/ns/activitystreams';
const AS_PUBLIC = `${AS_CONTEXT}#Public`;
const LOOK_EVERY_MS = 60 * 60 * 1000;
const LOOK_AT_MOST = 50;
const LOST_AFTER_MS = 3 * 24 * 60 * 60 * 1000;

interface Account {
  webId?: string;
  username?: string;
  email?: string;
  deletedAt?: string | null;
}
interface AddressContext {
  params: Record<string, unknown>;
  meta: Record<string, unknown> & { $headers?: Record<string, unknown> };
  call: <T = unknown>(action: string, params?: object, opts?: object) => Promise<T>;
}
type Caller = Pick<AddressContext, 'call'>;
interface AddressServiceThis {
  settings: { enabled: boolean; pgUrl: string };
  broker: { call: AddressContext['call'] };
  logger: Record<'info' | 'warn' | 'error', (message: string, data?: object) => void>;
  store: FediverseAddressesStore | null;
  timer: ReturnType<typeof setInterval> | null;
  requireStore(): FediverseAddressesStore;
  accountOf(ctx: Caller, webId: string): Promise<{ webId: string; username: string; email?: string }>;
  problem(username: string, domain: string, webId: string): Promise<AddressProblem | null>;
  write(ctx: Caller, webId: string, address: string | null): Promise<boolean>;
  announce(ctx: Caller, webId: string): Promise<void>;
  switchTo(ctx: Caller, webId: string, username: string, domain: string | null): Promise<void>;
  lookAgain(): Promise<void>;
  tellLost(webId: string, address: string, now: string, email?: string): Promise<void>;
}

const hostOf = (webId: string) => new URL(webId).host.toLowerCase();

const REFUSALS: Record<AddressProblem, string> = {
  invalid: 'This domain cannot be used',
  'not-found': 'The domain does not lead to this account yet',
  'another-account': 'The domain leads to another account',
  unreachable: 'The domain could not be checked right now; try again later'
};

export const FediverseAddressService = {
  name: 'fediverse-address',

  dependencies: ['api', 'auth.account'],

  settings: {
    enabled: process.env.FEDIVERSE_OWN_DOMAINS !== 'false',
    pgUrl: process.env.NOTIFICATIONS_PG_URL || process.env.DATABASE_URL || ''
  },

  created(this: AddressServiceThis) {
    this.store = null;
    this.timer = null;
  },

  async started(this: AddressServiceThis) {
    if (!this.settings.enabled) return;
    if (!this.settings.pgUrl) {
      this.logger.warn('[fediverse-address] No NOTIFICATIONS_PG_URL or DATABASE_URL: own domains are off');
      return;
    }
    const { Pool } = require('pg') as {
      Pool: new (config: object) => PoolLike & { on: (event: string, handler: (error: Error) => void) => void };
    };
    const pool = new Pool({
      connectionString: this.settings.pgUrl,
      max: 3,
      connectionTimeoutMillis: 5000,
      idleTimeoutMillis: 30000,
      query_timeout: 10000,
      allowExitOnIdle: true
    });
    pool.on('error', error => this.logger.error('[fediverse-address] Postgres pool error', { error: error.message }));
    const store = new FediverseAddressesStore(pool);
    try {
      await store.ensureSchema();
    } catch (error) {
      // Start anyway: the Pod must not go down with this database.
      this.logger.error('[fediverse-address] Off: Postgres did not answer', { error: (error as Error).message });
      await pool.end?.().catch(() => undefined);
      return;
    }
    this.store = store;
    this.timer = setInterval(() => {
      this.lookAgain().catch(error =>
        this.logger.warn('[fediverse-address] could not look at the domains again', { error: (error as Error).message })
      );
    }, LOOK_EVERY_MS);
    this.timer.unref?.();

    await this.broker.call('api.addRoute', {
      route: {
        name: 'fediverse-address',
        path: PATH,
        authorization: false,
        authentication: false,
        onBeforeCall: (
          ctx: AddressContext,
          _route: unknown,
          req: { headers: Record<string, unknown> },
          res: { setHeader: (name: string, value: string) => void }
        ) => {
          ctx.meta.$headers = req.headers;
          res.setHeader('Cache-Control', 'no-store');
        },
        bodyParsers: { json: { strict: true, limit: '4kb' } },
        aliases: {
          'GET /': 'fediverse-address.get',
          'POST /': 'fediverse-address.change',
          'DELETE /': 'fediverse-address.reset',
          'POST /check': 'fediverse-address.check'
        }
      },
      toBottom: false
    });
  },

  async stopped(this: AddressServiceThis) {
    if (this.timer) clearInterval(this.timer);
    await this.store?.pool.end?.().catch(() => undefined);
  },

  actions: {
    async get(this: AddressServiceThis, ctx: AddressContext) {
      const { webId } = await verifyOwnerSession(ctx as never);
      const { username } = await this.accountOf(ctx, webId);
      const active = await this.requireStore().active(webId);
      const serverAddress = `${username}@${hostOf(webId)}`;
      return {
        address: active ? `${username}@${active.domain}` : serverAddress,
        serverAddress,
        failing: Boolean(active?.failing_since)
      };
    },

    check: {
      params: { domain: { type: 'string', min: 1, max: 300 } },
      async handler(this: AddressServiceThis, ctx: AddressContext) {
        const { webId } = await verifyOwnerSession(ctx as never);
        const { username } = await this.accountOf(ctx, webId);
        await enforceUserRateLimit(ctx as never, 'fediverse_address_check', webId, this.logger as never);
        const domain = tidyOwnHandle(ctx.params.domain);
        const store = this.requireStore();
        if (!isPublicHandle(domain) || domain === hostOf(webId)) return { domain, problem: 'invalid' };
        // First, because the domain sends the question on to this server.
        await store.want(webId, username, domain);
        return {
          domain,
          address: `${username}@${domain}`,
          problem: await this.problem(username, domain, webId),
          redirect: {
            from: `https://${domain}/.well-known/webfinger`,
            to: `${new URL(webId).origin}/.well-known/webfinger`
          }
        };
      }
    },

    change: {
      params: { domain: { type: 'string', min: 1, max: 300 } },
      async handler(this: AddressServiceThis, ctx: AddressContext) {
        const { webId } = await verifyOwnerSession(ctx as never);
        const { username } = await this.accountOf(ctx, webId);
        await enforceUserRateLimit(ctx as never, 'fediverse_address_change', webId, this.logger as never);
        const domain = tidyOwnHandle(ctx.params.domain);
        const store = this.requireStore();
        let problem: AddressProblem | null = 'invalid';
        if (isPublicHandle(domain) && domain !== hostOf(webId)) {
          await store.want(webId, username, domain);
          problem = await this.problem(username, domain, webId);
        }
        if (problem) {
          throw new MoleculerError(
            REFUSALS[problem],
            problem === 'unreachable' ? 503 : 400,
            'FEDIVERSE_ADDRESS_NOT_PROVEN',
            { problem }
          );
        }
        await this.switchTo(ctx, webId, username, domain);
        return { address: `${username}@${domain}` };
      }
    },

    async reset(this: AddressServiceThis, ctx: AddressContext) {
      const { webId } = await verifyOwnerSession(ctx as never);
      const { username } = await this.accountOf(ctx, webId);
      await enforceUserRateLimit(ctx as never, 'fediverse_address_change', webId, this.logger as never);
      await this.switchTo(ctx, webId, username, null);
      return { address: `${username}@${hostOf(webId)}` };
    },

    /** Called when an account is deleted. */
    forgetAccount: {
      visibility: 'public',
      params: { webId: 'string' },
      async handler(this: AddressServiceThis, ctx: AddressContext) {
        await this.store?.forget(String(ctx.params.webId));
      }
    },

    /**
     * For WebFinger (no HTTP route): which account of this server an `acct:` address names, and the address to give
     * as the answer's subject. Null when this service has nothing to say about it.
     */
    forWebfinger: {
      visibility: 'public',
      params: { resource: { type: 'string', max: 512 }, host: { type: 'string' } },
      async handler(this: AddressServiceThis, ctx: AddressContext) {
        const asked = parseAcct(ctx.params.resource);
        if (!this.store || !asked) return null;
        const host = String(ctx.params.host).toLowerCase();
        const rows = await this.store.ofName(asked.user);
        const row = rows.find(candidate => candidate.domain === asked.domain);
        if (asked.domain !== host && !row) return null;
        const present = row?.state === 'wanted' ? row : rows.find(candidate => candidate.state === 'active');
        const username = row?.username ?? present?.username;
        if (!username) return null;
        return {
          resource: `acct:${username}@${host}`,
          subject: `acct:${username}@${present?.domain ?? host}`
        };
      }
    }
  },

  methods: {
    requireStore(this: AddressServiceThis) {
      if (!this.store) {
        throw new MoleculerError('Addresses on own domains are not available here', 503, 'FEDIVERSE_ADDRESS_OFF');
      }
      return this.store;
    },

    async accountOf(this: AddressServiceThis, ctx: Caller, webId: string) {
      const account = await ctx.call<Account | null>('auth.account.findByWebId', { webId });
      if (!account?.username || account.deletedAt) {
        throw new MoleculerError('No local account', 404, 'ACCOUNT_NOT_FOUND');
      }
      const { to } = await mailboxOf(ctx, webId, account);
      return { webId, username: account.username, ...(to ? { email: to } : {}) };
    },

    problem(this: AddressServiceThis, username: string, domain: string, webId: string) {
      return ownAddressProblem(username, domain, webId);
    },

    /** Writes the address on the actor, or takes it off. False when the actor said so already. */
    async write(this: AddressServiceThis, ctx: Caller, webId: string, address: string | null) {
      const dataset = getDatasetFromUri(webId);
      const actor = await ctx.call<Record<string, unknown> | null>(
        'activitypub.actor.get',
        { actorUri: webId, webId: 'system' },
        { meta: { dataset } }
      );
      if (!actor) throw new MoleculerError('Actor not found', 404, 'ACTOR_NOT_FOUND');
      const stated = [actor.webfinger].flat().filter((value): value is string => typeof value === 'string');
      const says = (value: string) =>
        rdf.quad(rdf.namedNode(webId), rdf.namedNode(WEBFINGER_PREDICATE), rdf.literal(value));
      const add = address && !stated.includes(address) ? [says(address)] : [];
      const remove = stated.filter(value => value !== address).map(says);
      if (!add.length && !remove.length) return false;
      await ctx.call(
        'ldp.resource.patch',
        {
          resourceUri: webId,
          ...(add.length ? { triplesToAdd: add } : {}),
          ...(remove.length ? { triplesToRemove: remove } : {}),
          webId: 'system'
        },
        // announce() tells others.
        { meta: { dataset, skipObjectsWatcher: true } }
      );
      return true;
    },

    /** Tells followers' servers to read the actor, and with it its address, again. */
    async announce(this: AddressServiceThis, ctx: Caller, webId: string) {
      const dataset = getDatasetFromUri(webId);
      const actor = await ctx.call<Record<string, unknown> | null>(
        'activitypub.actor.get',
        { actorUri: webId, webId: 'system' },
        { meta: { dataset } }
      );
      const { outbox, followers } = actor ?? {};
      if (typeof outbox !== 'string') return;
      await ctx.call(
        'activitypub.outbox.post',
        {
          collectionUri: outbox,
          '@context': AS_CONTEXT,
          type: 'Update',
          actor: webId,
          object: webId,
          to: typeof followers === 'string' ? [followers, AS_PUBLIC] : [AS_PUBLIC]
        },
        { meta: { webId, dataset } }
      );
    },

    /**
     * The actor first: when it can't be written, nothing has changed and the step can be taken again. The announcement
     * last: whoever hears it asks WebFinger, which has to give the new answer by then.
     */
    async switchTo(this: AddressServiceThis, ctx: Caller, webId: string, username: string, domain: string | null) {
      await this.write(ctx, webId, domain ? `${username}@${domain}` : null);
      await this.requireStore().use(webId, domain);
      await this.announce(ctx, webId);
    },

    async lookAgain(this: AddressServiceThis) {
      const store = this.requireStore();
      for (const { account: webId, username, domain } of await store.due(LOOK_AT_MOST)) {
        try {
          const owner = await this.accountOf(this.broker, webId).catch(error => {
            if ((error as { type?: string }).type === 'ACCOUNT_NOT_FOUND') return null;
            throw error;
          });
          if (!owner) {
            await store.forget(webId);
            continue;
          }
          const address = `${username}@${domain}`;
          const problem = await this.problem(username, domain, webId);
          const since = await store.looked(webId, domain, problem === null);
          if (problem === null) {
            // An app that rewrote the profile may have dropped the address from it.
            if (await this.write(this.broker, webId, address)) await this.announce(this.broker, webId);
          } else if (since && Date.now() - since.getTime() >= LOST_AFTER_MS) {
            // When the actor can't be written now, the address stays in use and this is tried again tomorrow.
            await this.switchTo(this.broker, webId, username, null);
            this.logger.info('[fediverse-address] a domain stopped leading here; back to the address of this server');
            await this.tellLost(webId, address, `${username}@${hostOf(webId)}`, owner.email);
          }
        } catch (error) {
          this.logger.warn('[fediverse-address] could not look at a domain again', {
            error: (error as Error).message
          });
        }
      }
    },

    async tellLost(this: AddressServiceThis, webId: string, address: string, now: string, email?: string) {
      if (!email) return;
      const language = await mailLanguage(this.broker as never, webId);
      const mail = fediverseAddressLostMail(address, now);
      const content = pickTranslation(mail.content, language)!;
      await this.broker.call('mail-notifications.send', {
        to: email,
        template: 'single-mail',
        data: {
          title: pickTranslation(mail.title, language),
          content,
          contentWithBr: content.replace(/\n/g, '<br />'),
          actions: []
        }
      });
    }
  }
};

// Moleculer's service loader reads the default export.
export default FediverseAddressService;
