/**
 * Email verification for the signed-in owner of a Pod account (utils/email-verification.mts says how).
 *
 *   GET  /api/email-verification/status   { email (masked), verified, verifiedAt }
 *   POST /api/email-verification/send     mails a new 6-digit code to the account's address
 *   POST /api/email-verification/confirm  { code }  records the address as proven
 *
 * Only the owner's own session token is accepted (utils/owner-session.mts), the same check as the passkey
 * and app-password routes, so an app acts here only with the token the owner signed in with. Apps such as
 * Memory call these during onboarding instead of keeping their own record of a verified address.
 *
 * Storage: the proven address is one resource per account in the provider's settings dataset (as app passwords
 * are), named by a hash of the WebID and holding the WebID, the account record it was proven for, the address and when it was proven. The generic
 * auth.account.update is closed in production (middlewares/account-enrollment.mts), so it is not kept on the
 * account record.
 */
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import { sanitizeSparqlQuery } from '@semapps/triplestore';
import moleculer from 'moleculer';
import { retryWithBackoff } from '../utils/backoff.mts';
import { mailLanguage, pickTranslation } from '../utils/mail-language.mts';
import { verificationCodeMail } from '../utils/mail-texts.mts';
import { loginOf } from '../utils/login-of-identity.mts';
import { verifyOwnerSession } from '../utils/owner-session.mts';
import { providerInvitationRedis } from '../utils/provider-invitations.mts';
import {
  CODE_TTL_SECONDS,
  confirmVerificationCode,
  parseDailyLimit,
  sendVerificationCode,
  verificationStatus
} from '../utils/email-verification.mts';
import type { VerificationAccount, VerificationRedis } from '../utils/email-verification.mts';

const { Errors: { MoleculerError } } = moleculer;
const require = createRequire(import.meta.url);
const CONFIG = require('../config/config.js') as { INSTANCE_NAME?: string; COLOR_PRIMARY?: string; BASE_URL?: string };
const APODS = 'http://activitypods.org/ns/core#';
const literal = (value: unknown) => JSON.stringify(String(value));
type SparqlRow = Record<string, unknown>;

interface EmailVerificationContext {
  params: Record<string, unknown>;
  meta: { $headers?: Record<string, unknown> };
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}

interface EmailVerificationThis {
  settings: { dailyLimit: number; instanceName: string; color?: string };
  logger: { warn: (message: string) => void };
  broker: { call: (action: string, params?: Record<string, unknown>) => Promise<unknown> };
  verificationRedis?: () => VerificationRedis | Promise<VerificationRedis>;
  proofUri: (webId: string) => string;
  readProof: (ctx: EmailVerificationContext, webId: string, accountId: string) => Promise<{ email: string; at: string } | null>;
  saveProof: (ctx: EmailVerificationContext, webId: string, accountId: string, email: string, at: string) => Promise<void>;
  triplestore: (ctx: EmailVerificationContext, action: 'triplestore.query' | 'triplestore.update', query: string) => Promise<unknown>;
  ownerWebId: (ctx: EmailVerificationContext) => Promise<string>;
  findAccount: (ctx: EmailVerificationContext, webId: string) => Promise<VerificationAccount | null | undefined>;
}

export const EmailVerificationApiService = {
  name: 'email-verification-api',
  dependencies: ['api', 'auth', 'triplestore'],
  settings: {
    dailyLimit: parseDailyLimit(process.env.APODS_EMAIL_VERIFICATION_DAILY_LIMIT),
    instanceName: CONFIG.INSTANCE_NAME || 'your Pod provider',
    color: CONFIG.COLOR_PRIMARY
  },
  async started(this: EmailVerificationThis) {
    await this.broker.call('api.addRoute', {
      route: {
        path: '/api/email-verification',
        // The owner's session token is checked in each action (verifyOwnerSession).
        authorization: false,
        authentication: false,
        bodyParsers: { json: { strict: true, limit: '4kb' } },
        // verifyOwnerSession reads the bearer token from ctx.meta.$headers, which the gateway does not fill.
        onBeforeCall(
          ctx: EmailVerificationContext,
          _route: unknown,
          req: { headers: Record<string, unknown> },
          res: { setHeader: (name: string, value: string) => void }
        ) {
          ctx.meta.$headers = req.headers;
          res.setHeader('Cache-Control', 'no-store');
        },
        aliases: {
          'GET /status': 'email-verification-api.status',
          'POST /send': 'email-verification-api.send',
          'POST /confirm': 'email-verification-api.confirm'
        }
      },
      toBottom: false
    });
  },
  actions: {
    async status(this: EmailVerificationThis, ctx: EmailVerificationContext) {
      const webId = await this.ownerWebId(ctx);
      return verificationStatus(await this.findAccount(ctx, webId));
    },

    async send(this: EmailVerificationThis, ctx: EmailVerificationContext) {
      const webId = await this.ownerWebId(ctx);
      const { instanceName, color } = this.settings;
      return sendVerificationCode(webId, {
        redis: this.verificationRedis || providerInvitationRedis,
        findAccount: id => this.findAccount(ctx, id),
        dailyLimit: this.settings.dailyLimit,
        logger: this.logger,
        sendEmail: async (to, code) => {
          const language = await mailLanguage(ctx, webId);
          const { title, content } = verificationCodeMail(code, CODE_TTL_SECONDS / 60, instanceName);
          const text = pickTranslation(content, language)!;
          return ctx.call('mail-notifications.send', {
            to,
            template: 'single-mail',
            data: {
              title: pickTranslation(title, language),
              content: text,
              contentWithBr: text.replace(/\n/g, '<br />'),
              actions: [],
              color
            }
          });
        }
      });
    },

    /** Internal (no route): the address this account's owner proved, or null. */
    provenAddress: {
      visibility: 'public',
      async handler(this: EmailVerificationThis, ctx: { params: { webId: string }; call: EmailVerificationContext['call'] }) {
        const account = await this.findAccount(ctx as unknown as EmailVerificationContext, ctx.params.webId);
        return typeof account?.emailVerified === 'string' ? account.emailVerified : null;
      }
    },

    async confirm(this: EmailVerificationThis, ctx: EmailVerificationContext) {
      const webId = await this.ownerWebId(ctx);
      return confirmVerificationCode(webId, ctx.params?.code, {
        redis: this.verificationRedis || providerInvitationRedis,
        findAccount: id => this.findAccount(ctx, id),
        markVerified: (account, email, at) => this.saveProof(ctx, webId, String(account['@id']), email, at)
      });
    }
  },
  methods: {
    async ownerWebId(this: EmailVerificationThis, ctx: EmailVerificationContext) {
      const { webId } = await verifyOwnerSession(ctx);
      // A Pod without an address of its own opens with another account's sign-in, and that address is the one to prove.
      const account = await ctx.call<VerificationAccount | null>('auth.account.findByWebId', { webId });
      return account && !account.email ? (await loginOf(ctx, webId)) ?? webId : webId;
    },
    async findAccount(this: EmailVerificationThis, ctx: EmailVerificationContext, webId: string) {
      const account = await ctx.call<VerificationAccount | null | undefined>('auth.account.findByWebId', { webId });
      if (account && typeof account['@id'] !== 'string') {
        throw new MoleculerError('Account record is unavailable', 503, 'ACCOUNT_UNAVAILABLE', { retryable: true });
      }
      if (!account) return account;
      // The proof names the account record it was made for, so an account made later with the same WebID
      // starts unverified. A proof kept on the account record itself (before this storage) still counts.
      const proof = await this.readProof(ctx, webId, account['@id'] as string);
      return proof ? { ...account, emailVerified: proof.email, emailVerifiedAt: proof.at } : account;
    },
    proofUri(this: EmailVerificationThis, webId: string) {
      const id = createHash('sha256').update(webId).digest('hex');
      return `${String(CONFIG.BASE_URL || 'urn:activitypods').replace(/\/$/, '')}/_email-verifications/${id}`;
    },
    async readProof(this: EmailVerificationThis, ctx: EmailVerificationContext, webId: string, accountId: string) {
      const rows = (await this.triplestore(ctx, 'triplestore.query', sanitizeSparqlQuery`
        PREFIX apods: <${APODS}>
        SELECT ?email ?at
        WHERE {
          <${this.proofUri(webId)}> apods:webId ${literal(webId)} ;
            apods:accountId ${literal(accountId)} ;
            apods:verifiedEmail ?email ;
            apods:verifiedAt ?at .
        }
        LIMIT 1
      `)) as SparqlRow[] | null;
      const value = (cell: unknown) => (typeof cell === 'string' ? cell
        : cell && typeof cell === 'object' && typeof (cell as { value?: unknown }).value === 'string'
          ? (cell as { value: string }).value : undefined);
      const row = rows?.[0];
      const email = value(row?.email);
      const at = value(row?.at);
      return email && at ? { email, at } : null;
    },
    async saveProof(this: EmailVerificationThis, ctx: EmailVerificationContext, webId: string, accountId: string, email: string,
      at: string) {
      // Replaces any earlier proof for this account; bound to the owner's WebID.
      const uri = this.proofUri(webId);
      await this.triplestore(ctx, 'triplestore.update', `
        PREFIX apods: <${APODS}>
        DELETE { <${uri}> ?p ?o . } WHERE { <${uri}> ?p ?o . } ;
        INSERT DATA {
          <${uri}> a apods:EmailVerification ;
            apods:webId ${literal(webId)} ;
            apods:accountId ${literal(accountId)} ;
            apods:verifiedEmail ${literal(email)} ;
            apods:verifiedAt ${literal(at)} .
        }
      `);
    },
    async triplestore(this: EmailVerificationThis, ctx: EmailVerificationContext, action: 'triplestore.query' | 'triplestore.update', query: string) {
      return retryWithBackoff(() => ctx.call(action, { query, dataset: 'settings', webId: 'system' }), {
        maxRetries: 3,
        baseDelayMs: 60,
        maxDelayMs: 1200,
        retryIf: (error: unknown) => {
          const code = Number((error as { code?: unknown })?.code);
          return (error as Error)?.name === 'TimeoutError' || code === 408 || code === 429 || code >= 500 ||
            /timeout|temporar|unavailable|econn|socket/i.test(String((error as Error)?.message || ''));
        }
      });
    }
  }
};

// Moleculer's service loader reads the default export.
export default EmailVerificationApiService;
