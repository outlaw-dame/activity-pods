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
 */
import { createRequire } from 'node:module';
import moleculer from 'moleculer';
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
const CONFIG = require('../config/config.js') as { INSTANCE_NAME?: string; COLOR_PRIMARY?: string };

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
  ownerWebId: (ctx: EmailVerificationContext) => Promise<string>;
  findAccount: (ctx: EmailVerificationContext, webId: string) => Promise<VerificationAccount | null | undefined>;
}

export const EmailVerificationApiService = {
  name: 'email-verification-api',
  dependencies: ['api', 'auth'],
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
        sendEmail: (to, code) => {
          const content = `Your verification code is ${code}. It works for ${CODE_TTL_SECONDS / 60} minutes.\n\n` +
            'If you did not create an account, you can ignore this email.';
          return ctx.call('mail-notifications.send', {
            to,
            template: 'single-mail',
            data: {
              title: `${code} is your ${instanceName} code`,
              content,
              contentWithBr: content.replace(/\n/g, '<br />'),
              actions: [],
              color
            }
          });
        }
      });
    },

    async confirm(this: EmailVerificationThis, ctx: EmailVerificationContext) {
      const webId = await this.ownerWebId(ctx);
      return confirmVerificationCode(webId, ctx.params?.code, {
        redis: this.verificationRedis || providerInvitationRedis,
        findAccount: id => this.findAccount(ctx, id),
        markVerified: (account, email, at) => ctx.call('auth.account.update', {
          id: account['@id'],
          emailVerified: email,
          emailVerifiedAt: at
        })
      });
    }
  },
  methods: {
    async ownerWebId(this: EmailVerificationThis, ctx: EmailVerificationContext) {
      const session = await verifyOwnerSession(ctx);
      return session.webId;
    },
    async findAccount(this: EmailVerificationThis, ctx: EmailVerificationContext, webId: string) {
      const account = await ctx.call<VerificationAccount | null | undefined>('auth.account.findByWebId', { webId });
      if (account && typeof account['@id'] !== 'string') {
        throw new MoleculerError('Account record is unavailable', 503, 'ACCOUNT_UNAVAILABLE', { retryable: true });
      }
      return account;
    }
  }
};

// Moleculer's service loader reads the default export.
export default EmailVerificationApiService;
