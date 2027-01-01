import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import path from 'path';
import urlJoin from 'url-join';
import moleculer from 'moleculer';
import { AuthLocalService } from '@semapps/auth';
import { signupBirthDate } from '../../lib/birth-date.mts';
import { raiseCredentialFence } from '../../utils/credential-fence.mts';
import { mustPreserveFailedSignup } from '../../utils/account-signup-rollback-policy.mts';
import { podsOfSignIn } from '../../utils/login-of-identity.mts';
import { resolveJwtKeyDir } from '../../utils/jwt-key-dir.mts';
import { consumeCoordinatedSignup } from '../utils/atproto-account-coordinator-client.mts';
import type { CoordinatorAdmission } from '../utils/atproto-account-coordinator-client.mts';
import type { DatasetTicket } from '../utils/atproto-dataset-admin-delegation.mts';
import { provisionSignupIdentity } from '../utils/signup-identity-provisioning.mts';
import type { SignupIdentityContext, SignupIdentityService, SignupMoveIn } from '../utils/signup-identity-provisioning.mts';
import { waitForControlledContainer } from '../utils/fast-container-wait.mts';
import paperReleaseMode from '../../utils/paper-release-mode.mts';
import {
  createInvitationRedeemer,
  signupInvitationRequired,
  providerInvitationRedis,
  signupKeptAccount
} from '../../utils/provider-invitations.mts';
import type { InvitationLookup, InvitationRedis, InvitationReservation } from '../../utils/provider-invitations.mts';
import { mailLanguage, pickTranslation } from '../../utils/mail-language.mts';
import { passwordResetMail } from '../../utils/mail-texts.mts';
import { requestPasswordReset, completePasswordReset } from '../../utils/password-reset.mts';
import type { ResetAccount, ResetRedis } from '../../utils/password-reset.mts';

const {
  Errors: { MoleculerError }
} = moleculer;
const { providerSignupReleased } = paperReleaseMode;
// config/config.js and config/transport.js are still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../../config/config.js') as {
  BASE_URL?: string;
  FRONTEND_URL?: string;
  AUTH_ACCOUNTS_DATASET?: string;
  AUTH_RESERVED_USER_NAMES?: unknown;
  FROM_NAME?: string;
  FROM_EMAIL?: string;
  DEFAULT_LOCALE?: string;
};
const transport = require('../../config/transport.js') as Record<string, unknown>;

/** The parts of a Moleculer Context the actions, the hook and the methods use. */
interface AuthContext extends SignupIdentityContext {
  params: Record<string, unknown>;
  meta: Record<string, unknown>;
}
/** The signup's own parameters; the rest is profile data. */
interface SignupParams {
  username?: unknown;
  email?: unknown;
  password?: unknown;
  datasetAdminTicket?: DatasetTicket;
  accountCoordinatorAdmission?: CoordinatorAdmission;
  invitationCode?: unknown;
  moveInTicket?: unknown;
  birthDate?: unknown;
  [key: string]: unknown;
}
/** How far a signup got: the username of the account it created, once there is one. */
interface SignupProgress {
  accountUsername?: unknown;
}
/** An invitation redeemer, as createInvitationRedeemer makes it. */
type InvitationRedeemer = ReturnType<typeof createInvitationRedeemer>;
/** The settings of the service. */
interface AuthSettings {
  baseUrl: string;
  minPasswordLength: number;
  atproto: { autoProvisionOnSignup: boolean; didMethod: string; keyContainerWaitTimeoutMs: number };
}
/** The parts of the service (with SemApps' AuthLocalService mixed in) the actions, the hooks and the methods use. */
interface AuthThis extends SignupIdentityService {
  settings: AuthSettings;
  logger: SignupIdentityService['logger'] & {
    info: (message: string) => void;
    warn: (message: string) => void;
  };
  broker: { call: (action: string, params?: Record<string, unknown>) => Promise<unknown> };
  passwordResetRedis?: () => Promise<ResetRedis>;
  invitationRedis?: () => InvitationRedis | Promise<InvitationRedis>;
  pickAccountData: (data: Record<string, unknown>) => Record<string, unknown>;
}

/**
 * Whether a failed signup left its account behind: true when it was kept for
 * reconciliation, false when no account was created or the one created is
 * gone, null when that is unknown. A failed rollback (auth.account.remove
 * throwing) surfaces as an ordinary error with the account still stored, so
 * the account's own username is looked up before its invitation is freed.
 */
async function failedSignupLeftAccount(ctx: AuthContext, error: unknown, progress: SignupProgress) {
  if (signupKeptAccount(error)) return true;
  if (progress.accountUsername === undefined) return false;
  try {
    const exists = await ctx.call('auth.account.usernameExists', { username: progress.accountUsername });
    return typeof exists === 'boolean' ? exists : null;
  } catch (_error) {
    return null;
  }
}

/**
 * Counts or frees an invitation-only signup's reserved use. A failure here,
 * or an unknown outcome (accountExists null), is logged without the code and
 * leaves the use reserved, which still counts against the invitation's
 * limit: never a second use of the same invitation.
 */
async function settleInvitation(
  service: AuthThis,
  ctx: AuthContext,
  redeemer: InvitationRedeemer,
  reservation: InvitationReservation,
  accountExists: boolean | null
) {
  if (accountExists === null) {
    service.logger.warn('[Auth] Invitation use not settled: the failed signup may have left its account; it stays reserved');
    return;
  }
  try {
    if (accountExists) {
      if (await redeemer.commit(reservation)) {
        await ctx.call('user-settings-api.recordInvitationUse', { id: reservation.invitationId }).catch(() => {
          service.logger.warn('[Auth] Invitation use counted; the dashboard count was not updated');
        });
      }
    } else {
      await redeemer.release(reservation);
    }
  } catch (_error) {
    service.logger.warn(`[Auth] Invitation ${accountExists ? 'use' : 'release'} not recorded; it stays reserved`);
  }
}

/**
 * The ordinary signup once it is admitted: released on this deployment and, on
 * hosted staging, holding a reserved invitation use. Runs with the auth
 * service as this.
 */
async function admittedSignup(this: AuthThis, ctx: AuthContext, progress: SignupProgress = {}, moveIn?: SignupMoveIn,
  identityRequest?: string) {
  // A signed dataset ticket is an operation-scoped bearer capability.
  // Never include it in rest: rest becomes account profile data,
  // WebID attributes and the auth.registered event payload.
  const { username, email, password, datasetAdminTicket,
    accountCoordinatorAdmission, ...rest } = ctx.params as SignupParams;
  // This is provider-owned enrollment state, never a profile input.
  if (Object.prototype.hasOwnProperty.call(rest, 'signupReservationId')) {
    throw new MoleculerError('Enrollment state is provider-owned',
      400, 'ACCOUNT_ENROLLMENT_INPUT_DENIED', { retryable: false });
  }
  const delegatedDatasetProof =
    process.env.APODS_ATPROTO_DATASET_ADMIN_DELEGATION_DISPOSABLE === 'confirmed';
  if ((datasetAdminTicket !== undefined ||
       accountCoordinatorAdmission !== undefined) && !delegatedDatasetProof) {
    throw new MoleculerError(
      'Signed dataset claim is unavailable outside disposable admission',
      503, 'ACCOUNT_DATASET_CLAIM_NOT_RELEASED', { retryable: false }
    );
  }
  if (delegatedDatasetProof &&
      (process.env.NODE_ENV !== 'test' ||
       process.env.APODS_ACCOUNT_RESERVATION_DISPOSABLE !== 'confirmed' ||
       process.env.APODS_ACCOUNT_COORDINATOR_DISPOSABLE !== 'confirmed' ||
       typeof username !== 'string' || !username ||
       !datasetAdminTicket || typeof datasetAdminTicket !== 'object' ||
       !accountCoordinatorAdmission || typeof accountCoordinatorAdmission !== 'object')) {
    throw new MoleculerError(
      'Durable pre-account reservation claim is required',
      503, 'ACCOUNT_RESERVATION_REQUIRED', { retryable: false }
    );
  }

  // Use the same configured base and join as SemApps webid.createWebId.
  // Catch a provider deployment mismatch before consuming the one-shot admission.
  if (delegatedDatasetProof && (!CONFIG.BASE_URL ||
      (datasetAdminTicket as DatasetTicket).claim?.ownerWebid !== urlJoin(CONFIG.BASE_URL, username as string))) {
    throw new MoleculerError('Signed dataset owner does not match the provider WebID',
      403, 'ACCOUNT_DATASET_OWNER_MISMATCH', { retryable: false });
  }

  ctx.meta.skipObjectsWatcher = true;
  this.logger.info(`[Auth] signup start for ${username}`);

  if (username) {
    await ctx.call('username-moderation.assertSafe', {
      username,
      flow: 'signup',
      email: email || undefined
    });
    this.logger.info(`[Auth] signup moderation passed for ${username}`);

    if (delegatedDatasetProof) {
      // The signed dataset claim may be replayed for idempotent Jena
      // creation. Identity minting must NOT be idempotently re-entered:
      // consume an independent PG CAS before any dataset/account/WebID/
      // ActivityPub/PLC/PDS mutation. Unknown consume outcomes remain
      // fenced for operator reconciliation, never retried automatically.
      try {
        const admitted = await consumeCoordinatedSignup({
          ticket: datasetAdminTicket,
          admission: accountCoordinatorAdmission,
          dataset: String(username).trim().toLowerCase()
        });
        if (admitted?.admitted !== true) throw new Error('not admitted');
      } catch (error) {
        const conflict = (error as { code?: unknown } | null)?.code === 'ACCOUNT_COORDINATOR_INVOCATION_ALREADY_CLAIMED';
        throw new MoleculerError(
          'Canonical signup invocation requires one-time PostgreSQL admission',
          conflict ? 409 : 503,
          conflict ? 'ACCOUNT_SIGNUP_ALREADY_CLAIMED' : 'ACCOUNT_SIGNUP_ADMISSION_UNCERTAIN',
          { retryable: false }
        );
      }
    }

    await ctx.call('dataset-provisioning.ensureSecureDataset', {
      dataset: String(username).trim().toLowerCase(),
      ...(delegatedDatasetProof ? { datasetAdminTicket } : {})
    });

    const datasetExists = await ctx.call('triplestore.dataset.exist', {
      dataset: String(username).trim().toLowerCase()
    });

    this.logger.info(`[Auth] dataset check for ${username}: ${datasetExists ? 'exists' : 'missing'}`);
  }

  const accountData = await ctx.call('auth.account.create', {
    username,
    email,
    password,
    ...this.pickAccountData(rest),
    // After the picked data: the provider sets this date, never the person signing up.
    createdAt: new Date().toISOString(),
    // Which request made this Pod, should the server stop before it is on its owner's list (signupIdentity).
    ...(identityRequest ? { identityRequest } : {}),
    // Persist the fence with the password, before a WebID or any external
    // identity effect exists. A failed signup must not become login-ready.
    ...(delegatedDatasetProof
      ? { signupReservationId: (accountCoordinatorAdmission as CoordinatorAdmission).reservationId } : {})
  }) as { username?: string } | null;
  // From here a failed signup may leave this account behind (its rollback can fail).
  progress.accountUsername = accountData?.username ?? username;

  return provisionSignupIdentity.call(this, ctx, {
    accountData: accountData as NonNullable<typeof accountData>, username, rest, coordinated: delegatedDatasetProof, mustPreserveFailedSignup,
    ...(moveIn ? { moveIn } : {})
  });
}

/**
 * The signup of someone who brings their ATProto account along: the ticket of their sign-in at the old server
 * (services/core/atproto-move-in.service.mts) is used up by it, and comes back when it leaves no account behind.
 */
async function signupWithTicket(this: AuthThis, ctx: AuthContext, ticket: unknown, progress: SignupProgress = {}) {
  if (ticket === undefined || ticket === null || ticket === '') return admittedSignup.call(this, ctx, progress);
  const { did, keepHandle } = await ctx.call('atproto-move-in.takeTicket', { ticket }) as Omit<SignupMoveIn, 'ticket'>;
  try {
    return await admittedSignup.call(this, ctx, progress, { ticket: ticket as string, did, keepHandle });
  } catch (error) {
    if (await failedSignupLeftAccount(ctx, error, progress) === false) {
      await ctx.call('atproto-move-in.returnTicket', { ticket }).catch(() => {
        this.logger.warn('[Auth] A move-in ticket could not be given back after a failed signup');
      });
    }
    throw error;
  }
}

/**
 * Keeps the birth date of a new account in its own Settings. Not awaited, like the other entries a new account gets: the
 * account exists already, and without the date adult content stays off until the Settings page is given one.
 */
function keepBirthDate(service: AuthThis, ctx: AuthContext, webId: unknown, birthDate: string | null) {
  if (!birthDate || typeof webId !== 'string') return;
  void ctx
    .call('user-settings-api.keepSignupBirthDate', { webId, birthDate }, { meta: { webId: null, dataset: null } })
    .catch(() => service.logger.warn(`[Auth] The birth date given at signup was not stored for ${webId}`));
}

/** Answers a signup once the Pod is complete. */
async function afterSignup(this: AuthThis, ctx: AuthContext, res: { webId: string }) {
  const forceCompleteSignupBootstrap = process.env.APODS_FORCE_COMPLETE_SIGNUP_BOOTSTRAP === 'true';
  const deferCompleteSignupBootstrap =
    process.env.NODE_ENV !== 'production' && process.env.APODS_DEFER_COMPLETE_SIGNUP_BOOTSTRAP === 'true';
  if (process.env.NODE_ENV !== 'production' && !forceCompleteSignupBootstrap) return res;

  // Deferral is structurally non-production and additionally requires the
  // explicit forced-completeness mode. Production always executes the
  // authoritative barrier in the request lifecycle even if a defer flag
  // is accidentally present in its environment.
  if (forceCompleteSignupBootstrap && deferCompleteSignupBootstrap) return res;

  const allowIncompleteSignupBootstrap =
    !forceCompleteSignupBootstrap &&
    (process.env.SEMAPPS_ALLOW_INCOMPLETE_SIGNUP_BOOTSTRAP === 'true' || process.env.NODE_ENV !== 'production');

  const bootstrapStarted = Date.now();
  try {
    await ctx.call('auth.awaitBootstrapComplete', { webId: res.webId });
    if (process.env.SIGNUP_TIMING_LOG !== 'false' && typeof this.logger?.info === 'function')
      this.logger.info(`[signup] timing podBootstrapBarrier=${Date.now() - bootstrapStarted}ms webId=${res.webId}`);
  } catch (e) {
    if (!allowIncompleteSignupBootstrap) throw e;
    this.logger.warn(`[Auth] Continuing signup with incomplete local bootstrap for ${res.webId}: ${(e as Error).message}`);
  }

  return res;
}

export const AuthService = {
  mixins: [AuthLocalService],
  dependencies: ['dataset-provisioning', 'activitypub-provisioning', 'atproto-provisioning'],
  settings: {
    baseUrl: CONFIG.BASE_URL,
    jwtPath: resolveJwtKeyDir(process.env, path.resolve(import.meta.dirname, '../../jwt')),
    accountsDataset: process.env.PAPER_LOCAL_NATIVE_AUTH === 'confirmed' ? 'paper-private-auth' : CONFIG.AUTH_ACCOUNTS_DATASET,
    reservedUsernames: CONFIG.AUTH_RESERVED_USER_NAMES,
    minPasswordLength: 8,
    minUsernameLength: 2,
    webIdSelection: ['nick', 'schema:knowsLanguage'],
    formUrl: CONFIG.FRONTEND_URL ? urlJoin(CONFIG.FRONTEND_URL, 'login') : undefined,
    podProvider: true,
    mail: {
      from: `${CONFIG.FROM_NAME} <${CONFIG.FROM_EMAIL}>`,
      transport,
      defaults: {
        locale: CONFIG.DEFAULT_LOCALE,
        frontUrl: CONFIG.FRONTEND_URL
      }
    },
    atproto: {
      autoProvisionOnSignup: process.env.APODS_AUTO_PROVISION_ATPROTO_ON_SIGNUP !== 'false',
      didMethod: process.env.APODS_ATPROTO_DID_METHOD || 'plc',
      keyContainerWaitTimeoutMs: Number(process.env.APODS_KEY_CONTAINER_WAIT_TIMEOUT_MS || 30_000)
    }
  },
  actions: {
    // Replace SemApps' handlers behind POST /auth/reset_password and /auth/new_password
    // (utils/password-reset.mts says why): the same answer for every address, at most a few emails per
    // account an hour, and links that need their exact token, work once and lapse after an hour.
    async resetPassword(this: AuthThis, ctx: AuthContext) {
      // Not awaited: only a known address goes on to store a token and send an email, so waiting would let the
      // response time tell which addresses have accounts. It never rejects (it logs what failed).
      void requestPasswordReset(ctx.params?.email, {
        redis: this.passwordResetRedis || providerInvitationRedis,
        findAccount: email => ctx.call('auth.account.findByEmail', { email }) as Promise<ResetAccount | null | undefined>,
        issueToken: webId => ctx.call('auth.account.generateResetPasswordToken', { webId }),
        // SemApps' own mail comes in English and French only, and always in the provider's language.
        sendEmail: async (account, token) => {
          const language = await mailLanguage(ctx, String(account.webId), CONFIG.DEFAULT_LOCALE);
          const resetUrl = `${urlJoin(CONFIG.FRONTEND_URL!, 'login')}?new_password=true&token=${token}`;
          const { title, content } = passwordResetMail(String(account.username), resetUrl);
          return ctx.call('auth.mail.send', {
            to: account.email,
            subject: pickTranslation(title, language),
            text: pickTranslation(content, language)
          });
        },
        logger: this.logger
      });
      return { ok: true };
    },

    async setNewPassword(this: AuthThis, ctx: AuthContext) {
      return completePasswordReset(ctx.params || {}, {
        redis: this.passwordResetRedis || providerInvitationRedis,
        findAccount: email => ctx.call('auth.account.findByEmail', { email }) as Promise<ResetAccount | null | undefined>,
        // A reset by email is how an owner takes the account back, so it also removes every passkey and app
        // password and signs out every ATProto and Solid-OIDC app (utils/oidc-credential-fence.mts): none that a
        // stolen session added may outlive the reset. They are removed first, so a failure leaves the password
        // unchanged (the person asks for a new link) rather than a reset that kept them. The new password then
        // ends every session (middlewares/session-lifetime.mts).
        // Signing out ATProto apps needs the sidecar, the likeliest step to fail, so it is tried before anything
        // changes: during an outage the account keeps its passkeys, app passwords and sign-ins.
        setNewPassword: async params => {
          // Always called (no hasService check), so a passkeys service that is down or not yet started stops
          // the reset instead of letting it finish with the passkeys still there.
          const { webId } = params;
          // Fence first: a passkey or app password that a session from before the fence adds while this runs is
          // refused, even if it lands after the lists were read (utils/credential-fence.mts). App passwords go
          // before passkeys: removing them signs ATProto apps out, so it can still fail on the sidecar.
          // The same for the other Pods this sign-in opens (services/login-identities.service.mts).
          const removalsFor = (pod: string) => [
            () => raiseCredentialFence((action, input) => ctx.call(action, input as Record<string, unknown>), pod, Date.now()),
            () => ctx.call('app-passwords-api.removeAllForWebId', { webId: pod }),
            () => ctx.call('passkeys-api.removeAllForWebId', { webId: pod })
          ];
          let removals: (() => Promise<unknown>)[] = [];
          try {
            const pods = await podsOfSignIn(ctx, webId);
            removals = pods.flatMap(removalsFor);
            for (const pod of pods) await ctx.call('app-passwords-api.revokeAtprotoSessions', { webId: pod });
            for (const remove of removals) await remove();
          } catch (_error) {
            throw new MoleculerError('Password reset is unavailable right now; ask for a new link in a few minutes',
              503, 'PASSWORD_RESET_UNAVAILABLE', { retryable: true });
          }
          const result = await ctx.call('auth.account.setNewPassword', params);
          // The old password worked until now, so do it again for whoever signed in with it meanwhile. The reset
          // has happened: a failure is logged, and does not stop the other removals.
          for (const remove of removals) {
            try {
              await remove();
            } catch (error) {
              this.logger.warn(`[password-reset] a second removal of old sign-ins failed: ${(error as Error)?.message}`);
            }
          }
          return result;
        },
        minPasswordLength: this.settings.minPasswordLength || 8
      });
    },

    async signup(this: AuthThis, ctx: AuthContext) {
      // A new production account must be one verified WebID/AP + did:plc
      // identity with a real signed PDS repository. The current managed
      // repository service remains a non-activated fixture, and the legacy
      // ATProto env opt-out must NOT be an escape hatch to create a partial
      // account. Refuse before username registration, dataset, key, DID or
      // external PLC effects. Existing login/session/recovery is untouched.
      // Remove only with a reviewed, cryptographically verified production
      // PDS + durable PostgreSQL/SAI single-writer onboarding cutover.
      // The one production exception is the ordinary provider on a verified
      // hosted-staging deployment (paper-release-mode isHostedStagingProvider,
      // re-checked on every request); the ATProto lock opens with it.
      if (!providerSignupReleased()) {
        throw new MoleculerError(
          'New accounts require verified signed PDS repository provisioning',
          503,
          'ATPROTO_PDS_REPOSITORY_NOT_READY',
          { retryable: false }
        );
      }

      // An invitation code is a bearer credential: never account or profile
      // data, never logged. On the verified hosted-staging provider signup is
      // invitation-only (utils/provider-invitations.mts): one use of a valid,
      // unexpired, unrevoked invitation is reserved before anything else runs,
      // counted once the account exists (or is kept for reconciliation), and
      // freed when the signup leaves no account behind.
      // The same goes for the ticket of an account that moves in.
      const { invitationCode, moveInTicket, birthDate: givenBirthDate, ...signupParams } = (ctx.params || {}) as SignupParams;
      ctx.params = signupParams;
      // Nor is the birth date: it goes to the owner's Settings alone (lib/birth-date.mts). Checked before an invitation
      // is reserved. Required wherever an invitation is, so development and test signups work without one.
      const birthDate = signupBirthDate(givenBirthDate, signupInvitationRequired());
      if (!signupInvitationRequired()) {
        const created = await signupWithTicket.call(this, ctx, moveInTicket);
        keepBirthDate(this, ctx, created.webId, birthDate);
        return created;
      }
      const redeemer = createInvitationRedeemer({
        redis: this.invitationRedis || providerInvitationRedis,
        lookup: code => ctx.call('user-settings-api.resolveInvitationForSignup', { code }) as ReturnType<InvitationLookup>,
        // The reason and the code's length only, never the code: enough to tell a mistyped or autofilled code
        // from an unknown, expired or used-up invitation.
        onRefused: (reason, { length, invitationId }) =>
          this.logger.info(`[signup] invitation refused: ${reason} (code length ${length}${invitationId ? `, invitation ${invitationId}` : ''})`)
      });
      const reservation = await redeemer.reserve(invitationCode);
      const progress: SignupProgress = {};
      let result: Awaited<ReturnType<typeof admittedSignup>>;
      try {
        result = await signupWithTicket.call(this, ctx, moveInTicket, progress);
      } catch (error) {
        await settleInvitation(this, ctx, redeemer, reservation, await failedSignupLeftAccount(ctx, error, progress));
        throw error;
      }
      await settleInvitation(this, ctx, redeemer, reservation, true);
      keepBirthDate(this, ctx, result.webId, birthDate);
      return result;
    },

    /**
     * Another Pod for someone who has one here (services/login-identities.service.mts). It opens with the sign-in of
     * `login`, so it has no email, and a password nobody knows. No invitation is used up: the server let this person in
     * already, and the number of Pods for each sign-in is limited. When it fails, `data.accountLeft` says whether the
     * Pod is there all the same (null: not known). No API route exposes this action.
     */
    signupIdentity: {
      visibility: 'public',
      params: { username: 'string', login: 'string', request: 'string', language: { type: 'string', optional: true } },
      async handler(this: AuthThis, ctx: AuthContext) {
        if (!providerSignupReleased()) {
          throw new MoleculerError('New accounts are not open here', 503, 'ATPROTO_PDS_REPOSITORY_NOT_READY', { accountLeft: false });
        }
        const { username, login, request, language } = ctx.params as { username: string; login: string; request: string; language?: string };
        ctx.params = {
          username,
          password: crypto.randomBytes(48).toString('base64url'),
          ...(language ? { 'schema:knowsLanguage': language } : {})
        };
        const progress: SignupProgress = {};
        let created: Awaited<ReturnType<typeof admittedSignup>>;
        try {
          created = await admittedSignup.call(this, ctx, progress, undefined, request);
          // Here and not as a hook, so that a Pod that is slow to complete is known to be there.
          await afterSignup.call(this, ctx, created);
        } catch (error) {
          const { message, code, type } = error as { message?: string; code?: number; type?: string };
          throw new MoleculerError(message || 'The Pod could not be made', Number.isInteger(code) ? code! : 500,
            type || 'ACCOUNT_CREATE_FAILED', { accountLeft: await failedSignupLeftAccount(ctx, error, progress) });
        }
        void ctx
          .call('user-settings-api.copySignupBirthDate', { from: login, to: created.webId }, { meta: { webId: null, dataset: null } })
          .catch(() => this.logger.warn(`[Auth] The birth date was not carried over to ${created.webId}`));
        return { webId: created.webId };
      }
    },

    /**
     * Authoritative full local Pod/bootstrap completion barrier.
     * No API route exposes this action. The normal production signup hook and
     * the Phase 8 fixture runner share it so deferred benchmark provisioning
     * cannot drift from production completeness semantics.
     */
    awaitBootstrapComplete: {
      params: {
        webId: { type: 'string' }
      },
      async handler(this: AuthThis, ctx: AuthContext) {
        const { webId } = ctx.params as { webId: string };
        const forceCompleteSignupBootstrap = process.env.APODS_FORCE_COMPLETE_SIGNUP_BOOTSTRAP === 'true';
        const forcedBootstrapReadinessAttempts = forceCompleteSignupBootstrap
          ? Math.max(1, Number(process.env.APODS_FORCE_COMPLETE_SIGNUP_BOOTSTRAP_ATTEMPTS || 1))
          : 1;

        const isRetryableBootstrapTimeout = (error: unknown) => {
          const message = String((error as { message?: unknown } | null)?.message || '');
          return /after\s+30s|still has not been created after\s+30s|timed out waiting|Waiting for resource failed\. No results after [0-9]+ tries\./i.test(message);
        };

        const callBootstrapReadiness = async (actionName: string, params: Record<string, unknown>) => {
          for (let attempt = 1; attempt <= forcedBootstrapReadinessAttempts; attempt += 1) {
            try {
              return await ctx.call(actionName, params);
            } catch (error) {
              if (
                !forceCompleteSignupBootstrap ||
                !isRetryableBootstrapTimeout(error) ||
                attempt >= forcedBootstrapReadinessAttempts
              ) {
                throw error;
              }
              this.logger.warn(
                `[Auth] Forced signup bootstrap readiness timed out for ${actionName} (${attempt}/${forcedBootstrapReadinessAttempts}); retrying same readiness condition for ${webId}`
              );
            }
          }
          return undefined;
        };

        await Promise.all([
          callBootstrapReadiness('auth-agent.waitForResourceCreation', { webId }),
          callBootstrapReadiness('agent-registry.waitForResourceCreation', { webId }),
          callBootstrapReadiness('auth-registry.waitForResourceCreation', { webId }),
          callBootstrapReadiness('data-registry.waitForResourceCreation', { webId }),
          callBootstrapReadiness('activitypub.actor.awaitCreateComplete', {
            actorUri: webId,
            additionalKeys: [
              'pim:storage',
              'pim:preferencesFile',
              'interop:hasAuthorizationAgent',
              'interop:hasRegistrySet',
              'solid:publicTypeIndex'
            ]
          })
        ]);

        await Promise.all([
          callBootstrapReadiness('data-registry.awaitCreateComplete', { webId }),
          callBootstrapReadiness('type-indexes.awaitCreateComplete', { webId })
        ]);

        return { webId, complete: true };
      }
    }
  },
  async started(this: AuthThis) {
    const { pathname: basePath } = new URL(this.settings.baseUrl);
    await this.broker.call('api.removeRoute', { name: 'auth-signup' });
    await this.broker.call('api.addRoute', {
      route: {
        name: 'auth-signup',
        path: `${basePath}/auth/signup`.replace(/\/+/g, '/'),
        aliases: { 'POST /': 'auth.signup' }
      },
      toBottom: false
    });
    this.logger.info('[Auth] /auth/signup route promoted above LDP catch-all');
  },
  methods: {
    async _waitForKeyContainerWithTimeout(this: AuthThis, ctx: SignupIdentityContext, webId: string): Promise<void> {
      const timeoutMs = Math.max(1_000, Number(this.settings.atproto.keyContainerWaitTimeoutMs) || 30_000);
      let timer: ReturnType<typeof setTimeout> | undefined;
      const timeoutPromise = new Promise((_, reject) => {
        timer = setTimeout(() => {
          reject(
            new MoleculerError(
              `Timed out waiting for key container for ${webId} after ${timeoutMs}ms`,
              504,
              'KEY_CONTAINER_WAIT_TIMEOUT'
            )
          );
        }, timeoutMs);
        if (typeof timer.unref === 'function') timer.unref();
      });
      try {
        await Promise.race([
          waitForControlledContainer(ctx, 'keys.container', webId, { maxWaitMs: timeoutMs }),
          timeoutPromise
        ]);
      } finally {
        if (timer) clearTimeout(timer);
      }
    },

    async _cleanupPartialAtprotoArtifacts(this: AuthThis, ctx: SignupIdentityContext, webId: string): Promise<void> {
      // Non-production fixture or a failure before irreversible ATProto work.
      // If either cleanup fails, leave the account reserved for reconciliation.
      const failures: string[] = [];
      try {
        await ctx.call('identitybindings.remove', { canonicalAccountId: webId });
      } catch (_err) {
        failures.push('identitybindings');
        this.logger.warn('[Auth] Partial identity-binding cleanup requires reconciliation');
      }
      try {
        await ctx.call('keys.deleteAllKeysForWebId', { webId });
      } catch (_err) {
        failures.push('keys');
        this.logger.warn('[Auth] Partial signing-key cleanup requires reconciliation');
      }
      if (failures.length > 0) {
        throw new MoleculerError(
          'Partial identity cleanup failed',
          503,
          'ACCOUNT_CLEANUP_UNCERTAIN',
          { retryable: false }
        );
      }
    }
  },
  hooks: {
    after: {
      signup: afterSignup
    }
  }
};

export default AuthService;
