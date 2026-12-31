import moleculer from 'moleculer';

const { Errors: { MoleculerError } } = moleculer;

/** A logger, as the auth service has it. */
interface Logger {
  info: (message: string) => void;
  warn: (message: string) => void;
  error: (message: string) => void;
}
/** The auth service (services/core/auth.mts) this runs as. */
export interface SignupIdentityService {
  settings: { atproto: { autoProvisionOnSignup: boolean; didMethod: string } };
  logger: Logger;
  pickWebIdData: (profileData: Record<string, unknown>) => Record<string, unknown>;
  _waitForKeyContainerWithTimeout: (ctx: SignupIdentityContext, webId: string) => Promise<void>;
  _cleanupPartialAtprotoArtifacts: (ctx: SignupIdentityContext, webId: string) => Promise<void>;
}
/** The parts of a Moleculer Context the identity provisioning uses. */
export interface SignupIdentityContext {
  call: (action: string, params?: Record<string, unknown>, opts?: Record<string, unknown>) => Promise<unknown>;
  emit: (event: string, payload: Record<string, unknown>, opts: Record<string, unknown>) => unknown;
}
/** The account record, as auth.account.create and auth.account.attachWebId answer it. */
interface AccountData {
  '@id'?: string;
  username?: string;
  email?: string;
  webId?: unknown;
}
/** The profile fields of the signup request (name, summary and the rest). */
type SignupRest = Record<string, unknown> & { name?: string; summary?: string };
/** ActivityPub provisioning, as the activitypub-provisioning service's provisionForAccount action answers it. */
interface ActivityPubProvisioning {
  actorId?: string;
  handle?: string;
}
/** ATProto provisioning, as the atproto-provisioning service's provisionForAccount action answers it. */
interface AtprotoProvisioning {
  did?: string;
  handle?: unknown;
  atprotoPdsUrl?: unknown;
  repoInitialized?: unknown;
}
/** The ATProto account that someone signing up brings along, proven by the ticket of their sign-in at its server. */
export interface SignupMoveIn {
  ticket: string;
  did: string;
  /** A handle on a domain of their own; null when they get a name of this server. */
  keepHandle: string | null;
}
/** An error as a failed RPC throws it. */
interface ErrorLike {
  message?: string;
  code?: unknown;
  type?: string;
}

// Shared post-account identity path. Ordinary signup retains its prior
// behavior. The hosted candidate can only enter after its own durable
// one-shot admission; it supplies an exact owner, a restricted native
// attachment callback and a reauthorization checkpoint. Not an RPC action.
export async function provisionSignupIdentity(this: SignupIdentityService, ctx: SignupIdentityContext, {
  accountData, username, rest, coordinated, mustPreserveFailedSignup,
  expectedWebId, attachWebId, checkpoint, moveIn
}: {
  accountData: AccountData;
  username: unknown;
  rest: SignupRest;
  coordinated: boolean;
  mustPreserveFailedSignup?: () => boolean;
  expectedWebId?: string;
  attachWebId?: (input: { accountUri: string | undefined; webId: string }) => Promise<AccountData>;
  checkpoint?: () => Promise<void>;
  moveIn?: SignupMoveIn;
}) {
  if (moveIn && (coordinated || !this.settings.atproto.autoProvisionOnSignup)) {
    throw new MoleculerError('Accounts cannot move in here', 503, 'MOVE_IN_OFF', { retryable: false });
  }
  if (checkpoint && (!coordinated || typeof attachWebId !== 'function' ||
      typeof expectedWebId !== 'string' || !this.settings.atproto.autoProvisionOnSignup ||
      this.settings.atproto.didMethod !== 'plc')) {
    throw new MoleculerError('Hosted identity provisioning unavailable', 503,
      'ACCOUNT_IDENTITY_RECONCILIATION_REQUIRED', { retryable: false });
  }
  let webId: string | null = null;
  let irreversibleIdentityStarted = false;
  // Per-step signup timings, logged once as one line, so a slow signup shows where the time went.
  // Usernames only, never email or keys. Off switch: SIGNUP_TIMING_LOG=false.
  const timing = createSignupTiming();
  try {
    if (checkpoint) await checkpoint();
    const profileData = { nick: accountData.username, email: accountData.email, ...rest };
    webId = await ctx.call('webid.createWebId', this.pickWebIdData(profileData), {
      meta: { isSignup: true }
    }) as string;

    timing.lap('webid');
    if (expectedWebId !== undefined && webId !== expectedWebId) throw Error('Unexpected WebID');
    if (checkpoint) await checkpoint();
    accountData = attachWebId
      ? await attachWebId({ accountUri: accountData['@id'], webId })
      : await ctx.call('auth.account.attachWebId', { accountUri: accountData['@id'], webId }) as AccountData;
    if (checkpoint) {
      await checkpoint();
      if (accountData?.webId !== expectedWebId || accountData.username !== username)
        throw Error('Native WebID binding mismatch');
    }
    // Auth event handlers operate across the settings and per-Pod datasets.
    // Do not propagate the caller's current user/dataset routing metadata:
    // a nested signup call can have changed it (including on a remote cell).
    // Match SemApps' SSO registration contract. The event consumers derive
    // their storage authority from the actual WebID/accountData, not ctx.meta.
    timing.lap('attachWebId');
    const emitted = ctx.emit(
      'auth.registered',
      { webId, profileData, accountData: { username: accountData.username, webId } },
      { meta: { webId: null, dataset: null } }
    );
    if (checkpoint) { await emitted; await checkpoint(); }
    timing.lap('registeredEvent');

    let activityPubProvisioning: ActivityPubProvisioning | null = null;
    let atprotoProvisioning: AtprotoProvisioning | null = null;
    try {
      await this._waitForKeyContainerWithTimeout(ctx, webId);
      if (checkpoint) await checkpoint();
      timing.lap('keyContainer');

      activityPubProvisioning = await ctx.call('activitypub-provisioning.provisionForAccount', {
        canonicalAccountId: webId,
        webId,
        username: accountData.username || username,
        profile: {
          displayName: rest?.name || accountData?.username || username,
          ...(rest?.summary ? { summary: rest.summary } : {})
        }
      }) as ActivityPubProvisioning | null;

      if (checkpoint) {
        await checkpoint();
        if (activityPubProvisioning?.actorId !== expectedWebId) throw Error('ActivityPub actor mismatch');
      }
      timing.lap('activitypub');
      if (moveIn) {
        // Nothing outside this server changes here, so a failure is cleaned up like any other.
        const prepared = await ctx.call('atproto-provisioning.prepareMoveIn', {
          canonicalAccountId: webId,
          webId,
          did: moveIn.did,
          ...(moveIn.keepHandle ? { keepHandle: moveIn.keepHandle } : {}),
          requestedHandle: accountData.username || username,
          activityPubActorId: activityPubProvisioning?.actorId || webId,
          ...(activityPubProvisioning?.handle ? { activityPubHandle: activityPubProvisioning.handle } : {})
        }) as AtprotoProvisioning;
        await ctx.call('atproto-move-in.begin', {
          canonicalAccountId: webId, ticket: moveIn.ticket, handle: prepared.handle
        });
        atprotoProvisioning = { ...prepared, repoInitialized: false };
        timing.lap('moveIn');
      } else if (this.settings.atproto.autoProvisionOnSignup) {
        // This RPC may create keys, a DID genesis or a PDS record before
        // the transport reports an error. Preserve recovery materials if
        // the service is configured for real external side effects.
        irreversibleIdentityStarted = mustPreserveFailedSignup ? mustPreserveFailedSignup() : coordinated;
        atprotoProvisioning = await ctx.call('atproto-provisioning.provisionForAccount', {
          canonicalAccountId: webId,
          webId,
          requestedHandle: accountData.username || username,
          activityPubActorId: activityPubProvisioning?.actorId || webId,
          activityPubHandle: activityPubProvisioning?.handle || null,
          didMethod: this.settings.atproto.didMethod,
          profile: {
            displayName: rest?.name || accountData?.username || username,
            ...(rest?.summary ? { summary: rest.summary } : {})
          }
        }) as AtprotoProvisioning | null;
        timing.lap('atproto');
      }
      if (checkpoint) {
        await checkpoint();
        if (!/^did:plc:[a-z2-7]{24}$/u.test(atprotoProvisioning?.did || '') ||
            atprotoProvisioning?.repoInitialized !== true ||
            typeof atprotoProvisioning.handle !== 'string' ||
            typeof atprotoProvisioning.atprotoPdsUrl !== 'string')
          throw Error('Managed ATProto identity incomplete');
        const ready = await ctx.call('auth.awaitBootstrapComplete', { webId }) as { complete?: unknown; webId?: unknown } | null;
        await checkpoint();
        timing.lap('podBootstrap');
        if (ready?.complete !== true || ready.webId !== expectedWebId) throw Error('Solid bootstrap incomplete');
      }
    } catch (error) {
      const e = error as ErrorLike;
      const provisioningStage = this.settings.atproto.autoProvisionOnSignup
        ? 'ActivityPub/ATProto provisioning'
        : 'ActivityPub provisioning';
      if (!checkpoint) this.logger.error(`[Auth] ${provisioningStage} failed for ${webId}: ${e.message}`);
      // Cleanup is owned by the outer catch exactly once.
      throw new MoleculerError(
        `${provisioningStage} failed during signup: ${e.message}`,
        Number.isFinite(Number(e.code)) ? Number(e.code) : 500,
        e.type || 'ACCOUNT_PROVISIONING_FAILED'
      );
    }

    // Canonical completion and explicit owner consent occur later. Even an
    // internal caller must not receive (or transiently mint) a full JWT.
    const token = coordinated ? undefined
      : await ctx.call('auth.jwt.generateServerSignedToken', { payload: { webId } });
    timing.lap('token');
    timing.log(this.logger, username, 'ok');

    // Opt the new account out of Bridgy Fed on both networks (it is already on both natively). Off the
    // signup's path: the blocks are Settings entries, sent after the answer, and a failure is only logged.
    if (!coordinated) {
      ctx
        .call('user-settings-api.seedBridgeBotBlocks', { webId }, { meta: { webId: null, dataset: null } })
        .catch((e: ErrorLike) => this.logger.warn(`[Auth] Could not add the default Bridgy Fed blocks for ${webId}: ${e.message}`));
    }

    return {
      ...(token === undefined ? {} : { token }),
      webId,
      newUser: true,
      ...(activityPubProvisioning
        ? { activityPubActorId: activityPubProvisioning.actorId, activityPubHandle: activityPubProvisioning.handle }
        : {}),
      ...(atprotoProvisioning
        ? {
            atprotoDid: atprotoProvisioning.did,
            atprotoHandle: atprotoProvisioning.handle,
            atprotoPdsUrl: atprotoProvisioning.atprotoPdsUrl || null,
            atprotoRepoInitialized: !!atprotoProvisioning.repoInitialized,
            ...(moveIn ? { movingIn: true } : {})
          }
        : {})
    };
  } catch (e) {
    timing.log(this.logger, username, 'failed');
    // Coordinated signup already consumed a durable reservation and created its signed
    // dataset before the native account was stored. Preserve that recovery binding.
    if (coordinated || irreversibleIdentityStarted) {
      this.logger.error('[Auth] Preserving failed signup account and signing records for identity reconciliation');
      throw new MoleculerError(
        'Account identity outcome requires reconciliation before retry',
        503,
        'ACCOUNT_IDENTITY_RECONCILIATION_REQUIRED',
        { retryable: false }
      );
    }
    if (webId) {
      try {
        await this._cleanupPartialAtprotoArtifacts(ctx, webId);
      } catch (_cleanupError) {
        // An unknown cleanup outcome is not permission to release a
        // username or mint an unrelated DID on a repeated request.
        throw new MoleculerError(
          'Account cleanup requires reconciliation before retry',
          503,
          'ACCOUNT_CLEANUP_UNCERTAIN',
          { retryable: false }
        );
      }
    }
    await ctx.call('auth.account.remove', { id: accountData['@id'] });
    throw e;
  }
}
export function createSignupTiming({ enabled = process.env.SIGNUP_TIMING_LOG !== 'false', now = Date.now }: {
  enabled?: boolean;
  now?: () => number;
} = {}) {
  const started = now();
  let last = started;
  const steps: string[] = [];
  return {
    lap(step: string) {
      const at = now();
      steps.push(`${step}=${at - last}ms`);
      last = at;
    },
    // Logging must never change a signup's outcome, so a missing or throwing logger is ignored.
    log(logger: { info?: (message: string) => void } | null | undefined, username: unknown, outcome: string) {
      if (!enabled || typeof logger?.info !== 'function') return;
      try {
        logger.info(`[signup] timing user=${username} outcome=${outcome} total=${now() - started}ms ${steps.join(' ')}`);
      } catch (_error) {
        // ignore
      }
    },
    steps
  };
}

// The candidates import this module as one object (import identity from ...), as
// they did while it was CommonJS.
export default { provisionSignupIdentity, createSignupTiming };
