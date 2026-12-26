/**
 * Invitation-only signup on the verified hosted-staging provider.
 *
 * The provider's invitations (Provider -> Invitations in the dashboard,
 * user-settings-api listInvitations/createInvitation/revokeInvitation) are kept
 * in the provider data directory as a JSON file, read into memory by one
 * service instance. That store cannot hand out a use atomically, so the count
 * of uses lives in Redis (SEMAPPS_REDIS_CACHE_URL, the same instance the OAuth
 * stores use) and is changed only by the Lua scripts below, which Redis runs
 * one at a time:
 *
 *   reserve  admits one more signup only while committed uses plus signups in
 *            progress stay below the invitation's limit, and records the
 *            signup as in progress. Two signups can never both pass the last
 *            free use: the second sees the first one in progress.
 *   commit   turns an in-progress signup into a used one, once the account
 *            exists (also when a failed signup is kept for reconciliation).
 *   release  frees an in-progress signup whose account was not created.
 *
 * A signup whose outcome is lost (the process stops between reserve and
 * commit or release) stays in progress and keeps counting against the limit:
 * an invitation is never used twice, at the cost of one lost use the owner
 * replaces with a new invitation. An invitation without a limit admits one
 * account. Revocation and expiry are checked when a signup is admitted.
 *
 * Redis keys name the invitation by its id, never by its code, and no code is
 * ever logged, stored outside the provider data file or put in an error.
 */
import crypto from 'node:crypto';
import Redis from 'ioredis';
import moleculer from 'moleculer';
import paperReleaseMode from './paper-release-mode.mts';

const { MoleculerError } = moleculer.Errors;

/** The invitation a code names, as user-settings-api.resolveInvitationForSignup answers it (never its code). */
export interface SignupInvitation {
  id: string;
  maxUses: number | null;
  expiresAt: string | null;
  revoked: boolean;
}
/** One admitted signup: the invitation it used and its own reservation id. */
export interface InvitationReservation {
  invitationId: string;
  reservationId: string;
}
/** The Redis calls the redeemer makes (ioredis, or a test double). */
export interface InvitationRedis {
  eval: (script: string, numKeys: number, ...args: (string | number)[]) => Promise<unknown>;
}
/** Looks an invitation up by its code; null when no invitation has that code. */
export type InvitationLookup = (code: string) => Promise<SignupInvitation | null>;

export const INVITATION_KEY_PREFIX = 'apods:signup-invitation:';

/** KEYS[1] used counter, KEYS[2] in-progress set; ARGV[1] limit, ARGV[2] reservation id. */
export const RESERVE_SCRIPT = `
local used = tonumber(redis.call('GET', KEYS[1]) or '0')
local pending = redis.call('SCARD', KEYS[2])
if used + pending >= tonumber(ARGV[1]) then return 0 end
redis.call('SADD', KEYS[2], ARGV[2])
return 1
`;
/** KEYS[1] used counter, KEYS[2] in-progress set; ARGV[1] reservation id. */
export const COMMIT_SCRIPT = `
if redis.call('SREM', KEYS[2], ARGV[1]) == 1 then
  redis.call('INCR', KEYS[1])
  return 1
end
return 0
`;
/** KEYS[1] in-progress set; ARGV[1] reservation id. */
export const RELEASE_SCRIPT = `
return redis.call('SREM', KEYS[1], ARGV[1])
`;

// Codes the dashboard issues are 40 lowercase hex characters; accept a little
// more so a future format still reaches the lookup, nothing that could be a URL.
const CODE_RE = /^[A-Za-z0-9_-]{16,128}$/;
const INVITATION_ID_RE = /^[0-9A-Za-z]{10,64}$/;

/**
 * Whether /auth/signup requires an invitation: on the verified hosted-staging
 * provider (re-checked on every call), and nowhere else. No other deployment
 * setting turns invitations on today, so every other configuration is unchanged.
 */
export function invitationRequired(env: NodeJS.ProcessEnv = process.env): boolean {
  return paperReleaseMode.isHostedStagingProvider({ env });
}

/**
 * Whether /auth/signup asks this signup for an invitation, once providerSignupReleased has admitted it. In production
 * that gate admits only the verified hosted-staging provider, which is invitation-only, so every production signup
 * needs one. The authorization file is re-read on each check and can lapse or be withdrawn between the gate and this
 * one: a production signup that got past the gate is never let through without an invitation (fail closed).
 */
export function signupInvitationRequired(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.NODE_ENV === 'production' || invitationRequired(env);
}

function refusal(code: 'SIGNUP_INVITATION_REQUIRED' | 'SIGNUP_INVITATION_INVALID'): never {
  // One answer for every unusable invitation: unknown, revoked, expired or used up.
  throw new MoleculerError(
    code === 'SIGNUP_INVITATION_REQUIRED'
      ? 'This provider is invitation-only: an invitation code is required'
      : 'This invitation code is not valid or has already been used',
    403,
    code,
    { retryable: false }
  );
}

function unavailable(): never {
  throw new MoleculerError('Invitations cannot be checked right now; try again later', 503,
    'SIGNUP_INVITATION_UNAVAILABLE', { retryable: true });
}

function keys(invitationId: string) {
  const base = `${INVITATION_KEY_PREFIX}{${invitationId}}`;
  return { used: `${base}:used`, pending: `${base}:pending` };
}

/** The number of accounts an invitation admits: its limit, or one without a limit. */
export function invitationLimit(invitation: SignupInvitation): number {
  const max = invitation.maxUses;
  return Number.isInteger(max) && (max as number) >= 1 ? (max as number) : 1;
}

function usable(invitation: SignupInvitation | null, now: number): invitation is SignupInvitation {
  if (!invitation || typeof invitation !== 'object' || invitation.revoked !== false ||
      typeof invitation.id !== 'string' || !INVITATION_ID_RE.test(invitation.id)) return false;
  if (invitation.expiresAt !== null && invitation.expiresAt !== undefined) {
    const expires = Date.parse(String(invitation.expiresAt));
    if (!Number.isFinite(expires) || expires <= now) return false;
  }
  return true;
}

/** Why a code was refused, for the operator's log only: the caller still gets one answer for all of them. */
export type InvitationRefusalReason = 'malformed' | 'unknown' | 'invitation-id-not-code' | 'revoked-or-expired' | 'used-up';

/** An invitation's id is a ULID: 26 Crockford base32 characters. Not secret, and never a code. */
const ULID_RE = /^[0-9A-HJKMNP-TV-Z]{26}$/;

export function createInvitationRedeemer({
  redis,
  lookup,
  now = () => Date.now(),
  onRefused = () => undefined
}: {
  redis: () => InvitationRedis | Promise<InvitationRedis>;
  lookup: InvitationLookup;
  now?: () => number;
  /** Told why a code was refused (never the code itself), so a refusal can be traced in the logs. */
  onRefused?: (reason: InvitationRefusalReason, details: { length: number; invitationId?: string }) => void;
}) {
  // A function declaration, not an arrow: TypeScript only narrows after a call to a `never` function declared this way.
  function refuse(reason: InvitationRefusalReason, details: { length: number; invitationId?: string }): never {
    try { onRefused(reason, details); } catch { /* logging never changes the answer */ }
    return refusal('SIGNUP_INVITATION_INVALID');
  }
  return {
    /** Admits one signup with this code, or throws. Nothing is changed for a refused code. */
    async reserve(code: unknown): Promise<InvitationReservation> {
      if (code === undefined || code === null || code === '') refusal('SIGNUP_INVITATION_REQUIRED');
      if (typeof code !== 'string' || !CODE_RE.test(code)) {
        refuse('malformed', { length: typeof code === 'string' ? code.length : 0 });
      }
      let invitation: SignupInvitation | null;
      try {
        invitation = await lookup(code);
      } catch {
        unavailable();
      }
      if (!invitation) refuse(ULID_RE.test(code) ? 'invitation-id-not-code' : 'unknown', { length: code.length });
      const invitationId = invitation.id;
      if (!usable(invitation, now())) refuse('revoked-or-expired', { length: code.length, invitationId });
      const reservationId = crypto.randomUUID();
      const { used, pending } = keys(invitation.id);
      let admitted: unknown;
      try {
        admitted = await (await redis()).eval(RESERVE_SCRIPT, 2, used, pending, invitationLimit(invitation), reservationId);
      } catch {
        unavailable();
      }
      if (Number(admitted) !== 1) refuse('used-up', { length: code.length, invitationId: invitation.id });
      return { invitationId: invitation.id, reservationId };
    },

    /** Counts the reserved use: the account exists. True when this call counted it. */
    async commit({ invitationId, reservationId }: InvitationReservation): Promise<boolean> {
      const { used, pending } = keys(invitationId);
      return Number(await (await redis()).eval(COMMIT_SCRIPT, 2, used, pending, reservationId)) === 1;
    },

    /** Frees the reserved use: the account was not created. True when this call freed it. */
    async release({ invitationId, reservationId }: InvitationReservation): Promise<boolean> {
      const { pending } = keys(invitationId);
      return Number(await (await redis()).eval(RELEASE_SCRIPT, 1, pending, reservationId)) === 1;
    }
  };
}

/**
 * Signup failures after which the account is kept (for identity reconciliation): its invitation counts as used.
 * Every other failure left no account behind, so its invitation is released.
 */
const ACCOUNT_KEPT_FAILURES = new Set(['ACCOUNT_IDENTITY_RECONCILIATION_REQUIRED', 'ACCOUNT_CLEANUP_UNCERTAIN']);
export function signupKeptAccount(error: unknown): boolean {
  return ACCOUNT_KEPT_FAILURES.has((error as { type?: string } | null)?.type as string);
}

let sharedRedis: Redis | null = null;
let connecting: Promise<void> | null = null;
/** The provider's Redis (SEMAPPS_REDIS_CACHE_URL), connected on first use. Commands fail while it is down. */
export async function providerInvitationRedis(): Promise<InvitationRedis> {
  if (!sharedRedis) {
    sharedRedis = new Redis(process.env.SEMAPPS_REDIS_CACHE_URL || 'redis://localhost:6379', {
      lazyConnect: true,
      enableOfflineQueue: false,
      connectTimeout: 2500,
      maxRetriesPerRequest: 1
    });
  }
  const client = sharedRedis;
  if (client.status === 'wait') {
    connecting ??= client.connect().finally(() => {
      connecting = null;
    });
    await connecting;
  }
  return client as unknown as InvitationRedis;
}
