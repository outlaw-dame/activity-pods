import { AsyncLocalStorage } from 'node:async_hooks';
import { createRequire } from 'node:module';
import moleculer from 'moleculer';

const require = createRequire(import.meta.url);

const { Errors: { MoleculerError } } = moleculer;

/** The account fields the middleware reads. */
interface Account {
  webId?: unknown;
  username?: unknown;
  signupReservationId?: unknown;
}
/** The parts of a Moleculer broker the middleware calls. */
interface Broker {
  call(action: string, params: Record<string, unknown>, opts: object): Promise<unknown>;
}
/** The parts of a Moleculer Context the middleware reads. */
interface EnrollmentContext {
  params?: { webId?: unknown; payload?: { webId?: unknown } | null } | null;
  meta?: { webId?: unknown } | null;
  broker: Broker;
}
type ActionHandler = (ctx: EnrollmentContext) => unknown;

// The enrolled-but-not-released owner cannot use the upstream SemApps
// plaintext password/reset/tombstone actions. These mutate the underlying
// account outside Paper's independently attested pending-epoch coordinator.
// Existing legacy accounts are unaffected by this holding fence.
// Inherited moleculer-db insert/update/remove are unscoped. Direct
// SemApps create/attachWebId also bypass the production signup fuse if
// invoked outside auth.signup. Until the authenticated PostgreSQL owner
// coordinator is activated, none is a valid production write surface.
const UNSCOPED_IDENTITY_WRITES = new Set([
  'auth.account.insert', 'auth.account.update', 'auth.account.remove',
  'auth.account.create', 'auth.account.attachWebId'
]);

const ENROLLED_MUTATIONS = new Set([
  'auth.account.setPassword',
  'auth.account.setNewPassword',
  'auth.account.generateResetPasswordToken',
  'auth.account.updateAccountSettings',
  'auth.account.deleteByWebId',
  'auth.account.setTombstone'
]);

// The identity writes the ordinary /auth/signup makes itself: the account, its WebID, and the account's
// removal when a failed signup rolls back. On a released provider (paper-release-mode: development and
// tests, or the verified hosted-staging provider in production) they are allowed inside a local
// auth.signup call, and nowhere else. The generic insert/update stay closed even there.
const SIGNUP_IDENTITY_WRITES = new Set([
  'auth.account.create', 'auth.account.attachWebId', 'auth.account.remove'
]);

function refuseMutation(): never {
  throw new MoleculerError('Unified account credential mutation is not released',
    503, 'ACCOUNT_ENROLLMENT_MUTATION_NOT_RELEASED', { retryable: false });
}
async function assertNoEnrolledMutation(ctx: EnrollmentContext, actionName: string) {
  // Upstream updateAccountSettings takes the WebID from ctx.meta, not
  // ctx.params; other SemApps mutations consume ctx.params.webId.
  const webId = actionName === 'auth.account.updateAccountSettings'
    ? ctx.meta?.webId : ctx.params?.webId;
  if (typeof webId !== 'string' || webId.length < 8 || webId.length > 2048)
    refuseMutation();
  let account: Account | null | undefined;
  try {
    account = await ctx.broker.call('auth.account.findByWebId',
      { webId }, { meta: {}, timeout: 3000, retries: 0 }) as Account | null | undefined;
  } catch { refuseMutation(); }
  if (!account || account.webId !== webId) refuseMutation();
  if (Object.prototype.hasOwnProperty.call(account, 'signupReservationId'))
    refuseMutation();
}


function deny(): never {
  throw new MoleculerError('Account enrollment is incomplete',
    403, 'ACCOUNT_ENROLLMENT_INCOMPLETE', { retryable: false });
}

async function assertOwnerAccess(broker: Broker, account: Account | null | undefined) {
  if (!account || !Object.prototype.hasOwnProperty.call(account, 'signupReservationId')) return;
  const { signupReservationId, username, webId } = account;
  if (process.env.NODE_ENV !== 'test' || process.env.PAPER_LOCAL_NATIVE_AUTH !== 'confirmed' ||
      process.env.PAPER_BROWSER_ENROLLMENT_DISPOSABLE !== 'confirmed' ||
      typeof username !== 'string' || !/^claimtest-[a-z0-9]{8,24}$/u.test(username) ||
      webId !== 'https://paper.example.org/' + username || typeof signupReservationId !== 'string') deny();
  let ready: unknown;
  try {
    ready = await broker.call('auth.account.providerOwnerReady', { signupReservationId, username, webId },
      { meta: {}, timeout: 3000, retries: 0 });
  } catch { deny(); }
  if (ready !== true) deny();
}

function denyUnscopedIdentityWrite(): never {
  throw new MoleculerError('Unscoped account identity mutation is unavailable',
    403, 'ACCOUNT_UNSCOPED_IDENTITY_WRITE_DENIED',
    { retryable: false });
}

export function AccountEnrollmentMiddleware({
  signupReleased = () => require('../utils/paper-release-mode.mts').default.providerSignupReleased() as boolean
}: { signupReleased?: () => boolean } = {}) {
  // Capture the production boundary once at construction. Never let
  // runtime environment mutation, broker-call metadata or action params
  // reopen an inherited generic database write route.
  const closedUnscopedIdentityWrites = process.env.NODE_ENV === 'production';
  // Set only while this process runs its own auth.signup action. An async
  // context cannot be carried by a remote node, broker metadata or params,
  // so a caller elsewhere in the cluster cannot claim to be the signup.
  // The scope closes when the signup answers, so work it leaves running
  // (a timer, an event handler) cannot write afterwards.
  const insideLocalSignup = new AsyncLocalStorage<{ open: boolean }>();
  return {
    name: 'AccountEnrollment',
    localAction(next: ActionHandler, action: { name: string }) {
      if (closedUnscopedIdentityWrites && action.name === 'auth.signup') {
        return async function scopedSignup(ctx: EnrollmentContext) {
          const scope = { open: true };
          try {
            return await insideLocalSignup.run(scope, () => next(ctx));
          } finally {
            scope.open = false;
          }
        };
      }
      if (closedUnscopedIdentityWrites && UNSCOPED_IDENTITY_WRITES.has(action.name)) {
        if (!SIGNUP_IDENTITY_WRITES.has(action.name)) return async function deniedIdentityWrite() { denyUnscopedIdentityWrite(); };
        return async function signupIdentityWrite(ctx: EnrollmentContext) {
          // Re-checked on every call: the hosted-staging authorization can expire or be withdrawn.
          let released = false;
          try { released = insideLocalSignup.getStore()?.open === true && signupReleased() === true; } catch { released = false; }
          if (!released) denyUnscopedIdentityWrite();
          return next(ctx);
        };
      }
      if (ENROLLED_MUTATIONS.has(action.name)) {
        return async function fencedMutation(ctx: EnrollmentContext) {
          await assertNoEnrolledMutation(ctx, action.name);
          return next(ctx);
        };
      }
      if (action.name === 'auth.account.verify') {
        return async function verify(ctx: EnrollmentContext) {
          const account = await next(ctx) as Account | null | undefined;
          await assertOwnerAccess(ctx.broker, account);
          return account;
        };
      }
      if (action.name === 'auth.jwt.generateServerSignedToken') {
        return async function mint(ctx: EnrollmentContext) {
          const webId = ctx.params?.payload?.webId;
          if (typeof webId !== 'string' || !webId) deny();
          // Fresh call: HTTP routing metadata cannot select another dataset.
          // No cache, retry, or fallback on a failed account lookup.
          let account: Account | null | undefined;
          try {
            account = await ctx.broker.call('auth.account.findByWebId',
              { webId }, { meta: {}, timeout: 5000, retries: 0 }) as Account | null | undefined;
          } catch {
            deny();
          }
          if (!account || account.webId !== webId) deny();
          await assertOwnerAccess(ctx.broker, account);
          return next(ctx);
        };
      }
      if (action.name === 'auth.jwt.verifyServerSignedToken') {
        return async function verifyToken(ctx: EnrollmentContext) {
          const payload = await next(ctx) as { webId?: unknown } | null | undefined;
          if (!payload) return payload;
          const webId = payload.webId;
          if (typeof webId !== 'string' || !webId) return false;
          try {
            const account = await ctx.broker.call('auth.account.findByWebId',
              { webId }, { meta: {}, timeout: 5000, retries: 0 }) as Account | null | undefined;
            if (!account || account.webId !== webId) return false;
            await assertOwnerAccess(ctx.broker, account);
            return payload;
          } catch {
            return false;
          }
        };
      }
      return next;
    }
  };
}
