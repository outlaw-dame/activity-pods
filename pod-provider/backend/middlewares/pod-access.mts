/**
 * Keeps a disabled Pod's owner and their apps out (utils/disabled-pods.mts), and notes when each Pod is used
 * (utils/pod-activity.mts). Both happen where a sign-in or a token is accepted, whichever protocol it is for:
 *
 * - auth.account.verify: every password sign-in, ATProto session logins included;
 * - auth.jwt.generateServerSignedToken / verifyServerSignedToken: provider sessions, passkey sign-ins included;
 * - jwk.verifyToken: Solid-OIDC ID tokens, which apps send;
 * - app-passwords-api.matchForWebId, oauth-session-registry.verify, oauth-token.introspectAccessToken: ATProto apps;
 * - app-registrations.isRegistered and the LDP API (ldp.api.*): apps that sign requests with their own key instead of
 *   holding the owner's token. They can't write, and read only what anyone can.
 *
 * ATProto sessions already open live in the sidecar; disabling a Pod signs them out
 * (user-settings-api.providerDisablePod). Federation is untouched: nothing here sees other servers' reads or
 * deliveries.
 *
 * The disabled Pods are read as one list, kept for a few seconds, so this adds one small query every 15 seconds and
 * not one per request. A change on this instance clears it at once; other instances see it within that time. A sign-in
 * reads the list anew instead, so that no instance starts a session once a Pod is disabled: an ATProto session started
 * then would outlive the sign-out. When the list cannot be read, one up to five minutes old is used; after that, sign-ins and tokens are refused, as they are
 * when the account itself cannot be read (middlewares/session-lifetime.mts).
 */
import moleculer from 'moleculer';
import { listDisabledPods } from '../utils/disabled-pods.mts';
import { createActivityRecorder } from '../utils/pod-activity.mts';

const { Errors: { MoleculerError } } = moleculer;

const DEFAULT_CACHE_MS = 15_000;
const DEFAULT_STALE_MS = 5 * 60_000;
const LDP_WRITES = new Set(['ldp.api.post', 'ldp.api.put', 'ldp.api.patch', 'ldp.api.delete']);
const LDP_READS = new Set(['ldp.api.get', 'ldp.api.head']);
const CHANGES = new Set(['user-settings-api.providerDisablePod', 'user-settings-api.providerEnablePod']);

interface AccessContext {
  params?: Record<string, unknown> | null;
  meta?: { webId?: string } | null;
  broker: { call(action: string, params: Record<string, unknown>, opts: object): Promise<unknown> };
}
type ActionHandler = (ctx: AccessContext) => unknown;
interface AccessAction {
  name: string;
  service?: { getUriFromSlugParts?: (slugParts: unknown, username: unknown) => string };
}
type Payload = Record<string, unknown>;

const webIdIn = (value: unknown): string | undefined => (typeof value === 'string' && value ? value : undefined);

function podDisabled(): Error {
  return new MoleculerError('This Pod has been disabled by its provider', 403, 'POD_DISABLED');
}

export function PodAccessMiddleware({
  cacheMs = DEFAULT_CACHE_MS,
  staleMs = DEFAULT_STALE_MS,
  now = () => Date.now(),
  recordActivity = createActivityRecorder()
}: { cacheMs?: number; staleMs?: number; now?: () => number; recordActivity?: (webId: string) => void } = {}) {
  let known: { pods: Set<string>; at: number } | null = null;
  let loading: Promise<Set<string>> | null = null;
  // Counts the changes, so a read that one overtook is not kept.
  let generation = 0;

  const load = (ctx: AccessContext, fresh = false): Promise<Set<string>> => {
    // A read already on its way may have started before the change a sign-in must see.
    if (loading && !fresh) return loading;
    const startedIn = generation;
    const at = now();
    const reading: Promise<Set<string>> = listDisabledPods((action, params) =>
      ctx.broker.call(action, params, { meta: {}, timeout: 5000, retries: 0 }))
      .then(list => {
        const pods = new Set(list.map(pod => pod.webId));
        if (startedIn === generation) known = { pods, at };
        return pods;
      })
      .finally(() => {
        if (loading === reading) loading = null;
      });
    loading = reading;
    return reading;
  };

  const isDisabled = async (ctx: AccessContext, webId: string): Promise<boolean> => {
    if (known && now() - known.at < cacheMs) return known.pods.has(webId);
    try {
      return (await load(ctx)).has(webId);
    } catch (error) {
      if (known && now() - known.at < staleMs) return known.pods.has(webId);
      throw error;
    }
  };

  /** For a sign-in or a write: throws when the Pod is disabled, or when that is unknown. */
  const requireEnabled = async (ctx: AccessContext, webId: string, fresh = true) => {
    let disabled: boolean;
    try {
      disabled = fresh ? (await load(ctx, true)).has(webId) : await isDisabled(ctx, webId);
    } catch {
      throw new MoleculerError('This Pod is unavailable right now; try again in a few minutes', 503,
        'POD_STATUS_UNAVAILABLE', { retryable: true });
    }
    if (disabled) throw podDisabled();
  };

  /** For a token or credential that answers with a value: `refused` when the Pod is disabled or that is unknown. */
  const guard = (next: ActionHandler, ownerOf: (result: unknown, ctx: AccessContext) => string | undefined, refused: unknown,
    { counts = true, fresh = false } = {}): ActionHandler => async ctx => {
    const result = await next(ctx);
    if (!result) return result;
    const webId = ownerOf(result, ctx);
    if (!webId) return result;
    try {
      if (fresh ? (await load(ctx, true)).has(webId) : await isDisabled(ctx, webId)) return refused;
    } catch {
      return refused;
    }
    if (counts) recordActivity(webId);
    return result;
  };

  /** The Pod an LDP API request is about, as its owner's WebID. */
  const podOf = (ctx: AccessContext, action: AccessAction): string | undefined => {
    const username = ctx.params?.username;
    return typeof username === 'string' ? action.service?.getUriFromSlugParts?.([], username) : undefined;
  };

  return {
    name: 'PodAccess',
    localAction(next: ActionHandler, action: AccessAction): ActionHandler {
      switch (action.name) {
        case 'auth.account.verify':
          return async function verifyPassword(ctx) {
            // After the password check, so only someone who knows the password learns that the Pod is disabled.
            const account = await next(ctx) as Payload | null | undefined;
            const webId = webIdIn(account?.webId);
            if (webId) {
              await requireEnabled(ctx, webId);
              recordActivity(webId);
            }
            return account;
          };
        case 'auth.jwt.generateServerSignedToken':
          return async function mintSession(ctx) {
            const webId = webIdIn((ctx.params?.payload as Payload | null | undefined)?.webId);
            if (webId) await requireEnabled(ctx, webId);
            return next(ctx);
          };
        case 'auth.jwt.verifyServerSignedToken':
          return guard(next, payload => webIdIn((payload as Payload).webId), false);
        case 'jwk.verifyToken':
          // Without the webid scope only sub names the owner.
          return guard(next, payload => webIdIn((payload as Payload).webid) ?? webIdIn((payload as Payload).sub), undefined);
        case 'app-passwords-api.matchForWebId':
          return guard(next, (_match, ctx) => webIdIn(ctx.params?.webId), null, { fresh: true });
        case 'oauth-session-registry.verify':
          return guard(next, (_active, ctx) => webIdIn(ctx.params?.webId), false);
        case 'oauth-token.introspectAccessToken':
          return guard(next, answer => (answer as Payload).active === true
            ? webIdIn((answer as Payload).canonical_account_id) : undefined, { active: false });
        case 'app-registrations.isRegistered':
          // Not counted as use: it is also asked while other people's activities are delivered.
          return guard(next, (_registered, ctx) => webIdIn(ctx.params?.podOwner), false, { counts: false });
        case 'signing.signAtprotoCommit':
          // Every post, like or follow made from an ATProto app, whose session the Pod does not otherwise see.
          return async function signCommit(ctx) {
            const result = await next(ctx);
            const webId = webIdIn(ctx.params?.canonicalAccountId);
            if (webId) recordActivity(webId);
            return result;
          };
        default:
      }

      if (LDP_WRITES.has(action.name)) {
        return async function writeResource(ctx) {
          const pod = podOf(ctx, action);
          if (pod && ctx.meta?.webId !== 'system') await requireEnabled(ctx, pod, false);
          return next(ctx);
        };
      }

      if (LDP_READS.has(action.name)) {
        return async function readResource(ctx) {
          const reader = ctx.meta?.webId;
          if (!ctx.meta || !reader || reader === 'anon' || reader === 'system') return next(ctx);
          const pod = podOf(ctx, action);
          if (!pod) return next(ctx);
          let shutOut = true;
          try {
            // The registration itself, since isRegistered answers no for every app of a disabled Pod. People and
            // other servers, which have none, read as before.
            shutOut = await isDisabled(ctx, pod) && Boolean(await ctx.broker.call('app-registrations.getForApp',
              { appUri: reader, podOwner: pod }, { meta: {}, timeout: 5000, retries: 0 }));
          } catch {
            // Unknown: only what is public is answered.
          }
          if (shutOut) ctx.meta.webId = 'anon';
          return next(ctx);
        };
      }

      if (CHANGES.has(action.name)) {
        return async function changeDisabledPods(ctx) {
          try {
            return await next(ctx);
          } finally {
            generation += 1;
            known = null;
            loading = null;
          }
        };
      }

      return next;
    }
  };
}
