/**
 * Logs both sides when the inbox refuses an activity because its actor is not the signer.
 *
 * SemApps answers such a POST with 401 INVALID_ACTOR and logs only "Unauthorized", so the cross-server proof
 * could not tell why GoToSocial's deliveries were refused while its signatures verified. This logs the
 * verified signer (ctx.meta.webId) and the activity's actor as the handler saw them, and the activity type.
 * Both are public actor ids. The error is rethrown unchanged.
 */
interface InboxContext {
  params?: Record<string, unknown> | null;
  meta?: Record<string, unknown> | null;
}
type ActionHandler = (ctx: InboxContext) => unknown;
interface Logger {
  warn?: (...args: unknown[]) => void;
}

const TARGET_ACTION = 'activitypub.inbox.post';
const MAX = 300;

function describe(value: unknown): unknown {
  if (typeof value === 'string') return value.slice(0, MAX);
  if (value && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const id = record.id ?? record['@id'];
    return { kind: Array.isArray(value) ? 'array' : 'object', id: typeof id === 'string' ? id.slice(0, MAX) : null };
  }
  return value === undefined ? null : typeof value;
}

export const InboxActorMismatchLogMiddleware = ({ logger = console as Logger } = {}) => ({
  name: 'InboxActorMismatchLogMiddleware',
  localAction(next: ActionHandler, action: { name: string }) {
    if (action.name !== TARGET_ACTION) return next;
    return async (ctx: InboxContext) => {
      try {
        return await next(ctx);
      } catch (error) {
        if ((error as { type?: unknown } | null)?.type === 'INVALID_ACTOR') {
          const params = ctx.params || {};
          logger.warn?.('[inbox] refused: activity actor is not the signer', {
            signer: describe(ctx.meta?.webId),
            actor: describe(params.actor),
            type: describe(params.type),
            collectionUri: describe(params.collectionUri)
          });
        }
        throw error;
      }
    };
  }
});
