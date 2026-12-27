import { normalizeActivityContentWarning } from '../utils/content-warning.mts';

/** The parts of a Moleculer Context the middleware reads. */
interface ContentWarningContext {
  params: unknown;
}
type ActionHandler = (ctx: ContentWarningContext) => unknown;

export const ContentWarningMiddleware = () => ({
  name: 'ContentWarningMiddleware',
  localAction: (next: ActionHandler, action: { name: string }) => {
    if (action.name !== 'activitypub.outbox.post' && action.name !== 'activitypub.inbox.post') {
      return next;
    }

    return async (ctx: ContentWarningContext) => {
      if (!ctx.params || typeof ctx.params !== 'object') {
        return next(ctx);
      }

      const { collectionUri, ...activity } = ctx.params as Record<string, unknown>;
      const normalized = normalizeActivityContentWarning(activity);

      if (normalized !== activity) {
        ctx.params = collectionUri ? { collectionUri, ...normalized } : normalized;
      }

      return next(ctx);
    };
  }
});
