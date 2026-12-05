import { hasType } from '@semapps/ldp';
import { normalizeLongFormActivity } from '../utils/long-form-text.mts';

type JsonRecord = Record<string, unknown>;

/** The parts of a Moleculer Context the middleware reads. */
interface LongFormContext {
  params: unknown;
}
type ActionHandler = (ctx: LongFormContext) => unknown;

const shouldNormalize = (activity: JsonRecord) => {
  if (!activity || typeof activity !== 'object') {
    return false;
  }

  if (hasType(activity, 'Create') || hasType(activity, 'Update')) {
    return !!(activity.object && typeof activity.object === 'object');
  }

  return hasType(activity, 'Article');
};

const normalizeParams = (params: unknown) => {
  if (!params || typeof params !== 'object') {
    return params;
  }

  const { collectionUri, ...activity } = params as JsonRecord;

  if (!shouldNormalize(activity)) {
    return {
      collectionUri,
      ...activity
    };
  }

  const normalized = normalizeLongFormActivity(activity);

  return {
    collectionUri,
    ...normalized
  };
};

export const LongFormTextMiddleware = () => ({
  name: 'LongFormTextMiddleware',
  localAction: (next: ActionHandler, action: { name: string }) => {
    if (action.name !== 'activitypub.outbox.post' && action.name !== 'activitypub.inbox.post') {
      return next;
    }

    return async (ctx: LongFormContext) => {
      ctx.params = normalizeParams(ctx.params);
      return next(ctx);
    };
  }
});
