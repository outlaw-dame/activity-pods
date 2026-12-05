import { hasType } from '@semapps/ldp';
import { normalizeActivityPubObjectHashtags } from '../utils/hashtags.mts';
import { normalizeEmojiReactionActivity } from '../utils/emoji-reactions.mts';

type JsonRecord = Record<string, unknown>;

/** The parts of a Moleculer Context the middleware reads. */
interface HashtagContext {
  params: unknown;
}
type ActionHandler = (ctx: HashtagContext) => unknown;

const shouldNormalizeActivityObject = (activity: JsonRecord) => {
  if (!activity || typeof activity !== 'object') {
    return false;
  }

  if (hasType(activity, 'Create') || hasType(activity, 'Update')) {
    return activity.object && typeof activity.object === 'object';
  }

  return hasType(activity, 'Note') || hasType(activity, 'Article');
};

const normalizeParams = (params: unknown) => {
  if (!params || typeof params !== 'object') {
    return params;
  }

  const { collectionUri, ...activity } = params as JsonRecord;
  let nextActivity: JsonRecord = normalizeEmojiReactionActivity(activity);

  if (hasType(nextActivity, 'Undo') && nextActivity.object && typeof nextActivity.object === 'object') {
    nextActivity = {
      ...nextActivity,
      object: normalizeEmojiReactionActivity(nextActivity.object)
    };
  }

  if (!shouldNormalizeActivityObject(nextActivity)) {
    return {
      collectionUri,
      ...nextActivity
    };
  }

  if (nextActivity.object && typeof nextActivity.object === 'object') {
    nextActivity = {
      ...nextActivity,
      object: normalizeActivityPubObjectHashtags(nextActivity.object)
    };
  } else if (hasType(nextActivity, 'Note')) {
    nextActivity = normalizeActivityPubObjectHashtags(nextActivity);
  }

  return {
    collectionUri,
    ...nextActivity
  };
};

export const HashtagNormalizationMiddleware = () => ({
  name: 'HashtagNormalizationMiddleware',
  localAction: (next: ActionHandler, action: { name: string }) => {
    if (action.name !== 'activitypub.outbox.post' && action.name !== 'activitypub.inbox.post') {
      return next;
    }

    return async (ctx: HashtagContext) => {
      ctx.params = normalizeParams(ctx.params);
      return next(ctx);
    };
  }
});
