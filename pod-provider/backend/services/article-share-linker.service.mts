import { createRequire } from 'node:module';
import { MIME_TYPES } from '@semapps/mime-types';
import { retryWithBackoff } from '../utils/backoff.mts';
import {
  buildArticleShareUrl,
  hasArticleType,
  shouldBackfillArticleShareUrl,
  withPreferredArticleShareUrl
} from '../utils/article-share.mts';

// config/config.js is still CommonJS.
const require = createRequire(import.meta.url);
const CONFIG = require('../config/config.js') as { BASE_URL: string };

type JsonRecord = Record<string, unknown>;
/** The fields of an error thrown by ldp.resource.put that the handler reads. */
interface PutError {
  code: number;
  message?: string;
}
/** The parts of a Moleculer Context the event handler uses. */
interface OutboxPostedContext {
  params?: { activity?: JsonRecord | null };
  meta?: { dataset?: unknown; podDataset?: unknown };
  call: (action: string, params: Record<string, unknown>, opts: { meta: Record<string, unknown> }) => Promise<unknown>;
}
/** The parts of the service the event handler uses. */
interface ArticleShareLinkerServiceThis {
  logger: { warn: (message: string, details: Record<string, unknown>) => void };
  extractArticleObject: (activity: JsonRecord | null | undefined) => JsonRecord | null;
  extractObjectUri: (object: JsonRecord | null | undefined) => string | null;
}

export const ArticleShareLinkerService = {
  name: 'article-share-linker',

  dependencies: ['ldp.resource'],

  events: {
    'activitypub.outbox.posted': {
      async handler(this: ArticleShareLinkerServiceThis, ctx: OutboxPostedContext) {
        const article = this.extractArticleObject(ctx.params?.activity);
        if (!article) return;

        const objectUri = this.extractObjectUri(article);
        if (!objectUri) return;

        const shareUrl = buildArticleShareUrl(CONFIG.BASE_URL, objectUri);
        if (!shareUrl) return;
        if (!shouldBackfillArticleShareUrl(article, objectUri, shareUrl)) return;

        const nextArticle = withPreferredArticleShareUrl(article, objectUri, shareUrl);
        const meta: { webId: string; skipObjectsWatcher: boolean; dataset?: string } = {
          webId: 'system',
          skipObjectsWatcher: true
        };

        if (typeof ctx.meta?.dataset === 'string' && ctx.meta.dataset.length > 0) {
          meta.dataset = ctx.meta.dataset;
        }
        if (typeof ctx.meta?.podDataset === 'string' && ctx.meta.podDataset.length > 0) {
          meta.dataset = ctx.meta.podDataset;
        }

        try {
          await retryWithBackoff(
            async () =>
              ctx.call(
                'ldp.resource.put',
                {
                  resourceUri: objectUri,
                  resource: nextArticle,
                  contentType: MIME_TYPES.JSON,
                  webId: 'system'
                },
                { meta }
              ),
            {
              maxRetries: 2,
              baseDelayMs: 100,
              maxDelayMs: 1000,
              retryIf: error => (error as PutError)?.code === 429 || (error as PutError)?.code >= 500
            }
          );
        } catch (error) {
          this.logger.warn('[article-share-linker] Failed to backfill article share URL', {
            objectUri,
            shareUrl,
            error: (error as PutError | undefined)?.message
          });
        }
      }
    }
  },

  methods: {
    extractArticleObject(activity: JsonRecord | null | undefined) {
      if (!activity || typeof activity !== 'object') return null;
      if (hasArticleType(activity)) return activity;

      const type = activity.type || activity['@type'];
      if (type !== 'Create' && type !== 'Update') return null;
      const object = activity.object;
      return hasArticleType(object) ? (object as JsonRecord) : null;
    },

    extractObjectUri(object: JsonRecord | null | undefined) {
      if (!object || typeof object !== 'object') return null;
      const value = typeof object.id === 'string' ? object.id : object['@id'];
      return typeof value === 'string' && value.startsWith('http') ? value : null;
    }
  }
};

// Moleculer's service loader reads the default export.
export default ArticleShareLinkerService;
