/**
 * MediaAttachmentsMiddleware
 *
 * Normalizes media attachment objects on ActivityPub Notes and Articles to
 * comply with FEP-1311: Media Attachments.
 *
 * Key normalisations applied:
 *   - `Document` or `Link` objects whose MIME type indicates audio/image/video
 *     are re-typed to `Audio`, `Image`, or `Video` respectively.
 *   - Old-style objects using `href` instead of `url` have the field migrated.
 *   - Bare string URLs with a recognisable media extension are promoted to
 *     typed objects.
 *   - Optional FEP-1311 fields (width, height, duration, size, digestMultibase,
 *     focalPoint, blurhash) are preserved when present.
 *   - Non-media attachments (e.g. OG-preview `Link`s added by
 *     LinkPreviewMiddleware, FEP-0ea0 payment links) are passed through
 *     unchanged.
 *   - Multi-version url arrays (FEP-1311 §Multiple Media Versions) are left
 *     intact.
 *
 * Runs on both activitypub.outbox.post and activitypub.inbox.post so that
 * both outgoing and incoming objects are normalised consistently.
 */

import { hasType } from '@semapps/ldp';
import { normalizeObjectMediaAttachments } from '../utils/media-attachments.mts';

type JsonRecord = Record<string, unknown>;

/** The parts of a Moleculer Context the middleware reads. */
interface MediaAttachmentsContext {
  params: unknown;
}
type ActionHandler = (ctx: MediaAttachmentsContext) => unknown;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

const OBJECT_BEARING_TYPES = new Set<unknown>(['Create', 'Update']);

/**
 * Return true when the activity carries a Note or Article object whose
 * attachments we should normalise.
 *
 * @param {object} activity
 * @returns {boolean}
 */
const shouldNormalize = (activity: JsonRecord): boolean => {
  if (!activity || typeof activity !== 'object') return false;

  if (OBJECT_BEARING_TYPES.has(activity.type) || OBJECT_BEARING_TYPES.has(activity['@type'])) {
    return !!(activity.object && typeof activity.object === 'object');
  }

  // Bare object (Article / Note) passed directly — also normalize
  return !!((hasType(activity, 'Note') || hasType(activity, 'Article')) && activity.attachment != null);
};

/**
 * Normalise the embedded object (or bare object) inside an activity.
 *
 * @param {object} activity
 * @returns {object}
 */
const normalizeActivityAttachments = (activity: JsonRecord) => {
  if (!shouldNormalize(activity)) return activity;

  const isWrapped = OBJECT_BEARING_TYPES.has(activity.type) || OBJECT_BEARING_TYPES.has(activity['@type']);

  if (isWrapped) {
    const normalizedObject = normalizeObjectMediaAttachments(activity.object);
    if (normalizedObject === activity.object) return activity; // nothing changed
    return { ...activity, object: normalizedObject };
  }

  return normalizeObjectMediaAttachments(activity);
};

// ---------------------------------------------------------------------------
// Moleculer middleware
// ---------------------------------------------------------------------------

export const MediaAttachmentsMiddleware = () => ({
  name: 'MediaAttachmentsMiddleware',
  localAction: (next: ActionHandler, action: { name: string }) => {
    if (action.name !== 'activitypub.outbox.post' && action.name !== 'activitypub.inbox.post') {
      return next;
    }

    return async (ctx: MediaAttachmentsContext) => {
      if (!ctx.params || typeof ctx.params !== 'object') {
        return next(ctx);
      }

      const { collectionUri, ...activity } = ctx.params as JsonRecord;
      const normalized = normalizeActivityAttachments(activity);

      if (normalized !== activity) {
        ctx.params = collectionUri ? { collectionUri, ...normalized } : normalized;
      }

      return next(ctx);
    };
  }
});
