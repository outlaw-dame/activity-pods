/**
 * Hold replies between two Pods on this provider to the parent post's reply policy.
 *
 * A reply from another server reaches a Pod through activitypub.inbox.post, where
 * ReplyPoliciesMiddleware checks the parent's `canReply` policy and drops a reply it doesn't
 * allow. A reply from another Pod on this provider is delivered locally (outbox.localPost ->
 * side-effects.processInbox) and never passes there, so SemApps' ReplyService added it to the
 * parent's `replies` whatever the policy said.
 *
 * This checks the same policy, with the same action (reply-policies.precheckInboundReply), when
 * SemApps' ReplyService adds a reply written on this provider to a post's `replies`. Replies from
 * other servers are left alone: the inbox already checked them.
 *
 * Off switch: SEMAPPS_CONVERSATION_RECORD_RECEIVED=false.
 */
import { podDatasetOf } from './collection-pod-dataset.mts';
import { isLocalUri, isSafeIri } from './lazy-post-collections.mts';

const TARGET_ACTION = 'activitypub.reply.addReply';
const AS_ATTRIBUTED_TO = 'https://www.w3.org/ns/activitystreams#attributedTo';

type JsonRecord = Record<string, unknown>;
interface GateContext {
  params?: JsonRecord | null;
  meta?: JsonRecord | null;
  call: (action: string, params?: Record<string, unknown>) => Promise<unknown>;
  broker?: { logger?: { debug?: (...args: unknown[]) => void; warn?: (...args: unknown[]) => void } };
}
type ActionHandler = (ctx: GateContext) => unknown;
interface GateOptions {
  baseUrl?: string;
  enabled?: boolean;
}

/** The WebID of the Pod that holds a URI on this provider (`${base}${dataset}`), or null. */
export function podOwnerOf(uri: unknown, baseUrl: string | undefined) {
  const dataset = podDatasetOf(uri, baseUrl);
  if (!dataset || !baseUrl) return null;
  try {
    return new URL(encodeURIComponent(dataset), baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`).href;
  } catch {
    return null;
  }
}

/**
 * The reply's author: the owner of the Pod that holds it, since on this provider only a Pod's owner
 * posts into it. SemApps doesn't require `attributedTo`, so a reply without one is still the Pod
 * owner's; a stored `attributedTo` naming anyone else marks a reply we won't attribute (null).
 * Read with a dataset parameter, never ctx.meta.
 */
export async function readReplyAuthor(ctx: GateContext, replyUri: string, baseUrl: string | undefined) {
  const dataset = podDatasetOf(replyUri, baseUrl);
  const owner = podOwnerOf(replyUri, baseUrl);
  if (!dataset || !owner) return null;
  const rows = (await ctx.call('triplestore.query', {
    query: `SELECT ?author WHERE { <${replyUri}> <${AS_ATTRIBUTED_TO}> ?author . FILTER(isIRI(?author)) }`,
    accept: 'application/ld+json',
    dataset,
    webId: 'system'
  })) as { author?: { value?: unknown } }[] | null;
  const stored = (rows || []).map(row => row?.author?.value).filter(value => typeof value === 'string' && value);
  return stored.every(value => value === owner) ? owner : null;
}

/** Whether a URI is in the Pod of the actor whose WebID is given (`${webId}/...`). */
export function isInPodOf(uri: unknown, webId: unknown) {
  if (typeof uri !== 'string' || typeof webId !== 'string' || !webId) return false;
  return uri.startsWith(webId.endsWith('/') ? webId : `${webId}/`);
}

export const LocalReplyPolicyGateMiddleware = ({ baseUrl, enabled = true }: GateOptions = {}) => ({
  name: 'LocalReplyPolicyGateMiddleware',
  localAction(next: ActionHandler, action: { name: string }) {
    if (!enabled || action.name !== TARGET_ACTION) return next;
    return async (ctx: GateContext) => {
      const objectUri = ctx.params?.objectUri;
      const replyUri = ctx.params?.replyUri;
      const base = baseUrl;
      if (!isSafeIri(objectUri) || !isSafeIri(replyUri) || !isLocalUri(replyUri, base)) return next(ctx);

      let verdict: { accepted?: boolean; reason?: unknown } | null = null;
      try {
        const author = await readReplyAuthor(ctx, replyUri, base);
        if (!author) return null; // A reply naming someone else as its author doesn't go in a replies collection.
        // A post's author may always answer under their own post.
        if (isInPodOf(objectUri, author)) return next(ctx);
        verdict = (await ctx.call('reply-policies.precheckInboundReply', {
          activity: {
            type: 'Create',
            actor: author,
            object: { id: replyUri, type: 'Note', inReplyTo: objectUri, attributedTo: author }
          },
          replyActorUri: author
        })) as { accepted?: boolean; reason?: unknown } | null;
      } catch (error) {
        // No reply-policies service means no reply policies; any other failure keeps the reply out.
        if ((error as { type?: unknown } | null)?.type === 'SERVICE_NOT_FOUND') return next(ctx);
        ctx.broker?.logger?.warn?.('[local-reply-policy-gate] could not check the reply policy; reply not added', {
          objectUri,
          replyUri,
          error: (error as Error | null)?.message
        });
        return null;
      }
      if (verdict?.accepted === false) {
        ctx.broker?.logger?.debug?.("[local-reply-policy-gate] reply not allowed by the post's reply policy", {
          objectUri,
          replyUri,
          reason: verdict.reason
        });
        return null;
      }
      return next(ctx);
    };
  }
});
