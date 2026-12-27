/**
 * The quote policy a post states (FEP-044f, GoToSocial's `interactionPolicy.canQuote`), and the default a post made
 * in a Pod gets when it states none.
 *
 * Mastodon 4.5 lets its users quote a post only when the post's policy allows it: a post with no `canQuote` is
 * one nobody there can quote. A Pod already answers QuoteRequests (services/quote-authorization.service.mts), so a
 * post that names no policy gets the one Mastodon gives its own posts:
 *
 *   public or unlisted   anyone may quote it, approved automatically
 *   any other audience   only its author (followers-only and direct posts are not quoted, as on Mastodon)
 *
 * A policy the post already states, in any spelling, is kept as it is.
 */
import { GTS, quoteJsonldTerms } from './quote-jsonld-terms.mts';

type JsonRecord = Record<string, unknown>;

export const AS_PUBLIC = 'https://www.w3.org/ns/activitystreams#Public';
const PUBLIC_ADDRESSES = new Set<unknown>([AS_PUBLIC, 'as:Public', 'Public']);
const QUOTABLE_TYPES = new Set(['Note', 'Article', 'Page', 'Question']);
const POLICY_KEYS = ['interactionPolicy', 'gts:interactionPolicy', `${GTS}interactionPolicy`];
const CAN_QUOTE_KEYS = ['canQuote', 'gts:canQuote', `${GTS}canQuote`];

const isObject = (value: unknown): value is JsonRecord =>
  Boolean(value) && typeof value === 'object' && !Array.isArray(value);
const listOf = (value: unknown): unknown[] => (Array.isArray(value) ? value : value == null ? [] : [value]);
const idOf = (value: unknown): string | null => {
  if (typeof value === 'string') return value;
  if (isObject(value)) {
    const id = value.id ?? value['@id'];
    return typeof id === 'string' ? id : null;
  }
  return null;
};

/** Off switch: POD_DEFAULT_QUOTE_POLICY=false leaves posts without a stated policy as they are. */
export const isDefaultQuotePolicyEnabled = (env: NodeJS.ProcessEnv = process.env): boolean =>
  String(env.POD_DEFAULT_QUOTE_POLICY ?? '')
    .trim()
    .toLowerCase() !== 'false';

const isQuotable = (object: unknown): object is JsonRecord =>
  isObject(object) && listOf(object.type ?? object['@type']).some(type => QUOTABLE_TYPES.has(String(type)));

const addressesPublic = (...holders: unknown[]): boolean =>
  holders.some(
    holder =>
      isObject(holder) &&
      ['to', 'cc', 'audience'].some(key => listOf(holder[key]).some(address => PUBLIC_ADDRESSES.has(idOf(address))))
  );

const firstKey = (object: JsonRecord, keys: string[]): string | null => keys.find(key => key in object) ?? null;

/** The post's own quote policy, or null when it states none. */
export function statedQuotePolicy(object: JsonRecord): unknown {
  const policyKey = firstKey(object, POLICY_KEYS);
  const policy = policyKey ? listOf(object[policyKey])[0] : null;
  if (!isObject(policy)) return null;
  const canQuoteKey = firstKey(policy, CAN_QUOTE_KEYS);
  return canQuoteKey ? policy[canQuoteKey] : null;
}

/** The default policy for a post: anyone for a public or unlisted post, otherwise its author only. */
export function defaultCanQuote(object: JsonRecord, activity: JsonRecord): JsonRecord {
  const author = idOf(object.attributedTo) ?? idOf(activity.actor);
  return { automaticApproval: addressesPublic(object, activity) ? [AS_PUBLIC] : author ? [author] : [] };
}

/**
 * The post with a quote policy added when it states none; the same object when nothing changes. `kept` is the policy
 * the stored post already had (an edit that leaves the policy out keeps it); without one, the default applies.
 */
export function withDefaultQuotePolicy(object: JsonRecord, activity: JsonRecord, kept: unknown = null): JsonRecord {
  if (statedQuotePolicy(object) !== null) return object;
  const policyKey = firstKey(object, POLICY_KEYS);
  const existing =
    policyKey && isObject(listOf(object[policyKey])[0]) ? (listOf(object[policyKey])[0] as JsonRecord) : {};
  const result: JsonRecord = { ...object };
  if (policyKey && policyKey !== 'interactionPolicy') delete result[policyKey];
  result.interactionPolicy = { ...existing, canQuote: kept ?? defaultCanQuote(object, activity) };
  return result;
}

/**
 * The post a Create or Update carries when it is a post a policy applies to, else null. A bare post sent to
 * the outbox (which the outbox wraps in a Create) is its own post: `bare` is true then.
 */
export function quotablePostOf(
  activity: unknown
): { kind: 'Create' | 'Update'; object: JsonRecord; bare?: boolean } | null {
  if (!isObject(activity)) return null;
  const types = listOf(activity.type ?? activity['@type']).map(String);
  const kind = types.includes('Create') ? 'Create' : types.includes('Update') ? 'Update' : null;
  if (!kind) return isQuotable(activity) ? { kind: 'Create', object: activity, bare: true } : null;
  if (!isQuotable(activity.object)) return null;
  return { kind, object: activity.object };
}

/** The terms the default policy uses, for a context that a client supplied itself. */
export const QUOTE_POLICY_CONTEXT = Object.freeze({
  gts: quoteJsonldTerms.gts,
  interactionPolicy: quoteJsonldTerms.interactionPolicy,
  canQuote: quoteJsonldTerms.canQuote,
  automaticApproval: quoteJsonldTerms.automaticApproval,
  manualApproval: quoteJsonldTerms.manualApproval
});

/**
 * A context that defines the policy's terms. The provider's own context (used when the activity gives
 * none) defines them already; a context the client supplied, such as the ActivityStreams one alone, may
 * not, and terms it doesn't define are dropped when the post is stored.
 */
export function withQuotePolicyContext(context: unknown): unknown {
  if (context === undefined || context === null) return context;
  const list = Array.isArray(context) ? context : [context];
  if (list.some(entry => entry === QUOTE_POLICY_CONTEXT)) return context;
  return [...list, QUOTE_POLICY_CONTEXT];
}

/** A Create or Update of a post, or a bare post, with its post's quote policy; the same activity when nothing changes. */
export function withDefaultQuotePolicyOnActivity(activity: unknown, kept: unknown = null): unknown {
  const post = quotablePostOf(activity);
  if (!post) return activity;
  const updated = withDefaultQuotePolicy(post.object, activity as JsonRecord, kept);
  if (updated === post.object) return activity;
  if (post.bare) {
    return '@context' in updated ? { ...updated, '@context': withQuotePolicyContext(updated['@context']) } : updated;
  }
  const record = activity as JsonRecord;
  const object =
    updated && typeof updated === 'object' && '@context' in (updated as JsonRecord)
      ? { ...(updated as JsonRecord), '@context': withQuotePolicyContext((updated as JsonRecord)['@context']) }
      : updated;
  return '@context' in record
    ? { ...record, '@context': withQuotePolicyContext(record['@context']), object }
    : { ...record, object };
}
