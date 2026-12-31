// Starter packs (Bluesky's app.bsky.graph.starterpack, Mastodon 4.6's FEP-7aa9 FeaturedCollection): what the
// curator's containers, the members' consent containers and the dashboard API share. Pure functions only.
//
// Storage (one small resource per thing that changes on its own, so that a change writes only what changed):
//
//   <curator pod>/data/starter-packs/<id>        the pack: its metadata only, of type FeaturedCollection
//   <curator pod>/data/starter-pack-items/<id>   one FeaturedItem per account featured or asked, naming its pack
//                                                (apods:featuredIn) and the state the curator's Pod keeps
//   <member pod>/data/feature-authorizations/<id> a local member's consent (FEP-7aa9 FeatureAuthorization)
//   <member pod>/data/feature-requests/<id>       a request waiting for a local member's answer (private)
//
// A member's state:
//
//   pending   asked, not answered (a local account that reviews features, or any account on another server)
//   accepted  featured; for a local account, a FeatureAuthorization in the member's own Pod backs it
//   rejected  the member declined
//   revoked   the member removed themselves (or blocked the curator, or their account was deleted)
//
// Rejected and revoked items are kept so that the same account is not asked again, and are shown to no one but
// the curator. Only accepted members count as featured; pending and accepted ones count toward the cap of 150
// (Bluesky's), the curator included (added, accepted, when the pack is made, as Bluesky does).
//
// Trust: a pack or an item counts only when its URI is a direct child of the curator's own packs or items
// container (only this provider, as system, can create one there; the LDP API refuses every write to them) and it
// has the right type. Whatever else claims to be a pack or an item (a FeaturedCollection posted elsewhere in the
// Pod, an ldp:contains added to the container by hand) is ignored. For publishing, a local member counts only when
// their FeatureAuthorization for the pack exists in their own Pod (the `verifiedMembers` action).
//
// Shapes, as Mastodon 4.6 serves them (app/serializers/activitypub/featured_collection_serializer.rb,
// featured_item_serializer.rb; terms as app/helpers/context_helper.rb defines them):
//
//   pack   { "type": "FeaturedCollection", "id", "attributedTo", "name", "summary" | "summaryMap": { <lang> },
//            "topic": { "type": "Hashtag", "name": "#tag", "href" }, "sensitive", "discoverable", "published",
//            "updated", "totalItems", "orderedItems": [ item, ... ] }   (+ icon, image, feeds, language: ours)
//   item   { "type": "FeaturedItem", "id", "featuredObject", "featureAuthorization", "published" }
//   consent { "type": "FeatureAuthorization", "id", "attributedTo": <member>, "interactingObject": <pack>,
//            "interactionTarget": <member> }
//
// orderedItems is never stored (an ordered list is an RDF list of blank nodes, rewritten whole on every change):
// it is built when a pack is served, from the accepted items, in the order they were added (published).

import moleculer from 'moleculer';
import { featuredCollectionsJsonldTerms } from '../utils/featured-collections-jsonld-terms.mts';
import { isOnActorPod, isSparqlSafeIri, parseHttpUri, sameIri, sameOrigin } from './actor-binding.mts';
import { isDid } from './atproto-block-enforcement.mts';

const { MoleculerError } = moleculer.Errors;

export const AS_CONTEXT = 'https://www.w3.org/ns/activitystreams';
export const AS = 'https://www.w3.org/ns/activitystreams#';
export const FEP7AA9 = 'https://w3id.org/fep/7aa9#';
export const GTS = 'https://gotosocial.org/ns#';
export const TOOT = 'http://joinmastodon.org/ns#';
export const APODS = 'http://activitypods.org/ns/core#';
export const DC = 'http://purl.org/dc/terms/';

export const FEATURED_COLLECTION_TYPE = `${FEP7AA9}FeaturedCollection`;
export const FEATURED_ITEM_TYPE = `${FEP7AA9}FeaturedItem`;
export const FEATURE_AUTHORIZATION_TYPE = `${FEP7AA9}FeatureAuthorization`;
export const FEATURED_COLLECTIONS_PREDICATE = `${FEP7AA9}featuredCollections`;
export const FEATURED_OBJECT = `${FEP7AA9}featuredObject`;
export const FEATURE_AUTHORIZATION_PREDICATE = `${FEP7AA9}featureAuthorization`;
export const FEATURE_REQUEST_RECORD_TYPE = `${APODS}IncomingFeatureRequest`;
/** A member's own note that they declined or left a pack elsewhere: its curator's later requests wait for them. */
export const DECLINED_FEATURE_TYPE = `${APODS}DeclinedFeature`;
export const FEATURED_IN = `${APODS}featuredIn`;
export const FEATURE_STATE = `${APODS}featureState`;
/** On a remote member's item: the id of the FeatureRequest sent to them (their Accept or Reject names it). */
export const FEATURE_REQUEST_PREDICATE = `${APODS}featureRequest`;
/** On a local member's consent for a pack elsewhere: the curator who asked (their server is told of a revocation). */
export const CURATOR_PREDICATE = `${APODS}curator`;
export const FEATURE_REQUEST_TYPE = `${FEP7AA9}FeatureRequest`;
export const AS_PUBLIC = `${AS}Public`;
export const INTERACTING_OBJECT = `${GTS}interactingObject`;
export const INTERACTION_TARGET = `${GTS}interactionTarget`;

// The containers (one each per Pod, made the first time one is needed) and the services that keep them.
export const PACKS_SERVICE = 'starter-packs';
export const PACKS_PATH = '/starter-packs';
export const ITEMS_SERVICE = 'starter-pack-items';
export const ITEMS_PATH = '/starter-pack-items';
export const AUTHORIZATIONS_SERVICE = 'starter-pack-feature-authorizations';
export const AUTHORIZATIONS_PATH = '/feature-authorizations';
export const REQUESTS_SERVICE = 'starter-pack-feature-requests';
export const REQUESTS_PATH = '/feature-requests';
export const FEATURED_COLLECTIONS_PATH = '/featured-collections';

// The moderation preference a member's consent follows (kept with the other Settings preferences).
export const FEATURES_PREFERENCE_CATEGORY = 'starter-pack-features';
export const FEATURES_APPROVAL_VALUES = Object.freeze(['automatic', 'manual'] as const);
export type FeaturesApproval = (typeof FEATURES_APPROVAL_VALUES)[number];
export const DEFAULT_FEATURES_APPROVAL: FeaturesApproval = 'automatic';
// The Settings preferences' own namespace (services/dashboard/user-settings-api.service.mts CONTEXT).
export const SETTINGS_APODS = 'https://activitypods.org/ns/core#';
export const SETTINGS_PREFERENCE_TYPE = `${SETTINGS_APODS}Preference`;

// Limits (Bluesky's for the name, description and members).
export const NAME_MAX_GRAPHEMES = 50;
export const DESCRIPTION_MAX_GRAPHEMES = 300;
export const TOPIC_MAX_LENGTH = 100;
export const LANGUAGE_MAX_LENGTH = 35;
export const FEEDS_MAX = 3;
export const MEMBERS_MAX = 150;
export const MEMBERS_PER_REQUEST_MAX = 50;
export const IMAGE_MEDIA_TYPES: ReadonlySet<string> = new Set(['image/png', 'image/jpeg', 'image/webp']);

export const MEMBER_STATES = Object.freeze(['pending', 'accepted', 'rejected', 'revoked'] as const);
export type MemberState = (typeof MEMBER_STATES)[number];
/** States that hold a place in the pack (count toward the cap). */
export const ACTIVE_STATES: ReadonlySet<MemberState> = new Set<MemberState>(['pending', 'accepted']);

/** One account in a pack: its FeaturedItem. */
export interface StarterPackMember {
  itemUri: string | null;
  actorUri: string;
  state: MemberState;
  /** When the account was added (the item's `published`; it never changes). */
  addedAt: string;
  /** When the item's state last changed. */
  updatedAt: string;
  featureAuthorization: string | null;
  /** For an account elsewhere: the id of the FeatureRequest sent to it. */
  featureRequest?: string | null;
}

export interface StarterPackMetadata {
  name: string;
  description: string | null;
  avatar: string | null;
  banner: string | null;
  topic: string | null;
  language: string | null;
  sensitive: boolean;
  discoverable: boolean;
  feeds: string[];
}

/** A pack's own resource: its metadata (members are items of their own). */
export interface StarterPack extends StarterPackMetadata {
  uri: string | null;
  curator: string;
  createdAt: string;
  updatedAt: string;
}

type JsonObject = Record<string, unknown>;

/** The terms a pack, its items and the consent records are stored and served with, after ActivityStreams. */
export const STARTER_PACK_TERMS = Object.freeze({
  gts: GTS,
  toot: TOOT,
  apods: APODS,
  dc: DC,
  ...featuredCollectionsJsonldTerms,
  Hashtag: 'as:Hashtag',
  sensitive: 'as:sensitive',
  discoverable: 'toot:discoverable',
  interactingObject: Object.freeze({ '@id': INTERACTING_OBJECT, '@type': '@id' }),
  interactionTarget: Object.freeze({ '@id': INTERACTION_TARGET, '@type': '@id' }),
  featuredIn: Object.freeze({ '@id': FEATURED_IN, '@type': '@id' }),
  featureState: FEATURE_STATE,
  featureRequest: Object.freeze({ '@id': FEATURE_REQUEST_PREDICATE, '@type': '@id' }),
  curator: Object.freeze({ '@id': CURATOR_PREDICATE, '@type': '@id' }),
  feeds: 'apods:feeds',
  language: 'dc:language',
  IncomingFeatureRequest: 'apods:IncomingFeatureRequest',
  DeclinedFeature: 'apods:DeclinedFeature'
});

/** A fresh copy of the context packs, items and consent records are stored and served with. */
export const starterPackContext = (): [string, JsonObject] =>
  JSON.parse(JSON.stringify([AS_CONTEXT, STARTER_PACK_TERMS]));

// ---------------------------------------------------------------------------------------------------------------
// Input normalization
// ---------------------------------------------------------------------------------------------------------------

const segmenter = new Intl.Segmenter(undefined, { granularity: 'grapheme' });

/** The number of user-perceived characters (Bluesky counts its limits in graphemes). */
export function graphemeLength(value: string): number {
  return Array.from(segmenter.segment(value)).length;
}

// Control characters other than tab and line breaks; and bidi overrides, which can disguise a name.
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u202A-\u202E\u2066-\u2069]/gu;
// eslint-disable-next-line no-control-regex
const LINE_BREAKS = /[\t\n\r\u2028\u2029]+/gu;

export class StarterPackInputError extends Error {
  field: string;
  constructor(field: string, message: string) {
    super(message);
    this.field = field;
  }
}

/** The pack's name: required, trimmed, on one line, 1 to 50 graphemes. */
export function normalizeName(value: unknown): string {
  if (typeof value !== 'string') throw new StarterPackInputError('name', 'name is required');
  const name = value.normalize('NFC').replace(CONTROL, '').replace(LINE_BREAKS, ' ').replace(/ {2,}/gu, ' ').trim();
  const length = graphemeLength(name);
  if (length === 0) throw new StarterPackInputError('name', 'name is required');
  if (length > NAME_MAX_GRAPHEMES) {
    throw new StarterPackInputError('name', `name must be at most ${NAME_MAX_GRAPHEMES} characters`);
  }
  return name;
}

/** The description: optional (null when empty), up to 300 graphemes, line breaks kept. */
export function normalizeDescription(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string') throw new StarterPackInputError('description', 'description must be text');
  const description = value.normalize('NFC').replace(CONTROL, '').replace(/\r\n?/gu, '\n').trim();
  if (!description) return null;
  if (graphemeLength(description) > DESCRIPTION_MAX_GRAPHEMES) {
    throw new StarterPackInputError(
      'description',
      `description must be at most ${DESCRIPTION_MAX_GRAPHEMES} characters`
    );
  }
  return description;
}

/** One hashtag, lower case, without '#': letters, digits and underscores, at least one letter, up to 100. */
export function normalizeTopic(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string') throw new StarterPackInputError('topic', 'topic must be one hashtag');
  const topic = value.normalize('NFC').trim().replace(/^#/u, '').toLowerCase();
  if (!topic) return null;
  if (!/^[\p{L}\p{M}\p{N}_]+$/u.test(topic) || !/\p{L}/u.test(topic)) {
    throw new StarterPackInputError('topic', 'topic must be one hashtag (letters, digits and _)');
  }
  if (topic.length > TOPIC_MAX_LENGTH) {
    throw new StarterPackInputError('topic', `topic must be at most ${TOPIC_MAX_LENGTH} characters`);
  }
  return topic;
}

/** A BCP 47 language tag (as far as its shape goes), up to 35 characters. */
export function normalizeLanguage(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string') throw new StarterPackInputError('language', 'language must be a language tag');
  const language = value.trim();
  if (!language) return null;
  if (language.length > LANGUAGE_MAX_LENGTH || !/^[A-Za-z]{2,8}(-[A-Za-z0-9]{1,8})*$/u.test(language)) {
    throw new StarterPackInputError('language', 'language must be a language tag such as en or pt-BR');
  }
  return language;
}

/** A boolean flag, or its default when absent. */
export function normalizeFlag(field: string, value: unknown, fallback: boolean): boolean {
  if (value === undefined || value === null) return fallback;
  if (typeof value !== 'boolean') throw new StarterPackInputError(field, `${field} must be true or false`);
  return value;
}

const AT_FEED_URI =
  /^at:\/\/(did:[a-z]+:[A-Za-z0-9._:%-]{1,2048}|[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?)+)\/app\.bsky\.feed\.generator\/[A-Za-z0-9._:~-]{1,512}$/u;

/** A feed: an ATProto feed generator (at://…/app.bsky.feed.generator/…) or an https URL. */
export function normalizeFeedUri(value: unknown): string {
  if (typeof value === 'string') {
    const feed = value.trim();
    if (AT_FEED_URI.test(feed)) return feed;
    const url = parseHttpUri(feed);
    if (url && url.protocol === 'https:' && isSparqlSafeIri(feed) && feed.length <= 2048) return url.href;
  }
  throw new StarterPackInputError('feeds', 'each feed must be an at:// feed generator URI or an https URL');
}

/** Up to 3 distinct feeds. */
export function normalizeFeeds(value: unknown): string[] {
  if (value === undefined || value === null) return [];
  if (!Array.isArray(value)) throw new StarterPackInputError('feeds', 'feeds must be a list');
  const feeds = [...new Set(value.map(normalizeFeedUri))];
  if (feeds.length > FEEDS_MAX) throw new StarterPackInputError('feeds', `a pack can list up to ${FEEDS_MAX} feeds`);
  return feeds;
}

const IMAGE_EXTENSION = /\.(png|jpe?g|webp)$/iu;

/**
 * An avatar or banner: an image stored in the curator's own Pod. The media type is checked by the service from
 * the stored file; here only where it is (the Pod's origin and path) and that it can be written in a query.
 */
export function normalizePodImage(field: string, value: unknown, curatorUri: string): string | null {
  if (value === undefined || value === null || value === '') return null;
  if (typeof value !== 'string' || !isSparqlSafeIri(value) || !isOnActorPod(value, curatorUri)) {
    throw new StarterPackInputError(field, `${field} must be an image stored in your own Pod`);
  }
  const url = parseHttpUri(value)!;
  if (url.search || url.hash || sameIri(url.href, curatorUri)) {
    throw new StarterPackInputError(field, `${field} must be an image stored in your own Pod`);
  }
  return url.href;
}

/** Whether a URL's file name says png, jpeg or webp (used when the stored file states no media type). */
export const hasImageExtension = (url: string): boolean => IMAGE_EXTENSION.test(parseHttpUri(url)?.pathname || '');

const METADATA_FIELDS = [
  'name',
  'description',
  'avatar',
  'banner',
  'topic',
  'language',
  'sensitive',
  'discoverable',
  'feeds'
] as const;
type MetadataField = (typeof METADATA_FIELDS)[number];

/**
 * The metadata of a new pack (all fields, defaults filled in) or the fields a PATCH changes (only those given; null
 * clears an optional field). Unknown fields are refused, so a typo is not silently dropped.
 */
export function prepareMetadata(
  input: unknown,
  curatorUri: string,
  { partial = false, allowedExtra = [] as readonly string[] } = {}
): Partial<StarterPackMetadata> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new StarterPackInputError('body', 'a JSON object is required');
  }
  const data = input as JsonObject;
  const unknown = Object.keys(data).filter(
    key => !(METADATA_FIELDS as readonly string[]).includes(key) && !allowedExtra.includes(key)
  );
  if (unknown.length > 0) throw new StarterPackInputError(unknown[0]!, `unknown field: ${unknown.join(', ')}`);
  const has = (field: MetadataField) => Object.prototype.hasOwnProperty.call(data, field);
  const out: Partial<StarterPackMetadata> = {};
  if (!partial || has('name')) out.name = normalizeName(data.name);
  if (!partial || has('description')) out.description = normalizeDescription(data.description);
  if (!partial || has('avatar')) out.avatar = normalizePodImage('avatar', data.avatar, curatorUri);
  if (!partial || has('banner')) out.banner = normalizePodImage('banner', data.banner, curatorUri);
  if (!partial || has('topic')) out.topic = normalizeTopic(data.topic);
  if (!partial || has('language')) out.language = normalizeLanguage(data.language);
  if (!partial || has('sensitive')) out.sensitive = normalizeFlag('sensitive', data.sensitive, false);
  if (!partial || has('discoverable')) out.discoverable = normalizeFlag('discoverable', data.discoverable, true);
  if (!partial || has('feeds')) out.feeds = normalizeFeeds(data.feeds);
  if (partial && Object.keys(out).length === 0) throw new StarterPackInputError('body', 'nothing to change');
  return out;
}

/**
 * An ATProto account as a member: its DID (did:plc or did:web, as Bluesky starter packs name them). An
 * ActivityPub account is its actor URI.
 */
export const ATPROTO_MEMBER_RE = /^did:(?:plc:[a-z2-7]{24}|web:[a-z0-9.-]{1,253}(?:%3A[0-9]{1,5})?)$/u;
export const isAtprotoMember = (value: unknown): value is string =>
  typeof value === 'string' && isDid(value) && ATPROTO_MEMBER_RE.test(value);

/** Bridgy Fed's ActivityPub address of an ATProto account: `https://bsky.brid.gy/ap/<did>`. */
const BRIDGED_ATPROTO_ACTOR = 'https://bsky.brid.gy/ap/';

/**
 * An account to feature: an http(s) actor URI, without credentials, query or fragment, that can be written in a
 * query. Plain http only on this provider's own origin (a local development setup). Bridgy Fed's address of an ATProto
 * account is that account.
 */
export function normalizeActorUri(value: unknown, localOrigin: string | null): string {
  if (typeof value === 'string' && value.trim().startsWith(BRIDGED_ATPROTO_ACTOR)) {
    return normalizeActorUri(value.trim().slice(BRIDGED_ATPROTO_ACTOR.length), localOrigin);
  }
  if (typeof value === 'string' && value.trim().startsWith('did:')) {
    const did = value.trim();
    if (!isAtprotoMember(did)) {
      throw new StarterPackInputError('actorUri', 'an ATProto account must be named by its did:plc or did:web');
    }
    return did;
  }
  const url = typeof value === 'string' ? parseHttpUri(value.trim()) : null;
  if (!url || url.search || url.hash || !isSparqlSafeIri(url.href) || url.href.length > 2048) {
    throw new StarterPackInputError('actorUri', 'actorUri must be the https URI of an account');
  }
  if (url.protocol === 'http:' && url.origin !== localOrigin) {
    throw new StarterPackInputError('actorUri', 'actorUri must be the https URI of an account');
  }
  return url.href;
}

/** A list of accounts (one actorUri or actorUris), deduplicated, at most 50 per request. */
export function normalizeActorUris(params: JsonObject, localOrigin: string | null): string[] {
  const raw = params.actorUris !== undefined ? params.actorUris : params.actorUri;
  const list = Array.isArray(raw) ? raw : raw === undefined || raw === null ? [] : [raw];
  if (list.length === 0) throw new StarterPackInputError('actorUri', 'actorUri is required');
  if (list.length > MEMBERS_PER_REQUEST_MAX) {
    throw new StarterPackInputError('actorUris', `at most ${MEMBERS_PER_REQUEST_MAX} accounts per request`);
  }
  const out: string[] = [];
  for (const item of list) {
    const uri = normalizeActorUri(item, localOrigin);
    if (!out.some(existing => sameIri(existing, uri))) out.push(uri);
  }
  return out;
}

/** The last path segment of a pack URI: its id in the dashboard routes. */
export function packIdOf(uri: string): string {
  const path = parseHttpUri(uri)?.pathname || '';
  return decodeURIComponent(path.replace(/\/+$/u, '').split('/').pop() || '');
}

/** A pack id as the routes take it. */
export function isPackId(value: unknown): value is string {
  return typeof value === 'string' && /^[A-Za-z0-9._~-]{1,128}$/u.test(value) && value !== '.' && value !== '..';
}

// ---------------------------------------------------------------------------------------------------------------
// Members and consent
// ---------------------------------------------------------------------------------------------------------------

export const isMemberState = (value: unknown): value is MemberState =>
  typeof value === 'string' && (MEMBER_STATES as readonly string[]).includes(value);

/** Members holding a place in the pack (pending or accepted), the curator included. */
export const activeMemberCount = (members: readonly StarterPackMember[]): number =>
  members.filter(member => ACTIVE_STATES.has(member.state)).length;

export const findMember = (members: readonly StarterPackMember[], actorUri: string): StarterPackMember | undefined =>
  members.find(member => sameIri(member.actorUri, actorUri));

/** The member's approval preference as stored (anything else is the default, automatic). */
export function featuresApprovalOf(value: unknown): FeaturesApproval {
  return value === 'manual' ? 'manual' : DEFAULT_FEATURES_APPROVAL;
}

export type AdditionDecision =
  | { action: 'accept' }
  | { action: 'request' }
  | { action: 'skip'; reason: 'already_member' }
  | { action: 'refuse'; reason: 'declined' | 'blocked' | 'limit' | 'unknown_account' | 'not_discoverable' };

/**
 * What adding `actorUri` to a pack does, given what is known of the account:
 *  - the curator: accepted (but only once);
 *  - already pending or accepted: nothing;
 *  - declined or revoked: refused, until the member accepts again themselves;
 *  - a block either way (on ActivityPub or ATProto, a block list the curator subscribes to, or a domain the
 *    curator blocks): refused;
 *  - no room left (150 pending or accepted): refused;
 *  - on this provider: accepted at once, or a request when the member reviews features (preference manual);
 *  - elsewhere, only when the account asked to be found (indexable on ActivityPub, not hidden from logged-out
 *    viewers on ATProto, no no-indexing tag): on ActivityPub a request (their server's FeatureRequest flow
 *    decides); on ATProto accepted, since Bluesky starter packs ask nobody and that check stands in for it.
 */
export function decideAddition({
  actorUri,
  curatorUri,
  existing,
  activeCount,
  isLocal,
  localAccountExists = true,
  blocksCurator = false,
  curatorBlocks = false,
  discoverable = false,
  approval = DEFAULT_FEATURES_APPROVAL
}: {
  actorUri: string;
  curatorUri: string;
  existing: StarterPackMember | undefined;
  activeCount: number;
  isLocal: boolean;
  localAccountExists?: boolean;
  blocksCurator?: boolean;
  curatorBlocks?: boolean;
  discoverable?: boolean;
  approval?: FeaturesApproval;
}): AdditionDecision {
  if (existing && ACTIVE_STATES.has(existing.state)) return { action: 'skip', reason: 'already_member' };
  if (existing) return { action: 'refuse', reason: 'declined' };
  if (isLocal && !localAccountExists) return { action: 'refuse', reason: 'unknown_account' };
  if (activeCount >= MEMBERS_MAX) return { action: 'refuse', reason: 'limit' };
  if (sameIri(actorUri, curatorUri)) return { action: 'accept' };
  if (blocksCurator || curatorBlocks) return { action: 'refuse', reason: 'blocked' };
  if (!isLocal) {
    if (!discoverable) return { action: 'refuse', reason: 'not_discoverable' };
    return isAtprotoMember(actorUri) ? { action: 'accept' } : { action: 'request' };
  }
  return approval === 'manual' ? { action: 'request' } : { action: 'accept' };
}

export type MemberEvent = 'accept' | 'decline' | 'revoke';

/**
 * The state a member's own answer moves their entry to, or null when it does not apply:
 *  - accept: from pending, rejected or revoked (a member may change their mind) to accepted;
 *  - decline: from pending to rejected;
 *  - revoke (remove themselves): from pending or accepted to revoked.
 */
export function nextMemberState(current: MemberState, event: MemberEvent): MemberState | null {
  if (event === 'accept') return current === 'accepted' ? null : 'accepted';
  if (event === 'decline') return current === 'pending' ? 'rejected' : null;
  if (event === 'revoke') return ACTIVE_STATES.has(current) ? 'revoked' : null;
  return null;
}

// ---------------------------------------------------------------------------------------------------------------
// Where packs and items may live
// ---------------------------------------------------------------------------------------------------------------

/**
 * Whether `uri` is a resource directly inside `containerUri` (one path segment, shaped like an id this provider
 * generates), with no query or fragment. Only such a URI can be a pack or an item: the LDP API cannot create one
 * there, and a resource elsewhere that an ldp:contains claims for the container is not one.
 */
export function isDirectChild(uri: unknown, containerUri: unknown): boolean {
  if (typeof uri !== 'string' || typeof containerUri !== 'string') return false;
  const container = containerUri.endsWith('/') ? containerUri : `${containerUri}/`;
  const url = parseHttpUri(uri);
  if (!url || url.search || url.hash || !uri.startsWith(container) || !isSparqlSafeIri(uri)) return false;
  return isPackId(uri.slice(container.length));
}

/** The Hashtag page of a topic on this provider (as utils/hashtags.mts builds them for posts). */
export function topicHref(baseUrl: string | null | undefined, topic: string): string | undefined {
  if (!baseUrl) return undefined;
  return `${baseUrl.replace(/\/$/u, '')}/tags/${encodeURIComponent(topic)}`;
}

// ---------------------------------------------------------------------------------------------------------------
// JSON-LD
// ---------------------------------------------------------------------------------------------------------------

const listOf = (value: unknown): unknown[] =>
  value === undefined || value === null ? [] : Array.isArray(value) ? value : [value];

const stringOf = (value: unknown): string | null => {
  if (typeof value === 'string') return value || null;
  if (value && typeof value === 'object') {
    const object = value as JsonObject;
    for (const key of ['@value', '@id', 'id', 'href', 'url']) {
      if (typeof object[key] === 'string') return (object[key] as string) || null;
    }
  }
  return null;
};

const booleanOf = (value: unknown, fallback: boolean): boolean => {
  const raw = value && typeof value === 'object' ? (value as JsonObject)['@value'] : value;
  if (raw === true || raw === 'true') return true;
  if (raw === false || raw === 'false') return false;
  return fallback;
};

const typeNamesOf = (resource: JsonObject): string[] =>
  listOf(resource.type ?? resource['@type'])
    .filter((type): type is string => typeof type === 'string')
    .map(type => (type.startsWith(FEP7AA9) ? type.slice(FEP7AA9.length) : type.replace(/^fep7aa9:/u, '')));

/** Whether a stored resource has the type `name` (FeaturedCollection, FeaturedItem, ...). */
export const hasType = (resource: unknown, name: string): boolean =>
  Boolean(resource && typeof resource === 'object') && typeNamesOf(resource as JsonObject).includes(name);

/** The topic's name, without '#', from the stored Hashtag (or a bare string). */
function topicOf(value: unknown): string | null {
  const first = listOf(value)[0];
  const name =
    first && typeof first === 'object'
      ? stringOf((first as JsonObject).name)
      : typeof first === 'string'
        ? first
        : null;
  return name ? name.replace(/^#/u, '') || null : null;
}

/** The description and its language, from `summary` or `summaryMap` (Mastodon sends one or the other). */
function descriptionOf(resource: JsonObject): { description: string | null; language: string | null } {
  const plain = stringOf(listOf(resource.summary)[0]);
  if (plain) return { description: plain, language: null };
  const map = resource.summaryMap;
  if (map && typeof map === 'object' && !Array.isArray(map)) {
    for (const [language, text] of Object.entries(map as JsonObject)) {
      const value = stringOf(listOf(text)[0]);
      if (value) return { description: value, language };
    }
  }
  return { description: null, language: null };
}

/** A pack's resource as stored (compacted with starterPackContext()), read into its model; null if it is none. */
export function packFromResource(resource: unknown): StarterPack | null {
  if (!resource || typeof resource !== 'object') return null;
  const r = resource as JsonObject;
  if (!hasType(r, 'FeaturedCollection')) return null;
  const curator = stringOf(r.attributedTo);
  if (!curator) return null;
  const { description, language: summaryLanguage } = descriptionOf(r);
  return {
    uri: stringOf(r.id) || stringOf(r['@id']),
    curator,
    name: stringOf(r.name) || '',
    description,
    avatar: stringOf(r.icon),
    banner: stringOf(r.image),
    topic: topicOf(r.topic),
    language: stringOf(r.language) || summaryLanguage,
    sensitive: booleanOf(r.sensitive, false),
    discoverable: booleanOf(r.discoverable, true),
    feeds: listOf(r.feeds)
      .map(stringOf)
      .filter((feed): feed is string => Boolean(feed))
      .sort(),
    createdAt: stringOf(r.published) || '',
    updatedAt: stringOf(r.updated) || stringOf(r.published) || ''
  };
}

/** The resource a pack is stored as: its metadata only (its id is given by the store when it is created). */
export function packToResource(pack: StarterPack, { baseUrl = null }: { baseUrl?: string | null } = {}): JsonObject {
  const resource: JsonObject = {
    '@context': starterPackContext(),
    type: 'FeaturedCollection',
    attributedTo: pack.curator,
    name: pack.name,
    sensitive: pack.sensitive,
    discoverable: pack.discoverable,
    published: pack.createdAt,
    updated: pack.updatedAt
  };
  if (pack.uri) resource.id = pack.uri;
  if (pack.description) {
    if (pack.language) resource.summaryMap = { [pack.language]: pack.description };
    else resource.summary = pack.description;
  }
  if (pack.avatar) resource.icon = pack.avatar;
  if (pack.banner) resource.image = pack.banner;
  if (pack.topic) {
    const topic: JsonObject = { type: 'Hashtag', name: `#${pack.topic}` };
    const href = topicHref(baseUrl, pack.topic);
    if (href) topic.href = href;
    resource.topic = topic;
  }
  if (pack.language) resource.language = pack.language;
  if (pack.feeds.length > 0) resource.feeds = [...pack.feeds];
  return resource;
}

/** The resource one member is stored as, in the curator's items container. */
export function itemToResource(
  member: StarterPackMember,
  { curator, packUri }: { curator: string; packUri: string }
): JsonObject {
  const resource: JsonObject = {
    '@context': starterPackContext(),
    type: 'FeaturedItem',
    attributedTo: curator,
    featuredIn: packUri,
    featuredObject: member.actorUri,
    featureState: member.state,
    published: member.addedAt,
    updated: member.updatedAt
  };
  if (member.itemUri) resource.id = member.itemUri;
  if (member.featureAuthorization) resource.featureAuthorization = member.featureAuthorization;
  if (member.featureRequest) resource.featureRequest = member.featureRequest;
  return resource;
}

/** A stored item read into its model, or null when it is none (or names another pack or curator). */
export function memberFromItem(
  resource: unknown,
  { curator, packUri }: { curator?: string; packUri?: string } = {}
): StarterPackMember | null {
  if (!resource || typeof resource !== 'object') return null;
  const r = resource as JsonObject;
  if (!hasType(r, 'FeaturedItem')) return null;
  const actorUri = stringOf(r.featuredObject);
  const state = stringOf(r.featureState);
  if (!actorUri || !isMemberState(state)) return null;
  if (curator && !sameIri(stringOf(r.attributedTo), curator)) return null;
  if (packUri && !sameIri(stringOf(r.featuredIn), packUri)) return null;
  const addedAt = stringOf(r.published) || '';
  const member: StarterPackMember = {
    itemUri: stringOf(r.id) || stringOf(r['@id']),
    actorUri,
    state,
    addedAt,
    updatedAt: stringOf(r.updated) || addedAt,
    featureAuthorization: stringOf(r.featureAuthorization)
  };
  const featureRequest = stringOf(r.featureRequest);
  if (featureRequest) member.featureRequest = featureRequest;
  return member;
}

/** Members in the order they were added (then by account, so that the order is stable). */
export function sortMembers(members: StarterPackMember[]): StarterPackMember[] {
  return members.sort((a, b) => a.addedAt.localeCompare(b.addedAt) || a.actorUri.localeCompare(b.actorUri));
}

/** When the pack last changed: its metadata, or any member's state. */
export function lastUpdateOf(pack: StarterPack, members: readonly StarterPackMember[]): string {
  return members.reduce((latest, member) => (member.updatedAt > latest ? member.updatedAt : latest), pack.updatedAt);
}

/** One item as Mastodon serves it (FeaturedItemSerializer). */
export function publicItem(member: StarterPackMember): JsonObject {
  const item: JsonObject = { type: 'FeaturedItem', featuredObject: member.actorUri, published: member.addedAt };
  if (member.itemUri) item.id = member.itemUri;
  if (member.featureAuthorization) item.featureAuthorization = member.featureAuthorization;
  return item;
}

/**
 * A pack as it is served: Mastodon's FeaturedCollection shape, with its accepted members only, in the order they
 * were added, without their state (who declined, left or has not answered is the curator's business). With
 * `everyone` (the curator's own read), every item is listed, with its featureState.
 */
export function packDocument(
  pack: StarterPack,
  members: readonly StarterPackMember[],
  {
    baseUrl = null,
    everyone = false,
    pageUrl = null
  }: { baseUrl?: string | null; everyone?: boolean; pageUrl?: string | null } = {}
): JsonObject {
  const document = packToResource({ ...pack, updatedAt: lastUpdateOf(pack, members) }, { baseUrl });
  // ATProto members are named by their DID, without an authorization (ATProto has none to give): another ActivityPods
  // server shows them; Mastodon, Pixelfed and Loops pass over an item without one.
  const accepted = members.filter(member => member.state === 'accepted');
  // The page people open (Mastodon links to it); its id answers JSON.
  if (pageUrl && pack.uri) document.url = `${pageUrl}?uri=${encodeURIComponent(pack.uri)}`;
  document.totalItems = accepted.length;
  const listed = everyone ? members : accepted;
  document.orderedItems = listed.map(member =>
    everyone ? { ...publicItem(member), featureState: member.state } : publicItem(member)
  );
  return document;
}

/** An item as anyone but the curator may read it on its own (only an accepted one is readable by them). */
export function publicItemDocument(member: StarterPackMember): JsonObject {
  return { '@context': starterPackContext(), ...publicItem(member) };
}

const memberForApi = (member: StarterPackMember): JsonObject => ({
  itemUri: member.itemUri,
  actorUri: member.actorUri,
  state: member.state,
  addedAt: member.addedAt,
  updatedAt: member.updatedAt,
  featureAuthorization: member.featureAuthorization
});

/** The pack as the dashboard API answers its curator. */
export function packForOwner(pack: StarterPack, members: readonly StarterPackMember[]): JsonObject {
  return {
    id: pack.uri ? packIdOf(pack.uri) : null,
    uri: pack.uri,
    curator: pack.curator,
    name: pack.name,
    description: pack.description,
    avatar: pack.avatar,
    banner: pack.banner,
    topic: pack.topic,
    language: pack.language,
    sensitive: pack.sensitive,
    discoverable: pack.discoverable,
    feeds: [...pack.feeds],
    memberCount: members.filter(member => member.state === 'accepted').length,
    pendingCount: members.filter(member => member.state === 'pending').length,
    members: members.map(memberForApi),
    createdAt: pack.createdAt,
    updatedAt: lastUpdateOf(pack, members)
  };
}

/** A pack as a member sees it in their own lists: what it is and who made it, not who else said no. */
export function packForMember(
  pack: StarterPack,
  members: readonly StarterPackMember[],
  memberUri: string,
  state: MemberState | null
): JsonObject {
  return {
    id: pack.uri ? packIdOf(pack.uri) : null,
    uri: pack.uri,
    curator: pack.curator,
    name: pack.name,
    description: pack.description,
    avatar: pack.avatar,
    topic: pack.topic,
    discoverable: pack.discoverable,
    memberCount: members.filter(member => member.state === 'accepted').length,
    state: state ?? findMember(members, memberUri)?.state ?? null
  };
}

/** A member's FeatureAuthorization, as stored in their Pod (its id is given by the store). */
export function featureAuthorizationResource({
  memberUri,
  packUri,
  curatorUri = null
}: {
  memberUri: string;
  packUri: string;
  /** For a pack elsewhere: its curator, so that their server can be told when the member leaves. */
  curatorUri?: string | null;
}): JsonObject {
  const resource: JsonObject = {
    '@context': starterPackContext(),
    type: 'FeatureAuthorization',
    attributedTo: memberUri,
    interactingObject: packUri,
    interactionTarget: memberUri
  };
  if (curatorUri) resource.curator = curatorUri;
  return resource;
}

/** A pending request, as kept (privately) in the member's Pod until they answer. */
/** The member's note that they declined or left a pack elsewhere (private, in their Pod). */
export function declinedFeatureResource({
  curatorUri,
  memberUri,
  packUri,
  published
}: {
  curatorUri: string;
  memberUri: string;
  packUri: string;
  published: string;
}): JsonObject {
  return {
    '@context': starterPackContext(),
    type: 'DeclinedFeature',
    actor: curatorUri,
    interactingObject: packUri,
    interactionTarget: memberUri,
    published
  };
}

export function featureRequestRecordResource({
  curatorUri,
  memberUri,
  packUri,
  published,
  requestId = null
}: {
  curatorUri: string;
  memberUri: string;
  packUri: string;
  published: string;
  /** For a pack elsewhere: the id of the curator's FeatureRequest, which the answer names. */
  requestId?: string | null;
}): JsonObject {
  const resource: JsonObject = {
    '@context': starterPackContext(),
    type: 'IncomingFeatureRequest',
    actor: curatorUri,
    interactingObject: packUri,
    interactionTarget: memberUri,
    published
  };
  if (requestId) resource.featureRequest = requestId;
  return resource;
}

// ---------------------------------------------------------------------------------------------------------------
// Containers
// ---------------------------------------------------------------------------------------------------------------

interface ForwardContext {
  params: Record<string, unknown>;
  meta: Record<string, unknown>;
  call: (action: string, params: Record<string, unknown>) => Promise<unknown>;
}

/**
 * Controlled actions for the containers of packs, items, authorizations and requests: what the LDP API would
 * write there (POST, PUT, PATCH, DELETE by the Pod owner or an app) is refused, since it would skip the checks and
 * the other side of the consent (a deleted authorization behind an accepted member, a member marked accepted with
 * none). The starter-packs service writes them as system, through ldp.* directly.
 */
export function refuseDirectWrites() {
  const guard = (action: string) => ({
    handler(ctx: ForwardContext) {
      const caller = ctx.params?.webId || ctx.meta?.webId;
      if (caller !== 'system') {
        throw new MoleculerError(
          'Starter packs are changed through /api/dashboard/starter-packs',
          403,
          'STARTER_PACK_DIRECT_WRITE'
        );
      }
      return ctx.call(action, ctx.params);
    }
  });
  return {
    post: guard('ldp.container.post'),
    put: guard('ldp.resource.put'),
    patch: guard('ldp.resource.patch'),
    delete: guard('ldp.resource.delete')
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Federation (FEP-7aa9, as Mastodon 4.6 and Fedify 2.4 implement it)
// ---------------------------------------------------------------------------------------------------------------
//
// The curator's server sends, from the curator's outbox:
//   Add { object: <pack>, target: <featuredCollections> }     when a pack is made public (created discoverable)
//   Update { object: <pack> }                                   when its metadata or accepted members change
//   Remove { object: <pack>, target: <featuredCollections> } and Delete { object: <pack> }
//                                                               when it is deleted or stops being discoverable
//   FeatureRequest { object: <account>, instrument: <pack>, to: <account> }   to each account elsewhere it adds
// The featured account's server answers Accept { object: <FeatureRequest id>, result: <FeatureAuthorization> } or
// Reject { object: <FeatureRequest id> }, and revokes with Delete { object: <FeatureAuthorization id> } (ID only).
// A FeatureAuthorization is { attributedTo: <account>, interactingObject: <pack>, interactionTarget: <account> },
// readable by anyone on the account's own server. Nothing read from another server is trusted on its word: the
// authorization and the pack are fetched from their own origin and checked before anything changes.

/** POD_STARTER_PACK_FEDERATION=false: nothing is sent or answered over ActivityPub (remote accounts stay pending). */
export const isFederationEnabled = (env: NodeJS.ProcessEnv = process.env): boolean =>
  env.POD_STARTER_PACK_FEDERATION !== 'false';

/** The values of one property of a document from another server, in its compact, prefixed or expanded form. */
function propertyValues(doc: unknown, keys: readonly string[]): unknown[] {
  if (!doc || typeof doc !== 'object') return [];
  return keys.flatMap(key => listOf((doc as JsonObject)[key]));
}
const ATTRIBUTED_TO_KEYS = ['attributedTo', 'as:attributedTo', `${AS}attributedTo`];
const INTERACTING_OBJECT_KEYS = ['interactingObject', 'gts:interactingObject', INTERACTING_OBJECT];
const INTERACTION_TARGET_KEYS = ['interactionTarget', 'gts:interactionTarget', INTERACTION_TARGET];
const idsIn = (doc: unknown, keys: readonly string[]): string[] =>
  propertyValues(doc, keys)
    .map(stringOf)
    .filter((id): id is string => Boolean(id));
const docIdOf = (doc: unknown): string | null =>
  doc && typeof doc === 'object' ? stringOf((doc as JsonObject).id) || stringOf((doc as JsonObject)['@id']) : null;

/** Whether an activity is a FEP-7aa9 FeatureRequest (compact, prefixed or expanded type). */
export const isFeatureRequest = (activity: unknown): boolean =>
  Boolean(activity && typeof activity === 'object') &&
  listOf((activity as JsonObject).type ?? (activity as JsonObject)['@type']).some(
    type => type === 'FeatureRequest' || type === FEATURE_REQUEST_TYPE || type === 'fep7aa9:FeatureRequest'
  );

/** The id of a FeatureRequest sent by `curatorUri` (a fragment of the curator's actor: never stored on its own). */
export const featureRequestIdFor = (curatorUri: string, nonce: string): string =>
  `${curatorUri}#feature-request-${nonce}`;

/** Whether `id` names a FeatureRequest this provider sent for `curatorUri` (so an answer may be about it). */
export const isFeatureRequestIdOf = (id: unknown, curatorUri: string): id is string =>
  typeof id === 'string' && id.startsWith(`${curatorUri}#feature-request-`) && isSparqlSafeIri(id);

/**
 * Why a FeatureAuthorization fetched from another server does not back `memberUri`'s place in `packUri`, or null
 * when it does: it must be served under its own id, on the member's own server, be a FeatureAuthorization that
 * names this pack (interactingObject) and the member (interactionTarget), and be attributed to nobody else.
 * Mastodon, Pixelfed and Loops leave attributedTo out. The caller checks it only for an Accept from the member.
 */
export function authorizationRefusal(
  doc: unknown,
  { authorizationUri, memberUri, packUri }: { authorizationUri: string; memberUri: string; packUri: string }
): string | null {
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return 'the authorization could not be read';
  if (!sameIri(docIdOf(doc), authorizationUri)) return 'the authorization is not served under its id';
  if (!sameOrigin(authorizationUri, memberUri)) return "the authorization is not on the member's server";
  if (!hasType(doc, 'FeatureAuthorization')) return 'not a FeatureAuthorization';
  const authors = idsIn(doc, ATTRIBUTED_TO_KEYS);
  if (!authors.every(author => sameIri(author, memberUri))) {
    return 'the authorization is attributed to someone else';
  }
  const objects = idsIn(doc, INTERACTING_OBJECT_KEYS);
  if (objects.length !== 1 || !sameIri(objects[0], packUri)) return 'the authorization is for another collection';
  const targets = idsIn(doc, INTERACTION_TARGET_KEYS);
  if (targets.length !== 1 || !sameIri(targets[0], memberUri)) return 'the authorization is for another account';
  return null;
}

/**
 * The curator of a FeaturedCollection fetched from its own server, or why it is not one: served under its id, of
 * type FeaturedCollection, attributed to one account on the collection's own server and, when the request names
 * an actor (Mastodon may leave it out), to that actor.
 */
export function remoteCollectionCurator(
  doc: unknown,
  { collectionUri, actorUri }: { collectionUri: string; actorUri: string | null }
): { curator: string } | { refusal: string } {
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return { refusal: 'the collection could not be read' };
  if (!sameIri(docIdOf(doc), collectionUri)) return { refusal: 'the collection is not served under its id' };
  if (!hasType(doc, 'FeaturedCollection')) return { refusal: 'not a FeaturedCollection' };
  const curators = idsIn(doc, ATTRIBUTED_TO_KEYS);
  if (curators.length !== 1) return { refusal: 'the collection names no single curator' };
  const curator = curators[0]!;
  if (!sameOrigin(curator, collectionUri) || !isSparqlSafeIri(curator)) {
    return { refusal: "the collection is not on its curator's server" };
  }
  if (actorUri && !sameIri(actorUri, curator)) return { refusal: 'the request is not from the curator' };
  return { curator };
}

type PackActivityType = 'Add' | 'Update' | 'Remove' | 'Delete';

/**
 * An announcement of a pack to the curator's followers (and the public, unlisted: as pins are sent). Add and Update
 * carry the pack as anyone may read it (receivers fetch it again from its id); Remove and Delete name it only.
 */
export function packActivity({
  type,
  id,
  curatorUri,
  packUri,
  document = null,
  featuredCollectionsUri,
  followersUri,
  alsoTo = []
}: {
  type: PackActivityType;
  id: string;
  curatorUri: string;
  packUri: string;
  document?: JsonObject | null;
  featuredCollectionsUri: string;
  followersUri: string | null;
  alsoTo?: string[];
}): JsonObject {
  const to = [...(followersUri ? [followersUri] : []), ...alsoTo];
  const activity: JsonObject = {
    '@context': starterPackContext(),
    id,
    type,
    actor: curatorUri,
    object: packUri,
    ...(to.length > 0 ? { to: to.length === 1 ? to[0] : to } : {}),
    cc: AS_PUBLIC
  };
  if ((type === 'Add' || type === 'Update') && document) {
    // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the activity carries the context
    const { '@context': _context, ...object } = document;
    activity.object = object;
  }
  if (type === 'Add' || type === 'Remove') activity.target = featuredCollectionsUri;
  return activity;
}

/** The FeatureRequest sent to an account elsewhere that a curator here adds to a pack. */
export function featureRequestActivity({
  id,
  curatorUri,
  memberUri,
  packUri
}: {
  id: string;
  curatorUri: string;
  memberUri: string;
  packUri: string;
}): JsonObject {
  return {
    '@context': starterPackContext(),
    id,
    type: 'FeatureRequest',
    actor: curatorUri,
    object: memberUri,
    instrument: packUri,
    to: memberUri
  };
}

/** A member's answer to a curator elsewhere: Accept (with their FeatureAuthorization) or Reject. */
export function featureAnswerActivity({
  type,
  id,
  memberUri,
  curatorUri,
  requestId,
  authorizationUri = null
}: {
  type: 'Accept' | 'Reject';
  /** Its own id, on the member's server (an answer is not stored on its own). */
  id: string;
  memberUri: string;
  curatorUri: string;
  requestId: string;
  authorizationUri?: string | null;
}): JsonObject {
  return {
    '@context': starterPackContext(),
    id,
    type,
    actor: memberUri,
    object: requestId,
    ...(type === 'Accept' && authorizationUri ? { result: authorizationUri } : {}),
    to: curatorUri
  };
}

/** A member's revocation, sent to the curator elsewhere: Delete of their FeatureAuthorization, by its id only. */
export function authorizationDeleteActivity({
  memberUri,
  curatorUri,
  authorizationUri
}: {
  memberUri: string;
  curatorUri: string;
  authorizationUri: string;
}): JsonObject {
  return {
    '@context': AS_CONTEXT,
    id: `${authorizationUri}#delete`,
    type: 'Delete',
    actor: memberUri,
    object: authorizationUri,
    to: curatorUri
  };
}

/** The terms an actor's canFeature policy is presented with (as Mastodon and GoToSocial name them). */
export const FEATURE_POLICY_CONTEXT = Object.freeze({
  gts: GTS,
  interactionPolicy: Object.freeze({ '@id': `${GTS}interactionPolicy`, '@type': '@id' }),
  canFeature: Object.freeze({ '@id': `${FEP7AA9}canFeature`, '@type': '@id' }),
  automaticApproval: Object.freeze({ '@id': `${GTS}automaticApproval`, '@type': '@id' }),
  manualApproval: Object.freeze({ '@id': `${GTS}manualApproval`, '@type': '@id' })
});

/**
 * An actor document with its canFeature policy: anyone may ask to feature the account, and the answer is automatic
 * or the member's own (manual), as their starter-pack-features preference says. Mastodon reads a missing canFeature
 * as "no one may": every account here can be asked, as it can on this provider. Other policies are kept.
 */
export function withFeaturePolicy(actor: JsonObject, approval: FeaturesApproval): JsonObject {
  const key = approval === 'manual' ? 'manualApproval' : 'automaticApproval';
  const existing =
    actor.interactionPolicy && typeof actor.interactionPolicy === 'object' && !Array.isArray(actor.interactionPolicy)
      ? (actor.interactionPolicy as JsonObject)
      : {};
  const contexts = listOf(actor['@context']);
  return {
    ...actor,
    // A document with no context (expanded, or framed elsewhere) is left as it is but for the policy.
    ...(contexts.length > 0 ? { '@context': [...contexts, { ...FEATURE_POLICY_CONTEXT }] } : {}),
    interactionPolicy: { ...existing, canFeature: { [key]: [AS_PUBLIC] } }
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Viewing any pack (one here, or one read from its origin through the sidecar)

/** A pack as anyone signed in here may view it: what Paper shows, from a pack here or one read from its origin. */
export interface StarterPackView {
  source: 'local' | 'activitypub' | 'atproto';
  uri: string;
  curator: string;
  name: string;
  description: string | null;
  topic: string | null;
  language: string | null;
  sensitive: boolean;
  avatar: string | null;
  banner: string | null;
  createdAt: string | null;
  updatedAt: string | null;
  /** What the pack says it holds (it may say more than could be checked, or than the viewer is shown). */
  memberCount: number;
  /** Members in the pack's order: an ActivityPub actor URI or a DID each. */
  members: { id: string; featuredAt: string | null }[];
  feeds: string[];
  /** False when the origin could not check every member just now. */
  complete: boolean;
}

/** The longest pack address taken: the sidecar takes no more either. */
export const MAX_PACK_ADDRESS = 2048;
const VIEW_MAX_MEMBERS = 150;
const VIEW_MAX_FEEDS = 3;
const VIEW_MAX_TEXT = 3000;
const AT_STARTER_PACK_URI =
  /^at:\/\/did:(?:plc:[a-z2-7]{24}|web:[a-z0-9.-]{1,253})\/app\.bsky\.graph\.starterpack\/[A-Za-z0-9._:~-]{1,512}$/u;

/** The address of a pack to view: an at:// starter pack URI or an https (or local http) URI, else null. */
export function normalizePackAddress(value: unknown, localOrigin: string | null): string | null {
  if (typeof value !== 'string') return null;
  const uri = value.trim();
  if (uri.length === 0 || uri.length > MAX_PACK_ADDRESS) return null;
  if (uri.startsWith('at://')) return AT_STARTER_PACK_URI.test(uri) ? uri : null;
  const url = parseHttpUri(uri);
  if (!url || url.hash || !isSparqlSafeIri(uri)) return null;
  if (url.protocol === 'http:' && url.origin !== localOrigin) return null;
  return uri;
}

const text = (value: unknown, max = VIEW_MAX_TEXT): string | null =>
  typeof value === 'string' && value.trim().length > 0 ? value.slice(0, max) : null;

const httpsUrl = (value: unknown): string | null => {
  if (typeof value !== 'string' || value.length > MAX_PACK_ADDRESS) return null;
  return parseHttpUri(value)?.protocol === 'https:' ? value : null;
};

const timestamp = (value: unknown): string | null =>
  typeof value === 'string' && value.length <= 64 && !Number.isNaN(Date.parse(value)) ? value : null;

const memberId = (value: unknown): string | null => {
  if (isAtprotoMember(value)) return value;
  const url = typeof value === 'string' ? parseHttpUri(value) : null;
  return url && url.protocol === 'https:' && isSparqlSafeIri(value as string) && (value as string).length <= 2048
    ? (value as string)
    : null;
};

export class StarterPackViewError extends Error {
  readonly state: 'absent' | 'refused' | 'unavailable';
  constructor(state: 'absent' | 'refused' | 'unavailable') {
    super(`starter pack ${state}`);
    this.name = 'StarterPackViewError';
    this.state = state;
  }
}

/**
 * The sidecar's answer for a pack elsewhere, checked again here (it is another service's output): a found pack
 * becomes a view, anything else a StarterPackViewError. A pack asked for by its page (https) comes back under its
 * own address, which the sidecar read it from; one asked for by an at:// address must have that address.
 */
export function viewFromRemoteResult(body: unknown, requested: string): StarterPackView {
  const result = (body && typeof body === 'object' ? body : {}) as JsonObject;
  if (result.state === 'absent') throw new StarterPackViewError('absent');
  if (result.state === 'refused') throw new StarterPackViewError('refused');
  const pack = (
    result.state === 'found' && result.pack && typeof result.pack === 'object' ? result.pack : null
  ) as JsonObject | null;
  if (!pack) throw new StarterPackViewError('unavailable');
  const source = pack.source === 'activitypub' || pack.source === 'atproto' ? pack.source : null;
  const curator = memberId(pack.curator);
  const name = text(pack.name, 300);
  const uri = pack.uri === requested ? requested : normalizePackAddress(pack.uri, null);
  // Only bsky.app has pages for Bluesky packs, with short links at go.bsky.app.
  const byPage =
    source === 'atproto'
      ? /^https:\/\/(?:go\.)?bsky\.app\//u.test(requested)
      : requested.startsWith('https://') && uri?.startsWith('https://') === true;
  if (!source || !uri || (uri !== requested && !byPage) || !curator || !name) {
    throw new StarterPackViewError('unavailable');
  }
  const members: StarterPackView['members'] = [];
  const seen = new Set<string>();
  for (const entry of Array.isArray(pack.members) ? pack.members : []) {
    const id = memberId((entry as JsonObject | null)?.id);
    if (!id || seen.has(id)) continue;
    seen.add(id);
    members.push({ id, featuredAt: timestamp((entry as JsonObject).featuredAt) });
    if (members.length >= VIEW_MAX_MEMBERS) break;
  }
  const feeds = (Array.isArray(pack.feeds) ? pack.feeds : [])
    .filter((feed): feed is string => typeof feed === 'string' && AT_FEED_URI.test(feed))
    .slice(0, VIEW_MAX_FEEDS);
  const count = typeof pack.memberCount === 'number' && Number.isFinite(pack.memberCount) ? pack.memberCount : 0;
  return {
    source,
    uri,
    curator,
    name,
    description: text(pack.description),
    topic: text(pack.topic, 100),
    language: text(pack.language, 35),
    sensitive: pack.sensitive === true,
    avatar: httpsUrl(pack.avatar),
    banner: httpsUrl(pack.banner),
    createdAt: timestamp(pack.createdAt),
    updatedAt: timestamp(pack.updatedAt),
    memberCount: Math.max(members.length, Math.min(Math.floor(count), 100_000)),
    members,
    feeds,
    complete: pack.complete === true
  };
}

/** A pack here as a viewer sees it: its accepted members, ATProto accounts included. */
export function viewFromLocalPack(pack: StarterPack, members: readonly StarterPackMember[]): StarterPackView {
  const accepted = members.filter(member => member.state === 'accepted');
  return {
    source: 'local',
    uri: pack.uri || '',
    curator: pack.curator,
    name: pack.name,
    description: pack.description,
    topic: pack.topic,
    language: pack.language,
    sensitive: pack.sensitive,
    avatar: pack.avatar,
    banner: pack.banner,
    createdAt: pack.createdAt,
    updatedAt: lastUpdateOf(pack, members),
    memberCount: accepted.length,
    members: accepted.map(member => ({ id: member.actorUri, featuredAt: member.addedAt || null })),
    feeds: [...pack.feeds],
    complete: true
  };
}
