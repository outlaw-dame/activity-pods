// Starter packs (Bluesky's app.bsky.graph.starterpack, Mastodon 4.6's FEP-7aa9 FeaturedCollection): what the
// curator's packs container, the members' consent containers and the dashboard API share. Pure functions only.
//
// A pack is one resource in its curator's Pod, of type FeaturedCollection. Its members are FeaturedItems (blank
// nodes of the pack) naming the account featured, with a state the curator's Pod keeps:
//
//   pending   asked, not answered (a local account that reviews features, or any account on another server)
//   accepted  featured; for a local account, a FeatureAuthorization in the member's own Pod backs it
//   rejected  the member declined
//   revoked   the member removed themselves (or blocked the curator)
//
// Rejected and revoked entries are kept so that the same account is not asked again, and are shown to no one but
// the curator. Only accepted members count as featured; pending and accepted ones count toward the cap of 150
// (Bluesky's), the curator included (added, accepted, when the pack is made, as Bluesky does).
//
// Stored shape (compacted with starterPackContext()):
//
//   { "@context": [AS, { FEP-7aa9 terms, apods terms }], "type": "FeaturedCollection", "attributedTo": <curator>,
//     "name", "summary", "icon": <avatar>, "image": <banner>, "topic", "language", "sensitive", "discoverable",
//     "feeds": [..], "published", "updated",
//     "items": [{ "type": "FeaturedItem", "featuredObject": <actor>, "featureAuthorization": <uri>,
//                 "featureState": "accepted", "addedAt": <iso> }] }
//
// A member's consent record, in the member's own Pod (anonymous read, so that other servers can check it):
//
//   { "@context": [AS, { FeatureAuthorization, gts, interactingObject, interactionTarget }],
//     "type": "FeatureAuthorization", "attributedTo": <member>, "interactingObject": <pack>,
//     "interactionTarget": <member> }

import moleculer from 'moleculer';
import { isOnActorPod, isSparqlSafeIri, parseHttpUri, sameIri } from './actor-binding.mts';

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
export const FEATURE_REQUEST_RECORD_TYPE = `${APODS}IncomingFeatureRequest`;
export const INTERACTING_OBJECT = `${GTS}interactingObject`;
export const INTERACTION_TARGET = `${GTS}interactionTarget`;

// The containers (one each per Pod) and the services that keep them.
export const PACKS_SERVICE = 'starter-packs';
export const PACKS_PATH = '/starter-packs';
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

export interface StarterPackMember {
  actorUri: string;
  state: MemberState;
  addedAt: string;
  featureAuthorization: string | null;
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

export interface StarterPack extends StarterPackMetadata {
  uri: string | null;
  curator: string;
  members: StarterPackMember[];
  createdAt: string;
  updatedAt: string;
}

type JsonObject = Record<string, unknown>;

/** The terms a pack is stored and served with, after the ActivityStreams context. */
export const STARTER_PACK_TERMS = Object.freeze({
  fep7aa9: FEP7AA9,
  gts: GTS,
  toot: TOOT,
  apods: APODS,
  dc: DC,
  FeaturedCollection: 'fep7aa9:FeaturedCollection',
  FeaturedItem: 'fep7aa9:FeaturedItem',
  FeatureAuthorization: 'fep7aa9:FeatureAuthorization',
  featuredObject: Object.freeze({ '@id': 'fep7aa9:featuredObject', '@type': '@id' }),
  featureAuthorization: Object.freeze({ '@id': 'fep7aa9:featureAuthorization', '@type': '@id' }),
  featuredCollections: Object.freeze({ '@id': 'fep7aa9:featuredCollections', '@type': '@id' }),
  topic: 'fep7aa9:topic',
  discoverable: 'toot:discoverable',
  sensitive: 'as:sensitive',
  interactingObject: Object.freeze({ '@id': 'gts:interactingObject', '@type': '@id' }),
  interactionTarget: Object.freeze({ '@id': 'gts:interactionTarget', '@type': '@id' }),
  featureState: 'apods:featureState',
  addedAt: 'apods:addedAt',
  feeds: 'apods:feeds',
  language: 'dc:language',
  IncomingFeatureRequest: 'apods:IncomingFeatureRequest'
});

/** A fresh copy of the context packs and consent records are stored and served with. */
export const starterPackContext = (): [string, JsonObject] =>
  JSON.parse(JSON.stringify([AS_CONTEXT, STARTER_PACK_TERMS]));

// ---------------------------------------------------------------------------------------------------------------
// Input normalization
// ---------------------------------------------------------------------------------------------------------------

const segmenter = new Intl.Segmenter(undefined, { granularity: 'grapheme' });

/** The number of user-perceived characters (Bluesky counts its limits in graphemes). */
export function graphemeLength(value: string): number {
  let count = 0;
  for (const _ of segmenter.segment(value)) count += 1;
  return count;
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
 * An account to feature: an http(s) actor URI, without credentials, query or fragment, that can be written in a
 * query. Plain http only on this provider's own origin (a local development setup).
 */
export function normalizeActorUri(value: unknown, localOrigin: string | null): string {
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
  | { action: 'refuse'; reason: 'declined' | 'blocked' | 'limit' | 'unknown_account' };

/**
 * What adding `actorUri` to a pack does, given what is known of the account:
 *  - the curator: accepted (but only once);
 *  - already pending or accepted: nothing;
 *  - declined or revoked: refused, until the member accepts again themselves;
 *  - blocks the curator: refused;
 *  - no room left (150 pending or accepted): refused;
 *  - on this provider: accepted at once, or a request when the member reviews features (preference manual);
 *  - elsewhere: a request (their server's FeatureRequest flow decides; nothing is fetched here).
 */
export function decideAddition({
  actorUri,
  curatorUri,
  existing,
  activeCount,
  isLocal,
  localAccountExists = true,
  blocksCurator = false,
  approval = DEFAULT_FEATURES_APPROVAL
}: {
  actorUri: string;
  curatorUri: string;
  existing: StarterPackMember | undefined;
  activeCount: number;
  isLocal: boolean;
  localAccountExists?: boolean;
  blocksCurator?: boolean;
  approval?: FeaturesApproval;
}): AdditionDecision {
  if (existing && ACTIVE_STATES.has(existing.state)) return { action: 'skip', reason: 'already_member' };
  if (existing) return { action: 'refuse', reason: 'declined' };
  if (isLocal && !localAccountExists) return { action: 'refuse', reason: 'unknown_account' };
  if (activeCount >= MEMBERS_MAX) return { action: 'refuse', reason: 'limit' };
  if (sameIri(actorUri, curatorUri)) return { action: 'accept' };
  if (blocksCurator) return { action: 'refuse', reason: 'blocked' };
  if (!isLocal) return { action: 'request' };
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

/** A pack as stored (compacted with starterPackContext()), read into its model. Tolerant of one-item lists. */
export function packFromResource(resource: unknown): StarterPack | null {
  if (!resource || typeof resource !== 'object') return null;
  const r = resource as JsonObject;
  const curator = stringOf(r.attributedTo);
  if (!curator) return null;
  const members: StarterPackMember[] = [];
  for (const item of listOf(r.items)) {
    if (!item || typeof item !== 'object') continue;
    const entry = item as JsonObject;
    const actorUri = stringOf(entry.featuredObject);
    const state = stringOf(entry.featureState);
    if (!actorUri || !isMemberState(state) || findMember(members, actorUri)) continue;
    members.push({
      actorUri,
      state,
      addedAt: stringOf(entry.addedAt) || '',
      featureAuthorization: stringOf(entry.featureAuthorization)
    });
  }
  members.sort((a, b) => a.addedAt.localeCompare(b.addedAt) || a.actorUri.localeCompare(b.actorUri));
  return {
    uri: stringOf(r.id) || stringOf(r['@id']),
    curator,
    name: stringOf(r.name) || '',
    description: stringOf(r.summary),
    avatar: stringOf(r.icon),
    banner: stringOf(r.image),
    topic: stringOf(r.topic),
    language: stringOf(r.language),
    sensitive: booleanOf(r.sensitive, false),
    discoverable: booleanOf(r.discoverable, true),
    feeds: listOf(r.feeds)
      .map(stringOf)
      .filter((feed): feed is string => Boolean(feed))
      .sort(),
    members,
    createdAt: stringOf(r.published) || '',
    updatedAt: stringOf(r.updated) || stringOf(r.published) || ''
  };
}

/** The resource a pack is stored as (its id is given by the store). */
export function packToResource(pack: StarterPack): JsonObject {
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
  if (pack.description) resource.summary = pack.description;
  if (pack.avatar) resource.icon = pack.avatar;
  if (pack.banner) resource.image = pack.banner;
  if (pack.topic) resource.topic = pack.topic;
  if (pack.language) resource.language = pack.language;
  if (pack.feeds.length > 0) resource.feeds = [...pack.feeds];
  if (pack.members.length > 0) {
    resource.items = pack.members.map(member => {
      const item: JsonObject = {
        type: 'FeaturedItem',
        featuredObject: member.actorUri,
        featureState: member.state,
        addedAt: member.addedAt
      };
      if (member.featureAuthorization) item.featureAuthorization = member.featureAuthorization;
      return item;
    });
  }
  return resource;
}

/**
 * A pack as anyone but its curator may see it: only accepted members, without their state (who declined, left or
 * has not answered is the curator's business), in the order they were added, and the count of them.
 */
export function publicPackView(resource: JsonObject): JsonObject {
  const pack = packFromResource(resource);
  const view: JsonObject = { ...resource };
  delete view.items;
  const accepted = (pack?.members || []).filter(member => member.state === 'accepted');
  view.totalItems = accepted.length;
  if (accepted.length > 0) {
    view.items = accepted.map(member => {
      const item: JsonObject = { type: 'FeaturedItem', featuredObject: member.actorUri };
      if (member.featureAuthorization) item.featureAuthorization = member.featureAuthorization;
      return item;
    });
  }
  return view;
}

/** The pack as the dashboard API answers its curator. */
export function packForOwner(pack: StarterPack): JsonObject {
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
    memberCount: pack.members.filter(member => member.state === 'accepted').length,
    pendingCount: pack.members.filter(member => member.state === 'pending').length,
    members: pack.members.map(member => ({ ...member })),
    createdAt: pack.createdAt,
    updatedAt: pack.updatedAt
  };
}

/** A pack as a member sees it in their own lists: what it is and who made it, not who else said no. */
export function packForMember(pack: StarterPack, memberUri: string, state: MemberState | null): JsonObject {
  return {
    id: pack.uri ? packIdOf(pack.uri) : null,
    uri: pack.uri,
    curator: pack.curator,
    name: pack.name,
    description: pack.description,
    avatar: pack.avatar,
    topic: pack.topic,
    discoverable: pack.discoverable,
    memberCount: pack.members.filter(member => member.state === 'accepted').length,
    state: state ?? findMember(pack.members, memberUri)?.state ?? null
  };
}

/** A member's FeatureAuthorization, as stored in their Pod (its id is given by the store). */
export function featureAuthorizationResource({
  memberUri,
  packUri
}: {
  memberUri: string;
  packUri: string;
}): JsonObject {
  return {
    '@context': starterPackContext(),
    type: 'FeatureAuthorization',
    attributedTo: memberUri,
    interactingObject: packUri,
    interactionTarget: memberUri
  };
}

/** A pending request, as kept (privately) in the member's Pod until they answer. */
export function featureRequestRecordResource({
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
    type: 'IncomingFeatureRequest',
    actor: curatorUri,
    interactingObject: packUri,
    interactionTarget: memberUri,
    published
  };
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
 * Controlled actions for the containers of packs, authorizations and requests: what the LDP API would write there
 * (POST, PUT, PATCH, DELETE by the Pod owner or an app) is refused, since it would skip the checks and the other
 * side of the consent (a deleted authorization behind an accepted member, a member marked accepted with none).
 * The starter-packs service writes them as system, through ldp.* directly.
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
