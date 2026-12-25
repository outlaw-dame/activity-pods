// Moderation lists (Bluesky's app.bsky.graph.list with purpose app.bsky.graph.defs#modlist, served over
// ActivityPub as a public Collection): an owner's named lists of accounts on either protocol, and the shapes the
// owner and app routes, the public Collection and the subscriptions share. Pure functions only.
//
// A list is not a mute or a block by itself. Whoever uses it (its owner, anyone who subscribes to it, on either
// protocol) chooses whether its members are muted or blocked, as on Bluesky, where one moderation list can be muted
// (app.bsky.graph.muteActorList) by some and blocked (an app.bsky.graph.listblock record) by others.
//
// Storage (one small resource per thing that changes on its own, as starter packs do, lib/starter-packs.mts):
//
//   <owner pod>/data/moderation-lists/<id>        the list: its name, description, dates and, once the sidecar has
//                                                 written it, the at:// URI of its Bluesky form
//   <owner pod>/data/moderation-list-items/<id>   one item per member, naming its list (apods:listedIn), the
//                                                 member (apods:listMember: an actor URI or a DID) and its protocol
//
// Adding or removing one member writes or deletes that member's item only, never the list or the other members.
// A list or an item counts only when it is a direct child of the owner's own container and has the right type
// (isDirectChild): the LDP API refuses every write to those containers, so only this provider, as system, can put
// one there.
//
// Lists are public on both protocols, as Bluesky lists are public records: anyone can read a list, and its
// ATProto form is written to the owner's own repository by the sidecar. Items are never read on their own (the
// public Collection names the members directly), so they stay private to the owner.
//
// The public ActivityPub form, built when served and never stored (listDocument):
//
//   { "@context": [AS, { apods terms }], "type": "Collection", "id", "attributedTo", "name", "summary",
//     "published", "updated", "totalItems", "items": [ <actor URI>, ... ],
//     "apods:listPurpose": "modlist", "apods:atprotoMembers": [ <DID>, ... ], "apods:atprotoList": <at:// URI> }
//
// `items` (and totalItems) are the ActivityPub members only, so that any ActivityPub reader sees a plain Collection
// of actors. The ATProto members (DIDs) are in the `apods:atprotoMembers` extension (http://activitypods.org/ns/
// core#atprotoMembers), which a reader that does not know it ignores; `apods:atprotoList`, when known, is the same
// list's at:// URI, for a Bluesky app or an ATProto-aware subscriber. parseListCollection reads both back.
//
// Subscriptions stay Settings entries ("blocks" or "mutes"), whatever the list's protocol:
//   subjectProtocol "atproto-list"      subjectCanonicalId: the list's at:// URI (or a bsky.app link, resolved)
//   subjectProtocol "activitypub-list"  subjectCanonicalId: the list's Collection URI (another Pod's list, one of the
//                                       owner's own, or any ActivityStreams Collection of actors elsewhere)

import moleculer from 'moleculer';
import { isSparqlSafeIri, parseHttpUri, sameIri, sameOrigin } from './actor-binding.mts';
import { listUriOf } from './atproto-block-enforcement.mts';
import {
  APODS,
  AS,
  AS_CONTEXT,
  graphemeLength,
  isAtprotoMember,
  isDirectChild,
  normalizeActorUri,
  packIdOf
} from './starter-packs.mts';

const { MoleculerError } = moleculer.Errors;

type JsonObject = Record<string, unknown>;

export const LISTS_SERVICE = 'moderation-lists';
export const LISTS_PATH = '/moderation-lists';
export const ITEMS_SERVICE = 'moderation-list-items';
export const ITEMS_PATH = '/moderation-list-items';

export const LIST_TYPE = `${APODS}ModerationList`;
export const ITEM_TYPE = `${APODS}ModerationListItem`;
export const LISTED_IN = `${APODS}listedIn`;
export const LIST_MEMBER = `${APODS}listMember`;
export const MEMBER_PROTOCOL = `${APODS}memberProtocol`;
export const ATPROTO_MEMBERS = `${APODS}atprotoMembers`;
export const ATPROTO_LIST = `${APODS}atprotoList`;
export const LIST_PURPOSE = `${APODS}listPurpose`;

/** The Settings subjectProtocol of a subscription to an ActivityPub list (a Collection of actors). */
export const ACTIVITYPUB_LIST_PROTOCOL = 'activitypub-list';
/** Bluesky's list purpose for lists that can be muted or blocked (the only one ours have). */
export const MODLIST_PURPOSE = 'app.bsky.graph.defs#modlist';

// Limits. Members match the sidecar's MAX_MODERATION_LIST_MEMBERS (moderationlists/ModerationListAtSync.ts), so
// that every member of a list can be in its Bluesky form.
export const NAME_MAX_GRAPHEMES = 64;
export const DESCRIPTION_MAX_GRAPHEMES = 300;
export const MEMBERS_MAX = 1000;
export const MEMBERS_PER_REQUEST_MAX = 100;
/** Members read from a list elsewhere (the sidecar's members route answers at most as many). */
export const SUBSCRIBED_MEMBERS_MAX = 20000;
/** Pages of a Collection elsewhere read for one subscription. */
export const SUBSCRIBED_PAGES_MAX = 50;
export const MAX_LIST_ADDRESS = 2048;

export type MemberProtocol = 'activitypub' | 'atproto';

export interface ModerationListMetadata {
  name: string;
  description: string | null;
}

export interface ModerationList extends ModerationListMetadata {
  uri: string | null;
  owner: string;
  /** The at:// URI of the list's Bluesky form, once the sidecar has written it. */
  atprotoUri: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ListMember {
  itemUri: string | null;
  subjectCanonicalId: string;
  subjectProtocol: MemberProtocol;
  addedAt: string;
}

/** A member as the routes answer it (and as the list-members route answers for any list). */
export interface MemberRef {
  subjectCanonicalId: string;
  subjectProtocol: MemberProtocol;
}

/** The terms a list and its items are stored and served with, after ActivityStreams. */
export const MODERATION_LIST_TERMS = Object.freeze({
  apods: APODS,
  ModerationList: 'apods:ModerationList',
  ModerationListItem: 'apods:ModerationListItem',
  listedIn: Object.freeze({ '@id': LISTED_IN, '@type': '@id' }),
  listMember: Object.freeze({ '@id': LIST_MEMBER, '@type': '@id' }),
  memberProtocol: 'apods:memberProtocol',
  // A literal: an at:// URI, kept as the sidecar answered it.
  atprotoList: 'apods:atprotoList',
  listPurpose: 'apods:listPurpose',
  atprotoMembers: Object.freeze({ '@id': ATPROTO_MEMBERS, '@type': '@id', '@container': '@set' })
});

/** A fresh copy of the context lists and items are stored and served with. */
export const moderationListContext = (): [string, JsonObject] =>
  JSON.parse(JSON.stringify([AS_CONTEXT, MODERATION_LIST_TERMS]));

// ---------------------------------------------------------------------------------------------------------------
// Input
// ---------------------------------------------------------------------------------------------------------------

// Control characters other than tab and line breaks; and bidi overrides, which can disguise a name.
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F\u202A-\u202E\u2066-\u2069]/gu;
// eslint-disable-next-line no-control-regex
const LINE_BREAKS = /[\t\n\r\u2028\u2029]+/gu;

export class ModerationListInputError extends Error {
  field: string;
  constructor(field: string, message: string) {
    super(message);
    this.field = field;
  }
}

/** The list's name: required, trimmed, on one line, 1 to 64 graphemes (Bluesky's limit for a list name). */
export function normalizeListName(value: unknown): string {
  if (typeof value !== 'string') throw new ModerationListInputError('name', 'name is required');
  const name = value.normalize('NFC').replace(CONTROL, '').replace(LINE_BREAKS, ' ').replace(/ {2,}/gu, ' ').trim();
  const length = graphemeLength(name);
  if (length === 0) throw new ModerationListInputError('name', 'name is required');
  if (length > NAME_MAX_GRAPHEMES) {
    throw new ModerationListInputError('name', `name must be at most ${NAME_MAX_GRAPHEMES} characters`);
  }
  return name;
}

/** The description: optional (null when empty), up to 300 graphemes, line breaks kept. */
export function normalizeListDescription(value: unknown): string | null {
  if (value === undefined || value === null) return null;
  if (typeof value !== 'string') throw new ModerationListInputError('description', 'description must be text');
  const description = value.normalize('NFC').replace(CONTROL, '').replace(/\r\n?/gu, '\n').trim();
  if (!description) return null;
  if (graphemeLength(description) > DESCRIPTION_MAX_GRAPHEMES) {
    throw new ModerationListInputError(
      'description',
      `description must be at most ${DESCRIPTION_MAX_GRAPHEMES} characters`
    );
  }
  return description;
}

/**
 * The metadata of a new list (both fields) or the fields a PATCH changes (only those given; null clears the
 * description). Unknown fields are refused, so a typo is not silently dropped.
 */
export function prepareListMetadata(
  input: unknown,
  { partial = false, allowedExtra = [] as readonly string[] } = {}
): Partial<ModerationListMetadata> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new ModerationListInputError('body', 'a JSON object is required');
  }
  const data = input as JsonObject;
  const unknown = Object.keys(data).filter(
    key => !['name', 'description'].includes(key) && !allowedExtra.includes(key)
  );
  if (unknown.length > 0) throw new ModerationListInputError(unknown[0]!, `unknown field: ${unknown.join(', ')}`);
  const has = (field: string) => Object.prototype.hasOwnProperty.call(data, field);
  const out: Partial<ModerationListMetadata> = {};
  if (!partial || has('name')) out.name = normalizeListName(data.name);
  if (!partial || has('description')) out.description = normalizeListDescription(data.description);
  if (partial && Object.keys(out).length === 0) throw new ModerationListInputError('body', 'nothing to change');
  return out;
}

/** The protocol a member's id names: a DID is an ATProto account, anything else an ActivityPub actor URI. */
export const protocolOfMember = (subjectCanonicalId: string): MemberProtocol =>
  isAtprotoMember(subjectCanonicalId) ? 'atproto' : 'activitypub';

const PROTOCOL_ALIASES: Readonly<Record<string, MemberProtocol>> = Object.freeze({
  activitypub: 'activitypub',
  ap: 'activitypub',
  atproto: 'atproto',
  at: 'atproto'
});

/**
 * One member as the routes take it: a DID (did:plc or did:web), an actor URI (https; http only on this
 * provider's own origin), or { subjectCanonicalId, subjectProtocol } with either. A protocol, when given, must
 * be the one the id names (a DID is never taken for an ActivityPub actor, nor a URI for an ATProto account).
 * Handles (@user@server) are resolved by the service before they get here.
 */
export function normalizeMember(value: unknown, localOrigin: string | null): MemberRef {
  let id: unknown = value;
  let protocol: unknown;
  if (value && typeof value === 'object' && !Array.isArray(value)) {
    id = (value as JsonObject).subjectCanonicalId;
    protocol = (value as JsonObject).subjectProtocol;
  }
  let subjectCanonicalId: string;
  try {
    subjectCanonicalId = normalizeActorUri(id, localOrigin);
  } catch {
    throw new ModerationListInputError(
      'members',
      'each member must be the https URI of an ActivityPub account, @user@server or an ATProto DID (did:plc or did:web)'
    );
  }
  const subjectProtocol = protocolOfMember(subjectCanonicalId);
  if (protocol !== undefined && protocol !== null && protocol !== '') {
    const alias = String(protocol).trim().toLowerCase();
    // Own keys only: a protocol named constructor or __proto__ is no alias.
    const named = Object.prototype.hasOwnProperty.call(PROTOCOL_ALIASES, alias) ? PROTOCOL_ALIASES[alias] : undefined;
    if (named !== subjectProtocol) {
      throw new ModerationListInputError('members', `${subjectCanonicalId} is not an account of ${String(protocol)}`);
    }
  }
  return { subjectCanonicalId, subjectProtocol };
}

/** The members a request names (members, or one member / subjectCanonicalId), deduplicated, up to 100. */
export function membersInput(params: JsonObject): unknown[] {
  const raw =
    params.members !== undefined
      ? params.members
      : params.member !== undefined
        ? params.member
        : params.subjectCanonicalId !== undefined
          ? { subjectCanonicalId: params.subjectCanonicalId, subjectProtocol: params.subjectProtocol }
          : undefined;
  const list = Array.isArray(raw) ? raw : raw === undefined || raw === null ? [] : [raw];
  if (list.length === 0) throw new ModerationListInputError('members', 'members is required');
  if (list.length > MEMBERS_PER_REQUEST_MAX) {
    throw new ModerationListInputError('members', `at most ${MEMBERS_PER_REQUEST_MAX} members per request`);
  }
  return list;
}

/** Deduplicate members by id (the same IRI, or the same DID). */
export function uniqueMembers<T extends MemberRef>(members: readonly T[]): T[] {
  // By the form sameMember compares, so that a list of thousands is one pass.
  const out = new Map<string, T>();
  for (const member of members) {
    const key = parseHttpUri(member.subjectCanonicalId)?.href ?? member.subjectCanonicalId;
    if (!out.has(key)) out.set(key, member);
  }
  return [...out.values()];
}

export const sameMember = (a: string, b: string): boolean => a === b || sameIri(a, b);

/** A list id as the routes take it (the last segment of its URI). */
export function isListId(value: unknown): value is string {
  return typeof value === 'string' && /^[A-Za-z0-9._~-]{1,128}$/u.test(value) && value !== '.' && value !== '..';
}

export const listIdOf = (uri: string): string => packIdOf(uri);

export { isDirectChild };

/**
 * The address of an ActivityPub list to subscribe to: an https URL (http only on this provider's own origin),
 * without credentials or fragment, that can be written in a query, up to 2048 characters. Null when it is none.
 */
export function normalizeCollectionUri(value: unknown, localOrigin: string | null): string | null {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  const url = parseHttpUri(trimmed);
  if (!url || url.hash || trimmed.length > MAX_LIST_ADDRESS || !isSparqlSafeIri(url.href)) return null;
  if (url.protocol === 'http:' && url.origin !== localOrigin) return null;
  return url.href;
}

export const isActivityPubListProtocol = (value: unknown): boolean =>
  String(value || '')
    .trim()
    .toLowerCase() === ACTIVITYPUB_LIST_PROTOCOL;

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

const typeNamesOf = (resource: JsonObject): string[] =>
  listOf(resource.type ?? resource['@type'])
    .filter((type): type is string => typeof type === 'string')
    .map(type => (type.startsWith(APODS) ? type.slice(APODS.length) : type.replace(/^apods:/u, '')));

/** Whether a stored resource has the type `name` (ModerationList, ModerationListItem). */
export const hasListType = (resource: unknown, name: string): boolean =>
  Boolean(resource && typeof resource === 'object') && typeNamesOf(resource as JsonObject).includes(name);

/** A list's resource as stored (compacted with moderationListContext()), read into its model; null if none. */
export function listFromResource(resource: unknown): ModerationList | null {
  if (!resource || typeof resource !== 'object') return null;
  const r = resource as JsonObject;
  if (!hasListType(r, 'ModerationList')) return null;
  const owner = stringOf(r.attributedTo);
  if (!owner) return null;
  return {
    uri: stringOf(r.id) || stringOf(r['@id']),
    owner,
    name: stringOf(r.name) || '',
    description: stringOf(listOf(r.summary)[0]),
    atprotoUri: listUriOf(stringOf(r.atprotoList)),
    createdAt: stringOf(r.published) || '',
    updatedAt: stringOf(r.updated) || stringOf(r.published) || ''
  };
}

/** The resource a list is stored as (its id is given when it is created). */
export function listToResource(list: ModerationList): JsonObject {
  const resource: JsonObject = {
    '@context': moderationListContext(),
    type: 'ModerationList',
    attributedTo: list.owner,
    name: list.name,
    published: list.createdAt,
    updated: list.updatedAt
  };
  if (list.uri) resource.id = list.uri;
  if (list.description) resource.summary = list.description;
  if (list.atprotoUri) resource.atprotoList = list.atprotoUri;
  return resource;
}

/** The resource one member is stored as, in the owner's items container. */
export function memberToItem(member: ListMember, { owner, listUri }: { owner: string; listUri: string }): JsonObject {
  const resource: JsonObject = {
    '@context': moderationListContext(),
    type: 'ModerationListItem',
    attributedTo: owner,
    listedIn: listUri,
    listMember: member.subjectCanonicalId,
    memberProtocol: member.subjectProtocol,
    published: member.addedAt
  };
  if (member.itemUri) resource.id = member.itemUri;
  return resource;
}

/** A stored item read into its model, or null when it is none (or names another list or owner). */
export function memberFromItem(
  resource: unknown,
  { owner, listUri }: { owner?: string; listUri?: string } = {}
): ListMember | null {
  if (!resource || typeof resource !== 'object') return null;
  const r = resource as JsonObject;
  if (!hasListType(r, 'ModerationListItem')) return null;
  const subjectCanonicalId = stringOf(r.listMember);
  if (!subjectCanonicalId) return null;
  if (owner && !sameIri(stringOf(r.attributedTo), owner)) return null;
  if (listUri && !sameIri(stringOf(r.listedIn), listUri)) return null;
  return {
    itemUri: stringOf(r.id) || stringOf(r['@id']),
    subjectCanonicalId,
    // Read from the id, never from the stored protocol alone: a DID is always an ATProto account.
    subjectProtocol: protocolOfMember(subjectCanonicalId),
    addedAt: stringOf(r.published) || ''
  };
}

/** Members in the order they were added (then by id, so that the order is stable). */
export function sortListMembers<T extends ListMember>(members: T[]): T[] {
  return members.sort(
    (a, b) => a.addedAt.localeCompare(b.addedAt) || a.subjectCanonicalId.localeCompare(b.subjectCanonicalId)
  );
}

/** The list as anyone reads it over ActivityPub: a public Collection (see the header of this file). */
export function listDocument(list: ModerationList, members: readonly ListMember[]): JsonObject {
  const activitypub = members.filter(member => member.subjectProtocol === 'activitypub');
  const atproto = members.filter(member => member.subjectProtocol === 'atproto');
  const document: JsonObject = {
    '@context': moderationListContext(),
    id: list.uri,
    type: 'Collection',
    attributedTo: list.owner,
    name: list.name,
    published: list.createdAt,
    updated: list.updatedAt,
    listPurpose: 'modlist',
    totalItems: activitypub.length,
    items: activitypub.map(member => member.subjectCanonicalId),
    atprotoMembers: atproto.map(member => member.subjectCanonicalId)
  };
  if (list.description) document.summary = list.description;
  if (list.atprotoUri) document.atprotoList = list.atprotoUri;
  return document;
}

const memberForApi = (member: ListMember): JsonObject => ({
  subjectCanonicalId: member.subjectCanonicalId,
  subjectProtocol: member.subjectProtocol,
  addedAt: member.addedAt
});

/** How many members a list has, on each protocol. */
export interface ListCounts {
  activitypub: number;
  atproto: number;
}

export const countsOf = (members: readonly MemberRef[]): ListCounts => ({
  activitypub: members.filter(member => member.subjectProtocol === 'activitypub').length,
  atproto: members.filter(member => member.subjectProtocol === 'atproto').length
});

/** The list as the owner and app routes answer it, with its members (one list). */
export function listForOwner(list: ModerationList, members: readonly ListMember[]): JsonObject {
  return { ...listSummaryForOwner(list, countsOf(members)), members: members.map(memberForApi) };
}

/** The list as the owner and app routes list it: its member counts only. */
export function listSummaryForOwner(list: ModerationList, counts: ListCounts): JsonObject {
  return {
    id: list.uri ? listIdOf(list.uri) : null,
    uri: list.uri,
    owner: list.owner,
    name: list.name,
    description: list.description,
    purpose: 'modlist',
    atprotoUri: list.atprotoUri,
    memberCount: counts.activitypub + counts.atproto,
    activitypubCount: counts.activitypub,
    atprotoCount: counts.atproto,
    createdAt: list.createdAt,
    updatedAt: list.updatedAt
  };
}

// ---------------------------------------------------------------------------------------------------------------
// Subscriptions (Settings "mutes" and "blocks" entries that name a list)
// ---------------------------------------------------------------------------------------------------------------

export type SubscriptionUse = 'mute' | 'block';
export type ListSubscriptionProtocol = 'atproto-list' | 'activitypub-list';

/** The Settings container a subscription of this use is an entry of. */
export const containerOfUse = (use: SubscriptionUse): 'mutes' | 'blocks' => (use === 'mute' ? 'mutes' : 'blocks');

/** Whether a Settings subjectProtocol is a list subscription (of either protocol). */
export const isListSubscriptionProtocol = (value: unknown): value is ListSubscriptionProtocol => {
  const protocol = String(value || '')
    .trim()
    .toLowerCase();
  return protocol === 'atproto-list' || protocol === ACTIVITYPUB_LIST_PROTOCOL;
};

// A Bluesky list as a link of bsky.app (or one of its mirrors that use the same paths).
const BSKY_LIST_LINK_RE =
  /^https:\/\/(?:www\.)?(?:bsky\.app|main\.bsky\.dev)\/profile\/[^/?#\s]{1,253}\/lists\/[^/?#\s]{1,512}\/?$/iu;

/** The protocol a list address names: an at:// list URI or a bsky.app list link is a Bluesky list. */
export function protocolOfListAddress(value: unknown): ListSubscriptionProtocol | null {
  if (typeof value !== 'string') return null;
  const address = value.trim();
  if (!address || address.length > MAX_LIST_ADDRESS) return null;
  if (/^at:\/\//iu.test(address)) return 'atproto-list';
  if (BSKY_LIST_LINK_RE.test(address)) return 'atproto-list';
  return parseHttpUri(address) ? ACTIVITYPUB_LIST_PROTOCOL : null;
}

/**
 * A subscription as the routes take it: { list, as: mute | block } (`use` and `subjectCanonicalId` are accepted
 * for `as` and `list`; `protocol` / `subjectProtocol`, when given, must be the one the address names).
 */
export function prepareSubscription(input: unknown): {
  list: string;
  protocol: ListSubscriptionProtocol;
  use: SubscriptionUse;
} {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new ModerationListInputError('body', 'a JSON object is required');
  }
  const data = input as JsonObject;
  const rawUse = String(data.as ?? data.use ?? '')
    .trim()
    .toLowerCase();
  const use: SubscriptionUse | null = rawUse === 'mute' || rawUse === 'block' ? rawUse : null;
  if (!use) throw new ModerationListInputError('as', 'as must be mute or block');
  const listValue = data.list ?? data.subjectCanonicalId;
  const list = typeof listValue === 'string' ? listValue.trim() : '';
  const protocol = protocolOfListAddress(list);
  if (!protocol) {
    throw new ModerationListInputError(
      'list',
      'list must be a Bluesky list (at:// or a bsky.app list link) or the https address of an ActivityPub list'
    );
  }
  const named = data.protocol ?? data.subjectProtocol;
  if (named !== undefined && named !== null && named !== '' && String(named).trim().toLowerCase() !== protocol) {
    throw new ModerationListInputError('protocol', `${list} is not a list of ${String(named)}`);
  }
  return { list, protocol, use };
}

/**
 * Controlled actions for the lists and items containers: what the LDP API would write there (POST, PUT, PATCH,
 * DELETE by the Pod owner or an app) is refused, since it would skip the checks, the limits and the ATProto form.
 * The moderation-lists service writes them as system, through ldp.* directly.
 */
export function refuseDirectListWrites() {
  interface ForwardContext {
    params?: { webId?: unknown };
    meta?: { webId?: unknown };
    call: (action: string, params: unknown) => unknown;
  }
  const guard = (action: string) => ({
    handler(ctx: ForwardContext) {
      const caller = ctx.params?.webId || ctx.meta?.webId;
      if (caller !== 'system') {
        throw new MoleculerError(
          'Moderation lists are changed through /api/dashboard/moderation-lists',
          403,
          'MODERATION_LIST_DIRECT_WRITE'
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
// Lists elsewhere (subscriptions)
// ---------------------------------------------------------------------------------------------------------------

const COLLECTION_TYPES = new Set(['Collection', 'OrderedCollection', 'CollectionPage', 'OrderedCollectionPage']);
const PAGE_TYPES = new Set(['CollectionPage', 'OrderedCollectionPage']);

const shortTypes = (doc: JsonObject): string[] =>
  listOf(doc.type ?? doc['@type'])
    .filter((type): type is string => typeof type === 'string')
    .map(type => type.replace(AS, '').replace(/^as:/u, ''));

/** The values of a property in its compact, prefixed or expanded form. */
const property = (doc: JsonObject, name: string, namespace: string, prefix: string): unknown[] => [
  ...listOf(doc[name]),
  ...listOf(doc[`${prefix}:${name}`]),
  ...listOf(doc[`${namespace}${name}`])
];

/** One page (or the Collection itself) of a list elsewhere, as parseListCollection reads it. */
export interface ParsedListPage {
  id: string | null;
  isCollection: boolean;
  isPage: boolean;
  name: string | null;
  /** ActivityPub members on this page (https actor URIs). */
  actors: string[];
  /** ATProto members on this page (DIDs, from the apods:atprotoMembers extension). */
  dids: string[];
  /** The page to read next: `first` of a Collection, `next` of a page (null when none or embedded). */
  next: string | null;
  totalItems: number | null;
  atprotoList: string | null;
}

/**
 * A Collection (or a page of one) read from another server. Members are the `items` / `orderedItems` that are
 * https URIs (or objects with one as id): anything else (a Note, a blank node, a non-https link) is skipped, never
 * guessed at. A `first` page that is embedded is read in place.
 */
export function parseListCollection(body: unknown): ParsedListPage {
  const doc = body && typeof body === 'object' && !Array.isArray(body) ? (body as JsonObject) : {};
  const types = shortTypes(doc);
  const isCollection = types.some(type => COLLECTION_TYPES.has(type));
  const isPage = types.some(type => PAGE_TYPES.has(type));
  const actors = new Set<string>();
  const dids = new Set<string>();
  const addItems = (from: JsonObject) => {
    for (const item of [...property(from, 'items', AS, 'as'), ...property(from, 'orderedItems', AS, 'as')]) {
      const id = stringOf(item);
      const url = id ? parseHttpUri(id) : null;
      if (url && url.protocol === 'https:' && !url.hash) actors.add(url.href);
    }
    for (const value of [
      ...listOf(from.atprotoMembers),
      ...listOf(from['apods:atprotoMembers']),
      ...listOf(from[ATPROTO_MEMBERS])
    ]) {
      const did = stringOf(value);
      if (did && isAtprotoMember(did)) dids.add(did);
    }
  };
  addItems(doc);
  let next: string | null = null;
  const first = property(doc, 'first', AS, 'as')[0];
  if (first && typeof first === 'object' && !Array.isArray(first)) {
    const page = first as JsonObject;
    const hasContents =
      property(page, 'items', AS, 'as').length > 0 ||
      property(page, 'orderedItems', AS, 'as').length > 0 ||
      property(page, 'next', AS, 'as').length > 0;
    if (hasContents || shortTypes(page).some(type => PAGE_TYPES.has(type))) {
      addItems(page);
      next = stringOf(property(page, 'next', AS, 'as')[0]);
    } else if (!isPage) {
      // A reference to the first page (a Link, or an object with only an address): that page is read next.
      next =
        stringOf(property(page, 'href', AS, 'as')[0]) ||
        stringOf(page.href) ||
        stringOf(page.id) ||
        stringOf(page['@id']);
    }
  } else if (!isPage) {
    next = stringOf(first);
  }
  if (isPage) next = stringOf(property(doc, 'next', AS, 'as')[0]);
  const totalValue = property(doc, 'totalItems', AS, 'as')[0];
  const total =
    totalValue === undefined || totalValue === null
      ? Number.NaN
      : Number(typeof totalValue === 'object' ? stringOf(totalValue) : totalValue);
  const name = stringOf(property(doc, 'name', AS, 'as')[0]);
  return {
    id: stringOf(doc.id) || stringOf(doc['@id']),
    isCollection,
    isPage,
    name: name ? name.slice(0, 200) : null,
    actors: [...actors],
    dids: [...dids],
    next,
    totalItems: Number.isFinite(total) && total >= 0 ? total : null,
    atprotoList: listUriOf(stringOf(doc.atprotoList ?? doc['apods:atprotoList'] ?? doc[ATPROTO_LIST]))
  };
}

/** A page of a list elsewhere may only come from the list's own server (never a redirect to another). */
export const isPageOf = (pageUri: string, listUri: string): boolean => sameOrigin(pageUri, listUri);

/** The answer of the list-members routes, whatever the list's protocol. */
export interface ListMembersAnswer {
  listUri: string;
  name: string | null;
  protocol: 'atproto-list' | 'activitypub-list';
  members: MemberRef[];
  complete: boolean;
}

/** Members as the list-members routes answer them: ActivityPub first, then ATProto, deduplicated, bounded. */
export function membersAnswer(
  input: Omit<ListMembersAnswer, 'members'> & { actors: readonly string[]; dids: readonly string[] }
): ListMembersAnswer {
  const members: MemberRef[] = [];
  for (const actor of input.actors) members.push({ subjectCanonicalId: actor, subjectProtocol: 'activitypub' });
  for (const did of input.dids) members.push({ subjectCanonicalId: did, subjectProtocol: 'atproto' });
  const unique = uniqueMembers(members);
  return {
    listUri: input.listUri,
    name: input.name,
    protocol: input.protocol,
    members: unique.slice(0, SUBSCRIBED_MEMBERS_MAX),
    complete: input.complete && unique.length <= SUBSCRIBED_MEMBERS_MAX
  };
}
