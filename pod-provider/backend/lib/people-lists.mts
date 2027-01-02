/**
 * The lists of people a person makes, to read what those people post (on their own, or in a feed). Not moderation
 * lists (lib/moderation-lists.mts), which are for muting and blocking. Pure functions only; the service is
 * services/people-lists.service.mts.
 *
 * A list is one resource of type apods:PeopleList in <pod>/data/people-lists/: its name, description, whether everyone
 * may see it (apods:listPublic), its dates, and who is on it as one JSON text (apods:listMembers): [{ "value": <actor
 * URI or DID>, "handle"? }], in the order they were added. It is read and changed as a whole, so it is one resource.
 *
 * The stored resource is always private. A public list is served to anyone as a Collection (peopleListDocument) at its
 * own address, and written by the sidecar to its owner's ATProto repo as an app.bsky.graph.list to read (curatelist);
 * apods:atprotoList is its address there, and apods:atprotoSynced the change (`updated`) that was last passed on.
 */
import {
  ModerationListInputError,
  isListId,
  normalizeListDescription,
  normalizeListName,
  normalizeMember,
  protocolOfMember,
  sameMember
} from './moderation-lists.mts';
import { parseHttpUri } from './actor-binding.mts';
import { APODS, AS_CONTEXT, isDirectChild } from './starter-packs.mts';

export { isDirectChild, isListId, ModerationListInputError as ListInputError };

export const PEOPLE_LISTS_SERVICE = 'people-lists';
export const PEOPLE_LISTS_PATH = '/people-lists';
export const PEOPLE_LIST_TYPE = `${APODS}PeopleList`;
export const LIST_MEMBERS = `${APODS}listMembers`;
export const LIST_PUBLIC = `${APODS}listPublic`;
export const LIST_ATPROTO = `${APODS}atprotoList`;
export const LIST_SYNCED = `${APODS}atprotoSynced`;

export const LISTS_MAX = 100;
/** As many as the sidecar writes to ATProto. */
export const MEMBERS_MAX = 1000;
/** Members named with a list where only a few are shown. */
export const PREVIEW_MEMBERS = 6;
const HANDLE_MAX_LENGTH = 320;

type JsonObject = Record<string, unknown>;

export interface PersonOnList {
  /** An actor URI or a DID. */
  value: string;
  /** How the account was called when it was added, for when its profile can't be read. */
  handle?: string;
}

export interface PeopleListFields {
  name: string;
  description: string | null;
  isPublic: boolean;
  members: PersonOnList[];
}

export interface PeopleList extends PeopleListFields {
  uri: string;
  owner: string;
  atprotoUri: string | null;
  /** The `updatedAt` of the last change that was passed on to ATProto. */
  synced: string | null;
  createdAt: string;
  updatedAt: string;
}

export const peopleListContext = (): [string, JsonObject] => [
  AS_CONTEXT,
  {
    apods: APODS,
    PeopleList: 'apods:PeopleList',
    listMembers: 'apods:listMembers',
    listPublic: 'apods:listPublic',
    listPurpose: 'apods:listPurpose',
    atprotoList: 'apods:atprotoList',
    atprotoSynced: 'apods:atprotoSynced',
    atprotoMembers: { '@id': `${APODS}atprotoMembers`, '@type': '@id', '@container': '@set' }
  }
];

const keyOf = (value: string) => parseHttpUri(value)?.href ?? value;

/** The people a request names, each once. */
export function normalizePeople(raw: unknown, field: string, localOrigin: string | null): PersonOnList[] {
  if (!Array.isArray(raw)) throw new ModerationListInputError(field, `${field} must be a list`);
  if (raw.length > MEMBERS_MAX) {
    throw new ModerationListInputError(field, `a list can have at most ${MEMBERS_MAX} people`);
  }
  const people = new Map<string, PersonOnList>();
  for (const item of raw) {
    const given = (item && typeof item === 'object' && !Array.isArray(item) ? item : { value: item }) as JsonObject;
    let value: string;
    try {
      value = normalizeMember(given.value, localOrigin).subjectCanonicalId;
    } catch {
      throw new ModerationListInputError(
        field,
        'each person must be the https URI of an ActivityPub account or an ATProto DID'
      );
    }
    const handle =
      typeof given.handle === 'string'
        ? // eslint-disable-next-line no-control-regex
          given.handle.replace(/[\u0000-\u001F\u007F\u2028-\u202E\u2066-\u2069\s]+/gu, '').slice(0, HANDLE_MAX_LENGTH)
        : '';
    if (!people.has(keyOf(value))) people.set(keyOf(value), { value, ...(handle ? { handle } : {}) });
  }
  return [...people.values()];
}

const FIELDS = ['name', 'description', 'isPublic', 'members'] as const;

/** The fields of a new list (a name is required), or with `partial` the ones a change gives. Unknown ones are refused. */
export function preparePeopleList(
  input: unknown,
  { partial = false, localOrigin = null }: { partial?: boolean; localOrigin?: string | null } = {}
): Partial<PeopleListFields> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    throw new ModerationListInputError('body', 'a JSON object is required');
  }
  const data = input as JsonObject;
  const unknown = Object.keys(data).find(key => !(FIELDS as readonly string[]).includes(key));
  if (unknown) throw new ModerationListInputError(unknown, `unknown field: ${unknown}`);
  const wanted = (field: (typeof FIELDS)[number]) => !partial || data[field] !== undefined;
  const list: Partial<PeopleListFields> = {};
  if (wanted('name')) list.name = normalizeListName(data.name);
  if (wanted('description')) list.description = normalizeListDescription(data.description);
  if (wanted('isPublic')) {
    if (data.isPublic !== undefined && typeof data.isPublic !== 'boolean') {
      throw new ModerationListInputError('isPublic', 'isPublic must be true or false');
    }
    list.isPublic = data.isPublic === true;
  }
  if (wanted('members')) list.members = normalizePeople(data.members ?? [], 'members', localOrigin);
  if (Object.keys(list).length === 0) throw new ModerationListInputError('body', 'nothing to change');
  return list;
}

/** Who is on the list after a change. */
export function changePeople(
  members: readonly PersonOnList[],
  { add, remove }: { add: readonly PersonOnList[]; remove: readonly PersonOnList[] }
): PersonOnList[] {
  const gone = new Set(remove.map(({ value }) => keyOf(value)));
  const kept = members.filter(({ value }) => !gone.has(keyOf(value)));
  const known = new Set(kept.map(({ value }) => keyOf(value)));
  const next = [...kept, ...add.filter(({ value }) => !known.has(keyOf(value)))];
  if (next.length > MEMBERS_MAX && next.length > members.length) {
    throw new ModerationListInputError('add', `a list can have at most ${MEMBERS_MAX} people`);
  }
  return next;
}

export const isOnList = (list: Pick<PeopleList, 'members'>, account: string): boolean =>
  list.members.some(({ value }) => sameMember(value, account));

/** Members as they are stored, or null when the text can't be read. */
export function membersFromText(text: string): PersonOnList[] | null {
  try {
    const raw: unknown = JSON.parse(text);
    if (!Array.isArray(raw)) return null;
    return raw.flatMap((item: JsonObject | null) =>
      typeof item?.value === 'string'
        ? [{ value: item.value, ...(typeof item.handle === 'string' ? { handle: item.handle } : {}) }]
        : []
    );
  } catch {
    return null;
  }
}

export function peopleListToResource(list: PeopleList): JsonObject {
  return {
    '@context': peopleListContext(),
    id: list.uri,
    type: 'PeopleList',
    attributedTo: list.owner,
    name: list.name,
    ...(list.description ? { summary: list.description } : {}),
    listPublic: list.isPublic,
    listMembers: JSON.stringify(list.members),
    ...(list.atprotoUri ? { atprotoList: list.atprotoUri } : {}),
    ...(list.synced ? { atprotoSynced: list.synced } : {}),
    published: list.createdAt,
    updated: list.updatedAt
  };
}

/** A public list as anyone reads it: a Collection of actors, with the ATProto accounts beside them. */
export function peopleListDocument(list: PeopleList): JsonObject {
  const on = (protocol: 'activitypub' | 'atproto') =>
    list.members.map(({ value }) => value).filter(value => protocolOfMember(value) === protocol);
  const items = on('activitypub');
  return {
    '@context': peopleListContext(),
    id: list.uri,
    type: 'Collection',
    attributedTo: list.owner,
    name: list.name,
    ...(list.description ? { summary: list.description } : {}),
    listPurpose: 'curatelist',
    published: list.createdAt,
    updated: list.updatedAt,
    totalItems: items.length,
    items,
    atprotoMembers: on('atproto'),
    ...(list.atprotoUri ? { atprotoList: list.atprotoUri } : {})
  };
}

/** A list as the routes answer it among others. */
export function peopleListSummary(list: PeopleList): JsonObject {
  return {
    id: list.uri.slice(list.uri.lastIndexOf('/') + 1),
    uri: list.uri,
    owner: list.owner,
    name: list.name,
    description: list.description,
    isPublic: list.isPublic,
    atprotoUri: list.isPublic ? list.atprotoUri : null,
    memberCount: list.members.length,
    preview: list.members.slice(0, PREVIEW_MEMBERS),
    createdAt: list.createdAt,
    updatedAt: list.updatedAt
  };
}

export const peopleListView = (list: PeopleList): JsonObject => ({ ...peopleListSummary(list), members: list.members });
