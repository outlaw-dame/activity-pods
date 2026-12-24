/**
 * Encrypted Chat: what the Pod keeps for its owner's devices besides the MLS messages themselves
 * (services/activitypub-mls.service.mts), and the rules for it. The design is "Encrypted Chat in Paper".
 *
 * The chat vault (<pod>/chat-vault/) holds opaque items the owner's devices lock before they send them:
 *  - history: the conversations' history, so that every device and approved app shows the same messages,
 *    including those from before it joined.
 *  - recovery: the recovery key, locked once for each passkey (WebAuthn PRF) and once with the downloaded
 *    24-word phrase, so that the owner gets back in after losing every device.
 *  - filters: the owner's keyword filters, so that only their devices can read them.
 *  - settings: anything else a device keeps for the owner's other devices (read state, device names).
 * The Pod never holds a key that opens them: it stores, lists and returns bytes. Each item is replaced whole, with
 * a version number so that two devices writing at once can't silently overwrite each other.
 *
 * Conversations (<pod>/collections/...): the spec's `conversation` OrderedCollection, kept by the Pod of whoever
 * started the group. MLS needs every member to apply a group's commits in one order, and this is that order: the
 * Pod numbers each MLS message that names the conversation as it arrives, and members read it in that order.
 */
import crypto from 'crypto';

export const CHAT_VAULT_SERVICE = 'chat.vault-objects';
export const CHAT_VAULT_PATH = '/chat-vault';
export const CHAT_VAULT_ITEM_TYPE = 'apods:ChatVaultItem';

export const APODS_NS = 'https://activitypods.org/ns/core#';
export const CHAT_SEQUENCE_PREDICATE = `${APODS_NS}chatSequence`;
export const CHAT_MEMBER_PREDICATE = `${APODS_NS}chatMember`;
export const CHAT_CONVERSATION_TYPE = `${APODS_NS}ChatConversation`;

export const VAULT_KINDS: ReadonlySet<string> = new Set(['history', 'recovery', 'filters', 'settings']);

// An item is one locked blob: a day of one conversation's history, one passkey's copy of the recovery key, the
// filters. 256 KiB of base64 (192 KiB of bytes) is far above any of them and keeps one request small.
export const MAX_CIPHERTEXT_CHARS = 256 * 1024;
export const MAX_ITEMS_PER_OWNER = 20000;
export const MAX_PAGE_SIZE = 100;
export const MAX_CONVERSATION_MEMBERS = 256;

const ITEM_KEY = /^[A-Za-z0-9._:-]{1,128}$/;
const KEY_ID = /^[A-Za-z0-9._:-]{1,128}$/;
const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;
const IRI_SAFE = /^https?:\/\/[^\s<>"{}|\\^`]+$/;
const ISO_DATE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?(Z|[+-]\d{2}:\d{2})$/;

export interface VaultItemInput {
  itemKey: string;
  kind: string;
  ciphertext: string;
  keyId: string;
  ifVersion: number | null;
}

export type Checked<T> = { ok: true; value: T } | { ok: false; reason: string };

/** A version a client sends (the item's current one, or 0 for "must not exist yet"); null when none is sent. */
function versionOf(value: unknown): number | null | undefined {
  if (value === undefined || value === null) return null;
  if (typeof value === 'number' && Number.isSafeInteger(value) && value >= 0) return value;
  return undefined;
}

/** A vault item as a device sends it: { itemKey, kind, ciphertext (base64), keyId, ifVersion? }. */
export function checkVaultItem(input: unknown): Checked<VaultItemInput> {
  if (!input || typeof input !== 'object' || Array.isArray(input)) return { ok: false, reason: 'not an object' };
  const data = input as Record<string, unknown>;
  const itemKey = typeof data.itemKey === 'string' ? data.itemKey : '';
  if (!ITEM_KEY.test(itemKey)) return { ok: false, reason: 'itemKey must be 1 to 128 of A-Z a-z 0-9 . _ : -' };
  const kind = typeof data.kind === 'string' ? data.kind : '';
  if (!VAULT_KINDS.has(kind)) return { ok: false, reason: `kind must be one of ${[...VAULT_KINDS].join(', ')}` };
  const ciphertext = typeof data.ciphertext === 'string' ? data.ciphertext : '';
  if (
    !ciphertext ||
    ciphertext.length > MAX_CIPHERTEXT_CHARS ||
    ciphertext.length % 4 !== 0 ||
    !BASE64.test(ciphertext)
  ) {
    return { ok: false, reason: `ciphertext must be padded base64 of at most ${MAX_CIPHERTEXT_CHARS} characters` };
  }
  const keyId = typeof data.keyId === 'string' ? data.keyId : '';
  if (!KEY_ID.test(keyId)) return { ok: false, reason: 'keyId must be 1 to 128 of A-Z a-z 0-9 . _ : -' };
  const ifVersion = versionOf(data.ifVersion);
  if (ifVersion === undefined) return { ok: false, reason: 'ifVersion must be a whole number, 0 or more' };
  return { ok: true, value: { itemKey, kind, ciphertext, keyId, ifVersion } };
}

export function isItemKey(value: unknown): value is string {
  return typeof value === 'string' && ITEM_KEY.test(value);
}

/**
 * The resource name of an item: a hash of the owner and its key, so that the same key always names the same
 * resource (a put replaces it) and the key itself, which a device chose, never becomes part of a URI.
 */
export function vaultSlug(ownerUri: string, itemKey: string): string {
  return crypto.createHash('sha256').update(`${ownerUri}\n${itemKey}`).digest('hex').slice(0, 40);
}

export interface PageCursor {
  modified: string;
  uri: string;
}

/** A page cursor: the last item's modified date and URI, base64url JSON. */
export function encodeVaultCursor(cursor: PageCursor): string {
  return Buffer.from(JSON.stringify({ m: cursor.modified, u: cursor.uri })).toString('base64url');
}

export function decodeVaultCursor(value: unknown): PageCursor | null {
  if (typeof value !== 'string' || !value || value.length > 2048) return null;
  try {
    const parsed = JSON.parse(Buffer.from(value, 'base64url').toString('utf8'));
    if (!parsed || typeof parsed.u !== 'string' || !IRI_SAFE.test(parsed.u)) return null;
    if (typeof parsed.m !== 'string' || !ISO_DATE.test(parsed.m)) return null;
    return { modified: parsed.m, uri: parsed.u };
  } catch {
    return null;
  }
}

/** The members a device names for a new conversation: distinct http(s) actor URIs, the owner among them. */
export function checkConversationMembers(value: unknown, ownerUri: string): Checked<string[]> {
  if (!Array.isArray(value)) return { ok: false, reason: 'members must be a list of actor URIs' };
  const members = new Set<string>([ownerUri]);
  for (const entry of value) {
    if (typeof entry !== 'string' || entry.length > 2048 || !IRI_SAFE.test(entry)) {
      return { ok: false, reason: 'each member must be an http(s) actor URI' };
    }
    members.add(entry);
  }
  if (members.size < 2) return { ok: false, reason: 'a conversation needs at least one other member' };
  if (members.size > MAX_CONVERSATION_MEMBERS) {
    return { ok: false, reason: `a conversation has at most ${MAX_CONVERSATION_MEMBERS} members` };
  }
  return { ok: true, value: [...members] };
}

export function isSafeIri(value: unknown): value is string {
  return typeof value === 'string' && value.length <= 2048 && IRI_SAFE.test(value);
}

/** The JSON-LD context vault items are written and read with. */
export const CHAT_VAULT_CONTEXT = {
  apods: APODS_NS,
  dc: 'http://purl.org/dc/terms/',
  type: '@type',
  id: '@id',
  itemKey: 'apods:itemKey',
  vaultKind: 'apods:vaultKind',
  ciphertext: 'apods:ciphertext',
  keyId: 'apods:keyId',
  version: { '@id': 'apods:version', '@type': 'http://www.w3.org/2001/XMLSchema#integer' },
  modified: { '@id': 'dc:modified', '@type': 'http://www.w3.org/2001/XMLSchema#dateTime' }
};
