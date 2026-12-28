/**
 * The links and facts of a profile, written the way Mastodon reads them.
 *
 * A Pod stores them as FEP-fb2a does: a `Link` (href, name, rel) or a `Note` (name, content). Mastodon and the
 * servers that follow it read only `PropertyValue` (name, value as HTML), so they showed no fields at all for
 * our accounts and had nothing to verify. The actor other servers read therefore carries a `PropertyValue` for
 * each of them too, next to the original. The stored profile is not changed.
 *
 * For a link to be verifiable, Mastodon wants the value to be one <a> element whose text is exactly its
 * address (app/models/account/field.rb), so the title goes in `name` and nothing else in `value`.
 */
import {
  isLegacyPropertyValue,
  normalizeLegacyPropertyValue,
  normalizeLinkMetadata,
  normalizeNoteMetadata
} from './actor-metadata.mts';

type JsonRecord = Record<string, unknown>;

export interface PropertyValue {
  type: 'PropertyValue';
  name: string;
  value: string;
}

// What Mastodon's terms for them stand for. The Pod's own context has no `value`. Written out in full: declaring
// Mastodon's `schema` prefix here would change what `schema:knowsLanguage` means in the rest of the profile.
const PROPERTY_VALUE_CONTEXT = {
  PropertyValue: 'http://schema.org#PropertyValue',
  value: 'http://schema.org#value'
};

// Where the profile document is, for the ActivityPods servers that read more from it than the actor has.
const PROFILE_DOCUMENT = 'http://xmlns.com/foaf/0.1/isPrimaryTopicOf';
const PROFILE_DOCUMENT_KEYS = [PROFILE_DOCUMENT, 'foaf:isPrimaryTopicOf'];

export const escapeHtml = (value: unknown): string =>
  String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');

const asArray = (value: unknown): unknown[] => (value == null ? [] : Array.isArray(value) ? value : [value]);

/** A profile link as an <a> element with rel="me", its text exactly its address. */
export const relMeAnchor = (href: string): string => {
  const address = escapeHtml(href);
  return `<a href="${address}" target="_blank" rel="me nofollow noopener noreferrer">${address}</a>`;
};

const toPropertyValue = (item: unknown): PropertyValue | null => {
  const link = normalizeLinkMetadata(item);
  if (link) {
    return { type: 'PropertyValue', name: link.name ?? new URL(link.href).hostname, value: relMeAnchor(link.href) };
  }
  const note = normalizeNoteMetadata(item);
  return note ? { type: 'PropertyValue', name: note.name, value: note.content } : null;
};

/** Whether a profile's own address answers with a web page (utils/profile-page.mts). Off: APDM_PROFILE_PAGE=false. */
export const isProfilePageEnabled = (env: NodeJS.ProcessEnv = process.env): boolean =>
  !['0', 'false', 'off', 'no'].includes(
    String(env.APDM_PROFILE_PAGE ?? '')
      .trim()
      .toLowerCase()
  );

/**
 * Names the profile's web page as the actor's `url`. SemApps keeps there the address of the profile document, a
 * resource with only data. Mastodon opens `url` as someone's profile page, and it verifies a link of ours only when
 * the linked page links back to exactly that address, which nobody would paste. The profile document is named next
 * to it, for other ActivityPods servers (profileDocumentOf).
 */
export function presentProfileUrl<T>(actor: T, env: NodeJS.ProcessEnv = process.env): T {
  if (!actor || typeof actor !== 'object' || Array.isArray(actor) || !isProfilePageEnabled(env)) return actor;
  const { id, url } = actor as unknown as JsonRecord;
  if (typeof id !== 'string' || typeof url !== 'string' || !url.startsWith(`${id}/`)) return actor;
  return { ...actor, url: id, [PROFILE_DOCUMENT]: { id: url } };
}

/** The profile document an actor read from an ActivityPods server names, when it is on the actor's own server. */
export function profileDocumentOf(actor: unknown): string | null {
  if (!actor || typeof actor !== 'object') return null;
  const record = actor as JsonRecord;
  const actorId = record.id ?? record['@id'];
  for (const key of PROFILE_DOCUMENT_KEYS) {
    for (const value of asArray(record[key])) {
      const node = value as JsonRecord | string | null;
      const address = typeof node === 'string' ? node : (node?.id ?? node?.['@id']);
      try {
        if (new URL(address as string).origin === new URL(actorId as string).origin) return address as string;
      } catch {
        // Not an address.
      }
    }
  }
  return null;
}

const sameField = (a: PropertyValue, b: PropertyValue): boolean => a.name === b.name && a.value === b.value;

/** A field already in Mastodon's form, under the names its own context declares. */
const asPropertyValue = (item: unknown): PropertyValue | null => {
  const field = normalizeLegacyPropertyValue(item);
  return field ? { type: 'PropertyValue', name: field.name, value: field.content } : null;
};

/**
 * Returns the actor with a `PropertyValue` for each of its links and facts, or the same object when it has
 * none, or already has all of them in that form.
 */
export function presentProfileFields<T>(actor: T): T {
  if (!actor || typeof actor !== 'object' || Array.isArray(actor)) return actor;
  const record = actor as unknown as JsonRecord;
  const attachments = asArray(record.attachment);
  let changed = false;
  const present: PropertyValue[] = [];
  const kept = attachments.map(item => {
    const field = asPropertyValue(item);
    if (!field) return item;
    present.push(field);
    const { type, name, value } = item as JsonRecord;
    if (sameField({ type: 'PropertyValue', name, value } as PropertyValue, field) && type === field.type) return item;
    changed = true;
    return field;
  });
  const fields = attachments
    .map(toPropertyValue)
    .filter((field): field is PropertyValue => field !== null && !present.some(other => sameField(other, field)));
  if (fields.length === 0 && !changed) return actor;
  const presented: JsonRecord = { ...record, attachment: [...kept, ...fields] };
  if (record['@context'] !== undefined) {
    presented['@context'] = [...asArray(record['@context']), PROPERTY_VALUE_CONTEXT];
  }
  return presented as unknown as T;
}

/**
 * Takes out of a profile what presentProfileFields and presentProfileUrl only add for other servers, for a client
 * that saves back what it read. A field someone has only in Mastodon's form stays. `url` is the caller's to restore.
 */
export function withoutPresentedProfile<T>(actor: T): T {
  if (!actor || typeof actor !== 'object' || Array.isArray(actor)) return actor;
  const record = actor as unknown as JsonRecord;
  const attachments = asArray(record.attachment);
  const copies = attachments.map(toPropertyValue).filter((field): field is PropertyValue => field !== null);
  const kept = attachments.filter(item => {
    const field = isLegacyPropertyValue(item) ? asPropertyValue(item) : null;
    return !field || !copies.some(copy => sameField(copy, field));
  });
  const named = PROFILE_DOCUMENT_KEYS.filter(key => key in record);
  if (kept.length === attachments.length && named.length === 0) return actor;
  const own: JsonRecord = { ...record };
  for (const key of named) delete own[key];
  if (kept.length !== attachments.length) own.attachment = kept;
  return own as unknown as T;
}
