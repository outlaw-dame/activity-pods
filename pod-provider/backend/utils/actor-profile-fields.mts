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
import { LEGACY_PROPERTY_VALUE_TYPES, normalizeLinkMetadata, normalizeNoteMetadata } from './actor-metadata.mts';

type JsonRecord = Record<string, unknown>;

export interface PropertyValue {
  type: 'PropertyValue';
  name: string;
  value: string;
}

// The terms Mastodon declares for them. The Pod's own context has no `value`.
const PROPERTY_VALUE_CONTEXT = {
  schema: 'http://schema.org#',
  PropertyValue: 'schema:PropertyValue',
  value: 'schema:value'
};

export const escapeHtml = (value: unknown): string =>
  String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');

const asArray = (value: unknown): unknown[] => (value == null ? [] : Array.isArray(value) ? value : [value]);

const isPropertyValue = (item: unknown): boolean =>
  asArray((item as JsonRecord | null)?.type ?? (item as JsonRecord | null)?.['@type']).some(type =>
    LEGACY_PROPERTY_VALUE_TYPES.has(type as string)
  );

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
 * the linked page links back to exactly that address, which nobody would paste.
 */
export function presentProfileUrl<T>(actor: T, env: NodeJS.ProcessEnv = process.env): T {
  if (!actor || typeof actor !== 'object' || Array.isArray(actor) || !isProfilePageEnabled(env)) return actor;
  const { id, url } = actor as unknown as JsonRecord;
  if (typeof id !== 'string' || typeof url !== 'string' || !url.startsWith(`${id}/`)) return actor;
  return { ...actor, url: id };
}

/**
 * Returns the actor with a `PropertyValue` for each of its links and facts, or the same object when it has
 * none, or already has fields in that form.
 */
export function presentProfileFields<T>(actor: T): T {
  if (!actor || typeof actor !== 'object' || Array.isArray(actor)) return actor;
  const record = actor as unknown as JsonRecord;
  const attachments = asArray(record.attachment);
  if (attachments.length === 0 || attachments.some(isPropertyValue)) return actor;
  const fields = attachments.map(toPropertyValue).filter((field): field is PropertyValue => field !== null);
  if (fields.length === 0) return actor;
  const presented: JsonRecord = { ...record, attachment: [...attachments, ...fields] };
  if (record['@context'] !== undefined) {
    presented['@context'] = [...asArray(record['@context']), PROPERTY_VALUE_CONTEXT];
  }
  return presented as unknown as T;
}
