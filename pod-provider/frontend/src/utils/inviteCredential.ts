import type { JsonLdDocument } from '../hooks/useAccessNeeds';

export const INVITE_LINK_NAME = 'Invite Link';

const NAME_KEYS = ['name', 'schema:name', 'https://schema.org/name', 'http://schema.org/name'];

const namesOf = (credential: JsonLdDocument): unknown[] =>
  NAME_KEYS.flatMap(key => credential?.[key] ?? []).map(name =>
    typeof name === 'object' && name !== null ? name['@value'] : name
  );

/** The credential made for the contact link. Others must never match: the link is shown to be shared publicly. */
export const findInviteCredential = (credentials?: JsonLdDocument[]) =>
  credentials?.find(credential => namesOf(credential).includes(INVITE_LINK_NAME));
