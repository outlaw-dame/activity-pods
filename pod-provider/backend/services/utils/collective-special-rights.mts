/**
 * ActivityPods represents these rights in two exact, legitimate forms:
 * application request JSON may use compact CURIEs, while persisted JSON-LD
 * reads return fully expanded RDF IRIs. Never compare by suffix or substring.
 */
export const NS = 'http://activitypods.org/ns/core#';
const CANONICAL: Readonly<Record<string, readonly string[]>> = Object.freeze({
  CreateGroup: Object.freeze(['apods:CreateGroup', NS + 'CreateGroup']),
  ReadGroups: Object.freeze(['apods:ReadGroups', NS + 'ReadGroups']),
  ManageMembers: Object.freeze(['apods:ManageMembers', NS + 'ManageMembers'])
});
const EXACT = new Set(Object.values(CANONICAL).flat());

export function isGroupRight(value: unknown): value is string {
  return typeof value === 'string' && EXACT.has(value);
}

export function hasGroupRight(rights: unknown, right: string): boolean {
  const forms = CANONICAL[right];
  if (!forms || !Array.isArray(rights)) return false;
  return rights.some(value => forms.includes(value));
}

export function onlyGroupRights(rights: unknown): boolean {
  return Array.isArray(rights) && rights.length > 0 && rights.every(isGroupRight);
}
