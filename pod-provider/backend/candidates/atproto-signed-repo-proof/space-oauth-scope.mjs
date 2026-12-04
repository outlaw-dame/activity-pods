import { isRecordCollectionNsid } from './record-collection-nsid.mjs';

const RECORD_MUTATIONS = new Set(['create', 'update', 'delete']);
const RECORD_ACTIONS = new Set(['read', 'read_self', ...RECORD_MUTATIONS]);
const FIELDS = new Set(['type', 'resource', 'spaceType', 'authority', 'skey', 'collection', 'action', 'manage']);
const DID = /^did:[a-z0-9]+:(?:(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})*:)*(?:[A-Za-z0-9._-]|%[0-9A-Fa-f]{2})+$/u;
const KEY = /^[A-Za-z0-9._~:-]{1,512}$/u;

function did(value) {
  return typeof value === 'string' && value.length <= 2048 && DID.test(value);
}
function key(value) {
  return typeof value === 'string' && value !== '.' && value !== '..' && KEY.test(value);
}
function validList(values, check) {
  return Array.isArray(values) && values.length > 0 && values.length <= 128 &&
    new Set(values).size === values.length && values.every(check);
}
function matches(granted, actual) {
  return granted === '*' || granted === actual;
}

/**
 * Evaluate only the OAuth scope of an independently verified grant.
 * The resource server still verifies token binding, current membership,
 * app policy, authority-issued credentials and revocation as applicable.
 * A direct OAuth request can act on the grant owner's repo; reading a peer's
 * repo requires the separate Space credential path.
 */
export function spaceScopeAllows({
  permission, grantingDid, space, operation, declaration
} = {}) {
  if (!permission || permission.type !== 'permission' || permission.resource !== 'space' ||
      Object.keys(permission).some(field => !FIELDS.has(field)) ||
      !did(grantingDid) || !space || !did(space.authority) || !key(space.skey) ||
      !isRecordCollectionNsid(space.spaceType) || !operation) return false;

  const { spaceType, authority = 'self', skey = '*', collection, action, manage } = permission;
  if (!(spaceType === '*' || isRecordCollectionNsid(spaceType)) ||
      !(authority === '*' || authority === 'self' || did(authority)) ||
      !(skey === '*' || key(skey)) ||
      (collection !== undefined && !validList(collection, item => item === '*' || isRecordCollectionNsid(item))) ||
      (action !== undefined && !validList(action, item => RECORD_ACTIONS.has(item))) ||
      (manage !== undefined && !validList(manage, item => RECORD_MUTATIONS.has(item)))) return false;

  const grantedAuthority = authority === 'self' ? grantingDid : authority;
  if (!matches(spaceType, space.spaceType) || !matches(grantedAuthority, space.authority) ||
      !matches(skey, space.skey)) return false;

  if (operation.kind === 'manage') return manage?.includes(operation.action) === true;
  if (operation.kind === 'delegate') return action === undefined || action.includes('read');
  if (operation.repositoryDid !== grantingDid) return false;

  if (operation.kind === 'read') {
    return action === undefined || action.includes('read') || action.includes('read_self');
  }
  if (operation.kind !== 'write' || !RECORD_MUTATIONS.has(operation.action) ||
      !isRecordCollectionNsid(operation.collection) ||
      (action !== undefined && !action.includes(operation.action))) return false;

  if (collection !== undefined) return collection.some(item => matches(item, operation.collection));
  return spaceType !== '*' && declaration?.id === space.spaceType &&
    validList(declaration.collections, isRecordCollectionNsid) &&
    declaration.collections.includes(operation.collection);
}
