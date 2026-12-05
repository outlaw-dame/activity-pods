/**
 * Provider-owned G2 membership RDF templates. The G1 settings TDB2 dataset
 * remains authoritative; this code does not create Group Pods or AP actors.
 * No global account scan, OFFSET, remote HTTP, Redis or sidecar calls.
 *
 * The caller must authenticate the owner and enforce the signed internal
 * operation capability. These templates ALSO bind the persisted G1 owner and
 * reservation in the SAME atomic settings-dataset transaction.
 */
import crypto from 'node:crypto';

const NS = 'http://activitypods.org/ns/core#';
const PREFIX = 'urn:apods:collective:';
const MEMBER_PREFIX = 'urn:apods:collective-member:';
const ID = /^cg_[0-9a-f]{32}$/u;
export const ROLES = new Set<string>(['member', 'moderator', 'admin']);
export const STATUSES = new Set<string>(['active', 'banned', 'left']);
export const MAX_LIMIT = 1000;
export const MAX_INDEX_DELTA = 512;

export interface ConsentScope {
  owner: unknown;
  app: unknown;
}
export interface GroupScope extends ConsentScope {
  groupId: unknown;
}
export interface InitializeQueryInput extends GroupScope {
  consentRevision: unknown;
}
export interface MutationInput {
  groupId: unknown;
  owner: unknown;
  member: unknown;
  role: unknown;
  status: unknown;
  expectedEpoch: unknown;
  receipt: unknown;
  indexDelta?: unknown;
}
export interface MutationActors {
  memberUri: string;
  ownerUri: string;
}
export interface MutateQueryInput extends MutationInput {
  app: unknown;
  consentRevision: unknown;
}
export interface ReadMutationQueryInput extends GroupScope {
  member: unknown;
}
export interface ListQueryInput extends GroupScope {
  cursor?: unknown;
  limit?: unknown;
}

function fail(message: string): never { throw new TypeError('Invalid Group membership operation: ' + message); }
export function validateId(id: unknown): string {
  if (typeof id !== 'string' || !ID.test(id)) fail('invalid canonical Group ID');
  return id;
}
export function validateActor(value: unknown): string {
  if (typeof value !== 'string' || value.length > 2048 ||
      // eslint-disable-next-line no-control-regex -- Deliberately match individual control or ignorable code points at this input boundary.
      /[\u0000-\u0020\u007f\\]/u.test(value)) fail('invalid actor URI');
  let u: URL;
  try { u = new URL(value); } catch { fail('invalid actor URI'); }
  if (u.protocol !== 'https:' || u.href !== value || u.username ||
      u.password || u.search) fail('invalid actor URI');
  return value;
}
function literal(value: unknown): string { return JSON.stringify(value); }
export function groupSubject(id: unknown): string { return '<' + PREFIX + validateId(id) + '>'; }
// The G1 deny-first SAI fence hashes (owner, app, CreateGroup) as one
// provider application consent boundary. ManageMembers is an independent
// special right, but its mutations share the same begin/finish barrier.
export function consentSubject(owner: unknown, app: unknown): string {
  const value = JSON.stringify([validateActor(owner), validateActor(app), 'apods:CreateGroup']);
  return '<urn:apods:collective-consent:' +
    crypto.createHash('sha256').update(value).digest('hex') + '>';
}
function validateConsentRevision(value: unknown): number {
  if (!Number.isSafeInteger(value) || (value as number) < 1) fail('invalid consent revision');
  return value as number;
}
// Writes pass the consent ledger revision the caller read BEFORE its live SAI
// check. Every SAI mutation (including a revocation) advances the revision in
// beginQuery, and completeQuery restores "stable" without changing it back, so
// requiring the exact checked revision stops a write from committing after a
// revocation completed between the check and the write. Reads omit it.
function consentCondition(owner: unknown, app: unknown, revision: unknown = null): string {
  const ledger = consentSubject(owner, app);
  return ledger + ' apods:collectiveConsentStatus "stable" ; ' +
    'apods:collectiveConsentRevision ?membershipConsentRevision . ' +
    (revision === null ? ''
      : 'FILTER(xsd:integer(?membershipConsentRevision) = ' + validateConsentRevision(revision) + ') ') +
    'FILTER NOT EXISTS { ' + ledger + ' apods:collectivePendingMutation ?membershipPending . } ';
}
export function readConsentRevisionQuery({ owner, app }: ConsentScope): string {
  const ledger = consentSubject(owner, app);
  return 'PREFIX apods: <' + NS + '>\n' +
    'SELECT ?consentRevision WHERE { ' + ledger + ' apods:collectiveConsentStatus "stable" ; ' +
    'apods:collectiveConsentRevision ?consentRevision . ' +
    'FILTER NOT EXISTS { ' + ledger + ' apods:collectivePendingMutation ?membershipPending . } } LIMIT 2';
}

// SemApps AuthAccount and Group revision live in the SAME Fuseki settings
// dataset, so a membership update must join current account authority in the
// same atomic conditional write rather than trust an earlier service lookup.
function activeOwnerCondition(owner: unknown): string {
  const webId = literal(validateActor(owner));
  const accountNs = 'http://semapps.org/ns/core#';
  const account = '?groupMembershipOwnerAccount';
  return account + ' a <' + accountNs + 'AuthAccount> ; ' +
    '<' + accountNs + 'webId> ' + webId + ' . ' +
    'FILTER NOT EXISTS { ' + account + ' <' + accountNs + 'deletedAt> ?ownerDeletedAt . } ' +
    'FILTER NOT EXISTS { ' + account + ' <' + accountNs + 'suspendedAt> ?ownerSuspendedAt . } ' +
    'FILTER NOT EXISTS { ' + account + ' <' + accountNs + 'disabled> ?ownerDisabled . ' +
      'FILTER(LCASE(STR(?ownerDisabled)) = "true") } ' +
    'FILTER NOT EXISTS { ' + account + ' <' + accountNs + 'deleted> ?ownerDeletedFlag . ' +
      'FILTER(LCASE(STR(?ownerDeletedFlag)) = "true") } ' +
    'FILTER NOT EXISTS { ' + account + ' <' + accountNs + 'status> ?ownerStatus . ' +
      'FILTER(LCASE(STR(?ownerStatus)) IN ("suspended", "deleted", "disabled")) } ' +
    'FILTER NOT EXISTS { ?otherOwnerAccount a <' + accountNs + 'AuthAccount> ; ' +
      '<' + accountNs + 'webId> ' + webId +
      ' . FILTER(?otherOwnerAccount != ' + account + ') } ';
}
export function memberSubject(id: unknown, actorUri: unknown): string {
  const seed = JSON.stringify([validateId(id), validateActor(actorUri)]);
  return '<' + MEMBER_PREFIX + crypto.createHash('sha256').update(seed).digest('hex') + '>';
}
export function initializeQuery({ groupId, owner, app, consentRevision }: InitializeQueryInput): string {
  const g = groupSubject(groupId);
  const ownerUri = validateActor(owner);
  validateConsentRevision(consentRevision);
  const m = memberSubject(groupId, ownerUri);
  return 'PREFIX apods: <' + NS + '>\nPREFIX xsd: <http://www.w3.org/2001/XMLSchema#>\n' +
    'INSERT { ' + g + ' apods:collectiveMembershipEpoch "1"^^xsd:integer . ' +
      m + ' a apods:CollectiveMembershipV1 ; ' +
      'apods:collectiveMemberGroup ' + literal(groupId) + ' ; ' +
      'apods:collectiveMemberActor ' + literal(ownerUri) + ' ; ' +
      'apods:collectiveMemberRole "owner" ; ' +
      'apods:collectiveMemberStatus "active" . } WHERE { ' +
      g + ' a apods:CollectiveReservationV1 ; ' +
      'apods:collectiveOwner ' + literal(ownerUri) + ' ; ' +
      'apods:collectiveApp ' + literal(validateActor(app)) + ' . ' +
      activeOwnerCondition(ownerUri) +
      consentCondition(ownerUri, app, consentRevision) +
      'FILTER NOT EXISTS { ' + g + ' apods:collectiveMembershipEpoch ?existing . } ' +
      'FILTER NOT EXISTS { ' + m + ' ?existingMemberProperty ?existingMemberValue . } }';
}
// Validates everything a mutation needs except the consent revision, so a
// caller can refuse bad input before any storage or SAI lookup.
export function assertMutationInput({ groupId, owner, member, role, status, expectedEpoch, receipt,
  indexDelta = false }: MutationInput): MutationActors {
  validateId(groupId);
  const memberUri = validateActor(member);
  const ownerUri = validateActor(owner);
  if (memberUri === ownerUri) fail('cannot modify Group owner membership');
  if (!ROLES.has(role as string) || !STATUSES.has(status as string)) fail('invalid role/status');
  if (!Number.isSafeInteger(expectedEpoch) || (expectedEpoch as number) < 1) fail('invalid expected epoch');
  if (typeof receipt !== 'string' ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(receipt)) {
    fail('invalid mutation receipt');
  }
  if (typeof indexDelta !== 'boolean') fail('invalid index delta flag');
  return { memberUri, ownerUri };
}
export function mutateQuery({ groupId, owner, app, member, role, status, expectedEpoch, receipt,
  indexDelta = false, consentRevision }: MutateQueryInput): string {
  const g = groupSubject(groupId);
  const { memberUri, ownerUri } = assertMutationInput({
    groupId, owner, member, role, status, expectedEpoch, receipt, indexDelta
  });
  validateConsentRevision(consentRevision);
  const m = memberSubject(groupId, memberUri);
  // Additional index delta records only when explicitly requested by a
  // trusted provider worker. The ordinary release-disabled G2 mutation
  // query remains byte-for-byte unchanged when indexDelta is false.
  const deltaDelete = indexDelta
    ? g + ' apods:collectiveIndexDeltaCount ?oldDeltaCount . '
    : '';
  const deltaInsert = indexDelta
    ? g + ' apods:collectiveIndexDeltaCount ?newDeltaCount . ' +
      m + ' apods:collectiveChangedSinceIndex true . ' +
      g + ' apods:collectiveIndexChangedMember ' + m + ' . '
    : '';
  const deltaWhere = indexDelta
    ? g + ' apods:collectiveIndexedMembershipEpoch ?baselineEpoch ; ' +
      'apods:collectiveIndexDeltaCount ?oldDeltaCount . ' +
      'FILTER(xsd:integer(?baselineEpoch) <= xsd:integer(?oldEpoch)) ' +
      'OPTIONAL { ' + m + ' apods:collectiveChangedSinceIndex ?wasChanged . } ' +
      'OPTIONAL { ' + g + ' apods:collectiveIndexChangedMember ' + m + ' . ' +
        'BIND(true AS ?wasGroupIndexed) } ' +
      // Corrupt partial linkage must not get silently re-counted.
      'FILTER(BOUND(?wasChanged) = BOUND(?wasGroupIndexed)) ' +
      'BIND(xsd:integer(?oldDeltaCount) + ' +
        'IF(BOUND(?wasGroupIndexed), 0, 1) AS ?newDeltaCount) ' +
      'FILTER(?newDeltaCount >= 0 && ?newDeltaCount <= ' + MAX_INDEX_DELTA + ') '
    : '';
  return 'PREFIX apods: <' + NS + '>\nPREFIX xsd: <http://www.w3.org/2001/XMLSchema#>\n' +
    'DELETE { ' + g + ' apods:collectiveMembershipEpoch ?oldEpoch . ' +
      deltaDelete +
      m + ' apods:collectiveMemberRole ?oldRole ; ' +
      'apods:collectiveMemberStatus ?oldStatus ; ' +
      'apods:collectiveMemberMutationReceipt ?oldReceipt ; ' +
      'apods:collectiveMemberMutationRevision ?oldMutationRevision . }\n' +
    'INSERT { ' + g + ' apods:collectiveMembershipEpoch ?nextEpoch . ' +
      deltaInsert +
      m + ' a apods:CollectiveMembershipV1 ; ' +
      'apods:collectiveMemberGroup ' + literal(groupId) + ' ; ' +
      'apods:collectiveMemberActor ' + literal(memberUri) + ' ; ' +
      'apods:collectiveMemberRole ' + literal(role) + ' ; ' +
      'apods:collectiveMemberStatus ' + literal(status) + ' ; ' +
      'apods:collectiveMemberMutationReceipt ' + literal(receipt) + ' ; ' +
      // The revision this mutation committed, kept with its receipt so the
      // caller can confirm success after later writes advance the Group epoch.
      'apods:collectiveMemberMutationRevision ?nextEpoch . }\n' +
    'WHERE { ' + g + ' a apods:CollectiveReservationV1 ; ' +
      'apods:collectiveOwner ' + literal(ownerUri) + ' ; ' +
      'apods:collectiveApp ' + literal(validateActor(app)) + ' ; ' +
      'apods:collectiveMembershipEpoch ?oldEpoch . ' +
      activeOwnerCondition(ownerUri) +
      consentCondition(ownerUri, app, consentRevision) +
      'FILTER(xsd:integer(?oldEpoch) = ' + (expectedEpoch as number) + ') ' +
      'BIND(xsd:integer(?oldEpoch) + 1 AS ?nextEpoch) ' +
      deltaWhere +
      'OPTIONAL { ' + m + ' apods:collectiveMemberRole ?oldRole . } ' +
      'OPTIONAL { ' + m + ' apods:collectiveMemberStatus ?oldStatus . } ' +
      'OPTIONAL { ' + m + ' apods:collectiveMemberMutationReceipt ?oldReceipt . } ' +
      'OPTIONAL { ' + m + ' apods:collectiveMemberMutationRevision ?oldMutationRevision . } ' +
      'FILTER NOT EXISTS { ' + m + ' apods:collectiveMemberActor ?otherActor . ' +
      'FILTER(?otherActor != ' + literal(memberUri) + ') } ' +
      'FILTER NOT EXISTS { ' + m + ' apods:collectiveMemberGroup ?otherGroup . ' +
      'FILTER(?otherGroup != ' + literal(groupId) + ') } }';
}
export function readEpochQuery({ groupId, owner, app }: GroupScope): string {
  const g = groupSubject(groupId);
  return 'PREFIX apods: <' + NS + '>\n' +
    'SELECT ?epoch WHERE { ' + g + ' a apods:CollectiveReservationV1 ; ' +
    'apods:collectiveOwner ' + literal(validateActor(owner)) + ' ; ' +
      'apods:collectiveApp ' + literal(validateActor(app)) + ' ; ' +
    'apods:collectiveMembershipEpoch ?epoch . ' +
    activeOwnerCondition(owner) +
      consentCondition(owner, app) + '} LIMIT 2';
}
export function readMutationQuery({ groupId, owner, app, member }: ReadMutationQueryInput): string {
  const g = groupSubject(groupId);
  const m = memberSubject(groupId, member);
  return 'PREFIX apods: <' + NS + '>\n' +
    'SELECT ?epoch ?role ?status ?receipt ?mutationRevision WHERE { ' +
      g + ' a apods:CollectiveReservationV1 ; ' +
      'apods:collectiveOwner ' + literal(validateActor(owner)) + ' ; ' +
      'apods:collectiveApp ' + literal(validateActor(app)) + ' ; ' +
      'apods:collectiveMembershipEpoch ?epoch . ' +
      activeOwnerCondition(owner) +
      consentCondition(owner, app) +
      m + ' a apods:CollectiveMembershipV1 ; ' +
      'apods:collectiveMemberGroup ' + literal(groupId) + ' ; ' +
      'apods:collectiveMemberActor ' + literal(validateActor(member)) + ' ; ' +
      'apods:collectiveMemberRole ?role ; apods:collectiveMemberStatus ?status ; ' +
      'apods:collectiveMemberMutationReceipt ?receipt ; ' +
      'apods:collectiveMemberMutationRevision ?mutationRevision . } LIMIT 2';
}
export function listQuery({ groupId, owner, app, cursor = null, limit = 100 }: ListQueryInput): string {
  const g = groupSubject(groupId);
  validateActor(owner);
  if (!Number.isSafeInteger(limit) || (limit as number) < 1 || (limit as number) > MAX_LIMIT) {
    fail('invalid keyset page limit');
  }
  if (cursor !== null) validateActor(cursor);
  return 'PREFIX apods: <' + NS + '>\n' +
    'SELECT ?actor ?role ?epoch WHERE { ' + g + ' a apods:CollectiveReservationV1 ; ' +
      'apods:collectiveOwner ' + literal(owner) + ' ; ' +
      'apods:collectiveApp ' + literal(validateActor(app)) + ' ; ' +
      'apods:collectiveMembershipEpoch ?epoch . ' +
      activeOwnerCondition(owner) +
      consentCondition(owner, app) +
      '?membership a apods:CollectiveMembershipV1 ; ' +
      'apods:collectiveMemberGroup ' + literal(groupId) + ' ; ' +
      'apods:collectiveMemberActor ?actor ; apods:collectiveMemberRole ?role ; ' +
      'apods:collectiveMemberStatus "active" . ' +
      (cursor === null ? '' : 'FILTER(STR(?actor) > ' + literal(cursor) + ') ') +
    '} ORDER BY STR(?actor) LIMIT ' + ((limit as number) + 1);
}
