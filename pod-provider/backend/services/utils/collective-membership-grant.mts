import crypto from 'node:crypto';
import * as rdf from '../../utils/collective-membership-rdf.mts';
export const PURPOSE = 'provider.collective.membership.v1';

export interface MembershipGrantParams {
  groupId: unknown;
  owner: unknown;
  app: unknown;
  member?: unknown;
  role?: unknown;
  status?: unknown;
  expectedEpoch?: unknown;
  cursor?: unknown;
  limit?: unknown;
}
export interface MembershipGrant {
  purpose: string;
  operation: unknown;
  groupId: unknown;
  owner: unknown;
  app: unknown;
  requestHash: string;
  issuedAt: number;
  expiresAt: number;
  mac: string;
}

export function requestHash(operation: unknown, params: MembershipGrantParams): string {
  const { groupId, owner, app } = params;
  rdf.validateId(groupId);
  rdf.validateActor(owner);
  rdf.validateActor(app);
  if (operation === 'initialize') return digest([operation, groupId, owner, app]);
  if (operation === 'change') {
    rdf.validateActor(params.member);
    if (!rdf.ROLES.has(params.role as string) || !rdf.STATUSES.has(params.status as string)) {
      throw new TypeError('GROUP_MEMBER_INVALID_INPUT');
    }
    if (!Number.isSafeInteger(params.expectedEpoch) || (params.expectedEpoch as number) < 1) {
      throw new TypeError('GROUP_MEMBERSHIP_INVALID_EPOCH');
    }
    return digest([operation, groupId, owner, app, params.member,
      params.role, params.status, params.expectedEpoch]);
  }
  if (operation === 'list') {
    if (params.cursor != null) rdf.validateActor(params.cursor);
    if (!Number.isSafeInteger(params.limit) || (params.limit as number) < 1 ||
        (params.limit as number) > rdf.MAX_LIMIT) {
      throw new TypeError('GROUP_MEMBERSHIP_INVALID_LIMIT');
    }
    return digest([operation, groupId, owner, app, params.cursor ?? null, params.limit]);
  }
  throw new TypeError('GROUP_MEMBERSHIP_INVALID_OPERATION');
}
function digest(fields: unknown[]): string {
  return crypto.createHash('sha256').update(JSON.stringify(fields)).digest('hex');
}
export function issueGrant(secret: unknown, operation: unknown, params: MembershipGrantParams): MembershipGrant {
  if (typeof secret !== 'string' || Buffer.byteLength(secret) < 32) {
    throw new TypeError('GROUP_MEMBERSHIP_ISSUER_DISABLED');
  }
  const hash = requestHash(operation, params);
  const issuedAt = Date.now();
  const expiresAt = issuedAt + 30000;
  const fields = [PURPOSE, operation, params.groupId, params.owner, params.app,
    hash, issuedAt, expiresAt];
  return {
    purpose: PURPOSE, operation, groupId: params.groupId, owner: params.owner,
    app: params.app, requestHash: hash, issuedAt, expiresAt,
    mac: crypto.createHmac('sha256', secret).update(JSON.stringify(fields)).digest('hex')
  };
}
