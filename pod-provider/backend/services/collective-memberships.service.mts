/**
 * Provider-owned G2 membership control-plane service.
 * No HTTP route, application-supplied owner identity, Group Pod, new login,
 * sender key, federation issuer or public Group activation.
 *
 * Signer is NOT implemented here: a future existing Solid-OIDC/SAI gateway
 * must verify the user and approved app BEFORE issuing an operation-bound
 * HMAC. Until that gateway and the live Group actor are reviewed, the
 * immutable G1 release fuse keeps ALL actions disabled in production.
 */
import crypto from 'node:crypto';
import moleculer from 'moleculer';
import { CONSENT_BRIDGE_RELEASED } from './utils/collective-release-gate.mts';
import { parseApprovedApps, assertLiveCollectiveConsent } from './utils/collective-access-policy.mts';
import * as rdf from '../utils/collective-membership-rdf.mts';
import * as membershipGrant from './utils/collective-membership-grant.mts';

/** A row of a SPARQL SELECT answer. */
type SparqlRow = Record<string, unknown> | null | undefined;
/** An app's signed request for a membership operation. */
interface MembershipRequestGrant {
  purpose?: unknown;
  operation?: unknown;
  owner?: unknown;
  app?: unknown;
  groupId?: unknown;
  requestHash?: unknown;
  issuedAt?: unknown;
  expiresAt?: unknown;
  mac?: unknown;
}
/** The parameters of the actions. */
interface CollectiveMembershipsParams {
  groupId: string;
  owner: string;
  app: string;
  member: string;
  role: string;
  status: string;
  expectedEpoch: number;
  cursor?: string;
  limit: number;
  grant: MembershipRequestGrant;
}
/** The service's settings, as authenticate reads them. */
interface CollectiveMembershipsSettings {
  enabled: boolean;
  secret: string;
  approvedApps: string[];
}
/** The parts of a Moleculer Context the actions and the helpers use. */
interface CollectiveMembershipsContext {
  params: CollectiveMembershipsParams;
  call: <T = unknown>(action: string, params: Record<string, unknown>) => Promise<T>;
}
/** The parts of the service the actions use. */
interface CollectiveMembershipsServiceThis {
  settings: CollectiveMembershipsSettings;
}

const { MoleculerError } = moleculer.Errors;

const PURPOSE = membershipGrant.PURPOSE;
const NS = 'http://activitypods.org/ns/core#';

function deny(code: string, status = 403): never {
  throw new MoleculerError(code, status, code);
}
function getValue(row: SparqlRow, field: string) {
  const data = row?.[field] as string | { value?: unknown } | undefined;
  return typeof data === 'string' ? data : data?.value;
}
const canonicalRequest = membershipGrant.requestHash;
function authenticate(
  settings: CollectiveMembershipsSettings | null | undefined,
  params: CollectiveMembershipsParams,
  operation: string
) {
  if (!settings?.enabled) deny('GROUP_MEMBERSHIP_DISABLED', 503);
  if (typeof settings!.secret !== 'string' || Buffer.byteLength(settings!.secret) < 32) {
    deny('GROUP_MEMBERSHIP_DISABLED', 503);
  }
  const requestHash = canonicalRequest(operation, params);
  if (!settings!.approvedApps.includes(params.app)) deny('GROUP_APP_NOT_APPROVED');
  const grant = params.grant;
  const now = Date.now();
  if (
    !grant ||
    grant.purpose !== PURPOSE ||
    grant.operation !== operation ||
    grant.owner !== params.owner ||
    grant.app !== params.app ||
    grant.groupId !== params.groupId ||
    grant.requestHash !== requestHash ||
    !Number.isSafeInteger(grant.issuedAt) ||
    !Number.isSafeInteger(grant.expiresAt) ||
    (grant.issuedAt as number) > now + 10000 ||
    (grant.expiresAt as number) < now ||
    (grant.expiresAt as number) - (grant.issuedAt as number) > 60000 ||
    typeof grant.mac !== 'string' ||
    !/^[0-9a-f]{64}$/u.test(grant.mac)
  ) {
    deny('GROUP_MEMBERSHIP_UNAUTHORIZED');
  }
  const material = JSON.stringify([
    PURPOSE,
    operation,
    params.groupId,
    params.owner,
    params.app,
    requestHash,
    grant!.issuedAt,
    grant!.expiresAt
  ]);
  const expected = crypto.createHmac('sha256', settings!.secret).update(material).digest('hex');
  if (!crypto.timingSafeEqual(Buffer.from(grant!.mac as string, 'ascii'), Buffer.from(expected, 'ascii'))) {
    deny('GROUP_MEMBERSHIP_UNAUTHORIZED');
  }
}
async function query(ctx: CollectiveMembershipsContext, sparql: string) {
  return ctx.call<SparqlRow[]>('triplestore.query', { dataset: 'settings', webId: 'system', query: sparql });
}
async function update(ctx: CollectiveMembershipsContext, sparql: string) {
  return ctx.call('triplestore.update', { dataset: 'settings', webId: 'system', query: sparql });
}
async function currentEpoch(ctx: CollectiveMembershipsContext, groupId: unknown, owner: unknown, app: unknown) {
  const rows = await query(ctx, rdf.readEpochQuery({ groupId, owner, app }));
  if (!Array.isArray(rows) || rows.length !== 1 || !/^[1-9][0-9]*$/u.test(String(getValue(rows[0], 'epoch')))) {
    deny('GROUP_MEMBERSHIP_EPOCH_UNVERIFIED', 503);
  }
  const value = Number(getValue(rows[0], 'epoch'));
  if (!Number.isSafeInteger(value)) deny('GROUP_MEMBERSHIP_EPOCH_UNVERIFIED', 503);
  return value;
}
// Read the consent ledger revision BEFORE the live SAI check. The write is
// then bound to exactly this revision, so a revocation that begins (and so
// advances the revision) after the check can never let the write commit.
async function checkedConsentRevision(ctx: CollectiveMembershipsContext, owner: unknown, app: unknown) {
  const rows = await query(ctx, rdf.readConsentRevisionQuery({ owner, app }));
  if (
    !Array.isArray(rows) ||
    rows.length !== 1 ||
    !/^[1-9][0-9]*$/u.test(String(getValue(rows[0], 'consentRevision')))
  ) {
    deny('GROUP_MEMBERSHIP_CONSENT_UNVERIFIED', 503);
  }
  const value = Number(getValue(rows[0], 'consentRevision'));
  if (!Number.isSafeInteger(value)) deny('GROUP_MEMBERSHIP_CONSENT_UNVERIFIED', 503);
  return value;
}

export const CollectiveMembershipsService = {
  name: 'collective-memberships',
  settings: {
    // The only route to enablement is a separate reviewed code release,
    // after a real Solid-OIDC/SAI owner credential issuer is in place.
    enabled: CONSENT_BRIDGE_RELEASED && process.env.PROVIDER_COLLECTIVES_MEMBERSHIPS_ENABLED === 'true',
    secret: process.env.PROVIDER_COLLECTIVES_MEMBERSHIP_SECRET || '',
    approvedApps: parseApprovedApps(process.env.PROVIDER_COLLECTIVES_APPROVED_APPS || '')
  },
  actions: {
    initialize: {
      params: { groupId: 'string', owner: 'string', app: 'string', grant: { type: 'object', strict: false } },
      async handler(this: CollectiveMembershipsServiceThis, ctx: CollectiveMembershipsContext) {
        authenticate(this.settings, ctx.params, 'initialize');
        rdf.validateId(ctx.params.groupId);
        rdf.validateActor(ctx.params.owner);
        rdf.validateActor(ctx.params.app);
        const consentRevision = await checkedConsentRevision(ctx, ctx.params.owner, ctx.params.app);
        await assertLiveCollectiveConsent(ctx, {
          principal: ctx.params.owner,
          app: ctx.params.app,
          operation: 'members',
          approvedApps: this.settings.approvedApps
        });
        await update(ctx, rdf.initializeQuery({ ...ctx.params, consentRevision }));
        const epoch = await currentEpoch(ctx, ctx.params.groupId, ctx.params.owner, ctx.params.app);
        await assertLiveCollectiveConsent(ctx, {
          principal: ctx.params.owner,
          app: ctx.params.app,
          operation: 'members',
          approvedApps: this.settings.approvedApps
        });
        if (epoch !== 1) deny('GROUP_MEMBERSHIP_INIT_CONFLICT', 409);
        return { groupId: ctx.params.groupId, membershipRevision: 1 };
      }
    },
    change: {
      params: {
        groupId: 'string',
        owner: 'string',
        app: 'string',
        member: 'string',
        role: 'string',
        status: 'string',
        expectedEpoch: 'number|integer|min:1',
        grant: { type: 'object', strict: false }
      },
      async handler(this: CollectiveMembershipsServiceThis, ctx: CollectiveMembershipsContext) {
        authenticate(this.settings, ctx.params, 'change');
        // Validate the bounded statement before issuing authoritative SAI
        // lookups. Invalid owner/role/epoch inputs must consume no broker
        // calls or Fuseki resources.
        const receipt = crypto.randomUUID();
        rdf.assertMutationInput({ ...ctx.params, receipt });
        rdf.validateActor(ctx.params.app);
        const consentRevision = await checkedConsentRevision(ctx, ctx.params.owner, ctx.params.app);
        await assertLiveCollectiveConsent(ctx, {
          principal: ctx.params.owner,
          app: ctx.params.app,
          operation: 'members',
          approvedApps: this.settings.approvedApps
        });
        await update(ctx, rdf.mutateQuery({ ...ctx.params, receipt, consentRevision }));
        const rows = await query(ctx, rdf.readMutationQuery(ctx.params));
        await assertLiveCollectiveConsent(ctx, {
          principal: ctx.params.owner,
          app: ctx.params.app,
          operation: 'members',
          approvedApps: this.settings.approvedApps
        });
        // Confirm THIS mutation by its own receipt and the revision it
        // committed, not by the Group's current epoch: a concurrent valid
        // write (even to another member) may already have advanced the epoch.
        if (
          !Array.isArray(rows) ||
          rows.length !== 1 ||
          getValue(rows[0], 'mutationRevision') !== String(ctx.params.expectedEpoch + 1) ||
          getValue(rows[0], 'role') !== ctx.params.role ||
          getValue(rows[0], 'status') !== ctx.params.status ||
          getValue(rows[0], 'receipt') !== receipt
        ) {
          deny('GROUP_MEMBERSHIP_STALE_EPOCH', 409);
        }
        return {
          groupId: ctx.params.groupId,
          membershipRevision: ctx.params.expectedEpoch + 1,
          member: ctx.params.member,
          role: ctx.params.role,
          status: ctx.params.status
        };
      }
    },
    list: {
      params: {
        groupId: 'string',
        owner: 'string',
        app: 'string',
        cursor: { type: 'string', optional: true },
        limit: 'number|integer|min:1|max:1000',
        grant: { type: 'object', strict: false }
      },
      async handler(this: CollectiveMembershipsServiceThis, ctx: CollectiveMembershipsContext) {
        authenticate(this.settings, ctx.params, 'list');
        await assertLiveCollectiveConsent(ctx, {
          principal: ctx.params.owner,
          app: ctx.params.app,
          operation: 'members',
          approvedApps: this.settings.approvedApps
        });
        const rows = await query(ctx, rdf.listQuery(ctx.params));
        await assertLiveCollectiveConsent(ctx, {
          principal: ctx.params.owner,
          app: ctx.params.app,
          operation: 'members',
          approvedApps: this.settings.approvedApps
        });
        if (!Array.isArray(rows) || rows.length < 1 || rows.length > ctx.params.limit + 1) {
          deny('GROUP_MEMBERSHIP_SNAPSHOT_UNVERIFIED', 503);
        }
        const revision = Number(getValue(rows[0], 'epoch'));
        if (
          !Number.isSafeInteger(revision) ||
          revision < 1 ||
          rows.some(row => Number(getValue(row, 'epoch')) !== revision)
        ) {
          deny('GROUP_MEMBERSHIP_SNAPSHOT_UNVERIFIED', 503);
        }
        const limited = rows.slice(0, ctx.params.limit);
        const actorUris = limited.map(row => rdf.validateActor(getValue(row, 'actor')));
        const roles = limited.map(row => getValue(row, 'role'));
        if (
          roles.some(role => role !== 'owner' && !rdf.ROLES.has(role as string)) ||
          new Set(actorUris).size !== actorUris.length ||
          actorUris.some((uri, i) => i > 0 && uri <= actorUris[i - 1]!)
        ) {
          deny('GROUP_MEMBERSHIP_SNAPSHOT_UNVERIFIED', 503);
        }
        return {
          groupActorUri: null, // Not issued while the G1 actor fuse remains closed.
          groupId: ctx.params.groupId,
          membershipRevision: revision,
          members: limited.map((row, index) => ({
            actorUri: actorUris[index],
            role: roles[index]
          })),
          hasMore: rows.length > ctx.params.limit,
          nextCursor: rows.length > ctx.params.limit ? actorUris[actorUris.length - 1] : null
        };
      }
    }
  },
  _test: { canonicalRequest, authenticate, currentEpoch, PURPOSE, NS }
};

// Moleculer's service loader reads the default export.
export default CollectiveMembershipsService;
