/**
 * Provider-authoritative provisioning work lease.
 *
 * This module DOES NOT invoke external key/DID issuers or advance the Group
 * lifecycle. It fences an exclusive provisioning attempt in durable TDB2 RDF,
 * with short leases, atomic compare/replace, renewal and safe expiry recovery.
 *
 * No HTTP route, disabled by default. A future isolated provider worker issuer
 * MUST sign lease requests and must never expose its signing key to applications.
 */
import crypto from 'node:crypto';
import { CONSENT_BRIDGE_RELEASED } from './utils/collective-release-gate.mts';
import moleculer from 'moleculer';
import { WORKER_ID_PATTERN, hashLeaseToken } from './utils/collective-worker-lease.mts';

/** A provider worker's signed request for a lease operation. */
interface WorkerGrant {
  purpose?: unknown;
  operation?: unknown;
  groupId?: unknown;
  workerId?: unknown;
  tokenHash?: unknown;
  issuedAt?: unknown;
  expiresAt?: unknown;
  mac?: string;
}
/** A stored lease, as _load reads it ({} when the reservation holds none). */
interface StoredLease {
  owner?: string;
  hash?: string;
  until?: number;
  epoch?: string;
}
/** A row of a SPARQL SELECT answer. */
type SparqlRow = Record<string, unknown> | null | undefined;
/** The parameters of the actions. */
interface ProvisioningLeasesParams {
  canonicalGroupId: string;
  workerId: string;
  leaseToken: string;
  workerGrant: WorkerGrant;
}
/** The parts of a Moleculer Context the actions and the method use. */
interface ProvisioningLeasesContext {
  params: ProvisioningLeasesParams;
  call: <T = unknown>(action: string, params: object) => Promise<T>;
}
/** The parts of the service the actions use. */
interface ProvisioningLeasesServiceThis {
  settings: { enabled: boolean; secret: string; ttlMs: number };
  _load: (ctx: ProvisioningLeasesContext, id: string) => Promise<StoredLease | null>;
}

const { MoleculerError } = moleculer.Errors;

const NS = 'http://activitypods.org/ns/core#';
const PREFIX = 'urn:apods:collective:';
const PURPOSE = 'provider.collective.worker.lease.v1';
const ID = /^cg_[a-f0-9]{32}$/u;
const HASH = /^[a-f0-9]{64}$/u;
const LEASE_TTL_MS = 30000;

function fail(code: string, status = 403): never {
  throw new MoleculerError(code, status, code);
}
function mac(secret: string, fields: unknown[]) {
  return crypto.createHmac('sha256', secret).update(JSON.stringify(fields)).digest('hex');
}
function literal(value: unknown) {
  return JSON.stringify(String(value));
}
function unpack(row: SparqlRow, field: string) {
  const x = row?.[field] as string | { value?: unknown } | undefined;
  return typeof x === 'string' ? x : typeof x?.value === 'string' ? x.value : null;
}
function validateInputs(
  { canonicalGroupId, workerId }: { canonicalGroupId: unknown; workerId: unknown },
  secret: string
) {
  if (!secret || Buffer.byteLength(secret) < 32) fail('COLLECTIVE_WORKER_LEASE_DISABLED', 503);
  if (typeof canonicalGroupId !== 'string' || !ID.test(canonicalGroupId)) fail('COLLECTIVE_INVALID_ID', 400);
  if (typeof workerId !== 'string' || !WORKER_ID_PATTERN.test(workerId)) fail('COLLECTIVE_INVALID_WORKER', 400);
}
function assertGrant(
  grant: WorkerGrant | null | undefined,
  secret: string,
  action: string,
  groupId: string,
  workerId: string,
  tokenHash = '',
  now = Date.now()
) {
  if (
    !grant ||
    grant.purpose !== PURPOSE ||
    grant.operation !== action ||
    grant.groupId !== groupId ||
    grant.workerId !== workerId ||
    grant.tokenHash !== tokenHash ||
    !Number.isSafeInteger(grant.issuedAt) ||
    !Number.isSafeInteger(grant.expiresAt) ||
    (grant.issuedAt as number) > now + 10000 ||
    (grant.expiresAt as number) < now ||
    (grant.expiresAt as number) - (grant.issuedAt as number) > 60000 ||
    !HASH.test(grant.mac || '')
  ) {
    fail('COLLECTIVE_WORKER_UNAUTHORIZED');
  }
  const fields = [PURPOSE, action, groupId, workerId, tokenHash, grant!.issuedAt, grant!.expiresAt];
  const expected = mac(secret, fields);
  if (!crypto.timingSafeEqual(Buffer.from(grant!.mac!, 'ascii'), Buffer.from(expected, 'ascii'))) {
    fail('COLLECTIVE_WORKER_UNAUTHORIZED');
  }
}
function requireTokenHash(token: unknown) {
  const hash = hashLeaseToken(token);
  if (!hash) fail('COLLECTIVE_INVALID_LEASE_TOKEN', 400);
  return hash!;
}
function subject(id: string) {
  return '<' + PREFIX + id + '>';
}

export const CollectiveProvisioningLeasesService = {
  name: 'collective-provisioning-leases',
  settings: {
    enabled:
      CONSENT_BRIDGE_RELEASED &&
      process.env.PROVIDER_COLLECTIVES_CONSENT_BRIDGE_ENABLED === 'true' &&
      process.env.PROVIDER_COLLECTIVES_RESERVATIONS_ENABLED === 'true' &&
      process.env.PROVIDER_COLLECTIVES_WORKER_LEASES_ENABLED === 'true',
    secret: process.env.PROVIDER_COLLECTIVES_WORKER_SECRET || '',
    ttlMs: LEASE_TTL_MS
  },
  actions: {
    claim: {
      params: { canonicalGroupId: 'string', workerId: 'string', workerGrant: { type: 'object', strict: false } },
      async handler(this: ProvisioningLeasesServiceThis, ctx: ProvisioningLeasesContext) {
        if (!this.settings.enabled) fail('COLLECTIVE_WORKER_LEASE_DISABLED', 503);
        const { canonicalGroupId: id, workerId } = ctx.params;
        validateInputs(ctx.params, this.settings.secret);
        assertGrant(ctx.params.workerGrant, this.settings.secret, 'claim', id, workerId);
        const token = crypto.randomBytes(32).toString('base64url');
        const tokenHash = requireTokenHash(token);
        const epoch = crypto.randomUUID();
        const now = Date.now();
        const until = now + this.settings.ttlMs;
        const s = subject(id);
        const query =
          'PREFIX apods: <' +
          NS +
          '>\nPREFIX xsd: <http://www.w3.org/2001/XMLSchema#>\n' +
          'DELETE { ' +
          s +
          ' apods:collectiveLeaseOwner ?oldOwner ; ' +
          'apods:collectiveLeaseHash ?oldHash ; apods:collectiveLeaseUntil ?oldUntil ; ' +
          'apods:collectiveLeaseEpoch ?oldEpoch . }\n' +
          'INSERT { ' +
          s +
          ' apods:collectiveLeaseOwner ' +
          literal(workerId) +
          ' ; ' +
          'apods:collectiveLeaseHash ' +
          literal(tokenHash) +
          ' ; ' +
          'apods:collectiveLeaseUntil ' +
          literal(until) +
          ' ; ' +
          'apods:collectiveLeaseEpoch ' +
          literal(epoch) +
          ' . }\n' +
          'WHERE { ' +
          s +
          ' a apods:CollectiveReservationV1 ; apods:collectiveStage ?stage . ' +
          'FILTER(?stage IN ("reserved", "ap-key-pending", "did-pending")) ' +
          'OPTIONAL { ' +
          s +
          ' apods:collectiveLeaseOwner ?oldOwner . } ' +
          'OPTIONAL { ' +
          s +
          ' apods:collectiveLeaseHash ?oldHash . } ' +
          'OPTIONAL { ' +
          s +
          ' apods:collectiveLeaseUntil ?oldUntil . } ' +
          'OPTIONAL { ' +
          s +
          ' apods:collectiveLeaseEpoch ?oldEpoch . } ' +
          'FILTER((!BOUND(?oldOwner) && !BOUND(?oldHash) && !BOUND(?oldUntil) && !BOUND(?oldEpoch)) || ' +
          '(BOUND(?oldOwner) && BOUND(?oldHash) && BOUND(?oldUntil) && BOUND(?oldEpoch) && ' +
          'xsd:integer(?oldUntil) < ' +
          now +
          ')) }';
        await ctx.call('triplestore.update', { dataset: 'settings', webId: 'system', query });
        const after = await this._load(ctx, id);
        if (
          !after ||
          after.owner !== workerId ||
          after.hash !== tokenHash ||
          after.epoch !== epoch ||
          after.until !== until
        )
          fail('COLLECTIVE_LEASE_UNAVAILABLE', 409);
        return { canonicalGroupId: id, workerId, leaseToken: token, epoch, expiresAt: until };
      }
    },

    renew: {
      params: {
        canonicalGroupId: 'string',
        workerId: 'string',
        leaseToken: 'string',
        workerGrant: { type: 'object', strict: false }
      },
      async handler(this: ProvisioningLeasesServiceThis, ctx: ProvisioningLeasesContext) {
        if (!this.settings.enabled) fail('COLLECTIVE_WORKER_LEASE_DISABLED', 503);
        const { canonicalGroupId: id, workerId, leaseToken } = ctx.params;
        validateInputs(ctx.params, this.settings.secret);
        const tokenHash = requireTokenHash(leaseToken);
        assertGrant(ctx.params.workerGrant, this.settings.secret, 'renew', id, workerId, tokenHash);
        const before = await this._load(ctx, id);
        const now = Date.now();
        if (!before || before.owner !== workerId || before.hash !== tokenHash || before.until! <= now || !before.epoch)
          fail('COLLECTIVE_LEASE_UNAVAILABLE', 409);
        const until = now + this.settings.ttlMs;
        const s = subject(id);
        const query =
          'PREFIX apods: <' +
          NS +
          '>\nPREFIX xsd: <http://www.w3.org/2001/XMLSchema#>\n' +
          'DELETE { ' +
          s +
          ' apods:collectiveLeaseUntil ' +
          literal(before.until) +
          ' . }\n' +
          'INSERT { ' +
          s +
          ' apods:collectiveLeaseUntil ' +
          literal(until) +
          ' . }\n' +
          'WHERE { ' +
          s +
          ' apods:collectiveLeaseOwner ' +
          literal(workerId) +
          ' ; apods:collectiveLeaseHash ' +
          literal(tokenHash) +
          ' ; apods:collectiveLeaseEpoch ' +
          literal(before.epoch) +
          ' ; apods:collectiveLeaseUntil ' +
          literal(before.until) +
          ' . ' +
          'FILTER(xsd:integer(' +
          literal(before.until) +
          ') > ' +
          now +
          ' && ' +
          until +
          ' > ' +
          before.until +
          ') }';
        await ctx.call('triplestore.update', { dataset: 'settings', webId: 'system', query });
        const after = await this._load(ctx, id);
        if (
          !after ||
          after.owner !== workerId ||
          after.hash !== tokenHash ||
          after.epoch !== before.epoch ||
          after.until !== until
        )
          fail('COLLECTIVE_LEASE_UNAVAILABLE', 409);
        return { canonicalGroupId: id, workerId, epoch: after.epoch, expiresAt: until };
      }
    },

    release: {
      params: {
        canonicalGroupId: 'string',
        workerId: 'string',
        leaseToken: 'string',
        workerGrant: { type: 'object', strict: false }
      },
      async handler(this: ProvisioningLeasesServiceThis, ctx: ProvisioningLeasesContext) {
        if (!this.settings.enabled) fail('COLLECTIVE_WORKER_LEASE_DISABLED', 503);
        const { canonicalGroupId: id, workerId, leaseToken } = ctx.params;
        validateInputs(ctx.params, this.settings.secret);
        const tokenHash = requireTokenHash(leaseToken);
        assertGrant(ctx.params.workerGrant, this.settings.secret, 'release', id, workerId, tokenHash);
        const before = await this._load(ctx, id);
        if (!before || before.owner !== workerId || before.hash !== tokenHash) {
          fail('COLLECTIVE_LEASE_UNAVAILABLE', 409);
        }
        const s = subject(id);
        const query =
          'PREFIX apods: <' +
          NS +
          '>\nDELETE { ' +
          s +
          ' apods:collectiveLeaseOwner ' +
          literal(workerId) +
          ' ; apods:collectiveLeaseHash ' +
          literal(tokenHash) +
          ' ; apods:collectiveLeaseUntil ' +
          literal(before.until) +
          ' ; apods:collectiveLeaseEpoch ' +
          literal(before.epoch) +
          ' . }\n' +
          'WHERE { ' +
          s +
          ' apods:collectiveLeaseOwner ' +
          literal(workerId) +
          ' ; apods:collectiveLeaseHash ' +
          literal(tokenHash) +
          ' ; apods:collectiveLeaseUntil ' +
          literal(before.until) +
          ' ; apods:collectiveLeaseEpoch ' +
          literal(before.epoch) +
          ' . }';
        await ctx.call('triplestore.update', { dataset: 'settings', webId: 'system', query });
        const after = await this._load(ctx, id);
        if (after?.hash === tokenHash) fail('COLLECTIVE_LEASE_UNAVAILABLE', 409);
        return { released: true };
      }
    }
  },

  methods: {
    async _load(ctx: ProvisioningLeasesContext, id: string): Promise<StoredLease | null> {
      const s = subject(id);
      const rows = await ctx.call<SparqlRow[]>('triplestore.query', {
        dataset: 'settings',
        webId: 'system',
        query:
          'PREFIX apods: <' +
          NS +
          '>\n' +
          'SELECT ?owner ?hash ?until ?epoch WHERE { ' +
          s +
          ' a apods:CollectiveReservationV1 . OPTIONAL { ' +
          s +
          ' apods:collectiveLeaseOwner ?owner ; apods:collectiveLeaseHash ?hash ; ' +
          'apods:collectiveLeaseUntil ?until ; apods:collectiveLeaseEpoch ?epoch . } }\nLIMIT 2'
      });
      if (!Array.isArray(rows) || !rows.length) return null;
      if (rows.length !== 1) fail('COLLECTIVE_CORRUPT_LEASE', 500);
      const row = rows[0]!;
      const owner = unpack(row, 'owner');
      const hash = unpack(row, 'hash');
      const untilRaw = unpack(row, 'until');
      const epoch = unpack(row, 'epoch');
      if (!owner && !hash && !untilRaw && !epoch) return {};
      const until = Number(untilRaw);
      if (!owner || !hash || !HASH.test(hash) || !epoch || !Number.isSafeInteger(until) || until < 1)
        fail('COLLECTIVE_CORRUPT_LEASE', 500);
      return { owner, hash, until, epoch };
    }
  }
};

// Moleculer's service loader reads the default export.
export default CollectiveProvisioningLeasesService;
