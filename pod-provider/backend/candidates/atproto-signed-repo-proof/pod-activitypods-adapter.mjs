/**
 * NON-ACTIVATED candidate adapter to the REAL ActivityPods per-WebID
 * ControlledContainerMixin and per-username Jena/TDB2 dataset.
 *
 * No public API, no registered Moleculer service and no background scanner.
 * Only disposable, provider-owned integration tests may instantiate this.
 * Every relevant call is indexed or an exact resource read; no Pod/account
 * enumeration, no unbounded fan-out, no DB connections held across I/O.
 */
import crypto from 'node:crypto';
import { cid as contentCid } from './signed-single-record.mjs';
import { buildCanonicalPodAccountLookup, parseCanonicalPodAccount } from './pod-account-lookup.mjs';
import { buildFencedRepoProjectionSparql } from './fuseki-fence.mjs';
import {
  safeIri, consentSubject, readConsentQuery, bootstrapConsentQuery,
  beginRevocationQuery, parseConsentRows
} from './pod-consent-fence.mjs';

const APODS = 'http://activitypods.org/ns/core#';
const INTEROP = 'http://www.w3.org/ns/solid/interop#';
const DID = /^did:plc:[a-z2-7]{24}$/u;
const CID = /^bafyre[a-z2-7]{53}$/u;
const TID = /^[234567abcdefghij][234567abcdefghijklmnopqrstuvwxyz]{12}$/u;
const FENCE = /^[1-9][0-9]{0,18}$/u;
const MAX = 9223372036854775807n;
const MAX_BLOCK_BYTES = 131072;
const BLOCK_GRAPH = '<urn:paper:atproto:repository-blocks>';
const BLOCK_DATA = '<' + APODS + 'repoBlockBase64>';

function deny(code, text) {
  const e = new Error(text);
  e.code = code;
  throw e;
}
function canonicalUrl(value, { fragment = false } = {}) {
  safeIri(value, { httpsOnly: true });
  const u = new URL(value);
  if ((!fragment && u.hash) || u.search || u.username || u.password || u.href !== value) {
    deny('POD_PROJECTION_LOCATION_INVALID', 'Noncanonical user-controlled URI');
  }
  return value;
}
function contained(child, parent) {
  const root = parent.endsWith('/') ? parent : parent + '/';
  return child.startsWith(root) && child.length > root.length;
}
function property(resource, field) {
  const compact = 'interop:' + field;
  const raw = resource?.[compact] ?? resource?.[INTEROP + field];
  return raw;
}
function scalar(raw) {
  if (Array.isArray(raw)) {
    if (raw.length !== 1) return null;
    return scalar(raw[0]);
  }
  if (typeof raw === 'string') return raw;
  if (raw && typeof raw === 'object') {
    return scalar(raw['@id'] ?? raw['@value'] ?? raw.value);
  }
  return null;
}
function containsExactly(values, requested) {
  const entries = Array.isArray(values) ? values : [values];
  return entries.length > 0 && entries.length <= 32 &&
    entries.some(x => scalar(x) === requested);
}
function scope({
  accountId, did, appUri, grantUri, epoch, operation, projectionFence = null,
  rootCid = null, rev = null, generation = null,
  previousRootCid = null, previousRev = null
}) {
  canonicalUrl(accountId);
  canonicalUrl(appUri);
  canonicalUrl(grantUri);
  if (!DID.test(did || '') || typeof epoch !== 'string' ||
      !FENCE.test(epoch) || BigInt(epoch) > MAX ||
      !['bootstrap', 'project', 'revoke'].includes(operation)) {
    deny('POD_PROJECTION_SCOPE_INVALID', 'Invalid protected repository scope');
  }
  if (operation === 'project') {
    if (!CID.test(rootCid || '') || !TID.test(rev || '') ||
        typeof projectionFence !== 'string' || !FENCE.test(projectionFence) ||
        BigInt(projectionFence) > MAX ||
        !Number.isSafeInteger(generation) || generation < 1 ||
        (generation === 1 &&
          (previousRootCid !== null || previousRev !== null)) ||
        (generation > 1 &&
          (!CID.test(previousRootCid || '') ||
           !TID.test(previousRev || '') || previousRev >= rev))) {
      deny('POD_PROJECTION_SCOPE_INVALID',
        'Project authority requires exact signed generation, parent and PG lease fence');
    }
  } else if (projectionFence !== null || rootCid !== null || rev !== null ||
             generation !== null || previousRootCid !== null ||
             previousRev !== null) {
    deny('POD_PROJECTION_SCOPE_INVALID', 'Non-project operations must not carry a repository lease fence');
  }
  return Object.freeze({ accountId, did, appUri, grantUri, epoch, operation,
    projectionFence, rootCid, rev, generation, previousRootCid, previousRev });
}
function checkBinding(binding, location, did) {
  if (!binding || binding.id !== location.resourceUri ||
      binding.canonicalAccountId !== location.accountId ||
      binding.webId !== location.accountId ||
      binding.activityPubActorId !== location.accountId ||
      binding.atprotoDid !== did || binding.atprotoManaged !== true ||
      binding.atprotoSource !== 'local' || binding.status !== 'active') {
    deny('POD_PROJECTION_IDENTITY_DRIFT', 'Canonical LDP identity association differs');
  }
}
function checkProjected(binding, expected, projectionFence) {
  checkBinding(binding, expected.location, expected.did);
  if (binding.repoInitialized !== true ||
      binding.repoRootCid !== expected.rootCid ||
      binding.repoRev !== expected.rev ||
      binding.repoProjectionFence !== projectionFence) {
    deny('POD_PROJECTION_READBACK_MISMATCH', 'Protected LDP read-back does not match CAS');
  }
}
function grantResource(result, resourceUri) {
  if (!result || (result.id || result['@id']) !== resourceUri) {
    deny('POD_PROJECTION_SAI_INVALID', 'SAI grant resource was not the exact requested record');
  }
  return result;
}

/**
 * The issuer of 'operationTickets' stays in trusted provider code. 'call'
 * invokes actual ActivityPods Moleculer actions with fresh, independently
 * verified credentials, rather than trusting inherited ctx.meta.
 *
 * `epoch` here is the current SAI consent revision; `projectionFence` is
 * the independently increasing PostgreSQL recovery lease_epoch. These are
 * distinct: a crashed worker may retry with a higher PG fence while the
 * same SAI grant remains authorized at the original consent revision.
 *
 * The expectedRepoShapeTree must be an explicitly configured, installed
 * per-app SAI DataGrant shape; it is NOT inferred from arbitrary input.
 * The adapter is deliberately test-only until the real SAI mutation hooks
 * cover every grant replacement/revocation path.
 */
export function createPodActivityPodsProjection({
  call, operationTickets, expectedIssuer, expectedRepoShapeTree,
  graphUri = null, fixtureOnly = false, now = Date.now
} = {}) {
  const enabled = fixtureOnly === true &&
    process.env.ATPROTO_REPO_FUSEKI_PROOF_DISPOSABLE === 'confirmed' &&
    process.env.NODE_ENV !== 'production';
  if (!enabled) {
    const closed = async () => deny('POD_PROJECTION_NOT_RELEASED', 'Per-Pod repository writer is not released');
    return Object.freeze({ locate: closed, bootstrapConsent: closed, project: closed, revoke: closed, check: closed,
      openRepositoryBlocks: closed });
  }
  if (typeof call !== 'function' || !operationTickets ||
      typeof operationTickets.verify !== 'function' ||
      typeof expectedIssuer !== 'string' || !expectedIssuer ||
      typeof expectedRepoShapeTree !== 'string') {
    deny('POD_PROJECTION_CONFIG_INVALID', 'Trusted provider/OIDC/SAI configuration required');
  }
  canonicalUrl(expectedIssuer);
  safeIri(expectedRepoShapeTree, { httpsOnly: true });
  if (graphUri !== null) safeIri(graphUri);

  const invoke = (name, params) => call(name, params, { timeout: 5000 });

  async function locate(accountId) {
    canonicalUrl(accountId);
    // Upstream SemApps auth.account.findByWebId wraps an unbounded
    // CONSTRUCT+JSON-LD framing query. Use one selective, LIMIT 2 SPARQL
    // query instead, with collision rejection and a strict owner URI.
    // Solid storage creates the per-user dataset as username.
    const accountRows = await invoke('triplestore.query', {
      dataset: 'settings', webId: 'system',
      query: buildCanonicalPodAccountLookup(accountId)
    });
    const account = parseCanonicalPodAccount(accountRows, accountId);
    const dataset = account.username;
    const [storageRoot, containerUri] = await Promise.all([
      invoke('solid-storage.getUrl', { webId: accountId }),
      invoke('identitybindings.getContainerUri', { webId: accountId })
    ]);
    canonicalUrl(storageRoot);
    canonicalUrl(containerUri);
    if (!contained(containerUri, storageRoot) ||
        new URL(storageRoot).origin !== new URL(accountId).origin ||
        new URL(containerUri).origin !== new URL(accountId).origin) {
      deny('POD_PROJECTION_LOCATION_INVALID', 'LDP binding is not contained in the owner Pod');
    }
    const slug = 'atproto-' + crypto.createHash('sha256').update(accountId).digest('hex').slice(0, 24);
    const resourceUri = containerUri.replace(/\/?$/u, '/') + slug;
    if (!contained(resourceUri, containerUri)) {
      deny('POD_PROJECTION_LOCATION_INVALID', 'Canonical protected binding location invalid');
    }
    const exists = await invoke('triplestore.dataset.exist', { dataset });
    if (exists !== true) {
      deny('POD_PROJECTION_DATASET_MISSING', 'Canonical per-Pod dataset does not exist');
    }
    return Object.freeze({ accountId, dataset, storageRoot, containerUri, resourceUri });
  }

  async function oidc(token, accountId, appUri) {
    if (typeof token !== 'string' || token.length > 8192 || !token) {
      deny('POD_PROJECTION_OIDC_INVALID', 'Missing OIDC token');
    }
    // Existing jwk.verifyToken validates JWT cryptographic signature and time
    // but not audience/issuer: enforce them here, together with session
    // freshness. Neither ctx.meta.webId nor ctx.meta.impersonatedUser is proof.
    const verified = await invoke('jwk.verifyToken', { token });
    const time = Math.floor(now() / 1000);
    // Solid-OIDC tokens must include BOTH the client and the "solid"
    // audience. An app-only ID token is not a conformant Solid-OIDC ID token.
    // An independently verified DPoP request is still required before live
    // activation; the cnf claim alone is not proof of possession.
    const audiences = verified?.aud;
    const audienceOk = Array.isArray(audiences) &&
      audiences.length >= 2 && audiences.length <= 8 &&
      audiences.every(x => typeof x === 'string' && x.length > 0) &&
      new Set(audiences).size === audiences.length &&
      audiences.includes(appUri) && audiences.includes('solid');
    const boundKeyOk = typeof verified?.cnf?.jkt === 'string' &&
      /^[A-Za-z0-9_-]{43}$/u.test(verified.cnf.jkt);
    if (!verified || verified.iss !== expectedIssuer || !audienceOk ||
        verified.azp !== appUri || verified.webid !== accountId ||
        typeof verified.sub !== 'string' || !verified.sub ||
        !boundKeyOk ||
        !Number.isInteger(verified.iat) || !Number.isInteger(verified.exp) ||
        verified.iat > time + 5 || verified.iat < time - 300 ||
        verified.exp <= time) {
      deny('POD_PROJECTION_OIDC_INVALID', 'Solid-OIDC application/subject/audience mismatch');
    }
    return true;
  }

  async function sai(location, appUri, grantUri) {
    const grantContainer = await invoke('access-grants.getContainerUri', { webId: location.accountId });
    canonicalUrl(grantContainer);
    if (!contained(grantUri, grantContainer) ||
        !contained(grantContainer, location.storageRoot)) {
      deny('POD_PROJECTION_SAI_INVALID', 'Grant does not belong to this Pod');
    }
    const grant = grantResource(await invoke('access-grants.get', {
      resourceUri: grantUri, webId: 'system'
    }), grantUri);
    if (scalar(property(grant, 'grantedBy')) !== location.accountId ||
        scalar(property(grant, 'grantee')) !== appUri) {
      deny('POD_PROJECTION_SAI_INVALID', 'AccessGrant owner or application mismatch');
    }
    const data = property(grant, 'hasDataGrant');
    const links = Array.isArray(data) ? data : [data];
    if (links.length !== 1) {
      deny('POD_PROJECTION_SAI_INVALID', 'Require exactly one scoped DataGrant for this operation');
    }
    const dataGrantUri = scalar(links[0]);
    canonicalUrl(dataGrantUri);
    const dataContainer = await invoke('data-grants.getContainerUri', { webId: location.accountId });
    canonicalUrl(dataContainer);
    if (!contained(dataGrantUri, dataContainer) ||
        !contained(dataContainer, location.storageRoot)) {
      deny('POD_PROJECTION_SAI_INVALID', 'DataGrant is not owner-scoped');
    }
    const dataGrant = grantResource(await invoke('data-grants.get', {
      resourceUri: dataGrantUri, webId: 'system'
    }), dataGrantUri);
    if (scalar(property(dataGrant, 'dataOwner')) !== location.accountId ||
        scalar(property(dataGrant, 'grantee')) !== appUri ||
        scalar(property(dataGrant, 'registeredShapeTree')) !== expectedRepoShapeTree ||
        !containsExactly(property(dataGrant, 'accessMode'), 'acl:Write') &&
        !containsExactly(property(dataGrant, 'accessMode'), 'http://www.w3.org/ns/auth/acl#Write')) {
      deny('POD_PROJECTION_SAI_INVALID', 'Missing current SAI scope, owner or write grant');
    }
    return true;
  }

  async function consent(location, appUri, grantUri) {
    const subjectUri = consentSubject(location.accountId, appUri);
    const rows = await invoke('triplestore.query', {
      dataset: location.dataset, webId: 'system',
      query: readConsentQuery({ subjectUri, graphUri })
    });
    return { ...parseConsentRows(rows, { grantUri }), subjectUri };
  }
  function authorize(ticket, s) {
    operationTickets.verify(ticket, s);
  }
  async function binding(location, did) {
    const value = await invoke('identitybindings.getByCanonicalAccountId', {
      canonicalAccountId: location.accountId
    });
    checkBinding(value, location, did);
    return value;
  }
  // Only trusted provider code may open this storage handle. It stages
  // immutable blocks. The signer and authorized head publication stay separate.
  async function openRepositoryBlocks({ accountId, did }) {
    if (!DID.test(did || '')) deny('POD_BLOCK_SCOPE_INVALID', 'Invalid repository DID');
    const location = await locate(accountId);
    await binding(location, did);
    function subject(blockCid) {
      if (!CID.test(blockCid || '')) deny('POD_BLOCK_CID_INVALID', 'Invalid repository block CID');
      return safeIri(location.resourceUri + '/blocks/' + did + '/' + blockCid, { httpsOnly: true });
    }
    async function checkedBytes(blockCid, raw) {
      if (!(raw instanceof Uint8Array) || !raw.byteLength || raw.byteLength > MAX_BLOCK_BYTES) {
        deny('POD_BLOCK_BYTES_INVALID', 'Repository block exceeds byte limits or is empty');
      }
      const bytes = Buffer.from(raw);
      if ((await contentCid(bytes)).toString() !== blockCid) {
        deny('POD_BLOCK_BYTES_INVALID', 'Repository block does not match its CID');
      }
      return bytes;
    }
    async function read(blockCid) {
      const block = subject(blockCid);
      const rows = await invoke('triplestore.query', {
        dataset: location.dataset, webId: 'system',
        query: 'SELECT ?data WHERE { GRAPH ' + BLOCK_GRAPH + ' { ' +
          block + ' ' + BLOCK_DATA + ' ?data } } LIMIT 2'
      });
      if (Array.isArray(rows) && rows.length === 0) return null;
      const encoded = rows?.[0]?.data?.value;
      if (!Array.isArray(rows) || rows.length !== 1 || typeof encoded !== 'string' ||
          encoded.length > 4 * Math.ceil(MAX_BLOCK_BYTES / 3)) {
        deny('POD_BLOCK_READ_UNVERIFIED', 'Repository block storage returned malformed data');
      }
      const bytes = Buffer.from(encoded, 'base64');
      if (bytes.toString('base64') !== encoded) {
        deny('POD_BLOCK_READ_UNVERIFIED', 'Repository block encoding is not canonical');
      }
      return checkedBytes(blockCid, bytes);
    }
    async function put(blockCid, raw) {
      const block = subject(blockCid);
      const bytes = await checkedBytes(blockCid, raw);
      const match = block + ' ' + BLOCK_DATA;
      await invoke('triplestore.update', {
        dataset: location.dataset, webId: 'system',
        query: 'INSERT { GRAPH ' + BLOCK_GRAPH + ' { ' + match + ' "' + bytes.toString('base64') +
          '" } } WHERE { FILTER NOT EXISTS { GRAPH ' + BLOCK_GRAPH + ' { ' + match + ' ?prior } } }'
      });
      const durable = await read(blockCid);
      if (!durable?.equals(bytes)) {
        deny('POD_BLOCK_READ_UNVERIFIED', 'Repository block did not persist');
      }
    }
    return Object.freeze({ read, put });
  }
  async function bootstrapConsent({ accountId, did, appUri, grantUri, epoch, ticket, oidcToken }) {
    const s = scope({ accountId, did, appUri, grantUri, epoch, operation: 'bootstrap' });
    if (epoch !== '1') deny('POD_CONSENT_INVALID', 'Consent bootstrap requires epoch 1');
    authorize(ticket, s);
    const location = await locate(accountId);
    await oidc(oidcToken, accountId, appUri);
    await sai(location, appUri, grantUri);
    await binding(location, did);
    const subjectUri = consentSubject(accountId, appUri);
    await invoke('triplestore.update', {
      dataset: location.dataset, webId: 'system',
      query: bootstrapConsentQuery({ subjectUri, grantUri, graphUri })
    });
    const readback = await consent(location, appUri, grantUri);
    if (readback.status !== 'active' || readback.revision !== '1') {
      deny('POD_CONSENT_CONFLICT', 'Consent bootstrap was rejected or has been revoked');
    }
    await sai(location, appUri, grantUri);
    return Object.freeze({ accountId, status: 'active', epoch: '1' });
  }
  async function project({
    accountId, did, appUri, grantUri, epoch, projectionFence, ticket,
    oidcToken, rootCid, rev, generation, previousRootCid = null,
    previousRev = null
  }) {
    const s = scope({ accountId, did, appUri, grantUri, epoch, operation: 'project',
      projectionFence, rootCid, rev, generation, previousRootCid, previousRev });
    authorize(ticket, s);
    const location = await locate(accountId);
    await oidc(oidcToken, accountId, appUri);
    await sai(location, appUri, grantUri);
    await binding(location, did);
    const prior = await consent(location, appUri, grantUri);
    if (prior.status !== 'active' || prior.revision !== epoch) {
      deny('POD_CONSENT_NOT_ACTIVE', 'Grant is revoked or revision changed');
    }
    await invoke('triplestore.update', {
      dataset: location.dataset, webId: 'system',
      query: buildFencedRepoProjectionSparql({
        resourceUri: location.resourceUri, graphUri,
        accountId, did, rootCid, rev, fence: projectionFence,
        expectedPreviousRootCid: previousRootCid,
        expectedPreviousRev: previousRev,
        consentFence: { subjectUri: prior.subjectUri, grantUri, revision: epoch }
      })
    });
    // Never trust Fuseki HTTP 2xx as CAS success: LDP read-back must match,
    // the durable consent must still be active and the SAI grant still exist.
    checkProjected(await binding(location, did), { location, did, rootCid, rev }, projectionFence);
    const after = await consent(location, appUri, grantUri);
    if (after.status !== 'active' || after.revision !== epoch) {
      deny('POD_CONSENT_NOT_ACTIVE', 'Revoked SAI grant after RDF write');
    }
    await sai(location, appUri, grantUri);
    await oidc(oidcToken, accountId, appUri);
    return Object.freeze({ projected: true, accountId, did, rootCid, rev,
      consentRevision: epoch, projectionFence });
  }
  async function revoke({ accountId, did, appUri, grantUri, epoch, ticket }) {
    const s = scope({ accountId, did, appUri, grantUri, epoch, operation: 'revoke' });
    authorize(ticket, s);
    const location = await locate(accountId);
    // Revocation must NEVER depend on an active/valid user token or an already
    // removed SAI record. This is intended for the trusted SAI *pre-delete*
    // lifecycle hook; a failure must block that mutation rather than regrant.
    const before = await consent(location, appUri, grantUri);
    if (before.status !== 'active' || before.revision !== epoch) {
      deny('POD_CONSENT_NOT_ACTIVE', 'Consent already blocked or concurrently revised');
    }
    await invoke('triplestore.update', {
      dataset: location.dataset, webId: 'system',
      query: beginRevocationQuery({
        subjectUri: before.subjectUri, grantUri, revision: epoch, graphUri
      })
    });
    const after = await consent(location, appUri, grantUri);
    if (after.status !== 'blocked' || after.revision !== String(BigInt(epoch) + 1n)) {
      deny('POD_CONSENT_REVOKE_UNVERIFIED', 'Revocation fence did not persist');
    }
    return Object.freeze({ revoked: true, accountId, epoch: after.revision });
  }
  async function check({
    accountId, did, appUri, grantUri, epoch, projectionFence, oidcToken,
    rootCid, rev, generation, previousRootCid = null, previousRev = null
  }) {
    scope({ accountId, did, appUri, grantUri, epoch, operation: 'project',
      projectionFence, rootCid, rev, generation, previousRootCid, previousRev });
    const location = await locate(accountId);
    await oidc(oidcToken, accountId, appUri);
    await sai(location, appUri, grantUri);
    checkProjected(await binding(location, did), { location, did, rootCid, rev }, projectionFence);
    const active = await consent(location, appUri, grantUri);
    if (active.status !== 'active' || active.revision !== epoch) {
      deny('POD_CONSENT_NOT_ACTIVE', 'Revoked grant cannot imply repository readiness');
    }
    // RDF+SAI acceptance is not repository readiness: the PG18 saga must
    // also independently verify the signed CAR/MST/DID key, native outbox
    // and durable recovered lease at the exact head. Do not expose a
    // misleading ready:true result from this independent adapter.
    return Object.freeze({ projectionVerified: true, accountId, did,
      consentRevision: epoch, projectionFence });
  }
  return Object.freeze({ locate, bootstrapConsent, project, revoke, check, openRepositoryBlocks });
}
