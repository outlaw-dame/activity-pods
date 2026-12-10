import { createRequire } from 'node:module';
import moleculer from 'moleculer';
import { getProviderAtprotoPgAuthority } from '../../utils/atproto-canonical-pg-authority.mts';
import type { CanonicalAtprotoPgAuthority } from '../../utils/atproto-canonical-pg-authority.mts';

const { MoleculerError } = moleculer.Errors;
// The candidates' Pod account lookup and consent fence are still CommonJS.
const require = createRequire(import.meta.url);
const {
  buildCanonicalPodAccountLookup, parseCanonicalPodAccount
} = require('../../candidates/atproto-signed-repo-proof/pod-account-lookup.cjs') as {
  buildCanonicalPodAccountLookup: (accountId: string) => string;
  parseCanonicalPodAccount: (rows: unknown, accountId: string) => { username: string };
};
const {
  safeIri, safeEpoch, consentSubject, readConsentQuery,
  beginRevocationQuery, parseConsentRows
} = require('../../candidates/atproto-signed-repo-proof/pod-consent-fence.cjs') as {
  safeIri: (raw: unknown, options?: { httpsOnly?: boolean }) => unknown;
  safeEpoch: (raw: unknown) => unknown;
  consentSubject: (accountId: string, appUri: string) => string;
  readConsentQuery: (input: { subjectUri: string }) => string;
  beginRevocationQuery: (input: { subjectUri: string; grantUri: string; revision: string }) => string;
  parseConsentRows: (rows: unknown, input: { grantUri: string }) => ConsentState;
};

/** A consent record, as the canonical PostgreSQL authority or the Pod's RDF consent rows answer it. */
interface ConsentState {
  grantUri?: string;
  state?: string;
  status?: string;
  revision: string;
}
/** A SAI grant or authorization resource, as JSON-LD. */
type SaiResource = Record<string, unknown>;
/** The parts of a Moleculer Context the fence uses. */
export interface SaiMutationContext {
  meta?: { webId?: unknown; impersonatedUser?: unknown } | null;
  params?: { resourceUri?: unknown; containerUri?: unknown } | null;
  call: (action: string, params: Record<string, unknown>, opts: { timeout: number }) => Promise<unknown>;
}
/** What the fence did. */
export interface SaiMutationResult {
  checked: boolean;
  present?: boolean;
  blocked?: boolean;
  pending?: boolean;
}

const INTEROP = 'http://www.w3.org/ns/solid/interop#';
const ALLOWED_KINDS = new Set([
  'access-authorizations', 'data-authorizations', 'access-grants', 'data-grants'
]);

function deny(type: string, cause?: unknown): never {
  throw new MoleculerError(
    'The ATProto consent change could not be safely recorded',
    503, type,
    cause ? { reason: cause } : undefined
  );
}

function scalar(value: unknown): string | null {
  if (Array.isArray(value)) return value.length === 1 ? scalar(value[0]) : null;
  if (typeof value === 'string') return value;
  if (value && typeof value === 'object') return scalar((value as SaiResource)['@id'] ??
    (value as SaiResource)['@value'] ?? (value as SaiResource).value);
  return null;
}

export function claim(resource: unknown, property: string): string | null {
  if (!resource || typeof resource !== 'object') return null;
  const aliases = ['interop:' + property, INTEROP + property];
  const present = aliases.filter(key => Object.prototype.hasOwnProperty.call(resource, key));
  if (present.length !== 1) return null;
  return scalar((resource as SaiResource)[present[0] as string]);
}

// The approved-app configuration is small and rarely changes. Avoid parsing
// it and allocating a new Set for every SAI grant action. Hold only the most
// recent value so configuration reloads cannot accumulate cache entries.
let cachedApprovedApps: { raw: string; apps: Set<string> } | null = null;
function approvedApps(): Set<string> {
  const raw = process.env.APODS_ATPROTO_SAI_FENCED_APPS || '';
  if (cachedApprovedApps?.raw === raw) return cachedApprovedApps.apps;
  if (raw.length > 8192) deny('ATPROTO_SAI_FENCE_CONFIG_INVALID');
  const apps = raw.split(',').map(app => app.trim()).filter(Boolean);
  if (!apps.length || apps.length > 32 || new Set(apps).size !== apps.length) {
    deny('ATPROTO_SAI_FENCE_CONFIG_INVALID');
  }
  for (const app of apps) {
    try {
      safeIri(app, { httpsOnly: true });
      const uri = new URL(app);
      if (uri.search || uri.hash || uri.href !== app) throw Error('Invalid app');
    } catch {
      deny('ATPROTO_SAI_FENCE_CONFIG_INVALID');
    }
  }
  const verified = new Set(apps);
  cachedApprovedApps = { raw, apps: verified };
  return verified;
}

// Classify the grantee before any managed-repository identity rules apply.
// Only apps in the approved set are fenced; every other SAI grant keeps its
// existing path, including http development apps and app IDs with a fragment
// or query. An unreadable or ambiguous grantee cannot be classified, so it
// still fails closed.
function granteeOf(kind: string, resource: unknown): string {
  if (!ALLOWED_KINDS.has(kind)) deny('ATPROTO_SAI_FENCE_KIND_INVALID');
  const app = claim(resource, 'grantee');
  if (!app) deny('ATPROTO_SAI_FENCE_IDENTITY_INVALID');
  return app;
}

export function bindingIdentity(kind: string, resource: unknown): { owner: string; app: string } {
  const app = granteeOf(kind, resource);
  const ownerKey = kind.startsWith('access-') ? 'grantedBy' : 'dataOwner';
  const owner = claim(resource, ownerKey);
  if (!owner) deny('ATPROTO_SAI_FENCE_IDENTITY_INVALID');
  safeIri(owner, { httpsOnly: true });
  safeIri(app, { httpsOnly: true });
  if (new URL(owner).hash || new URL(app).hash || new URL(owner).search ||
      new URL(app).search) deny('ATPROTO_SAI_FENCE_IDENTITY_INVALID');
  return { owner, app };
}

/**
 * Called from the native SAI LDP before-hooks.
 *
 * An existing active repository grant is fenced in its owner's Jena dataset
 * BEFORE any authorization or grant resource is changed. If a hook or the
 * database fails, the native SAI mutation is rejected. A successful fence
 * stays blocked even when a later SAI operation fails; only a new verified
 * consent ceremony may establish a fresh grant revision.
 *
 * The feature is off by default. Every app that can use the managed-repo
 * shape must appear in APODS_ATPROTO_SAI_FENCED_APPS before enabling it.
 */
export async function beforeSaiMutation(ctx: SaiMutationContext, kind: string, resource: unknown,
  operation: string): Promise<SaiMutationResult> {
  if (process.env.APODS_ATPROTO_SAI_NATIVE_FENCE_ENABLED !== 'true') {
    return { checked: false };
  }
  const canonicalMode = process.env.APODS_ATPROTO_CANONICAL_PG_AUTHORITY_ENABLED === 'true';
  // No broad Solid or provider-wide feature flag is needed for unrelated
  // SAI grants. Parse the small approved-app set before any broker calls.
  const apps = approvedApps();
  if (!apps.has(granteeOf(kind, resource))) return { checked: false };
  const { owner, app } = bindingIdentity(kind, resource);
  if (operation !== 'post' && operation !== 'delete') {
    deny('ATPROTO_SAI_FENCE_OPERATION_INVALID');
  }

  // This must happen before writing the consent barrier. Otherwise an
  // unauthorized LDP request could revoke someone else's repository access
  // simply by making the service run its before hook.
  //
  // SAI registration is an owner decision. A client acting through
  // impersonatedUser may use its granted data permissions, but cannot grant
  // or revoke the owner's repository authority.
  if (ctx.meta?.webId !== owner || ctx.meta?.impersonatedUser) {
    throw new MoleculerError(
      'Only the Pod owner can change this repository authorization',
      403, 'ATPROTO_SAI_OWNER_REQUIRED'
    );
  }

  // A slow Jena or Moleculer node must not hold a grant-mutation request
  // through a chain of independent 5-second timeouts. The entire fence has
  // one monotonic 12-second budget; exhausting it denies the SAI change.
  const deadline = process.hrtime.bigint() + 12_000_000_000n;
  const call = (name: string, params: Record<string, unknown>) => {
    const remainingMs = Number((deadline - process.hrtime.bigint()) / 1_000_000n);
    if (remainingMs < 1) deny('ATPROTO_SAI_FENCE_TIMEOUT');
    return ctx.call(name, params, { timeout: Math.min(5000, remainingMs) });
  };

  try {
    const nativeContainer = await call(kind + '.getContainerUri', { webId: owner }) as string;
    safeIri(nativeContainer, { httpsOnly: true });
    const prefix = nativeContainer.endsWith('/') ? nativeContainer : nativeContainer + '/';
    const target = operation === 'post' ? nativeContainer : ctx.params?.resourceUri;
    if (operation === 'post' && ctx.params?.containerUri &&
        ctx.params.containerUri !== nativeContainer) {
      throw new MoleculerError(
        'The authorization must be stored in the owner’s SAI container',
        403, 'ATPROTO_SAI_TARGET_INVALID'
      );
    }
    if (operation === 'delete' &&
        (typeof target !== 'string' || !target.startsWith(prefix) ||
         target.length > 4096)) {
      throw new MoleculerError(
        'The authorization does not belong to the owner’s SAI container',
        403, 'ATPROTO_SAI_TARGET_INVALID'
      );
    }
    const rights = await call('webacl.resource.hasRights', {
      resourceUri: target,
      rights: operation === 'post' ? { append: true, write: true } : { write: true },
      webId: owner
    }) as { append?: unknown; write?: unknown } | null | undefined;
    if (operation === 'post' ? rights?.append !== true && rights?.write !== true
        : rights?.write !== true) {
      throw new MoleculerError(
        'The Pod owner lacks permission to change this SAI resource',
        403, 'ATPROTO_SAI_MUTATION_NOT_ALLOWED'
      );
    }

    const accountRows = await call('triplestore.query', {
      dataset: 'settings', webId: 'system',
      query: buildCanonicalPodAccountLookup(owner)
    });
    const account = parseCanonicalPodAccount(accountRows, owner);
    const dataset = account.username;
    const subjectUri = consentSubject(owner, app);
    const getRows = () => call('triplestore.query', {
      dataset, webId: 'system',
      query: readConsentQuery({ subjectUri })
    });
    let pgAuthority: Readonly<CanonicalAtprotoPgAuthority> | null = null;
    let state: ConsentState | null;
    if (canonicalMode) {
      // Privileged SPARQL is NOT a permission authority. Fail closed on a
      // missing, revoked or inaccessible canonical PG identity or consent.
      pgAuthority = await getProviderAtprotoPgAuthority();
      const identity = await pgAuthority.getIdentity({ owner });
      if (!identity || identity.state !== 'active') {
        deny('ATPROTO_SAI_PG_IDENTITY_MISSING');
      }
      state = await pgAuthority.getConsent({ owner, app });
      if (!state) return { checked: true, present: false };
    } else {
      const rows = await getRows();
      if (Array.isArray(rows) && rows.length === 0) {
        return { checked: true, present: false };
      }
      if (!Array.isArray(rows) || rows.length !== 1) {
        deny('ATPROTO_SAI_FENCE_AMBIGUOUS');
      }
      const grantUri = scalar((rows[0] as { grant?: unknown } | undefined)?.grant);
      if (!grantUri) deny('ATPROTO_SAI_FENCE_AMBIGUOUS');
      safeIri(grantUri, { httpsOnly: true });
      state = parseConsentRows(rows, { grantUri });
    }
    const grantUri = state.grantUri;
    if (!grantUri) deny('ATPROTO_SAI_FENCE_GRANT_INVALID');
    safeIri(grantUri, { httpsOnly: true });
    if ((state.state || state.status) === 'blocked') {
      return { checked: true, blocked: true };
    }
    // An authenticated owner may create the INITIAL native SAI resource
    // while a separately credentialed PostgreSQL coordinator has reserved
    // the pending operation. Pending never grants repository signing.
    // Revocation/deletion while pending still advances the PG epoch.
    const pending = canonicalMode && state.state === 'pending';
    if (pending && operation === 'post') return { checked: true, pending: true };

    // Only the approved application's existing access grant is a valid
    // consent pointer. Do not trust the mutation's submitted grant URI.
    const grantContainer = await call('access-grants.getContainerUri', { webId: owner }) as string;
    safeIri(grantContainer, { httpsOnly: true });
    if (!pending && (!grantUri.startsWith(grantContainer.endsWith('/') ? grantContainer : grantContainer + '/') ||
        !grantUri.startsWith(new URL(owner).origin + '/'))) {
      deny('ATPROTO_SAI_FENCE_GRANT_INVALID');
    }
    // A pending row has a provider-created NON-RESOURCE placeholder. The
    // independent native-SAI attestor must replace it with an actual grant
    // before repository consent can be active.
    safeEpoch(state.revision);
    if (BigInt(state.revision) === 9223372036854775807n) {
      deny('ATPROTO_SAI_FENCE_EPOCH_EXHAUSTED');
    }
    let readback: ConsentState | null;
    if (canonicalMode) {
      // PostgreSQL owns the irreversible monotonic revocation. Never
      // attempt a fallback SPARQL write on PG failure.
      // pgAuthority is set in canonical mode.
      await pgAuthority!.revoke({ owner, app, grantUri, expectedRevision: state.revision });
      readback = await pgAuthority!.getConsent({ owner, app });
    } else {
      await call('triplestore.update', {
        dataset, webId: 'system',
        query: beginRevocationQuery({ subjectUri, grantUri, revision: state.revision })
      });
      readback = parseConsentRows(await getRows(), { grantUri });
    }
    if (!readback || (readback.state || readback.status) !== 'blocked' ||
        readback.grantUri !== grantUri ||
        BigInt(readback.revision) <= BigInt(state.revision)) {
      deny('ATPROTO_SAI_FENCE_NOT_DURABLE');
    }
    return { checked: true, blocked: true };
  } catch (error) {
    if (error instanceof MoleculerError && error.type?.startsWith('ATPROTO_SAI_')) {
      throw error;
    }
    // Never leak sensitive SAI or token contents in the public error.
    deny('ATPROTO_SAI_FENCE_UNAVAILABLE');
  }
}
