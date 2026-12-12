import { Errors } from 'moleculer';
import { MIME_TYPES } from '@semapps/mime-types';
import { exactNativeAppRegistration, normalizeResourceAuthorizationBatch, resolveNativeRegistrationOwner } from './sai-v23-policy.mts';
import { runScopedRequest, readScopedRevocationEvidence } from './sai-scoped-execution.mts';
import { nativeMembershipWhere } from './sai-native-membership.mts';
import { readScopedEpoch } from './sai-scoped-epoch.mts';
import type { ScopedAdmissionEpoch } from './sai-scoped-epoch.mts';

import { nativeScopedEndpointEnabled, disposableOrigin as origin, disposableApp } from './sai-scoped-release.mts';
export { nativeScopedEndpointEnabled } from './sai-scoped-release.mts';

const { MoleculerError } = Errors;
interface EndpointContext {
  params: { shapeTreeUri?: string; resourceUri?: string; expectedRevision?: number;
    operationId?: string; authorizations?: unknown };
  meta: { webId?: unknown; impersonatedUser?: unknown; dataset?: unknown;
    $responseHeaders?: Record<string, string>; $statusCode?: number };
  call: <T = unknown>(action: string, params: Record<string, unknown>, opts?: Record<string, unknown>) => Promise<T>;
}
type Evidence = Parameters<typeof runScopedRequest>[1];
function refused(): never {
  throw new MoleculerError('Scoped resource authorization refused', 403, 'SAI_SCOPED_ENDPOINT_REFUSED');
}
const opts = { timeout: 5000, retries: 0 };

export async function mutateNativeScopedResource(ctx: EndpointContext, hasCache: boolean) {
  ctx.meta.$responseHeaders = { ...ctx.meta.$responseHeaders, 'Cache-Control': 'no-store', Vary: 'Authorization, DPoP' };
  if (!nativeScopedEndpointEnabled()) refused();
  let owner: string, batch: ReturnType<typeof normalizeResourceAuthorizationBatch>;
  let evidence: Evidence;
  let admissionEpochs: readonly ScopedAdmissionEpoch[] | undefined;
  try {
    owner = await resolveNativeRegistrationOwner(ctx);
    const dataset = ctx.meta.dataset;
    if (typeof dataset !== 'string' || !/^p8ms[0-9]{16}$/u.test(dataset) || owner !== origin + '/' + dataset) refused();
    batch = normalizeResourceAuthorizationBatch(owner, ctx.params.resourceUri, ctx.params.authorizations);
    if (batch.authorizations.length !== 1 || batch.authorizations[0]?.grantee !== disposableApp ||
        batch.authorizations.some(r => r.accessModes.includes('acl:Control'))) refused();
    const removal = batch.authorizations.every(row => row.accessModes.length === 0);
    if (removal) {
      // Removal must not depend on current application registration or live
      // resource membership. Recover only the exact durable historical IDs.
      const storageRoot = await ctx.call<string>('solid-storage.getUrl', { webId: owner }, opts);
      evidence = await readScopedRevocationEvidence({
        select: query => ctx.call('triplestore.query', { query, dataset, webId: 'system', accept: MIME_TYPES.JSON }, opts)
      }, owner, storageRoot, batch.resourceUri, ctx.params.shapeTreeUri ?? '', batch.authorizations);
    } else {
      const epoch = await readScopedEpoch({ select: query => ctx.call('triplestore.query',
        { query, dataset, webId: 'system', accept: MIME_TYPES.JSON }, opts) }, owner, disposableApp);
      if (epoch?.status !== 'open') refused();
      admissionEpochs = [{grantee:disposableApp,token:epoch.token}];
      if (!exactNativeAppRegistration(await ctx.call('app-registrations.getForAgent',
        { agentUri: disposableApp, podOwner: owner }, opts), owner, disposableApp)) refused();
      evidence = await ctx.call<Evidence>('data-registrations.prepareResourceMutationEvidence', {
        shapeTreeUri: ctx.params.shapeTreeUri, resourceUri: batch.resourceUri, authorizations: batch.authorizations
      }, opts);
    }
    if (evidence.owner !== owner || evidence.resourceUri !== batch.resourceUri ||
        evidence.shapeTreeUri !== ctx.params.shapeTreeUri || ctx.meta.dataset !== dataset) refused();
    nativeMembershipWhere(evidence);
  } catch { refused(); }
  const dataset = ctx.meta.dataset as string;
  const expectedRevision = ctx.params.expectedRevision, operationId = ctx.params.operationId;
  if (typeof expectedRevision !== 'number' || !Number.isSafeInteger(expectedRevision) || expectedRevision < 0 ||
      expectedRevision >= Number.MAX_SAFE_INTEGER || typeof operationId !== 'string' ||
      !/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u.test(operationId)) refused();
  const store = {
    select: (query: string) => ctx.call('triplestore.query', { query, dataset, webId: 'system', accept: MIME_TYPES.JSON }, opts),
    update: async (query: string) => {
      // Re-admit the owner immediately before the one conditional write.
      // Membership is checked atomically by the compiled store mutation.
      if (await resolveNativeRegistrationOwner(ctx) !== owner || ctx.meta.dataset !== dataset) refused();
      return ctx.call('triplestore.update', { query, dataset, webId: 'system', accept: MIME_TYPES.JSON }, opts);
    }
  };
  const outcome = await runScopedRequest(store, evidence, { expectedRevision, operationId, desired: batch.authorizations, admissionEpochs });
  // Evict on uncertain outcomes as well: the database may have committed
  // despite a lost response. This is a disposable sequential cache proof,
  // not a distributed invalidation fence or protection from in-flight fills.
  if (hasCache) {
    try {
      await ctx.call('webacl.cache.invalidateAllUserRightsOnPod', { webId: disposableApp, podOwner: owner }, opts);
      await ctx.call('ldp.cache.invalidateResource', { resourceUri: batch.resourceUri }, opts);
    } catch {
      ctx.meta.$statusCode = 503;
      return { outcome: 'reconciliation-required', operationId };
    }
  }
  if (outcome === 'committed-current') return { outcome, operationId, revision: expectedRevision + 1 };
  ctx.meta.$statusCode = outcome === 'reconciliation-required' ? 503 : 409;
  return { outcome, operationId };
}
