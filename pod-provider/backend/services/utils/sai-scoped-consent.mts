import {createHash, timingSafeEqual} from 'node:crypto';
import {createRequire} from 'node:module';
import {readNativeScopedConsentContext,mutateNativeScopedResource,type ScopedConsentContext,type EndpointContext} from './sai-scoped-endpoint.mts';
import {disposableApp} from './sai-scoped-release.mts';
import type {ApprovedScopedNeed} from './sai-scoped-transaction.mts';

const require=createRequire(import.meta.url);
interface Need {uri:string;shapeTreeUri:string;shapeUri:string;classUri:string;accessModes:string[];scope:string}
interface Manifest {appUri:string;groups:{uri:string;necessity:string;rights:string[];needs:Need[]}[]}
const {normalizeHostedManifest}=require('../../candidates/hosted-sai-manifest.js') as {
  normalizeHostedManifest:(value:unknown,scope:{appUri:string})=>{manifest:Manifest;requirements:{revision:string}}
};
type Resolver=(appUri:string)=>Promise<unknown>;
interface Selection {groupUri:string;needUri:string}
function deny():never{throw new Error('Scoped consent review refused');}
function selectionOf(value:unknown):Selection{
  if(!value||typeof value!=='object'||Object.getPrototypeOf(value)!==Object.prototype||
    Object.keys(value).sort().join(',')!=='groupUri,needUri')deny();
  const {groupUri,needUri}=value as Selection;
  if(typeof groupUri!=='string'||typeof needUri!=='string'||groupUri.length>2048||needUri.length>2048)deny();
  return {groupUri,needUri};
}
function matches(expected:string,actual:unknown){
  return typeof actual==='string'&&/^[a-f0-9]{64}$/u.test(actual)&&
    timingSafeEqual(Buffer.from(expected,'hex'),Buffer.from(actual,'hex'));
}
async function resolveReview(context:ScopedConsentContext,selection:Selection,resolve:Resolver){
  // The resolver must be configured by provider code, never caller input.
  // Revalidate its semantic projection; no arbitrary browser manifest.
  const {manifest,requirements}=normalizeHostedManifest(await resolve(disposableApp),{appUri:disposableApp});
  const group=manifest.groups.find(g=>g.uri===selection.groupUri);
  // Initial bounded compatibility profile: a single optional data Need
  // only; no implicit acceptance of mandatory bundles or special rights.
  if(!group||group.necessity!=='optional'||group.rights.length||group.needs.length!==1)deny();
  const need=group.needs[0]!;
  if(need.uri!==selection.needUri||need.shapeTreeUri!==context.evidence.shapeTreeUri||
    new URL(group.uri).origin!==new URL(disposableApp).origin||new URL(need.uri).origin!==new URL(disposableApp).origin||
    need.accessModes.some(mode=>!['acl:Read','acl:Write','acl:Append'].includes(mode)))deny();
  const desired=context.desired[0];
  if(!desired||desired.grantee!==disposableApp||desired.accessModes.some(mode=>!need.accessModes.includes(mode)))deny();
  const requestedModes=[...need.accessModes].sort(),approvedModes=[...desired.accessModes].sort();
  // Bind the entire resolved manifest, exact local provenance, lifecycle
  // epoch, owner and operation. Changed remote semantics cannot reuse the
  // reviewed digest. It is a confirmation fingerprint, not a credential.
  const reviewDigest=createHash('sha256').update('apods:sai:owner-scoped-review:v1\0')
    .update(JSON.stringify([requirements.revision,context.owner,context.dataset,context.epoch,
      context.evidence.storageRoot,context.evidence.registrySetUri,context.evidence.registryUri,
      context.evidence.dataRegistrationUri,context.evidence.shapeTreeUri,context.evidence.resourceUri,
      context.expectedRevision,context.operationId,disposableApp,group.uri,need.uri,requestedModes,approvedModes])).digest('hex');
  const approvedNeed:ApprovedScopedNeed=Object.freeze({needUri:need.uri,groupUri:group.uri,
    requestedModes:Object.freeze(requestedModes),reviewDigest});
  return Object.freeze({reviewDigest,approvedNeed,approvedModes:Object.freeze(approvedModes),owner:context.owner,
    resourceUri:context.evidence.resourceUri,shapeTreeUri:need.shapeTreeUri,appUri:disposableApp,
    expectedRevision:context.expectedRevision,operationId:context.operationId,manifestRevision:requirements.revision});
}
/** Internal composition only. No route or frontend activation. The
 * production factory uses the existing guarded document resolver; the
 * injection seam is for independently controlled provider/test transports.
 */
export function makeNativeScopedConsentFlow(resolve:Resolver){
  return Object.freeze({
    async review(ctx:EndpointContext,input:unknown){
      const selection=selectionOf(input),before=await readNativeScopedConsentContext(ctx);
      const review=await resolveReview(before,selection,resolve);
      const after=await readNativeScopedConsentContext(ctx);
      // No second network request: compare exact local authority/provenance
      // around the remote I/O. Commit repeats the fresh document resolution.
      if(JSON.stringify(before)!==JSON.stringify(after))deny();
      return review;
    },
    async commit(ctx:EndpointContext,input:unknown,reviewDigest:unknown,hasCache:boolean){
      const selection=selectionOf(input);
      if(typeof reviewDigest!=='string'||!/^[a-f0-9]{64}$/u.test(reviewDigest))deny();
      return mutateNativeScopedResource(ctx,hasCache,async context=>{
        const reviewed=await resolveReview(context,selection,resolve);
        if(!matches(reviewed.reviewDigest,reviewDigest))deny();
        return reviewed.approvedNeed;
      });
    }
  });
}
/** Provider-owned HTTPS resolver configuration. This existing resolver
 * validates application/OIDC/Shape Tree documents and pinned contexts.
 * It supports a narrow compatibility subset, not every SAI v2.3 Need. */
export async function createNativeScopedConsentFlow(options:Omit<Parameters<typeof import('../../candidates/hosted-sai-document-resolver.mts').createHostedRequirementsResolver>[0],'appUri'>){
  const {createHostedRequirementsResolver}=await import('../../candidates/hosted-sai-document-resolver.mts');
  return makeNativeScopedConsentFlow(createHostedRequirementsResolver({...options,appUri:disposableApp}));
}
