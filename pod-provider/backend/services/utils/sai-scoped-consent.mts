import {createHash, timingSafeEqual} from 'node:crypto';
import {createRequire} from 'node:module';
import {readNativeScopedConsentContext,mutateNativeScopedResource,readNativeScopedPublicationContext,publishNativeScopedConsent,type ScopedConsentContext,type EndpointContext} from './sai-scoped-endpoint.mts';
import {disposableApp} from './sai-scoped-release.mts';
import type {ApprovedScopedNeed,ScopedRegistryPrevious} from './sai-scoped-transaction.mts';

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
type PublicationContext=Awaited<ReturnType<typeof readNativeScopedPublicationContext>>;
function predecessorOf(value:unknown):ScopedRegistryPrevious{
  if(!value||typeof value!=='object'||Object.getPrototypeOf(value)!==Object.prototype||
    Object.keys(value).sort().join(',')!=='accessGrantUri,revision')deny();
  const {revision,accessGrantUri}=value as ScopedRegistryPrevious;
  if(!Number.isSafeInteger(revision)||revision<0||revision>=Number.MAX_SAFE_INTEGER||
    (accessGrantUri!==null&&(typeof accessGrantUri!=='string'||accessGrantUri.length>2048))||
    (revision===0&&accessGrantUri!==null))deny();
  return Object.freeze({revision,accessGrantUri});
}
const samePrevious=(a:ScopedRegistryPrevious,b:ScopedRegistryPrevious)=>a.revision===b.revision&&a.accessGrantUri===b.accessGrantUri;
async function resolveReview(context:ScopedConsentContext,selection:Selection,resolve:Resolver,
  publication?:PublicationContext){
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
      context.expectedRevision,context.operationId,disposableApp,group.uri,need.uri,requestedModes,approvedModes,
      ...(publication?['registry-publication-v1',publication.registration,publication.previous]:[])])).digest('hex');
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
    /** Review the same exact optional Need plus the native registry
     * predecessor. This is read-only and not yet externally mounted. */
    async reviewPublication(ctx:EndpointContext,input:unknown){
      const selection=selectionOf(input),before=await readNativeScopedConsentContext(ctx);
      const publication=await readNativeScopedPublicationContext(ctx,before,selection.groupUri);
      const review=await resolveReview(before,selection,resolve,publication);
      const after=await readNativeScopedConsentContext(ctx);
      const current=await readNativeScopedPublicationContext(ctx,after,selection.groupUri);
      if(JSON.stringify(before)!==JSON.stringify(after)||JSON.stringify(publication)!==JSON.stringify(current))deny();
      return Object.freeze({...review,previous:publication.previous});
    },
    /** Separate ACL and publication outcomes are deliberate: an ACL
     * transaction can commit before publication loses authority or a reply.
     * Never claim rollback or success of both on a partial result. */
    async commitPublication(ctx:EndpointContext,input:unknown,reviewDigest:unknown,originalPrevious:unknown,hasCache:boolean){
      const selection=selectionOf(input),previous=predecessorOf(originalPrevious);
      if(typeof reviewDigest!=='string'||!/^[a-f0-9]{64}$/u.test(reviewDigest))deny();
      let admitted:{context:ScopedConsentContext;need:ApprovedScopedNeed}|undefined;
      const permission=await mutateNativeScopedResource(ctx,hasCache,async context=>{
        const current=await readNativeScopedPublicationContext(ctx,context,selection.groupUri);
        // The original predecessor is part of the reviewed operation.
        // A moved selection is allowed only for exact receipt recovery,
        // not a new ACL mutation. Check the existing receipt first.
        const reviewed=await resolveReview(context,selection,resolve,{registration:current.registration,previous});
        if(!matches(reviewed.reviewDigest,reviewDigest))deny();
        if(!samePrevious(current.previous,previous)){
          // This helper is read-only unless the original exact ACL receipt
          // is current and the original publication is recoverable. Do
          // not attempt a new ACL write on a changed predecessor.
          const recovered=await publishNativeScopedConsent(ctx,context,reviewed.approvedNeed,previous);
          if(recovered.outcome!=='recorded-current')deny();
        }
        admitted={context,need:reviewed.approvedNeed};
        return reviewed.approvedNeed;
      });
      if(permission.outcome!=='committed-current'||!admitted)return {permission,publication:{outcome:'not-attempted'}};
      try{
        const publication=await publishNativeScopedConsent(ctx,admitted.context,admitted.need,previous);
        if(publication.outcome!=='recorded-current')ctx.meta.$statusCode=503;
        return {permission,publication};
      }catch{
        ctx.meta.$statusCode=503;
        return {permission,publication:{outcome:'reconciliation-required'}};
      }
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
