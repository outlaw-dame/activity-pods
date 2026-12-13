import { Errors } from 'moleculer';
import { nativeScopedEndpointEnabled,disposableApp } from './sai-scoped-release.mts';
import { createNativeScopedConsentFlow } from './sai-scoped-consent.mts';
import type { EndpointContext } from './sai-scoped-endpoint.mts';

type Flow=Awaited<ReturnType<typeof createNativeScopedConsentFlow>>;
type ConsentParams=EndpointContext['params']&{selection?:unknown;reviewDigest?:unknown;previous?:unknown};
interface Context extends Omit<EndpointContext,'params'> {params:ConsentParams}
const {MoleculerError}=Errors;
const reviewFields='authorizations,expectedRevision,operationId,resourceUri,selection,shapeTreeUri';
const confirmFields='authorizations,expectedRevision,operationId,previous,resourceUri,reviewDigest,selection,shapeTreeUri';

export function disposableConsentHttpEnabled(env=process.env){
  return nativeScopedEndpointEnabled(env)&&env.APODS_SAI_SCOPED_CONSENT_HTTP_DISPOSABLE==='confirmed';
}
function refused():never{
  throw new MoleculerError('Scoped consent unavailable',403,'SAI_SCOPED_CONSENT_REFUSED');
}
/** Only in-process dependency injection. No caller-provided resolver,
 * context loader, registry URI, timestamp or raw RDF. Share the bounded
 * concurrency budget across review and confirmation; no queued remote work.
 */
export function makeDisposableConsentHttp(factory:()=>Promise<Flow>){
  let pending=0;
  return async(ctx:Context,confirm:boolean,hasCache=false)=>{
    ctx.meta.$responseHeaders={...ctx.meta.$responseHeaders,'Cache-Control':'no-store',Vary:'Authorization, DPoP'};
    if(!disposableConsentHttpEnabled())refused();
    if(Object.keys(ctx.params).sort().join(',')!==(confirm?confirmFields:reviewFields))refused();
    if(pending>=4)throw new MoleculerError('Scoped consent temporarily unavailable',503,'SAI_SCOPED_CONSENT_BUSY');
    const {selection,reviewDigest,previous,...params}=ctx.params;
    const scoped:EndpointContext={params,meta:ctx.meta,call:ctx.call.bind(ctx)};
    pending++;
    try{
      const flow=await factory();
      return confirm?await flow.commitPublication(scoped,selection,reviewDigest,previous,hasCache):
        await flow.reviewPublication(scoped,selection);
    }catch(error){
      // The route is already restricted to an isolated test deployment.
      // Emit only a bounded allowlisted source location for CI diagnosis;
      // never return the internal error or log request/credential contents.
      if(process.env.APODS_SAI_SCOPED_CONSENT_DIAGNOSTICS==='confirmed'){
        const frames=String(error instanceof Error?error.stack:'').split('\n').flatMap(line=>{
          const match=line.match(/(sai-scoped-(?:consent|endpoint|execution|transaction)\.mts|hosted-sai-document-resolver\.mts|hosted-sai-manifest\.js):(\d+):\d+/u);
          return match?[match[1]+':'+match[2]]:[];
        }).slice(0,5);
        console.warn(JSON.stringify({proof:'disposable-scoped-consent-refusal',phase:confirm?'confirm':'review',frames}));
      }
      refused();
    }
    finally{pending--;}
  };
}
/** Provider-owned disposable resolver options. The shape repository is
 * configured by the provider, never inferred from an untrusted Need.
 * Only inline JSON-LD contexts are supported by this initial contract.
 * Existing special rights may occur in a different group but the scoped
 * review permits only one optional data Need and no selected special right.
 */
export const handleDisposableConsentHttp=makeDisposableConsentHttp(async()=>{
  const configured=process.env.SEMAPPS_SHAPE_REPOSITORY_URL;
  if(!configured)refused();
  const shape=new URL(configured);
  if(shape.protocol!=='https:'||shape.username||shape.password||shape.hash||shape.search)refused();
  const {activityPodsProfileShapeSubjectAliases}=await import('../../candidates/hosted-sai-document-resolver.mts');
  return createNativeScopedConsentFlow({
    returnUri:new URL('/callback',disposableApp).href,
    allowedShapeOrigins:[shape.origin],
    allowedSpecialRights:['apods:CreateGroup','apods:ReadGroups','apods:ManageMembers'],
    trustedContexts:{},
    // Explicit compatibility for the provider-configured official repository
    // only; no remote application controls this mapping.
    shapeSubjectAliases:shape.origin==='https://shapes.activitypods.org'
      ?activityPodsProfileShapeSubjectAliases:{}
  });
});
