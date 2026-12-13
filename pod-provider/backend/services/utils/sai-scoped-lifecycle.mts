import { randomUUID } from 'node:crypto';
import { MIME_TYPES } from '@semapps/mime-types';
import { checkedIri, within } from './sai-native-membership.mts';
import { resolveNativeRegistrationOwner } from './sai-v23-policy.mts';
import { nativeScopedEndpointEnabled, disposableOrigin, disposableApp } from './sai-scoped-release.mts';
import { beginScopedEpoch, finishScopedEpoch, readScopedEpoch } from './sai-scoped-epoch.mts';
import { readScopedRevocationEvidence, runScopedRequest } from './sai-scoped-execution.mts';

interface LifecycleContext {
  meta: { webId?: unknown; impersonatedUser?: unknown; dataset?: unknown };
  call: <T=unknown>(action:string,params:Record<string,unknown>,opts?:Record<string,unknown>)=>Promise<T>;
}
interface HeldLifecycle { owner:string; dataset:string; token:string; operation:'post'|'put'|'delete' }
const held = new WeakMap<LifecycleContext,HeldLifecycle>();
const opts={timeout:5000,retries:0};
const prefix='urn:apods:sai:mutation:v1:';
const interop='http://www.w3.org/ns/solid/interop#';
const acl='http://www.w3.org/ns/auth/acl#';
const term=(v:string)=>'<'+checkedIri(v,true)+'>';
function deny():never {throw new Error('Scoped app lifecycle requires reconciliation');}
export function disposableOwnerDataset(owner:unknown):string|undefined {
  if(typeof owner!=='string'||!owner.startsWith(disposableOrigin+'/'))return undefined;
  const dataset=owner.slice(disposableOrigin.length+1);
  return /^p8ms[0-9]{16}$/u.test(dataset)?dataset:undefined;
}
function storeFor(ctx:LifecycleContext,dataset:string) {
  return {
    select:(query:string)=>ctx.call('triplestore.query',{query,dataset,webId:'system',accept:MIME_TYPES.JSON},opts),
    update:(query:string)=>ctx.call('triplestore.update',{query,dataset,webId:'system',accept:MIME_TYPES.JSON},opts)
  };
}
/** Effective app permission gate for the explicitly disposable provider. */
export async function scopedAppAdmissionOpen(ctx:LifecycleContext,owner:unknown,app:unknown):Promise<boolean> {
  if(!nativeScopedEndpointEnabled()||app!==disposableApp)return true;
  const dataset=disposableOwnerDataset(owner);
  if(!dataset)return true;
  const epoch=await readScopedEpoch(storeFor(ctx,dataset),owner as string,disposableApp);
  return epoch===null||epoch.status==='open';
}
function targetsPattern(owner:string,root:string) {
  const grantee=term(disposableApp), resource='?resource';
  const authPrefixes=[root.replace(/\/$/u,'')+'/sai-authorization-',root.replace(/\/$/u,'')+'/sai-grant-',
    root.replace(/\/$/u,'')+'/sai-delegated-grant-'];
  const filters=authPrefixes.map(p=>'STRSTARTS(STR(?record),'+JSON.stringify(p)+')').join(' || ');
  return '{ ?record <'+interop+'grantee> '+grantee+' . FILTER('+filters+') '+
    'OPTIONAL { ?record <'+interop+'hasDataInstance> '+resource+' } } UNION '+
    '{ GRAPH <http://semapps.org/webacl> { ?permission <'+acl+'agent> '+grantee+' . '+
    'FILTER(STRSTARTS(STR(?permission),"'+prefix+'acl:") || STRSTARTS(STR(?permission),"'+prefix+'delegated-acl:")) '+
    'OPTIONAL { ?permission <'+acl+'accessTo> '+resource+' } } }';
}
function readBinding(value:unknown,kind:'uri'|'integer') {
  if(!value||typeof value!=='object')deny();
  const t=value as Record<string,unknown>;
  const allowed=kind==='uri'?['uri']:['literal','typed-literal'];
  if(typeof t.value!=='string'||(t.type===undefined&&t.termType===undefined)||
    (t.type!==undefined&&!allowed.includes(String(t.type)))||
    (t.termType!==undefined&&t.termType!==(kind==='uri'?'NamedNode':'Literal')))deny();
  if(kind==='integer'){
    const datatype=typeof t.datatype==='string'?t.datatype:(t.datatype as {value?:unknown}|undefined)?.value;
    if(datatype!=='http://www.w3.org/2001/XMLSchema#integer'||!/^[1-9][0-9]*$/u.test(t.value)||
      !Number.isSafeInteger(Number(t.value)))deny();
  }
  return t.value;
}
async function hasManaged(ctx:LifecycleContext,dataset:string,owner:string,root:string) {
  const result=await ctx.call('triplestore.query',{query:'ASK WHERE { '+targetsPattern(owner,root)+' }',
    dataset,webId:'system',accept:MIME_TYPES.JSON},opts);
  if(typeof result!=='boolean')deny();
  return result;
}
async function clearManaged(ctx:LifecycleContext,owner:string,dataset:string,root:string) {
  const store=storeFor(ctx,dataset), desired=[{grantee:disposableApp,accessModes:[]}];
  const p=targetsPattern(owner,root);
  for(let attempt=0;attempt<3;attempt++){
    const rows=await store.select('SELECT DISTINCT ?resource ?tree ?revision WHERE { { '+p+
      ' } FILTER(BOUND(?resource)) GRAPH <urn:apods:sai:mutation-ledger:v1> { ?state <'+prefix+'owner> '+term(owner)+
      ' ; <'+prefix+'resourceUri> ?resource ; <'+prefix+'shapeTreeUri> ?tree ; <'+prefix+'revision> ?revision . } } LIMIT 65');
    if(!Array.isArray(rows)||rows.length>64)deny();
    const seen=new Set<string>();
    for(const row of rows){
      const resource=within(root,readBinding(row.resource,'uri')), tree=checkedIri(readBinding(row.tree,'uri'),true);
      if(seen.has(resource))deny();
      seen.add(resource);
      const revision=Number(readBinding(row.revision,'integer'));
      const evidence=await readScopedRevocationEvidence(store,owner,root,resource,tree,desired);
      const outcome=await runScopedRequest(store,evidence,{expectedRevision:revision,operationId:randomUUID(),desired});
      if(outcome==='reconciliation-required')deny();
      await ctx.call('ldp.cache.invalidateResource',{resourceUri:resource},opts);
    }
    if(!await hasManaged(ctx,dataset,owner,root)){
      await ctx.call('webacl.cache.invalidateAllUserRightsOnPod',{webId:disposableApp,podOwner:owner},opts);
      return;
    }
    // An unconfirmed removal can only be retried after a fresh authoritative
    // listing; while blocked, no new grant for this grantee can commit.
    if(attempt<2)await new Promise(resolve=>setTimeout(resolve,20*2**attempt));
  }
  deny();
}
export async function beginScopedLifecycle(ctx:LifecycleContext,resource:Record<string,unknown>,operation:HeldLifecycle['operation']) {
  if(!nativeScopedEndpointEnabled()||resource['interop:registeredAgent']!==disposableApp)return;
  const owner=await resolveNativeRegistrationOwner(ctx);
  const dataset=disposableOwnerDataset(owner);
  if(!dataset||ctx.meta.dataset!==dataset||resource['interop:registeredBy']!==owner||held.has(ctx))deny();
  const epoch=await beginScopedEpoch(storeFor(ctx,dataset),owner,disposableApp);
  held.set(ctx,{owner,dataset,token:epoch.token,operation});
  const root=within(owner,await ctx.call('solid-storage.getUrl',{webId:owner},opts));
  await clearManaged(ctx,owner,dataset,root);
}
export async function finishScopedLifecycle(ctx:LifecycleContext) {
  const h=held.get(ctx);
  if(!h)return;
  const root=within(h.owner,await ctx.call('solid-storage.getUrl',{webId:h.owner},opts));
  if(await hasManaged(ctx,h.dataset,h.owner,root))deny();
  await finishScopedEpoch(storeFor(ctx,h.dataset),h.owner,disposableApp,h.token,h.operation==='delete'?'closed':'open');
  held.delete(ctx);
}
