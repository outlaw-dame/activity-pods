import { createCipheriv, createDecipheriv, randomBytes } from 'node:crypto';
import { executeAppSparqlQuery, listReadableResources, executeOwnerSearchSnapshot, listOwnerSearchResources, executeSelectedSearchSnapshot, readSandboxConfig, MIME,
  type SandboxContext, type SandboxConfig, type ReadableResources } from './app-sparql-sandbox.mts';
import type { discoverDurableScopedRegistryReadSelection } from './sai-scoped-execution.mts';
import { checkedIri, within } from './sai-native-membership.mts';
import type { SearchSource, SourceSearchRequest, SourceSearchPage } from './provider-search-coordinator.mts';

interface Admission {
  readonly appUri:string;
  readonly podOwner:string;
  readonly dataset:string;
  readonly epoch:string;
}
type Authenticate=()=>Promise<Admission|null>;
interface PaginationOptions {
  // Provider-managed secret, shared only across instances of this source.
  // No caller-supplied keys, default key or plaintext fallback.
  readonly key:Uint8Array;
  readonly now?:()=>number;
}
const TTL=5*60*1000;
const MAX_CURSOR=8192;
function checkedClock(now:number):number {
  if(!Number.isSafeInteger(now)||now<0||now>Number.MAX_SAFE_INTEGER-TTL)throw fail();
  return now;
}
function tokenShape(token:unknown):token is string {
  return typeof token==='string'&&token.length>0&&token.length<=MAX_CURSOR&&/^[A-Za-z0-9_-]+$/u.test(token);
}
function cursorScope(scope:Admission,query:string,limit:number,ownerShapes?:readonly string[]):Buffer {
  return Buffer.from(JSON.stringify(ownerShapes?['papel-direct-owner-pod-search-v1',scope.podOwner,scope.dataset,scope.epoch,ownerShapes,query.trim(),limit]:['papel-authorized-app-pod-search-v1',scope.appUri,scope.podOwner,scope.dataset,scope.epoch,query.trim(),limit]));
}
function sealCursor(key:Buffer,scope:Buffer,last:string,now:number):string {
  const nonce=randomBytes(12);
  const cipher=createCipheriv('aes-256-gcm',key,nonce);
  cipher.setAAD(scope);
  const ciphertext=Buffer.concat([cipher.update(JSON.stringify({last,expires:checkedClock(now)+TTL}),'utf8'),cipher.final()]);
  const token=Buffer.concat([nonce,cipher.getAuthTag(),ciphertext]).toString('base64url');
  if(!tokenShape(token))throw fail();
  return token;
}
function openCursor(key:Buffer,scope:Buffer,token:string,now:number):string {
  try{
    if(!tokenShape(token))throw fail();
    const bytes=Buffer.from(token,'base64url');
    if(bytes.length<29||bytes.toString('base64url')!==token)throw fail();
    const cipher=createDecipheriv('aes-256-gcm',key,bytes.subarray(0,12));
    cipher.setAAD(scope);
    cipher.setAuthTag(bytes.subarray(12,28));
    const value=JSON.parse(Buffer.concat([cipher.update(bytes.subarray(28)),cipher.final()]).toString('utf8'));
    if(!value||!iri(value.last)||!Number.isSafeInteger(value.expires)||value.expires<=checkedClock(now)||value.expires>now+TTL)throw fail();
    return value.last;
  }catch{throw fail();}
}
const AS='https://www.w3.org/ns/activitystreams#';
const FIELDS=[
  ['Note','name'],['Note','content'],['Note','summary'],
  ['Article','name'],['Article','content'],['Article','summary'],
  ['Event','name'],['Event','summary'],['Event','content']
] as const;
const fail=()=>new Error('Authorized pod search unavailable');
const iri=(value:unknown):value is string=>{
  if(typeof value!=='string'||Buffer.byteLength(value)>2048)return false;
  try{const url=new URL(value);return ['http:','https:'].includes(url.protocol)&&!url.username&&!url.password&&!url.hash&&!url.search;}
  catch{return false;}
};
function admitted(value:Admission|null,ownerMode=false):value is Admission {
  return !!value&&iri(value.appUri)&&iri(value.podOwner)&&(ownerMode?value.appUri===value.podOwner:value.appUri!==value.podOwner)&&
    typeof value.dataset==='string'&&/^[a-z0-9][a-z0-9._-]{0,127}$/u.test(value.dataset)&&
    !['system','settings'].includes(value.dataset)&&typeof value.epoch==='string'&&
    value.epoch.length>0&&Buffer.byteLength(value.epoch)<=256;
}
function same(a:Admission,b:Admission|null,ownerMode=false):boolean {
  return admitted(b,ownerMode)&&a.appUri===b.appUri&&a.podOwner===b.podOwner&&a.dataset===b.dataset&&a.epoch===b.epoch;
}
function typedQuery(request:SourceSearchRequest,after?:string):string {
  // No arbitrary SPARQL, field names, shapes or predicates from the client.
  // JSON string escaping for quote/backslash is valid SPARQL; exclude control
  // code points and malformed Unicode rather than allowing other escape forms.
  if(typeof request.query!=='string'||!request.query.trim()||Buffer.byteLength(request.query)>512||
    request.query!==Buffer.from(request.query,'utf8').toString('utf8')||[...request.query].some(ch=>ch.codePointAt(0)!<32||ch.codePointAt(0)===127)||
    !Number.isSafeInteger(request.limit)||request.limit<1||request.limit>100||(request.cursor!==undefined&&!tokenShape(request.cursor)))throw fail();
  const literal=JSON.stringify(request.query.trim());
  const pairs=FIELDS.map(([type,field])=>`(<${AS}${type}> <${AS}${field}>)`).join(' ');
  return `SELECT DISTINCT ?resource WHERE {
    ?container <http://www.w3.org/ns/ldp#contains> ?resource .
    ?resource a ?kind ; ?field ?value .
    VALUES (?kind ?field) { ${pairs} }
    FILTER(isIRI(?resource) && isLiteral(?value))
    FILTER(CONTAINS(LCASE(STR(?value)),LCASE(${literal})))
    ${after===undefined?'':`FILTER(STR(?resource) > ${JSON.stringify(after)})`}
  } ORDER BY STR(?resource) LIMIT ${request.limit+1}`;
}
async function verifyApp(ctx:SandboxContext,scope:Admission):Promise<void>{
  const opts={meta:{dataset:scope.dataset}};
  const input={appUri:scope.appUri,podOwner:scope.podOwner};
  if(await ctx.call('app-registrations.isRegistered',input,opts)!==true)throw fail();
  const rights=await ctx.call('access-authorizations.getSpecialRights',input,opts);
  if(!Array.isArray(rights)||!rights.includes('apods:QuerySparqlEndpoint'))throw fail();
}
/**
 * Internal candidate for application-authorized search of a user's Pod, using
 * the existing isolated RDF snapshot worker. The authentication callback MUST
 * come from the provider and independently resolve the exact current principal,
 * Pod and authorization epoch; this module never accepts them from a request.
 * Only legacy whole-registration grants supported by the existing sandbox are
 * admitted. Native selected-resource and direct owner search need separate
 * authorization sources. No HTTP route, public indexing, snippets or counts.
 * Pagination is optional and requires a provider-managed key and current
 * authorization epoch. Without that key, over-limit results are refused.
 */
export function createAuthorizedAppPodSearch(ctx:SandboxContext,authenticate:Authenticate,
  config:SandboxConfig=readSandboxConfig(),pagination?:PaginationOptions):SearchSource {
  return createPodSearch(ctx,authenticate,config,pagination);
}

/** Trusted direct-principal admission only. shapeTrees must be a fixed provider
 * policy of searchable content shapes, not a client option or a general grant.
 * This searches the owner's own registered data, not shared remote resources. */
export function createDirectOwnerPodSearch(ctx:SandboxContext,authenticate:Authenticate,
  shapeTrees:readonly string[],config:SandboxConfig=readSandboxConfig(),pagination?:PaginationOptions):SearchSource {
  if(!Array.isArray(shapeTrees)||shapeTrees.length<1||shapeTrees.length>32||new Set(shapeTrees).size!==shapeTrees.length)throw fail();
  return createPodSearch(ctx,authenticate,config,pagination,Object.freeze([...shapeTrees].sort()));
}
type NativeReadSelection=Awaited<ReturnType<typeof discoverDurableScopedRegistryReadSelection>>;
interface SelectedPolicy {readonly shapeTrees:readonly string[];readonly resolve:()=>Promise<NativeReadSelection>}

/** Internal candidate: native direct-app Read selection only. Resolver is
 * a provider-owned current receipt reader, never client input or cached grant
 * evidence. The existing app registration and special query right still apply. */
export function createSelectedAppPodSearch(ctx:SandboxContext,authenticate:Authenticate,
  resolve:SelectedPolicy['resolve'],shapeTrees:readonly string[],config:SandboxConfig=readSandboxConfig(),
  pagination?:PaginationOptions):SearchSource{
  if(!Array.isArray(shapeTrees)||shapeTrees.length<1||shapeTrees.length>32||new Set(shapeTrees).size!==shapeTrees.length)
    throw fail();
  const shapes=Object.freeze(shapeTrees.map(tree=>checkedIri(tree,true)).sort());
  return createPodSearch(ctx,authenticate,config,pagination,undefined,{shapeTrees:shapes,resolve});
}

function selectedScope(selection:NativeReadSelection,scope:Admission,policy:SelectedPolicy,config:SandboxConfig){
  if(!selection||selection.owner!==scope.podOwner||selection.grantee!==scope.appUri||
    selection.epoch!==scope.epoch||selection.evidenceOnly!==true||selection.permissionsChanged!==false||
    !iri(selection.accessGrantUri)||!Number.isSafeInteger(selection.revision)||selection.revision<1||
    !Array.isArray(selection.resources)||selection.resources.length>16)throw fail();
  const resources:string[]=[];
  const containerOf=new Map<string,string>();
  const members=selection.resources.map(row=>{
    if(!row||!Number.isSafeInteger(row.revision)||row.revision<1)throw fail();
    const resource=within(scope.podOwner,row.resourceUri),container=within(scope.podOwner,row.dataRegistrationUri);
    const shape=checkedIri(row.shapeTreeUri,true);
    if(resource===container||containerOf.has(resource))throw fail();
    // Keep non-searchable shape members in the grant binding, never copy them.
    containerOf.set(resource,container);
    if(policy.shapeTrees.includes(shape))resources.push(resource);
    return [resource,container,shape,row.revision] as const;
  }).sort((x,y)=>x[0]<y[0]?-1:x[0]>y[0]?1:0);
  if(resources.length>config.maxResources)throw fail();
  resources.sort();
  const readable:ReadableResources={resources,containerOf:new Map(resources.map(uri=>[uri,containerOf.get(uri)!]))};
  const identity=JSON.stringify([selection.accessGrantUri,selection.revision,policy.shapeTrees,members]);
  return {readable,identity};
}

function createPodSearch(ctx:SandboxContext,authenticate:Authenticate,config:SandboxConfig,
  pagination?:PaginationOptions,ownerShapes?:readonly string[],selected?:SelectedPolicy):SearchSource {
  const ownerMode=ownerShapes!==undefined;
  const key=pagination?Buffer.from(pagination.key):undefined;
  if(key&&key.length!==32)throw fail();
  const now=pagination?.now??Date.now;
  return {async search(request:SourceSearchRequest,signal:AbortSignal):Promise<SourceSearchPage>{
    signal.throwIfAborted();
    // Snapshot the typed request before asynchronous admission.
    const inputRequest=Object.freeze({query:request.query,limit:request.limit,cursor:request.cursor});
    typedQuery(inputRequest);
    if(inputRequest.cursor!==undefined&&!key)throw fail();
    const limit=inputRequest.limit;
    // Stop dispatching new provider work after cancellation, but do not
    // abandon an already-started call. The coordinator counts actual work.
    const searchCtx:SandboxContext={call:async(action,params,opts)=>{
      signal.throwIfAborted();
      const response=await ctx.call(action,params,opts);
      signal.throwIfAborted();
      return response;
    }};
    const currentAdmission=async()=>{
      signal.throwIfAborted();
      const value=await authenticate();
      signal.throwIfAborted();
      return value;
    };
    const admission=await currentAdmission();
    if(!admitted(admission,ownerMode))throw fail();
    const scope=Object.freeze({...admission});
    if(!ownerMode)await verifyApp(searchCtx,scope);
    const readSelection=async()=>{
      if(!selected)throw fail();
      signal.throwIfAborted();
      const value=await selected.resolve();
      signal.throwIfAborted();
      return selectedScope(value,scope,selected,config);
    };
    const exact=selected?await readSelection():undefined;
    const baseBinding=cursorScope(scope,inputRequest.query,limit,ownerShapes);
    const binding=exact?Buffer.from(JSON.stringify(['papel-native-selected-pod-search-v1',baseBinding.toString('utf8'),exact.identity])):baseBinding;
    const after=inputRequest.cursor===undefined?undefined:openCursor(key!,binding,inputRequest.cursor,now());
    const query=typedQuery(inputRequest,after);
    signal.throwIfAborted();
    const input={appUri:scope.appUri,podOwner:scope.podOwner,dataset:scope.dataset,config,signal};
    const result=exact?await executeSelectedSearchSnapshot(searchCtx,{...input,readable:exact.readable,query}):
      ownerShapes?await executeOwnerSearchSnapshot(searchCtx,{...input,shapeTrees:ownerShapes,query}):
      await executeAppSparqlQuery(searchCtx,{...input,query,accept:MIME.SPARQL_JSON});
    signal.throwIfAborted();
    if(result.responseType!==MIME.SPARQL_JSON||!Array.isArray(result.body)||result.body.length>limit+1||(!key&&result.body.length>limit))throw fail();
    const seen=new Set<string>();
    // Oxigraph orders Unicode scalar values. Compare UTF-8 bytes to match
    // that order rather than UTF-16 JS relational ordering.
    let previous=after;
    const results=Array.from(result.body,(row:unknown)=>{
      if(!row||typeof row!=='object')throw fail();
      const term=(row as {resource?:{termType?:unknown;value?:unknown}}).resource;
      if(!term||term.termType!=='NamedNode'||!iri(term.value)||seen.has(term.value)||(previous!==undefined&&Buffer.compare(Buffer.from(previous),Buffer.from(term.value))>=0))throw fail();
      seen.add(term.value);
      previous=term.value;
      return {resourceId:term.value};
    });
    // Re-evaluate grants and resource ACLs after snapshot execution; do not
    // return a partial answer from a scope that changed while querying.
    if(!same(scope,await currentAdmission(),ownerMode))throw fail();
    if(!ownerMode)await verifyApp(searchCtx,scope);
    const fresh=exact?await readSelection():undefined;
    if(exact&&fresh?.identity!==exact.identity)throw fail();
    const readable=fresh?fresh.readable:ownerShapes?await listOwnerSearchResources(searchCtx,{...input,shapeTrees:ownerShapes}):await listReadableResources(searchCtx,input);
    const current=new Set(readable.resources);
    if(results.some(row=>!current.has(row.resourceId)))throw fail();
    if(!same(scope,await currentAdmission(),ownerMode))throw fail();
    signal.throwIfAborted();
    const page=results.slice(0,limit);
    return {results:page,...(key&&results.length>limit?{cursor:sealCursor(key,binding,page[page.length-1]!.resourceId,now())}:{})};
  }};
}
