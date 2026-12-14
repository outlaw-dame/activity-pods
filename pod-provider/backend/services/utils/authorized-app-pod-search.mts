import { executeAppSparqlQuery, listReadableResources, readSandboxConfig, MIME,
  type SandboxContext, type SandboxConfig } from './app-sparql-sandbox.mts';
import type { SearchSource, SourceSearchRequest, SourceSearchPage } from './provider-search-coordinator.mts';

interface Admission {
  readonly appUri:string;
  readonly podOwner:string;
  readonly dataset:string;
  readonly epoch:string;
}
type Authenticate=()=>Promise<Admission|null>;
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
function admitted(value:Admission|null):value is Admission {
  return !!value&&iri(value.appUri)&&iri(value.podOwner)&&value.appUri!==value.podOwner&&
    typeof value.dataset==='string'&&/^[a-z0-9][a-z0-9._-]{0,127}$/u.test(value.dataset)&&
    !['system','settings'].includes(value.dataset)&&typeof value.epoch==='string'&&
    value.epoch.length>0&&Buffer.byteLength(value.epoch)<=256;
}
function same(a:Admission,b:Admission|null):boolean {
  return admitted(b)&&a.appUri===b.appUri&&a.podOwner===b.podOwner&&a.dataset===b.dataset&&a.epoch===b.epoch;
}
function typedQuery(request:SourceSearchRequest):string {
  // No arbitrary SPARQL, field names, shapes or predicates from the client.
  // JSON string escaping for quote/backslash is valid SPARQL; exclude control
  // code points and malformed Unicode rather than allowing other escape forms.
  if(typeof request.query!=='string'||!request.query.trim()||Buffer.byteLength(request.query)>512||
    request.query!==Buffer.from(request.query,'utf8').toString('utf8')||[...request.query].some(ch=>ch.codePointAt(0)!<32||ch.codePointAt(0)===127)||
    !Number.isSafeInteger(request.limit)||request.limit<1||request.limit>100||request.cursor!==undefined)throw fail();
  const literal=JSON.stringify(request.query.trim());
  const pairs=FIELDS.map(([type,field])=>`(<${AS}${type}> <${AS}${field}>)`).join(' ');
  return `SELECT DISTINCT ?resource WHERE {
    ?container <http://www.w3.org/ns/ldp#contains> ?resource .
    ?resource a ?kind ; ?field ?value .
    VALUES (?kind ?field) { ${pairs} }
    FILTER(isIRI(?resource) && isLiteral(?value))
    FILTER(CONTAINS(LCASE(STR(?value)),LCASE(${literal})))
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
 * Until scoped encrypted pagination qualifies, over-limit results are refused.
 */
export function createAuthorizedAppPodSearch(ctx:SandboxContext,authenticate:Authenticate,
  config:SandboxConfig=readSandboxConfig()):SearchSource {
  return {async search(request:SourceSearchRequest,signal:AbortSignal):Promise<SourceSearchPage>{
    signal.throwIfAborted();
    const query=typedQuery(request);
    const limit=request.limit;
    const admission=await authenticate();
    if(!admitted(admission))throw fail();
    const scope=Object.freeze({...admission});
    await verifyApp(ctx,scope);
    signal.throwIfAborted();
    const input={appUri:scope.appUri,podOwner:scope.podOwner,dataset:scope.dataset,config};
    const result=await executeAppSparqlQuery(ctx,{...input,query,accept:MIME.SPARQL_JSON});
    signal.throwIfAborted();
    if(result.responseType!==MIME.SPARQL_JSON||!Array.isArray(result.body)||result.body.length>limit)throw fail();
    const seen=new Set<string>();
    const results=Array.from(result.body,(row:unknown)=>{
      if(!row||typeof row!=='object')throw fail();
      const term=(row as {resource?:{termType?:unknown;value?:unknown}}).resource;
      if(!term||term.termType!=='NamedNode'||!iri(term.value)||seen.has(term.value))throw fail();
      seen.add(term.value);
      return {resourceId:term.value};
    });
    // Re-evaluate grants and resource ACLs after snapshot execution; do not
    // return a partial answer from a scope that changed while querying.
    if(!same(scope,await authenticate()))throw fail();
    await verifyApp(ctx,scope);
    const readable=await listReadableResources(ctx,input);
    const current=new Set(readable.resources);
    if(results.some(row=>!current.has(row.resourceId)))throw fail();
    if(!same(scope,await authenticate()))throw fail();
    signal.throwIfAborted();
    return {results};
  }};
}
