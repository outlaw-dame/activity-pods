// Inactive owner-Pod birth reservation only. No active caller, creation,
// managed pointer, Add/Remove, signer, public route or delivery. The eventual
// creation coordinator must allocate these IDs internally under the owner Pod.
// This refuses existing resources and retained historical identities in the
// same store update. A reservation is not a membership/visibility grant.
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { resolveNativeRegistrationOwner } from '../services/utils/sai-v23-policy.mts';
import { deriveManagedBirthIdentity, type ManagedBirthIdentity } from './activitypub-managed-birth-identity.mts';

const NS='urn:apods:managed-conversation:v2:';
const LEDGER='<urn:apods:managed-conversation:v2>';
const AS='https://www.w3.org/ns/activitystreams#';
const ACL='http://www.w3.org/ns/auth/acl#';
const XSD='http://www.w3.org/2001/XMLSchema#';
const RDF='http://www.w3.org/1999/02/22-rdf-syntax-ns#';
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const epochPattern=/^[0-9a-f]{64}$/u;
const digestString=(value:unknown):value is string=>typeof value==='string'&&epochPattern.test(value);
const term=(v:string)=>`<${v}>`;
const property=(v:string)=>term(NS+v);
const lit=(v:string)=>JSON.stringify(v);
const graph=(v:string)=>`GRAPH ${LEDGER} { ${v} }`;
type Resource=Record<string,unknown>;
interface Context {
  meta: Resource;
  call: (action:string,params:Resource,options?:{meta?:Resource; timeout?:number; retries?:number})=>Promise<unknown>;
}
interface Allocation { rootUri:string; activityUri:string }
interface Reservation { state:'reserved'|'withdrawn'; epoch:string; attempt:string }
type Result = {ok:true;state:'reserved'|'withdrawn';epoch:string} |
  {ok:false;error:'NOT_AUTHORIZED'|'CONFLICT'|'UNAVAILABLE'};
async function ownerIdentity(ctx:Context,allocation:Allocation,baseUrl:unknown):Promise<ManagedBirthIdentity|null>{
  const meta={...ctx.meta};
  const owner=await resolveNativeRegistrationOwner({meta,call:async(name,params,opts)=>{
    const account=await ctx.call(name,params,{...opts,meta});
    if(account&&typeof account==='object'&&'group' in account&&account.group!==undefined&&account.group!==false)throw Error('Group owner refused');
    return account;
  }});
  const ids=deriveManagedBirthIdentity({actorUri:owner,rootUri:allocation.rootUri,activityUri:allocation.activityUri,
    baseUrl,account:{webId:owner,username:meta.dataset,group:false}});
  if(!ids)return null;
  // Narrow initial managed creation allocator shape. Actual coordinator
  // allocation and private staging container remain future integration gates.
  const rootPrefix=`${owner}/posts/`,createPrefix=`${owner}/activities/`;
  if(!ids.root.startsWith(rootPrefix)||!ids.create.startsWith(createPrefix)||
    !uuid.test(ids.root.slice(rootPrefix.length))||!uuid.test(ids.create.slice(createPrefix.length)))return null;
  return ids;
}
type Edge=readonly [string,string];
function edges(ids:ManagedBirthIdentity,state:string,epoch:string,attempt:string):Edge[]{
  return [[term(`${RDF}type`),property('BirthReservation')],[property('scope'),term(ids.scopeId)],
    [property('owner'),term(ids.owner)],[property('root'),term(ids.root)],[property('create'),term(ids.create)],
    [property('history'),term(ids.managedHistory)],[property('posts'),term(ids.posts)],
    [property('draftRoot'),term(ids.draftRoot)],[property('draftCreate'),term(ids.draftCreate)],[property('state'),state],
    [property('epoch'),epoch],[property('attempt'),attempt]];
}
function triples(ids:ManagedBirthIdentity,state:string,epoch:string,attempt:string){
  return edges(ids,state,epoch,attempt).map(([p,o])=>`${term(ids.birthReceiptId)} ${p} ${o} .`).join('\n');
}
function exact(ids:ManagedBirthIdentity,state:string,epoch:string,attempt:string){
  const allowed=edges(ids,state,epoch,attempt).map(([p,o])=>`(sameTerm(?extraP,${p}) && sameTerm(?extraO,${o}))`).join(' || ');
  return graph(`${triples(ids,state,epoch,attempt)} FILTER NOT EXISTS { ${term(ids.birthReceiptId)} ?extraP ?extraO . FILTER(!(${allowed})) }`);
}
interface Binding {type?:unknown;termType?:unknown;value?:unknown;datatype?:unknown;language?:unknown;'xml:lang'?:unknown}
function stringBinding(v:Binding|undefined):string|null {
  if(!v||typeof v.value!=='string'||(v.type===undefined&&v.termType===undefined)||
    (v.type!==undefined&&!['literal','typed-literal'].includes(String(v.type)))||
    (v.termType!==undefined&&v.termType!=='Literal')||v.language||v['xml:lang']!==undefined)return null;
  const datatype=typeof v.datatype==='string'?v.datatype:(v.datatype as {value?:unknown}|undefined)?.value;
  return datatype===`${XSD}string`||(v.type==='literal'&&v.termType===undefined&&v.datatype===undefined)?v.value:null;
}
const opts=(ids:ManagedBirthIdentity)=>({meta:{dataset:ids.dataset,webId:'system',$cache:false}});
async function read(ctx:Context,ids:ManagedBirthIdentity):Promise<Reservation|null>{
  const query=`SELECT ?state ?epoch ?attempt WHERE { ${exact(ids,'?state','?epoch','?attempt')}
    FILTER(DATATYPE(?state)=${term(`${XSD}string`)} && DATATYPE(?epoch)=${term(`${XSD}string`)} && DATATYPE(?attempt)=${term(`${XSD}string`)}) } LIMIT 2`;
  const result=await ctx.call('triplestore.query',{query,dataset:ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
  if(!Array.isArray(result)||result.length!==1)return null;
  const row=result[0] as {state?:Binding;epoch?:Binding;attempt?:Binding};
  const state=stringBinding(row.state),epoch=stringBinding(row.epoch),attempt=stringBinding(row.attempt);
  return (state==='reserved'||state==='withdrawn')&&epoch&&attempt&&epochPattern.test(epoch)&&uuid.test(attempt)
    ? {state,epoch,attempt}:null;
}
function absent(uri:string){
  const id=term(uri);
  // Reject any existing subject or retained reference, in the owner's
  // default or named graphs, including prior tombstones and history.
  return `FILTER NOT EXISTS { ${id} ?p ?o . }
    FILTER NOT EXISTS { ?s ?p ${id} . }
    FILTER NOT EXISTS { GRAPH ?g { ${id} ?p ?o . } }
    FILTER NOT EXISTS { GRAPH ?g { ?s ?p ${id} . } }`;
}
function actorGuard(ids:ManagedBirthIdentity){
  const owner=term(ids.owner);
  return `${owner} a ${term(`${AS}Person`)} .
    FILTER NOT EXISTS { ${owner} a ?otherType . VALUES ?otherType { ${['Group','Service','Application','Organization'].map(t=>term(AS+t)).join(' ')} } }
    FILTER EXISTS { GRAPH <http://semapps.org/webacl> { ?acl a ${term(`${ACL}Authorization`)} ;
      ${term(`${ACL}accessTo`)} ${owner} ; ${term(`${ACL}mode`)} ${term(`${ACL}Read`)} ;
      ${term(`${ACL}agentClass`)} <http://xmlns.com/foaf/0.1/Agent> . } }`;
}
async function update(ctx:Context,ids:ManagedBirthIdentity,query:string){
  // Ambiguous acknowledgement is resolved by exact same-store readback,
  // never blind retry or success based on a generated epoch.
  try{await ctx.call('triplestore.update',{query,dataset:ids.dataset,webId:'system'},opts(ids));}catch{/* readback next */}
}

// Internal-only input must come from trusted creation coordinator allocation
// and explicit direct owner choice. No route or caller yet.
export async function reserveManagedBirthConsent(ctx:Context,input:Allocation&{explicitOwnerChoice:true},baseUrl:unknown):Promise<Result>{
  let ids:ManagedBirthIdentity|null;
  try{
    if(input.explicitOwnerChoice!==true||Object.keys(input).sort().join(',')!=='activityUri,explicitOwnerChoice,rootUri')return {ok:false,error:'NOT_AUTHORIZED'};
    ids=await ownerIdentity(ctx,input,baseUrl);
  }catch{return {ok:false,error:'NOT_AUTHORIZED'};}
  if(!ids)return {ok:false,error:'NOT_AUTHORIZED'};
  try{
    const epoch=randomBytes(32).toString('hex'),attempt=randomUUID();
    const insert=`INSERT { ${graph(triples(ids,lit('reserved'),lit(epoch),lit(attempt)))} } WHERE {
      ${actorGuard(ids)}
      ${[ids.root,ids.create,ids.posts,ids.managedHistory,ids.ordinaryHistory,ids.rootAddId,ids.draftRoot,ids.draftCreate].map(absent).join('\n')}
      FILTER NOT EXISTS { ${graph(`${term(ids.birthReceiptId)} ?p ?o .`)} }
      FILTER NOT EXISTS { ${graph(`?prior ${property('scope')} ${term(ids.scopeId)} .`)} } }`;
    await update(ctx,ids,insert);
    const state=await read(ctx,ids);
    return state?.state==='reserved'&&state.epoch===epoch&&state.attempt===attempt
      ? {ok:true,state:'reserved',epoch}:{ok:false,error:'CONFLICT'};
  }catch{return {ok:false,error:'UNAVAILABLE'};}
}
export async function readManagedBirthConsent(ctx:Context,input:Allocation,baseUrl:unknown):Promise<{state:Reservation['state'];epoch:string}|null>{
  try{if(Object.keys(input).sort().join(',')!=='activityUri,rootUri')return null;
    const ids=await ownerIdentity(ctx,input,baseUrl);const state=ids?await read(ctx,ids):null;
    return state?{state:state.state,epoch:state.epoch}:null;
  }catch{return null;}
}
// Withdrawal permanently retains the birth identity and epoch; never
// deletes staged root/Create or grants visibility. A stale epoch cannot act.
export async function withdrawManagedBirthConsent(ctx:Context,input:Allocation&{expectedEpoch:string},baseUrl:unknown):Promise<Result>{
  let ids:ManagedBirthIdentity|null;
  try{
    if(Object.keys(input).sort().join(',')!=='activityUri,expectedEpoch,rootUri')return {ok:false,error:'NOT_AUTHORIZED'};
    ids=await ownerIdentity(ctx,input,baseUrl);
  }catch{return {ok:false,error:'NOT_AUTHORIZED'};}
  if(!ids)return {ok:false,error:'NOT_AUTHORIZED'};
  try{
    if(typeof input.expectedEpoch!=='string'||!digestString(input.expectedEpoch))return {ok:false,error:'CONFLICT'};
    const prior=await read(ctx,ids);
    if(!prior||prior.epoch!==input.expectedEpoch)return {ok:false,error:'CONFLICT'};
    if(prior.state==='withdrawn')return {ok:true,state:'withdrawn',epoch:prior.epoch};
    const edge=(state:string)=>graph(`${term(ids!.birthReceiptId)} ${property('state')} ${lit(state)} .`);
    await update(ctx,ids,`DELETE { ${edge('reserved')} } INSERT { ${edge('withdrawn')} } WHERE {
      ${exact(ids,lit('reserved'),lit(prior.epoch),lit(prior.attempt))} }`);
    const state=await read(ctx,ids);
    return state?.state==='withdrawn'&&state.epoch===prior.epoch&&state.attempt===prior.attempt
      ? {ok:true,state:'withdrawn',epoch:state.epoch}:{ok:false,error:'CONFLICT'};
  }catch{return {ok:false,error:'UNAVAILABLE'};}
}


const AS_CONTEXT='https://www.w3.org/ns/activitystreams';
const ACL_GRAPH='<http://semapps.org/webacl>';
const LDP='http://www.w3.org/ns/ldp#';
const reviewId=(ids:ManagedBirthIdentity)=>`${ids.birthReceiptId}:draft-review`;
function exactResource(uri:string,exactEdges:Edge[]){
  const statements=exactEdges.map(([p,o])=>`${term(uri)} ${p} ${o} .`).join('\n');
  const allowed=exactEdges.map(([p,o])=>`(sameTerm(?otherP,${p}) && sameTerm(?otherO,${o}))`).join(' || ');
  return `${statements} FILTER NOT EXISTS { ${term(uri)} ?otherP ?otherO . FILTER(!(${allowed})) }`;
}
function privateDraftGuard(ids:ManagedBirthIdentity,content:string){
  const root=term(ids.draftRoot),draft=term(ids.draftCreate),owner=term(ids.owner);
  const staging=term(`${ids.owner}/managed-private-staging`);
  const ownerRights=(uri:string)=>`FILTER EXISTS { GRAPH ${ACL_GRAPH} { ?own ${term(`${ACL}accessTo`)} ${uri}; ${term(`${ACL}agent`)} ${owner}; ${term(`${ACL}mode`)} ${term(`${ACL}Read`)} . } }
    FILTER NOT EXISTS { GRAPH ${ACL_GRAPH} { ?other ${term(`${ACL}accessTo`)} ${uri}; ?who ?agent .
      VALUES ?who { ${[`${ACL}agent`,`${ACL}agentGroup`,`${ACL}agentClass`].map(term).join(' ')} }
      FILTER(!sameTerm(?who,${term(`${ACL}agent`)}) || !sameTerm(?agent,${owner})) } }`;
  return `${exactResource(ids.draftRoot,[[term(`${RDF}type`),term(`${AS}Note`)],[term(`${AS}attributedTo`),owner],[term(`${AS}to`),owner],[term(`${AS}content`),lit(content)]])}
    ${exactResource(ids.draftCreate,[[term(`${RDF}type`),term(`${AS}Create`)],[term(`${AS}actor`),owner],[term(`${AS}to`),owner],[term(`${AS}object`),root]])}
    ${staging} ${term(`${LDP}contains`)} ${root}, ${draft} .
    FILTER NOT EXISTS { ?ancestor ${term(`${LDP}contains`)} ${staging} . }
    FILTER NOT EXISTS { ?container ${term(`${LDP}contains`)} ?item . VALUES ?item { ${root} ${draft} } FILTER(!sameTerm(?container,${staging})) }
    ${ownerRights(root)} ${ownerRights(draft)} ${ownerRights(staging)}
    FILTER NOT EXISTS { GRAPH ${ACL_GRAPH} { ?defaultRight ${term(`${ACL}default`)} ${staging}; ?who ?agent .
      VALUES ?who { ${[`${ACL}agent`,`${ACL}agentGroup`,`${ACL}agentClass`].map(term).join(' ')} }
      FILTER(!sameTerm(?who,${term(`${ACL}agent`)}) || !sameTerm(?agent,${owner})) } }`;
}
function asRecord(v:unknown):Resource|null{return v&&typeof v==='object'&&!Array.isArray(v)?v as Resource:null;}
function exactMap(value:Resource,expected:Resource){return Object.keys(value).length===Object.keys(expected).length&&Object.entries(expected).every(([k,v])=>value[k]===v);}
async function observeDraft(ctx:Context,ids:ManagedBirthIdentity,epoch:string){
  const stored=await read(ctx,ids);
  if(stored?.state!=='reserved'||stored.epoch!==epoch)return null;
  const ldp=async(uri:string,viewer:string)=>ctx.call('ldp.resource.get',{resourceUri:uri,webId:viewer,accept:'application/ld+json',jsonContext:AS_CONTEXT},
    {meta:{dataset:ids.dataset,webId:viewer,$cache:false}});
  const [note,create]=await Promise.all([ldp(ids.draftRoot,ids.owner),ldp(ids.draftCreate,ids.owner)]).then(v=>v.map(asRecord));
  if(!note||!create||typeof note.content!=='string'||!note.content||Buffer.byteLength(note.content)>64*1024||
    Buffer.from(note.content).toString()!==note.content)return null;
  if(!exactMap(note,{'@context':AS_CONTEXT,id:ids.draftRoot,type:'Note',attributedTo:ids.owner,to:ids.owner,content:note.content})||
    !exactMap(create,{'@context':AS_CONTEXT,id:ids.draftCreate,type:'Create',actor:ids.owner,to:ids.owner,object:ids.draftRoot}))return null;
  const denied=await Promise.all([ids.draftRoot,ids.draftCreate].map(async uri=>{
    try{await ldp(uri,'anon');return false;}catch(error){return [401,403,404].includes(Number((error as {code?:unknown})?.code));}
  }));
  if(!denied.every(Boolean))return null;
  const digest=createHash('sha256').update(JSON.stringify(['managed-birth-draft-v2',ids.birthReceiptId,epoch,ids.draftRoot,ids.draftCreate,note.content])).digest('hex');
  return {stored,content:note.content,digest};
}

// Read-only pre-sign fixture candidate. This returns no signing capability or final public maps.
export async function observeManagedBirthDraftDigest(ctx:Context,input:Allocation&{expectedEpoch:string},baseUrl:unknown):Promise<string|null>{
  try{
    if(Object.keys(input).sort().join(',')!=='activityUri,expectedEpoch,rootUri')return null;
    const ids=await ownerIdentity(ctx,input,baseUrl);
    if(!ids||!digestString(input.expectedEpoch))return null;
    const candidate=await observeDraft(ctx,ids,input.expectedEpoch);
    return candidate?.digest??null;
  }catch{return null;}
}

// Inactive direct-owner explicit review receipt. Historical evidence only, never permission to publish.
export async function confirmManagedBirthDraftReview(ctx:Context,input:Allocation&{expectedEpoch:string;expectedDraftDigest:string;explicitPublishChoice:true},baseUrl:unknown):Promise<boolean>{
  try{
    if(Object.keys(input).sort().join(',')!=='activityUri,expectedDraftDigest,expectedEpoch,explicitPublishChoice,rootUri'||
      input.explicitPublishChoice!==true||!digestString(input.expectedEpoch)||!digestString(input.expectedDraftDigest))return false;
    const ids=await ownerIdentity(ctx,input,baseUrl);if(!ids)return false;
    const candidate=await observeDraft(ctx,ids,input.expectedEpoch);
    if(!candidate||candidate.digest!==input.expectedDraftDigest)return false;
    const review=term(reviewId(ids));
    const reviewEdges:Edge[]=[[term(`${RDF}type`),property('BirthDraftReview')],[property('birth'),term(ids.birthReceiptId)],
      [property('epoch'),lit(candidate.stored.epoch)],[property('digest'),lit(candidate.digest)]];
    const reviewStatements=reviewEdges.map(([p,o])=>`${review} ${p} ${o} .`).join('\n');
    const exactReview=graph(exactResource(reviewId(ids),reviewEdges));
    // The single store mutation binds explicit owner consent to an immutable
    // observed private draft revision; it cannot make any resource public.
    await update(ctx,ids,`INSERT { ${graph(reviewStatements)} } WHERE {
      ${actorGuard(ids)} ${exact(ids,lit('reserved'),lit(candidate.stored.epoch),lit(candidate.stored.attempt))}
      ${privateDraftGuard(ids,candidate.content)}
      FILTER NOT EXISTS { ${graph(`${review} ?reviewP ?reviewO .`)} } }`);
    const rows=await ctx.call('triplestore.query',{query:`SELECT ?digest WHERE { ${exactReview}
      ${graph(`${review} ${property('digest')} ?digest .`)} ${actorGuard(ids)}
      ${exact(ids,lit('reserved'),lit(candidate.stored.epoch),lit(candidate.stored.attempt))}
      ${privateDraftGuard(ids,candidate.content)} } LIMIT 2`,dataset:ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
    return Array.isArray(rows)&&rows.length===1&&stringBinding((rows[0] as {digest?:Binding}).digest)===candidate.digest;
  }catch{return false;}
}


function finalResourceAbsent(ids:ManagedBirthIdentity,uri:string){
  const id=term(uri);
  return `FILTER NOT EXISTS { ${id} ?p ?o . }
    FILTER NOT EXISTS { ?s ?p ${id} . }
    FILTER NOT EXISTS { GRAPH ?g { ${id} ?p ?o . } }
    FILTER NOT EXISTS { GRAPH ?g { ?s ?p ${id} . FILTER(!sameTerm(?g,${LEDGER}) || !sameTerm(?s,${term(ids.birthReceiptId)})) } }`;
}
export interface ReviewedManagedBirth {
  ids:ManagedBirthIdentity;epoch:string;digest:string;activity:Resource;
}
// Existing signing authority can consume only this fixed, reviewed, text-only
// newborn root candidate. No external activity map or caller-supplied actor,
// draft URI, target, context, key or arbitrary signing content.
export async function readReviewedManagedBirthForProof(ctx:Context,input:Allocation&{expectedEpoch:string;expectedDraftDigest:string},baseUrl:unknown):Promise<ReviewedManagedBirth|null>{
  try{
    if(Object.keys(input).sort().join(',')!=='activityUri,expectedDraftDigest,expectedEpoch,rootUri'||
      !digestString(input.expectedEpoch)||!digestString(input.expectedDraftDigest))return null;
    const ids=await ownerIdentity(ctx,input,baseUrl);if(!ids)return null;
    const candidate=await observeDraft(ctx,ids,input.expectedEpoch);
    if(!candidate||candidate.digest!==input.expectedDraftDigest)return null;
    const reviewEdges:Edge[]=[[term(`${RDF}type`),property('BirthDraftReview')],[property('birth'),term(ids.birthReceiptId)],
      [property('epoch'),lit(candidate.stored.epoch)],[property('digest'),lit(candidate.digest)]];
    const where=`${actorGuard(ids)} ${exact(ids,lit('reserved'),lit(candidate.stored.epoch),lit(candidate.stored.attempt))}
      ${graph(exactResource(reviewId(ids),reviewEdges))} ${privateDraftGuard(ids,candidate.content)}
      ${[ids.root,ids.create,ids.posts,ids.ordinaryHistory,ids.managedHistory,ids.rootAddId].map(uri=>finalResourceAbsent(ids,uri)).join('\n')}`;
    const selected=await ctx.call('triplestore.query',{query:`SELECT ?digest WHERE { ${where} ${graph(`${term(reviewId(ids))} ${property('digest')} ?digest .`)} } LIMIT 2`,
      dataset:ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
    if(!Array.isArray(selected)||selected.length!==1||stringBinding((selected[0] as {digest?:Binding}).digest)!==candidate.digest)return null;
    const audience=`${AS}Public`;
    // This uses the primary FEP's declared JSON-LD context on the root object.
    // Actual remote context interpretation/serializer still needs peer proof.
    const root={'@context':[AS_CONTEXT,'https://w3id.org/fep/171b'],id:ids.root,type:'Note',
      attributedTo:ids.owner,to:audience,content:candidate.content,context:ids.posts,contextHistory:ids.managedHistory};
    return {ids,epoch:candidate.stored.epoch,digest:candidate.digest,
      activity:{'@context':AS_CONTEXT,id:ids.create,type:'Create',actor:ids.owner,object:root,to:audience,context:ids.managedHistory}};
  }catch{return null;}
}
