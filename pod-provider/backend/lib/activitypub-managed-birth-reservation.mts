/**
 * Inactive owner-Pod birth reservation and review, with an explicitly
 * disposable atomic materialization/scoped reader proof. No active creator,
 * route, managed admission, event, delivery or second storage authority.
 * Only existing native ownership, allocation, key and conditional store
 * mechanisms are used. Historical fixture-only reservations do not become
 * runtime permission.
 */
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { createRequire } from 'node:module';
import path from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { podDatasetOf } from '../middlewares/collection-pod-dataset.mts';
import { isSafeIri } from '../middlewares/lazy-post-collections.mts';
import { resolveLocalFollowersUri } from '../utils/activitypub-delivery-planner.mts';
import { CAN_REPLY_IRI,describeReplyPolicy } from '../utils/reply-policies.mts';
import { resolveNativeRegistrationOwner } from '../services/utils/sai-v23-policy.mts';
import { storedOwnerAssertionKeyWhere } from './activitypub-root-admission-receipt.mts';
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
interface Reservation { state:'reserved'|'withdrawn'|'materialized'; epoch:string; attempt:string }
type Result = {ok:true;state:'reserved'|'withdrawn'|'materialized';epoch:string} |
  {ok:false;error:'NOT_AUTHORIZED'|'CONFLICT'|'UNAVAILABLE'};
async function nativeOwner(ctx:Context){
  const meta={...ctx.meta};
  const owner=await resolveNativeRegistrationOwner({meta,call:async(name,params,opts)=>{
    const account=await ctx.call(name,params,{...opts,meta});
    if(account&&typeof account==='object'&&'group' in account&&account.group!==undefined&&account.group!==false)throw Error('Group owner refused');
    return account;
  }});
  return {owner,dataset:meta.dataset};
}
async function ownerIdentity(ctx:Context,allocation:Allocation,baseUrl:unknown):Promise<ManagedBirthIdentity|null>{
  const {owner,dataset}=await nativeOwner(ctx);
  const ids=deriveManagedBirthIdentity({actorUri:owner,rootUri:allocation.rootUri,activityUri:allocation.activityUri,
    baseUrl,account:{webId:owner,username:dataset,group:false}});
  if(!ids)return null;
  // Actual native storage root is authoritative; both ordinary allocations
  // are direct child UUIDs even though they have different logical containers.
  const storageRoot=await ctx.call('solid-storage.getUrl',{webId:owner},{meta:{dataset:ids.dataset,webId:owner,$cache:false}});
  if(storageRoot!==ids.storageRoot)return null;
  const prefix=`${ids.storageRoot}/`;
  if(!ids.root.startsWith(prefix)||!ids.create.startsWith(prefix)||
    !uuid.test(ids.root.slice(prefix.length))||!uuid.test(ids.create.slice(prefix.length)))return null;
  return ids;
}
type Edge=readonly [string,string];
function edges(ids:ManagedBirthIdentity,state:string,epoch:string,attempt:string):Edge[]{
  return [[term(`${RDF}type`),property('BirthReservation')],[property('scope'),term(ids.scopeId)],
    [property('owner'),term(ids.owner)],[property('root'),term(ids.root)],[property('create'),term(ids.create)],
    [property('history'),term(ids.managedHistory)],[property('posts'),term(ids.posts)],[property('storageRoot'),term(ids.storageRoot)],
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
  return (state==='reserved'||state==='withdrawn'||state==='materialized')&&epoch&&attempt&&epochPattern.test(epoch)&&uuid.test(attempt)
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
      ${[ids.root,ids.create,ids.posts,ids.managedHistory,ids.ordinaryHistory,ids.replies,ids.rootAddId,ids.draftRoot,ids.draftCreate].map(absent).join('\n')}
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
    if(prior.state!=='reserved')return {ok:false,error:'CONFLICT'};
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
const DC='http://purl.org/dc/terms/';
interface DraftTags {created:string;modified:string;creator:string}
interface DraftMetadata {note:DraftTags;create:DraftTags}
const dateLiteral=(value:string)=>`${lit(value)}^^${term(`${XSD}dateTime`)}`;
function tagEdges(tags:DraftTags):Edge[]{return [[term(`${DC}created`),dateLiteral(tags.created)],[term(`${DC}modified`),dateLiteral(tags.modified)],[term(`${DC}creator`),term(tags.creator)]];}
function privateDraftGuard(ids:ManagedBirthIdentity,content:string,tags:DraftMetadata){
  const root=term(ids.draftRoot),draft=term(ids.draftCreate),owner=term(ids.owner);
  const staging=term(`${ids.storageRoot}/managed-private-staging`);
  const ownerRights=(uri:string)=>`FILTER EXISTS { GRAPH ${ACL_GRAPH} { ?own ${term(`${ACL}accessTo`)} ${uri}; ${term(`${ACL}agent`)} ${owner}; ${term(`${ACL}mode`)} ${term(`${ACL}Read`)} . } }
    FILTER NOT EXISTS { GRAPH ${ACL_GRAPH} { ?other ${term(`${ACL}accessTo`)} ${uri}; ?who ?agent .
      VALUES ?who { ${[`${ACL}agent`,`${ACL}agentGroup`,`${ACL}agentClass`].map(term).join(' ')} }
      FILTER(!sameTerm(?who,${term(`${ACL}agent`)}) || !sameTerm(?agent,${owner})) } }`;
  return `${exactResource(ids.draftRoot,[[term(`${RDF}type`),term(`${AS}Note`)],[term(`${AS}attributedTo`),owner],[term(`${AS}to`),owner],[term(`${AS}content`),lit(content)],...tagEdges(tags.note)])}
    ${exactResource(ids.draftCreate,[[term(`${RDF}type`),term(`${AS}Create`)],[term(`${AS}actor`),owner],[term(`${AS}to`),owner],[term(`${AS}object`),root],...tagEdges(tags.create)])}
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
function readTags(value:Resource,owner:string):{base:Resource;tags:DraftTags}|null{
  const base={...value};
  const date=(v:unknown)=>{
    const node=asRecord(v);if(!node||Object.keys(node).length!==2)return null;
    const type=node.type??node['@type'],time=node['@value'];
    if(!['xsd:dateTime',`${XSD}dateTime`].includes(String(type))||typeof time!=='string'||
      !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z$/u.test(time)||!Number.isFinite(Date.parse(time)))return null;
    return time;
  };
  const created=date(base[`${DC}created`]),modified=date(base[`${DC}modified`]),creator=asRecord(base[`${DC}creator`]);
  if(!created||!modified||Date.parse(created)>Date.parse(modified)||!creator||Object.keys(creator).length!==1||
    (creator.id??creator['@id'])!==owner)return null;
  delete base[`${DC}created`];delete base[`${DC}modified`];delete base[`${DC}creator`];
  return {base,tags:{created,modified,creator:owner}};
}
type ManagedAudienceMode='public-only'|'public-followers';
interface AudienceChoice {mode:ManagedAudienceMode;followers:string|null}
interface AudienceInput {audienceMode?:ManagedAudienceMode}
function exactInputKeys(input:object&AudienceInput,required:string[]){
  const keys=Object.keys(input).sort();
  return isDeepStrictEqual(keys,[...required,...(Object.hasOwn(input,'audienceMode')?['audienceMode']:[])].sort())&&
    (!Object.hasOwn(input,'audienceMode')||input.audienceMode==='public-only'||input.audienceMode==='public-followers');
}
function audienceWhere(ids:ManagedBirthIdentity,choice:AudienceChoice){
  if(choice.mode==='public-only')return '';
  const follower=term(choice.followers!);
  return `${term(ids.owner)} ${term(AS+'followers')} ${follower} .
    ${follower} a ${term(AS+'Collection')} .
    FILTER NOT EXISTS { ${term(ids.owner)} ${term(AS+'followers')} ?otherFollowers . FILTER(!sameTerm(?otherFollowers,${follower})) }`;
}
async function currentAudience(ctx:Context,ids:ManagedBirthIdentity,mode:ManagedAudienceMode):Promise<AudienceChoice|null>{
  if(mode==='public-only')return {mode,followers:null};
  if(mode!=='public-followers')return null;
  const followers=await resolveLocalFollowersUri({call:(name,params)=>ctx.call(name,params as Resource,opts(ids))},ids.owner,ids.dataset);
  if(followers!==ids.owner+'/followers')return null;
  const choice={mode,followers};
  const rows=await ctx.call('triplestore.query',{query:`SELECT ?f WHERE { ${audienceWhere(ids,choice)} ${term(ids.owner)} ${term(AS+'followers')} ?f } LIMIT 2`,
    dataset:ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
  if(!Array.isArray(rows)||rows.length!==1||iriBinding((rows[0] as {f?:Binding}).f)!==followers)return null;
  return choice;
}
function audienceEdges(choice:AudienceChoice):Edge[]{
  return choice.followers?[[property('audienceMode'),lit(choice.mode)],[property('followers'),term(choice.followers)]]:[];
}
async function observeDraft(ctx:Context,ids:ManagedBirthIdentity,epoch:string,mode:ManagedAudienceMode='public-only'){
  const stored=await read(ctx,ids);
  if(stored?.state!=='reserved'||stored.epoch!==epoch)return null;
  const choice=await currentAudience(ctx,ids,mode);if(!choice)return null;
  const ldp=async(uri:string,viewer:string)=>ctx.call('ldp.resource.get',{resourceUri:uri,webId:viewer,accept:'application/ld+json',jsonContext:AS_CONTEXT},
    {meta:{dataset:ids.dataset,webId:viewer,$cache:false}});
  const [note,create]=await Promise.all([ldp(ids.draftRoot,ids.owner),ldp(ids.draftCreate,ids.owner)]).then(v=>v.map(asRecord));
  if(!note||!create||typeof note.content!=='string'||!note.content||Buffer.byteLength(note.content)>64*1024||
    Buffer.from(note.content).toString()!==note.content)return null;
  const taggedNote=readTags(note,ids.owner),taggedCreate=readTags(create,ids.owner);
  if(!taggedNote||!taggedCreate||
    !exactMap(taggedNote.base,{'@context':AS_CONTEXT,id:ids.draftRoot,type:'Note',attributedTo:ids.owner,to:ids.owner,content:note.content})||
    !exactMap(taggedCreate.base,{'@context':AS_CONTEXT,id:ids.draftCreate,type:'Create',actor:ids.owner,to:ids.owner,object:ids.draftRoot}))return null;
  const tags={note:taggedNote.tags,create:taggedCreate.tags};
  const denied=await Promise.all([ids.draftRoot,ids.draftCreate].map(async uri=>{
    try{await ldp(uri,'anon');return false;}catch(error){return [401,403,404].includes(Number((error as {code?:unknown})?.code));}
  }));
  if(!denied.every(Boolean))return null;
  const digest=createHash('sha256').update(JSON.stringify(['managed-birth-draft-v2',ids.birthReceiptId,epoch,ids.draftRoot,ids.draftCreate,note.content,tags,...(choice.followers?[choice]:[])])).digest('hex');
  return {stored,content:note.content,digest,tags,choice};
}

// Read-only pre-sign fixture candidate. This returns no signing capability or final public maps.
export async function observeManagedBirthDraftDigest(ctx:Context,input:Allocation&{expectedEpoch:string}&AudienceInput,baseUrl:unknown):Promise<string|null>{
  try{
    if(!exactInputKeys(input,['activityUri','expectedEpoch','rootUri']))return null;
    const ids=await ownerIdentity(ctx,input,baseUrl);
    if(!ids||!digestString(input.expectedEpoch))return null;
    const candidate=await observeDraft(ctx,ids,input.expectedEpoch,input.audienceMode);
    return candidate?.digest??null;
  }catch{return null;}
}

// Inactive direct-owner explicit review receipt. Historical evidence only, never permission to publish.
export async function confirmManagedBirthDraftReview(ctx:Context,input:Allocation&{expectedEpoch:string;expectedDraftDigest:string;explicitPublishChoice:true}&AudienceInput,baseUrl:unknown):Promise<boolean>{
  try{
    if(!exactInputKeys(input,['activityUri','expectedDraftDigest','expectedEpoch','explicitPublishChoice','rootUri'])||
      input.explicitPublishChoice!==true||!digestString(input.expectedEpoch)||!digestString(input.expectedDraftDigest))return false;
    const ids=await ownerIdentity(ctx,input,baseUrl);if(!ids)return false;
    const candidate=await observeDraft(ctx,ids,input.expectedEpoch,input.audienceMode);
    if(!candidate||candidate.digest!==input.expectedDraftDigest)return false;
    const review=term(reviewId(ids));
    const reviewEdges:Edge[]=[[term(`${RDF}type`),property('BirthDraftReview')],[property('birth'),term(ids.birthReceiptId)],
      [property('epoch'),lit(candidate.stored.epoch)],[property('digest'),lit(candidate.digest)],...audienceEdges(candidate.choice)];
    const reviewStatements=reviewEdges.map(([p,o])=>`${review} ${p} ${o} .`).join('\n');
    const exactReview=graph(exactResource(reviewId(ids),reviewEdges));
    // The single store mutation binds explicit owner consent to an immutable
    // observed private draft revision; it cannot make any resource public.
    await update(ctx,ids,`INSERT { ${graph(reviewStatements)} } WHERE {
      ${actorGuard(ids)} ${exact(ids,lit('reserved'),lit(candidate.stored.epoch),lit(candidate.stored.attempt))}
      ${privateDraftGuard(ids,candidate.content,candidate.tags)} ${audienceWhere(ids,candidate.choice)}
      FILTER NOT EXISTS { ${graph(`${review} ?reviewP ?reviewO .`)} } }`);
    const rows=await ctx.call('triplestore.query',{query:`SELECT ?digest WHERE { ${exactReview}
      ${graph(`${review} ${property('digest')} ?digest .`)} ${actorGuard(ids)}
      ${exact(ids,lit('reserved'),lit(candidate.stored.epoch),lit(candidate.stored.attempt))}
      ${privateDraftGuard(ids,candidate.content,candidate.tags)} ${audienceWhere(ids,candidate.choice)} } LIMIT 2`,dataset:ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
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
  ids:ManagedBirthIdentity;epoch:string;digest:string;activity:Resource;choice:AudienceChoice;
}
// Existing signing authority can consume only this fixed, reviewed, text-only
// newborn root candidate. No external activity map or caller-supplied actor,
// draft URI, target, context, key or arbitrary signing content.
export async function readReviewedManagedBirthForProof(ctx:Context,input:Allocation&{expectedEpoch:string;expectedDraftDigest:string}&AudienceInput,baseUrl:unknown):Promise<ReviewedManagedBirth|null>{
  try{
    if(!exactInputKeys(input,['activityUri','expectedDraftDigest','expectedEpoch','rootUri'])||
      !digestString(input.expectedEpoch)||!digestString(input.expectedDraftDigest))return null;
    const ids=await ownerIdentity(ctx,input,baseUrl);if(!ids)return null;
    const candidate=await observeDraft(ctx,ids,input.expectedEpoch,input.audienceMode);
    if(!candidate||candidate.digest!==input.expectedDraftDigest)return null;
    const reviewEdges:Edge[]=[[term(`${RDF}type`),property('BirthDraftReview')],[property('birth'),term(ids.birthReceiptId)],
      [property('epoch'),lit(candidate.stored.epoch)],[property('digest'),lit(candidate.digest)],...audienceEdges(candidate.choice)];
    const where=`${actorGuard(ids)} ${exact(ids,lit('reserved'),lit(candidate.stored.epoch),lit(candidate.stored.attempt))}
      ${graph(exactResource(reviewId(ids),reviewEdges))} ${privateDraftGuard(ids,candidate.content,candidate.tags)} ${audienceWhere(ids,candidate.choice)}
      ${[ids.root,ids.create,ids.posts,ids.ordinaryHistory,ids.managedHistory,ids.replies,ids.rootAddId].map(uri=>finalResourceAbsent(ids,uri)).join('\n')}`;
    const selected=await ctx.call('triplestore.query',{query:`SELECT ?digest WHERE { ${where} ${graph(`${term(reviewId(ids))} ${property('digest')} ?digest .`)} } LIMIT 2`,
      dataset:ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
    if(!Array.isArray(selected)||selected.length!==1||stringBinding((selected[0] as {digest?:Binding}).digest)!==candidate.digest)return null;
    const audience=`${AS}Public`;
    // This uses the primary FEP's declared JSON-LD context on the root object.
    // Actual remote context interpretation/serializer still needs peer proof.
    const root={'@context':[AS_CONTEXT,'https://w3id.org/fep/171b'],id:ids.root,type:'Note',
      attributedTo:ids.owner,to:audience,...(candidate.choice.followers?{cc:candidate.choice.followers}:{}),content:candidate.content,context:ids.posts,contextHistory:ids.managedHistory,replies:ids.replies};
    return {ids,epoch:candidate.stored.epoch,digest:candidate.digest,choice:candidate.choice,
      activity:{'@context':AS_CONTEXT,id:ids.create,type:'Create',actor:ids.owner,object:root,to:audience,...(candidate.choice.followers?{cc:candidate.choice.followers}:{}),context:ids.managedHistory}};
  }catch{return null;}
}

// Inactive internal coordinator: real existing native allocation and exact
// registered logical container lookup. No external resource IDs are accepted.
export async function allocateManagedBirthWithProvider(ctx:Context,input:{explicitOwnerChoice:true},baseUrl:unknown){
  try{
    if(Object.keys(input).join(',')!=='explicitOwnerChoice'||input.explicitOwnerChoice!==true)return null;
    const {owner,dataset}=await nativeOwner(ctx);
    if(typeof dataset!=='string')return null;
    const nativeMeta={meta:{dataset,webId:owner,$cache:false}};
    const storageRoot=await ctx.call('solid-storage.getUrl',{webId:owner},nativeMeta);
    if(typeof storageRoot!=='string'||!storageRoot.startsWith(`${owner}/`))return null;
    const paths=['/as/object','/as/activity','/as/collection','/managed-private-staging'];
    const containers=await Promise.all(paths.map(async p=>{
      const uri=await ctx.call('ldp.registry.getUri',{path:p,webId:owner},nativeMeta);
      if(uri!==storageRoot+p)return null;
      const options=asRecord(await ctx.call('ldp.registry.getByUri',{containerUri:uri},nativeMeta));
      if(options?.path!==p||await ctx.call('ldp.container.exist',{containerUri:uri},nativeMeta)!==true)return null;
      return uri;
    }));
    if(containers.some(v=>typeof v!=='string'))return null;
    const [objectContainer,activityContainer,,staging]=containers;
    const generate=(containerUri:unknown,slug?:string)=>ctx.call('ldp.resource.generateId',{containerUri,...(slug?{slug}:{})},nativeMeta);
    const [rootUri,activityUri]=await Promise.all([generate(objectContainer),generate(activityContainer)]);
    if(typeof rootUri!=='string'||typeof activityUri!=='string')return null;
    const allocation={rootUri,activityUri};
    const ids=await ownerIdentity(ctx,allocation,baseUrl);if(!ids)return null;
    const targets=await Promise.all([[activityContainer,ids.rootAddId],[staging,ids.draftRoot],[staging,ids.draftCreate]].map(([containerUri,id])=>
      generate(containerUri,String(id).slice(String(id).lastIndexOf('/')+1))));
    if(targets[0]!==ids.rootAddId||targets[1]!==ids.draftRoot||targets[2]!==ids.draftCreate)return null;
    const reservation=await reserveManagedBirthConsent(ctx,{...allocation,explicitOwnerChoice:true},baseUrl);
    return reservation.ok?{ids,epoch:reservation.epoch}:null;
  }catch{return null;}
}


const materializationId=(ids:ManagedBirthIdentity)=>`${ids.birthReceiptId}:materialization`;
// Current published membership authority is separate from immutable birth,
// review and materialization evidence. A historical receipt alone never
// becomes managed permission, and withdrawal never mutates signed content.
type PublishedScopeState='active'|'withdrawn';
interface PublishedScope {state:PublishedScopeState;epoch:string;rawSha:string}
const publishedWithdrawalId=(ids:ManagedBirthIdentity,epoch:string)=>`${ids.scopeId}:withdrawal:${epoch}`;
function publishedScopeEdges(ids:ManagedBirthIdentity,state:string,epoch:string,rawSha:string):Edge[]{
  return [[term(RDF+'type'),property('PublishedManagedScope')],[property('owner'),term(ids.owner)],[property('root'),term(ids.root)],
    [property('history'),term(ids.managedHistory)],[property('birth'),term(ids.birthReceiptId)],[property('materialization'),term(materializationId(ids))],
    [property('state'),state],[property('epoch'),epoch],[property('rawSha'),rawSha]];
}
function publishedWithdrawalEdges(ids:ManagedBirthIdentity,epoch:string,rawSha:string):Edge[]{
  return [[term(RDF+'type'),property('PublishedManagedWithdrawal')],[property('scope'),term(ids.scopeId)],[property('owner'),term(ids.owner)],
    [property('root'),term(ids.root)],[property('history'),term(ids.managedHistory)],[property('epoch'),lit(epoch)],[property('rawSha'),lit(rawSha)]];
}
function publishedReceiptBinding(ids:ManagedBirthIdentity,epoch:string,rawSha:string){
  return graph(`${term(materializationId(ids))} a ${property('BirthMaterialization')} ; ${property('birth')} ${term(ids.birthReceiptId)} ;
    ${property('epoch')} ${epoch} ; ${property('rawSha')} ${rawSha} .
    FILTER NOT EXISTS { ${term(materializationId(ids))} ${property('epoch')} ?otherEpoch . FILTER(!sameTerm(?otherEpoch,${epoch})) }
    FILTER NOT EXISTS { ${term(materializationId(ids))} ${property('rawSha')} ?otherRaw . FILTER(!sameTerm(?otherRaw,${rawSha})) }`);
}
async function currentPublishedScope(ctx:Context,ids:ManagedBirthIdentity):Promise<PublishedScope|null>{
  const rows=await ctx.call('triplestore.query',{query:`SELECT ?state ?epoch ?rawSha WHERE {
      ${graph(exactResource(ids.scopeId,publishedScopeEdges(ids,'?state','?epoch','?rawSha')))}
      ${publishedReceiptBinding(ids,'?epoch','?rawSha')}
    } LIMIT 2`,dataset:ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
  if(!Array.isArray(rows)||rows.length!==1)return null;
  const row=rows[0] as {state?:Binding;epoch?:Binding;rawSha?:Binding};
  const state=stringBinding(row.state),epoch=stringBinding(row.epoch),rawSha=stringBinding(row.rawSha);
  if((state!=='active'&&state!=='withdrawn')||!digestString(epoch)||!digestString(rawSha))return null;
  const prior=await read(ctx,ids);
  if(prior?.state!=='materialized'||prior.epoch!==epoch)return null;
  const withdrawalId=publishedWithdrawalId(ids,epoch);
  const withdrawals=await ctx.call('triplestore.query',{query:state==='withdrawn'
    ?`SELECT ?p WHERE { ${graph(exactResource(withdrawalId,publishedWithdrawalEdges(ids,epoch,rawSha)))} BIND(${property('scope')} AS ?p) } LIMIT 2`
    :`SELECT ?p WHERE { ${graph(`${term(withdrawalId)} ?p ?o .`)} } LIMIT 1`,
    dataset:ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
  if(!Array.isArray(withdrawals)||(state==='withdrawn'?withdrawals.length!==1:withdrawals.length!==0))return null;
  return {state,epoch,rawSha};
}
// Direct native owner only, not caller-supplied owner/dataset or an
// application impersonating its user. Existing published root remains
// historical and governed by WebACL; this closes membership/send authority.
export async function readDisposablePublishedManagedScope(ctx:Context,input:Allocation,baseUrl:unknown):Promise<PublishedScope|null>{
  try{
    if(process.env.NODE_ENV!=='test'||process.env.APODS_MANAGED_BIRTH_DISPOSABLE!=='confirmed'||
      Object.keys(input).sort().join(',')!=='activityUri,rootUri')return null;
    const ids=await ownerIdentity(ctx,input,baseUrl);if(!ids||ids.dataset!=='managedallocator')return null;
    return currentPublishedScope(ctx,ids);
  }catch{return null;}
}
export async function withdrawDisposablePublishedManagedScope(ctx:Context,input:Allocation&{expectedEpoch:string;explicitWithdrawChoice:true},baseUrl:unknown):Promise<PublishedScope|null>{
  try{
    if(process.env.NODE_ENV!=='test'||process.env.APODS_MANAGED_BIRTH_DISPOSABLE!=='confirmed'||
      Object.keys(input).sort().join(',')!=='activityUri,expectedEpoch,explicitWithdrawChoice,rootUri'||
      input.explicitWithdrawChoice!==true||!digestString(input.expectedEpoch))return null;
    const ids=await ownerIdentity(ctx,input,baseUrl);if(!ids||ids.dataset!=='managedallocator')return null;
    const prior=await currentPublishedScope(ctx,ids);
    if(!prior||prior.epoch!==input.expectedEpoch)return null;
    if(prior.state==='withdrawn')return prior; // identical readback, never creates a second receipt
    const birth=await read(ctx,ids);
    if(birth?.state!=='materialized'||birth.epoch!==prior.epoch)return null;
    const state=(value:string)=>graph(`${term(ids.scopeId)} ${property('state')} ${lit(value)} .`);
    const withdrawal=publishedWithdrawalId(ids,prior.epoch);
    // Revocation must remain possible despite lost actor public ACL or a
    // revoked signing key; it only reduces membership/send authority.
    await update(ctx,ids,`DELETE { ${state('active')} } INSERT { ${state('withdrawn')}
      ${graph(triplesFor(withdrawal,publishedWithdrawalEdges(ids,prior.epoch,prior.rawSha)))}
      } WHERE {
      ${term(ids.owner)} a ${term(AS+'Person')} .
      FILTER NOT EXISTS { ${term(ids.owner)} a ?otherType . VALUES ?otherType { ${['Group','Service','Application','Organization'].map(t=>term(AS+t)).join(' ')} } }
      ${exact(ids,lit('materialized'),lit(birth.epoch),lit(birth.attempt))}
      ${graph(exactResource(ids.scopeId,publishedScopeEdges(ids,lit('active'),lit(prior.epoch),lit(prior.rawSha))))}
      ${publishedReceiptBinding(ids,lit(prior.epoch),lit(prior.rawSha))}
      FILTER NOT EXISTS { ${graph(`${term(withdrawal)} ?p ?o .`)} } }`);
    const winner=await currentPublishedScope(ctx,ids);
    return winner?.state==='withdrawn'&&winner.epoch===prior.epoch&&winner.rawSha===prior.rawSha?winner:null;
  }catch{return null;}
}

const SEM='http://semapps.org/ns/core#';
const F171='https://w3id.org/fep/171b/';
const COLLECTION_OF='https://fediversity.site/apschema#collectionOf';
const require=createRequire(import.meta.url);
function publicAclTriples(ids:ManagedBirthIdentity,baseUrl:string,uris:string[]){
  // Compile ACL triples with the pinned existing WebACL helpers, not a new
  // authorization graph/format. The same graph is part of the conditional update.
  const root=path.dirname(require.resolve('@semapps/webacl'));
  const {getAclUriFromResourceUri,processRights}=require(path.join(root,'utils.js'));
  const {generateNewAuthNode}=require(path.join(root,'services/resource/index.js')).default.methods;
  const nodes=new Set<string>();
  return uris.flatMap(uri=>processRights({anon:{read:true},user:{uri:ids.owner,read:true}},`${getAclUriFromResourceUri(baseUrl,uri)}#`))
    .map((edge:{auth:string;p:string;o:string})=>{
      const created=nodes.has(edge.auth)?'':generateNewAuthNode(edge.auth);nodes.add(edge.auth);
      return `${created}${term(edge.auth)} ${term(edge.p)} ${term(edge.o)} .`;
    }).join('\n');
}
function triplesFor(uri:string,pairs:Edge[]){return pairs.map(([p,o])=>`${term(uri)} ${p} ${o} .`).join('\n');}
function publicationProjection(ids:ManagedBirthIdentity,activity:Resource,add:Resource,choice:AudienceChoice){
  const root=asRecord(activity.object);
  const target=asRecord(add.target);
  const {published} = activity;
  const keys=(value:Resource,expected:string[])=>isDeepStrictEqual(Object.keys(value).sort(),expected.sort());
  const createKeys=['@context','id','type','actor','to','context','published','object','proof',...(choice.followers?['cc']:[])];
  const rootKeys=['@context','id','type','attributedTo','to','content','context','contextHistory','replies','published',...(choice.followers?['cc']:[])];
  if(!root||!target||!keys(root,rootKeys)||!keys(activity,createKeys)||!keys(add,[...createKeys,'target'])||
    !keys(target,['id','type','attributedTo'])||root.type!=='Note'||activity.type!=='Create'||add.type!=='Add'||
    !isDeepStrictEqual(root['@context'],[AS_CONTEXT,'https://w3id.org/fep/171b'])||
    !isDeepStrictEqual(activity['@context'],[AS_CONTEXT,'https://w3id.org/security/data-integrity/v2'])||
    !isDeepStrictEqual(add['@context'],activity['@context'])||root.published!==published||
    [root,activity,add].some(v=>choice.followers?v.cc!==choice.followers:Object.hasOwn(v,'cc')))throw Error('Unexpected fixed final map');

  if(!root||typeof root.content!=='string'||typeof published!=='string'||published!==add.published||
    !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u.test(published)||
    activity.id!==ids.create||root.id!==ids.root||add.id!==ids.rootAddId||activity.actor!==ids.owner||add.actor!==ids.owner||
    root.attributedTo!==ids.owner||root.contextHistory!==ids.managedHistory||root.context!==ids.posts||root.replies!==ids.replies||
    activity.context!==ids.managedHistory||add.context!==ids.managedHistory||!target||target.id!==ids.managedHistory||
    target.attributedTo!==ids.owner||target.type!=='OrderedCollection'||root.to!==`${AS}Public`||activity.to!==`${AS}Public`||add.to!==`${AS}Public`)throw Error('Fixed projection mismatch');
  const owner=term(ids.owner),audience=term(`${AS}Public`);
  const rdfType=term(`${RDF}type`),pubDate=dateLiteral(published);
  const common:Edge[]=[...(choice.followers?[[term(`${AS}cc`),term(choice.followers)] as Edge]:[]),[term(`${AS}published`),pubDate],[term(`${DC}created`),pubDate],[term(`${DC}modified`),pubDate],[term(`${DC}creator`),owner]];
  const coll=(uri:string,items:string[],managed=false)=>triplesFor(uri,[[rdfType,term(`${AS}Collection`)],[rdfType,term(`${AS}OrderedCollection`)],
    [term(`${AS}attributedTo`),owner],[term(`${SEM}sortPredicate`),term(`${AS}published`)],[term(`${SEM}sortOrder`),term(`${SEM}AscOrder`)],
    [term(`${SEM}dereferenceItems`),`"false"^^${term(`${XSD}boolean`)}`],...items.map(i=>[term(`${AS}items`),term(i)] as Edge),
    ...(managed?[[term(COLLECTION_OF),lit('Activity')] as Edge]:[])]);
  const rootTriples=triplesFor(ids.root,[[rdfType,term(`${AS}Note`)],[term(`${AS}attributedTo`),owner],[term(`${AS}to`),audience],
    [term(`${AS}content`),lit(root.content)],[term(`${AS}context`),term(ids.posts)],[term(`${F171}contextHistory`),term(ids.managedHistory)],[term(`${AS}replies`),term(ids.replies)],...common]);
  const createTriples=triplesFor(ids.create,[[rdfType,term(`${AS}Create`)],[term(`${AS}actor`),owner],[term(`${AS}to`),audience],
    [term(`${AS}object`),term(ids.root)],[term(`${AS}context`),term(ids.managedHistory)],...common]);
  const addTriples=triplesFor(ids.rootAddId,[[rdfType,term(`${AS}Add`)],[term(`${AS}actor`),owner],[term(`${AS}to`),audience],
    [term(`${AS}object`),term(ids.create)],[term(`${AS}target`),term(ids.managedHistory)],[term(`${AS}context`),term(ids.managedHistory)],...common]);
  const objectContainer=term(`${ids.storageRoot}/as/object`),activityContainer=term(`${ids.storageRoot}/as/activity`),collectionContainer=term(`${ids.storageRoot}/as/collection`);
  return {published,triples:[rootTriples,createTriples,addTriples,coll(ids.posts,[ids.root]),coll(ids.replies,[]),coll(ids.managedHistory,[ids.rootAddId],true),
    `${objectContainer} ${term(`${LDP}contains`)} ${term(ids.root)} .`,
    `${activityContainer} ${term(`${LDP}contains`)} ${term(ids.create)}, ${term(ids.rootAddId)} .`,
    `${collectionContainer} ${term(`${LDP}contains`)} ${term(ids.posts)}, ${term(ids.replies)}, ${term(ids.managedHistory)} .`,
    `?outbox ${term(`${AS}items`)} ${term(ids.create)}, ${term(ids.rootAddId)} .`].join('\n')};
}
function publicationContainersGuard(ids:ManagedBirthIdentity){
  const root=term(ids.storageRoot),as=term(`${ids.storageRoot}/as`),owner=term(ids.owner);
  const containers=['object','activity','collection'].map(name=>term(`${ids.storageRoot}/as/${name}`));
  return `${root} a ${term(`${LDP}BasicContainer`)} ; ${term(`${LDP}contains`)} ${as} .
    ${as} a ${term(`${LDP}BasicContainer`)} ; ${term(`${LDP}contains`)} ${containers.join(', ')} .
    ${containers.map(c=>`${c} a ${term(`${LDP}BasicContainer`)} .`).join('\n')}
    ${owner} ${term(`${AS}outbox`)} ?outbox .
    ?outbox a ${term(`${AS}Collection`)}, ${term(`${AS}OrderedCollection`)} .
    FILTER(isIRI(?outbox) && STRSTARTS(STR(?outbox),${lit(`${ids.owner}/`)}))
    FILTER NOT EXISTS { ${owner} ${term(`${AS}outbox`)} ?otherOutbox . FILTER(!sameTerm(?outbox,?otherOutbox)) }`;
}
function reviewedWhere(ids:ManagedBirthIdentity,candidate:NonNullable<Awaited<ReturnType<typeof observeDraft>>>){
  const reviewEdges:Edge[]=[[term(`${RDF}type`),property('BirthDraftReview')],[property('birth'),term(ids.birthReceiptId)],
    [property('epoch'),lit(candidate.stored.epoch)],[property('digest'),lit(candidate.digest)],...audienceEdges(candidate.choice)];
  return `${actorGuard(ids)} ${exact(ids,lit('reserved'),lit(candidate.stored.epoch),lit(candidate.stored.attempt))}
    ${graph(exactResource(reviewId(ids),reviewEdges))} ${privateDraftGuard(ids,candidate.content,candidate.tags)} ${audienceWhere(ids,candidate.choice)}
    ${[ids.root,ids.create,ids.posts,ids.ordinaryHistory,ids.managedHistory,ids.replies,ids.rootAddId].map(uri=>finalResourceAbsent(ids,uri)).join('\n')}`;
}
async function readMaterializedRaw(ctx:Context,ids:ManagedBirthIdentity,epoch:string,digest:string,choice:AudienceChoice){
  const edges:Edge[]=[[term(`${RDF}type`),property('BirthMaterialization')],[property('birth'),term(ids.birthReceiptId)],
    [property('epoch'),lit(epoch)],[property('digest'),lit(digest)],[property('rawAdd'),'?raw'],[property('rawSha'),'?sha'],
    [property('createDigest'),'?inner'],[property('addDigest'),'?outer'],[property('proofKey'),'?key'],[property('published'),'?published'],...audienceEdges(choice)];
  const rows=await ctx.call('triplestore.query',{query:`SELECT ?raw ?sha ?inner ?outer ?key ?published WHERE {
    ${graph(exactResource(materializationId(ids),edges))} } LIMIT 2`,dataset:ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
  if(!Array.isArray(rows)||rows.length!==1)return null;
  const row=rows[0] as {raw?:Binding;sha?:Binding;inner?:Binding;outer?:Binding;key?:Binding;published?:Binding};
  const raw=stringBinding(row.raw),sha=stringBinding(row.sha),inner=stringBinding(row.inner),outer=stringBinding(row.outer),published=stringBinding(row.published);
  const {key} = row;
  const uriKind=key&&(key.type!==undefined||key.termType!==undefined)&&(key.type===undefined||key.type==='uri')&&
    (key.termType===undefined||key.termType==='NamedNode')&&typeof key.value==='string';
  if(!raw||Buffer.byteLength(raw)>256*1024||!sha||!digestString(sha)||createHash('sha256').update(raw).digest('hex')!==sha||
    !digestString(inner)||!digestString(outer)||!published||!uriKind||typeof key?.value!=='string')return null;
  const add=asRecord(JSON.parse(raw)),activity=asRecord(add?.object);
  if(!add||!activity||add.id!==ids.rootAddId||activity.id!==ids.create||add.published!==published)return null;
  publicationProjection(ids,activity,add,choice);
  const suite=require('@digitalbazaar/eddsa-jcs-2022-cryptosuite').createVerifyCryptosuite();
  for(const [signed,digest] of [[activity,inner],[add,outer]] as const){
    const document=structuredClone(signed),proof=asRecord(document.proof);delete document.proof;
    if(!proof||proof.verificationMethod!==key.value||proof.cryptosuite!=='eddsa-jcs-2022'||proof.proofPurpose!=='assertionMethod')return null;
    const data=await suite.createVerifyData({cryptosuite:suite,document,proof:structuredClone(proof)});
    if(data.length!==64||Buffer.from(data.subarray(32)).toString('hex')!==digest)return null;
  }
  return {raw,sha,inner,outer,key:key.value,published,add,activity,choice};
}

// Explicitly disposable only until final managed reader/event/cache/delivery
// authority and peer behavior qualify. No route or production caller exists.
export async function qualifyManagedBirthMaterialization(ctx:Context,input:Allocation&{expectedEpoch:string;expectedDraftDigest:string}&AudienceInput,baseUrl:unknown){
  try{
    if(process.env.NODE_ENV!=='test'||process.env.APODS_MANAGED_BIRTH_DISPOSABLE!=='confirmed'||typeof baseUrl!=='string')return null;
    if(!exactInputKeys(input,['activityUri','expectedDraftDigest','expectedEpoch','rootUri'])||
      !digestString(input.expectedEpoch)||!digestString(input.expectedDraftDigest))return null;
    const ids=await ownerIdentity(ctx,input,baseUrl);
    if(!ids||ids.dataset!=='managedallocator')return null;
    const readWinner=async()=>{
      const currentIds=await ownerIdentity(ctx,input,baseUrl);
      if(!currentIds||currentIds.birthReceiptId!==ids.birthReceiptId)return null;
      const current=await read(ctx,ids);
      const choice=await currentAudience(ctx,ids,input.audienceMode??'public-only');
      const scope=await currentPublishedScope(ctx,ids);
      if(current?.state!=='materialized'||current.epoch!==input.expectedEpoch||!choice||scope?.state!=='active'||scope.epoch!==current.epoch)return null;
      const raw=await readMaterializedRaw(ctx,ids,input.expectedEpoch,input.expectedDraftDigest,choice);
      return raw?.sha===scope.rawSha&&isDeepStrictEqual(await currentPublishedScope(ctx,ids),scope)?raw:null;
    };
    const prior=await read(ctx,ids);
    if(prior?.state==='materialized')return readWinner();
    const candidate=await observeDraft(ctx,ids,input.expectedEpoch,input.audienceMode);
    if(!candidate||candidate.digest!==input.expectedDraftDigest)return readWinner();
    const {signReviewedManagedBirthBundle}=await import('./activitypub-stored-create-proof.mts');
    const bundle=await signReviewedManagedBirthBundle(ctx,input,baseUrl);
    if(!bundle.ok||bundle.digest!==candidate.digest||bundle.epoch!==candidate.stored.epoch||!isDeepStrictEqual(bundle.choice,candidate.choice))return readWinner();
    const projection=publicationProjection(ids,bundle.activity,bundle.add,bundle.choice);
    const raw=JSON.stringify(bundle.add),sha=createHash('sha256').update(raw).digest('hex');
    const receiptEdges:Edge[]=[[term(`${RDF}type`),property('BirthMaterialization')],[property('birth'),term(ids.birthReceiptId)],
      [property('epoch'),lit(bundle.epoch)],[property('digest'),lit(bundle.digest)],[property('rawAdd'),lit(raw)],[property('rawSha'),lit(sha)],
      [property('createDigest'),lit(bundle.witness.createDigest)],[property('addDigest'),lit(bundle.addDigest)],[property('proofKey'),term(bundle.witness.publicKeyId)],
      [property('published'),lit(projection.published)],...audienceEdges(bundle.choice)];
    const change=(state:string)=>graph(`${term(ids.birthReceiptId)} ${property('state')} ${lit(state)} .`);
    await update(ctx,ids,`DELETE { ${change('reserved')} } INSERT {
      ${change('materialized')} ${projection.triples}
      GRAPH ${ACL_GRAPH} { ${publicAclTriples(ids,baseUrl,[ids.root,ids.create,ids.rootAddId,ids.posts,ids.replies,ids.managedHistory])} }
      ${graph(triplesFor(materializationId(ids),receiptEdges))}
      ${graph(triplesFor(ids.scopeId,publishedScopeEdges(ids,lit('active'),lit(bundle.epoch),lit(sha))))}
    } WHERE { ${reviewedWhere(ids,candidate)} ${publicationContainersGuard(ids)}
      ${storedOwnerAssertionKeyWhere(ids,bundle.witness)}
      FILTER EXISTS { GRAPH ${ACL_GRAPH} { ?privateRead ${term(`${ACL}accessTo`)} ${term(bundle.witness.privateKeyId)} ;
        ${term(`${ACL}agent`)} ${term(ids.owner)} ; ${term(`${ACL}mode`)} ${term(`${ACL}Read`)} . } }
      FILTER NOT EXISTS { GRAPH ${ACL_GRAPH} { ?otherPrivateRight ${term(`${ACL}accessTo`)} ${term(bundle.witness.privateKeyId)} ;
        ?who ?agent . VALUES ?who { ${[`${ACL}agent`,`${ACL}agentClass`,`${ACL}agentGroup`].map(term).join(' ')} }
        FILTER(!sameTerm(?who,${term(`${ACL}agent`)}) || !sameTerm(?agent,${term(ids.owner)})) } }
      FILTER NOT EXISTS { ${graph(`${term(materializationId(ids))} ?p ?o .`)} }
      FILTER NOT EXISTS { ${graph(`${term(ids.scopeId)} ?p ?o .`)} } }`);
    // Lost acknowledgement or a concurrent winner during signing must return
    // only the exact durable same-owner epoch/review receipt, never our candidate.
    return readWinner();
  }catch{return null;}
}

function iriBinding(v:Binding|undefined,receipt=false){
  return v&&(v.type!==undefined||v.termType!==undefined)&&(v.type===undefined||v.type==='uri')&&
    (v.termType===undefined||v.termType==='NamedNode')&&typeof v.value==='string'&&
    (receipt?/^urn:apods:managed-conversation:v2:birth:[a-f0-9]{64}$/u.test(v.value):isSafeIri(v.value))?v.value:null;
}
function refValue(v:unknown){
  if(typeof v==='string')return v;
  const obj=asRecord(v);return obj&&Object.keys(obj).length===1?obj.id??obj['@id']:null;
}
// Disposable scoped initial collection reader. Real current viewer is
// derived from context, not user-provided owner/viewer/dataset. Initial
// materialization only (one root Add); generic paging/remote Add lifecycle
// admission remains a separate gate.
export async function readDisposableManagedBirthCollection(ctx:Context,historyUri:unknown,baseUrl:unknown){
  try{
    if(process.env.NODE_ENV!=='test'||process.env.APODS_MANAGED_BIRTH_DISPOSABLE!=='confirmed'||
      !isSafeIri(historyUri)||!historyUri.endsWith('/context/managed-history'))return null;
    const dataset=podDatasetOf(historyUri,baseUrl);
    if(dataset!=='managedallocator')return null;
    const viewer=ctx.meta.webId===undefined?'anon':ctx.meta.webId;
    if(viewer!=='anon'&&!isSafeIri(viewer))return null;
    const viewerMeta={meta:{dataset,webId:viewer,$cache:false}};
    const canRead=async(uri:string)=>asRecord(await ctx.call('webacl.resource.hasRights',{resourceUri:uri,rights:{read:true},webId:viewer},viewerMeta))?.read===true;
    const ldp=async(uri:string)=>asRecord(await ctx.call('ldp.resource.get',{resourceUri:uri,webId:viewer,accept:'application/ld+json',
      jsonContext:[AS_CONTEXT,'https://w3id.org/fep/171b']},viewerMeta));
    // Check existing WebACL before any private ledger observation.
    if(!await canRead(historyUri))return null;
    const collection=await ldp(historyUri);if(!collection||collection.id!==historyUri)return null;
    const rows=await ctx.call('triplestore.query',{query:`SELECT ?birth ?root ?create ?owner ?epoch ?digest ?mode WHERE {
      ${graph(`?birth a ${property('BirthReservation')} ; ${property('history')} ${term(historyUri)} ;
        ${property('root')} ?root ; ${property('create')} ?create ; ${property('owner')} ?owner ; ${property('epoch')} ?epoch ; ${property('state')} "materialized" .
        ?receipt a ${property('BirthMaterialization')} ; ${property('birth')} ?birth ;  ${property('epoch')} ?epoch ; ${property('digest')} ?digest . OPTIONAL { ?receipt ${property('audienceMode')} ?mode . }`)}
      } LIMIT 2`,dataset,webId:'system',accept:'application/sparql-results+json'},{meta:{dataset,webId:'system',$cache:false}});
    if(!Array.isArray(rows)||rows.length!==1)return null;
    const row=rows[0] as Record<string,Binding>;
    const root=iriBinding(row.root),create=iriBinding(row.create),owner=iriBinding(row.owner),birth=iriBinding(row.birth,true);
    const epoch=stringBinding(row.epoch),digest=stringBinding(row.digest),mode=row.mode===undefined?'public-only':stringBinding(row.mode);
    if(!root||!create||!owner||!birth||!digestString(epoch)||!digestString(digest)||(mode!=='public-only'&&mode!=='public-followers'))return null;
    const ids=deriveManagedBirthIdentity({actorUri:owner,rootUri:root,activityUri:create,baseUrl,account:{username:dataset,webId:owner,group:false}});
    if(!ids||ids.managedHistory!==historyUri||ids.birthReceiptId!==birth||await ctx.call('solid-storage.getUrl',{webId:owner},viewerMeta)!==ids.storageRoot)return null;
    const current=await read(ctx,ids);
    const choice=await currentAudience(ctx,ids,mode);
    if(current?.state!=='materialized'||current.epoch!==epoch||!choice)return null;
    // Root/Create/Add viewer access is checked independently. A warm cached
    // public right on the collection cannot leak a newly private root/Add.
    if(!(await Promise.all([ids.root,ids.create,ids.rootAddId].map(canRead))).every(Boolean))return null;
    const [rootResource,createResource,addResource]=await Promise.all([ids.root,ids.create,ids.rootAddId].map(ldp));
    const publicTo=(v:unknown)=>['as:Public','Public',`${AS}Public`].includes(String(refValue(v)));
    const additionalAudience=(v:Resource)=>['bto','bcc','audience'].some(key=>Object.hasOwn(v,key))||
      (choice.followers?refValue(v.cc)!==choice.followers:Object.hasOwn(v,'cc'));
    if(!rootResource||!createResource||!addResource||rootResource.type!=='Note'||createResource.type!=='Create'||addResource.type!=='Add'||
      !publicTo(rootResource.to)||!publicTo(createResource.to)||!publicTo(addResource.to)||
      [rootResource,createResource,addResource].some(additionalAudience)||rootResource.id!==root||createResource.id!==create||addResource.id!==ids.rootAddId||
      refValue(rootResource.contextHistory)!==historyUri||refValue(rootResource.context)!==ids.posts||refValue(rootResource.replies)!==ids.replies||
      refValue(rootResource.attributedTo)!==owner||refValue(createResource.actor)!==owner||refValue(createResource.object)!==root||refValue(createResource.context)!==historyUri||
      refValue(addResource.actor)!==owner||refValue(addResource.object)!==create||refValue(addResource.target)!==historyUri||refValue(addResource.context)!==historyUri||
      Object.hasOwn(rootResource,'https://w3id.org/fep/f228#contextHistory'))return null;
    const types=Array.isArray(collection.type)?collection.type:[collection.type];
    if(!types.includes('OrderedCollection')||types.some(t=>!['OrderedCollection','Collection'].includes(String(t)))||
      refValue(collection.attributedTo)!==owner||collection.collectionOf!=='Activity')return null;
    const items=Array.isArray(collection.items)?collection.items:[collection.items];
    if(items.length!==1||refValue(items[0])!==ids.rootAddId)return null;
    const saved=await readMaterializedRaw(ctx,ids,epoch,digest,choice);
    if(!saved||asRecord(saved.activity.object)?.content!==rootResource.content)return null;
    // Recheck current rights and scope after the private raw read. No
    // cross-store atomicity is claimed; no cached value is an authorization.
    if(!(await Promise.all([historyUri,ids.root,ids.create,ids.rootAddId].map(canRead))).every(Boolean))return null;
    const latest=await read(ctx,ids);
    if(latest?.state!=='materialized'||latest.epoch!==epoch||!isDeepStrictEqual(await Promise.all([historyUri,ids.root,ids.create,ids.rootAddId].map(ldp)),[collection,rootResource,createResource,addResource]))return null;
    return {collection:{'@context':[AS_CONTEXT,'https://w3id.org/fep/171b'],id:historyUri,type:'OrderedCollection',
      attributedTo:owner,collectionOf:'Activity',orderedItems:[ids.rootAddId],totalItems:1},rawAdd:saved.raw,rawSha:saved.sha};
  }catch{return null;}
}

// Inactive, disposable send-time scope observation. The caller is the
// controlled peer fixture; it provides its independently observed capability
// through a fresh loopback actor-document resolution. A production capability
// authority/transport caller is NOT installed or implied.
interface DisposableManagedSendRequest {
  actorUri:string;recipientUri:string;targetInbox:string;expectedEpoch:string;rawBody:string;
}
export async function observeDisposableManagedSendScope(
  ctx:Context,input:DisposableManagedSendRequest,baseUrl:unknown,
  observeControlledRecipient:(actorUri:string)=>Promise<{actorUri:string;personalInbox:string;accepted:'managed-add'|'ordinary-create'}|null>
){
  try{
    if(process.env.NODE_ENV!=='test'||process.env.APODS_MANAGED_BIRTH_DISPOSABLE!=='confirmed'||
      !isSafeIri(input.actorUri)||!isSafeIri(input.recipientUri)||!isSafeIri(input.targetInbox)||!digestString(input.expectedEpoch)||
      typeof input.rawBody!=='string'||Buffer.byteLength(input.rawBody)>256*1024)return null;
    const recipientUrl=new URL(input.recipientUri),inboxUrl=new URL(input.targetInbox);
    if(recipientUrl.protocol!=='http:'||recipientUrl.hostname!=='127.0.0.1'||recipientUrl.origin!==inboxUrl.origin||
      recipientUrl.username||recipientUrl.password||recipientUrl.hash||recipientUrl.search||inboxUrl.username||inboxUrl.password||inboxUrl.hash||inboxUrl.search)return null;
    const proposed=asRecord(JSON.parse(input.rawBody));
    if(!proposed||proposed.actor!==input.actorUri||!['Create','Add'].includes(String(proposed.type)))return null;
    const kind=proposed.type==='Add'?'managed-add':'ordinary-create';
    const create=kind==='managed-add'?asRecord(proposed.object):proposed;
    const root=asRecord(create?.object);
    if(!create||!root||!isSafeIri(create.id)||!isSafeIri(root.id)||!isSafeIri(create.context)||
      create.context!==root.id+'/context/managed-history'||root.contextHistory!==create.context)return null;
    const account=asRecord(await ctx.call('auth.account.findByWebId',{webId:input.actorUri},{meta:{webId:'system',$cache:false}}));
    if(!account||account.webId!==input.actorUri||account.username!=='managedallocator'||(account.group!==undefined&&account.group!==false)||
      account.disabled===true||account.deleted===true||account.deletedAt!=null||account.suspendedAt!=null||['suspended','deleted'].includes(String(account.status)))return null;
    const ids=deriveManagedBirthIdentity({actorUri:input.actorUri,rootUri:root.id,activityUri:create.id,baseUrl,account});
    if(!ids||ids.managedHistory!==create.context||await ctx.call('solid-storage.getUrl',{webId:input.actorUri},opts(ids))!==ids.storageRoot)return null;
    const choice=await currentAudience(ctx,ids,'public-followers');
    if(!choice?.followers||proposed.cc!==choice.followers||create.cc!==choice.followers||root.cc!==choice.followers)return null;
    const member=async()=>{
      const viewer={meta:{dataset:ids.dataset,webId:ids.owner,$cache:false}};
      if(asRecord(await ctx.call('webacl.resource.hasRights',{resourceUri:choice.followers,rights:{read:true},webId:ids.owner},viewer))?.read!==true)return false;
      const rows=await ctx.call('triplestore.query',{query:`SELECT ?member WHERE { ${audienceWhere(ids,choice)}
        ${term(choice.followers!)} ${term(AS+'items')} ?member . FILTER(sameTerm(?member,${term(input.recipientUri)})) } LIMIT 2`,
        dataset:ids.dataset,webId:ids.owner,accept:'application/sparql-results+json'},viewer);
      return Array.isArray(rows)&&rows.length===1&&iriBinding((rows[0] as {member?:Binding}).member)===input.recipientUri;
    };
    const target=async()=>{
      const observed=await observeControlledRecipient(input.recipientUri);
      return observed?.actorUri===input.recipientUri&&observed.personalInbox===input.targetInbox&&observed.accepted===kind;
    };
    if(!await member()||!await target())return null;
    const readExact=async()=>{
      const current=await read(ctx,ids),published=await currentPublishedScope(ctx,ids);
      if(current?.state!=='materialized'||current.epoch!==input.expectedEpoch||published?.state!=='active'||published.epoch!==current.epoch)return null;
      const scope={meta:{webId:'anon'},call:(name:string,params:Resource,options?:{meta?:Resource;timeout?:number;retries?:number})=>ctx.call(name,params,options)};
      const stored=await readDisposableManagedBirthCollection(scope,ids.managedHistory,baseUrl);
      if(!stored||stored.rawSha!==published.rawSha)return null;
      const add=asRecord(JSON.parse(stored.rawAdd));
      if(!add||kind==='managed-add'&&stored.rawAdd!==input.rawBody||
        kind==='ordinary-create'&&JSON.stringify(add.object)!==input.rawBody)return null;
      return {add,sha:stored.rawSha};
    };
    const exact=await readExact();
    if(!exact)return null;
    const {verifyDisposableCurrentStoredOwnerBundle,observeDisposableCurrentOwnerProofKey}=await import('./activitypub-stored-create-proof.mts');
    const proof=await verifyDisposableCurrentStoredOwnerBundle(ctx,{actorUri:ids.owner,account,baseUrl,storedAdd:exact.add});
    if(!proof||!await member()||!await target()||!isDeepStrictEqual(await readExact(),exact))return null;
    const currentKey=await observeDisposableCurrentOwnerProofKey(ctx,{actorUri:ids.owner,account,baseUrl});
    if(currentKey?.proofKey!==proof.proofKey||currentKey.publicFingerprint!==proof.publicFingerprint)return null;
    // Only non-secret exact scope evidence; no transport key/read/signing call.
    return {owner:ids.owner,recipient:input.recipientUri,target:input.targetInbox,epoch:input.expectedEpoch,
      kind,rawSha:createHash('sha256').update(input.rawBody).digest('hex'),proofKey:proof.proofKey};
  }catch{return null;}
}


// Versioned published-scope observation for routed inbound eligibility only.
// It derives owner/root from the actual personal route and immediate parent;
// bootstrap /context/history never becomes a published managed scope. No
// remote crypto verification, receipt write, admission or Add emission.
export async function observeDisposablePublishedManagedInboundScope(ctx:Context,input:{
  routedInboxUri:string;transportActorUri:string;activity:unknown;baseUrl:unknown;
}){
  try{
    if(process.env.NODE_ENV!=='test'||process.env.APODS_MANAGED_BIRTH_DISPOSABLE!=='confirmed'||typeof input.baseUrl!=='string')return null;
    const canonical=(v:unknown,fragment=false):v is string=>{
      if(!isSafeIri(v))return false;
      const u=new URL(v);return u.href===v&&!u.username&&!u.password&&!u.search&&(fragment||!u.hash);
    };
    if(!canonical(input.routedInboxUri)||!input.routedInboxUri.endsWith('/inbox'))return null;
    const owner=input.routedInboxUri.slice(0,-'/inbox'.length);
    if(!canonical(owner)||new URL(owner).origin!==new URL(input.baseUrl).origin)return null;
    const candidate=asRecord(input.activity),note=asRecord(candidate?.object),proof=asRecord(candidate?.proof);
    if(!candidate||!note||!proof||candidate.type!=='Create'||note.type!=='Note'||proof.type!=='DataIntegrityProof'||
      proof.cryptosuite!=='eddsa-jcs-2022'||proof.proofPurpose!=='assertionMethod'||typeof proof.proofValue!=='string'||proof.proofValue.length>128||
      !canonical(proof.verificationMethod,true))return null;
    const author=refValue(candidate.actor),activity=candidate.id,object=note.id,root=refValue(note.inReplyTo);
    if(!canonical(author)||!canonical(activity)||!canonical(object)||!canonical(root)||new URL(author).protocol!=='https:'||
      new URL(author).origin===new URL(owner).origin||author!==input.transportActorUri||refValue(note.attributedTo)!==author||
      new URL(activity).origin!==new URL(author).origin||new URL(object).origin!==new URL(author).origin||
      new URL(proof.verificationMethod).origin!==new URL(author).origin||!root.startsWith(owner+'/')||
      refValue(candidate.context)!==root+'/context/managed-history')return null;
    const account=asRecord(await ctx.call('auth.account.findByWebId',{webId:owner},{meta:{webId:'system',$cache:false}}));
    if(!account||account.webId!==owner||account.username!=='managedallocator'||(account.group!==undefined&&account.group!==false)||
      account.disabled===true||account.deleted===true||account.deletedAt!=null||account.suspendedAt!=null||['suspended','deleted'].includes(String(account.status)))return null;
    const dataset=account.username,history=root+'/context/managed-history';
    const trusted={meta:{dataset,webId:'system',$cache:false}};
    const rows=await ctx.call('triplestore.query',{query:`SELECT ?create WHERE { ${graph(`?scope a ${property('PublishedManagedScope')} ;
      ${property('owner')} ${term(owner)} ; ${property('root')} ${term(root)} ; ${property('history')} ${term(history)} ; ${property('birth')} ?birth .
      ?birth a ${property('BirthReservation')} ; ${property('owner')} ${term(owner)} ; ${property('root')} ${term(root)} ; ${property('create')} ?create .`)} } LIMIT 2`,
      dataset,webId:'system',accept:'application/sparql-results+json'},trusted);
    if(!Array.isArray(rows)||rows.length!==1)return null;
    const rootCreate=iriBinding((rows[0] as {create?:Binding}).create);
    if(!rootCreate)return null;
    const ids=deriveManagedBirthIdentity({actorUri:owner,rootUri:root,activityUri:rootCreate,baseUrl:input.baseUrl,account});
    if(!ids||ids.managedHistory!==history||await ctx.call('solid-storage.getUrl',{webId:owner},trusted)!==ids.storageRoot)return null;
    const current=await currentPublishedScope(ctx,ids);
    if(current?.state!=='active')return null;
    const viewer={meta:{dataset,webId:'anon',$cache:false}};
    const ldp=async(uri:string)=>asRecord(await ctx.call('ldp.resource.get',{resourceUri:uri,webId:'anon',accept:'application/ld+json',jsonContext:[AS_CONTEXT,'https://w3id.org/fep/171b']},viewer));
    const actor=await ldp(owner),rootDoc=await ldp(root);
    if(!actor||actor.id!==owner||actor.type!=='Person'||refValue(actor.inbox)!==input.routedInboxUri||!rootDoc||rootDoc.id!==root||
      rootDoc.type!=='Note'||refValue(rootDoc.attributedTo)!==owner||rootDoc.inReplyTo!==undefined||refValue(rootDoc.contextHistory)!==history)return null;
    const policy=describeReplyPolicy(rootDoc,author);
    if(!policy.mayReply||policy.requiresApproval||policy.reason!=='no_policy'||policy.authorityUri!==owner)return null;
    const scope={meta:{webId:'anon'},call:(name:string,params:Resource,options?:{meta?:Resource;timeout?:number;retries?:number})=>ctx.call(name,params,options)};
    const stored=await readDisposableManagedBirthCollection(scope,history,input.baseUrl);
    if(!stored||stored.rawSha!==current.rawSha)return null;
    const add=asRecord(JSON.parse(stored.rawAdd)),create=asRecord(add?.object),storedRoot=asRecord(create?.object);
    if(!add||!create||!storedRoot||create.id!==rootCreate||storedRoot.id!==root)return null;
    const mode=storedRoot.cc===undefined?'public-only':'public-followers';
    const choice=await currentAudience(ctx,ids,mode);
    if(!choice||(choice.followers?storedRoot.cc!==choice.followers:Object.hasOwn(storedRoot,'cc')))return null;
    const audience=(v:Resource)=>{
      const to=Array.isArray(v.to)?v.to:[v.to],cc=Array.isArray(v.cc)?v.cc:[v.cc];
      return to.length===1&&typeof to[0]==='string'&&[AS+'Public','as:Public','Public'].includes(to[0])&&
        (choice.followers?cc.length===1&&cc[0]===choice.followers:!Object.hasOwn(v,'cc'))&&
        ['bto','bcc','audience'].every(name=>!Object.hasOwn(v,name))&&
        ['actor','attributedTo','inReplyTo','context','to','cc','bto','bcc','audience'].every(name=>!Object.hasOwn(v,'as:'+name)&&!Object.hasOwn(v,AS+name));
    };
    if(!audience(candidate)||!audience(note))return null;
    const exactEdge=(subject:string,predicate:string,object:string)=>`${term(subject)} ${term(predicate)} ${term(object)} .
      FILTER NOT EXISTS { ${term(subject)} ${term(predicate)} ?other . FILTER(!sameTerm(?other,${term(object)})) }`;
    const publicAcl=(uri:string)=>`FILTER EXISTS { GRAPH ${ACL_GRAPH} { ?acl a ${term(ACL+'Authorization')} ;
      ${term(ACL+'accessTo')} ${term(uri)} ; ${term(ACL+'mode')} ${term(ACL+'Read')} ; ${term(ACL+'agentClass')} <http://xmlns.com/foaf/0.1/Agent> . } }`;
    // Exact one-store final current owner route, scope, root pointer/audience,
    // direct public ACL and reply policy absence; no all-account scan.
    const bound=await ctx.call('triplestore.query',{query:`SELECT ?epoch WHERE {
      ${graph(exactResource(ids.scopeId,publishedScopeEdges(ids,lit('active'),'?epoch',lit(current.rawSha))))}
      ${publishedReceiptBinding(ids,'?epoch',lit(current.rawSha))}
      ${actorGuard(ids)} ${exactEdge(owner,LDP+'inbox',input.routedInboxUri)}
      FILTER NOT EXISTS { ${term(owner)} ${term(AS+'inbox')} ?alias . }
      ${exactEdge(root,AS+'attributedTo',owner)} ${exactEdge(root,F171+'contextHistory',history)}
      ${exactEdge(root,AS+'context',ids.posts)} ${exactEdge(root,AS+'to',AS+'Public')}
      ${choice.followers?exactEdge(root,AS+'cc',choice.followers):`FILTER NOT EXISTS { ${term(root)} ${term(AS+'cc')} ?cc . }`}
      FILTER NOT EXISTS { ${term(root)} ?disallowed ?o . VALUES ?disallowed { ${[CAN_REPLY_IRI,F171+'canReply','https://w3id.org/fep/171b#canReply',AS+'inReplyTo',AS+'bto',AS+'bcc',AS+'audience','https://w3id.org/fep/f228#contextHistory'].map(term).join(' ')} } }
      ${[root,rootCreate,ids.rootAddId,history].map(publicAcl).join('\n')}
      ${audienceWhere(ids,choice)}
      } LIMIT 2`,dataset,webId:'system',accept:'application/sparql-results+json'},trusted);
    if(!Array.isArray(bound)||bound.length!==1||stringBinding((bound[0] as {epoch?:Binding}).epoch)!==current.epoch)return null;
    return {version:'published-managed-v2' as const,ownerUri:owner,rootUri:root,rootCreateUri:rootCreate,historyUri:history,parentUri:root,
      authorUri:author,activityUri:activity,objectUri:object,epoch:current.epoch,rootRawSha:current.rawSha,audienceMode:choice.mode,followersUri:choice.followers};
  }catch{return null;}
}
