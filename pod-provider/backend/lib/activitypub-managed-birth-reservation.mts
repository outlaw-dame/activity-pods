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
import { replyInteractionPolicyOf } from '../utils/reply-interaction-policy.mts';
import { resolveNativeRegistrationOwner } from '../services/utils/sai-v23-policy.mts';
import { storedOwnerAssertionKeyWhere } from './activitypub-root-admission-receipt.mts';
import { deriveManagedBirthIdentity, type ManagedBirthIdentity } from './activitypub-managed-birth-identity.mts';
import { SEARCHABLE_BY_IRI, TOOT_INDEXABLE_IRI, TOOT_DISCOVERABLE_IRI } from '../utils/search-consent.mts';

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

// Inactive same-owner-store pending outbox source evidence, atomically
// committed with existing materialization/admission/removal (not a new queue).
type ManagedSourceKind='root-create'|'root-add'|'foreign-add'|'scoped-remove';
interface ManagedSourceSeed {id:string;receiptId:string;activityId:string;kind:ManagedSourceKind;rawSha:string;published:string}
function managedSourceSeed(receiptId:string,activityId:string,kind:ManagedSourceKind,raw:string,published:string):ManagedSourceSeed{
  const hash=createHash('sha256').update(JSON.stringify(['managed-event-source-v2',receiptId,activityId,kind])).digest('hex');
  return {id:NS+'event-source:'+hash,receiptId,activityId,kind,rawSha:createHash('sha256').update(raw).digest('hex'),published};
}
function pendingSourceEdges(ids:ManagedBirthIdentity,epoch:string,source:ManagedSourceSeed):Edge[]{
  return [[term(RDF+'type'),property('ManagedEventSource')],[property('scope'),term(ids.scopeId)],
    [property('owner'),term(ids.owner)],[property('root'),term(ids.root)],[property('history'),term(ids.managedHistory)],
    [property('epoch'),lit(epoch)],[property('sourceReceipt'),term(source.receiptId)],[property('activity'),term(source.activityId)],
    [property('kind'),lit(source.kind)],[property('rawSha'),lit(source.rawSha)],[property('published'),lit(source.published)],[property('state'),lit('pending')]];
}
function pendingSourceInsert(ids:ManagedBirthIdentity,epoch:string,sources:ManagedSourceSeed[]){
  return graph(sources.map(seed=>triplesFor(seed.id,pendingSourceEdges(ids,epoch,seed))).join('\n'));
}
function pendingSourceAbsent(sources:ManagedSourceSeed[]){
  return sources.map(seed=>`FILTER NOT EXISTS { ${graph(`${term(seed.id)} ?p ?o .`)} }`).join('\n');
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
    const sources=[managedSourceSeed(materializationId(ids),ids.create,'root-create',JSON.stringify(bundle.activity),projection.published),
      managedSourceSeed(materializationId(ids),ids.rootAddId,'root-add',raw,projection.published)];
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
      ${pendingSourceInsert(ids,bundle.epoch,sources)}
    } WHERE { ${reviewedWhere(ids,candidate)} ${publicationContainersGuard(ids)}
      ${storedOwnerAssertionKeyWhere(ids,bundle.witness)}
      ${pendingSourceAbsent(sources)}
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
function rootCollectionWhere(ids:ManagedBirthIdentity){
  const {managedHistory:historyUri,owner}=ids;
      const edge=(predicate:string,object:string)=>`${term(historyUri)} ${term(predicate)} ${object} .
        FILTER NOT EXISTS { ${term(historyUri)} ${term(predicate)} ?ambiguous . FILTER(!sameTerm(?ambiguous,${object})) }`;
  return `
        ${term(historyUri)} a ${term(AS+'OrderedCollection')},${term(AS+'Collection')} ;
          ${term(AS+'items')} ${term(ids.rootAddId)} .
        FILTER NOT EXISTS { ${term(historyUri)} a ?otherType . FILTER(?otherType NOT IN (${term(AS+'Collection')},${term(AS+'OrderedCollection')})) }
        ${edge(AS+'attributedTo',term(owner))}
        ${edge(COLLECTION_OF,lit('Activity'))}
        ${edge(SEM+'sortPredicate',term(AS+'published'))}
        ${edge(SEM+'sortOrder',term(SEM+'AscOrder'))}
        ${edge(SEM+'dereferenceItems',`"false"^^${term(XSD+'boolean')}`)}
        ${term(ids.storageRoot+'/as/collection')} ${term(LDP+'contains')} ${term(historyUri)} .
`;
}

async function readDisposableManagedBirthRootInvariant(ctx:Context,historyUri:unknown,baseUrl:unknown){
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
    // Point-read the immutable root Add edge and exact collection metadata.
    // Membership pages are a separate authority; do not load or scan every
    // history member on every remote proof and send decision.
    const collectionIdentity=async()=>{
      const records=await ctx.call('triplestore.query',{query:`SELECT ?rootAdd WHERE {
        ${rootCollectionWhere(ids)} BIND(${term(ids.rootAddId)} AS ?rootAdd)
      } LIMIT 2`,dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
      return Array.isArray(records)&&records.length===1&&iriBinding((records[0] as {rootAdd?:Binding}).rootAdd)===ids.rootAddId;
    };
    if(!await collectionIdentity())return null;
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
    const saved=await readMaterializedRaw(ctx,ids,epoch,digest,choice);
    if(!saved||asRecord(saved.activity.object)?.content!==rootResource.content)return null;
    // Recheck current rights and scope after the private raw read. No
    // cross-store atomicity is claimed; no cached value is an authorization.
    if(!(await Promise.all([historyUri,ids.root,ids.create,ids.rootAddId].map(canRead))).every(Boolean))return null;
    const latest=await read(ctx,ids);
    if(latest?.state!=='materialized'||latest.epoch!==epoch||!await collectionIdentity()||!isDeepStrictEqual(await Promise.all([ids.root,ids.create,ids.rootAddId].map(ldp)),[rootResource,createResource,addResource]))return null;
    return {ids,choice,epoch,digest,rawAdd:saved.raw,rawSha:saved.sha};
  }catch{return null;}
}

/**
 * Inactive same-owner source observation. This is not a sidecar authorization
 * endpoint, a consent ledger or a signed transport response. The exact
 * historic signed Create/managed receipt anchors identity only, never current
 * search consent. Anonymous ACL and source scope are re-read; missing,
 * unreadable, changing or malformed data returns null, NOT a global denial.
 * Managed scope withdrawal also returns null: it does not delete the author's
 * standalone object or imply an account-wide search opt-out.
 * The caller of this proof must be the existing direct native owner.
 */
export async function readDisposableManagedRootSearchSource(
  ctx:Context,input:Allocation&{expectedEpoch:string},baseUrl:unknown
){
  try{
    if(process.env.NODE_ENV!=='test'||process.env.APODS_MANAGED_BIRTH_DISPOSABLE!=='confirmed'||
      process.env.APODS_MANAGED_SOURCE_RECEIPT_DISPOSABLE!=='confirmed'||
      typeof baseUrl!=='string'||Object.keys(input).sort().join(',')!=='activityUri,expectedEpoch,rootUri'||
      !digestString(input.expectedEpoch))return null;
    const ids=await ownerIdentity(ctx,input,baseUrl);
    if(!ids||ids.dataset!=='managedallocator')return null;
    return await observeDisposableManagedRootSearchPolicy(ctx,ids,input.expectedEpoch,baseUrl);
  }catch{return null;}
}

async function observeDisposableManagedRootSearchPolicy(ctx:Context,ids:ManagedBirthIdentity,expectedEpoch:string,baseUrl:string){
  try{
    const actorUrl=new URL(ids.owner),objectUrl=new URL(ids.root);
    if(actorUrl.protocol!=='https:'||objectUrl.origin!==actorUrl.origin||
      [actorUrl,objectUrl].some(url=>url.username||url.password||url.search||url.hash))return null;
    const current=await currentPublishedScope(ctx,ids);
    if(current?.state!=='active'||current.epoch!==expectedEpoch)return null;
    const viewer:Context={meta:{webId:'anon'},call:ctx.call.bind(ctx)};
    const rootProof=await readDisposableManagedBirthRootInvariant(viewer,ids.managedHistory,baseUrl);
    if(!rootProof||rootProof.choice.mode!=='public-only'||rootProof.ids.owner!==ids.owner||
      rootProof.ids.root!==ids.root||rootProof.ids.create!==ids.create||rootProof.epoch!==current.epoch||
      rootProof.rawSha!==current.rawSha)return null;
    const anonymous={meta:{dataset:ids.dataset,webId:'anon',$cache:false}};
    const canRead=async(uri:string)=>asRecord(await ctx.call('webacl.resource.hasRights',
      {resourceUri:uri,rights:{read:true},webId:'anon'},anonymous))?.read===true;
    // Read native anonymous LDP identity/content separately from the
    // exact authoritative RDF policy terms. JSON-LD framing may represent
    // typed literals or compact aliases differently; it is not the policy
    // parser. No actor.get default, framed-value fallback or event metadata.
    const predicates=[SEARCHABLE_BY_IRI,TOOT_INDEXABLE_IRI,TOOT_DISCOVERABLE_IRI];
    const readTerms=async()=>{
      // Fixed exact subjects and predicates in the already-authorized owner
      // dataset. No graph/content scan or arbitrary caller-selected terms.
      // System storage access is restricted to these public fields, only
      // between native anonymous ACL checks. No private ledger data leaves.
      const rows=await ctx.call('triplestore.query',{query:`SELECT DISTINCT ?subject ?predicate ?value WHERE {
        VALUES ?subject { ${term(ids.owner)} ${term(ids.root)} }
        VALUES ?predicate { ${predicates.map(term).join(' ')} }
        ?subject ?predicate ?value .
      } LIMIT 133`,dataset:ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
      if(!Array.isArray(rows)||rows.length>132)return null;
      const subjects=new Map<string,Resource>([[ids.owner,{}],[ids.root,{}]]);
      const booleanLiteral=(v:Binding|undefined):boolean|null=>{
        if(!v||typeof v.value!=='string'||(v.type===undefined&&v.termType===undefined)||
          (v.type!==undefined&&!['literal','typed-literal'].includes(String(v.type)))||
          (v.termType!==undefined&&v.termType!=='Literal')||v.language||v['xml:lang']!==undefined)return null;
        const datatype=typeof v.datatype==='string'?v.datatype:(v.datatype as {value?:unknown}|undefined)?.value;
        if(datatype!==XSD+'boolean')return null;
        if(v.value==='true'||v.value==='1')return true;
        if(v.value==='false'||v.value==='0')return false;
        return null;
      };
      for(const row of rows as Record<string,Binding>[]){
        const subject=iriBinding(row.subject),predicate=iriBinding(row.predicate);
        const policy=subject?subjects.get(subject):undefined;
        if(!policy||!predicate||!predicates.includes(predicate))return null;
        if(predicate===SEARCHABLE_BY_IRI){
          const value=iriBinding(row.value);
          if(!value)return null;
          const existing=(policy.searchableBy??[]) as string[];
          if(existing.includes(value)||existing.length>=64)return null;
          policy.searchableBy=[...existing,value];
        }else{
          const key=predicate===TOOT_INDEXABLE_IRI?'indexable':'discoverable';
          const value=booleanLiteral(row.value);
          if(value===null||Object.hasOwn(policy,key))return null; // malformed/conflicting cardinality
          policy[key]=value;
        }
      }
      for(const policy of subjects.values()){
        if(Array.isArray(policy.searchableBy))policy.searchableBy.sort();
      }
      return subjects;
    };
    // Only fields consumed by this initial Note/actor policy proof leave
    // this helper. No key material, ledger or unrelated profile fields.
    // Policy terms are exclusively the exact typed RDF read above.
    const policyView=(doc:Resource,policy:Resource)=>({
      ...Object.fromEntries(['id','type','attributedTo','to','cc','noindex','tag','summary','content','name']
        .filter(key=>Object.hasOwn(doc,key)).map(key=>[key,doc[key]])),
      ...policy
    });
    const readPair=async()=>{
      if(!(await Promise.all([ids.owner,ids.root].map(canRead))).every(Boolean))return null;
      const [actor,object]=await Promise.all([ids.owner,ids.root].map(uri=>ctx.call('ldp.resource.get',{
        resourceUri:uri,webId:'anon',accept:'application/ld+json',jsonContext:AS_CONTEXT
      },anonymous).then(asRecord)));
      if(!actor||!object||actor.id!==ids.owner||object.id!==ids.root||
        actor.type!=='Person'||object.type!=='Note'||refValue(object.attributedTo)!==ids.owner||
        !['as:Public','Public',AS+'Public'].includes(String(refValue(object.to)))||
        [actor,object].some(doc=>Object.hasOwn(doc,'@id')||Object.hasOwn(doc,'@graph')))return null;
      const terms=await readTerms();
      if(!terms||!(await Promise.all([ids.owner,ids.root].map(canRead))).every(Boolean))return null;
      return {actor:policyView(actor,terms.get(ids.owner)!),object:policyView(object,terms.get(ids.root)!)};
    };
    const pair=await readPair();
    if(!pair)return null;
    const confirm=await readDisposableManagedBirthRootInvariant(viewer,ids.managedHistory,baseUrl);
    if(!confirm||confirm.rawSha!==current.rawSha||confirm.epoch!==current.epoch||
      !isDeepStrictEqual(await readPair(),pair)||!isDeepStrictEqual(await currentPublishedScope(ctx,ids),current))return null;
    // A policy projection, not complete content or a source-authentication
    // token. No default or decision is synthesized. A future sidecar must
    // authenticate this boundary and separately bind actual content/event.
    return {actorUri:ids.owner,objectUri:ids.root,activityUri:ids.create,
      epoch:current.epoch,rawSha:current.rawSha,actor:pair.actor,object:pair.object};
  }catch{return null;}
}

/**
 * Inactive source-derived reader for the actual admitted zero-target authored
 * Create. Selectors are comparisons, not authority: the native Pod, owner,
 * exact raw source and marker are independently read below. No caller is
 * impersonated as owner; no network route or service credential yet.
 */
export async function readDisposableManagedAdmittedSearchSource(ctx:Context,input:{
  actorUri:string;rootUri:string;activityUri:string;intentId:string;sourceId:string;epoch:string;
  rootRawSha:string;rawSha:string;providerPlanDigest:string;sourcePublished:string;activityDigest:string;
},baseUrl:unknown){
  try{
    if(process.env.NODE_ENV!=='test'||process.env.APODS_MANAGED_BIRTH_DISPOSABLE!=='confirmed'||
      process.env.APODS_MANAGED_SOURCE_RECEIPT_DISPOSABLE!=='confirmed'||typeof baseUrl!=='string'||
      Object.keys(input).sort().join(',')!=='activityDigest,activityUri,actorUri,epoch,intentId,providerPlanDigest,rawSha,rootRawSha,rootUri,sourceId,sourcePublished'||
      ![input.epoch,input.rootRawSha,input.rawSha,input.providerPlanDigest,input.activityDigest].every(digestString)||
      !isSafeIri(input.rootUri)||!isSafeIri(input.activityUri)||!isSafeIri(input.actorUri))return null;
    const viewer:Context={meta:{webId:'anon'},call:ctx.call.bind(ctx)};
    const rootProof=await readDisposableManagedBirthRootInvariant(viewer,input.rootUri+'/context/managed-history',baseUrl);
    if(!rootProof||rootProof.choice.mode!=='public-only')return null;
    const {ids}=rootProof;
    if(ids.owner!==input.actorUri||ids.root!==input.rootUri||ids.create!==input.activityUri||
      ids.dataset!=='managedallocator'||rootProof.epoch!==input.epoch||rootProof.rawSha!==input.rootRawSha)return null;
    // Independently establish the actual account behind the source-derived
    // owner identity, not a synthetic owner context from a request.
    const account=asRecord(await ctx.call('auth.account.findByWebId',{webId:ids.owner},opts(ids)));
    if(!account||account.webId!==ids.owner||account.username!==ids.dataset||
      (account.group!==undefined&&account.group!==false))return null;
    const current=await currentPublishedScope(ctx,ids);
    if(current?.state!=='active'||current.epoch!==input.epoch||current.rawSha!==input.rootRawSha)return null;
    const activity=asRecord(asRecord(JSON.parse(rootProof.rawAdd))?.object);
    const object=asRecord(activity?.object);
    if(!activity||!object||activity.type!=='Create'||activity.actor!==ids.owner||activity.id!==ids.create||
      object.id!==ids.root||refValue(object.attributedTo)!==ids.owner||
      typeof activity.published!=='string'||activity.published!==input.sourcePublished)return null;
    const seed=managedSourceSeed(materializationId(ids),ids.create,'root-create',JSON.stringify(activity),activity.published);
    const {computeDeliveryPlanIntentId,deliveryPlanFingerprint}=await import('../utils/activitypub-delivery-plan.mts');
    const intentId=computeDeliveryPlanIntentId({activityId:ids.create,actorUri:ids.owner,localRecipientUris:[],remoteRecipientUris:[]});
    if(seed.id!==input.sourceId||seed.rawSha!==input.rawSha||intentId!==input.intentId||
      deliveryPlanFingerprint(activity)!==input.activityDigest)return null;
    const query=(q:string)=>ctx.call('triplestore.query',{query:q,dataset:ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
    const currentGuard=`${publishedInboundWhere(ids,ids.owner+'/inbox',current.rawSha,rootProof.choice,false)}
      FILTER(sameTerm(?epoch,${lit(current.epoch)}))
      ${graph(`${term(materializationId(ids))} ${property('rawAdd')} ${lit(rootProof.rawAdd)} .
        FILTER NOT EXISTS { ${term(publishedWithdrawalId(ids,current.epoch))} ?p ?o . }`)}
      ${rootCollectionWhere(ids)} ${publicationContainersGuard(ids)} ?outbox ${term(AS+'items')} ${term(seed.activityId)} .`;
    const marker=async()=>{
      const rows=await query(`SELECT ?binding ?admission WHERE { ${graph(`${term(seed.id)} ${property('state')} "sidecar-accepted" ;
        ${property('sidecarBindingDigest')} ?binding ; ${property('sidecarAdmissionId')} ?admission .`)} } LIMIT 2`);
      if(!Array.isArray(rows)||rows.length!==1)return null;
      const row=rows[0] as Record<string,Binding>;
      const binding=stringBinding(row.binding),admission=stringBinding(row.admission);
      if(!digestString(binding)||!admission||!/^[0-9]{1,20}-[0-9]{1,20}$/u.test(admission))return null;
      const expected:Edge[]=[...pendingSourceEdges(ids,current.epoch,seed).filter(([p])=>p!==property('state')),
        [property('intentId'),lit(intentId)],[property('planDigest'),lit(input.providerPlanDigest)],
        [property('state'),lit('sidecar-accepted')],[property('sidecarBindingDigest'),lit(binding)],
        [property('sidecarAdmissionId'),lit(admission)],[property('sidecarRawSha'),lit(seed.rawSha)],
        [property('sidecarSourcePublished'),lit(seed.published)]];
      const exactRows=await query(`SELECT ?source WHERE { ${graph(exactResource(seed.id,expected))} ${currentGuard} BIND(${term(seed.id)} AS ?source) } LIMIT 2`);
      return Array.isArray(exactRows)&&exactRows.length===1?{binding,admission}:null;
    };
    const prior=await marker();
    if(!prior)return null;
    const policy=await observeDisposableManagedRootSearchPolicy(ctx,ids,current.epoch,baseUrl);
    if(!policy||!isDeepStrictEqual(await marker(),prior)||!isDeepStrictEqual(await currentPublishedScope(ctx,ids),current))return null;
    // Receipt was persisted by the incumbent CAS: it is historical identity
    // evidence, not independent proof of an admission row still in Valkey
    // or current search permission. No private receipt fields leave here.
    return {sourceId:seed.id,intentId,epoch:current.epoch,rootRawSha:current.rawSha,rawSha:seed.rawSha,
      providerPlanDigest:input.providerPlanDigest,sourcePublished:seed.published,activityDigest:input.activityDigest,
      actorUri:ids.owner,objectUri:ids.root,activityUri:ids.create,actor:policy.actor,object:policy.object};
  }catch{return null;}
}

// Preserve the original root-only disposable reader: refuse any extra
// membership until the bounded per-admission paging reader is qualified.
// Root/send eligibility does not load this full membership list.
export async function readDisposableManagedBirthCollection(ctx:Context,historyUri:unknown,baseUrl:unknown){
  try{
    const birth=await readDisposableManagedBirthRootInvariant(ctx,historyUri,baseUrl);
    if(!birth)return null;
    const {ids}=birth;
    const viewer=ctx.meta.webId===undefined?'anon':ctx.meta.webId;
    const rows=await ctx.call('triplestore.query',{query:`SELECT ?item WHERE { ${term(ids.managedHistory)} ${term(AS+'items')} ?item . } LIMIT 2`,
      dataset:ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
    if(!Array.isArray(rows)||rows.length!==1||iriBinding((rows[0] as {item?:Binding}).item)!==ids.rootAddId)return null;
    // Existing ACL remains authoritative for the actual public representation.
    if(asRecord(await ctx.call('webacl.resource.hasRights',{resourceUri:ids.managedHistory,rights:{read:true},webId:viewer},
      {meta:{dataset:ids.dataset,webId:viewer,$cache:false}}))?.read!==true)return null;
    return {collection:{'@context':[AS_CONTEXT,'https://w3id.org/fep/171b'],id:ids.managedHistory,type:'OrderedCollection',
      attributedTo:ids.owner,collectionOf:'Activity',orderedItems:[ids.rootAddId],totalItems:1},rawAdd:birth.rawAdd,rawSha:birth.rawSha};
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
      const stored=await readDisposableManagedBirthRootInvariant(scope,ids.managedHistory,baseUrl);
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


/** Exact current published root/routed recipient/audience/reply-policy guard
 * used both for read observation and future same-store admission CAS. */
function publishedInboundWhere(ids:ManagedBirthIdentity,routedInboxUri:string,rootRawSha:string,choice:AudienceChoice,requireNoReplyPolicy=true){
  const {owner,root,create:rootCreate,managedHistory:history}=ids;
  const exactEdge=(subject:string,predicate:string,object:string)=>`${term(subject)} ${term(predicate)} ${term(object)} .
      FILTER NOT EXISTS { ${term(subject)} ${term(predicate)} ?other . FILTER(!sameTerm(?other,${term(object)})) }`;
    const publicAcl=(uri:string)=>`FILTER EXISTS { GRAPH ${ACL_GRAPH} { ?acl a ${term(ACL+'Authorization')} ;
      ${term(ACL+'accessTo')} ${term(uri)} ; ${term(ACL+'mode')} ${term(ACL+'Read')} ; ${term(ACL+'agentClass')} <http://xmlns.com/foaf/0.1/Agent> . } }`;
  return `
      ${graph(exactResource(ids.scopeId,publishedScopeEdges(ids,lit('active'),'?epoch',lit(rootRawSha))))}
      ${publishedReceiptBinding(ids,'?epoch',lit(rootRawSha))}
      ${actorGuard(ids)} ${exactEdge(owner,LDP+'inbox',routedInboxUri)}
      FILTER NOT EXISTS { ${term(owner)} ${term(AS+'inbox')} ?alias . }
      ${exactEdge(root,AS+'attributedTo',owner)} ${exactEdge(root,F171+'contextHistory',history)}
      ${exactEdge(root,AS+'context',ids.posts)} ${exactEdge(root,AS+'to',AS+'Public')}
      ${choice.followers?exactEdge(root,AS+'cc',choice.followers):`FILTER NOT EXISTS { ${term(root)} ${term(AS+'cc')} ?cc . }`}
      FILTER NOT EXISTS { ${term(root)} ?disallowed ?o . VALUES ?disallowed { ${[...(requireNoReplyPolicy?[CAN_REPLY_IRI,F171+'canReply','https://w3id.org/fep/171b#canReply']:[]),AS+'inReplyTo',AS+'bto',AS+'bcc',AS+'audience','https://w3id.org/fep/f228#contextHistory'].map(term).join(' ')} } }
      ${[root,rootCreate,ids.rootAddId,history].map(publicAcl).join('\n')}
      ${audienceWhere(ids,choice)}
`;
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
    if(!policy.mayReply||policy.requiresApproval||policy.reason!=='no_policy'||policy.authorityUri!==owner||replyInteractionPolicyOf(rootDoc))return null;
    const scope={meta:{webId:'anon'},call:(name:string,params:Resource,options?:{meta?:Resource;timeout?:number;retries?:number})=>ctx.call(name,params,options)};
    const stored=await readDisposableManagedBirthRootInvariant(scope,history,input.baseUrl);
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
    const bound=await ctx.call('triplestore.query',{query:`SELECT ?epoch WHERE {
      ${publishedInboundWhere(ids,input.routedInboxUri,current.rawSha,choice)}
      } LIMIT 2`,dataset,webId:'system',accept:'application/sparql-results+json'},trusted);
    if(!Array.isArray(bound)||bound.length!==1||stringBinding((bound[0] as {epoch?:Binding}).epoch)!==current.epoch)return null;
    return {version:'published-managed-v2' as const,ownerUri:owner,rootUri:root,rootCreateUri:rootCreate,historyUri:history,parentUri:root,
      authorUri:author,activityUri:activity,objectUri:object,epoch:current.epoch,rootRawSha:current.rawSha,audienceMode:choice.mode,followersUri:choice.followers};
  }catch{return null;}
}

// Inactive foreign admission kernel: one original signed body retained inside
// the owner Add receipt. No ordinary content copy, independent event/queue,
// active receiver, or authority from a caller-supplied verified boolean.
type RemoteProofReader=Parameters<typeof import('./activitypub-managed-original-proof.mts').verifyProviderPublishedManagedOriginalCreate>[1];
type RemoteEvidence=import('./activitypub-managed-original-proof.mts').PublishedManagedOriginalProofEvidence;
export interface DisposableManagedForeignInput {
  routedInboxUri:string;transportActorUri:string;rawBody:string;normalizedBody:string;baseUrl:string;
}
interface RemoteAdmissionIdentity {receiptId:string;addId:string;}
function remoteAdmissionIdentity(ids:ManagedBirthIdentity,activityUri:string):RemoteAdmissionIdentity{
  const hash=createHash('sha256').update(JSON.stringify(['managed-foreign-admission-v2',ids.owner,ids.managedHistory,activityUri])).digest('hex');
  return {receiptId:NS+'admission:'+hash,addId:ids.storageRoot+'/managed-add-'+hash};
}
interface RemoteAdmissionCandidate {
  input:DisposableManagedForeignInput;ids:ManagedBirthIdentity;proof:RemoteEvidence;choice:AudienceChoice;
  inner:Resource;identity:RemoteAdmissionIdentity;rootProof:NonNullable<Awaited<ReturnType<typeof readDisposableManagedBirthRootInvariant>>>;
  birth:Reservation;preparedAt:number;
}
const preparedRemoteCandidates=new WeakSet<object>();
const committingRemoteCandidates=new WeakSet<object>();
function freezePrepared<T>(value:T):T{
  if(value!==null&&typeof value==='object'){
    Object.freeze(value);
    for(const child of Object.values(value))freezePrepared(child);
  }
  return value;
}
interface RemoteAdmissionReceipt {
  raw:string;sha:string;outerDigest:string;ownerProofKey:string;published:string;attempt:string;
}
function remoteReceiptEdges(candidate:RemoteAdmissionCandidate,receipt:RemoteAdmissionReceipt,state='active'):Edge[]{
  const {ids,identity,proof}=candidate;
  return [[term(RDF+'type'),property('ForeignCreateAdmission')],[property('scope'),term(ids.scopeId)],
    [property('owner'),term(ids.owner)],[property('root'),term(ids.root)],[property('history'),term(ids.managedHistory)],
    [property('author'),term(proof.authorUri)],[property('create'),term(proof.activityUri)],[property('object'),term(proof.objectUri)],
    [property('add'),term(identity.addId)],[property('epoch'),lit(proof.epoch)],[property('rootRawSha'),lit(proof.rootRawSha)],
    [property('audienceMode'),lit(proof.audienceMode)],...(proof.followersUri?[[property('followers'),term(proof.followersUri)] as Edge]:[]),
    [property('remoteProofKey'),term(proof.verificationMethod)],[property('createDigest'),lit(proof.createDigest)],
    [property('proofDigest'),lit(proof.proofDigest)],[property('originalDigest'),lit(proof.originalDigest)],
    [property('normalizedDigest'),lit(proof.normalizedDigest)],[property('rawAdd'),receipt.raw],[property('rawSha'),receipt.sha],
    [property('addDigest'),receipt.outerDigest],[property('proofKey'),receipt.ownerProofKey],
    [property('published'),receipt.published],[property('attempt'),receipt.attempt],[property('state'),lit(state)]];
}
function storedRemoteReceiptEdges(candidate:RemoteAdmissionCandidate,receipt:RemoteAdmissionReceipt,state='active'){
  return remoteReceiptEdges(candidate,{raw:lit(receipt.raw),sha:lit(receipt.sha),outerDigest:lit(receipt.outerDigest),
    ownerProofKey:term(receipt.ownerProofKey),published:lit(receipt.published),attempt:lit(receipt.attempt)},state);
}
function remoteAddMap(candidate:RemoteAdmissionCandidate,published:string):Resource{
  const {ids,identity,choice}=candidate;
  return {'@context':[AS_CONTEXT,'https://w3id.org/security/data-integrity/v2'],id:identity.addId,type:'Add',actor:ids.owner,
    to:AS+'Public',context:ids.managedHistory,published,target:{id:ids.managedHistory,type:'OrderedCollection',attributedTo:ids.owner},
    object:candidate.inner,...(choice.followers?{cc:choice.followers}:{})};
}
export function disposableManagedForeignUnsignedAdd(candidate:RemoteAdmissionCandidate,published:string){
  // Internal fixture only; caller cannot choose its owner/target/inner map.
  if(!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u.test(published))throw Error('Invalid owner admission timestamp');
  return remoteAddMap(candidate,published);
}
async function receiptPresence(ctx:Context,candidate:RemoteAdmissionCandidate){
  const rows=await ctx.call('triplestore.query',{query:`SELECT ?p WHERE { ${graph(`${term(candidate.identity.receiptId)} ?p ?o .`)} } LIMIT 1`,
    dataset:candidate.ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(candidate.ids));
  return Array.isArray(rows)?rows.length>0:null;
}
async function readRemoteAdmission(ctx:Context,candidate:RemoteAdmissionCandidate,state='active',requirePublicAcl=true):Promise<RemoteAdmissionReceipt|null>{
  const {ids,identity}=candidate;
  const placeholder={raw:'?raw',sha:'?sha',outerDigest:'?outer',ownerProofKey:'?key',published:'?published',attempt:'?attempt'};
  const rows=await ctx.call('triplestore.query',{query:`SELECT ?raw ?sha ?outer ?key ?published ?attempt WHERE {
    ${graph(exactResource(identity.receiptId,remoteReceiptEdges(candidate,placeholder,state)))}
    ${state==='active'?`${term(ids.managedHistory)} ${term(AS+'items')} ${term(identity.addId)} .`:`FILTER NOT EXISTS { ${term(ids.managedHistory)} ${term(AS+'items')} ${term(identity.addId)} . }`}
    ${publicationContainersGuard(ids)} ?outbox ${term(AS+'items')} ${term(identity.addId)} .
    ${term(ids.storageRoot+'/as/activity')} ${term(LDP+'contains')} ${term(identity.addId)} .
    ${term(identity.addId)} a ${term(AS+'Add')} ; ${term(AS+'actor')} ${term(ids.owner)} ;
      ${term(AS+'object')} ${term(candidate.proof.activityUri)} ; ${term(AS+'target')} ${term(ids.managedHistory)} .
    } LIMIT 2`,dataset:ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
  if(!Array.isArray(rows)||rows.length!==1)return null;
  const row=rows[0] as Record<string,Binding>;
  const raw=stringBinding(row.raw),sha=stringBinding(row.sha),outerDigest=stringBinding(row.outer),key=iriBinding(row.key),published=stringBinding(row.published),attempt=stringBinding(row.attempt);
  if(!raw||Buffer.byteLength(raw)>512*1024||!sha||!digestString(sha)||createHash('sha256').update(raw).digest('hex')!==sha||
    !digestString(outerDigest)||!key||!published||!attempt||!uuid.test(attempt))return null;
  const add=asRecord(JSON.parse(raw)),proof=asRecord(add?.proof);
  if(!add||!proof||JSON.stringify(add)!==raw||JSON.stringify(add.object)!==candidate.input.rawBody||proof.verificationMethod!==key)return null;
  const {proof:_proof,...document}=add;void _proof;
  if(!isDeepStrictEqual(document,remoteAddMap(candidate,published)))return null;
  const suite=require('@digitalbazaar/eddsa-jcs-2022-cryptosuite').createVerifyCryptosuite();
  if(createHash('sha256').update(await suite.canonize(document)).digest('hex')!==outerDigest)return null;
  if(requirePublicAcl&&asRecord(await ctx.call('webacl.resource.hasRights',{resourceUri:identity.addId,rights:{read:true},webId:'anon'},
    {meta:{dataset:ids.dataset,webId:'anon',$cache:false}}))?.read!==true)return null;
  return {raw,sha,outerDigest,ownerProofKey:key,published,attempt};
}
export async function prepareDisposableManagedForeignAdmission(ctx:Context,input:DisposableManagedForeignInput,reader:RemoteProofReader){
  try{
    if(process.env.NODE_ENV!=='test'||process.env.APODS_MANAGED_BIRTH_DISPOSABLE!=='confirmed'||
      Object.keys(input).sort().join(',')!=='baseUrl,normalizedBody,rawBody,routedInboxUri,transportActorUri'||
      typeof input.rawBody!=='string'||Buffer.byteLength(input.rawBody)>256*1024)return null;
    const inner=asRecord(JSON.parse(input.rawBody));if(!inner)return null;
    const scoped={routedInboxUri:input.routedInboxUri,transportActorUri:input.transportActorUri,activity:inner,baseUrl:input.baseUrl};
    const scope=await observeDisposablePublishedManagedInboundScope(ctx,scoped);
    if(!scope)return null;
    const {verifyProviderPublishedManagedOriginalCreate}=await import('./activitypub-managed-original-proof.mts');
    const proof=await verifyProviderPublishedManagedOriginalCreate({rawBody:input.rawBody,normalizedBody:input.normalizedBody,
      transportActorUri:input.transportActorUri,scope},reader);
    if(!proof)return null;
    const viewer={meta:{webId:'anon'},call:(name:string,params:Resource,options?:{meta?:Resource;timeout?:number;retries?:number})=>ctx.call(name,params,options)};
    const rootProof=await readDisposableManagedBirthRootInvariant(viewer,scope.historyUri,input.baseUrl);
    if(!rootProof||rootProof.rawSha!==scope.rootRawSha||rootProof.epoch!==scope.epoch)return null;
    const {ids,choice}=rootProof,birth=await read(ctx,ids);
    if(birth?.state!=='materialized'||birth.epoch!==proof.epoch)return null;
    const candidate=freezePrepared(structuredClone({input,ids,choice,proof,inner,identity:remoteAdmissionIdentity(ids,proof.activityUri),rootProof,birth,preparedAt:performance.now()}));
    const existing=await readRemoteAdmission(ctx,candidate);
    if(!existing){
      if(await receiptPresence(ctx,candidate)!==false)return null;
      const conflicts=await ctx.call('triplestore.query',{query:`SELECT ?prior WHERE {
        ${graph(`?prior a ${property('ForeignCreateAdmission')} ; ${property('scope')} ${term(ids.scopeId)} ; ${property('object')} ${term(proof.objectUri)} .`)}
      } LIMIT 1`,dataset:ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
      if(!Array.isArray(conflicts)||conflicts.length!==0)return null;
    }
    if(!isDeepStrictEqual(await observeDisposablePublishedManagedInboundScope(ctx,scoped),scope))return null;
    preparedRemoteCandidates.add(candidate);
    return {candidate,existing};
  }catch{return null;}
}
export async function confirmDisposableManagedForeignScope(ctx:Context,candidate:RemoteAdmissionCandidate){
  const {input,inner,proof}=candidate;
  const observed=await observeDisposablePublishedManagedInboundScope(ctx,{routedInboxUri:input.routedInboxUri,transportActorUri:input.transportActorUri,
    activity:inner,baseUrl:input.baseUrl});
  if(!observed)return false;
  const {verificationMethod:_key,createDigest:_create,proofDigest:_proof,originalDigest:_raw,normalizedDigest:_projection,...scope}=proof;
  void [_key,_create,_proof,_raw,_projection];
  return isDeepStrictEqual(observed,scope);
}
export async function commitDisposableManagedForeignAdmission(ctx:Context,candidate:RemoteAdmissionCandidate,signed:{
  activity:Resource;witness:import('./activitypub-stored-create-proof.mts').StoredCreateProofWitness;
}){
  if(!candidate||!preparedRemoteCandidates.has(candidate)||committingRemoteCandidates.has(candidate))return null;
  committingRemoteCandidates.add(candidate);
  try{
    if(process.env.NODE_ENV!=='test'||process.env.APODS_MANAGED_BIRTH_DISPOSABLE!=='confirmed'||candidate.ids.dataset!=='managedallocator'||
      performance.now()-candidate.preparedAt>30_000)return null;
    const {ids,identity,proof,choice,input,rootProof,birth}=candidate;
    if(!await confirmDisposableManagedForeignScope(ctx,candidate))return null;
    const {proof:ownerProof,...unsigned}=signed.activity;
    const published=unsigned.published;
    if(typeof published!=='string'||!isDeepStrictEqual(unsigned,remoteAddMap(candidate,published))||
      asRecord(ownerProof)?.verificationMethod!==signed.witness.publicKeyId)return null;
    const {verifyDisposableCurrentOwnerAdd}=await import('./activitypub-stored-create-proof.mts');
    const verified=await verifyDisposableCurrentOwnerAdd(ctx,{actorUri:ids.owner,account:{webId:ids.owner,username:ids.dataset,group:false},
      baseUrl:input.baseUrl,storedAdd:signed.activity});
    if(!verified||verified.proofKey!==signed.witness.publicKeyId||verified.addDigest!==signed.witness.createDigest||
      verified.publicFingerprint!==createHash('sha256').update(signed.witness.publicMaterial).digest('hex'))return null;
    const raw=JSON.stringify(signed.activity);
    const receipt={raw,sha:createHash('sha256').update(raw).digest('hex'),outerDigest:signed.witness.createDigest,ownerProofKey:signed.witness.publicKeyId,published,attempt:randomUUID()};
    const sources=[managedSourceSeed(identity.receiptId,identity.addId,'foreign-add',raw,published)];
    // Immutable owner-first Add, original foreign Create ID reference only.
    const addEdges:Edge[]=[[term(RDF+'type'),term(AS+'Add')],[term(AS+'actor'),term(ids.owner)],[term(AS+'to'),term(AS+'Public')],
      [term(AS+'object'),term(proof.activityUri)],[term(AS+'target'),term(ids.managedHistory)],[term(AS+'context'),term(ids.managedHistory)],
      [term(AS+'published'),dateLiteral(published)],[term(DC+'created'),dateLiteral(published)],[term(DC+'modified'),dateLiteral(published)],
      [term(DC+'creator'),term(ids.owner)],...(choice.followers?[[term(AS+'cc'),term(choice.followers)] as Edge]:[])];
    const rootMap=asRecord(JSON.parse(rootProof.rawAdd).object.object);
    if(!rootMap||typeof rootMap.content!=='string')return null;
    // Same owner dataset transaction fences current epoch, immutable birth
    // receipt/raw proof, routed actor/audience/reply/ACL, exact owner signing
    // key and the required root membership. Remote proof freshness is at
    // verification time; there is no distributed remote-key transaction.
    await update(ctx,ids,`INSERT {
      ${graph(triplesFor(identity.receiptId,storedRemoteReceiptEdges(candidate,receipt)))}
      ${pendingSourceInsert(ids,proof.epoch,sources)}
      ${triplesFor(identity.addId,addEdges)}
      ${term(ids.managedHistory)} ${term(AS+'items')} ${term(identity.addId)} .
      ${term(ids.storageRoot+'/as/activity')} ${term(LDP+'contains')} ${term(identity.addId)} .
      ?outbox ${term(AS+'items')} ${term(identity.addId)} .
      GRAPH ${ACL_GRAPH} { ${publicAclTriples(ids,input.baseUrl,[identity.addId])} }
    } WHERE {
      ${publishedInboundWhere(ids,input.routedInboxUri,proof.rootRawSha,choice)}
      FILTER(sameTerm(?epoch,${lit(proof.epoch)}))
      ${exact(ids,lit('materialized'),lit(proof.epoch),lit(birth.attempt))}
      ${graph(`${term(materializationId(ids))} ${property('rawAdd')} ${lit(rootProof.rawAdd)} .
        FILTER NOT EXISTS { ${term(materializationId(ids))} ${property('rawAdd')} ?otherRaw . FILTER(!sameTerm(?otherRaw,${lit(rootProof.rawAdd)})) }
        FILTER NOT EXISTS { ${term(publishedWithdrawalId(ids,proof.epoch))} ?p ?o . }`)}
      ${term(ids.root)} ${term(AS+'content')} ${lit(rootMap.content)} .
      FILTER NOT EXISTS { ${term(ids.root)} ${term(AS+'content')} ?otherContent . FILTER(!sameTerm(?otherContent,${lit(rootMap.content)})) }
      ${rootCollectionWhere(ids)}
      ${publicationContainersGuard(ids)}
      ${storedOwnerAssertionKeyWhere(ids,signed.witness)}
      ${finalResourceAbsent(ids,identity.addId)}
      ${pendingSourceAbsent(sources)}
      FILTER NOT EXISTS { ${graph(`${term(identity.receiptId)} ?p ?o .`)} }
      FILTER NOT EXISTS { ${graph(`?prior a ${property('ForeignCreateAdmission')} ; ${property('scope')} ${term(ids.scopeId)} ; ${property('object')} ${term(proof.objectUri)} .`)} }
    }`);
    const winner=await readRemoteAdmission(ctx,candidate);
    if(!winner||!await confirmDisposableManagedForeignScope(ctx,candidate))return null;
    return {status:winner.attempt===receipt.attempt?'recorded':'existing',receiptId:identity.receiptId,addId:identity.addId,raw:winner.raw,sha:winner.sha};
  }catch{return null;}
  finally{preparedRemoteCandidates.delete(candidate);committingRemoteCandidates.delete(candidate);}
}

// Bounded current-history page. Only owner receipts and actual local Add
// membership qualify; arbitrary as:items edges never become admitted content.
// Pages carry Add identifiers, not duplicated raw signed bodies. The existing
// root-only reader remains a separate regression/known bootstrap contract.
function historyReceiptBinding(v:Binding|undefined){
  return v&&(v.type!==undefined||v.termType!==undefined)&&(v.type===undefined||v.type==='uri')&&
    (v.termType===undefined||v.termType==='NamedNode')&&typeof v.value==='string'&&
    /^urn:apods:managed-conversation:v2:(?:birth:[a-f0-9]{64}:materialization|admission:[a-f0-9]{64})$/u.test(v.value)?v.value:null;
}
interface ManagedHistoryCursor {published:string;addId:string}
export async function readDisposableManagedHistoryPage(ctx:Context,historyUri:unknown,baseUrl:unknown,options:{limit:number;after?:ManagedHistoryCursor}){
  try{
    if(!options||Object.keys(options).some(k=>!['limit','after'].includes(k))||
      !Number.isInteger(options.limit)||options.limit<1||options.limit>50)return null;
    const birth=await readDisposableManagedBirthRootInvariant(ctx,historyUri,baseUrl);
    if(!birth)return null;
    const {ids,epoch,rawSha}=birth,limit=options.limit,after=options.after;
    const iso=(value:unknown):value is string=>typeof value==='string'&&/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u.test(value)&&new Date(value).toISOString()===value;
    if(after&&(!iso(after.published)||!isSafeIri(after.addId)||!after.addId.startsWith(ids.storageRoot+'/managed-add-')||
      Object.keys(after).sort().join(',')!=='addId,published'))return null;
    const viewer=ctx.meta.webId===undefined?'anon':ctx.meta.webId;
    const bound=after?`FILTER(?date > ${dateLiteral(after.published)} || (?date = ${dateLiteral(after.published)} && STR(?add) > ${lit(after.addId)}))`:'';
    const rows=await ctx.call('triplestore.query',{query:`SELECT ?add ?receipt ?activity ?author ?object ?published WHERE {
      { ${graph(`${term(materializationId(ids))} ${property('published')} ?published .`)}
        BIND(${term(ids.rootAddId)} AS ?add) BIND(${term(materializationId(ids))} AS ?receipt)
        BIND(${term(ids.create)} AS ?activity) BIND(${term(ids.owner)} AS ?author) BIND(${term(ids.root)} AS ?object)
      } UNION {
        ${graph(`?receipt a ${property('ForeignCreateAdmission')} ; ${property('scope')} ${term(ids.scopeId)} ;
          ${property('owner')} ${term(ids.owner)} ; ${property('root')} ${term(ids.root)} ;
          ${property('history')} ${term(ids.managedHistory)} ; ${property('epoch')} ${lit(epoch)} ;
          ${property('rootRawSha')} ${lit(rawSha)} ; ${property('state')} "active" ; ${property('add')} ?add ;
          ${property('create')} ?activity ; ${property('author')} ?author ; ${property('object')} ?object ;
          ${property('published')} ?published .
          FILTER NOT EXISTS { ?receipt ${property('state')} ?otherState . FILTER(!sameTerm(?otherState,"active")) }
          FILTER NOT EXISTS { ?receipt ${property('add')} ?otherAdd . FILTER(!sameTerm(?otherAdd,?add)) }
          FILTER NOT EXISTS { ?receipt ${property('create')} ?otherActivity . FILTER(!sameTerm(?otherActivity,?activity)) }`)}
      }
      ${term(ids.managedHistory)} ${term(AS+'items')} ?add .
      ${term(ids.storageRoot+'/as/activity')} ${term(LDP+'contains')} ?add .
      ${publicationContainersGuard(ids)} ?outbox ${term(AS+'items')} ?add .
      ?add a ${term(AS+'Add')} ; ${term(AS+'actor')} ${term(ids.owner)} ; ${term(AS+'object')} ?activity ;
        ${term(AS+'target')} ${term(ids.managedHistory)} ; ${term(AS+'published')} ?storedDate .
      FILTER NOT EXISTS { ?add ${term(AS+'actor')} ?otherActor . FILTER(!sameTerm(?otherActor,${term(ids.owner)})) }
      FILTER NOT EXISTS { ?add ${term(AS+'object')} ?otherObject . FILTER(!sameTerm(?otherObject,?activity)) }
      FILTER NOT EXISTS { ?add ${term(AS+'target')} ?otherTarget . FILTER(!sameTerm(?otherTarget,${term(ids.managedHistory)})) }
      FILTER(DATATYPE(?published)=${term(XSD+'string')} && DATATYPE(?storedDate)=${term(XSD+'dateTime')})
      BIND(${term(XSD+'dateTime')}(?published) AS ?date)
      FILTER(?storedDate=?date) ${bound}
      FILTER EXISTS { GRAPH ${ACL_GRAPH} { ?acl a ${term(ACL+'Authorization')} ;
        ${term(ACL+'accessTo')} ?add ; ${term(ACL+'mode')} ${term(ACL+'Read')} ; ${term(ACL+'agentClass')} <http://xmlns.com/foaf/0.1/Agent> . } }
      } ORDER BY ?date STR(?add) LIMIT ${limit+1}`,dataset:ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
    if(!Array.isArray(rows)||rows.length>limit+1)return null;
    const seen=new Set<string>();const members:(ManagedHistoryCursor&{receiptId:string})[]=[];
    for(const record of rows as Record<string,Binding>[]){
      const addId=iriBinding(record.add),receiptId=historyReceiptBinding(record.receipt),activity=iriBinding(record.activity),author=iriBinding(record.author),object=iriBinding(record.object),published=stringBinding(record.published);
      if(!addId||!receiptId||!activity||!author||!object||!iso(published)||seen.has(addId))return null;
      if(addId===ids.rootAddId){
        if(receiptId!==materializationId(ids)||activity!==ids.create||author!==ids.owner||object!==ids.root)return null;
      }else{
        const expected=remoteAdmissionIdentity(ids,activity);
        if(expected.addId!==addId||expected.receiptId!==receiptId||new URL(author).origin===new URL(ids.owner).origin||
          new URL(activity).origin!==new URL(author).origin||new URL(object).origin!==new URL(author).origin)return null;
      }
      const prior=members.at(-1)??after;
      if(prior&&(published<prior.published||published===prior.published&&addId<=prior.addId))return null;
      seen.add(addId);members.push({addId,published,receiptId});
    }
    // Bounded per-item viewer authorization. A change during the read fails
    // closed, rather than exposing unqualified or newly private identifiers.
    const viewerMeta={meta:{dataset:ids.dataset,webId:viewer,$cache:false}};
    const canRead=async(uri:string)=>asRecord(await ctx.call('webacl.resource.hasRights',{resourceUri:uri,rights:{read:true},webId:viewer},viewerMeta))?.read===true;
    if(!(await Promise.all([ids.root,ids.create,ids.rootAddId,ids.managedHistory,...members.map(m=>m.addId)].map(canRead))).every(Boolean))return null;
    if(members.length){
      const retained=await ctx.call('triplestore.query',{query:`SELECT ?add WHERE {
        VALUES (?add ?receipt ?date) { ${members.map(m=>`(${term(m.addId)} ${term(m.receiptId)} ${dateLiteral(m.published)})`).join(' ')} }
        ${rootCollectionWhere(ids)}
        ${term(ids.managedHistory)} ${term(AS+'items')} ?add .
        ?add ${term(AS+'published')} ?actualDate . FILTER(?actualDate=?date)
        FILTER(sameTerm(?add,${term(ids.rootAddId)}) || EXISTS { ${graph(`?receipt a ${property('ForeignCreateAdmission')} ;
          ${property('scope')} ${term(ids.scopeId)} ; ${property('add')} ?add ; ${property('state')} "active" .
          FILTER NOT EXISTS { ?receipt ${property('state')} ?otherState . FILTER(!sameTerm(?otherState,"active")) }`)} })
      } LIMIT ${limit+2}`,dataset:ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
      if(!Array.isArray(retained)||retained.length!==members.length||
        !isDeepStrictEqual(retained.map(r=>iriBinding((r as {add?:Binding}).add)).sort(),members.map(m=>m.addId).sort()))return null;
    }
    const visible=members.slice(0,limit),last=visible.at(-1);
    return {historyUri:ids.managedHistory,ownerUri:ids.owner,orderedItems:visible.map(m=>m.addId),
      next:members.length>limit&&last?{addId:last.addId,published:last.published}:null};
  }catch{return null;}
}

// Load a single exact admission by owner Add identity, never by a broad
// remote-author scan. A historical receipt is not authority to sign/append.
async function loadStoredForeignAdmission(ctx:Context,birth:NonNullable<Awaited<ReturnType<typeof readDisposableManagedBirthRootInvariant>>>,
  addId:string,baseUrl:string,requirePublicAcl=true){
  const {ids,choice,epoch,rawSha}=birth;
  if(!isSafeIri(addId)||!addId.startsWith(ids.storageRoot+'/managed-add-')||addId===ids.rootAddId)return null;
  const rows=await ctx.call('triplestore.query',{query:`SELECT ?receipt ?activity ?author ?object ?key ?createDigest ?proofDigest ?originalDigest ?normalizedDigest ?raw ?state WHERE {
    ${graph(`?receipt a ${property('ForeignCreateAdmission')} ; ${property('scope')} ${term(ids.scopeId)} ;
      ${property('owner')} ${term(ids.owner)} ; ${property('history')} ${term(ids.managedHistory)} ;
      ${property('add')} ${term(addId)} ; ${property('epoch')} ${lit(epoch)} ; ${property('rootRawSha')} ${lit(rawSha)} ;
      ${property('author')} ?author ; ${property('create')} ?activity ; ${property('object')} ?object ;
      ${property('remoteProofKey')} ?key ; ${property('createDigest')} ?createDigest ; ${property('proofDigest')} ?proofDigest ;
      ${property('originalDigest')} ?originalDigest ; ${property('normalizedDigest')} ?normalizedDigest ;
      ${property('rawAdd')} ?raw ; ${property('state')} ?state .`)}
    } LIMIT 2`,dataset:ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
  if(!Array.isArray(rows)||rows.length!==1)return null;
  const row=rows[0] as Record<string,Binding>;
  const receiptId=historyReceiptBinding(row.receipt),activityUri=iriBinding(row.activity),authorUri=iriBinding(row.author),objectUri=iriBinding(row.object),verificationMethod=iriBinding(row.key);
  const createDigest=stringBinding(row.createDigest),proofDigest=stringBinding(row.proofDigest),originalDigest=stringBinding(row.originalDigest),normalizedDigest=stringBinding(row.normalizedDigest);
  const raw=stringBinding(row.raw),state=stringBinding(row.state);
  if(!receiptId||!activityUri||!authorUri||!objectUri||!verificationMethod||!digestString(createDigest)||!digestString(proofDigest)||
    !digestString(originalDigest)||!digestString(normalizedDigest)||!raw||Buffer.byteLength(raw)>512*1024||
    (state!=='active'&&state!=='removed'))return null;
  const identity=remoteAdmissionIdentity(ids,activityUri);
  if(identity.receiptId!==receiptId||identity.addId!==addId||new URL(authorUri).origin===new URL(ids.owner).origin||
    [activityUri,objectUri,verificationMethod].some(uri=>new URL(uri).origin!==new URL(authorUri).origin))return null;
  const add=asRecord(JSON.parse(raw)),inner=asRecord(add?.object),innerProof=asRecord(inner?.proof),note=asRecord(inner?.object);
  // Use the same exact one-key reference extraction as the admission proof.
  // Do not rewrite the original signed fields: their raw/canonical digests
  // below must still match the independently verified receipt.
  if(!inner||!innerProof||!note||inner.id!==activityUri||refValue(inner.actor)!==authorUri||refValue(inner.context)!==ids.managedHistory||
    note.id!==objectUri||refValue(note.attributedTo)!==authorUri||refValue(note.inReplyTo)!==ids.root||innerProof.verificationMethod!==verificationMethod)return null;
  const originalRaw=JSON.stringify(inner),{proof:_proof,...document}=inner;void _proof;
  const suite=require('@digitalbazaar/eddsa-jcs-2022-cryptosuite').createVerifyCryptosuite();
  const hash=(value:string)=>createHash('sha256').update(value).digest('hex');
  if(hash(originalRaw)!==originalDigest||hash(await suite.canonize(document))!==createDigest||hash(await suite.canonize(innerProof))!==proofDigest)return null;
  const prior=await read(ctx,ids);if(prior?.state!=='materialized'||prior.epoch!==epoch)return null;
  const proof:RemoteEvidence={version:'published-managed-v2',ownerUri:ids.owner,rootUri:ids.root,rootCreateUri:ids.create,historyUri:ids.managedHistory,parentUri:ids.root,
    authorUri,activityUri,objectUri,epoch,rootRawSha:rawSha,audienceMode:choice.mode,followersUri:choice.followers,verificationMethod,createDigest,proofDigest,originalDigest,normalizedDigest};
  const candidate:RemoteAdmissionCandidate={input:{baseUrl,routedInboxUri:ids.owner+'/inbox',transportActorUri:authorUri,rawBody:originalRaw,normalizedBody:originalRaw},
    ids,proof,choice,inner,identity,rootProof:birth,birth:prior,preparedAt:performance.now()};
  const receipt=await readRemoteAdmission(ctx,candidate,state,requirePublicAcl);
  return receipt?{candidate,receipt,state}:null;
}
export async function readDisposableManagedForeignActivity(ctx:Context,input:{historyUri:string;addId:string},baseUrl:unknown){
  try{
    if(typeof baseUrl!=='string'||Object.keys(input).sort().join(',')!=='addId,historyUri')return null;
    const birth=await readDisposableManagedBirthRootInvariant(ctx,input.historyUri,baseUrl);
    if(!birth)return null;
    const viewer=ctx.meta.webId===undefined?'anon':ctx.meta.webId;
    const viewerMeta={meta:{dataset:birth.ids.dataset,webId:viewer,$cache:false}};
    const canRead=async(uri:string)=>asRecord(await ctx.call('webacl.resource.hasRights',{resourceUri:uri,rights:{read:true},webId:viewer},viewerMeta))?.read===true;
    if(!await canRead(input.addId))return null;
    const stored=await loadStoredForeignAdmission(ctx,birth,input.addId,baseUrl);
    if(stored?.state!=='active'||!(await Promise.all([input.addId,birth.ids.root,birth.ids.managedHistory].map(canRead))).every(Boolean))return null;
    const current=await readRemoteAdmission(ctx,stored.candidate);
    return current&&isDeepStrictEqual(current,stored.receipt)?{raw:current.raw,sha:current.sha}:null;
  }catch{return null;}
}

// Inactive direct-owner scoped moderation. A Remove is a conversation-local
// membership mutation, NEVER Delete of the foreign author's Note. Historic
// original Add and proof stay immutable in owner outbox/receipt; current page
// no longer returns that membership. Wire/backfill semantics require peer proof.
export interface DisposableManagedRemoveInput extends Allocation {
  addId:string;expectedEpoch:string;explicitRemoveChoice:true;
}
interface ManagedRemovalCandidate {
  input:DisposableManagedRemoveInput;baseUrl:string;stored:NonNullable<Awaited<ReturnType<typeof loadStoredForeignAdmission>>>;
  removalId:string;removeId:string;
}
const preparedRemovals=new WeakSet<object>();
function removeMap(candidate:ManagedRemovalCandidate,published:string):Resource{
  const {ids,choice,proof}=candidate.stored.candidate;
  return {'@context':[AS_CONTEXT,'https://w3id.org/security/data-integrity/v2'],id:candidate.removeId,type:'Remove',actor:ids.owner,
    to:AS+'Public',context:ids.managedHistory,published,target:{id:ids.managedHistory,type:'OrderedCollection',attributedTo:ids.owner},
    object:proof.objectUri,...(choice.followers?{cc:choice.followers}:{})};
}
export function disposableManagedUnsignedScopedRemove(candidate:ManagedRemovalCandidate,published:string){
  if(!preparedRemovals.has(candidate)||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u.test(published))throw Error('Unqualified removal candidate');
  return removeMap(candidate,published);
}
function removalEdges(candidate:ManagedRemovalCandidate,receipt:RemoteAdmissionReceipt):Edge[]{
  const {ids,identity,proof}=candidate.stored.candidate;
  return [[term(RDF+'type'),property('ForeignMembershipRemoval')],[property('scope'),term(ids.scopeId)],
    [property('owner'),term(ids.owner)],[property('history'),term(ids.managedHistory)],[property('admission'),term(identity.receiptId)],
    [property('add'),term(identity.addId)],[property('object'),term(proof.objectUri)],[property('remove'),term(candidate.removeId)],
    [property('epoch'),lit(proof.epoch)],[property('rawRemove'),receipt.raw],[property('rawSha'),receipt.sha],[property('removeDigest'),receipt.outerDigest],
    [property('proofKey'),receipt.ownerProofKey],[property('published'),receipt.published],[property('attempt'),receipt.attempt]];
}
async function readRemoval(ctx:Context,candidate:ManagedRemovalCandidate):Promise<RemoteAdmissionReceipt|null>{
  const {ids}=candidate.stored.candidate;
  const rows=await ctx.call('triplestore.query',{query:`SELECT ?raw ?sha ?outer ?key ?published ?attempt WHERE {
    ${graph(exactResource(candidate.removalId,removalEdges(candidate,{raw:'?raw',sha:'?sha',outerDigest:'?outer',ownerProofKey:'?key',published:'?published',attempt:'?attempt'})))}
    ${publicationContainersGuard(ids)} ?outbox ${term(AS+'items')} ${term(candidate.removeId)} .
    ${term(ids.storageRoot+'/as/activity')} ${term(LDP+'contains')} ${term(candidate.removeId)} .
    ${term(candidate.removeId)} a ${term(AS+'Remove')} ; ${term(AS+'actor')} ${term(ids.owner)} ;
      ${term(AS+'object')} ${term(candidate.stored.candidate.proof.objectUri)} ; ${term(AS+'target')} ${term(ids.managedHistory)} .
    FILTER NOT EXISTS { ${term(ids.managedHistory)} ${term(AS+'items')} ${term(candidate.input.addId)} . }
    } LIMIT 2`,dataset:ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
  if(!Array.isArray(rows)||rows.length!==1)return null;
  const row=rows[0] as Record<string,Binding>,raw=stringBinding(row.raw),sha=stringBinding(row.sha),outerDigest=stringBinding(row.outer),
    ownerProofKey=iriBinding(row.key),published=stringBinding(row.published),attempt=stringBinding(row.attempt);
  if(!raw||!sha||!digestString(sha)||createHash('sha256').update(raw).digest('hex')!==sha||
    !digestString(outerDigest)||!ownerProofKey||!published||!attempt||!uuid.test(attempt))return null;
  const parsed=asRecord(JSON.parse(raw)),proof=asRecord(parsed?.proof);
  if(!parsed||!proof||JSON.stringify(parsed)!==raw||proof.verificationMethod!==ownerProofKey)return null;
  const {proof:_proof,...unsigned}=parsed;void _proof;
  if(!isDeepStrictEqual(unsigned,removeMap(candidate,published)))return null;
  const suite=require('@digitalbazaar/eddsa-jcs-2022-cryptosuite').createVerifyCryptosuite();
  if(createHash('sha256').update(await suite.canonize(unsigned)).digest('hex')!==outerDigest||
    !await readRemoteAdmission(ctx,candidate.stored.candidate,'removed',false))return null;
  return {raw,sha,outerDigest,ownerProofKey,published,attempt};
}
export async function prepareDisposableManagedRemove(ctx:Context,input:DisposableManagedRemoveInput,baseUrl:unknown){
  try{
    if(process.env.NODE_ENV!=='test'||process.env.APODS_MANAGED_BIRTH_DISPOSABLE!=='confirmed'||typeof baseUrl!=='string'||
      Object.keys(input).sort().join(',')!=='activityUri,addId,expectedEpoch,explicitRemoveChoice,rootUri'||input.explicitRemoveChoice!==true||
      !digestString(input.expectedEpoch))return null;
    const ids=await ownerIdentity(ctx,input,baseUrl);
    if(!ids||ids.dataset!=='managedallocator')return null;
    const current=await currentPublishedScope(ctx,ids);
    if(current?.state!=='active'||current.epoch!==input.expectedEpoch)return null;
    const birth=await readDisposableManagedBirthRootInvariant(ctx,ids.managedHistory,baseUrl);
    if(!birth||birth.rawSha!==current.rawSha||birth.epoch!==current.epoch)return null;
    const stored=await loadStoredForeignAdmission(ctx,birth,input.addId,baseUrl,false);
    if(!stored)return null;
    const identity=stored.candidate.identity,hash=createHash('sha256').update(JSON.stringify(['managed-scoped-remove-v2',ids.owner,ids.managedHistory,identity.addId,current.epoch])).digest('hex');
    const candidate=freezePrepared(structuredClone({input,baseUrl,stored,removalId:identity.receiptId+':removal:'+current.epoch,removeId:ids.storageRoot+'/managed-remove-'+hash}));
    const existing=await readRemoval(ctx,candidate);
    if(stored.state==='removed'&&!existing||stored.state==='active'&&existing)return null;
    preparedRemovals.add(candidate);
    return {candidate,existing};
  }catch{return null;}
}
export async function confirmDisposableManagedRemove(ctx:Context,candidate:ManagedRemovalCandidate){
  const {ids,proof}=candidate.stored.candidate;
  const owner=await ownerIdentity(ctx,candidate.input,candidate.baseUrl);
  const current=await currentPublishedScope(ctx,ids);
  return owner?.owner===ids.owner&&current?.state==='active'&&current.epoch===proof.epoch&&current.rawSha===proof.rootRawSha;
}
export async function commitDisposableManagedRemove(ctx:Context,candidate:ManagedRemovalCandidate,signed:{
  activity:Resource;witness:import('./activitypub-stored-create-proof.mts').StoredCreateProofWitness;
}){
  if(!candidate||!preparedRemovals.has(candidate))return null;
  preparedRemovals.delete(candidate);
  try{
    if(!await confirmDisposableManagedRemove(ctx,candidate))return null;
    const {ids,identity,proof,choice,rootProof,birth}=candidate.stored.candidate;
    if(ids.dataset!=='managedallocator')return null;
    const previous=await readRemoval(ctx,candidate);
    if(previous)return {status:'existing',removeId:candidate.removeId,raw:previous.raw,sha:previous.sha};
    const {proof:ownerProof,...unsigned}=signed.activity,published=unsigned.published;
    if(typeof published!=='string'||!isDeepStrictEqual(unsigned,removeMap(candidate,published))||
      asRecord(ownerProof)?.verificationMethod!==signed.witness.publicKeyId)return null;
    const {verifyDisposableCurrentOwnerRemove}=await import('./activitypub-stored-create-proof.mts');
    const verified=await verifyDisposableCurrentOwnerRemove(ctx,{actorUri:ids.owner,account:{webId:ids.owner,username:ids.dataset,group:false},baseUrl:candidate.baseUrl,storedRemove:signed.activity});
    if(!verified||verified.proofKey!==signed.witness.publicKeyId||verified.addDigest!==signed.witness.createDigest||
      verified.publicFingerprint!==createHash('sha256').update(signed.witness.publicMaterial).digest('hex'))return null;
    const raw=JSON.stringify(signed.activity),receipt={raw,sha:createHash('sha256').update(raw).digest('hex'),outerDigest:signed.witness.createDigest,
      ownerProofKey:signed.witness.publicKeyId,published,attempt:randomUUID()};
    const sources=[managedSourceSeed(candidate.removalId,candidate.removeId,'scoped-remove',raw,published)];
    const removeEdges:Edge[]=[[term(RDF+'type'),term(AS+'Remove')],[term(AS+'actor'),term(ids.owner)],[term(AS+'to'),term(AS+'Public')],
      [term(AS+'object'),term(proof.objectUri)],[term(AS+'target'),term(ids.managedHistory)],[term(AS+'context'),term(ids.managedHistory)],
      [term(AS+'published'),dateLiteral(published)],[term(DC+'created'),dateLiteral(published)],[term(DC+'modified'),dateLiteral(published)],
      [term(DC+'creator'),term(ids.owner)],...(choice.followers?[[term(AS+'cc'),term(choice.followers)] as Edge]:[])];
    const member=`${term(ids.managedHistory)} ${term(AS+'items')} ${term(identity.addId)} .`;
    const state=(v:string)=>graph(`${term(identity.receiptId)} ${property('state')} ${lit(v)} .`);
    await update(ctx,ids,`DELETE { ${member} ${state('active')} }
      INSERT { ${state('removed')} ${graph(triplesFor(candidate.removalId,removalEdges(candidate,{raw:lit(receipt.raw),sha:lit(receipt.sha),
        outerDigest:lit(receipt.outerDigest),ownerProofKey:term(receipt.ownerProofKey),published:lit(receipt.published),attempt:lit(receipt.attempt)})))}
        ${pendingSourceInsert(ids,proof.epoch,sources)}
        ${triplesFor(candidate.removeId,removeEdges)}
        ${term(ids.storageRoot+'/as/activity')} ${term(LDP+'contains')} ${term(candidate.removeId)} .
        ?outbox ${term(AS+'items')} ${term(candidate.removeId)} .
        GRAPH ${ACL_GRAPH} { ${publicAclTriples(ids,candidate.baseUrl,[candidate.removeId])} }
      } WHERE {
        ${publishedInboundWhere(ids,ids.owner+'/inbox',proof.rootRawSha,choice,false)}
        FILTER(sameTerm(?epoch,${lit(proof.epoch)}))
        ${exact(ids,lit('materialized'),lit(proof.epoch),lit(birth.attempt))}
        ${graph(`${term(materializationId(ids))} ${property('rawAdd')} ${lit(rootProof.rawAdd)} .
          FILTER NOT EXISTS { ${term(publishedWithdrawalId(ids,proof.epoch))} ?p ?o . }`)}
        ${publicationContainersGuard(ids)} ${member}
        ${graph(exactResource(identity.receiptId,storedRemoteReceiptEdges(candidate.stored.candidate,candidate.stored.receipt)))}
        ${rootCollectionWhere(ids)}
        ${storedOwnerAssertionKeyWhere(ids,signed.witness)} ${finalResourceAbsent(ids,candidate.removeId)}
        ${pendingSourceAbsent(sources)}
        FILTER NOT EXISTS { ${graph(`${term(candidate.removalId)} ?p ?o .`)} }
      }`);
    const winner=await readRemoval(ctx,candidate);
    if(!winner||!await confirmDisposableManagedRemove(ctx,candidate))return null;
    return {status:winner.attempt===receipt.attempt?'recorded':'existing',removeId:candidate.removeId,raw:winner.raw,sha:winner.sha};
  }catch{return null;}
}


// Inactive source observation, not the actual delivery handoff. Only exact
// same-store markers from new committed sources, not inferred from generic RDF,
// and no automatic pending dispatch after current scope/ownership withdrawal.
export async function readDisposableManagedPendingSources(ctx:Context,input:Allocation&{expectedEpoch:string;limit:number},baseUrl:unknown){
  try{
    if(process.env.NODE_ENV!=='test'||process.env.APODS_MANAGED_BIRTH_DISPOSABLE!=='confirmed'||typeof baseUrl!=='string'||
      Object.keys(input).sort().join(',')!=='activityUri,expectedEpoch,limit,rootUri'||!digestString(input.expectedEpoch)||
      !Number.isInteger(input.limit)||input.limit<1||input.limit>50)return null;
    const ids=await ownerIdentity(ctx,input,baseUrl);if(!ids||ids.dataset!=='managedallocator')return null;
    const current=await currentPublishedScope(ctx,ids);if(current?.state!=='active'||current.epoch!==input.expectedEpoch)return null;
    const birth=await readDisposableManagedBirthRootInvariant(ctx,ids.managedHistory,baseUrl);
    if(!birth||birth.rawSha!==current.rawSha)return null;
    const sourceNow=Date.now(),sourceCutoff=new Date(sourceNow-48*60*60*1000).toISOString(),sourceLatest=new Date(sourceNow+1000).toISOString();
    const rows=await ctx.call('triplestore.query',{query:`SELECT ?source ?receipt ?activity ?kind ?published ?sha WHERE {
      ${graph(`?source a ${property('ManagedEventSource')} ; ${property('scope')} ${term(ids.scopeId)} ;
        ${property('owner')} ${term(ids.owner)} ; ${property('root')} ${term(ids.root)} ; ${property('history')} ${term(ids.managedHistory)} ;
        ${property('epoch')} ${lit(current.epoch)} ; ${property('state')} "pending" ; ${property('sourceReceipt')} ?receipt ;
        ${property('activity')} ?activity ; ${property('kind')} ?kind ; ${property('published')} ?published ; ${property('rawSha')} ?sha .
        FILTER NOT EXISTS { ?source ${property('state')} ?other . FILTER(!sameTerm(?other,"pending")) }
        FILTER(?kind!="foreign-add" || EXISTS { ?receipt a ${property('ForeignCreateAdmission')} ; ${property('state')} "active" . })`)}
      FILTER(DATATYPE(?published)=${term(XSD+'string')})
      BIND(${term(XSD+'dateTime')}(?published) AS ?sourceDate)
      FILTER(?sourceDate >= ${dateLiteral(sourceCutoff)} && ?sourceDate <= ${dateLiteral(sourceLatest)})
      ${publicationContainersGuard(ids)} ?outbox ${term(AS+'items')} ?activity .
    } ORDER BY ?sourceDate STR(?source) LIMIT ${input.limit}`,dataset:ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
    if(!Array.isArray(rows)||rows.length>input.limit)return null;
    const result:ManagedSourceSeed[]=[],seen=new Set<string>();
    for(const row of rows as Record<string,Binding>[]){
      const named=(v:Binding|undefined,re:RegExp)=>v&&(v.type!==undefined||v.termType!==undefined)&&(v.type===undefined||v.type==='uri')&&
        (v.termType===undefined||v.termType==='NamedNode')&&typeof v.value==='string'&&re.test(v.value)?v.value:null;
      const id=named(row.source,/^urn:apods:managed-conversation:v2:event-source:[a-f0-9]{64}$/u);
      const receiptId=named(row.receipt,/^urn:apods:managed-conversation:v2:(?:birth:[a-f0-9]{64}:materialization|admission:[a-f0-9]{64}(?::removal:[a-f0-9]{64})?)$/u);
      const activityId=iriBinding(row.activity),kind=stringBinding(row.kind),published=stringBinding(row.published),sha=stringBinding(row.sha);
      if(!id||seen.has(id)||!receiptId||!activityId||!published||!digestString(sha)||!['root-create','root-add','foreign-add','scoped-remove'].includes(String(kind)))return null;
      const age=Date.now()-Date.parse(published);
      if(!Number.isFinite(age)||age< -1000||age>48*60*60*1000)return null;
      let raw:string|null=null;
      if(kind==='root-create'||kind==='root-add'){
        if(receiptId!==materializationId(ids)||activityId!==(kind==='root-create'?ids.create:ids.rootAddId))return null;
        raw=kind==='root-create'?JSON.stringify(JSON.parse(birth.rawAdd).object):birth.rawAdd;
      }else if(kind==='foreign-add'){
        const stored=await loadStoredForeignAdmission(ctx,birth,activityId,baseUrl);
        if(stored?.state!=='active'||stored.candidate.identity.receiptId!==receiptId)return null;
        raw=stored.receipt.raw;
      }else{
        // Remove source must resolve actual exact historic membership and
        // current direct owner removal, no generic RDF Remove fallback.
        const records=await ctx.call('triplestore.query',{query:`SELECT ?add WHERE {
          ${graph(`${term(receiptId)} a ${property('ForeignMembershipRemoval')} ; ${property('scope')} ${term(ids.scopeId)} ;
            ${property('remove')} ${term(activityId)} ; ${property('add')} ?add .`)} } LIMIT 2`,
          dataset:ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
        if(!Array.isArray(records)||records.length!==1)return null;
        const addId=iriBinding((records[0] as {add?:Binding}).add);if(!addId)return null;
        const removed=await prepareDisposableManagedRemove(ctx,{rootUri:ids.root,activityUri:ids.create,expectedEpoch:current.epoch,addId,explicitRemoveChoice:true},baseUrl);
        if(!removed?.existing||removed.candidate.removalId!==receiptId||removed.candidate.removeId!==activityId)return null;
        raw=removed.existing.raw;
      }
      const seed=managedSourceSeed(receiptId,activityId,kind as ManagedSourceKind,raw,published);
      if(seed.id!==id||seed.rawSha!==sha)return null;
      const exactRows=await ctx.call('triplestore.query',{query:`SELECT ?id WHERE { ${graph(exactResource(id,pendingSourceEdges(ids,current.epoch,seed)))}
        BIND(${term(id)} AS ?id) } LIMIT 2`,dataset:ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
      if(!Array.isArray(exactRows)||exactRows.length!==1)return null;
      seen.add(id);result.push(seed);
    }
    return isDeepStrictEqual(await currentPublishedScope(ctx,ids),current)?result:null;
  }catch{return null;}
}

// Inactive first source handoff proof for a public-only authored root Create,
// with genuinely zero recipients. It reuses existing Bull and exact APDM plan,
// and never claims remote acceptance, Stream1 publication or a second queue.
type ManagedSourceBullService=import('./activitypub-phase5-observation-handoff.mts').ObservationHandoffService & {
  getQueue:(name:string)=>{getJob:(id:string)=>Promise<{data?:{deliveryPlan?:unknown}}|null>};
};
export async function qualifyDisposableManagedRootCreateSourceHandoff(ctx:Context,input:Allocation&{expectedEpoch:string},baseUrl:unknown,
  service:ManagedSourceBullService){
  try{
    if(process.env.NODE_ENV!=='test'||process.env.APODS_MANAGED_BIRTH_DISPOSABLE!=='confirmed'||process.env.APODS_MANAGED_SOURCE_HANDOFF_DISPOSABLE!=='confirmed'||
      typeof baseUrl!=='string'||Object.keys(input).sort().join(',')!=='activityUri,expectedEpoch,rootUri'||!digestString(input.expectedEpoch)||
      typeof service.settings?.queueServiceUrl!=='string'||new URL(service.settings.queueServiceUrl).hostname!=='127.0.0.1')return null;
    const ids=await ownerIdentity(ctx,input,baseUrl);
    if(!ids||ids.dataset!=='managedallocator')return null;
    const current=await currentPublishedScope(ctx,ids);
    if(current?.state!=='active'||current.epoch!==input.expectedEpoch)return null;
    const rootProof=await readDisposableManagedBirthRootInvariant(ctx,ids.managedHistory,baseUrl);
    if(!rootProof||rootProof.choice.mode!=='public-only'||rootProof.rawSha!==current.rawSha)return null;
    const rootAdd=asRecord(JSON.parse(rootProof.rawAdd)),activity=asRecord(rootAdd?.object);
    if(!activity||typeof activity.published!=='string'||activity.id!==ids.create)return null;
    const raw=JSON.stringify(activity),seed=managedSourceSeed(materializationId(ids),ids.create,'root-create',raw,activity.published);
    const age=Date.now()-Date.parse(seed.published);
    if(!Number.isFinite(age)||age< -1000||age>48*60*60*1000)return null;
    const {buildDeliveryPlanV1}=await import('../utils/activitypub-delivery-planner.mts');
    const {sanitizeDeliveryActivity,validateDeliveryPlanV1}=await import('../utils/activitypub-delivery-plan.mts');
    const {enrichDeliveryPlanObservation}=await import('./activitypub-phase5-observation-handoff.mts');
    const {enqueueDeliveryHandoff,DELIVERY_HANDOFF_QUEUE}=await import('../utils/activitypub-delivery-handoff.mts');
    if(JSON.stringify(sanitizeDeliveryActivity(activity))!==raw)return null;
    // This is a proven local owner in the exact dataset. The pinned actor.get
    // service treats a missing dataset as remote; keep the existing real
    // consent lookup local instead of retrying public HTTPS for our own Pod.
    const scopedCall=(name:string,params:Resource,options?:{meta?:Resource;timeout?:number;retries?:number})=>
      ctx.call(name,params,{...options,meta:{...options?.meta,dataset:ids.dataset,webId:ids.owner,$cache:false}});
    const built=await buildDeliveryPlanV1({call:scopedCall},{activity,localRecipientUris:[],remoteRecipientUris:[],captureSearchConsent:true,podProvider:true});
    if(!built||built.localRecipients.length!==0||built.remoteRecipients.length!==0)return null;
    const candidatePlan={...built,activity,meta:{...built.meta} as Record<string,unknown>};
    if(!validateDeliveryPlanV1(candidatePlan))return null;
    await enrichDeliveryPlanObservation({settings:service.settings,createJob:service.createJob.bind(service),logger:service.logger,
      broker:{call:(action,params,options)=>{if(action!=='activitypub.actor.get')throw Error('Unexpected consent lookup');
        return scopedCall(action,params as Resource,options as {meta?:Resource;timeout?:number;retries?:number});}}},candidatePlan);
    const plan=JSON.parse(JSON.stringify(candidatePlan)) as typeof candidatePlan;
    if(!validateDeliveryPlanV1(plan)||JSON.stringify(plan.activity)!==raw)return null;
    const suite=require('@digitalbazaar/eddsa-jcs-2022-cryptosuite').createVerifyCryptosuite();
    const {activity:_body,...withoutBody}=plan;void _body;
    const planDigest=createHash('sha256').update(await suite.canonize(withoutBody)).digest('hex');
    const edges=(state:'pending'|'planned'|'bull-queued')=>{
      const base=pendingSourceEdges(ids,current.epoch,seed).filter(([p])=>p!==property('state'));
      return [...base,[property('state'),lit(state)] as Edge,...(state==='pending'?[]:[[property('intentId'),lit(plan.intentId)] as Edge,[property('planDigest'),lit(planDigest)] as Edge])];
    };
    const present=async(state:'pending'|'planned'|'bull-queued')=>{
      const rows=await ctx.call('triplestore.query',{query:`SELECT ?source WHERE { ${graph(exactResource(seed.id,edges(state)))} BIND(${term(seed.id)} AS ?source) } LIMIT 2`,
        dataset:ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
      return Array.isArray(rows)&&rows.length===1;
    };
    const currentGuard=`${publishedInboundWhere(ids,ids.owner+'/inbox',current.rawSha,rootProof.choice,false)}
      FILTER(sameTerm(?epoch,${lit(current.epoch)}))
      ${graph(`${term(materializationId(ids))} ${property('rawAdd')} ${lit(rootProof.rawAdd)} .
        FILTER NOT EXISTS { ${term(publishedWithdrawalId(ids,current.epoch))} ?p ?o . }`)}
      ${rootCollectionWhere(ids)} ${publicationContainersGuard(ids)}
      ?outbox ${term(AS+'items')} ${term(seed.activityId)} .`;
    const eligible=async()=>{const rows=await ctx.call('triplestore.query',{query:`SELECT ?epoch WHERE { ${currentGuard} } LIMIT 2`,
      dataset:ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
      return Array.isArray(rows)&&rows.length===1&&stringBinding((rows[0] as {epoch?:Binding}).epoch)===current.epoch;};
    if(!await eligible())return null;
    const queuedAlready=await present('bull-queued');
    if(!queuedAlready){
      if(await present('pending')){
        await update(ctx,ids,`DELETE { ${graph(triplesFor(seed.id,[[property('state'),lit('pending')]]))} }
          INSERT { ${graph(triplesFor(seed.id,edges('planned').filter(([p])=>[property('state'),property('intentId'),property('planDigest')].includes(p))))} }
          WHERE { ${graph(exactResource(seed.id,edges('pending')))} ${currentGuard} }`);
      }
      if(!await present('planned')&&!await present('bull-queued'))return null;
    }
    const getExact=async()=>{
      const job=await service.getQueue(DELIVERY_HANDOFF_QUEUE).getJob(plan.intentId);
      return !!job&&isDeepStrictEqual(job.data?.deliveryPlan,plan);
    };
    if(!await getExact()){
      // A previously verified durable job disappearing is not permission to
      // blind requeue. Only an exact still-planned source may retry its ID.
      if(queuedAlready||!await present('planned'))return null;
      if(!await eligible()||!isDeepStrictEqual(await currentPublishedScope(ctx,ids),current))return null;
      try{await enqueueDeliveryHandoff(service,plan);}catch{/* lost ACK: verify actual queue readback */}
      if(!await getExact())return null;
    }
    if(!await present('bull-queued')){
      await update(ctx,ids,`DELETE { ${graph(triplesFor(seed.id,[[property('state'),lit('planned')]]))} }
        INSERT { ${graph(triplesFor(seed.id,[[property('state'),lit('bull-queued')]]))} }
        WHERE { ${graph(exactResource(seed.id,edges('planned')))} ${currentGuard} }`);
    }
    return await present('bull-queued')&&await getExact()&&await eligible()&&isDeepStrictEqual(await currentPublishedScope(ctx,ids),current)?
      {sourceId:seed.id,intentId:plan.intentId,rawSha:seed.rawSha,planDigest,status:'bull-queued' as const}:null;
  }catch{return null;}
}

// Inactive fixture-only source receipt fence, exercised by the actual incumbent
// Bull processor. The frozen plan is the existing durable Bull job, not a new
// plan store; the same-Pod source marker binds only its digest and sidecar receipt.
interface ManagedRootSidecarReceipt {
  intentId:string; bindingDigest:string; rawSha:string; messageId:string; sourcePublished:string;
}
export async function qualifyDisposableManagedRootCreateReceipt(
  ctx:Context,input:Allocation&{expectedEpoch:string},baseUrl:unknown,service:ManagedSourceBullService,
  job:import('../utils/activitypub-delivery-handoff.mts').HandoffJob,loseAfterCommitForProof=false
){
  const refuse=()=>{throw Error('Unqualified disposable managed source receipt');};
  if(process.env.NODE_ENV!=='test'||process.env.APODS_MANAGED_BIRTH_DISPOSABLE!=='confirmed'||
    process.env.APODS_MANAGED_SOURCE_RECEIPT_DISPOSABLE!=='confirmed'||typeof baseUrl!=='string'||
    Object.keys(input).sort().join(',')!=='activityUri,expectedEpoch,rootUri'||!digestString(input.expectedEpoch)||
    typeof service.settings?.queueServiceUrl!=='string'||new URL(service.settings.queueServiceUrl).hostname!=='127.0.0.1'||
    typeof service.settings?.deliveryHandoffUrl!=='string')return refuse();
  const target=new URL(service.settings.deliveryHandoffUrl);
  if(target.protocol!=='http:'||target.hostname!=='127.0.0.1'||target.pathname!=='/disposable/outbox'||target.search||target.hash||target.username||target.password)return refuse();
  const ids=await ownerIdentity(ctx,input,baseUrl);
  if(!ids||ids.dataset!=='managedallocator')return refuse();
  const current=await currentPublishedScope(ctx,ids);
  if(current?.state!=='active'||current.epoch!==input.expectedEpoch)return refuse();
  const rootProof=await readDisposableManagedBirthRootInvariant(ctx,ids.managedHistory,baseUrl);
  if(!rootProof||rootProof.choice.mode!=='public-only'||rootProof.rawSha!==current.rawSha)return refuse();
  const activity=asRecord(asRecord(JSON.parse(rootProof.rawAdd))?.object);
  if(!activity||typeof activity.published!=='string'||activity.id!==ids.create)return refuse();
  const raw=JSON.stringify(activity),seed=managedSourceSeed(materializationId(ids),ids.create,'root-create',raw,activity.published);
  const freshAge=()=>{const age=Date.now()-Date.parse(seed.published);return Number.isFinite(age)&&age>=-1000&&age<=48*60*60*1000;};
  if(!freshAge())return refuse();
  const {validateDeliveryPlanV1,deliveryPlanFingerprint}=await import('../utils/activitypub-delivery-plan.mts');
  const {processDeliveryHandoffJob,toSidecarOutboxPayload,DELIVERY_HANDOFF_QUEUE}=await import('../utils/activitypub-delivery-handoff.mts');
  const given=job?.data?.deliveryPlan;
  if(!given||!validateDeliveryPlanV1(given))return refuse();
  const plan=JSON.parse(JSON.stringify(given)) as import('../utils/activitypub-delivery-plan.mts').DeliveryPlanV1;
  if(!isDeepStrictEqual(plan,given)||plan.actorUri!==ids.owner||plan.activityId!==ids.create||plan.localRecipients.length!==0||
    plan.remoteRecipients.length!==0||JSON.stringify(plan.activity)!==raw||Object.hasOwn(plan.meta,'managedSourceBinding'))return refuse();
  const {activity:_body,...withoutBody}=plan;void _body;
  const planDigest=deliveryPlanFingerprint(withoutBody);
  const source={sourceId:seed.id,epoch:current.epoch,rootRawSha:current.rawSha,rawSha:seed.rawSha,providerPlanDigest:planDigest,sourcePublished:seed.published};
  const payload=toSidecarOutboxPayload({...plan,meta:{...plan.meta}}),meta={...payload.meta,managedSourceBinding:source};
  const bindingDigest=deliveryPlanFingerprint({version:'managed-source-admission-v1',source,intentId:plan.intentId,activityId:plan.activityId,
    actorUri:plan.actorUri,targets:[],meta,bridgeHints:null});
  const currentGuard=`${publishedInboundWhere(ids,ids.owner+'/inbox',current.rawSha,rootProof.choice,false)}
      FILTER(sameTerm(?epoch,${lit(current.epoch)}))
      ${graph(`${term(materializationId(ids))} ${property('rawAdd')} ${lit(rootProof.rawAdd)} .
        FILTER NOT EXISTS { ${term(publishedWithdrawalId(ids,current.epoch))} ?p ?o . }`)}
      ${rootCollectionWhere(ids)} ${publicationContainersGuard(ids)} ?outbox ${term(AS+'items')} ${term(seed.activityId)} .`;
  const stableEdges:Edge[]=[...pendingSourceEdges(ids,current.epoch,seed).filter(([p])=>p!==property('state')),
    [property('intentId'),lit(plan.intentId)],[property('planDigest'),lit(planDigest)]];
  const queuedEdges:Edge[]=[...stableEdges,[property('state'),lit('bull-queued')]];
  const acceptedEdges=(receipt:ManagedRootSidecarReceipt):Edge[]=>[...stableEdges,[property('state'),lit('sidecar-accepted')],
    [property('sidecarBindingDigest'),lit(receipt.bindingDigest)],[property('sidecarAdmissionId'),lit(receipt.messageId)],
    [property('sidecarRawSha'),lit(receipt.rawSha)],[property('sidecarSourcePublished'),lit(receipt.sourcePublished)]];
  const query=(s:string)=>ctx.call('triplestore.query',{query:s,dataset:ids.dataset,webId:'system',accept:'application/sparql-results+json'},opts(ids));
  const present=async(edges:Edge[])=>{
    const rows=await query(`SELECT ?source WHERE { ${graph(exactResource(seed.id,edges))} BIND(${term(seed.id)} AS ?source) } LIMIT 2`);
    return Array.isArray(rows)&&rows.length===1;
  };
  const eligible=async()=>{
    if(!freshAge()||!isDeepStrictEqual(await currentPublishedScope(ctx,ids),current))return false;
    const rows=await query(`SELECT ?epoch WHERE { ${currentGuard} } LIMIT 2`);
    return Array.isArray(rows)&&rows.length===1&&stringBinding((rows[0] as {epoch?:Binding}).epoch)===current.epoch;
  };
  const exactJob=async()=>isDeepStrictEqual((await service.getQueue(DELIVERY_HANDOFF_QUEUE).getJob(plan.intentId))?.data?.deliveryPlan,plan);
  const prior=async():Promise<ManagedRootSidecarReceipt|null>=>{
    const rows=await query(`SELECT ?admission WHERE { ${graph(`${term(seed.id)} ${property('state')} "sidecar-accepted" ; ${property('sidecarAdmissionId')} ?admission .`)} } LIMIT 2`);
    if(!Array.isArray(rows)||rows.length!==1)return null;
    const admission=stringBinding((rows[0] as {admission?:Binding}).admission);
    if(!admission||!/^[0-9]{1,20}-[0-9]{1,20}$/u.test(admission))return null;
    const receipt={intentId:plan.intentId,bindingDigest,rawSha:seed.rawSha,messageId:admission,sourcePublished:seed.published};
    return await present(acceptedEdges(receipt))?receipt:null;
  };
  if(!await exactJob()||!await eligible()||(!await present(queuedEdges)&&!await prior()))return refuse();
  let committed:ManagedRootSidecarReceipt|null=null;
  const result=await processDeliveryHandoffJob(service,job,async(url,init)=>{
    if(url!==target.href||init.body!==JSON.stringify(payload)||!await exactJob()||!await eligible())return refuse();
    const response=await fetch(url,{...init,redirect:'error',body:JSON.stringify({...payload,meta}),
      headers:{...init.headers,'X-Managed-Binding-Digest':bindingDigest}});
    if(response.status!==202){await response.body?.cancel();return refuse();}
    if(response.url!==target.href||!/^application\/json(?:\s*;|$)/iu.test(response.headers.get('content-type')??'')||!response.body)return refuse();
    const reader=response.body.getReader(),chunks:Uint8Array[]=[];let length=0;
    try{while(true){const {done,value}=await reader.read();if(done)break;length+=value.length;if(length>4096)return refuse();chunks.push(value);}}
    finally{await reader.cancel().catch(()=>undefined);}
    const body=new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks));
    const ack=asRecord(JSON.parse(body));
    // Explicit compact JSON contract for this initial fixture: equality rejects
    // duplicated JSON keys and ambiguous/rewritten receipt encoding.
    if(!ack||JSON.stringify(ack)!==body||Object.keys(ack).sort().join(',')!==
      'accepted,intentId,jobCount,managedAdmissionId,managedBindingDigest,managedRawSha,sourcePublished'||ack.accepted!==true||
      ack.intentId!==plan.intentId||ack.jobCount!==0||ack.managedBindingDigest!==bindingDigest||ack.managedRawSha!==seed.rawSha||
      ack.sourcePublished!==seed.published||typeof ack.managedAdmissionId!=='string'||!/^[0-9]{1,20}-[0-9]{1,20}$/u.test(ack.managedAdmissionId))return refuse();
    const receipt:ManagedRootSidecarReceipt={intentId:plan.intentId,bindingDigest,rawSha:seed.rawSha,messageId:ack.managedAdmissionId,sourcePublished:seed.published};
    if(!await exactJob()||!await eligible())return refuse();
    const existing=await prior();
    if(existing&&!isDeepStrictEqual(existing,receipt))return refuse();
    if(!existing){
      // Conditional current owner scope and exact queued source in the same
      // store commit. A malformed or absent readback is never an ACK.
      await update(ctx,ids,`DELETE { ${graph(triplesFor(seed.id,[[property('state'),lit('bull-queued')]]))} }
        INSERT { ${graph(triplesFor(seed.id,acceptedEdges(receipt).filter(([p])=>p===property('state')||p===property('sidecarBindingDigest')||
          p===property('sidecarAdmissionId')||p===property('sidecarRawSha')||p===property('sidecarSourcePublished'))))} }
        WHERE { ${graph(exactResource(seed.id,queuedEdges))} ${currentGuard} }`);
    }
    if(!await present(acceptedEdges(receipt))||!await exactJob()||!await eligible())return refuse();
    // Fault injection is fixture-only and deliberately occurs AFTER actual
    // owner-store readback, before generic existing processor sees the ACK.
    if(loseAfterCommitForProof&&!existing)throw Error('Disposable loss after actual source receipt CAS');
    committed=receipt;
    return {status:202,json:async()=>ack};
  });
  if(!committed||result.jobCount!==0)return refuse();
  return {result,receipt:committed,sourceId:seed.id,planDigest};
}
