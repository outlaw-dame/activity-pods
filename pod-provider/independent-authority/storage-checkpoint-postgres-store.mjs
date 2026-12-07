/** NONACTIVATED independent database store candidate.
 * Separate database and restricted roles, never the account reservation DB.
 * PostgreSQL crash durability is not protection against administrator PITR.
 */
import {Buffer} from 'node:buffer';
const UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/u;
const HEX=/^[a-f0-9]{64}$/u;
const PINS='providerOrigin,storageServiceId,previousGenerationId,previousCheckpointSha256,candidateGenerationId,operationId,proposalSha256,operatorKeySha256,witnessKeySha256,receiptSha256';
const DB='paper_independent_checkpoint_test';
const READER='paper_checkpoint_reader';
const WRITER='paper_checkpoint_writer';
const fail=()=>{throw Object.assign(Error('Independent checkpoint store refused'),{code:'STORAGE_CHECKPOINT_STORE_REFUSED'});};
function gate(fixtureOnly){
  if(fixtureOnly!==true||process.env.NODE_ENV!=='test'||process.env.PAPER_INDEPENDENT_STORAGE_CHECKPOINT_FIXTURE!=='confirmed')fail();
}
function scope(value){
  if(!value||typeof value.providerOrigin!=='string'||value.providerOrigin.length>256||
     !/^https:\/\/[a-z0-9.-]+\/provider$/u.test(value.providerOrigin)||
     typeof value.storageServiceId!=='string'||!UUID.test(value.storageServiceId))fail();
  return Object.freeze({providerOrigin:value.providerOrigin,storageServiceId:value.storageServiceId});
}
function bytesFor(value,subject){
  if(!Buffer.isBuffer(value)||value.length<32||value.length>4096)fail();
  const bytes=Buffer.from(value),r=JSON.parse(bytes.toString('utf8'));
  if(!r||Object.keys(r).join(',')!=='expected,versionId,provider,endpoint,bucket,authorityKeySha256'||
     !Buffer.from(JSON.stringify(r)).equals(bytes)||r.expected?.providerOrigin!==subject.providerOrigin||
     r.expected?.storageServiceId!==subject.storageServiceId||
     Object.keys(r.expected).join(',')!==PINS||
     !['previousGenerationId','candidateGenerationId','operationId'].every(k=>typeof r.expected[k]==='string'&&UUID.test(r.expected[k]))||
     new Set([subject.storageServiceId,r.expected.previousGenerationId,r.expected.candidateGenerationId,r.expected.operationId]).size!==4||
     !['previousCheckpointSha256','proposalSha256','operatorKeySha256','witnessKeySha256','receiptSha256'].every(k=>typeof r.expected[k]==='string'&&HEX.test(r.expected[k])&&r.expected[k]!=='0'.repeat(64))||
     ![r.versionId,r.provider,r.endpoint,r.bucket].every(v=>typeof v==='string'&&v.length>0&&Buffer.byteLength(v)<=512)||r.versionId==='null'||
     typeof r.authorityKeySha256!=='string'||!HEX.test(r.authorityKeySha256)||r.authorityKeySha256==='0'.repeat(64)||
     new Set([r.expected.operatorKeySha256,r.expected.witnessKeySha256,r.authorityKeySha256]).size!==3)fail();
  return bytes;
}
export function createDisposablePostgresCheckpointStore({subject,readClient,writeClient=null,fixtureOnly=false}={}){
  gate(fixtureOnly);
  const fixed=scope(subject);
  if(typeof readClient?.query!=='function'||(writeClient!==null&&
     (writeClient===readClient||typeof writeClient.query!=='function')))fail();
  function admit(request,signal){
    gate(fixtureOnly);
    const s=scope(request);
    if(s.providerOrigin!==fixed.providerOrigin||s.storageServiceId!==fixed.storageServiceId||signal?.aborted)fail();
  }
  async function query(client,role,text,values,signal){
    admit(fixed,signal);
    // Identity and durability settings are checked on the same physical
    // statement as the read/write, not by a cached connection preflight.
    const result=await client.query({text,values:[...values,DB,role],query_timeout:1200});
    admit(fixed,signal);
    if(result?.rows?.length!==1||result.rows[0].admitted!==true)fail();
    return result.rows[0];
  }
  const identity="current_database()=$3 AND current_user=$4 AND session_user=$4 AND current_setting('synchronous_commit')='on' AND current_setting('fsync')='on' AND current_setting('full_page_writes')='on' AND NOT pg_is_in_recovery()";
  async function read(request,signal){
    try{
      admit(request,signal);
      const result=await query(readClient,READER,`SELECT (${identity}) AS admitted,
        (SELECT checkpoint FROM paper_checkpoint.first_transition WHERE provider_origin=$1 AND storage_service_id=$2) AS checkpoint`,
        [fixed.providerOrigin,fixed.storageServiceId],signal);
      return result.checkpoint===null?null:bytesFor(result.checkpoint,fixed);
    }catch{fail();}
  }
  async function createIfAbsent(request,value,signal){
    try{
      admit(request,signal);
      if(writeClient===null)fail();
      const bytes=bytesFor(value,fixed);
      // Write only when the live identity and durability settings match.
      // No UPDATE/DELETE, no upsert replacement, and no retry here.
      const result=await query(writeClient,WRITER,`WITH admission AS (
        SELECT (current_database()=$4 AND current_user=$5 AND session_user=$5
        AND current_setting('synchronous_commit')='on' AND current_setting('fsync')='on'
        AND current_setting('full_page_writes')='on' AND NOT pg_is_in_recovery()) AS admitted
      ), inserted AS (
        INSERT INTO paper_checkpoint.first_transition(provider_origin,storage_service_id,checkpoint)
        SELECT $1,$2,$3 FROM admission WHERE admitted
        ON CONFLICT (provider_origin,storage_service_id) DO NOTHING RETURNING 1
      ) SELECT admitted,EXISTS(SELECT 1 FROM inserted) AS created FROM admission`,
        [fixed.providerOrigin,fixed.storageServiceId,bytes],signal);
      return Object.freeze({created:result.created===true});
    }catch{fail();}
  }
  return Object.freeze(writeClient===null?{read}:{read,createIfAbsent});
}
