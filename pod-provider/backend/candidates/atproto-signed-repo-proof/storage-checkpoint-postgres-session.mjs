/** NONACTIVATED fixture-owned TLS sessions. No caller SQL or transaction API.
 * Uses the existing pinned CA verifier and locked pg dependency. Only the
 * disposable loopback test hostname/database/roles are admitted.
 */
import dns from 'node:dns/promises';
import pg from 'pg';
import tls from '../../utils/paper-postgres-tls.mts';
import {createDisposablePostgresCheckpointStore} from '../../../independent-authority/storage-checkpoint-postgres-store.mjs';
const HOST='checkpoint.railway.internal',DB='paper_independent_checkpoint_test';
const fail=()=>{throw Object.assign(Error('Checkpoint TLS session refused'),{code:'STORAGE_CHECKPOINT_SESSION_REFUSED'});};
function gate(fixtureOnly){
  if(fixtureOnly!==true||process.env.NODE_ENV!=='test'||process.env.PAPER_INDEPENDENT_STORAGE_CHECKPOINT_FIXTURE!=='confirmed'||
     process.env.NODE_TLS_REJECT_UNAUTHORIZED==='0'||process.env.PGSSLMODE||process.env.PGSSLROOTCERT||
     process.env.PGSSLCERT||process.env.PGSSLKEY||process.env.PGOPTIONS||process.env.PGSERVICE)fail();
}
const validPassword=p=>typeof p==='string'&&/^[a-f0-9]{64}$/u.test(p);
export async function openDisposableVerifiedCheckpointStore({subject,caPem,caSha256,readerPassword,
  writerPassword=null,fixtureOnly=false}={}){
  const sessions=[];let closed=false,closing;
  const close=()=>{
    if(closing)return closing;
    closed=true;
    closing=Promise.allSettled(sessions.map(client=>client.end())).then(()=>undefined);
    return closing;
  };
  try{
    gate(fixtureOnly);
    if(!validPassword(readerPassword)||(writerPassword!==null&&
       (!validPassword(writerPassword)||readerPassword===writerPassword)))fail();
    const ssl=tls.pinnedPostgresTls(caPem,caSha256);
    const records=await dns.lookup(HOST,{all:true});
    if(!records.length||records.some(r=>r.address!=='127.0.0.1'))fail();
    const open=async(user,password)=>{
      gate(fixtureOnly);
      const client=new pg.Client({host:HOST,port:55432,database:DB,user,password,ssl,
        application_name:'paper-checkpoint-disposable',connectionTimeoutMillis:3000,
        statement_timeout:1000,query_timeout:1200});
      sessions.push(client);
      let broken=false,pending=false;
      client.on('error',()=>{broken=true;});
      await client.connect();
      const result=await client.query("SELECT ssl,version FROM pg_catalog.pg_stat_ssl WHERE pid=pg_backend_pid()");
      if(result.rows.length!==1||result.rows[0].ssl!==true||
         !['TLSv1.2','TLSv1.3'].includes(result.rows[0].version))fail();
      gate(fixtureOnly);
      // Privately owned fresh connection; no raw client, BEGIN, SET,
      // pool checkout or arbitrary SQL escapes the fixed store adapter.
      return Object.freeze({async query(query){
        gate(fixtureOnly);
        if(closed||broken||pending)fail();
        pending=true;
        try{
          const result=await client.query(query);
          gate(fixtureOnly);
          if(closed||broken)fail();
          return result;
        }catch{broken=true;fail();}
        finally{pending=false;}
      }});
    };
    const readClient=await open('paper_checkpoint_reader',readerPassword);
    const writeClient=writerPassword===null?null:await open('paper_checkpoint_writer',writerPassword);
    const store=createDisposablePostgresCheckpointStore({subject,readClient,writeClient,fixtureOnly:true});
    gate(fixtureOnly);
    return Object.freeze({...store,close});
  }catch{await close();fail();}
}
