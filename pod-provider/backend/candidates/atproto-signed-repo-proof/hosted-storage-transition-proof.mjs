/** Real disposable PG18 transition reservation. No activation authority. */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import {proveStorageTransitionArchive} from './hosted-storage-transition-archive-proof.mjs';
const schema='paper_account_reservation_proof';
const baseline=schema+'.storage_generation_baselines',ledger=schema+'.storage_generation_transition_reservations';
const operation=schema+'.reserve_storage_generation_transition';
const digest=()=>crypto.randomBytes(32);
export async function proveStorageTransition({root,provider}){
  // Only this existing disposable hosted PG18 harness calls the migration.
  const version=await root.query("SELECT current_database() AS db,current_setting('server_version_num')::int AS version");
  assert.equal(version.rows[0].db,'atproto_signed_repo_proof_test');
  assert(version.rows[0].version>=180000&&version.rows[0].version<190000);
  await root.query(await fs.readFile(new URL('./pg-hosted-storage-transition.sql',import.meta.url),'utf8'));
  const service=crypto.randomUUID(),previous=crypto.randomUUID(),checkpoint=digest();
  const proposal=()=>[provider,service,previous,checkpoint,crypto.randomUUID(),crypto.randomUUID(),digest()];
  const invoke=async(p,session=root)=>(await session.query('SELECT '+operation+'($1,$2,$3,$4,$5,$6,$7) AS reserved',p)).rows[0].reserved;
  assert.equal(await invoke(proposal()),false); // no implicit genesis
  await root.query('INSERT INTO '+baseline+'(provider_id,storage_service_id,generation_id,checkpoint_sha256) VALUES($1,$2,$3,$4)',
    [provider,service,previous,checkpoint]);
  await assert.rejects(root.query('INSERT INTO '+baseline+'(provider_id,storage_service_id,generation_id,checkpoint_sha256) VALUES($1,$2,$3,$4)',
    ['https://other.invalid/provider',service,crypto.randomUUID(),digest()]),{code:'23505'});
  const a=proposal(),b=proposal();
  for(const [index,value] of [[0,'https://other.invalid/provider'],[1,crypto.randomUUID()],
    [2,crypto.randomUUID()],[3,digest()],[4,previous],[5,service],[6,checkpoint],[6,Buffer.alloc(32)],[6,null]]){
    const bad=[...a];bad[index]=value;assert.equal(await invoke(bad),false);
  }
  // Two physical sessions must race for the same historical checkpoint.
  const first=await root.connect();let second;
  try{
    second=await root.connect();
    assert.notEqual((await first.query('SELECT pg_backend_pid() AS pid')).rows[0].pid,
      (await second.query('SELECT pg_backend_pid() AS pid')).rows[0].pid);
    const outcomes=await Promise.all([invoke(a,first),invoke(b,second)]);
    assert.equal(outcomes.filter(Boolean).length,1);
    const winner=outcomes[0]?a:b,loser=outcomes[0]?b:a;
    // Treat the successful reply as lost. Never reissue or take over.
    assert.equal(await invoke(winner,second),false);
    assert.equal(await invoke(loser,first),false);
    assert.equal(await invoke(proposal(),second),false);
    const {rows}=await second.query('SELECT previous_generation_id,previous_checkpoint_sha256,candidate_generation_id,operation_id,proposal_sha256 FROM '+ledger+' WHERE provider_id=$1 AND storage_service_id=$2',[provider,service]);
    assert.equal(rows.length,1);
    assert.deepEqual(Object.values(rows[0]),winner.slice(2));
    const otherService=crypto.randomUUID(),otherPrevious=crypto.randomUUID(),otherCheckpoint=digest();
    await first.query('INSERT INTO '+baseline+'(provider_id,storage_service_id,generation_id,checkpoint_sha256) VALUES($1,$2,$3,$4)',
      [provider,otherService,otherPrevious,otherCheckpoint]);
    assert.equal(await invoke([provider,otherService,otherPrevious,otherCheckpoint,winner[4],crypto.randomUUID(),digest()],second),false);
    assert.equal(await invoke([provider,otherService,otherPrevious,otherCheckpoint,crypto.randomUUID(),winner[5],digest()],second),false);
    // The preexisting baseline remains immutable through this API.
    const pinned=await first.query('SELECT generation_id,checkpoint_sha256 FROM '+baseline+' WHERE provider_id=$1 AND storage_service_id=$2',[provider,service]);
    assert.deepEqual(Object.values(pinned.rows[0]),[previous,checkpoint]);
    await proveStorageTransitionArchive(winner,{client:first,mutator:second,restore:()=>invoke(winner,second)});
    const roles=['paper_account_proof_worker','paper_account_proof_issuer','paper_account_precompletion_worker',
      'paper_account_hosted_issuer','paper_dataset_hosted_admin','paper_dataset_reconcile_reader'];
    for(const role of roles){
      const privileges=await first.query(`
        SELECT has_table_privilege($1,$2,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AS baseline,
          has_table_privilege($1,$3,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER') AS ledger,
          has_function_privilege($1,$4,'EXECUTE') AS reserve`,[role,baseline,ledger,operation+'(text,uuid,uuid,bytea,uuid,uuid,bytea)']);
      assert.deepEqual(privileges.rows[0],{baseline:false,ledger:false,reserve:false});
    }
    // Actual permission denial in a transaction as the existing reader.
    await first.query('BEGIN');
    try{
      await first.query('SET LOCAL ROLE paper_dataset_reconcile_reader');
      await assert.rejects(invoke(proposal(),first),{code:'42501'});
    }finally{await first.query('ROLLBACK');}
  }finally{second?.release();first.release();}
  console.log('STORAGE_TRANSITION_RESERVATION realPg18=true exactCheckpoint=true concurrentProposalsOneWinner=true lostAckNoReissue=true priorBaselinePreserved=true runtimeRolesDenied=true writerFenceEnforced=false independentHighWater=false generationActivated=false');
}
