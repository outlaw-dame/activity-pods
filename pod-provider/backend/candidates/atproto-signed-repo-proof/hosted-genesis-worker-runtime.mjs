/** Nonactivated service-local hosted genesis projection and attestation.
 * Reuse the current reservation, lease, protected store and journal. Each
 * deployment gets ONE SQL principal and ONE signed storage role. No HTTP
 * route, raw SQL, supplied CAR/digest, signing key or activation authority.
 */
import {verifyStableManagedGenesis,loadHostedManagedGenesisRoleConfig} from './hosted-managed-identity-verifier.mjs';
import {createFixedOriginPlcHttpsRequester} from './fixed-origin-pds-https.mjs';
import {openHostedNativeSql} from './account-reservation-authority.mjs';
import {openHostedProtectedRdf} from './hosted-protected-rdf-runtime.mjs';
import coordinator from '../../services/utils/atproto-account-coordinator-client.mts';
import crypto from 'node:crypto';
import mode from '../../utils/paper-release-mode.mts';
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u,DID=/^did:plc:[a-z2-7]{24}$/u;
const READ='SELECT * FROM paper_account_reservation_proof.hosted_read_provider_genesis($1,$2,$3,$4,$5,$6)';
const CLAIM='SELECT * FROM paper_account_reservation_proof.hosted_claim_provider_genesis($1,$2,$3,$4,$5,$6,$7)';
const CURRENT='SELECT paper_account_reservation_proof.hosted_provider_genesis_current($1,$2,$3,$4,$5,$6,$7,$8,$9) AS ok';
const ACK='SELECT paper_account_reservation_proof.hosted_ack_provider_genesis($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) AS ok';
const match=(value,re)=>typeof value==='string'&&re.test(value);
function deny(){throw Object.assign(Error('Hosted genesis worker requires reconciliation'),{code:'HOSTED_GENESIS_WORKER_REFUSED',retryable:false});}
function exact(o,keys){return o&&Object.getPrototypeOf(o)===Object.prototype&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k));}
function validateScope(s){
  if(!exact(s,['reservationId','operationId','did'])||!match(s.reservationId,UUID)||!match(s.operationId,UUID)||!match(s.did,DID))deny();
  return Object.freeze({...s});
}
function validateLease(l){
  if(!exact(l,['leaseOwner','leaseEpoch'])||!match(l.leaseOwner,UUID)||!match(l.leaseEpoch,/^[1-9][0-9]{0,18}$/u)||
     BigInt(l.leaseEpoch)>9223372036854775807n)deny();
  return Object.freeze({...l});
}
// Internal composition, exercised with real restricted PG and protected
// Jena in CI. The public factory below owns every dependency.
export function makeHostedGenesisWorker({role,query,admit,readPlc,openRdf,providerOrigin,appClientId,handleDomain}){
  if(!['projector','attestor'].includes(role)||[query,admit,readPlc,openRdf].some(f=>typeof f!=='function'))deny();
  const provider=providerOrigin+'/provider',app=coordinator.appScopeForClientId(appClientId);
  let active=0;
  const run=async(work)=>{
    if(active>=2)deny();
    active++;
    try{admit();return await work();}catch{deny();}finally{active--;}
  };
  const queryCurrent=async(sql,args)=>{admit();const r=await query(sql,args);admit();return r;};
  const argsFor=s=>[provider,app,appClientId,s.reservationId,s.operationId,s.did];
  const verify=async s=>{
    const args=argsFor(s);
    const read=async()=>{
      const result=await queryCurrent(READ,args),row=result.rows[0];
      if(result.rowCount!==1||row.did!==undefined&&row.did!==s.did||row.pds_origin!==providerOrigin||
         typeof row.webid!=='string'||!row.webid.startsWith(providerOrigin+'/'))deny();
      const username=row.webid.slice(providerOrigin.length+1);
      if(row.handle!==username+'.'+handleDomain)deny();
      return {...row,did:s.did,username};
    };
    return (await verifyStableManagedGenesis({read,readPlc,admit,providerOrigin,handleDomain})).row;
  };
  const claim=input=>run(async()=>{
    const s=validateScope(input),row=await verify(s);
    const result=await queryCurrent(CLAIM,[...argsFor(s),row.head_cid]);
    if(result.rowCount!==1)deny();
    return validateLease({leaseOwner:result.rows[0].lease_owner,leaseEpoch:String(result.rows[0].lease_epoch)});
  });
  const execute=(input,leaseInput)=>run(async()=>{
    const s=validateScope(input),lease=validateLease(leaseInput),row=await verify(s);
    const leaseArgs=[...argsFor(s),row.head_cid,lease.leaseOwner,lease.leaseEpoch];
    const expected=Object.freeze({accountId:row.webid,did:s.did,commitCid:row.head_cid,rootCid:row.root_cid,rev:row.rev,leaseEpoch:lease.leaseEpoch});
    const current=async p=>{
      if(Object.keys(expected).some(k=>p[k]!==expected[k]))return false;
      const result=await queryCurrent(CURRENT,leaseArgs);
      return result.rowCount===1&&result.rows[0]?.ok===true;
    };
    if(!await current(expected))deny();
    const rdf=openRdf({role,assertScopeCurrent:current});
    try{
      if(role==='projector'){
        const projected=await rdf.projectGenesis(expected);
        if(projected.outcome!=='projection_dispatched'||projected.accountId!==expected.accountId||
          projected.did!==s.did||projected.leaseEpoch!==lease.leaseEpoch||!await current(expected))deny();
        return Object.freeze({outcome:'projection_dispatched',...lease});
      }
      const receipt=await rdf.verifyGenesis(expected);
      if(receipt.accountId!==expected.accountId||receipt.did!==s.did||receipt.leaseEpoch!==lease.leaseEpoch||
         !match(receipt.rdfSha256,/^[a-f0-9]{64}$/u))deny();
      // Independent directory and repository revalidation AFTER RDF
      // readback. No caller-provided digest may reach the ACK routine.
      const after=await verify(s);
      if(['webid','did','head_cid','root_cid','rev'].some(k=>after[k]!==row[k])||
         !after.commit_block.equals(row.commit_block)||!after.root_block.equals(row.root_block)||!await current(expected))deny();
      const result=await queryCurrent(ACK,[...leaseArgs,Buffer.from(receipt.rdfSha256,'hex')]);
      if(result.rowCount!==1||result.rows[0]?.ok!==true)deny();
      return Object.freeze({outcome:'projection_attested',rdfSha256:receipt.rdfSha256,leaseEpoch:lease.leaseEpoch});
    }finally{await rdf.close();}
  });
  return role==='projector'?Object.freeze({claim,project:execute}):Object.freeze({attest:execute});
}
export function loadHostedGenesisWorkerConfig(role){
  if(!['projector','attestor'].includes(role))deny();
  return loadHostedManagedGenesisRoleConfig('PAPER_GENESIS_WORKER_CONFIG_FILE',{
    ['genesis-'+role]:{login:'paper_provider_genesis_'+role+'_login',field:'postgresDsn'}
  });
}
export async function openHostedGenesisWorker(role){
  const base=loadHostedGenesisWorkerConfig(role);
  const transport=createFixedOriginPlcHttpsRequester({origin:base.authorization.origins.plc,approvedAddresses:base.extra.plcApprovedAddresses});
  let connection,closed=false;
  const storageKeys=['PAPER_PROTECTED_RDF_AUTHORIZATION_FILE','PAPER_PROTECTED_RDF_CREDENTIAL_FILE','PAPER_PROTECTED_RDF_CA_FILE'];
  const storageFiles=storageKeys.map(k=>process.env[k]);
  const digest=file=>crypto.createHash('sha256').update(mode.readOwnerOnlyFile(file)).digest('hex');
  const storagePins=storageFiles.map(digest);
  const admit=()=>{
    if(closed||process.env.APODS_ATPROTO_HANDLE_DOMAIN!==base.extra.handleDomain)deny();
    base.assertCurrent();
    if(storageKeys.some((key,i)=>process.env[key]!==storageFiles[i]||digest(storageFiles[i])!==storagePins[i]))deny();
  };
  // Validate signed storage role/transport at construction. Never read or
  // write until the worker owns a current exact reservation lease.
  const probe=openHostedProtectedRdf({role,assertScopeCurrent:async()=>false});
  await probe.close();
  try{
    admit();
    connection=await openHostedNativeSql({authorization:base.authorization,postgres:base.settings['genesis-'+role],assertCurrent:admit},'genesis-'+role);
    admit();
    const worker=makeHostedGenesisWorker({role,query:connection.query,admit,readPlc:transport.read,openRdf:openHostedProtectedRdf,
      providerOrigin:base.authorization.origins.provider,appClientId:base.appClientId,handleDomain:base.extra.handleDomain});
    return Object.freeze({...worker,async close(){if(!closed){closed=true;await connection.close();}}});
  }catch{closed=true;await connection?.close();deny();}
}
