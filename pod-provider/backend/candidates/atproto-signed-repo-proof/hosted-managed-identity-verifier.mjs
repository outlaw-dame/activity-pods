/** Nonactivated managed identity verification. Only a service-owned
 * exact reservation is accepted; directory evidence and CAR are read,
 * never supplied by the signup caller. No signing or login authority.
 */
import crypto from 'node:crypto';
import * as dagCbor from '@ipld/dag-cbor';
import {base32} from 'multiformats/bases/base32';
import {carFromBlocks,verifySignedEmptyRepo,normalizeK256LowS} from './genesis.mjs';
import {publicKeyPemFromMultibase} from './provider-authority.mjs';
import {createFixedOriginPlcHttpsRequester} from './fixed-origin-pds-https.mjs';
import {loadHostedProviderRoleConfig} from './hosted-provider-role-config.mjs';
import {openHostedNativeSql} from './account-reservation-authority.mjs';
import coordinator from '../../services/utils/atproto-account-coordinator-client.mts';
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/u;
const USER=/^claimtest-[a-z0-9]{8,24}$/u;
const DID=/^did:plc:[a-z2-7]{24}$/u,CID=/^bafyre[a-z2-7]{53}$/u,REV=/^[234567abcdefghij][234567abcdefghijklmnopqrstuvwxyz]{12}$/u;
const HOST=/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$/u;
const READ='SELECT * FROM paper_account_reservation_proof.hosted_read_managed_genesis($1,$2,$3,$4)';
const IMPORT='SELECT paper_account_reservation_proof.hosted_import_managed_identity($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) AS ok';
const match=(v,re)=>typeof v==='string'&&re.test(v);
function deny(){throw Object.assign(Error('Hosted managed identity requires reconciliation'),{code:'HOSTED_MANAGED_IDENTITY_REFUSED',retryable:false});}
function exact(o,keys){return o&&Object.getPrototypeOf(o)===Object.prototype&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k));}
const digest=bytes=>crypto.createHash('sha256').update(bytes).digest();
// Independent verification of the current directory operation. Only the
// exact existing provider builder's one-rotation-key genesis is admitted.
// Rotation, tombstone or ambiguous document requires reconciliation.
export function verifyManagedPlcGenesis({did,handle,pdsOrigin,operation,document}){
  if(!match(did,DID)||!match(handle,HOST)||handle.length>244||
     !exact(operation,['type','rotationKeys','verificationMethods','alsoKnownAs','services','prev','sig'])||
     operation.type!=='plc_operation'||operation.prev!==null||
     !Array.isArray(operation.rotationKeys)||operation.rotationKeys.length!==1||
     !exact(operation.verificationMethods,['atproto'])||!exact(operation.services,['atproto_pds'])||
     !exact(operation.services.atproto_pds,['type','endpoint'])||
     operation.services.atproto_pds.type!=='AtprotoPersonalDataServer'||
     operation.services.atproto_pds.endpoint!==pdsOrigin||
     !Array.isArray(operation.alsoKnownAs)||operation.alsoKnownAs.length!==1||operation.alsoKnownAs[0]!=='at://'+handle||
     !match(operation.sig,/^[A-Za-z0-9_-]{86}$/u))deny();
  const pds=new URL(pdsOrigin);
  if(pds.protocol!=='https:'||pds.origin!==pdsOrigin)deny();
  const rotation=operation.rotationKeys[0],commit=operation.verificationMethods.atproto;
  if(typeof rotation!=='string'||typeof commit!=='string'||!rotation.startsWith('did:key:z')||
     !commit.startsWith('did:key:z')||rotation===commit)deny();
  const rotationPem=publicKeyPemFromMultibase(rotation.slice(8)),commitPem=publicKeyPemFromMultibase(commit.slice(8));
  const {sig,...unsigned}=operation,signature=Buffer.from(sig,'base64url');
  if(signature.toString('base64url')!==sig||!normalizeK256LowS(signature).equals(signature)||
     !crypto.verify('sha256',Buffer.from(dagCbor.encode(unsigned)),{key:rotationPem,dsaEncoding:'ieee-p1363'},signature))deny();
  const operationSha256=digest(dagCbor.encode(operation));
  if('did:plc:'+base32.encode(operationSha256).slice(1,25)!==did)deny();
  if(document?.id!==did||!Array.isArray(document.alsoKnownAs)||document.alsoKnownAs.length!==1||
     document.alsoKnownAs[0]!=='at://'+handle||!Array.isArray(document.verificationMethod)||!Array.isArray(document.service))deny();
  const keys=document.verificationMethod.filter(k=>k?.id===did+'#atproto');
  const services=document.service.filter(s=>s?.id==='#atproto_pds'||s?.id===did+'#atproto_pds');
  if(keys.length!==1||keys[0].controller!==did||keys[0].type!=='Multikey'||keys[0].publicKeyMultibase!==commit.slice(8)||
     services.length!==1||services[0].type!=='AtprotoPersonalDataServer'||services[0].serviceEndpoint!==pdsOrigin)deny();
  return Object.freeze({operationSha256:operationSha256.toString('hex'),publicKeyPem:commitPem});
}
function checkRow(row,origin){
  if(!row||!match(row.username,USER)||row.webid!==origin+'/'+row.username||
     !match(row.did,DID)||!match(row.head_cid,CID)||!match(row.root_cid,CID)||row.head_cid===row.root_cid||
     !match(row.rev,REV)||!Buffer.isBuffer(row.commit_block)||!Buffer.isBuffer(row.root_block)||
     row.commit_block.length+row.root_block.length>126976)deny();
  return row;
}
// Shared readback for identity import and post-consent workers. The
// read closure owns exact SQL scope; network resolution cannot choose it.
export async function verifyStableManagedGenesis({read,readPlc,admit,providerOrigin,handleDomain}){
  const row=checkRow(await read(),providerOrigin),handle=row.username+'.'+handleDomain;
  const resolve=async()=>{
    admit();
    const operation=await readPlc(row.did,'operation');admit();
    const document=await readPlc(row.did,'document');admit();
    return verifyManagedPlcGenesis({did:row.did,handle,pdsOrigin:providerOrigin,operation,document});
  };
  const first=await resolve();
  const carBytes=await carFromBlocks({commitCid:row.head_cid,rootCid:row.root_cid,commitBytes:row.commit_block,rootBytes:row.root_block});
  const verified=await verifySignedEmptyRepo({did:row.did,carBytes,publicKeyPem:first.publicKeyPem});
  if(!verified.valid||verified.commitCid!==row.head_cid||verified.rootCid!==row.root_cid||verified.rev!==row.rev)deny();
  const second=await resolve(),current=checkRow(await read(),providerOrigin);
  if(first.operationSha256!==second.operationSha256||first.publicKeyPem!==second.publicKeyPem||
    ['webid','username','did','head_cid','root_cid','rev'].some(k=>current[k]!==row[k])||
    !current.commit_block.equals(row.commit_block)||!current.root_block.equals(row.root_block))deny();
  return Object.freeze({row,operationSha256:first.operationSha256});
}
// Trusted provider-side composition only. The public factory below owns
// SQL admission and fixed-origin HTTPS. Tests exercise this composition
// against the pinned reference directory and the same actual restricted PG.
export function makeHostedManagedIdentityVerifier({query,admit,readPlc,providerOrigin,appClientId,handleDomain}){
  if(typeof query!=='function'||typeof admit!=='function'||typeof readPlc!=='function'||!match(handleDomain,HOST)||handleDomain.length>210)deny();
  const provider=providerOrigin+'/provider',app=coordinator.appScopeForClientId(appClientId);
  let active=0;
  async function verifyAndImport(reservationId){
    if(!match(reservationId,UUID)||active>=2)deny();
    active++;
    try{
      const args=[provider,app,appClientId,reservationId];
      const read=async()=>{
        admit();const result=await query(READ,args);admit();
        if(result.rowCount!==1)deny();return checkRow(result.rows[0],providerOrigin);
      };
      const {row,operationSha256}=await verifyStableManagedGenesis({read,readPlc,admit,providerOrigin,handleDomain});
      admit();
      const result=await query(IMPORT,[...args,row.webid,row.username,row.did,row.head_cid,row.root_cid,row.rev,
        Buffer.from(operationSha256,'hex')]);
      admit();
      if(result.rowCount!==1||result.rows[0]?.ok!==true)deny();
      return Object.freeze({outcome:'managed_identity_imported',reservationId,webId:row.webid,did:row.did});
    }catch{deny();}finally{active--;}
  }
  return Object.freeze({verifyAndImport});
}
// Shared fixed PLC endpoint/handle configuration; all roles use the same
// deployment scope and reject mutable or caller-selected destinations.
export function loadHostedManagedGenesisRoleConfig(filenameKey,roles){
  return loadHostedProviderRoleConfig({filenameKey,roles,
    extraKeys:['handleDomain','plcApprovedAddresses'],validateExtra(data){
      if(!match(data.handleDomain,HOST)||data.handleDomain.length>210||data.handleDomain!==process.env.APODS_ATPROTO_HANDLE_DOMAIN||
         !Array.isArray(data.plcApprovedAddresses)||data.plcApprovedAddresses.length<1||data.plcApprovedAddresses.length>16)deny();
      return {handleDomain:data.handleDomain,plcApprovedAddresses:Object.freeze([...data.plcApprovedAddresses])};
    }});
}
export function loadHostedManagedIdentityVerifierConfig(){
  return loadHostedManagedGenesisRoleConfig('PAPER_MANAGED_IDENTITY_VERIFIER_CONFIG_FILE',{
    'identity-importer':{login:'paper_atproto_authority_importer_login',field:'postgresDsn'}
  });
}
export async function openHostedManagedIdentityVerifier(){
  const base=loadHostedManagedIdentityVerifierConfig();
  const transport=createFixedOriginPlcHttpsRequester({origin:base.authorization.origins.plc,approvedAddresses:base.extra.plcApprovedAddresses});
  let connection,closed=false;
  const admit=()=>{if(closed||process.env.APODS_ATPROTO_HANDLE_DOMAIN!==base.extra.handleDomain)deny();base.assertCurrent();};
  try{
    connection=await openHostedNativeSql({authorization:base.authorization,postgres:base.settings['identity-importer'],assertCurrent:admit},'identity-importer');
    const verifier=makeHostedManagedIdentityVerifier({query:connection.query,admit,readPlc:transport.read,
      providerOrigin:base.authorization.origins.provider,appClientId:base.appClientId,handleDomain:base.extra.handleDomain});
    return Object.freeze({...verifier,async close(){if(!closed){closed=true;await connection.close();}}});
  }catch{closed=true;await connection?.close();deny();}
}
