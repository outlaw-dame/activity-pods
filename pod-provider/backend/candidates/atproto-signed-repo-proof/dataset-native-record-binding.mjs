/**
 * Nonactivated byte-level binding of a separately acquired native record to
 * the existing historical receipt. This is NOT a storage event producer,
 * independent observer, signer, archive client or completion authority.
 */
import crypto from 'node:crypto';
import {verifyExpiredScopedDatasetClaim} from './dataset-claim-codec.mjs';
import {verifyDatasetCreationReceipt} from './dataset-creation-evidence.mjs';

const MAX_RECORD_BYTES=4096;
const HEX=/^[a-f0-9]{64}$/u;
const sha=value=>crypto.createHash('sha256').update(value).digest('hex');
function deny(){
  throw Object.assign(Error('Native dataset creation record binding refused'),
    {code:'DATASET_NATIVE_RECORD_BINDING_REFUSED'});
}

/**
 * nativeRecord: exact bytes independently read from the storage-native
 * committed record, never reconstructed by the caller from the receipt.
 * expectedStorageEventSha256: separately admitted event pin, e.g. the
 * existing signed archive observation authorization. Neither input may
 * be sourced solely from an ordinary provisioning response.
 *
 * The fixed array is a cross-language wire contract, not a native journal.
 * Comparing the record proves byte-level agreement only, not that a
 * producer actually persisted it within the claimed storage boundary.
 */
export function verifyDatasetNativeRecordBinding({nativeRecord,rawReceipt,ticket,
  issuerPublicKey,witnessPublicKey,expected,expectedStorageEventSha256,now=Date.now()}={}){
  try{
    if(!Buffer.isBuffer(nativeRecord)||nativeRecord.length<1||
       nativeRecord.length>MAX_RECORD_BYTES||
       typeof expectedStorageEventSha256!=='string'||!HEX.test(expectedStorageEventSha256))deny();
    const record=Buffer.from(nativeRecord);
    if(sha(record)!==expectedStorageEventSha256)deny();
    // Restrict this composition to the existing historical recovery path.
    verifyExpiredScopedDatasetClaim(ticket,issuerPublicKey,expected.providerOrigin,now);
    const verified=verifyDatasetCreationReceipt({raw:rawReceipt,ticket,issuerPublicKey,
      witnessPublicKey,expected,now});
    const r=JSON.parse(rawReceipt).receipt;
    if(r.storageEventSha256!==expectedStorageEventSha256||
       r.storageServiceId===r.storageGenerationId)deny();
    const canonical=Buffer.from(JSON.stringify([1,'paper.dataset.native-creation.v1',
      r.providerOrigin,r.dataset,r.ownerWebid,r.reservationId,r.ticketSha256,
      r.assemblerSha256,r.storageServiceId,r.storageGenerationId,r.storageEventId,
      r.committedAtMs]),'utf8');
    if(!record.equals(canonical))deny();
    return Object.freeze({...verified,outcome:'historical_native_record_binding_verified',
      storageCommitIndependentlyObserved:false,canonicalCompletionAuthorized:false,
      releaseAccepted:false});
  }catch{deny();}
}
