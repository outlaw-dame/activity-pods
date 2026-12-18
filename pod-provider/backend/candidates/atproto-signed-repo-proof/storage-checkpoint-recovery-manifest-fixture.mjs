/** Test-only recovery manifest file and already consumed claim fixtures. */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import {Buffer} from 'node:buffer';
import {STORAGE_CHECKPOINT_RECOVERY_MANIFEST_DOMAIN,storageCheckpointRecoveryManifestInput} from '../../../independent-authority/storage-checkpoint-recovery-manifest.mjs';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
export function writeDisposableRecoveryManifest({directory,options,recoverySigner}){
  assert.equal(process.env.NODE_ENV,'test');
  assert.equal(process.env.PAPER_HOSTED_RESERVATION_TLS_FIXTURE,'confirmed');
  const recoveryOptions={...options,recoveryPublicKey:recoverySigner.publicKey,
    recoveryKeySha256:sha(recoverySigner.publicKey.export({type:'spki',format:'der'})),fixtureOnly:true};
  const input=storageCheckpointRecoveryManifestInput(recoveryOptions);
  const manifest=Buffer.from(JSON.stringify({payload:input.subarray(Buffer.byteLength(STORAGE_CHECKPOINT_RECOVERY_MANIFEST_DOMAIN)).toString('base64url'),
    signature:crypto.sign(null,input,recoverySigner.privateKey).toString('base64url')}));
  const manifestFile=path.join(directory,'recovery.json');
  const fd=fs.openSync(manifestFile,'wx',0o600);
  try{fs.writeFileSync(fd,manifest);fs.fsyncSync(fd);}finally{fs.closeSync(fd);}
  const dirFd=fs.openSync(directory,'r');try{fs.fsyncSync(dirFd);}finally{fs.closeSync(dirFd);}
  const {publicationSignature,initialization,publication,recoveryPublicKey,recoveryKeySha256}=recoveryOptions;
  const recoveryManifest={manifestFile,manifestSha256:sha(manifest),publicationSignature,initialization,publication,recoveryPublicKey,recoveryKeySha256};
  return {recoveryOptions,manifest,manifestFile,recoveryManifest};
}
