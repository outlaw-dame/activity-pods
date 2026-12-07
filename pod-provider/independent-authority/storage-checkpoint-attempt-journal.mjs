/** NONACTIVATED, Linux-only durable attempt journal.
 * A directory must be provisioned separately; this module never creates,
 * repairs, removes, or replaces a journal. Local fsync is not proof of
 * independent custody or privileged rollback resistance.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {Buffer} from 'node:buffer';
const fail=()=>{throw Object.assign(Error('Checkpoint attempt journal refused'),{code:'STORAGE_CHECKPOINT_ATTEMPT_JOURNAL_REFUSED'});};
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
const HEX=/^[a-f0-9]{64}$/u;
const ID=/^(?:0|[1-9][0-9]{0,29})$/u;
const KEY=/^paper\/storage-witness\/checkpoint-claim\/v1\/[a-f0-9]{64}\/[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}\/(?:initialization|publication)$/u;
const gate=()=>{if(process.platform!=='linux'||process.env.NODE_ENV!=='test'||process.env.PAPER_HOSTED_RESERVATION_TLS_FIXTURE!=='confirmed'||typeof process.getuid!=='function')fail();};
export function storageCheckpointAttemptJournalInput({key,authorizationSha256,directory,device,inode}){
  if(typeof key!=='string'||!KEY.test(key)||typeof authorizationSha256!=='string'||!HEX.test(authorizationSha256)||
     typeof directory!=='string'||directory.length>1024||!path.isAbsolute(directory)||path.normalize(directory)!==directory||
     typeof device!=='string'||!ID.test(device)||typeof inode!=='string'||!ID.test(inode)||inode==='0')fail();
  return Buffer.concat([Buffer.from('paper:storage-checkpoint-attempt-journal:v1\0'),
    Buffer.from(JSON.stringify([1,key,authorizationSha256,directory,device,inode]))]);
}
function openDirectory(directory,device,inode){
  if(fs.realpathSync(directory)!==directory)fail();
  const fd=fs.openSync(directory,fs.constants.O_RDONLY|fs.constants.O_DIRECTORY|fs.constants.O_NOFOLLOW);
  try{
    const st=fs.fstatSync(fd,{bigint:true});
    if(!st.isDirectory()||st.uid!==BigInt(process.getuid())||(st.mode&0o777n)!==0o700n||
       st.dev.toString()!==device||st.ino.toString()!==inode)fail();
    return fd;
  }catch(e){fs.closeSync(fd);throw e;}
}
export function createDisposableCheckpointAttemptJournal({key,authorizationSha256,directory,device,inode,
  operatorPublicKey,signature}={}){
  gate();
  const input=storageCheckpointAttemptJournalInput({key,authorizationSha256,directory,device,inode});
  if(!(operatorPublicKey instanceof crypto.KeyObject)||operatorPublicKey.type!=='public'||operatorPublicKey.asymmetricKeyType!=='ed25519'||
     !Buffer.isBuffer(signature)||signature.length!==64||!crypto.verify(null,input,operatorPublicKey,signature))fail();
  const approval=Buffer.from(signature);
  // Fixed subject/type filename, NOT grant hash: reissuance must not
  // create a new attempt slot. Directory inode is independently pinned.
  const filename=sha(Buffer.concat([Buffer.from('paper:storage-checkpoint-attempt-slot:v1\0'),Buffer.from(key)]))+'.attempt';
  const marker=Buffer.from(JSON.stringify([1,key,authorizationSha256,sha(Buffer.concat([input,approval]))]));
  function check(){gate();if(!crypto.verify(null,input,operatorPublicKey,approval))fail();}
  // Verify the existing, owner-private directory at construction.
  try{const fd=openDirectory(directory,device,inode);fs.closeSync(fd);}catch{fail();}
  function consume(){
    let dir,fd;
    try{
      check();dir=openDirectory(directory,device,inode);
      // Use the opened directory handle to prevent path substitution between
      // stat and create. Existing file, symlink, partial marker all deny.
      const file='/proc/self/fd/'+dir+'/'+filename;
      fd=fs.openSync(file,fs.constants.O_WRONLY|fs.constants.O_CREAT|fs.constants.O_EXCL|fs.constants.O_NOFOLLOW,0o600);
      const st=fs.fstatSync(fd);
      if(!st.isFile()||st.nlink!==1||st.uid!==process.getuid()||(st.mode&0o777)!==0o600)fail();
      let offset=0;
      while(offset<marker.length){
        const n=fs.writeSync(fd,marker,offset,marker.length-offset);
        if(n<=0)fail();offset+=n;
      }
      fs.fsyncSync(fd);fs.fsyncSync(dir);
      // If a path changes after open, never grant a winner.
      const current=fs.lstatSync(directory,{bigint:true});
      if(!current.isDirectory()||current.uid!==BigInt(process.getuid())||(current.mode&0o777n)!==0o700n||
         current.dev.toString()!==device||current.ino.toString()!==inode||fs.realpathSync(directory)!==directory)fail();
      check();return true;
    }catch{fail();}
    finally{try{if(fd!==undefined)fs.closeSync(fd);}finally{if(dir!==undefined)fs.closeSync(dir);}}
  }
  return Object.freeze({consume});
}
