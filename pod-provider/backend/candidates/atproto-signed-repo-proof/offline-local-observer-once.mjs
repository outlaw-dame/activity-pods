/** One-shot offline observation. Fixed owner-only inputs, stdout envelope.
 * Run in a separately controlled networkless sandbox; no SQL or admin env.
 * This executable does not acquire a snapshot or attest its lineage.
 */
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {signOfflineLocalObservation,verifyOfflineScope} from './offline-local-observer.mjs';
function deny(){throw Error('Offline local observation refused');}
function directory(p){
  if(typeof p!=='string'||!path.isAbsolute(p)||path.resolve(p)!==p||fs.realpathSync(p)!==p)deny();
  const s=fs.lstatSync(p);
  if(!s.isDirectory()||s.uid!==process.getuid()||(s.mode&0o777)!==0o700)deny();
  return {p,dev:s.dev,ino:s.ino};
}
function stable(a,b){return a.dev===b.dev&&a.ino===b.ino&&a.size===b.size&&a.mode===b.mode&&
  a.uid===b.uid&&a.nlink===b.nlink&&a.mtimeMs===b.mtimeMs&&a.ctimeMs===b.ctimeMs;}
function read(dir,name,max){
  const current=directory(dir.p);
  if(current.dev!==dir.dev||current.ino!==dir.ino)deny();
  const file=path.join(dir.p,name);
  const fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
  try{
    const before=fs.fstatSync(fd);
    if(!before.isFile()||before.uid!==process.getuid()||(before.mode&0o777)!==0o600||
       before.nlink!==1||before.dev!==dir.dev||before.size<1||before.size>max)deny();
    const bytes=Buffer.alloc(before.size+1);
    let offset=0;
    while(offset<bytes.length){const n=fs.readSync(fd,bytes,offset,bytes.length-offset,offset);if(n===0)break;offset+=n;}
    if(offset!==before.size||!stable(before,fs.fstatSync(fd))||!stable(before,fs.lstatSync(file)))deny();
    const after=directory(dir.p);if(after.dev!==dir.dev||after.ino!==dir.ino)deny();
    return bytes.subarray(0,offset);
  }finally{fs.closeSync(fd);}
}
const files=[['base.json',8192],['observation.json',8192],['ticket.payload',2048],['ticket.signature',64],
  ['inspector.txt',16501],['issuer.pem',1024]];
const allowed=new Set(['PATH','LANG','LC_ALL','TZ','NODE_ENV']);
let keyBytes;
try{
  if(process.argv.length!==4||process.env.NODE_ENV!=='production'||process.getuid()===0||
     Object.keys(process.env).some(k=>!allowed.has(k))||process.execArgv.length!==0)deny();
  const input=directory(process.argv[2]),keys=directory(process.argv[3]);
  if(input.p===keys.p||input.p.startsWith(keys.p+'/')||keys.p.startsWith(input.p+'/'))deny();
  const captured=files.map(([name,max])=>read(input,name,max));
  keyBytes=read(keys,'observer.pem',1024);
  const [base,observation,payload,signature,line,issuer]=captured;
  const inspectorLine=line.toString('utf8');
  if(!Buffer.from(inspectorLine).equals(line)||!inspectorLine.endsWith('\n'))deny();
  const raw=signOfflineLocalObservation({baseText:base.toString('utf8'),observationText:observation.toString('utf8'),
    payload,signature,inspectorLine:inspectorLine.slice(0,-1),
    issuerPublicKey:crypto.createPublicKey(issuer),observerPrivateKey:crypto.createPrivateKey(keyBytes)});
  // Never publish an output if any of the admitted inputs were replaced
  // during the operation. This is a local check, not distributed revocation.
  for(let i=0;i<files.length;i++)if(!captured[i].equals(read(input,...files[i])))deny();
  const finalKey=read(keys,'observer.pem',1024);
  try{if(!keyBytes.equals(finalKey))deny();}finally{finalKey.fill(0);}
  // Recheck the live authorization after the last potentially slow file read.
  verifyOfflineScope(base.toString('utf8'),observation.toString('utf8'));
  process.stdout.write(Buffer.concat([raw,Buffer.from('\n')]));
}catch{
  process.stderr.write('Offline local observation refused\n');
  process.exitCode=1;
}finally{keyBytes?.fill(0);}
