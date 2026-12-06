/** Scoped acquisition execution. The fixed image entrypoint is the
 * trusted controller; raw native CLI remains a nonactivated CI fixture.
 * Local mount identity is NOT a cloud-provider volume attestation.
 */
import fs from 'node:fs';
import crypto from 'node:crypto';
import {spawnSync} from 'node:child_process';
import mode from '../../utils/paper-release-mode.js';
import {recoverExpiredScopedDatasetClaim} from './dataset-claim-codec.mjs';
const sha=b=>crypto.createHash('sha256').update(b).digest('hex');
function deny(){throw Error('Authorized snapshot execution refused');}
export function localMountIdentity(mount){
  if(!['/fuseki','/snapshot'].includes(mount)||fs.realpathSync(mount)!==mount)deny();
  const info=fs.readFileSync('/proc/self/mountinfo','utf8').split('\n').filter(Boolean).map(l=>l.split(' '));
  const rows=info.filter(r=>r[4]===mount);
  if(rows.length!==1||info.some(r=>r[4].startsWith(mount+'/')))deny();
  const row=rows[0],options=row[5].split(',');
  if(!options.includes(mount==='/fuseki'?'ro':'rw'))deny();
  const s=fs.statSync(mount,{bigint:true});
  if(!s.isDirectory())deny();
  // Mount ID changes between namespaces; filesystem identity and root do
  // not necessarily do so. Host migration requires a newly signed grant.
  return sha(JSON.stringify([1,'paper.local-mount-identity.v1',row[2],row[3],s.dev.toString(),s.ino.toString()]));
}
// Mount roots are kernel-escaped strings; reject escapes rather than
// attempting to normalize ambiguous path representations. Compare all
// four roots, not only source and destination.
function assertDisjointMounts(paths){
  const rows=fs.readFileSync('/proc/self/mountinfo','utf8').split('\n').filter(Boolean).map(l=>l.split(' '));
  const selected=paths.map(p=>{
    const r=rows.filter(x=>x[4]===p);
    if(r.length!==1||!r[0][3].startsWith('/')||r[0][3].includes('\\')||
       rows.some(x=>x[4].startsWith(p+'/'))||fs.realpathSync(p)!==p)deny();
    return r[0];
  });
  for(let i=0;i<selected.length;i++)for(let j=i+1;j<selected.length;j++){
    const a=selected[i],b=selected[j];
    if(a[2]===b[2]&&(a[3]===b[3]||a[3]==='/'||b[3]==='/'||
       a[3].startsWith(b[3]+'/')||b[3].startsWith(a[3]+'/')))deny();
  }
}
function assertReadOnlyMount(dir){
  const info=fs.readFileSync('/proc/self/mountinfo','utf8').split('\n').filter(Boolean).map(l=>l.split(' '));
  const rows=info.filter(r=>r[4]===dir);
  if(rows.length!==1||!rows[0][5].split(',').includes('ro')||info.some(r=>r[4].startsWith(dir+'/')))deny();
  const identity=fs.statSync(dir,{bigint:true});
  return identity.dev.toString()+':'+identity.ino.toString();
}
function readPrivate(dir,name,max){
  const root=fs.lstatSync(dir);
  if(fs.realpathSync(dir)!==dir||!root.isDirectory()||root.uid!==process.getuid()||(root.mode&0o777)!==0o700)deny();
  const file=dir+'/'+name,fd=fs.openSync(file,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
  const stamp=s=>[s.dev,s.ino,s.mode,s.uid,s.nlink,s.size,s.mtimeMs,s.ctimeMs].join(':');
  try{
    const s=fs.fstatSync(fd);
    if(!s.isFile()||s.uid!==root.uid||s.dev!==root.dev||s.nlink!==1||(s.mode&0o777)!==0o600||s.size<1||s.size>max)deny();
    const b=Buffer.alloc(s.size+1);let offset=0;
    while(offset<b.length){const n=fs.readSync(fd,b,offset,b.length-offset,offset);if(!n)break;offset+=n;}
    if(offset!==s.size||stamp(s)!==stamp(fs.fstatSync(fd))||stamp(s)!==stamp(fs.lstatSync(file)))deny();
    const after=fs.lstatSync(dir);if(after.dev!==root.dev||after.ino!==root.ino||fs.realpathSync(dir)!==dir)deny();
    return b.subarray(0,offset);
  }finally{fs.closeSync(fd);}
}
const inputs=[['base.json',8192],['observation.json',8192],['acquisition.json',8192],
  ['ticket.payload',2048],['ticket.signature',64],['issuer.pem',1024],['template.ttl',16384]];
export function executeAuthorizedSnapshot(){
  let key;
  try{
    if(process.env.NODE_ENV!=='production'||process.execArgv.length!==0||
       Object.keys(process.env).some(k=>!['NODE_ENV','PATH','LANG','LC_ALL','TZ','LD_LIBRARY_PATH'].includes(k))||
       (process.env.LD_LIBRARY_PATH!==undefined&&process.env.LD_LIBRARY_PATH!=='/opt/paper/node-lib'))deny();
    assertDisjointMounts(['/fuseki','/snapshot','/input','/keys']);
    const inputMount=assertReadOnlyMount('/input'),keyMount=assertReadOnlyMount('/keys');
    if(inputMount===keyMount)deny();
    const files=inputs.map(([n,max])=>readPrivate('/input',n,max));
    const [base,observation,acquisition,payload,signature,issuerPem,template]=files;
    key=readPrivate('/keys','acquirer.pem',1024);
    const baseText=base.toString('utf8'),observationText=observation.toString('utf8'),acquisitionText=acquisition.toString('utf8');
    if(!Buffer.from(baseText).equals(base)||!Buffer.from(observationText).equals(observation)||
       !Buffer.from(acquisitionText).equals(acquisition)||!Buffer.from(template.toString('utf8')).equals(template))deny();
    const b=JSON.parse(Buffer.from(JSON.parse(baseText).payload,'base64url').toString('utf8'));
    const env={NODE_ENV:'production',PAPER_RELEASE_MODE:'hosted-staging-helper',
      RAILWAY_PROJECT_ID:b.railwayProjectId,RAILWAY_ENVIRONMENT_ID:b.railwayEnvironmentId,
      RAILWAY_SERVICE_ID:b.railwayServiceId,RAILWAY_PRIVATE_DOMAIN:b.privateDomain};
    const grant=()=>mode.hostedSnapshotAcquisitionAuthorization(acquisitionText,observationText,baseText,{env});
    const g=grant(),a=g.observation,issuer=crypto.createPublicKey(issuerPem),acquirer=crypto.createPrivateKey(key);
    const spki=issuer.export({type:'spki',format:'der'});
    if(issuer.asymmetricKeyType!=='ed25519'||acquirer.asymmetricKeyType!=='ed25519'||sha(spki)!==a.claimIssuerKeySha256||
       sha(crypto.createPublicKey(acquirer).export({type:'spki',format:'der'}))!==g.acquirerKeySha256)deny();
    const {proof}=recoverExpiredScopedDatasetClaim(payload,signature,issuer,a.providerOrigin);
    if(proof.reservationId!==a.reservationId||proof.sha256.toString('hex')!==a.ticketSha256||
       sha(Buffer.from(template.toString('utf8').replaceAll('{dataset}',proof.dataset)))!==a.assemblerSha256)deny();
    const assertCurrent=()=>{
      assertDisjointMounts(['/fuseki','/snapshot','/input','/keys']);
      if(assertReadOnlyMount('/input')!==inputMount||assertReadOnlyMount('/keys')!==keyMount)deny();
      for(let i=0;i<inputs.length;i++)if(!files[i].equals(readPrivate('/input',...inputs[i])))deny();
      const k=readPrivate('/keys','acquirer.pem',1024);
      try{if(!key.equals(k))deny();}finally{k.fill(0);}
      if(localMountIdentity('/fuseki')!==g.sourceVolumeIdentitySha256||
         localMountIdentity('/snapshot')!==g.destinationIdentitySha256)deny();
      if(grant().acquisitionAuthorizationSha256!==g.acquisitionAuthorizationSha256)deny();
    };
    assertCurrent();
    const started=Date.now(),monotonic=process.hrtime.bigint();
    const budget=Math.min(95000,g.expiresAt*1000-started);if(budget<=0)deny();
    const result=spawnSync('/bin/sh',['/opt/paper/hosted-native-gate-inspect.sh',proof.dataset,a.reservationId,a.snapshotId],
      {env:{PATH:'/usr/bin:/bin',PAPER_NATIVE_GATE_MODE:'hosted-native-claim-candidate',
        PAPER_NATIVE_PROVIDER_ORIGIN:a.providerOrigin,PAPER_NATIVE_STORAGE_SERVICE_ID:a.storageServiceId,
        PAPER_FUSEKI_GENERATION_ID:a.storageGenerationId,PAPER_NATIVE_ISSUER_SPKI_B64:spki.toString('base64'),
        PAPER_NATIVE_ISSUER_SHA256:a.claimIssuerKeySha256,PAPER_NATIVE_TEMPLATE_B64:template.toString('base64'),
        PAPER_NATIVE_TEMPLATE_SHA256:sha(template),PAPER_NATIVE_ACQUISITION_TICKET_SHA256:a.ticketSha256,
        PAPER_NATIVE_ACQUISITION_ASSEMBLER_SHA256:a.assemblerSha256,
        PAPER_NATIVE_ACQUISITION_EXPIRES_AT_MS:String(g.expiresAt*1000)},
        encoding:'utf8',timeout:budget,killSignal:'SIGKILL',maxBuffer:32768});
    if(result.error||result.status!==0)deny();
    const match=/^PAPER_SCOPED_SNAPSHOT ([a-f0-9]{64})\n$/u.exec(result.stdout);
    if(!match)deny();
    assertCurrent();
    if(Date.now()<started||process.hrtime.bigint()-monotonic>=BigInt(budget)*1000000n)deny();
    return Object.freeze({outcome:'authorized_local_capture',snapshotId:a.snapshotId,
      manifestSha256:match[1],acquisitionAuthorizationSha256:g.acquisitionAuthorizationSha256,
      providerVolumeIdentityVerified:false,independentCustodyCertified:false,canonicalCompletionAuthorized:false});
  }finally{key?.fill(0);}
}
