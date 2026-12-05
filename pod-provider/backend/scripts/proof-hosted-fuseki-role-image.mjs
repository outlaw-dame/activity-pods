// Disposable actual container acceptance. Never uses operator secrets.
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {setTimeout as sleep} from 'node:timers/promises';
const image='paper-fuseki-hosted:ci',name='paper-hosted-role-proof',volume='paper-hosted-role-volume';
const admin=crypto.randomBytes(32).toString('hex'),data=crypto.randomBytes(32).toString('hex');
const generation=crypto.randomUUID(),dataset='claimtest-'+crypto.randomBytes(6).toString('hex');
const {default:template}=await import('@semapps/triplestore/dist/templates/secure-dataset.ttl.js');
const docker=(...args)=>execFileSync('docker',args,{encoding:'utf8',timeout:30000,stdio:['ignore','pipe','pipe']}).trim();
const remove=()=>{try{docker('rm','-f',name);}catch{/* disposable cleanup */}};
const baseEnv={PAPER_FUSEKI_MODE:'hosted-rehearsal',PAPER_FUSEKI_GENERATION_ID:generation,
  PAPER_FUSEKI_PROVISIONER_PASSWORD:admin,PAPER_FUSEKI_DATA_PASSWORD:data};
function start(overrides={}){
  const env={...baseEnv,...overrides};
  docker('run','-d','--name',name,'--network','bridge','-p','127.0.0.1::3030',
    '--mount','type=volume,src='+volume+',dst=/fuseki,volume-nocopy',
    '--tmpfs','/dev/shm:rw,nosuid,nodev,noexec,size=1m,mode=1777',
    '--memory','1536m','--pids-limit','512',
    ...Object.entries(env).flatMap(([k,v])=>['-e',k+'='+v]),image);
}
async function ready(){
  const port=docker('port',name,'3030/tcp').split(':').pop();
  const url='http://127.0.0.1:'+port;
  for(let i=0;i<60;i++){
    try{if((await fetch(url+'/$/ping',{signal:AbortSignal.timeout(1000)})).ok)return url;}catch{}
    if(docker('inspect','-f','{{.State.Running}}',name)!=='true')throw Error('Storage stopped before ready');
    await sleep(500);
  }
  throw Error('Storage readiness deadline');
}
const basic=(u,p)=>'Basic '+Buffer.from(u+':'+p).toString('base64');
async function req(url,path,{credential,method='GET',type,body,principal}={}){
  const r=await fetch(url+path,{method,redirect:'manual',signal:AbortSignal.timeout(5000),
    headers:{...(credential?{authorization:credential}:{}),...(type?{'content-type':type}:{}),
      ...(principal?{'X-SemappsUser':principal}:{}),accept:'application/sparql-results+json, application/json'},body});
  return {status:r.status,body:await r.text()};
}
const a=basic('hosted-provisioner',admin),d=basic('admin',data);
const denied=r=>assert([401,403,404].includes(r.status),'Expected access denial: '+r.status);
const marker='<urn:paper:isolated:'+crypto.randomUUID()+'> <urn:paper:proof> true';
const query=(url,credential,principal)=>req(url,'/'+dataset+'/query',{credential,principal,method:'POST',
  type:'application/sparql-query',body:'ASK WHERE { '+marker+' }'});
async function verify(url,credential=d){
  assert.equal((await req(url,'/$/ping')).status,200);
  for(const path of ['/$/status','/$/datasets','/$/datasets/'+dataset,'/$/server','/$/stats',
    '/%24/datasets','/$/datasets/'+dataset+'/','/'+dataset,'/'+dataset+'/data',
    '/'+dataset+'/get','/settings/query','/protected-proof/query']){
    denied(await req(url,path,{credential}));
  }
  denied(await req(url,'/$/datasets',{credential,method:'POST',type:'text/turtle',body:template.replaceAll('{dataset}',dataset)}));
  denied(await req(url,'/$/datasets/'+dataset,{credential,method:'DELETE'}));
  denied(await req(url,'/'+dataset+'/query',{method:'POST',type:'application/sparql-query',body:'ASK {}'}));
  const sys=await query(url,credential,'system'),anon=await query(url,credential,'anon');
  assert.equal(sys.status,200);assert.equal(JSON.parse(sys.body).boolean,true);
  assert.equal(anon.status,200);assert.equal(JSON.parse(anon.body).boolean,false);
}
try{
  docker('volume','create',volume);
  start();let url=await ready();
  const created=await req(url,'/$/datasets',{credential:a,method:'POST',type:'text/turtle',body:template.replaceAll('{dataset}',dataset)});
  assert([200,201,204].includes(created.status),'Dataset creation refused: '+created.status);
  const write=await req(url,'/'+dataset+'/update',{credential:d,method:'POST',type:'application/sparql-update',
    principal:'system',body:'INSERT DATA { '+marker+' }'});
  assert([200,204].includes(write.status));
  await verify(url);
  assert.equal((await req(url,'/$/datasets/'+dataset,{credential:a})).status,200);
  // Secret file is on tmpfs, not a regular persistent volume file.
  assert.equal(docker('exec',name,'readlink','/fuseki/shiro.ini'),'/dev/shm/paper-fuseki/shiro.ini');
  assert.equal(docker('exec',name,'stat','-c','%a','/dev/shm/paper-fuseki/shiro.ini'),'600');
  remove();
  const replacement=crypto.randomBytes(32).toString('hex');
  start({PAPER_FUSEKI_DATA_PASSWORD:replacement});url=await ready();
  denied(await query(url,d,'system'));
  await verify(url,basic('admin',replacement));
  remove();
  for(const overrides of [{PAPER_FUSEKI_GENERATION_ID:crypto.randomUUID()},
    {PAPER_FUSEKI_PROVISIONER_PASSWORD:data},{ADMIN_PASSWORD:admin},{PAPER_FUSEKI_DATA_PASSWORD:'bad, admins'}]){
    start(overrides);
    assert.equal(docker('wait',name),'64');remove();
  }
  console.log('HOSTED_FUSEKI_ROLE_IMAGE realJena=true separateAdminData=true ordinaryAdminDenied=true persistentRestart=true credentialRotation=true generationMismatchDenied=true storageNativeCreationProvenance=false productionReleased=false');
}finally{
  remove();try{docker('volume','rm',volume);}catch{/* runner cleanup */}
}
