import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {fileURLToPath} from 'node:url';
const moduleUrl=new URL('./hosted-helper-runtime.mjs',import.meta.url).href;
function start(args){
  const child=spawn(process.execPath,args,{env:{},stdio:['ignore','pipe','pipe']});
  let stdout='',stderr='';
  child.stdout.setEncoding('utf8');child.stderr.setEncoding('utf8');
  child.stdout.on('data',chunk=>{stdout+=chunk;});
  child.stderr.on('data',chunk=>{stderr+=chunk;});
  const exit=once(child,'close');
  const result=async()=>{
    let timer;
    try{const [code,signal]=await Promise.race([exit,new Promise((_,reject)=>{timer=setTimeout(()=>{child.kill('SIGKILL');reject(Error('Child proof deadline'));},8000);})]);
      return {code,signal,stdout,stderr};
    }finally{clearTimeout(timer);}
  };
  return {child,result,output:()=>stdout};
}
test('literal executable roles and one-shot reader fail without signed admission',async()=>{
  for(const name of ['issuer','coordinator','dataset-admin']){
    const run=start([fileURLToPath(new URL('./hosted-start-'+name+'.mjs',import.meta.url))]);
    const out=await run.result();
    assert.equal(out.code,1);assert(!out.stdout.includes('admitted'));
    assert.equal(out.stderr,'Hosted helper stopped or refused\n');
  }
  const result=await start([fileURLToPath(new URL('./hosted-reconcile-once.mjs',import.meta.url))]).result();
  assert.equal(result.code,1);assert.equal(result.stdout,'');
});
test('SIGTERM closes once after readiness and returns success',async()=>{
  const run=start(['--input-type=module','-e',`import {runHostedHelper} from ${JSON.stringify(moduleUrl)};await runHostedHelper(async()=>({assertCurrent:()=>true,async close(){process.stdout.write('closed\\n')}}));`]);
  let timer;
  try{
    await Promise.race([new Promise(resolve=>{if(run.output().includes('listening'))resolve();else run.child.stdout.on('data',()=>{if(run.output().includes('listening'))resolve();});}),new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('Readiness deadline')),4000);})]);
    run.child.kill('SIGTERM');
    const out=await run.result();assert.equal(out.code,0);assert.equal(out.stdout.split('closed').length,2);
  }finally{clearTimeout(timer);if(run.child.exitCode===null&&run.child.signalCode===null)run.child.kill('SIGKILL');}
});
test('idle withdrawal triggers bounded closure and nonzero exit without leaking error details',async()=>{
  const run=start(['--input-type=module','-e',`import {runHostedHelper} from ${JSON.stringify(moduleUrl)};let reads=0;await runHostedHelper(async()=>({assertCurrent(){if(++reads>1)throw Error('private secret');return true;},async close(){process.stdout.write('closed\\n')}}));`]);
  const out=await run.result();assert.equal(out.code,1);assert(out.stdout.includes('closed'));
  assert.equal(out.stderr,'Hosted helper stopped or refused\n');
});
