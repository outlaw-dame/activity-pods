/** Isolated hosted helper lifecycle. No public readiness listener, retries,
 * environment sanitization that could hide privilege mixing, or secret logs.
 * Each executable imports one literal role-specific factory.
 */
const START_MS=30000;
const STOP_MS=20000;
const CHECK_MS=1000;
export async function runHostedHelper(open){
  let service,watchdog,stopping=false,failed=false,hardStop;
  let wake;
  const stopped=new Promise(resolve=>{wake=resolve;});
  const stop=(failure=false)=>{
    failed||=failure;
    if(stopping)return;
    stopping=true;
    clearInterval(watchdog);
    hardStop=setTimeout(()=>{
      process.stderr.write('Hosted helper shutdown deadline exceeded\n');
      process.exit(1);
    },STOP_MS);
    wake();
  };
  const signal=()=>stop();
  process.on('SIGTERM',signal);process.on('SIGINT',signal);
  const startup=setTimeout(()=>stop(true),START_MS);
  try{
    service=await open();
    clearTimeout(startup);
    if(!service||typeof service.close!=='function'||typeof service.assertCurrent!=='function')throw Error('Invalid service');
    if(!stopping){
      if(service.assertCurrent()!==true)throw Error('Service admission refused');
      watchdog=setInterval(()=>{
        try{if(service.assertCurrent()!==true)stop(true);}catch{stop(true);}
      },CHECK_MS);
      process.stdout.write('Hosted helper admitted and listening\n');
      await stopped;
    }
  }catch{stop(true);}
  finally{
    clearTimeout(startup);clearInterval(watchdog);
    try{await service?.close();}catch{failed=true;}
    clearTimeout(hardStop);
    process.removeListener('SIGTERM',signal);process.removeListener('SIGINT',signal);
  }
  if(failed)process.stderr.write('Hosted helper stopped or refused\n');
  process.exitCode=failed?1:0;
}
