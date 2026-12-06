import {executeAuthorizedSnapshot,executeAuthorizedReadback} from './authorized-snapshot-execution.mjs';
try{
  const args=process.argv.slice(2);
  if(args.length>1||(args.length===1&&args[0]!=='readback'))throw Error('refused');
  process.stdout.write(JSON.stringify(args.length?executeAuthorizedReadback():executeAuthorizedSnapshot())+'\n');
}catch{
  process.stderr.write('Authorized snapshot execution refused\n');
  process.exitCode=1;
}
