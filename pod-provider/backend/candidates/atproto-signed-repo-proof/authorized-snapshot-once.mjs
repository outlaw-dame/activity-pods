import {executeAuthorizedSnapshot} from './authorized-snapshot-execution.mjs';
try{
  if(process.argv.length!==2)throw Error('refused');
  process.stdout.write(JSON.stringify(executeAuthorizedSnapshot())+'\n');
}catch{
  process.stderr.write('Authorized snapshot execution refused\n');
  process.exitCode=1;
}
