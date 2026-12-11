'use strict';
const assert=require('node:assert/strict');
const {createRequire}=require('node:module');
const http=require('node:http');
const mode=process.argv[2];
const before=mode==='baseline';
const reqFrom=name=>createRequire(require.resolve(name+'/package.json'));
async function main(){
  const request=require('request');
  const form=reqFrom('request')('form-data');
  const minimist=reqFrom('optimist')('minimist');
  // juice 4 carried cross-spawn (scoped to 6.0.8); juice 11 (via email-templates) carries none,
  // so the candidate exercises the remaining locked cross-spawn line instead.
  const crossSpawnHost=before?'juice':'foreground-child';
  const crossSpawn=reqFrom(crossSpawnHost)('cross-spawn');
  assert.equal(reqFrom('request')('form-data/package.json').version,before?'2.3.3':'2.5.6');
  assert.equal(reqFrom('optimist')('minimist/package.json').version,before?'0.0.10':'0.2.4');
  assert.equal(reqFrom(crossSpawnHost)('cross-spawn/package.json').version,before?'5.1.0':'7.1.1');
  if(!before){
    assert.equal(require('juice/package.json').version,'11.1.1');
    assert.equal(require('juice/package.json').dependencies['cross-spawn'],undefined);
  }
  // Exercise callers' existing public behavior, including the legacy CLI.
  const argv=require('optimist').parse(['--name','papel','--count','3','--flag']);
  assert.equal(argv.name,'papel');assert.equal(argv.count,3);assert.equal(argv.flag,true);
  assert.deepEqual(minimist(['--name','papel','--count','3']).name,'papel');
  if(!before){
    const parsed=minimist(['--__proto__.papelProofPolluted','yes','--constructor.prototype.papelProofPolluted','yes']);
    assert.equal(({}).papelProofPolluted,undefined);
    assert.equal(Object.prototype.papelProofPolluted,undefined);
    assert.equal(Object.getPrototypeOf(parsed),Object.prototype);
  }
  const p=crossSpawn.sync(process.execPath,['-e','process.stdout.write(process.argv[1])','argument with spaces'],{encoding:'utf8',timeout:3000});
  assert.equal(p.status,0);assert.equal(p.stdout,'argument with spaces');
  const html=require('juice')('<style>p{color:red}</style><p>Papel fixture</p>');
  assert.match(html,/color:\s*red/);
  const formInstance=new form();
  formInstance.append('fixture','synthetic');
  assert.match(formInstance.getHeaders()['content-type'],/multipart\/form-data; boundary=/);
  // Test real request -> form-data multipart encoding, only against loopback.
  let received;
  const server=http.createServer((req,res)=>{
    let bytes=0;const chunks=[];
    req.on('data',c=>{bytes+=c.length;if(bytes>65536)req.destroy();else chunks.push(c)});
    req.on('end',()=>{received={headers:req.headers,body:Buffer.concat(chunks).toString('utf8')};res.end('ok')});
  });
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve)});
  try{
    const body=await new Promise((resolve,reject)=>request.post({url:'http://127.0.0.1:'+server.address().port,formData:{fixture:'synthetic payload'},timeout:3000},(error,res,body)=>error?reject(error):res.statusCode!==200?reject(Error('HTTP '+res.statusCode)):resolve(body)));
    assert.equal(body,'ok');
    const boundary=received.headers['content-type'].match(/boundary=(.+)$/)[1];
    assert.match(received.body,/name="fixture"/);
    assert.match(received.body,/synthetic payload/);
    assert.ok(received.body.startsWith('--'+boundary));
    assert.ok(received.body.includes('--'+boundary+'--'));
  }finally{server.closeAllConnections();await new Promise(resolve=>server.close(resolve));}
  console.log(mode+': scoped dependency versions, actual multipart, CLI parsing, subprocess and CSS inlining passed');
}
main().catch(e=>{console.error(e);process.exitCode=1});
