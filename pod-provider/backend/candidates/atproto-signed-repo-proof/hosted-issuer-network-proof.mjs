/**
 * Disposable two-process, real socket + restricted PostgreSQL acceptance.
 * No production entrypoint and no alternate trust anchor in shipped runtime.
 */
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import mode from '../../utils/paper-release-mode.mts';
import { openHostedIssuerClient } from './hosted-issuer-https.mjs';

const digest = cert => crypto.createHash('sha256').update(new crypto.X509Certificate(cert).raw).digest('hex');
const denied = error => error?.code === 'HOSTED_ISSUER_TRANSPORT_UNAVAILABLE';
export async function proveHostedIssuerNetwork({directory, certificateDirectory, configFor, operator, trust,
  fence, dataset, ticket, secondDataset, coordinatorExercise}){
  const before = {...process.env};
  const write = (file,value) => fs.writeFile(file,value,{mode:0o600});
  const caPem = await fs.readFile(path.join(certificateDirectory,'transport-ca.pem'),'utf8');
  const certs = {};
  for (const role of ['issuer','coordinator','alternate']) {
    certs[role] = {caPem,certPem:await fs.readFile(path.join(certificateDirectory,role+'.crt'),'utf8'),
      keyPem:await fs.readFile(path.join(certificateDirectory,role+'.key'),'utf8')};
  }
  const transport = {coordinatorDomain:'paper-coordinator.railway.internal',
    issuerDomain:'paper-issuer.railway.internal',
    coordinatorCertSha256:digest(certs.coordinator.certPem),
    issuerCertSha256:digest(certs.issuer.certPem),caSha256:digest(caPem)};
  const makeRole = async (role,identity=role,pins=transport) => {
    const original = await configFor(role);
    const payload = JSON.parse(Buffer.from(JSON.parse(original.authorization).payload,'base64url').toString());
    const bytes = Buffer.from(JSON.stringify({...payload,v:2,transport:pins}));
    const authorization = JSON.stringify({payload:bytes.toString('base64url'),
      signature:crypto.sign(null,bytes,operator.privateKey).toString('base64url')});
    const roleDir=await fs.mkdtemp(path.join(directory,'network-'+identity+'-'));
    const env = {...process.env,PAPER_HELPER_AUTHORIZATION_FILE:path.join(roleDir,'authorization.json'),
      PAPER_HELPER_CONFIG_FILE:path.join(roleDir,'config.json'),
      PAPER_HELPER_TRANSPORT_FILE:path.join(roleDir,'transport.json')};
    await write(env.PAPER_HELPER_AUTHORIZATION_FILE,authorization);
    await write(env.PAPER_HELPER_CONFIG_FILE,original.config);
    await write(env.PAPER_HELPER_TRANSPORT_FILE,JSON.stringify(certs[identity]));
    return {env,authorization};
  };
  const apply = env => {
    for (const key of Object.keys(process.env)) delete process.env[key];
    Object.assign(process.env,env);
    mode._resetForTests({trustedKeys:[trust]});
  };
  let child, exited;
  try {
    const issuer = await makeRole('issuer');
    const coordinator = await makeRole('coordinator');
    const alternate = await makeRole('coordinator','alternate',{
      ...transport,coordinatorCertSha256:digest(certs.alternate.certPem)
    });
    const authorityUrl=new URL('./account-reservation-authority.mjs',import.meta.url).href;
    const modeUrl=new URL('../../utils/paper-release-mode.mts',import.meta.url).href;
    // Synthetic trust is injected only into this disposable CI child. Its
    // environment is otherwise the exact helper allowlist, with separate files.
    child=spawn(process.execPath,['--input-type=module','--eval',
      'import mode from '+JSON.stringify(modeUrl)+';'+
      'import {openHostedDatasetClaimIssuerServer} from '+JSON.stringify(authorityUrl)+';'+
      'mode._resetForTests({trustedKeys:['+JSON.stringify(trust)+']});'+
      'try {const server=await openHostedDatasetClaimIssuerServer();'+
      'process.once("message",async()=>{try{await server.close();}finally{process.disconnect();}});'+
      'process.once("disconnect",()=>{void server.close();});process.send({ready:true});'+
      '}catch{process.send({ready:false});process.disconnect();process.exitCode=1;}'
    ],{env:issuer.env,stdio:['ignore','ignore','ignore','ipc']});
    exited=once(child,'exit');
    let timer;
    const ready=await Promise.race([once(child,'message').then(([msg])=>msg.ready),
      exited.then(()=>false),new Promise(resolve=>{timer=setTimeout(()=>resolve(false),10000);})])
      .finally(()=>clearTimeout(timer));
    assert.equal(ready,true,'Independent issuer must start with its scoped login and private interface');

    apply(coordinator.env);
    if(coordinatorExercise){
      // Synthetic provider MAC is shared only by this disposable proof and
      // the coordinator fixture. It never enters the issuer subprocess.
      const fixture=JSON.parse(await fs.readFile(coordinator.env.PAPER_HELPER_CONFIG_FILE,'utf8'));
      await coordinatorExercise(fixture.providerMacKey);
      return;
    }
    const client=openHostedIssuerClient();
    assert.deepEqual(await client.issue(fence,dataset),ticket);
    await assert.rejects(client.issue({...fence,fenceToken:crypto.randomUUID()},dataset),denied);
    await assert.rejects(client.issue(fence,secondDataset),denied);
    await fs.unlink(issuer.env.PAPER_HELPER_AUTHORIZATION_FILE);
    await assert.rejects(client.issue(fence,dataset),denied);
    await write(issuer.env.PAPER_HELPER_AUTHORIZATION_FILE,issuer.authorization);
    assert.deepEqual(await client.issue(fence,dataset),ticket);

    // A CA-valid leaf with the same SAN is not the exact operator-pinned peer.
    apply(alternate.env);
    const untrustedPeer=openHostedIssuerClient();
    await assert.rejects(untrustedPeer.issue(fence,dataset),denied);
    untrustedPeer.close();
    apply(coordinator.env);
    await fs.unlink(coordinator.env.PAPER_HELPER_TRANSPORT_FILE);
    await assert.rejects(client.issue(fence,dataset),denied);
    client.close();
    await assert.rejects(client.issue(fence,dataset),denied);
    await assert.rejects(async()=>openHostedIssuerClient());
  } finally {
    apply(before);
    if (child && child.exitCode===null && child.signalCode===null) {
      if (child.connected) child.send({close:true});
      let timer;
      await Promise.race([exited,new Promise(resolve=>{timer=setTimeout(resolve,3000);})])
        .finally(()=>clearTimeout(timer));
      if (child.exitCode===null && child.signalCode===null) {child.kill('SIGKILL');await exited;}
    }
  }
}
