// Read-only candidate metadata discovery. This does not install packages,
// run lifecycle scripts, update dependencies or grant repository writes.
import {execFileSync} from 'node:child_process';
import assert from 'node:assert/strict';
import {writeFileSync} from 'node:fs';
const targets = Object.freeze([
  ['node-forge','1.4.1'],
  ['minimatch','3.1.4'], ['minimatch','9.0.7'],
  ['brace-expansion','1.1.20'], ['brace-expansion','2.1.6'],
  ['nth-check','2.0.1'], ['parse-link-header','2.0.0'],
  ['tmp','0.2.6'], ['@fastify/busboy','3.2.1'],
  ['sharp','0.35.5'], ['image-size','2.0.3']
]);
const output = [];
for (const [name,version] of targets) {
  const raw = execFileSync('npm',['view',name+'@'+version,'version','dist.integrity','dist.tarball','dependencies','optionalDependencies','engines','--json',
    '--registry=https://registry.npmjs.org/','--fetch-retries=2','--fetch-timeout=15000'],{
    encoding:'utf8',timeout:60000,maxBuffer:131072,env:{...process.env,npm_config_ignore_scripts:'true'}
  });
  const metadata = JSON.parse(raw);
  assert.equal(metadata.version,version);
  assert.match(metadata['dist.integrity'],/^sha512-[A-Za-z0-9+/]{86}==$/u);
  const tarball = new URL(metadata['dist.tarball']);
  assert.equal(tarball.origin,'https://registry.npmjs.org');
  assert.equal(tarball.pathname,'/'+name+'/-/'+name.split('/').at(-1)+'-'+version+'.tgz');
  assert(!tarball.search && !tarball.hash && !tarball.username && !tarball.password);
  for (const field of ['dependencies','optionalDependencies','engines']) {
    if (metadata[field] === undefined) continue;
    assert(metadata[field] && typeof metadata[field] === 'object' && !Array.isArray(metadata[field]));
    assert(Object.values(metadata[field]).every(v=>typeof v==='string'&&v.length<=512));
  }
  output.push({name,version,integrity:metadata['dist.integrity'],tarball:tarball.href,
    dependencies:metadata.dependencies??{},optionalDependencies:metadata.optionalDependencies??{},engines:metadata.engines??{}});
}
writeFileSync(process.argv[2],JSON.stringify({schemaVersion:1,registry:'https://registry.npmjs.org/',packages:output},null,2)+'\n',{flag:'wx',mode:0o600});
console.log('POD_SECURITY_REGISTRY_METADATA packages='+output.length+' install=false');
