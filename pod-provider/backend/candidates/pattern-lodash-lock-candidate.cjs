'use strict';
// Compose only the targeted compatible release-line records. Do not
// regenerate the entire dependency graph or change CAS transport.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const { execFileSync } = require('node:child_process');
const updates = {
  'lodash@4.18.0': ['lodash','4.18.1'],
  'minimatch@3.1.2': ['minimatch','3.1.5'],
  'minimatch@5.1.8': ['minimatch','5.1.9'],
  'minimatch@9.0.5': ['minimatch','9.0.9'],
  'brace-expansion@1.1.11': ['brace-expansion','1.1.21'],
  'brace-expansion@2.0.1': ['brace-expansion','2.1.7']
};
const metadata = {};
for (const [key,[name,version]] of Object.entries(updates)) {
  const m = JSON.parse(execFileSync('npm',['view',name+'@'+version,'--json','--registry=https://registry.npmjs.org','--fetch-retries=2','--fetch-timeout=60000'],{encoding:'utf8',timeout:90000}));
  assert.equal(m.name,name); assert.equal(m.version,version);
  assert.equal(m.dist.tarball,'https://registry.npmjs.org/'+name+'/-/'+name+'-'+version+'.tgz');
  assert.match(m.dist.integrity,/^sha512-[A-Za-z0-9+/]+={0,2}$/);
  assert.ok(!m.deprecated, name+' release is deprecated');
  metadata[key]=m;
}
const p = JSON.parse(fs.readFileSync('package.json','utf8'));
assert.equal(p.dependencies.lodash,'4.18.0');
assert.equal(p.overrides.lodash,'$lodash');
assert.equal(p.resolutions['**/lodash'],'4.18.0');
assert.equal(p.overrides['readdir-glob'].minimatch,'5.1.8');
assert.equal(p.resolutions['**/readdir-glob/minimatch'],'5.1.8');
p.dependencies.lodash='4.18.1';
p.resolutions['**/lodash']='4.18.1';
p.overrides['readdir-glob'].minimatch='5.1.9';
p.resolutions['**/readdir-glob/minimatch']='5.1.9';
const l = JSON.parse(fs.readFileSync('package-lock.json','utf8'));
assert.equal(l.packages[''].dependencies.lodash,'4.18.0');
l.packages[''].dependencies.lodash='4.18.1';
const changed = new Set();
for (const [key,record] of Object.entries(l.packages)) {
  const name=key.split('/').pop(), m=metadata[name+'@'+record.version];
  if(!m) continue;
  changed.add(name+'@'+record.version);
  record.version=m.version; record.resolved=m.dist.tarball; record.integrity=m.dist.integrity;
  delete record.deprecated;
  for (const attr of ['dependencies','engines','license','funding']) {
    if(m[attr]!==undefined)record[attr]=m[attr];else delete record[attr];
  }
}
assert.deepEqual([...changed].sort(),Object.keys(updates).sort());
const oldYarn=fs.readFileSync('yarn.lock','utf8');
const seen=new Set();
const yarn=oldYarn.split(/(\n\n+)/).map(block=>{
  const header=block.split('\n')[0];
  const name=header.match(/^"?(lodash|minimatch|brace-expansion)@/)?.[1];
  const oldVersion=block.match(/^  version "([^"]+)"/m)?.[1];
  const m=metadata[name+'@'+oldVersion];
  if(!m) return block;
  seen.add(name+'@'+oldVersion);
  let h=header;
  if(name==='lodash') h=h.replace('lodash@4.18.0','lodash@4.18.1');
  if(name==='minimatch'&&oldVersion==='5.1.8')h=h.replace('minimatch@5.1.8','minimatch@5.1.9');
  if(name==='brace-expansion'&&oldVersion==='2.0.1'){
    assert.equal(h,'brace-expansion@^2.0.1:');
    h='brace-expansion@^2.0.1, brace-expansion@^2.0.2:';
  }
  const deps=Object.entries(m.dependencies||{});
  const depLines=deps.length?'\n  dependencies:\n'+deps.map(([k,v])=>'    '+k+' '+JSON.stringify(v)).join('\n'):'';
  return h+'\n  version '+JSON.stringify(m.version)+'\n  resolved '+JSON.stringify(m.dist.tarball)+'\n  integrity '+m.dist.integrity+depLines;
}).join('');
assert.deepEqual([...seen].sort(),Object.keys(updates).sort());
assert.ok(yarn.includes('git+https://github.com/joshchan/node-cas.git#ea512be2afd7d0b63de512a974705883b7d7070a'));
for(const [file,data] of [['package.json',JSON.stringify(p,null,2)+'\n'],['package-lock.json',JSON.stringify(l,null,2)+'\n'],['yarn.lock',yarn]])fs.writeFileSync(file,data);
console.log('Prepared scoped compatibility candidate:',[...seen].sort());
