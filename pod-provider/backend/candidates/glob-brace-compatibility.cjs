'use strict';
const assert=require('node:assert/strict');
const fs=require('node:fs');
const os=require('node:os');
const path=require('node:path');
const {createRequire}=require('node:module');
const from=name=>createRequire(require.resolve(name));
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'paper-glob-'));
try {
  for(const file of ['alpha.js','beta.js','gamma.txt'])fs.writeFileSync(path.join(dir,file),'fixture',{flag:'wx'});
  for(const consumer of ['email-templates','moleculer','moleculer-repl']){
    const resolve=from(consumer),glob=resolve('glob'),g=createRequire(resolve.resolve('glob'));
    assert.equal(g('minimatch/package.json').version,'3.1.4');
    const mm=createRequire(g.resolve('minimatch'));
    assert.equal(mm('brace-expansion/package.json').version,'1.1.20');
    assert.deepEqual(glob.sync('{alpha,beta}.js',{cwd:dir}).sort(),['alpha.js','beta.js']);
    assert.equal(g('minimatch')('gamma.txt','{alpha,beta}.js'),false);
  }
  for(const resolve of [createRequire(from('archiver-utils').resolve('glob')),from('readdir-glob')]){
    const mm=createRequire(resolve.resolve('minimatch'));
    assert.equal(mm('brace-expansion/package.json').version,'2.1.6');
    assert.deepEqual(mm('brace-expansion')('x{a,b}'),['xa','xb']);
  }
  assert.deepEqual(from('archiver-utils')('glob').globSync('{alpha,beta}.js',{cwd:dir}).sort(),['alpha.js','beta.js']);
  console.log('GLOB_BRACE_COMPATIBILITY actualLegacyGlob=true actualArchiveGlob=true');
}finally{fs.rmSync(dir,{recursive:true,force:true});}
