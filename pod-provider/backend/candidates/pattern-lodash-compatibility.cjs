'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { createRequire } = require('node:module');

const reqFrom = (req, name) => {
  // Some packages expose their entry point but not their package.json.
  try { return createRequire(req.resolve(name + '/package.json')); }
  catch (error) { if (error.code !== 'ERR_PACKAGE_PATH_NOT_EXPORTED') throw error; }
  let dir = path.dirname(req.resolve(name));
  for (let depth = 0; depth < 12; depth++) {
    const manifest = path.join(dir, 'package.json');
    if (fs.existsSync(manifest) && JSON.parse(fs.readFileSync(manifest,'utf8')).name === name)
      return createRequire(manifest);
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  throw Error('Cannot resolve exact package manifest: ' + name);
};
const rootRequire = require;
const expected = [
  ['email-templates', 'glob', '3.1.5', '1.1.21'],
  ['moleculer', 'glob', '3.1.5', '1.1.21'],
  ['moleculer-repl', 'glob', '3.1.5', '1.1.21'],
  ['archiver-utils', 'glob', '9.0.9', '2.1.7'],
  ['readdir-glob', null, '5.1.9', '2.1.7']
];
const timeout = setTimeout(() => { console.error('pattern compatibility deadline exceeded'); process.exit(1); }, 30000);

async function main() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'papel-pattern-'));
  try {
    for (const name of ['one.txt','two.md','nested/three.txt','skip/four.txt','other.jpg','.hidden.txt']) {
      const target = path.join(dir, name);
      fs.mkdirSync(path.dirname(target), {recursive:true});
      fs.writeFileSync(target, 'synthetic fixture');
    }
    const result = ['nested/three.txt', 'one.txt', 'two.md'];
    for (const [parent, glob, mmVersion, braceVersion] of expected) {
      const parentReq = reqFrom(rootRequire, parent);
      const caller = glob ? reqFrom(parentReq, glob) : parentReq;
      const mmReq = reqFrom(caller, 'minimatch');
      assert.equal(mmReq('./package.json').version, mmVersion, parent + '/minimatch');
      assert.equal(mmReq('brace-expansion/package.json').version, braceVersion, parent + '/brace-expansion');
      const mod = caller('minimatch');
      const match = typeof mod === 'function' ? mod : mod.minimatch;
      assert.equal(match('nested/three.txt', '**/*.{txt,md}'), true);
      assert.equal(match('other.jpg', '**/*.{txt,md}'), false);
      assert.equal(match('.hidden.txt', '**/*.txt'), false);
      assert.equal(match('.hidden.txt', '**/*.txt', {dot:true}), true);
      assert.equal(match('a.js', '*.!(txt)'), true);
      const expand = mmReq('brace-expansion');
      assert.deepEqual(expand('a{1..3}b'), ['a1b','a2b','a3b']);
      assert.deepEqual(expand('x{a,b}{1,2}'), ['xa1','xa2','xb1','xb2']);
      if (glob) {
        const g = parentReq('glob');
        const sync = g.globSync || g.sync;
        const files = sync('**/*.{txt,md}', {cwd:dir, nodir:true, ignore:'skip/**'});
        assert.deepEqual(files.map(x => x.replaceAll(path.sep, '/')).sort(), result, parent + '/glob');
      }
    }
    const ReaddirGlob = require('readdir-glob');
    const files = await new Promise((resolve,reject) => {
      const matches = [];
      const scan = new ReaddirGlob(dir,{pattern:'**/*.{txt,md}',ignore:'skip/**',nodir:true});
      scan.on('match', entry => matches.push(entry.relative));
      scan.once('error',reject);
      scan.once('end',()=>resolve(matches));
    });
    assert.deepEqual(files.map(x=>x.replaceAll(path.sep,'/')).sort(), result);
    const lodash = require('lodash');
    assert.equal(lodash.VERSION,'4.18.1');
    assert.equal(require('lodash/template')('Hello <%= name %>')({name:'Papel'}),'Hello Papel');
    assert.deepEqual(require('lodash/fromPairs')([['a',1],['b',2]]),{a:1,b:2});
    assert.deepEqual(lodash.fromPairs([['a',1]]),{a:1});
    const {ServiceBroker} = require('moleculer');
    const broker = new ServiceBroker({logger:false,transporter:null,requestTimeout:3000});
    try {
      broker.createService({name:'fixture',actions:{echo(ctx){return lodash.pick(ctx.params,['id']);}}});
      await broker.start();
      assert.deepEqual(await broker.call('fixture.echo',{id:'synthetic',extra:'discard'}),{id:'synthetic'});
    } finally { await broker.stop(); }
    console.log('Verified patched glob/minimatch/brace-expansion caller paths, actual filesystem filters, Lodash modular APIs and Moleculer action');
  } finally { fs.rmSync(dir,{recursive:true,force:true}); }
}
main().catch(error=>{console.error(error);process.exitCode=1;}).finally(()=>clearTimeout(timeout));
