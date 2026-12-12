'use strict';
// Only synthetic local data; no editor launch or external HTTP requests.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const os=require('node:os');
const {createRequire}=require('node:module');
const from=name=>createRequire(require.resolve(name));
const http=from('@comunica/actor-http-native');
assert.equal(http('parse-link-header/package.json').version,'2.0.0');
process.env.PARSE_LINK_HEADER_MAXLEN='2000';
delete process.env.PARSE_LINK_HEADER_THROW_ON_MAXLEN_EXCEEDED;
const parse=http('parse-link-header');
const result=parse('<https://fixture.invalid/page/2>; rel="next", <https://fixture.invalid/page/1>; rel="prev"');
assert.equal(result.next.url,'https://fixture.invalid/page/2');
assert.equal(result.prev.url,'https://fixture.invalid/page/1');
assert.equal(parse('<https://fixture.invalid/'+ 'a'.repeat(2200) +'>; rel="next"'),null);
const editor=from('external-editor');
assert.equal(editor('tmp/package.json').version,'0.2.7');
const tmp=editor('tmp');
const {ExternalEditor}=require('external-editor');
const dir=fs.mkdtempSync(path.join(os.tmpdir(),'paper-editor-'));
let instance;
try {
  // Malformed option types must be refused before creating any file.
  for (const key of ['prefix','postfix','template']) {
    assert.throws(() => tmp.tmpNameSync({tmpdir:dir,[key]:['synthetic']}));
  }
  assert.deepEqual(fs.readdirSync(dir),[]);
  instance=new ExternalEditor('synthetic fixture',{dir,mode:0o600});
  const file=instance.tempFile;
  assert.equal(path.dirname(fs.realpathSync(file)),fs.realpathSync(dir));
  assert.equal(fs.readFileSync(file,'utf8'),'synthetic fixture');
  assert.equal(fs.statSync(file).mode&0o777,0o600);
  instance.cleanup();instance=undefined;
  assert.equal(fs.existsSync(file),false);
} finally {
  if(instance)instance.cleanup();
  fs.rmSync(dir,{recursive:true,force:true});
}
console.log('LEGACY_LINK_TEMPFILE_COMPATIBILITY actualConsumerResolution=true boundedHeader=true privateTempfile=true cleanup=true');
