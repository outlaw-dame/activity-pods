'use strict';
// Keep the legacy JSON-LD contracts intact while replacing the abandoned
// xmldom package with the reviewed maintained 0.9.x implementation.
const fs = require('node:fs');
const path = require('node:path');
const { createRequire } = require('node:module');
const { replaceExactlyOnce, assertModuleSyntax, writeIfChanged } = require('./lib/semapps-dist-patch');

const parents = [['@semapps/jsonld','3.3.2'],['@semapps/triplestore','3.3.2'],['vc-js','2.0.2']];
const original = 'serializer.serializeToString(object.value[x])';
const strict = 'serializer.serializeToString(object.value[x], { requireWellFormed: true, splitCDATASections: false })';
const seen = new Set();
for (const [parent, expected] of parents) {
  const parentRequire = createRequire(require.resolve(parent+'/package.json'));
  const manifestPath = parentRequire.resolve('jsonld/package.json');
  const jsonldRequire = createRequire(manifestPath);
  const manifest = JSON.parse(fs.readFileSync(manifestPath,'utf8'));
  if (manifest.name !== 'jsonld' || manifest.version !== expected) throw Error('review changed JSON-LD dependency: '+parent);
  const xml = jsonldRequire('xmldom/package.json');
  if (xml.name !== '@xmldom/xmldom' || xml.version !== '0.9.12') throw Error('review changed XML serializer: '+parent);
  const file = fs.realpathSync(path.join(path.dirname(manifestPath),'lib/Rdfa.js'));
  if(seen.has(file)) continue;
  seen.add(file);
  const source = fs.readFileSync(file,'utf8');
  if(source.split("return require('xmldom').XMLSerializer;").length!==2) throw Error('review changed RDFa serializer loader');
  if(source.split(strict).length===2 && !source.includes(original)) continue;
  const changed = replaceExactlyOnce(source,original,strict,'[RDFa XML serialization]');
  assertModuleSyntax(changed,'[RDFa XML serialization]');
  writeIfChanged(file,source,changed);
}
console.log('Legacy RDFa serializer: verified '+seen.size+' pinned artifacts');
